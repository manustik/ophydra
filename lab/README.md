# Ophydra local test lab (Phase 6B)

A small **local-only** Docker Compose lab for testing Ophydra live adapters
and comparing them with THC Hydra. It uses synthetic accounts and services and
binds published ports to `127.0.0.1` only.

> **Authorized testing only.** Use this lab on your own machine/isolated
> network. Never point Hydra, Ophydra or the lab services at external targets.
> All credentials here are synthetic fixtures, not real secrets.

## Requirements

- Docker Engine with Docker Compose v2 (`docker compose`).
- Python 3.10+ for the optional host-side smoke test.

No Docker is required for Ophydra's normal CI/tests; this lab is for
local/manual verification and benchmarks.

## Services and synthetic credentials

| Service | Host endpoint | Details |
|---|---|---|
| `http` | `http://127.0.0.1:8080` | `/health` returns `ok`; `/basic` uses HTTP Basic auth; `/login` accepts `username` + `password` via GET query or POST form (`application/x-www-form-urlencoded`). Failure body contains `Login failed`; success body contains `Login succeeded`. |
| `ssh` | `ssh://127.0.0.1:2222` | OpenSSH password authentication only (`PermitRootLogin no`, `PubkeyAuthentication no`, `MaxAuthTries 3`). |
| `ftp` | `ftp://127.0.0.1:2121` | Control-only synthetic FTP server (`USER`/`PASS`/`QUIT`/`SYST`/`NOOP`/`FEAT`); no data channel or file transfer; synthetic accounts only; no credential logging. |
| `hydra` (optional profile) | Compose network only | Official `vanhauser/hydra:latest` image. Not published on host ports. Invoked only as an external benchmark client. |

Synthetic lab accounts (in `lab/fixtures/` and the container images):

| Username | Password |
|---|---|
| `labuser` | `labpass` |
| `labadmin` | `labsecret` |

Fixtures:

- `fixtures/users.txt`: `labuser`, `labadmin`
- `fixtures/passwords.txt`: a few wrong synthetic values plus `labpass`,
  `labsecret`
- `fixtures/pairs.txt`: `labuser:labpass`, `labadmin:labsecret`

These are tiny synthetic fixtures, not a dictionary or credential list.

## Usage

Start the targets:

```bash
docker compose -f lab/compose.yaml up -d --build
```

Run the smoke test (HTTP endpoints + SSH banner + FTP banner; it does not
perform SSH/FTP authentication):

```bash
python lab/scripts/smoke.py
```

Optional: stop everything and remove the local lab images:

```bash
docker compose -f lab/compose.yaml down --rmi local
```

### HTTP checks

```bash
curl -s http://127.0.0.1:8080/health
curl -s -u labuser:labpass http://127.0.0.1:8080/basic
curl -s -u labuser:wrong http://127.0.0.1:8080/basic
curl -s -X POST http://127.0.0.1:8080/login \
  -d 'username=labuser&password=labpass'
```

### Ophydra live commands (Phase 6D single credential)

Fetch a single synthetic password into a temporary file (never passed on the
command line) and run the example HTTP Basic configuration:

```bash
printf 'labpass\n' > /tmp/ophydra-lab-password
cargo run -p ophydra-cli -- run examples/network-http-lab.toml \
  --authorized --user labuser --password-file /tmp/ophydra-lab-password
```

For form POST, use an `http` target with `mode = "form_post"`, `path = "/login"`,
and `failure_text = "Login failed"` (GET form uses `mode = "form_get"`).

Multiple user-supplied credentials can be streamed lazily with
`--user-file users.txt --password-file passwords.txt` (or a pair file:
`--pair-file pairs.txt --pair-format colon|csv|tsv`), optionally with
`--deduplicate`; a target stops at its first accepted credential unless
`--continue-after-found` is passed. `--show-credentials` prints accepted
matches only to the current stdout and never saves them to history. Keep
password files out of the repository and rely on `max_attempts`, pacing and the
circuit breaker; never pass passwords as command-line arguments.

For SSH, first obtain the container's host-key fingerprint from the loopback
port (`ssh-keyscan`/`ssh-keygen` if installed, or your SSH tooling), then use an
`ssh` target with `host = "127.0.0.1"`, `port = 2222`, and either
`server_fingerprint = "SHA256:..."` or `known_hosts_file = "/path/to/known_hosts"`:

```bash
# Example with a host-key fingerprint captured from the local container:
# ssh-keyscan -p 2222 127.0.0.1 | ssh-keygen -lf -
```

Never disable host-key verification; use a temporary `known_hosts` file or
fingerprint for the synthetic lab key.

For FTP (wave 2; control-only plaintext authentication check against the local
synthetic service, never real credentials):

```bash
printf 'labpass\n' > /tmp/ophydra-lab-password
cargo run -p ophydra-cli -- run examples/network-ftp-lab.toml \
  --authorized --user labuser --password-file /tmp/ophydra-lab-password --no-save
```

The FTP service accepts only `USER`/`PASS` (plus `QUIT`/`SYST`/`NOOP`/`FEAT`),
returns `230` for `labuser`/`labpass` or `labadmin`/`labsecret` and `530`
otherwise, and never opens a data channel. FTP sends credentials in plaintext;
use it only on the loopback lab or explicitly authorized legacy targets.

### Manual benchmark harness (Phase 6F)

`lab/scripts/benchmark.py` runs the compiled Ophydra binary against the
loopback lab and optionally invokes Hydra with the same synthetic fixtures. It
never starts containers and never prints credential values. Build Ophydra
first, start the lab, then run the modes you want to compare:

```bash
cargo build --release -p ophydra-cli

# Explicit local-lab pacing (prints the expected min_interval_ms warning):
python lab/scripts/benchmark.py --mode http-basic --min-interval-ms 0 --with-hydra

# Default pacing baseline (min_interval_ms = 1000):
python lab/scripts/benchmark.py --mode http-basic --min-interval-ms 1000 --with-hydra

# Other modes:
python lab/scripts/benchmark.py --mode http-form-post --min-interval-ms 0
python lab/scripts/benchmark.py --mode http-form-get --min-interval-ms 0
python lab/scripts/benchmark.py --mode ssh --ssh-fingerprint "SHA256:..." --min-interval-ms 0
python lab/scripts/benchmark.py --mode ftp --min-interval-ms 0
```

The script writes one JSON report to stdout (or `--output PATH`) with
`duration_s`, Ophydra `attempts`/`attempts_per_s`, finding `outcome`, and
optional Hydra timing/attempts when `--with-hydra` is passed. Hydra uses the
host `hydra` binary if available (`--hydra-binary` or `PATH`), otherwise the
official Compose `hydra` profile with `/fixtures/passwords.txt`; custom
password files therefore require a host Hydra binary. Attempt parsing for
Hydra is best effort because its output format varies by version.

Use synthetic fixtures only, keep the default loopback ports, and report the
OS/architecture, Docker/Hydra versions, mode, pacing setting, and the full JSON
report in the benchmark tracking issue. Compare both default pacing and the
explicit local-lab lowered pacing; never use a benchmark result to justify
unsafe pacing against real systems.

### THC Hydra comparison commands

Run Hydra from the official container inside the Compose network (service
names `http`, `ssh` and `ftp`, internal ports `8080`, `22` and `2121`):

```bash
# HTTP Basic
docker compose -f lab/compose.yaml --profile hydra run --rm hydra \
  -l labuser -P /fixtures/passwords.txt -s 8080 http http-get /basic

# HTTP Form POST
docker compose -f lab/compose.yaml --profile hydra run --rm hydra \
  -l labuser -P /fixtures/passwords.txt -s 8080 http http-post-form \
  "/login:username=^USER^&password=^PASS^:F=Login failed"

# HTTP Form GET
docker compose -f lab/compose.yaml --profile hydra run --rm hydra \
  -l labuser -P /fixtures/passwords.txt -s 8080 http http-get-form \
  "/login:username=^USER^&password=^PASS^:F=Login failed"

# SSH
docker compose -f lab/compose.yaml --profile hydra run --rm hydra \
  -l labuser -P /fixtures/passwords.txt -s 22 ssh ssh

# FTP
docker compose -f lab/compose.yaml --profile hydra run --rm hydra \
  -l labuser -P /fixtures/passwords.txt -s 2121 ftp ftp
```

If Hydra is installed on the host instead, target the loopback published
ports:

```bash
hydra -l labuser -P lab/fixtures/passwords.txt -s 8080 127.0.0.1 http-get /basic
hydra -l labuser -P lab/fixtures/passwords.txt -s 8080 127.0.0.1 http-post-form \
  "/login:username=^USER^&password=^PASS^:F=Login failed"
hydra -l labuser -P lab/fixtures/passwords.txt -s 2222 127.0.0.1 ssh
hydra -l labuser -P lab/fixtures/passwords.txt -s 2121 127.0.0.1 ftp
```

## Safety and licensing notes

- Published ports are bound to `127.0.0.1`; do not change them to `0.0.0.0`
  for shared or public networks.
- The HTTP server disables request logging so GET-form credentials do not
  land in container logs.
- The SSH container allows only the two synthetic users, disables root and
  public-key auth, and limits auth attempts; it is a test target, not a
  hardened production service.
- The FTP container is a control-only synthetic auth target with two synthetic
  users and no data channel/file access; it suppresses request/error logging.
  FTP is plaintext by design and must stay on loopback/isolated lab networks.
- Ophydra does **not** copy or link Hydra (AGPL-3.0) or Legba (GPL-3.0) code
  or fixtures. The optional Hydra service only runs the official container as a
  separate external process for manual benchmarks; benchmarks are not a CI
  dependency.
- The lab contains no real credentials. Do not add real credentials or target
  details here.
