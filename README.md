# Ophydra

[![CI](https://github.com/manustik/ophydra/actions/workflows/ci.yml/badge.svg)](https://github.com/manustik/ophydra/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**One core. Multiple heads.** *(provisional tagline)*

Ophydra is an open-source, memory-safe framework for **authorized** network
authentication security auditing, written in Rust. It is inspired by THC
Hydra's modular protocol model but is an independent implementation: no Hydra
code, comments or tests are used.

> **Current status: simulation by default; opt-in live mode for authorized
> HTTP/SSH/FTP checks.** `demo`, `config validate` and `ophydra serve` remain
> deterministic/local. Live checks require `mode = "network"`, explicit
> `[authorization] confirmed = true`, a non-empty `[network_scope]`, CLI
> `--authorized`, and a user-supplied runtime credential (single user +
> password file/stdin, username/password files or pair file; streamed lazily
> with bounded memory); the `http` and `ssh` adapters verify TLS/host keys and
> enforce pacing, lockout circuit breaking and scope. The wave-2 `ftp` adapter
> performs control-channel `USER`/`PASS` checks over plaintext TCP, so use it
> only against explicitly authorized targets or the local synthetic lab. No credential guessing,
> bundled password dictionaries/credential lists, automatic downloads,
> lockout-avoidance, stealth or proxy rotation exist. The optional
> `ophydra serve` command stays loopback-only and read-only.

## What works today

- Typed domain model, explicit execution state machine and error/outcome
  taxonomy (`ophydra-core`).
- Default-deny scope policy with explicit target allowlist and execution
  budgets, enforced by the engine, not only by the CLI.
- Bounded asynchronous engine with per-attempt timeouts, total run deadline,
  cooperative cancellation, panic isolation and structured events.
- Deterministic in-process simulator covering seven scenarios: accepted,
  rejected, unavailable, timeout, protocol error, inconsistent response and
  invalid configuration.
- `ophydra` CLI with `config validate`, `run <FILE>`, `demo`, `history
  list|show`, `replay`, `export` (JSON/CSV/HTML), shell completions, man page,
  and human or stable JSON output.
- Versioned SQLite audit history (`ophydra-store`) with replayable validated
  configuration snapshots and migration-safe schema handling.
- HTML/CSV/JSON report rendering (`ophydra-report`) with HTML escaping, a
  restrictive CSP and CSV formula-injection mitigation.
- Adapter contract v2 metadata (interface version, transport, authentication,
  determinism, risk, check modes, config schema version) enforced by the engine
  and `ophydra-conformance` (ADR 0009); the default-deny network scope model is
  wired into Phase 6C network-mode gates/enforcement.
- Adapter author kit (`ophydra-conformance` re-exports + `simulated_metadata`),
  guide [`docs/adapters.md`](docs/adapters.md) and a complete external simulated
  adapter example (`examples/custom-adapter`, not published, not linked into the
  default CLI; ADR 0012 Stage 1 — static integration only, no dynamic plugins).
- Local operational tooling (v0.6.0, extended in v0.6.1; ADR 0013):
  `ophydra serve` exposes a loopback-only, read-only HTML dashboard, JSON API
  for stored runs/reports (with `status`/`source` filters and `limit`/`offset`
  pagination, plus `/api/version` and `/api/capabilities`) and Prometheus
  `/metrics`; no write endpoints, no CORS, no TLS, no remote access and no
  audit execution over HTTP.
- Reusable `ophydra-conformance` suite for `ProtocolAdapter` implementations,
  passed by the built-in simulator in CI.
- **Phase 6 live-mode foundation (6C/6D/6E delivered; 6F hardening pending):**
  ADR 0010 (authorization/scope gate), ADR 0011 (`rustls` TLS) and ADR 0014
  (user-supplied streaming credentials, pacing/lockout safety, static
  `ophydra-net` crate and local Hydra comparison lab). Phase 6D adds verified
  TLS, HTTP/SSH adapters and static CLI registration; Phase 6E adds lazy
  multi-credential streaming, pair files, bounded deduplication, stop-on-first
  success and ephemeral `--show-credentials`; simulation remains the default.
- **Phase 6B local test lab (`lab/`):** Docker Compose services for HTTP Basic,
  HTTP form (GET/POST), SSH and (Phase 7) a control-only FTP service with
  synthetic credentials, loopback-only host ports, a smoke script and an
  optional official `vanhauser/hydra` container for manual comparison; used by
  adapter tests and local manual checks.
- **Phase 6C network runtime foundation:** `ExecutionMode::Network` gated by
  `[authorization] confirmed = true`, non-empty `[network_scope]` and CLI
  `--authorized`; engine mode/scope validation and per-endpoint pacing/
  rate-limit circuit breaker; `ophydra-net` crate with scope-checked resolution
  and cancel-safe TCP connect.
- **Phase 6D live adapters (opt-in):** `ophydra-net` adds verified `rustls` TLS
  (`webpki-roots` + optional `ca_file`), the `http` adapter (Basic + Form
  GET/POST over HTTP/HTTPS) and the `ssh` adapter (password auth, pure-Rust
  `russh`, required host-key verification via known_hosts/fingerprint). Both
  are statically registered in the CLI.
- **Phase 7 wave-2 FTP adapter (opt-in network mode):** built-in `ftp` target
  options are strict `{ host, port }`; the adapter performs a control-channel
  `220` greeting, `USER`/`PASS` exchange and classification (`230` accepted,
  `430/530` rejected, `421` rate-limited/lockout circuit breaker, `4xx/5xx`
  unavailable/protocol errors), validates credentials against command
  injection, enforces bounded reply size/line limits and never opens a data
  connection or transfers files. Plaintext FTP is intended for authorized
  legacy targets and the local synthetic FTP lab only.
- **Phase 6E streaming credentials (opt-in network mode):** `run` accepts
  `--user`/`--user-file` with `--password-file`/`--password-stdin`, or a
  `--pair-file` (`--pair-format colon|csv|tsv`). The Cartesian product is read
  lazily per target, ignores blank/comment lines, normalizes BOM/line endings,
  supports bounded `--deduplicate`, stops a target at the first accepted
  credential by default (`--continue-after-found` tries the rest), and caps all
  attempts with `max_attempts`. Passwords are never passed via argv; logs,
  events, history and reports never contain credentials. `--show-credentials`
  emits discovered matches only in the current stdout output (JSON adds the
  ephemeral `discovered_credentials` field); they are never saved.
- **Phase 6F hardening/benchmark harness:** pure credential pair parsing and
  validation fuzzed by the `credential_pairs` target, local threat-model
  review, and `lab/scripts/benchmark.py` for manual Ophydra-vs-Hydra runs with
  synthetic lab fixtures. Docker Compose and Hydra execution are external
  validation tracked in repository issues (not run on the maintainer machine).
- Unit, integration, property-based and CLI end-to-end tests, JSON schema
  contract tests, cargo-fuzz targets, Criterion benchmarks, MSRV and coverage
  CI jobs.

## Quick start

Requirements: Rust `1.100.1` (pinned in `rust-toolchain.toml`). If your
machine only has a GNU-host Windows toolchain installed, set a local override:

```bash
rustup override set stable-x86_64-pc-windows-gnu
```

```bash
# Show version and build information
cargo run -p ophydra-cli -- version

# Validate the example laboratory configuration (no execution, no network)
cargo run -p ophydra-cli -- config validate examples/lab.toml

# Execute a validated laboratory configuration (saved to local history)
cargo run -p ophydra-cli -- run examples/lab.toml

# Optional live mode against the local synthetic HTTP lab (see lab/README.md)
# cargo run -p ophydra-cli -- run examples/network-http-lab.toml \
#   --authorized --user labuser --password-file /path/to/password.txt
# Stream multiple user-supplied credentials lazily; never pass passwords as argv:
# cargo run -p ophydra-cli -- run examples/network-http-lab.toml \
#   --authorized --user-file users.txt --password-file passwords.txt --deduplicate

# Optional live FTP lab check (wave 2; plaintext, loopback synthetic lab only):
# cargo run -p ophydra-cli -- run examples/network-ftp-lab.toml \
#   --authorized --user labuser --password-file /path/to/password.txt

# Run the deterministic simulation demo
cargo run -p ophydra-cli -- demo

# Inspect history, replay a stored configuration and export reports
cargo run -p ophydra-cli -- history list
cargo run -p ophydra-cli -- history show <RUN_ID>
cargo run -p ophydra-cli -- replay <RUN_ID>
cargo run -p ophydra-cli -- export <RUN_ID> --report html --output report.html

# Read-only local dashboard, JSON API and Prometheus metrics (loopback only)
cargo run -p ophydra-cli -- serve --bind 127.0.0.1:7878

# Machine-readable output
cargo run -p ophydra-cli -- --format json run examples/lab.toml
cargo run -p ophydra-cli -- --format json demo
cargo run -p ophydra-cli -- --format json history list
cargo run -p ophydra-cli -- --format json config validate examples/lab.toml

# Shell completions and man page
cargo run -p ophydra-cli -- completions bash
cargo run -p ophydra-cli -- man
```

Runs from `run` and `demo` are stored by default in a local SQLite history
database (`--db <PATH>` or `OPHYDRA_DB`; otherwise the platform data directory).
Use `--no-save` to skip persistence. The database contains only synthetic lab
results and validated configuration snapshots; no real credentials exist in
this milestone.

After `cargo install --path crates/ophydra-cli` the binary is simply `ophydra`.

Example demo output:

```text
Ophydra simulation demo
run: 82347d76-0793-4b8e-acea-912c0525cd44
adapter: simulator
status: completed

TARGET                     OUTCOME       ERROR          DETAIL
lab-accepted               passed        -              simulated service accepted synthetic identity `lab-user-07`
lab-rejected               failed        -              simulated service rejected synthetic identity `lab-user-07`
lab-unavailable            inconclusive  unavailable    simulated service is unavailable
lab-timeout                inconclusive  timeout        attempt exceeded the 50 ms timeout
lab-protocol-error         inconclusive  protocol       simulated service returned a malformed protocol response
lab-inconsistent-response  inconclusive  -              simulated service returned contradictory responses for the same synthetic identity
lab-invalid-config         skipped       configuration  simulated target configuration is rejected by the service

summary: total=7 passed=1 failed=1 inconclusive=4 skipped=1 not_applicable=0
```

## CLI

| Command | Purpose |
|---|---|
| `ophydra --help` | Usage, options and exit codes. |
| `ophydra version` | Version, commit, target triple and build profile. |
| `ophydra config validate <FILE>` | Strict TOML validation: syntax, schema, policy authorization and adapter options. No execution. |
| `ophydra run <FILE>` | Validates and executes a configuration through the engine and saves it to history. Network mode requires `--authorized`; live `http`/`ssh`/`ftp` checks require user-supplied credentials via `--user`/`--user-file` with `--password-file`/`--password-stdin`, or `--pair-file` (`--pair-format colon\|csv\|tsv`). Credentials stream lazily with bounded `--deduplicate`; passwords are never passed via argv. `--show-credentials` prints accepted matches only to the current stdout (never saved). |
| `ophydra demo` | Built-in deterministic simulation across every scenario, saved to history. |
| `ophydra history list [--limit N]` | List recent stored runs (human table or JSON). |
| `ophydra history show <RUN_ID>` | Show one stored run, including its result and replayable configuration snapshot. |
| `ophydra replay <RUN_ID>` | Re-validate and re-execute the stored configuration snapshot; links the new run via `replayed_from`. |
| `ophydra export <RUN_ID> --report json\|csv\|html [--output PATH]` | Export a stored run as JSON, CSV or a self-contained HTML report. |
| `ophydra serve [--bind ADDR]` | Loopback-only read-only dashboard (`/`), JSON API (`/api/health`, `/api/version`, `/api/capabilities`, filtered/paginated `/api/runs`, `/api/runs/<RUN_ID>`, report downloads) and Prometheus `/metrics`; default `127.0.0.1:7878`. Non-loopback binds are rejected. |
| `ophydra completions <SHELL>` | Shell completions for bash, zsh, fish, PowerShell or elvish. |
| `ophydra man` | Generated roff man page. |

Global options:

- `--format human|json` — output format for command results (default `human`).
- `--log-level error|warn|info|debug|trace` — diagnostics on **stderr**
  (default `warn`). At `debug` and above, structured audit events are logged
  as JSON lines.
- `--db <PATH>` — SQLite history database path (overrides `OPHYDRA_DB` and the
  platform default data directory).

Exit codes: `0` success, valid configuration or completed run (even with
failed/inconclusive findings), `1` invalid configuration, `2` operational or
runtime failure.

The JSON contract is documented in [`docs/json-output.md`](docs/json-output.md)
with machine-readable schemas in [`docs/schema/`](docs/schema/audit-result.schema.json).

## Releases and distribution

Tagged releases (`v*`) are built from the tagged commit by
`.github/workflows/release.yml` and attached to the GitHub Release:

| Platform | Target | Archive |
|---|---|---|
| Linux x86_64 | `x86_64-unknown-linux-musl` (static) | `ophydra-<version>-x86_64-unknown-linux-musl.tar.gz` |
| Linux aarch64 | `aarch64-unknown-linux-musl` (static) | `ophydra-<version>-aarch64-unknown-linux-musl.tar.gz` |
| Windows x86_64 | `x86_64-pc-windows-msvc` | `ophydra-<version>-x86_64-pc-windows-msvc.zip` |
| macOS Intel | `x86_64-apple-darwin` | `ophydra-<version>-x86_64-apple-darwin.tar.gz` |
| macOS Apple Silicon | `aarch64-apple-darwin` | `ophydra-<version>-aarch64-apple-darwin.tar.gz` |
| Debian/Ubuntu/Kali | `amd64` / `arm64` | `ophydra_<version>-1_amd64.deb`, `ophydra_<version>-1_arm64.deb` |
| Fedora/RHEL/openSUSE | `x86_64` / `aarch64` | `ophydra-<version>-1.x86_64.rpm`, `ophydra-<version>-1.aarch64.rpm` |

- Linux and macOS archives are cross-built on Ubuntu 22.04 with
  `cargo-zigbuild`; Windows is built natively. Linux `.deb`/`.rpm` packages are
  generated from the same static musl binaries with `nfpm`.
- Each archive contains the binary, `LICENSE`, `README.md` and `CHANGELOG.md`.
  Packages install `/usr/bin/ophydra` and documentation under
  `/usr/share/doc/ophydra/`.
- Releases include `SHA256SUMS` covering archives and packages; verify with
  `sha256sum -c SHA256SUMS`.
- Every archive has a GitHub build provenance attestation:
  `gh attestation verify <archive> --repo manustik/ophydra`.
- The Linux x86_64 static musl binary is smoke-tested in CI inside Ubuntu
  22.04/24.04, Debian 12, Fedora, Kali Rolling and Alpine containers; `.deb`
  and `.rpm` packages are smoke-tested in Ubuntu 22.04 and Fedora containers.
  There is one portable binary per architecture instead of per-distribution
  builds.
- macOS archives are additionally executed on a macOS runner by the
  `macos-smoke.yml` workflow (dispatched manually for workflow-created
  releases, or triggered by release publication; runner capacity permitting).
  x86_64 runs under Rosetta when available.
- crates.io publication is prepared as a manual, tag-based Trusted Publishing
  workflow (`publish-crates.yml`, no stored tokens) and requires the
  maintainer to configure Trusted Publishers on crates.io. See
  [`docs/releasing.md`](docs/releasing.md).

## Configuration

`examples/lab.toml` declares the simulator adapter, a laboratory policy with an
explicit target allowlist, an execution budget and seven synthetic targets.
The schema rejects unknown fields and accepts `laboratory` (default) and gated
`network` mode; network mode requires `[authorization] confirmed = true`, a
non-empty `[network_scope]`, `--authorized`, a live adapter (`http`, `ssh` or
`ftp`) and user-supplied runtime credentials (`--user`/`--user-file` + password file/
stdin or `--pair-file`; `max_attempts` caps credential expansion). See
[`docs/architecture.md`](docs/architecture.md#configuration-model) for the
full schema and validation order.

## Workspace layout

```text
ophydra/
├── Cargo.toml / Cargo.lock / rust-toolchain.toml / rustfmt.toml / deny.toml
├── .github/workflows/           ci, dependency-review, security-guard, scorecard, release,
│                                publish-crates, macos-smoke
├── scripts/package_release.py   release archive + SHA-256 packager
├── packaging/nfpm.yaml          nFPM template for .deb/.rpm packages
├── docs/releasing.md            release and crates.io Trusted Publishing guide
├── LICENSE                      Apache-2.0
├── README.md / CONTRIBUTING.md / SECURITY.md
├── docs/
│   ├── vision.md / architecture.md / threat-model.md / roadmap.md
│   ├── json-output.md
│   ├── adapters.md            guide for external adapter authors (Stage 1 static integration)
│   ├── schema/                JSON Schemas (result, validation, build, event, history, stored run)
│   ├── research/hydra-analysis.md
│   └── decisions/0001..0014-*.md
├── examples/
│   ├── lab.toml               example simulation configuration
│   └── custom-adapter/        external simulated adapter example (publish = false)
├── lab/                       local loopback-only Docker Compose test lab (Phase 6B)
├── fuzz/                      cargo-fuzz targets (parse_config, sanitize_text, identifiers)
└── crates/
    ├── ophydra-core/          domain, policy, config, redaction, events, adapter trait, benches
    ├── ophydra-lab/           deterministic simulator, scenarios, synthetic fixtures
    ├── ophydra-engine/        registry, lifecycle, bounded scheduler, cancellation
    ├── ophydra-conformance/   reusable ProtocolAdapter conformance suite
    ├── ophydra-report/        JSON, CSV and self-contained HTML report renderers
    ├── ophydra-store/         versioned SQLite audit history and migrations
    ├── ophydra-net/           network runtime + HTTP/SSH/FTP adapters (eighth crate)
    └── ophydra-cli/           `ophydra` binary, commands, output, tests
```

ADR 0009 (adapter contract v2 metadata) is accepted and implemented in
v0.4.0. ADR 0012 Stage 1 (static external adapter author kit, guide and example)
is accepted and implemented in v0.5.0. ADR 0013 (loopback-only, read-only local
API/dashboard/metrics) is accepted and implemented in v0.6.0. The Phase 6 live
mode decisions are accepted and implemented for Phase 6C/6D/6E: ADR 0010
(authorization/scope gate), ADR 0011 (`rustls` TLS) and ADR 0014 (credential,
pacing and laboratory policy). Phase 6C implemented the network-mode
config/policy gates, engine scope/pacing/circuit-breaker enforcement and the
TCP runtime; Phase 6D added verified `rustls` TLS, the HTTP/SSH adapters and
static CLI registration; Phase 6E added lazy streaming credential sources,
bounded deduplication, stop-on-first-success and ephemeral
`--show-credentials`; Phase 6F added hardening/fuzzing and the manual benchmark
harness; Phase 7 adds the wave-2 `ftp` adapter (control-only plaintext FTP
checks, no data transfers). `ophydra-net` is the eighth published crate
(v0.8.0 first publication; Trusted Publishing for subsequent releases).
ADR 0012 Stages 2-3
(manifest discovery, out-of-process plugins, optional WASM) remain **Proposed**
and inactive; dynamic plugin loading is rejected.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
cargo build --workspace --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo deny check
cargo bench -p ophydra-core --locked

# Optional fuzzing (nightly toolchain and cargo-fuzz):
cargo +nightly fuzz run parse_config -- -runs=1000
cargo +nightly fuzz run credential_pairs -- -runs=1000
```

The canonical CI toolchain is Rust `1.100.1`; the `msrv` job also tests the
declared `rust-version = "1.89"` on Rust 1.89.0. See [`fuzz/README.md`](fuzz/README.md)
for the fuzz targets and invariants.

For local live-adapter development and manual Hydra comparison, see
[`lab/README.md`](lab/README.md) (requires Docker Compose; synthetic fixtures
and loopback ports only). The manual benchmark harness is
`lab/scripts/benchmark.py`; it is never a CI dependency and external validation
is tracked in the repository issues.

See [`CONTRIBUTING.md`](CONTRIBUTING.md), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)
and [`SECURITY.md`](SECURITY.md); notable changes are tracked in
[`CHANGELOG.md`](CHANGELOG.md). Architecture decisions are recorded in
[`docs/decisions/`](docs/decisions/0001-initial-architecture.md), including the
Apache-2.0 licensing rationale (ADR 0002).

## Governance and repository protections

- `main` is protected by the active `protect-main` ruleset: pull requests are
  required, checks must be green and the branch up to date, review conversations
  must be resolved, history is linear (squash or rebase only), and force pushes
  and branch deletion are blocked. Required checks: `quality (ubuntu-latest)`,
  `quality (windows-latest)`, `msrv`, `cargo-deny`, `dependency-review`,
  `fuzz`, `bench`, `coverage` and `security-guard`.
- Release tags matching `v*` are protected against deletion and updates.
- Commits are signed off under the DCO (`git commit -s`); issues use forms and
  blank issues are disabled; pull requests follow the repository template.
- `security-guard` runs from the protected default branch after CI on a pull
  request. It fails for changes to source, tests, fuzz targets, release
  scripts, examples, CI, dependencies, security, schemas, contracts or release
  files until the maintainer reviews them and adds the `security-approved`
  label.
- The release workflow runs only for `v*` tags (or a manual build-only
  dispatch); only its `publish` job has `contents: write`, scoped to uploading
  archives and checksums to the GitHub Release. There are no registry tokens in
  CI.
- Secret scanning with push protection, Dependabot alerts and security updates,
  private vulnerability reporting, read-only default workflow permissions and
  SHA pinning enforcement for GitHub Actions are enabled. See
  [`SECURITY.md`](SECURITY.md) for details.
- Only the maintainer (@manustik) has write access; external contributors work
  from forks and all CI has read-only permissions and no publishing tokens.

## Safety boundaries

Simulation remains the default mode. The accepted Phase 6 design allows
explicit, authorized, rate-limited live verification with user-supplied
credentials only under `mode = "network"` + `[authorization] confirmed = true` +
non-empty `[network_scope]` + `--authorized`, with static adapters in
`ophydra-net` (HTTP/SSH/FTP), verified `rustls` TLS, pure-Rust SSH host-key
checks, control-only plaintext FTP checks and a loopback/isolated comparison
lab. Bundled credential lists/dictionaries,
automatic downloads, lockout evasion, stealth, proxy rotation, dynamic plugins
and unauthenticated probing remain excluded. The local API/dashboard added in
v0.6.0 is loopback-only, read-only, unauthenticated and TLS-free by design;
remote access, write endpoints or audit execution over HTTP require a separate
security review, threat-model update and ADR. See
[`docs/threat-model.md`](docs/threat-model.md).

## License

Licensed under the Apache License, Version 2.0. See [`LICENSE`](LICENSE).
