# ADR 0014: Live credential, pacing and laboratory policy

- **Status:** Accepted decision package for Phase 6 - Phase 6C foundation (runtime, pacing, breaker, gates) delivered in v0.7.0; Phase 6D (TLS, HTTP/SSH adapters, single-credential runtime input) delivered in v0.8.0; Phase 6E (lazy streaming credential sources, bounded deduplication, stop/continue and ephemeral `--show-credentials`) delivered in v0.9.0; Phase 6F local hardening/fuzz/benchmark harness delivered in v0.10.0, with external Docker/Hydra validation tracked in issues; Phase 7 wave-2 control-only FTP adapter delivered in v0.11.0
- **Date:** 2026-12-31
- **Phase:** 6 (Live auditing)

## Context

Ophydra has a complete simulation engine, policy, persistence, reporting and
local read-only operational API, but no live protocol adapters. Comparing it
functionally with THC Hydra requires opening the live network gate. That
requires explicit product and security decisions beyond ADR 0010/0011: what
credentials may be supplied, how they are streamed and protected, how pacing
and lockout safety work, where live code lives, how runs are persisted and how
benchmarks against Hydra are performed safely.

The maintainer approved this decision package on 2026-12-31. It amends the
original simulation-only brief **only** to allow user-supplied credentials and
bounded verification workflows. Bundled dictionaries/lists, downloading
lists, lockout evasion, stealth, proxy rotation, CAPTCHA/MFA bypass and
unauthenticated probing remain prohibited.

## Decision

### 1. Credential inputs and streaming

- Supported sources:
  - single explicit username plus a password from a local file or stdin;
  - user-supplied local username file and/or password file;
  - user-supplied local pair file (`username:password`, CSV or TSV; exact
    delimiter documented in the CLI help).
- Passwords are **not** accepted as command-line arguments by default because
  argv is visible to other local processes. `--user` is allowed; password input
  uses files or stdin. If a convenience flag is ever added it must be explicit,
  documented as insecure for process listings and never the default.
- Credential files are never bundled, downloaded or generated automatically.
  No transformations such as "empty/login/reversed" (`nsr`) are implemented in
  the MVP.
- The Cartesian product is generated lazily through a bounded streaming
  pipeline; the full product is never materialized in memory.
- Normalize line endings/BOM once, skip empty/comment lines as documented,
  optionally deduplicate entries (with bounded memory), and stop a target on
  first success by default (`--continue-after-found` may allow further matches
  if explicitly needed).
- Credential values use `SecretString` and are redacted in `Debug`/`Display`/
  serialization; no credential values in errors, events, logs, panic messages,
  findings, reports, API or history.
- Efficiency work is measured, not assumed: protocol-aware connection reuse
  (for example multiple FTP/SSH auth attempts per connection within server
  limits, HTTP keep-alive/TLS session reuse) is allowed only where it is
  cancel-safe, respects lockout/rate limits and is benchmarked against Hydra.
  No smart guessing heuristics or leaked-data ordering.

### 2. Authorization and execution gates

Follow ADR 0010:

- `mode = "network"` (`ExecutionMode::Network`);
- `[authorization] confirmed = true`;
- non-empty `[network_scope]` with explicit hosts/CIDRs, ports and transports;
- CLI `--authorized` required to execute live adapters;
- `config validate`/dry-run never opens connections;
- engine revalidates scope before every attempt.

### 3. Pacing, budgets and lockout safety

- `[budget] max_concurrency`: default `4`, configurable `1..=64`.
- `[network_scope] min_interval_ms`: default `1000`, configurable
  `0..=60000`; values below `100` are accepted with an explicit warning because
  they are intended for local laboratory/benchmark use only.
- One concurrent attempt per target by default (per-target serialization).
- `max_attempts` is mandatory in network mode; per-attempt and total deadlines
  apply.
- A per-target circuit breaker stops attempts on detected lockout/rate-limit
  signals (`423`/`429`, FTP `421`, protocol-specific lockout messages). No
  retry pattern designed to evade lockouts, no stealth/jitter/proxy rotation.
- Ctrl+C cancels immediately, stops new attempts and closes sockets; payloads
  use bounded shutdown rules from ADR 0005.

### 4. Persistence, display and replay

- Live runs are saved by default, but the stored configuration snapshot is
  redacted: no usernames/passwords, credential files or paths, and no secret
  fields. `--no-save` remains available.
- Findings/reports/history store only redacted result metadata; credential
  values are never persisted.
- By default the CLI output is redacted. An explicit `--show-credentials` flag
  may print a discovered credential to the operator's stdout; that output is
  ephemeral and still never written to history, reports, events or logs.
- Replay of live runs is disabled in the MVP (clear error), because credentials
  are not persisted. Laboratory replay is unchanged.
- The local dashboard/API remains loopback-only and read-only; it never
  executes audits or returns deleted/redacted secrets.

### 5. Crate boundary and dependencies

- Create `ophydra-net` as a workspace member containing the live network runtime
  and statically registered built-in adapters. `ophydra-core` remains pure
  domain/policy, `ophydra-engine` orchestration, and `ophydra-cli` composes the
  registry.
- `ophydra-net` is the eighth publishable crate. The first crates.io
  publication requires a temporary token configured in the maintainer's
  sensitive-data process, registered in `DATOS_SENSIBLES.md` (location/type
  only, never the value) and revoked/deleted after the first publication.
  Trusted Publishing resumes for subsequent releases.
- TLS uses `rustls` per ADR 0011. SSH uses a pure-Rust client crate (evaluating
  `russh` or an equivalent reviewed crate), not FFI/libssh2, subject to
  `cargo deny`, MSRV 1.89 and dependency review. No dynamic plugins or
  out-of-process loading (ADR 0012 Stages 2–3 stay closed).

### 6. Protocol waves

- **Wave 1:** `http` (Basic and Form GET/POST over HTTP/HTTPS) and `ssh`.
- **Wave 2:** `ftp`, `smb`, `rdp`, and database protocols. `ftp` was delivered
  in v0.11.0 as a control-only plaintext `USER`/`PASS` adapter (strict options,
  bounded reply parsing, `421` rate-limit classification, no data channel/file
  transfer); `smb`, `rdp` and database protocols remain future.
- Each adapter gets its own review, contract v2 live metadata, response
  classification table, conformance suite coverage, local-lab integration
  tests, cancellation/timeout tests and release notes before activation.

### 7. Laboratory and Hydra comparison

- Add a repository `lab/` with our own Docker Compose definitions using
  standard service images and synthetic credentials with known answers.
- The lab binds services to `127.0.0.1` or an isolated Compose network; it
  never uses public targets or real credentials. CI uses deterministic
  loopback mocks; Compose is for local/manual verification.
- A Hydra comparison runs the official `vanhauser/hydra` container (or an
  installed Hydra binary) as a separate process in the same lab. Hydra is
  AGPL-3.0 and Legba's lab is GPL-3.0: do **not** copy their code, configs or
  fixtures into Ophydra. We write our own Compose files/scripts and only use
  standard images and the external Hydra binary for side-by-side benchmarks.
- Benchmark at the same target, credentials, concurrency and pacing; record
  total time, attempts/second, memory usage and accuracy/false positives/
  false negatives. Because Ophydra enforces safety pacing by default, report
  both default settings and explicit local-lab settings (`min_interval_ms`
  lowered with warning). Benchmarks are manual/local, not a CI dependency on
  Docker or Hydra.

### 8. Implementation order

1. **6A — Decide/record:** ADR 0010/0011/0014 accepted, threat model and docs
   updated (delivered).
2. **6B — Local lab:** Compose lab for HTTP/SSH, synthetic credentials and
   optional Hydra client (delivered under `lab/`).
3. **6C — Network runtime** (delivered in v0.7.0): `ophydra-net` (`publish =
   false`, unlinked from CLI) with scope-checked resolution and cancel-safe TCP
   connect, `ExecutionMode::Network`, authorization/scope config gates, engine
   mode/scope validation, per-endpoint pacing and `rate_limited` circuit
   breaker.
4. **6D — First adapters** (delivered in v0.8.0): `rustls` TLS, HTTP
   (Basic/Form GET/POST) and SSH (password + host-key verification), local
   loopback tests and classification review; single-credential
   `--user`/`--password-file` runtime input.
5. **6E — Credential engine and CLI** (delivered in v0.9.0): lazy streaming
   credential sources (`--user`/`--user-file` + `--password-file`/
   `--password-stdin` or `--pair-file` with colon/CSV/TSV), independent
   per-target cursors, global `max_attempts` cap, bounded deduplication,
   stop-on-first-success/`--continue-after-found`, redacted output/history and
   ephemeral `--show-credentials`.
6. **6F - Hardening and benchmark** (local harness delivered in v0.10.0):
   `credential_pairs` fuzz target, `cargo deny`, threat-model review and
   `lab/scripts/benchmark.py` manual Ophydra-vs-Hydra harness. External Docker
   Compose validation and Hydra benchmark runs are tracked in repository
   issues because the maintainer environment has no Docker/Hydra.

## Consequences

- The project is no longer strictly "simulation-only" as a design goal;
  simulation remains the default and live mode is opt-in under the explicit
  gates in 6C/6D/6E. Phase 6F adds local hardening/fuzzing and the manual
  benchmark harness; external Docker/Hydra validation and further adapters
  remain pending/tracked in issues.
- Live mode is opt-in at runtime and requires explicit authorization, scope and
  credentials; it cannot be triggered by the local API or by default.
- Credential handling, pacing, persistence and benchmark practices are fixed
  before code lands, reducing ad-hoc security decisions later.
- Comparing with Hydra is possible on owned/local services without copying
  AGPL/GPL code.
- The maintainer still owns legal authorization for every target; the
  confirmation flag is a safety acknowledgement, not a legal guarantee.
