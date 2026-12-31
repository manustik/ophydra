# Roadmap

The roadmap follows the project brief. Items are directions, not commitments;
architectural decisions are reassessed after each phase.

## Phase 1 — Foundation (milestone 1, delivered)

- Rust workspace with pinned toolchain and strict lints.
- `ophydra-core`: domain models, state machine, error/outcome taxonomy,
  default-deny policy, strict configuration, redaction, adapter contract.
- `ophydra-engine`: bounded scheduler, deadlines, cancellation, panic
  isolation, structured events.
- `ophydra-lab`: deterministic in-process simulator with seven scenarios.
- `ophydra-cli`: `version`, `config validate`, `demo`; human and JSON output.
- Unit, integration, property-based and CLI tests; CI with fmt, clippy, tests,
  build and `cargo-deny`.
- Documentation, ADRs and Hydra reference analysis.

Explicitly **not** in Phase 1: live protocols, dictionaries/credential lists,
external targets, persistence, API, dashboard, plugin loading.

## Hardening — v0.2.0 (delivered)

- `ophydra run <FILE>`: execute validated laboratory configurations through
  the engine.
- `ophydra-conformance`: reusable adapter conformance suite (also run against
  the built-in simulator in CI).
- Fuzzing (`fuzz/`: `parse_config`, `sanitize_text`, `identifiers`),
  Criterion benchmarks for core hot paths, MSRV CI job (Rust 1.85.0),
  informational coverage job and `missing_docs` lint.
- JSON Schemas (`docs/schema/`) with contract tests, plus CLI shell
  completions and man page generation.

## Distribution — v0.2.1 (delivered)

- Tag-driven release workflow with downloadable binaries for Linux
  x86_64/aarch64 (static musl), Windows x86_64 (MSVC) and macOS x86_64/aarch64.
- `SHA256SUMS`, GitHub build provenance attestations and container smoke tests
  (Ubuntu 22.04/24.04, Debian 12, Fedora, Kali Rolling, Alpine) for the Linux
  x86_64 static binary.
- `.deb`/`.rpm` packages (amd64/arm64) generated from the same static binaries
  with `nfpm`, smoke-tested in Ubuntu/Fedora containers and published with
  `SHA256SUMS` (v0.4.1).
- Manual tag-based crates.io Trusted Publishing workflow
  (`publish-crates.yml`, no stored tokens) and macOS runtime smoke workflow
  (`macos-smoke.yml`) added in v0.4.1; crates.io publication still requires
  maintainer Trusted Publisher configuration and explicit workflow dispatch.
- Homebrew tap and binary signing/notarization remain future work requiring
  maintainer approval and certificates/secrets.

## Phase 2 - Protocol architecture

- ~~Establish protocol conformance test suites.~~ Delivered in v0.2.0 as
  `ophydra-conformance`; maintain and version it with the contract.
- ~~Define protocol capability metadata (loopback/lab-only first).~~
  Delivered in v0.4.0: ADR 0009 accepted and implemented (adapter contract v2
  metadata, engine interface-version check, conformance metadata checks).
- ~~Adapter contract v2 (metadata, interface versioning, determinism/risk
  metadata).~~ Delivered in v0.4.0.
- **Inert network scope data model** delivered in v0.4.0
  (`ophydra-core::scope`: `HostPattern`, `IpCidr`, `PortRange`,
  `NetworkTransport`, `NetworkGrant`, default-deny `NetworkScope` attached to
  `ScopePolicy`); no network code consumes it.
- ~~Define/complete the security and authorization review process that any
  live adapter must pass before implementation.~~ Delivered in the Phase 6
  decision package (2026-12-31): ADR 0010 accepted (design; implementation
  pending).
- ~~Design a TLS abstraction only when a concrete reviewed adapter requires
  it.~~ Delivered in the Phase 6 decision package: ADR 0011 accepted (`rustls`
  design; implementation pending).
- Publishing follow-ups: reviewed crates.io Trusted Publishing process and
  optional native packages (`.deb`, `.rpm`) built from the same static binary
  (no registry tokens in CI without approval).

**Status after Phase 6 decision package (2026-12-31):**

- ADR 0009: **Accepted and implemented** (metadata/versioning/conformance
  only).
- **ADR 0010: Accepted; Phases 6C–6F and Phase 7 FTP implemented** — network
  mode gates/scope enforcement, wave-1 HTTP/SSH and wave-2 control-only FTP
  adapters, and streaming runtime credentials registered in the CLI.
- **ADR 0011: Accepted and implemented in Phase 6D** — `rustls` TLS in
  `ophydra-net` with verified roots and optional `ca_file`.
- **ADR 0014: Accepted; Phases 6C/6D/6E/6F and Phase 7 FTP implemented** — lazy
  multi-credential streaming (user/password files, stdin password, colon/CSV/
  TSV pair files, bounded deduplication), stop-on-first-success/continue,
  `max_attempts` cap, pacing/rate-limit breaker, ephemeral
  `--show-credentials`, credential-parser fuzzing and the wave-2 control-only
  `ftp` adapter (plaintext, authorized/lab only).
- ADR 0012 Stages 2-3: Proposed; no dynamic plugin loading active.

## Phase 3 — Persistence and reporting (v0.3.0, delivered)

- Versioned SQLite persistence (`ophydra-store`) with `PRAGMA user_version`
  migrations, fail-closed handling of future schemas and corrupt rows.
- Historical audit results (`history list`, `history show`) with replayable
  configuration snapshots.
- JSON, CSV and self-contained HTML reports (`ophydra-report`, `export`), with
  HTML escaping/CSP and CSV formula-injection mitigation.
- Reproducible test sessions: `replay <RUN_ID>` re-validates and re-executes
  the stored configuration, linking the new run via `replayed_from`.
- No raw credential storage: only synthetic simulation data and validated
  non-secret configuration are persisted.

Remaining follow-ups for this phase (not blocking): optional retention/pruning
policy, report branding/templates, and larger-history indexing after real
usage feedback.

## Phase 4 — Extensibility

- Adapter registration for external crates (static, vetted) — **Stage 1
  delivered in v0.5.0**: `ophydra-conformance` adapter author kit
  (re-exports + `simulated_metadata`), `docs/adapters.md`, and
  `examples/custom-adapter` registered through `AdapterRegistry` and tested in
  workspace CI; not linked into the default CLI.
- Versioned interfaces — contract v2 metadata/interface versioning delivered in
  v0.4.0 (ADR 0009).
- Out-of-process capability-scoped plugins, manifest discovery, signing,
  optional WASM and compatibility tests — ADR 0012 Stages 2–3 remain
  **Proposed / gate closed**; require explicit maintainer approval, a
  signature/manifest ADR and threat-model update before activation.
- Contributor documentation for external adapters — delivered in v0.5.0
  (`docs/adapters.md`).

## Phase 5 — Operational tooling

- **Phase 5A delivered in v0.6.0 (ADR 0013), extended in v0.6.1:** local,
  loopback-only and read-only operational tooling:
  - `ophydra serve [--bind ADDR]` (default `127.0.0.1:7878`; non-loopback
    binds rejected with exit code `2`).
  - Server-rendered HTML dashboard (`/`) with inline CSS only, no JavaScript or
    external resources and escaped values.
  - Read-only JSON API: `/api/health`, `/api/version`, `/api/capabilities`,
    `/api/runs` (filters `status`/`source` and `limit`/`offset` pagination),
    `/api/runs/{id}`, `/api/runs/{id}/report/{json|csv|html}` with structured
    error bodies.
  - Prometheus text metrics (`/metrics`): build info, history schema version,
    total runs and runs by status.
  - Host-header allowlist against DNS rebinding, security headers/CSP, no CORS.
    No write endpoints, no audit execution over HTTP, no TLS or authentication.
- Future increments (not scheduled, require separate ADR/review):
  - Remote laboratory management / non-loopback API (authentication, TLS,
    multi-user isolation).
  - OpenTelemetry integration and additional metrics.
  - Containerized test environments.

## Phase 6 - Live auditing (6C/6D/6E/6F delivered; external lab validation tracked in issues)

Decision package accepted on 2026-12-31 (ADR 0010/0011/0014); v0.8.0 added
opt-in live HTTP/SSH mode, v0.9.0 added lazy streaming multi-credential input
and v0.10.0 adds hardening/fuzzing and the manual lab benchmark harness:

- **Authorization and scope:** `mode = "network"` requires
  `[authorization] confirmed = true`, a non-empty `[network_scope]` (hosts/CIDRs,
  ports, transports) and CLI `--authorized`; engine revalidates scope before
  every attempt.
- **Credentials:** user-supplied single credentials, local username/password
  files or pair files (colon/CSV/TSV), password via file/stdin (not argv by
  default), lazy streaming product with bounded line/dedup memory, optional
  bounded deduplication, stop on first success by default
  (`--continue-after-found` opts out), global `max_attempts` cap and ephemeral
  `--show-credentials`. No bundled lists/downloads or `nsr`-style transforms.
- **Pacing and safety:** `max_concurrency` default 4 (`1..=64`),
  `min_interval_ms` default 1000 (`0..=60000`, warning below 100), one attempt
  per target by default, mandatory `max_attempts`, per-target lockout/rate-limit
  circuit breaker, immediate cancellation; no stealth/evasion/proxies.
- **TLS/runtime:** new static `ophydra-net` crate (eighth publishable crate;
  first publication with temporary token registered/deleted),
  `rustls` with verification always on and optional `ca_file`, pure-Rust SSH, no
  dynamic plugins. `ophydra-core`/`engine` stay free of TLS/network deps.
- **Persistence/API:** live runs save redacted snapshots/findings only, no
  credential/path storage; live replay disabled in MVP; `--show-credentials`
  explicit ephemeral output; local API remains read-only/no execution.
- **Protocol waves:** wave 1 `http` (Basic/Form GET/POST over HTTP/HTTPS) and
  `ssh`; wave 2 `ftp` (control-only plaintext USER/PASS delivered in v0.11.0),
  with `smb`, `rdp` and database protocols remaining future reviewed work.
- **Laboratory:** own `lab/` Docker Compose with standard images, synthetic
  credentials, loopback/isolated network and optional official
  `vanhauser/hydra` container for manual benchmarks; no AGPL/GPL code copied;
  CI uses loopback mocks only.

Implementation order:

1. **6A — Decisions/documentation** (delivered: ADR 0010/0011/0014, threat
   model, docs).
2. **6B — Local lab** (delivered): `lab/` Compose services for HTTP Basic/Form
   (GET/POST) and SSH with synthetic credentials, loopback ports, smoke script
   and optional Hydra client profile.
3. **6C — Network runtime** (delivered in v0.7.0): `ophydra-net` scope-checked
   resolver + cancel-safe TCP connector, `ExecutionMode::Network`, config
   `[authorization]`/`[network_scope]` gates, engine mode/scope validation and
   per-endpoint pacing + `rate_limited` circuit breaker. TLS/adapters/credentials
   remain 6D–6E.
4. **6D - Wave 1 adapters** (delivered in v0.8.0): `rustls` TLS integration in
   `ophydra-net`, `http` (Basic/Form GET/POST HTTP/HTTPS) and `ssh` (pure-Rust
   `russh`, required host-key verification), static registration in CLI,
   single-credential `--user`/`--password-file` input, loopback tests.
   Multi-credential streaming completed in 6E.
5. **6E — Credential engine and CLI** (delivered in v0.9.0): lazy streaming
   credential sources in CLI + independent per-target cursors in the engine,
   global `max_attempts` cap, bounded deduplication, stop-on-first-success /
   `--continue-after-found`, ephemeral `--show-credentials`, redacted
   history/reports/events and loopback/unit/engine tests.
6. **6F - Hardening and benchmark** (delivered as local harness in v0.10.0):
   `credential_pairs` fuzz target, core pair-parser extraction, `cargo deny`,
   local credential/loopback/threat-model review and `lab/scripts/benchmark.py`
   for manual Ophydra-vs-Hydra runs. External Docker Compose smoke, streaming
   live end-to-end and Hydra benchmark execution require Docker/Hydra and are
   tracked in repository issues (not falsely claimed as locally run).

## Phase 7 - Wave 2 protocol adapters (FTP delivered; SMB/RDP/DBs future)

- **FTP adapter (delivered in v0.11.0):** built-in `ftp` in `ophydra-net`
  (strict `{ host, port }` options, plaintext control-channel `USER`/`PASS`
  only, no data channel/file transfer, bounded multiline reply parsing,
  `230`/`430`/`530`/`421`/`4xx`/`5xx` classification, credential
  control-character rejection and scope/pacing/breaker integration), static CLI
  registration, loopback tests and a synthetic control-only `lab/ftp` Compose
  service; `lab/scripts/smoke.py` and `lab/scripts/benchmark.py` support FTP.
  Docker/Hydra live validation remains tracked in repository issues.
- **Future wave 2:** `smb`, `rdp` and database protocols each require their
  own adapter review under ADR 0010/0014, threat-model update, classification
  tests, lab service and loopback tests before activation.

Each phase requires ADRs for decisions with long-term impact and a threat
model update before widening the security boundary.
