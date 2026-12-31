# Changelog

All notable changes to Ophydra are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.11.0] - 2026-12-31

Phase 7 wave-2 FTP adapter: control-only plaintext `USER`/`PASS` authentication
checks with strict options, bounded reply parsing, rate-limit classification
and a synthetic loopback lab service.

### Added

- **Built-in `ftp` adapter (`ophydra-net`):** `FtpAdapter` with strict
  `{ host, port }` options, contract v2 live metadata (`TransportKind::Tcp`,
  password auth), required runtime credential, scope-checked `connect_tcp`,
  30 s connect / 10 s IO timeouts and cancel-safe socket drop. Performs only
  the control-channel `220` greeting, `USER`/`PASS` exchange and never opens a
  data connection or transfers files.
- **FTP response classification and safety:** bounded multiline reply parser
  (16 KiB total, 64 lines, 16 KiB buffer), `230` accepted, `430`/`530`
  rejected, `421` rate-limited/lockout (opens the per-endpoint breaker),
  `4xx` unavailable, `5xx`/malformed/unexpected protocol errors, plus
  credential username/password control-character and 1024-byte validation
  before connecting. Errors include status codes only, never credentials or
  server text.
- **Static CLI registration and config:** `ftp` registered in `ophydra-cli`
  alongside `http`/`ssh`/`simulator`; `examples/network-ftp-lab.toml` and
  `crates/ophydra-cli/tests/fixtures/network_ftp.toml`; CLI config-validate and
  missing-credential tests for the new adapter.
- **Synthetic FTP lab service:** `lab/ftp/server.py` + Dockerfile (control-only
  Python service, two synthetic users, no data channel, no credential logging),
  Compose wiring on `127.0.0.1:2121:2121` with read-only/cap-drop/no-new-privs;
  `lab/scripts/smoke.py` checks the FTP banner; `lab/scripts/benchmark.py`
  supports `--mode ftp` for Ophydra and Hydra (Compose `ftp` host/internal
  port 2121 or host Hydra binary) plus `--ftp-port`.
- **Tests:** loopback FTP control-server tests for accepted/rejected USER and
  PASS, multiline greeting, `421` banner/PASS rate-limit mapping, malformed
  reply protocol error and control-character injection rejected before connect;
  unit tests for options, argument validation and reply parsing. The lab FTP
  server and benchmark `--mode ftp` were also verified locally outside Docker
  against the compiled CLI (`lab/ftp/server.py` on 127.0.0.1:2121).

### Changed

- Workspace version and workspace path dependency versions bumped to `0.11.0`.
- README, architecture, threat model, roadmap (new Phase 7), SECURITY,
  CONTRIBUTING, ADR 0010/0014 implementation notes, adapters guide, releasing
  notes, lab README and CLI help now document the wave-2 FTP adapter and its
  plaintext/control-only scope.
- FTP Docker Compose/live/Hydra validation remains external validation tracked
  in repository issues (no Docker/Hydra in the maintainer environment).

## [0.10.0] - 2026-12-31

Phase 6F — hardening, credential-parser fuzzing and manual local-lab benchmark
harness. Docker Compose/Hydra execution remains external validation tracked in
repository issues because the maintainer environment has no Docker.

### Added

- **Core credential parser API/fuzzing:** `CredentialPairFormat`,
  `CredentialFormatError`, `parse_credential_pair` and value-only
  `validate_credential_username`/`validate_credential_password` in
  `ophydra-core::credentials` (colon and quoted CSV/TSV pair parsing; static
  errors never echo values). CLI streaming parser now uses these functions.
- **New fuzz target:** `fuzz/fuzz_targets/credential_pairs.rs` (added to
  `fuzz/Cargo.toml`, CI fuzz loop and `fuzz/README.md`) asserts pair parsing
  and username/password validation never panic and accepted values are
  non-empty/control-free.
- **Manual lab benchmark harness:** `lab/scripts/benchmark.py` runs a built
  `ophydra` binary against the loopback HTTP Basic/Form or SSH lab services
  and optionally invokes Hydra (host binary or official Compose profile) with
  the same synthetic fixtures. It reports JSON durations, Ophydra attempt
  counts/rates and best-effort Hydra timing/attempts; it checks loopback-only
  targets, never starts containers and never prints credential values. Docs,
  help text and external-testing issues cover its use.
- **Local hardening review:** threat model updated with Phase 6F review
  results, explicit external-validation gaps (Docker Compose smoke, streaming
  live end-to-end and Hydra benchmark) and issue-tracked manual steps; added
  local loopback verification of the benchmark script's HTTP Basic/Form paths
  outside Docker.

### Changed

- Workspace version and workspace path dependency versions bumped to `0.10.0`.
- Updated README, CONTRIBUTING, SECURITY, architecture, roadmap, threat model,
  ADR 0014, lab README, fuzz README and CLI/core tests for Phase 6F.
- Docker Compose smoke/live-streaming/Hydra validation is tracked in
  repository issues for maintainers/testers with Docker; no CI job depends on
  Docker or Hydra.

## [0.9.0] - 2026-12-31

Phase 6E — lazy streaming credential engine and CLI for opt-in live HTTP/SSH
checks, with bounded deduplication, stop-on-first-success and ephemeral
credential display.

### Added

- **Credential streaming traits:** `CredentialSource`, `CredentialCursor` and
  `CredentialSourceError` in `ophydra-core::credentials` provide independent
  lazy per-target cursors; `Engine::run_with_credentials` accepts a source and
  returns `RunOutcome { result, discovered }` with redacted,
  non-serializable `DiscoveredCredential` matches (never persisted in history,
  events, reports or logs). Validation rejects empty/failing sources.
- **Scheduler multi-credential support:** each target advances its own cursor
  only when ready; definitive `failed` advances to the next credential,
  accepted credentials stop the target by default (`continue_after_found`
  continues), non-definitional errors stop that target, `rate_limited` still
  opens the per-endpoint circuit breaker, and the global `max_attempts` budget
  caps total expanded attempts across targets (unfinished targets report
  `skipped`/`budget_exhausted`). Intermediate attempts emit `attempt_finished`
  events; final findings remain in target order.
- **CLI credential inputs (`run`, network mode only):**
  - `--user <USER>` or `--user-file <PATH>` combined with multi-line
    `--password-file <PATH>` or single-password `--password-stdin` (stdin
    requires `--user`);
  - `--pair-file <PATH>` with `--pair-format colon|csv|tsv` (colon splits at
    the first `:`; CSV/TSV support quoted fields and `""` escapes);
  - `--deduplicate` with a bounded 4096-entry cache per list/cursor;
  - `--continue-after-found` to keep trying after an accepted credential;
  - `--show-credentials` to print accepted matches to the current stdout only
    (JSON adds the ephemeral `discovered_credentials` array; never saved).
- **Streaming file parsing:** UTF-8 files normalize one leading BOM and
  CRLF/CR/LF line endings, skip blank lines and lines whose first non-space
  character is `#`, reject lines over 4096 bytes and control characters in
  credentials, and include only path/line/format in errors (never values).
  Cartesian products reopen the password file lazily per user and are never
  materialized.
- **Tests:** core trait/redaction tests, CLI credential parser unit tests
  (BOM/CRLF, comments/blanks, size/UTF-8/control errors, colon/CSV/TSV,
  bounded dedup, empty sources, redacted `Debug`), engine multi-credential
  tests (first-success stop, exhaustion, `continue-after-found`, error stop,
  global attempt budget, empty-source validation, event redaction) and CLI
  loopback HTTP tests (streaming password/pair files, stdin, ephemeral
  `--show-credentials`, history/export redaction and invalid flag
  combinations).

### Changed

- Workspace version and workspace path dependency versions bumped to `0.9.0`.
- `AuditResult` JSON contract adds optional `discovered_credentials` only for
  explicit `--show-credentials` output; stored runs keep the required
  `AuditResult` fields and schema tests allow this optional CLI-only field.
- CLI help now describes simulation-by-default/opt-in live mode and the new
  credential flags and input formats.
- Updated README, architecture, roadmap, threat model, SECURITY, CONTRIBUTING,
  `docs/json-output.md` and ADRs 0010/0011/0014 for Phase 6E.

## [0.8.0] - 2026-12-31

Phase 6D — opt-in live HTTP/SSH adapters, `rustls` TLS verification and
single-credential CLI execution.

### Added

- **`ophydra-net` TLS runtime:** `connect_tls` uses `rustls` 0.23 with the
  `ring` provider, pinned `webpki-roots` plus optional per-target `ca_file`
  (PEM), verification always enabled, no insecure verifier; added
  `NetworkRuntimeError` variants for invalid transport, invalid CA and TLS
  failures.
- **`ophydra-net` HTTP adapter (`http`):** strict `HttpOptions` supporting
  Basic and Form GET/POST, HTTP or HTTPS (`tls = true`, optional `ca_file`),
  configurable path/field names and failure/success markers; safe HTTP/1.1
  client with 16 KiB header / 64 KiB body limits, Content-Length/chunked/EOF
  body handling, credential URL-encoding/Base64, and classification:
  `200..399` accepted/`401/403` rejected for Basic; marker-based form
  classification; `423/429` → `rate_limited`; `5xx` → `unavailable`;
  malformed/ambiguous responses → `protocol`.
- **`ophydra-net` SSH adapter (`ssh`):** password authentication using pure
  Rust `russh` 0.67; requires host-key verification via `known_hosts_file`
  and/or `server_fingerprint` (`SHA256:...`), rejects mismatch/malformed
  fingerprints, uses scope-checked TCP connect and reports `rate_limited`/
  `protocol`/`timeout`/`unavailable` errors without credentials.
- **Core credential plumbing:** `Credential` type in
  `ophydra-core::credentials` (redacted `Debug`/`Display`, non-serializable);
  `CheckRequest.credential: Option<Credential>`;
  `ExecutionContext.network_scope`; `ProtocolAdapter::requires_credential`
  default method; `Engine::run_with_credential` and
  `EngineError::CredentialRequired`.
- **CLI:** `run --user <USER> --password-file <PATH>` loads a single explicit
  credential for network mode (password via file, never argv; rejects
  mismatch/empty/multi-line in 6D, with streaming multi-credential sources
  coming in 6E); `ophydra` statically registers `http` and `ssh` alongside
  `simulator`; network runs still require `--authorized`, scope and adapter
  compatibility.
- **Lab/docs:** `examples/network-http-lab.toml`, lab README Ophydra usage,
  and updated architecture/roadmap/README/SECURITY/threat model/ADRs.
- **Tests:** loopback HTTP Basic/Form classification and marker/length tests,
  local TLS server with CA/verification-failure tests, local `russh` SSH
  server password/host-key tests, core credential redaction tests, CLI
  network-mode validation/gate/credential tests (including no password leak).

### Changed

- Workspace version and workspace path dependency versions bumped to `0.8.0`.
- `ophydra-cli` now depends on `ophydra-net`; `ophydra-net` is publishable as
  the eighth crate and added to the `publish-crates.yml` dependency order. Its
  first crates.io publication requires a temporary maintainer token
  (registered/deleted per ADR 0014), after which Trusted Publishing applies.
- `ophydra-net` adds `rustls`, `tokio-rustls`, `webpki-roots`, `russh`,
  `async-trait` and `serde` dependencies (PEM CA parsing uses
  `rustls-pki-types`, avoiding the unmaintained `rustls-pemfile`); `deny.toml`
  allows the reviewed `CDLA-Permissive-2.0` license for `webpki-roots`.
- Updated `docs/architecture.md`, `docs/roadmap.md`, `docs/threat-model.md`,
  `SECURITY.md`, `CONTRIBUTING.md`, `README.md`, `docs/decisions/0010`,
  `0011`, `0014` and `lab/README.md`.

## [0.7.0] - 2026-12-31

Phase 6 foundation: accepted live-mode decisions, local HTTP/SSH test lab and
network runtime/config/scope/pacing/circuit-breaker foundation. Released CLI
binaries remain simulation-only: `ophydra-net` is not linked into the CLI and
no live adapter, TLS code or credential engine is implemented yet.

### Added

- **Phase 6B local test lab (`lab/`):** loopback-only Docker Compose services
  with synthetic fixtures for HTTP Basic, HTTP Form (GET/POST) and SSH
  (`python:3.12-alpine`, `alpine:3.20`), `lab/scripts/smoke.py` and an optional
  `hydra` Compose profile using the official `vanhauser/hydra:latest` image for
  manual comparison. No live Ophydra adapter code, no real credentials and no
  AGPL/GPL code copies; `lab/**` added to `security-guard` sensitive paths and
  documented in README, architecture, roadmap, SECURITY, CONTRIBUTING and
  `lab/README.md`.
- **Phase 6C network runtime foundation:**
  - New `ophydra-net` workspace crate (`publish = false`, not linked into CLI)
    with scope-checked resolution (`resolve_and_authorize`) and cancel-safe TCP
    connect (`connect_tcp`) with overall timeout and sanitized adapter-error
    mapping; loopback tests only.
  - `ExecutionMode::Network` (`mode = "network"`); strict top-level
    `[authorization]` (`confirmed`, optional non-secret `reference`) and
    `[network_scope]` (grants validated; `min_interval_ms` default 1000, range
    `0..=60000`) configuration.
  - `ScopePolicy` network gates: confirmed authorization, non-empty network
    scope, `max_concurrency <= 64`, network target authorization and inherited
    `AuthorizedPlan` mode/scope; lab configs reject network sections.
  - `ProtocolAdapter::network_target(options)` (default `None`) lets live
    adapters declare validated endpoints; `NetworkTarget` type in
    `ophydra-core::scope`.
  - Engine rejects lab/network adapter capability mismatches, missing endpoints
    and out-of-scope endpoints during validation; revalidates scope before each
    attempt; scheduler serializes per endpoint, enforces `min_interval_ms`,
    and opens a per-endpoint circuit breaker on `ErrorCategory::RateLimited`
    (new `rate_limited` category mapped to `skipped`).
  - CLI `run --authorized` required for network mode; `config validate` checks
    mode/endpoint compatibility without networking; `min_interval_ms < 100`
    warns on stderr; network/live run replay is rejected.
  - Tests: core config/policy/scope network tests, engine network mode/scope/
    pacing/breaker tests with paused time, loopback `ophydra-net` runtime
    tests, CLI mode-mismatch and `--authorized` parsing tests; schemas updated
    for `rate_limited` and new validation issue codes.

### Changed

- **Phase 6 live-mode decisions accepted:**
  - ADR 0010: live authorization/scope gate — `mode = "network"` requires
    `[authorization] confirmed = true`, non-empty `[network_scope]` and CLI
    `--authorized`; engine revalidates scope per attempt; static adapters only.
  - ADR 0011: `rustls` TLS design in `ophydra-net`, verification always on,
    pinned `webpki-roots`, optional per-target `ca_file`, no insecure verifier;
    pure-Rust SSH evaluated under dependency review.
  - ADR 0014: credential, pacing and laboratory policy — user-supplied
    streaming credentials (single/local files/pair file, password via
    file/stdin not argv by default, no bundled lists/downloads/`nsr`), pacing
    (`max_concurrency` default 4 range 1–64, `min_interval_ms` default 1000
    range 0–60000 with warning below 100, per-target serialization, mandatory
    `max_attempts`, lockout circuit breaker), redacted live history/no live
    replay, new `ophydra-net` eighth crate (first publish via temporary token),
    wave 1 HTTP Basic/Form + SSH, wave 2 FTP/SMB/RDP/DBs, own `lab/` Compose
    with optional official Hydra container and no AGPL/GPL code copies.
  - Updated threat model, `SECURITY.md`, `CONTRIBUTING.md`, `docs/adapters.md`,
    architecture, README, roadmap, schemas and ADR implementation notes.
- Workspace version and workspace path dependency versions bumped to `0.7.0`.

## [0.6.1] - 2026-12-31

Local read-only API usability release (no new write endpoints, dependencies or
security-boundary changes).

### Added

- **`/api/runs` filters and pagination:** optional `status` (`created`,
  `validating`, `running`, `completed`, `cancelled`, `timed_out`, `failed`)
  and `source` (`demo`, `run`, `replay`) filters combine with logical AND;
  optional `offset` (non-negative integer) extends `limit` (1–200, default
  20). The response is now
  `{"runs":[...],"total":N,"limit":L,"offset":O,"has_more":bool}` while the
  `runs` array remains the same `RunSummary` shape. Unknown, duplicate and
  malformed query parameters return structured `400` errors
  (`invalid_query`, `invalid_limit`, `invalid_offset`, `invalid_status`,
  `invalid_source`).
- **`GET /api/version`** returns `{"name":"ophydra","version":"0.6.1",
  "api_version":1}`.
- **`GET /api/capabilities`** reports the API version, `read_only` and
  `loopback_only` flags, endpoint list, report formats, allowed run filter
  values and pagination bounds.
- **`ophydra-store`:** `RunStore::count_runs_filtered` and
  `RunStore::list_runs_filtered` for parameterized status/source filters and
  offset pagination; `count_runs` and `list_runs` delegate to them.
- **Tests:** store filtering/pagination coverage, HTTP tests for filters,
  pagination metadata, invalid/duplicate/unknown query parameters,
  `/api/version`, `/api/capabilities` and concurrent requests, plus expanded
  real-socket end-to-end checks.

### Changed

- Workspace version and workspace path dependency versions bumped to `0.6.1`.
- Documentation updated: `docs/json-output.md` local API contract,
  `docs/threat-model.md` query validation, `docs/architecture.md`, ADR 0013
  implementation notes, README and roadmap.

## [0.6.0] - 2026-12-30

Phase 5A — local operational tooling (read-only, loopback-only; no remote
access, write endpoints, TLS, authentication, live adapters or network/TLS
auditing).

### Added

- **`ophydra serve [--bind ADDR]`** (`crates/ophydra-cli/src/commands/serve.rs`,
  ADR 0013): loopback-only, read-only local HTTP/1.1 server using `axum` 0.8
  (`http1`, `json`, `query`, `tokio` features) with graceful Ctrl+C shutdown.
  Default bind `127.0.0.1:7878`; non-loopback bind addresses are rejected with
  exit code `2` before opening the database or socket.
- **Read-only endpoints:** server-rendered HTML dashboard `/` (latest 50 runs,
  inline CSS only, no JavaScript or external resources, all dynamic values
  escaped), `/api/health`, `/api/runs?limit=N` (default 20, range 1–200,
  unknown query parameters rejected), `/api/runs/{run_id}` (`StoredRun` JSON),
  `/api/runs/{run_id}/report/{json|csv|html}` and Prometheus text `/metrics`
  (`ophydra_build_info`, `ophydra_history_schema_version`,
  `ophydra_history_runs_total`, `ophydra_history_runs{status=...}`).
- **Security controls:** strict `Host` header allowlist (`localhost`,
  `127.0.0.1`, `[::1]` with matching port) against DNS rebinding; no CORS;
  structured JSON error bodies (`{"error":{"code","message"}}`); security
  headers on every response (`Content-Security-Policy: default-src 'none';
  style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'`,
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, `Cache-Control: no-store`).
- **`RunStore::count_by_status`** in `ophydra-store` backing the metrics
  endpoint.
- **Tests:** router-level HTTP tests (endpoints, structured errors, report
  formats, Host validation, security headers, dashboard escaping/metrics) and
  `crates/ophydra-cli/tests/serve.rs`, an end-to-end smoke test against the
  built binary over a real loopback socket; CLI test for non-loopback bind
  rejection.
- **Documentation:** ADR 0013 (local read-only operational API), threat-model
  section for local HTTP (DNS rebinding, CORS, XSS/CSP, loopback enforcement,
  read-only surface), local API section in `docs/json-output.md`, README,
  architecture and roadmap updates.

### Changed

- Workspace version and workspace path dependency versions bumped to `0.6.0`.
- `ophydra-cli` adds `axum` (no default features; `http1`, `json`, `query`,
  `tokio`), Tokio `net` feature and dev-dependency `tower` 0.5 (`util`).
  `Cargo.lock` updated with the new HTTP stack (`axum` 0.8.9, Hyper 1.13,
  `http` 1.6, `tower` 0.5.3 and transitive crates).
- `docs/roadmap.md`: Phase 5A delivered; remote lab management, OpenTelemetry
  and containerized test environments remain future work requiring review.

## [0.5.0] - 2026-12-30

Phase 4 — Stage 1: static external adapter support (no dynamic plugins,
network/TLS or out-of-process execution).

### Added

- **Adapter author kit in `ophydra-conformance`**: re-exports the core modules
  (`errors`, `events`, `ids`, `models`, `policy`, `state`, `traits`),
  `async_trait` and `serde`; adds `ADAPTER_INTERFACE_VERSION` and
  `simulated_metadata(...)` to build conformant deterministic in-process
  laboratory metadata.
- **`docs/adapters.md`**: guide for writing external adapter crates covering
  the contract, strict options, outcome/error rules, cancellation/cleanup,
  redaction, the conformance suite, static `AdapterRegistry` registration,
  versioning and the review checklist (live adapters remain gated by ADR 0010).
- **`examples/custom-adapter`** (`ophydra-adapter-example`, `publish = false`,
  workspace member): complete external simulated adapter using only the
  published author kit and `ophydra-engine`; tests prove it passes
  `ophydra-conformance` and runs through `Engine` without any core/engine
  changes. Not linked into the default `ophydra` CLI and not published.
- ADR 0012 updated: Stage 1 accepted and implemented; Stages 2–3 (manifest
  discovery, out-of-process plugins, signing, optional WASM) remain Proposed
  and inactive.

### Changed

- Workspace version and workspace path dependency versions bumped to `0.5.0`.
- `docs/adapters.md` added to the `security-guard` sensitive paths and
  documented in SECURITY/CONTRIBUTING; README, architecture and roadmap
  updated.
- `ophydra-conformance` dependencies now include `serde` and `async-trait`
  (previously dev-only) for the public re-exports.

## [0.4.2] - 2026-12-30

### Fixed

- **Apache-2.0 license text is now included in every crate package**: a copy
  of the root `LICENSE` was added to each crate directory
  (`crates/*/LICENSE`), and CI verifies the copies match the root license. The
  0.4.1 tarballs declared `license = "Apache-2.0"` metadata and shipped the
  README, but Cargo did not include the workspace-root `LICENSE`; 0.4.2 fixes
  that for all seven crates.
- `publish-crates.yml` now retries crates.io rate-limited publishes (up to 15
  attempts with 60 s waits) and treats `already exists/uploaded` as success, so
  a rerun can finish a partially rate-limited publication safely.

### Changed

- Workspace version and workspace path dependency versions bumped to `0.4.2`.
- `docs/releasing.md` notes the per-crate `LICENSE` copies and CI check.

## [0.4.1] - 2026-12-30

Release engineering: native Linux packages, crates.io Trusted Publishing
workflow and macOS runtime smoke workflow.

### Added

- **Linux packages**: the release workflow now builds `.deb` and `.rpm`
  packages for `amd64`/`arm64` from the static musl binaries using `nfpm`
  (`packaging/nfpm.yaml`), installs the binary in `/usr/bin/ophydra` and ships
  `LICENSE`, `README.md` and `CHANGELOG.md` under `/usr/share/doc/ophydra/`.
  Packages are checksummed into `SHA256SUMS`, attached to the GitHub Release
  and smoke-tested by installing and running them inside Ubuntu 22.04 and
  Fedora containers.
- **`.github/workflows/publish-crates.yml`**: manual, tag-based crates.io
  publication using Trusted Publishing (GitHub OIDC via
  `rust-lang/crates-io-auth-action`, no stored tokens), publishing crates in
  dependency order (`ophydra-core`, `ophydra-lab`, `ophydra-engine`,
  `ophydra-conformance`, `ophydra-report`, `ophydra-store`, `ophydra-cli`) and
  waiting for each crate to become visible. It is never triggered by a tag
  push; the maintainer must configure Trusted Publishers on crates.io first.
- **`.github/workflows/macos-smoke.yml`**: runs after a release is published
  (or manually for a tag) on a macOS runner, downloads the macOS archives and
  executes the native binary (`version`, `demo --no-save`,
  `--format json run examples/lab.toml --no-save`); on Apple Silicon with
  Rosetta available it also runs the x86_64 binary, otherwise it verifies both
  Mach-O binaries with `file`.
- `docs/releasing.md`: release guide covering version bumps, tags, release
  assets, Linux packages, crates.io Trusted Publishing setup, macOS smoke
  verification and sensitive-data rules.
- `packaging/**` and `docs/releasing.md` added to the `security-guard`
  sensitive paths and documented in `SECURITY.md`/`CONTRIBUTING.md`.
- Crate manifests carry `readme = "../../README.md"` and workspace path
  dependencies now include matching versions so `cargo publish`/`cargo package`
  produce complete crates.

### Changed

- Workspace version bumped to `0.4.1`.
- Release workflow's `publish` job now waits for the `packages` job and uploads
  `.deb`/`.rpm` archives alongside the portable archives and `SHA256SUMS`.
- Docs updated: README distribution section, architecture, roadmap, SECURITY,
  CONTRIBUTING, ADR 0008.

## [0.4.0] - 2026-12-30

Phase 2 implementation in laboratory mode: adapter contract v2 metadata and the
inert default-deny network scope model. No live adapter, network/TLS code,
dynamic plugin loading or credential handling is added.

### Added

- **Adapter contract v2 (ADR 0009, now Accepted):**
  - `AdapterMetadata` gains `interface_version` and expanded
    `AdapterCapabilities`: `transport` (`in_process`, `tcp`, `tls`, `udp`,
    `other`), `authentication` (`synthetic`, `password`, `public_key`, `token`,
    `challenge_response`, `certificate`), `config_schema_version`,
    `determinism` (`deterministic`, `timing_dependent`, `non_deterministic`),
    `risk` (`account_lockout_possible`, `rate_limit_sensitive`,
    `destructive_actions`) and `check_modes` (`synthetic_handshake`,
    `connection_reachability`, `credential_validation`).
  - `SUPPORTED_ADAPTER_INTERFACE_VERSION = 2`; the engine rejects adapters
    declaring version `0` or greater than the supported maximum with
    `EngineError::UnsupportedInterfaceVersion` before policy/scheduling.
  - The simulator declares interface version 2, `in_process` transport,
    `synthetic` authentication, config schema version 1, deterministic
    behaviour, zero risk flags and `synthetic_handshake` check mode.
  - `ophydra-conformance` adds checks for `interface_version`,
    `config_schema_version`, non-empty authentication/check modes,
    simulated/transport/network consistency and determinism metadata.
- **Inert network scope model (ADR 0010 design groundwork):**
  - `ophydra-core::scope`: validated `HostPattern` (exact DNS, constrained
    `*.suffix` wildcards, IP literal, CIDR), `IpCidr`, `PortRange`,
    `NetworkTransport`, `NetworkGrant` and default-deny `NetworkScope` with
    `authorize(host, port, transport)` and optional `min_interval_ms`.
  - `ScopePolicy` attaches a deny-all `NetworkScope` by default via
    `with_network_scope`/`network_scope`. No network code consumes these types;
    the ADR 0010 live gate remains closed.
- Tests: scope parsing/authorization/serialization tests, engine interface
  version rejection, conformance metadata-v2 suite tests (132 tests total).
- ADR 0009 marked Accepted with implementation notes; ADR 0010 updated with
  the inert data-model note.

### Changed

- Workspace version bumped to `0.4.0`.
- Documentation updated: README, architecture, JSON contract unaffected,
  threat model and roadmap.

## [0.3.0] - 2026-12-30

Phase 3 — Persistence and reporting (simulation-only), plus design proposals
for Phases 2 and 4. No live adapters, network code, TLS or dynamic plugin
loading are activated.

### Added

- **`ophydra-store`**: versioned SQLite history using numbered migrations
  tracked with `PRAGMA user_version`; opening a database created by a newer
  schema fails closed (`UnsupportedSchema`). Stores complete `AuditResult`
  documents, run metadata (`recorded_at`, `source`, `replayed_from`) and the
  validated TOML configuration snapshot needed to replay a run. Uses bundled
  SQLite (`rusqlite` `bundled`), foreign keys, a busy timeout and automatic
  parent-directory creation. Stores synthetic lab data only.
- **`ophydra-report`**: JSON, CSV and self-contained HTML report renderers.
  HTML escapes every dynamic value and embeds a restrictive CSP
  (`default-src 'none'; style-src 'unsafe-inline'`) with no scripts or external
  resources. CSV quotes fields and prefixes formula-leading values (`=`, `+`,
  `-`, `@`, tab, CR) to mitigate CSV formula injection.
- **CLI persistence commands**:
  - `run` and `demo` save runs to the history database by default; `--db
    <PATH>` / `OPHYDRA_DB` override the default platform data directory
    (`%LOCALAPPDATA%\ophydra\ophydra.db`, `~/Library/Application
    Support/ophydra/ophydra.db`, `$XDG_DATA_HOME/ophydra/ophydra.db` or
    `~/.local/share/ophydra/ophydra.db`). `--no-save` opts out.
  - `ophydra history list [--limit N]` and `ophydra history show <RUN_ID>`
    (human or JSON).
  - `ophydra replay <RUN_ID>` re-validates the stored configuration snapshot
    and re-executes it, storing a new run with `source = replay` and
    `replayed_from`.
  - `ophydra export <RUN_ID> --report json|csv|html [--output PATH]`.
- JSON Schemas `docs/schema/history-list.schema.json` and
  `docs/schema/stored-run.schema.json` with contract tests against live CLI
  output.
- Core: `AuditResult`, `AuditFinding` and `ResultSummary` now implement
  `Deserialize`; `AuditRunId` implements `FromStr`.
- **Phase 2 design proposals** (docs only, status Proposed, not implemented):
  - ADR 0009: adapter contract v2 and capability metadata.
  - ADR 0010: live adapter security and authorization review gate (including
    scope policy v2 design).
  - ADR 0011: TLS abstraction design (rustls, deferred until a reviewed
    adapter requires it).
- **Phase 4 design proposal** (docs only, not active):
  - ADR 0012: extensibility and plugin security model (staged: statically
    linked vetted crates, out-of-process capability-scoped plugins, optional
    WASM for deterministic logic; no dynamic library loading).

### Changed

- Workspace version bumped to `0.3.0`; new crates `ophydra-store` and
  `ophydra-report`; dependency added: `rusqlite` 0.44 with bundled SQLite
  (`libsqlite3-sys` 0.41).
- Declared MSRV raised from Rust 1.85 to **1.89** because the patched bundled
  SQLite required to clear the `cargo-deny` advisory (CVE-2026-119375) needs
  Rust 1.89; the `msrv` CI job now tests 1.89.0. Canonical toolchain remains
  1.100.1.
- Documentation updated: README, architecture, JSON output contract, threat
  model, roadmap, SECURITY, CONTRIBUTING and PR template.

## [0.2.1] - 2026-12-30

Release engineering: downloadable, verifiable binaries published from tags.

### Added

- `.github/workflows/release.yml`: on `v*` tag push (and manual dispatch for a
  build-only dry run) builds, packages, attests and publishes prebuilt
  binaries for Linux x86_64/aarch64 (static musl) and macOS x86_64/aarch64
  (all cross-built on Ubuntu 22.04 with `cargo-zigbuild`), plus Windows
  x86_64 (MSVC). Archives
  contain the binary, LICENSE, README and CHANGELOG. A `publish` job (tags
  only) aggregates `SHA256SUMS`, verifies them with `sha256sum -c` and
  uploads the archives plus checksums to the GitHub Release.
- Build provenance attestations for every archive via
  `actions/attest-build-provenance` (verifiable with
  `gh attestation verify <archive> --repo manustik/ophydra`).
- `smoke-linux` job: asserts the Linux x86_64 binary is statically linked and
  executes `version`, `demo` and `run examples/lab.toml` inside Ubuntu 22.04,
  Ubuntu 24.04, Debian 12, Fedora, Kali Rolling and Alpine containers.
- `scripts/package_release.py`: cross-platform archive/checksum packager used
  by the release workflow.
- `scripts/**` added to the sensitive paths guarded by `security-guard` and
  documented in `SECURITY.md`/`CONTRIBUTING.md`.
- ADR 0008 records the release distribution decision (static musl per
  architecture, attestations, container smoke tests, no registry publishing).

### Changed

- Workspace version bumped to `0.2.1`.
- Documentation: README distribution section, architecture release packaging
  notes, roadmap updated (binary distribution delivered; crates.io
  publication remains pending maintainer approval).

## [0.2.0] - 2026-12-30

Hardening release: execution of validated configurations, adapter conformance
suite, fuzzing, benchmarks, machine-readable schemas and stronger CI.

### Added

- `ophydra run <FILE>`: validates and executes a TOML laboratory configuration
  through the engine. Exit codes: `0` run completed (even with failed or
  inconclusive findings), `1` invalid configuration, `2` operational or engine
  error. Shares validation, Ctrl+C handling and result rendering with
  `config validate` and `demo`.
- `ophydra-conformance` crate: reusable `ProtocolAdapter` conformance suite
  checking metadata, simulation-only capabilities, strict configuration
  rejection with `configuration` category, bounded execution, panic isolation,
  deterministic responses, redaction of forbidden substrings and optional
  pending behaviour for simulated hung services. The built-in simulator passes
  the suite in CI.
- `fuzz/` cargo-fuzz targets (`parse_config`, `sanitize_text`, `identifiers`)
  with a CI job that builds and smoke-runs them on nightly.
- Criterion benchmarks in `crates/ophydra-core/benches/core_benches.rs` for
  redaction, policy authorization, finding classification and the state
  machine, run in CI.
- JSON Schema files under `docs/schema/` for `AuditResult`,
  `ValidationReport`, `BuildInfo` and `AuditEvent`, plus CLI contract tests
  that compare live output against them.
- CLI subcommands `completions <SHELL>` (bash, zsh, fish, PowerShell, elvish)
  and `man`.
- CI jobs `msrv` (Rust 1.85.0), `fuzz`, `bench` and informational `coverage`
  (`cargo-llvm-cov`), alongside the existing quality, cargo-deny, dependency
  review and security guard jobs.
- Workspace `missing_docs = "warn"` lint; the documentation gate keeps
  `RUSTDOCFLAGS="-D warnings"`.

### Changed

- Dependencies updated by Dependabot: `jiff` 1.1.1 and `toml` 1.2.3; added
  `clap_complete`, `clap_mangen` and dev-dependency `criterion`.
- `security-guard` now also treats `fuzz/**` and `docs/schema/**` as sensitive
  paths.
- Documentation updated for `run`, conformance, fuzzing, benchmarks, schemas
  and the expanded CI (ADR 0007 added).

## [0.1.0] - 2026-12-30

Milestone 1: Core + Simulation Lab (simulation-only, no network access).

### Added

- Rust workspace with `ophydra-core`, `ophydra-lab`, `ophydra-engine` and
  `ophydra-cli`; pinned Rust `1.100.1` toolchain and `Cargo.lock`.
- `ophydra-core`: typed identifiers and domain models, explicit execution
  state machine, `CheckOutcome`/`ErrorCategory` taxonomy, default-deny
  `ScopePolicy` with `AuthorizedPlan`, strict TOML configuration compilation,
  centralized redaction (`SecretString`, `sanitize_text`, `sanitize_metadata`),
  structured `AuditEvent`s and the static `ProtocolAdapter` contract.
- `ophydra-lab`: deterministic in-process simulator covering `accepted`,
  `rejected`, `unavailable`, `timeout`, `protocol_error`,
  `inconsistent_response` and `invalid_config`; synthetic fixtures only.
- `ophydra-engine`: static `AdapterRegistry`, bounded `JoinSet` scheduler,
  per-attempt timeout, total run deadline, `RunControl` cancellation, panic
  isolation, deterministic findings and structured events.
- `ophydra-cli`: `ophydra --help`, `version`, `config validate <FILE>` and
  `demo`; human and stable JSON output; logs and audit events only on stderr;
  documented exit codes.
- Tests: unit, property-based (proptest), engine concurrency/cancellation/
  deadline/panic tests with paused Tokio time, simulator tests and CLI
  end-to-end tests (83 tests).
- Documentation: README, CONTRIBUTING, SECURITY, vision, architecture, threat
  model, roadmap, JSON output contract, THC Hydra v9.9 reference analysis and
  ADRs 0001–0006.
- Governance: Apache-2.0 license, Contributor Covenant 2.1, issue forms and PR
  template, CODEOWNERS, Dependabot (Cargo and GitHub Actions), OpenSSF
  Scorecard, dependency review, base-branch `security-guard` workflow, and
  protected `main` and `v*` tags through repository rulesets.
- CI: formatting, Clippy (`-D warnings`), tests, build and rustdoc (`-D
  warnings`) on Ubuntu and Windows, plus `cargo-deny` (advisories, licenses,
  bans, sources).

### Security

- Milestone 1 is simulation-only: no network access, TLS, database,
  credential lists or real authentication attempts.
- Policy authorization is enforced by the engine, not only by the CLI; errors
  are never classified as `passed` or `failed`.
- Bounded concurrency, per-attempt timeouts, total deadline, future-drop
  cancellation and panic isolation for adapter code.
- Repository hardening: read-only default workflow permissions, SHA-pinned
  third-party actions, no repository secrets in CI, secret scanning with push
  protection, Dependabot alerts and security updates, and private vulnerability
  reporting.

[Unreleased]: https://github.com/manustik/ophydra/compare/v0.8.0...HEAD
[0.8.0]: https://github.com/manustik/ophydra/releases/tag/v0.8.0
[0.7.0]: https://github.com/manustik/ophydra/releases/tag/v0.7.0
[0.6.1]: https://github.com/manustik/ophydra/releases/tag/v0.6.1
[0.6.0]: https://github.com/manustik/ophydra/releases/tag/v0.6.0
[0.5.0]: https://github.com/manustik/ophydra/releases/tag/v0.5.0
[0.4.2]: https://github.com/manustik/ophydra/releases/tag/v0.4.2
[0.4.1]: https://github.com/manustik/ophydra/releases/tag/v0.4.1
[0.4.0]: https://github.com/manustik/ophydra/releases/tag/v0.4.0
[0.3.0]: https://github.com/manustik/ophydra/releases/tag/v0.3.0
[0.2.1]: https://github.com/manustik/ophydra/releases/tag/v0.2.1
[0.2.0]: https://github.com/manustik/ophydra/releases/tag/v0.2.0
[0.1.0]: https://github.com/manustik/ophydra/releases/tag/v0.1.0
