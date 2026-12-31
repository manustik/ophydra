# Architecture

This document describes the architecture actually implemented for milestone 1
(Core + Simulation Lab). Cross-cutting decisions are recorded in
`decisions/0001..0006`.

## Overview

```
CLI (ophydra-cli)
  │  parses arguments, loads TOML, formats human/JSON output
  ▼
Engine (ophydra-engine)
  │  validates plan + policy + adapter config
  │  schedules bounded attempts, deadlines, cancellation
  ▼
Policy & Scope (ophydra-core::policy)
  │  default-deny allowlist, ExecutionBudget, AuthorizedPlan
  ▼
Protocol Adapter contract (ophydra-core::traits)
  │  metadata, validate_config, check
  ▼
Simulated laboratory adapter (ophydra-lab)
     deterministic, in-process, no network
```

Supporting core modules provide typed identifiers, models, the execution state
machine, structured events, redaction and strict configuration compilation.

## Crates

### `ophydra-core`

Pure domain layer. Dependencies: `serde`, `serde_json`, `thiserror`,
`async-trait`, `uuid`, `jiff`. No Tokio, no filesystem, no network.

| Module | Responsibility |
|---|---|
| `ids` | `AuditRunId` (UUID), validated `TargetId`, `AdapterId`. |
| `models` | `AuditPlan`, `TargetDescriptor`, `TargetLabel`, `AdapterOptions`, `CheckOutcome`, `AuditFinding`, `ResultSummary`, `AuditResult`, `ExecutionBudget`, `ExecutionMode`, `AdapterMetadata`, `AdapterCapabilities`, `ExecutionContext`. |
| `errors` | `ErrorCategory` and sanitized `AdapterError`. |
| `state` | `ExecutionStatus`, `InvalidTransition`, `StateTracker`. |
| `policy` | `ScopePolicy`, `AuthorizedPlan`, `PolicyViolation`; default-deny allowlist + network-mode authorization/scope gates, carried into `AuthorizedPlan`. |
| `scope` | Policy-v2 network scope model: validated `HostPattern` (exact DNS, constrained `*.suffix`, IP, CIDR), `IpCidr`, `PortRange`, `NetworkTransport`, `NetworkGrant`, `NetworkTarget`, default-deny `NetworkScope::authorize`/`authorize_target` and validated `min_interval_ms`. Consumed by policy, engine and `ophydra-net`. |
| `credentials` | `Credential` (redacted `Debug`/`Display`, non-serializable runtime username/password pair), lazy `CredentialSource`/`CredentialCursor` traits, `CredentialSourceError` (messages never contain credential values), pure `CredentialPairFormat`/`parse_credential_pair` and value-only username/password validators. |
| `config` | Strict TOML-shaped `AuditConfig` schema (`[authorization]`, `[network_scope]`), `ConfigIssue`, `compile()`. |
| `redaction` | `SecretString`, `is_sensitive_key`, `sanitize_text`, `sanitize_metadata`. |
| `events` | `AuditEvent`, `EventKind`, `Component`, `EventSink`, `CollectingSink`, `NullEventSink`. |
| `traits` | `ProtocolAdapter`, `CheckRequest`, `CheckResponse`, `CheckObservation`. |

### `ophydra-lab`

Deterministic simulated authentication laboratory. Implements
`ProtocolAdapter` as `SimulatedAuthAdapter` with id `simulator`. The adapter
never opens sockets; its metadata declares `simulated = true` and
`network_access = false`.

Per-target options (`SimulatorOptions`, strict):

| Option | Type | Meaning |
|---|---|---|
| `scenario` | string | One of the seven scenarios below. |
| `latency_ms` | integer, default `0`, max `60000` | Simulated service delay before answering. |

Scenarios and classification:

| Scenario | Adapter response | Finding outcome / error |
|---|---|---|
| `accepted` | `Outcome(passed)` | `passed` |
| `rejected` | `Outcome(failed)` | `failed` |
| `unavailable` | `Error(unavailable)` | `inconclusive` / `unavailable` |
| `timeout` | never completes on its own | engine attempt timeout: `inconclusive` / `timeout` |
| `protocol_error` | `Error(protocol)` | `inconclusive` / `protocol` |
| `inconsistent_response` | `Outcome(inconclusive)` | `inconclusive` |
| `invalid_config` | `Error(configuration)` at check time | `skipped` / `configuration` |

`fixtures` provides a synthetic identity; its secret-looking fixture value is
wrapped in `SecretString` and never appears in observations or output.

### `ophydra-engine`

Orchestration over Tokio.

- `AdapterRegistry`: static map `AdapterId -> Arc<dyn ProtocolAdapter>`;
  duplicate registration fails.
- `Engine::run(plan, policy, control, sink)`:
  1. creates a run id and enters `validating` (`validation_started` event);
  2. looks up the adapter, authorizes the plan through `ScopePolicy::authorize`,
     validates runtime credentials when supplied and calls `validate_config`
     for every target;
  3. on failure emits `validation_failed` and returns `EngineError`;
  4. enters `running` (`validation_passed` event);
  5. runs the bounded scheduler (`scheduler.rs`);
  6. enters `completed`, `cancelled` or `timed_out` and emits the matching
     run-level event;
  7. returns `AuditResult` (`run_with_credential` keeps the single-credential
     API; `run_with_credentials` returns `RunOutcome` with ephemeral
     `discovered` matches).
- Scheduler: at most `max_concurrency` tasks live in a `JoinSet`. Each target
  owns an independent lazy `CredentialCursor`; cursors advance only when that
  target is ready for another attempt, and the run-wide `max_attempts` budget
  caps total expanded attempts. Failed definitive attempts advance the cursor;
  accepted credentials stop the target by default (`continue_after_found`
  continues); non-definitional errors stop that target; `rate_limited` opens
  the per-endpoint breaker. Each attempt races adapter `check` against the
  per-attempt timeout and a child cancellation token. The total deadline is
  checked before launches and while waiting. Panics surface as `JoinError` and
  become `inconclusive` / `internal` findings. Final findings are returned in
  target order; intermediate attempts emit `attempt_finished` events as the
  target advances.
- `RunControl`: clonable cancellation handle.

### `ophydra-net` (Phase 6C/6D/7)

Live network runtime and built-in adapters isolated from the core and engine.
It provides:

- scope-checked resolution (`resolve_and_authorize`) and cancel-safe TCP
  (`connect_tcp`) / verified TLS (`connect_tls`) connectors with overall
  timeouts and sanitized `NetworkRuntimeError::to_adapter_error` mapping;
- `rustls` TLS with `ring` provider, pinned `webpki-roots` and optional
  per-target `ca_file` (PEM); verification is always enabled;
- `HttpAdapter` (`http`: Basic + Form GET/POST, HTTP/HTTPS, strict options,
  bounded HTTP/1.1 response parsing, rate-limit/status classification);
- `SshAdapter` (`ssh`: pure-Rust `russh` password auth, required host-key
  verification via `known_hosts_file` and/or `server_fingerprint`, scope-checked
  TCP connect);
- `FtpAdapter` (`ftp`, wave 2: strict `{ host, port }` options; plaintext
  control-channel-only `USER`/`PASS` check; bounded multiline reply parser,
  `230` accepted, `430`/`530` rejected, `421` rate-limited, `4xx` unavailable,
  `5xx`/unexpected protocol errors; credential control-character/length
  rejection; no data-channel commands or file transfer).

All three adapters require a runtime `Credential`, declare `network_access =
true` and are statically registered in `ophydra-cli` alongside the simulator.
The crate is the eighth publishable workspace crate; its first crates.io
publication uses a temporary maintainer token, after which Trusted Publishing
applies (ADR 0014).

### `ophydra-conformance`

Adapter author kit and reusable conformance suite for `ProtocolAdapter`
implementations (ADR 0007, ADR 0009, ADR 0012 Stage 1). Beyond
`ConformanceSuite`, it re-exports the core modules (`errors`, `events`, `ids`,
`models`, `policy`, `state`, `traits`), `async_trait` and `serde`, and provides
`ADAPTER_INTERFACE_VERSION` plus `simulated_metadata(...)` for conformant
in-process laboratory metadata. It depends only on `ophydra-core`, `serde`,
`async-trait`, `serde_json` and Tokio time/rt. `ConformanceSuite` is configured
with valid, pending and invalid option samples plus forbidden substrings and
checks:

- non-empty metadata name, version and description;
- contract v2 metadata (ADR 0009): `interface_version` within
  `1..=SUPPORTED_ADAPTER_INTERFACE_VERSION`, `config_schema_version >= 1`,
  non-empty `authentication` and `check_modes`, simulated/in-process/network
  consistency, `network_access` requiring a non-in-process transport, and
  `determinism == deterministic` whenever the suite requires deterministic
  checks;
- simulation-only capabilities (`simulated = true`, `network_access = false`)
  when `require_simulation_only` is enabled (default);
- valid options pass `validate_config`, complete `check` within the check
  timeout without panicking, do not leak forbidden substrings, and return the
  same response on repeated checks when `require_deterministic` is enabled
  (default);
- pending options pass `validate_config` and keep `check` pending for a probe
  window (used by the simulator's `timeout` scenario);
- invalid options are rejected with `ErrorCategory::Configuration`, a
  non-empty message and no forbidden substring in the error text.

Each check runs in an isolated Tokio task so adapter panics become structured
failures. `ConformanceReport` lists passed expectations and failures; the
built-in simulator passes the suite in CI
(`crates/ophydra-lab/tests/conformance.rs`).

### `ophydra-store`

Versioned SQLite persistence (`rusqlite` with bundled SQLite). `RunStore`
applies numbered migrations tracked through `PRAGMA user_version`; opening a
database created by a newer schema fails closed with `UnsupportedSchema`.
Errors during decoding are reported as `InvalidStoredData`. `StoredRun`
persists the complete `AuditResult`, metadata (`recorded_at`, `source`,
`replayed_from`) and the validated TOML configuration snapshot used for
replay; `RunSummary` backs history listings. Timestamps are stored as
nanoseconds for deterministic newest-first ordering. Only synthetic
simulation data is stored; no real credentials exist in this milestone.

### `ophydra-report`

Deterministic export renderers: JSON (`AuditResult` contract), CSV (one row per
finding with quoting and formula-injection neutralization for values starting
with `=`, `+`, `-`, `@`, tab or CR) and a self-contained HTML report (all
dynamic values escaped, inline CSS only, restrictive CSP
`default-src 'none'; style-src 'unsafe-inline'`, no scripts or external
resources).

### `ophydra-cli`

Binary `ophydra`, built with Clap.

| Command | Behaviour |
|---|---|
| `ophydra --help` | Usage, options, exit codes. |
| `ophydra version` | Human or JSON build information (version, commit, target, profile). |
| `ophydra config validate <FILE>` | Strict TOML parse → schema → semantic compile → policy authorization → simulator option validation. No execution. Exit `0` valid, `1` invalid, `2` operational error. |
| `ophydra run <FILE>` | Same validation as `config validate`, then executes the compiled plan through the engine and prints the `AuditResult`. Saved to the history database by default (`--no-save` opts out). Network mode requires `--authorized` and user-supplied runtime credentials (`--user`/`--user-file` + `--password-file`/`--password-stdin`, or `--pair-file` with `--pair-format colon\|csv\|tsv`), streamed lazily with bounded `--deduplicate`; `--continue-after-found` keeps going after a match and `--show-credentials` prints ephemeral discovered matches to stdout only. Exit `0` when the run completes (even with failed/inconclusive findings), `1` invalid configuration, `2` operational or engine error. |
| `ophydra demo` | Built-in plan with one target per scenario, budget 7 attempts / concurrency 3 / 50 ms attempt timeout / 2500 ms run timeout. Prints human table or `AuditResult` JSON; saved to history by default (`--no-save` opts out). |
| `ophydra history list [--limit N]` | Lists stored runs newest first (human table or `HistoryList` JSON). |
| `ophydra history show <RUN_ID>` | Shows a stored run (metadata plus result table, or `StoredRun` JSON including the configuration snapshot). |
| `ophydra replay <RUN_ID>` | Re-validates the stored configuration snapshot through the same loader, policy and adapter validation, re-executes it and stores the new run with `source = replay` and `replayed_from`. |
| `ophydra export <RUN_ID> --report json\|csv\|html [--output PATH]` | Exports a stored result to stdout or a file. |
| `ophydra serve [--bind ADDR]` | Runs the loopback-only, read-only local HTTP server (default `127.0.0.1:7878`; non-loopback rejected): HTML dashboard `/`, JSON API `/api/health`, `/api/version`, `/api/capabilities`, `/api/runs` (filtered/paginated), `/api/runs/<RUN_ID>`, `/api/runs/<RUN_ID>/report/{json\|csv\|html}` and Prometheus `/metrics`. |
| `ophydra completions <SHELL>` | Prints shell completions for bash, zsh, fish, PowerShell or elvish. |
| `ophydra man` | Prints the generated roff man page. |

`demo`, `run` and `replay` share the CLI runner: it opens the history database
before execution when persistence is requested, installs Ctrl+C handling that
cancels the engine's `RunControl`, saves the `StoredRun`, logs structured
audit events at `debug` level, and renders the result (human table or JSON).
The history path resolves from `--db <PATH>`, then `OPHYDRA_DB`, then the
platform data directory (`%LOCALAPPDATA%\ophydra\ophydra.db`,
`~/Library/Application Support/ophydra/ophydra.db`,
`$XDG_DATA_HOME/ophydra/ophydra.db` or
`~/.local/share/ophydra/ophydra.db`). JSON Schemas for the outputs live in
`docs/schema/` and are checked by contract tests.

### Local operational API (v0.6.0, extended in v0.6.1; ADR 0013)

`ophydra serve` is implemented as a private module in `ophydra-cli`
(`commands/serve.rs`) using `axum` 0.8 (HTTP/1, JSON, query and Tokio features
only) over the existing history store and report renderers. It opens the
database once at startup to validate/migrate it and per request for reads.
Non-loopback bind addresses are rejected before opening anything. The router
has only read-only GET routes, a strict `Host` check (`localhost`,
`127.0.0.1`, `[::1]` with matching port), no CORS and no write/execution
endpoints. Responses carry `Content-Security-Policy`, `X-Content-Type-Options`,
`X-Frame-Options`, `Referrer-Policy` and `Cache-Control` headers. The dashboard
and HTML reports are self-contained with inline CSS, no scripts or external
resources and escaped dynamic values. `/api/runs` supports validated `status`
and `source` filters plus `limit`/`offset` pagination with `total` and
`has_more` metadata (backed by `RunStore::count_runs_filtered` and
`list_runs_filtered`); `/api/version` and `/api/capabilities` describe the API
and its read-only features. `/metrics` renders Prometheus text from
`RunStore::count_runs`, `count_by_status` and `schema_version`. Ctrl+C performs
a graceful shutdown. The API is documented in `docs/json-output.md` and the
security analysis in `docs/threat-model.md`.

### Persistence and replay model

SQLite schema version 1 (`runs` table): `run_id` primary key, `recorded_at_ns`
integer timestamp, `adapter`, `status`, `source` (`demo`, `run`, `replay`),
`replayed_from` foreign key to `runs(run_id)`, `config_toml` and
`result_json`. Migrations run in a transaction; future schema versions fail
closed. Replay never trusts the stored snapshot blindly: it is parsed,
schema-checked, semantically compiled, authorized by the policy it contains
and validated against the registered adapter before execution. Reports are
rendered from the stored `AuditResult` without re-executing anything.

### Phase 2, Phase 4 and Phase 6 status

- **ADR 0009 (adapter contract v2/capability metadata): accepted and
  implemented in v0.4.0.** `AdapterMetadata` carries `interface_version` and
  `AdapterCapabilities` carries transport, authentication, config schema
  version, determinism, risk and check modes. The engine rejects interface
  versions outside `1..=SUPPORTED_ADAPTER_INTERFACE_VERSION` with
  `UnsupportedInterfaceVersion` before policy evaluation/scheduling, and the
  conformance suite enforces the metadata invariants. Lifecycle hooks remain
  unchanged (stateless `validate_config` + one `check` per attempt).
- **Policy v2 network scope:** `ophydra-core::scope` implements validated
  host/port/transport grants, `NetworkTarget`, default-deny authorization and
  `min_interval_ms`; consumed by policy, engine and `ophydra-net`.
- **ADR 0012 Stage 1 (static external adapters): accepted and implemented in
  v0.5.0.** `docs/adapters.md` documents the author workflow; the published
  `ophydra-conformance` crate is the author kit; `examples/custom-adapter` is a
  non-published workspace example proving an external crate can implement the
  contract, pass conformance and register statically through
  `ophydra_engine::AdapterRegistry` without changing core or engine. The default
  `ophydra` CLI links the simulator plus the built-in reviewed `http`/`ssh`/
  `ftp` adapters from `ophydra-net`.
- **ADR 0013 (local operational API): accepted and implemented in v0.6.0,
  extended in v0.6.1.** Loopback-only, read-only HTTP dashboard/API/metrics in
  `ophydra-cli`; no remote access, TLS, write endpoints or audit execution over
  HTTP.
- **ADR 0010/0011/0014 (Phase 6 live mode): accepted; Phases 6C–6F and the
  Phase 7 wave-2 `ftp` adapter implemented.** TLS, HTTP/SSH/FTP adapters,
  static CLI registration, lazy streaming credential sources, bounded
  deduplication, ephemeral `--show-credentials`, hardening/fuzzing and the
  manual benchmark harness are present. `smb`, `rdp` and database adapters
  remain future reviewed work; external Docker/Hydra validation is tracked in
  repository issues.
- **Still Proposed, not implemented or active:** ADR 0012 Stages 2–3
  (manifest-based plugin discovery, signing, out-of-process plugins, optional
  WASM; dynamic library loading rejected).

#### Phase 6 live architecture (6C–6F delivered; Phase 7 FTP wave 2)

- **Execution gates (6C delivered):** `ExecutionMode::Network` (`mode =
  "network"`) is in `ophydra-core`; configuration supports top-level
  `[authorization]` (`confirmed = true`, optional non-secret `reference`) and
  `[network_scope]` (default `min_interval_ms = 1000`, grants validated,
  range `0..=60000`). Compilation/`ScopePolicy` require confirmed
  authorization, a non-empty scope and `max_concurrency <= 64`; laboratory
  configs reject network sections. CLI `run --authorized` is required for
  network mode; `config validate` stays network-free and reports
  `mode_mismatch` when adapter `network_access` disagrees with the mode. Live
  replay is disabled; `min_interval_ms < 100` triggers a stderr warning.
- **Runtime enforcement (6C delivered):** the new `ophydra-net` crate provides
  scope-checked resolution and cancel-safe TCP connect; `ProtocolAdapter` has a
  default `network_target(options)` method that live adapters use to declare
  their endpoint. The engine rejects network/lab mode mismatches, missing
  endpoints and out-of-scope endpoints during validation, then revalidates the
  scope immediately before every attempt.
- **Pacing and breaker (6C delivered):** scheduler tracks per-endpoint active
  state and `next_allowed` using `min_interval_ms` (one concurrent attempt per
  endpoint), handles global `max_concurrency`, and opens a per-endpoint circuit
  breaker on `ErrorCategory::RateLimited` (mapped to `skipped` plus
  `rate_limited`), finalizing pending attempts for that endpoint without
  launching them. No stealth/evasion/proxies.
- **Static crate `ophydra-net`:** holds the runtime plus built-in `http`/`ssh`/
  `ftp` adapters registered statically in `ophydra-cli`; it is the eighth publishable
  crate (first publication with a temporary maintainer token
  registered/deleted). `ophydra-core` stays free of
  Tokio/network/TLS dependencies and `ophydra-engine` keeps orchestration,
  deadlines, cancellation and panic isolation. No dynamic plugins.
- **Credentials (6D/6E delivered):** `Credential` in core with redacted
  `Debug`/`Display`, non-serializable; `CheckRequest.credential` plus
  `ExecutionContext.network_scope`; `Engine::run_with_credential` and
  `requires_credential` validation. `CredentialSource`/`CredentialCursor` let
  the scheduler open an independent lazy cursor per target. CLI `run` accepts
  `--user`/`--user-file` with `--password-file`/`--password-stdin` (single
  stdin password), or `--pair-file` with `--pair-format colon|csv|tsv`.
  Credential files are UTF-8, normalize one leading BOM and CRLF/CR/LF line
  endings, skip blank/comment (`#`) lines, reject control characters and
  lines over 4096 bytes, and optionally `--deduplicate` with a bounded cache
  (4096 entries per list; after the cap new values are emitted without being
  remembered). The Cartesian product is never materialized: each target reads
  users and reopens the password file lazily per user. Stop-on-first-success
  is the default; `--continue-after-found` keeps trying and `--show-credentials`
  exposes accepted matches only in the current output (JSON
  `discovered_credentials`), never in events/history/reports/logs. Only a
  definitive `failed` advances the cursor; errors stop that target and
  `rate_limited` opens the per-endpoint breaker. `max_attempts` caps total
  attempts across targets. No bundled lists/downloads/`nsr` transforms; live
  replay is disabled.
- **TLS/SSH (6D delivered):** `rustls` with verification always enabled,
  pinned `webpki-roots`, optional per-target `ca_file`, no insecure verifier;
  pure-Rust `russh` SSH password auth with required host-key verification
  (`known_hosts_file` and/or `server_fingerprint`), no FFI/unsafe in Ophydra.
- **Protocol waves:** wave 1 `http` (Basic/Form GET/POST HTTP/HTTPS) and `ssh`
  delivered in `ophydra-net` with loopback tests; wave 2 `ftp` delivered in
  v0.11.0 as a control-only plaintext `USER`/`PASS` adapter with strict
  metadata, classification tests, loopback tests and a synthetic lab service
  (no data channel or file transfer; FTP credentials are sent in clear and the
  adapter is only for authorized legacy targets/local lab). `smb`, `rdp` and
  database protocols remain future (each requires its own review, live
  metadata, classification tests, conformance and loopback/lab tests).
- **Lab (Phase 6B/7 delivered):** repository `lab/` Compose uses standard images
  (`python:3.12-alpine`, `alpine:3.20`) and synthetic credentials on loopback
  host ports (`127.0.0.1:8080` HTTP Basic/Form GET/POST, `127.0.0.1:2222` SSH,
  `127.0.0.1:2121` control-only FTP); optional official `vanhauser/hydra`
  container profile for manual benchmarks;
  smoke script in `lab/scripts/smoke.py`; no Hydra (AGPL-3.0) or Legba
  (GPL-3.0) code/config copied; CI uses loopback mocks only and does not require
  Docker.

Global options: `--format human|json` and `--log-level
error|warn|info|debug|trace` (logs to stderr only). At `debug` and above, audit
events are logged as JSON lines through the tracing sink.

## Configuration model

`examples/lab.toml` is the canonical example. The schema rejects unknown
fields at every level (`#[serde(deny_unknown_fields)]`):

```toml
version = 1
adapter = "simulator"

[policy]
mode = "laboratory"
allowed_targets = ["lab-accepted"]

[budget]
max_attempts = 7
max_concurrency = 3
attempt_timeout_ms = 50
run_timeout_ms = 2500

[[targets]]
id = "lab-accepted"
label = "Synthetic service"
[targets.options]
scenario = "accepted"
```

Compilation order: TOML syntax → typed schema → semantic checks (version,
non-empty unique targets, labels, budget invariants) → policy authorization
(default-deny allowlist and attempt budget) → adapter registration and
per-target options (plus mode compatibility and network endpoint scope checks
for network mode). The same loader backs `config validate` and `run`;
`ophydra run examples/lab.toml` executes exactly the validated plan and
policy through the engine.

Network mode adds top-level sections to the same strict schema:

```toml
[policy]
mode = "network"
allowed_targets = ["lab-http"]

[authorization]
confirmed = true
reference = "ENG-123" # optional, non-secret

[network_scope]
min_interval_ms = 1000 # default 1000, range 0..=60000

[[network_scope.grants]]
host = "127.0.0.1"
ports = ["8080"]
transports = ["tcp"]
```

Target `host`/`port` values remain adapter options validated by the adapter;
live adapters expose them through `ProtocolAdapter::network_target` for engine
scope enforcement.

## Error vs outcome model

An error is never an authentication answer. `AdapterError.category` maps to
findings through one table (`AuditFinding::from_adapter_response`); see
`docs/decisions/0004-adapter-contract.md`. Timeouts and run-deadline
interruptions produced by the engine use the same categories:
`inconclusive`/`timeout` for interrupted attempts, `skipped`/`timeout` for
never-started targets, `skipped`/`cancelled` on cancellation.

## Secret handling

- `SecretString` redacts `Debug`, `Display` and `Serialize`.
- `AdapterError` sanitizes messages at construction.
- Event metadata is sanitized again when attached.
- `sanitize_text` replaces control characters, masks URL userinfo and
  sensitive `key=value` / `key: value` assignments, and truncates to 512
  characters.
- Credentials are runtime-only (`Credential` and lazy cursors in
  `ophydra-core::credentials`, redacted `Debug`/`Display`) and never serialized
  into configuration snapshots, history, events or reports. CLI `--user`/
  `--user-file`/`--password-file`/`--password-stdin`/`--pair-file` inputs are
  read lazily with bounded line/dedup buffers; file paths and contents are not
  stored in snapshots. `--show-credentials` writes accepted matches only to the
  current stdout output (JSON adds an ephemeral top-level
  `discovered_credentials` array); history, exports and events never contain
  them.

## Testing layout

- Unit tests inline in core, engine and lab modules.
- Fuzz targets (`fuzz/`, nightly only): `parse_config`, `sanitize_text`,
  `identifiers` and `credential_pairs` (colon/CSV/TSV pair parsing and
  username/password validation invariants).
- Property-based tests: `crates/ophydra-core/tests/properties.rs`.
- Engine integration tests with synthetic adapters and paused Tokio time:
  `crates/ophydra-engine/tests/engine.rs` (including network mode scope
  validation, per-endpoint serialization/pacing, rate-limit circuit breaker,
  lazy multi-credential stop/exhaustion/continue-after-found/error-stop and
  global attempt-budget expansion tests).
- CLI credential tests: unit tests in `crates/ophydra-cli/src/credentials.rs`
  cover BOM/CRLF/CR normalization, comments/blanks, size/UTF-8/control limits,
  pair formats, bounded deduplication and redacted errors; loopback HTTP CLI
  tests cover streaming password files, pair files, stdin, ephemeral
  `--show-credentials`, history/export redaction and invalid flag combinations.
- Network runtime/adapter tests: `crates/ophydra-net/tests/runtime.rs` cover
  loopback authorization, TCP connect, denied/unsupported transports and error
  mapping; `crates/ophydra-net/tests/adapters.rs` runs loopback HTTP Basic/Form
  mock servers, an in-process verified-TLS HTTP server (rcgen test CA), an
  in-process `russh` SSH server for password/host-key classification and an
  in-process FTP control server for accepted/rejected/rate-limited/malformed
  reply tests and credential-injection rejection.
- Simulator tests: `crates/ophydra-lab/tests/simulator.rs`.
- Local live-mode lab (Phase 6B/7): `lab/` contains loopback-only Compose
  services for HTTP Basic/Form, SSH and control-only FTP with synthetic
  fixtures, an optional Hydra container profile and `lab/scripts/smoke.py`
  (checks HTTP, SSH banner and FTP banner); it is manual/local and not
  required by CI. Phase 6F adds `lab/scripts/benchmark.py` for manual
  Ophydra-vs-Hydra runs with synthetic fixtures; Docker/Hydra execution cannot
  run in the maintainer environment and is tracked in repository issues.
- Adapter conformance suite: `ophydra-conformance` with its own contract
  tests using synthetic good/bad adapters, plus the simulator conformance
  test in `crates/ophydra-lab/tests/conformance.rs`.
- CLI end-to-end tests driving the built binary and fixtures:
  `crates/ophydra-cli/tests/cli.rs` (including `run`, history, replay,
  export, `serve` bind validation, completions and man). Tests isolate
  persistence with a per-process `OPHYDRA_DB` path or an explicit `--db`
  temporary database.
- Local API tests: router-level unit tests in
  `crates/ophydra-cli/src/commands/serve.rs` cover endpoints, filters and
  pagination, capabilities, concurrent requests, errors, headers, Host
  validation, dashboard escaping and metrics; `crates/ophydra-cli/tests/serve.rs`
  runs the built binary on a real loopback socket and checks health, version,
  capabilities, filtered listing, dashboard, reports, metrics, Host rejection
  and 404 responses end to end.
- External adapter example: `examples/custom-adapter` (`publish = false`) is a
  workspace member whose tests run `ophydra-conformance` and execute the
  external simulated adapter through `ophydra-engine::Engine` using only the
  public author kit (no core/engine changes). It is not linked into the default
  CLI binary.
- Persistence tests: `crates/ophydra-store/tests/store.rs` cover round trips,
  newest-first listing, filtered counting/listing, offset pagination,
  duplicate ids, parent-directory creation, future
  schema rejection and corrupt-row handling.
- Report tests: `crates/ophydra-report/tests/report.rs` cover JSON round trips,
  CSV quoting/formula neutralization and HTML escaping/CSP.
- JSON schema contract tests: `crates/ophydra-cli/tests/schema.rs` compare
  live CLI output with `docs/schema/*.schema.json`.
- Fuzzing: `fuzz/` contains cargo-fuzz targets (`parse_config`,
  `sanitize_text`, `identifiers`); CI builds and smoke-runs them on nightly.
- Benchmarks: `crates/ophydra-core/benches/core_benches.rs` (Criterion) covers
  redaction, policy authorization, finding classification and state
  transitions; CI runs them.
- MSRV: `rust-version = "1.89"` is tested in the `msrv` CI job with Rust
  1.89.0; the canonical toolchain for formatting, Clippy and docs is 1.100.1.
  The MSRV was raised from 1.85 in v0.3.0 because the patched bundled SQLite
  (`rusqlite` 0.44 / `libsqlite3-sys` 0.41) required by `cargo-deny` advisories
  needs Rust 1.89.
- Coverage: `cargo llvm-cov --workspace --locked --summary-only` runs in CI as
  an informational job.

## Release packaging and distribution

`.github/workflows/release.yml` builds downloadable binaries from `v*` tags
(or a manual build-only dispatch). There is one portable binary per platform
and architecture instead of per-distribution builds:

| Platform | Target | Packaging |
|---|---|---|
| Linux x86_64 / aarch64 | `*-unknown-linux-musl` via `cargo-zigbuild` on Ubuntu 22.04 | static musl `.tar.gz` |
| macOS x86_64 / aarch64 | `*-apple-darwin` via `cargo-zigbuild` on Ubuntu 22.04 (zig libSystem stubs) | `.tar.gz` |
| Windows x86_64 | `x86_64-pc-windows-msvc` on `windows-latest` | `.zip` |

`scripts/package_release.py` creates each archive (binary, `LICENSE`,
`README.md`, `CHANGELOG.md`) plus a `.sha256` file on Linux, macOS and Windows
without external archive tools. Build jobs attest provenance with
`actions/attest-build-provenance`; `smoke-linux` asserts the Linux x86_64
binary is statically linked and runs `version`, `demo` and
`run examples/lab.toml` inside Ubuntu 22.04/24.04, Debian 12, Fedora, Kali
Rolling and Alpine containers. The tag-gated `publish` job aggregates
`SHA256SUMS`, verifies them and uploads the archives and checksums to the
GitHub Release. The `packages` job builds `.deb`/`.rpm` packages for
amd64/arm64 from the same static Linux binaries with `nfpm`
(`packaging/nfpm.yaml`), smoke-tests installation in Ubuntu 22.04 and Fedora
containers, and adds them to the release and `SHA256SUMS`.
`.github/workflows/publish-crates.yml` provides a manual, tag-based crates.io
Trusted Publishing workflow (no stored tokens; requires maintainer crates.io
configuration) and `macos-smoke.yml` executes the macOS binaries on a macOS
runner after publication when capacity permits. See ADR 0008 and
`docs/releasing.md`.

## Dependencies

| Dependency | Used by | Why |
|---|---|---|
| `serde`, `serde_json` | core, lab, engine tests, conformance, report, store, cli | Typed serialization, JSON results/events, strict adapter options, persisted results. |
| `thiserror` | core, lab, engine, report, store | Typed library errors. |
| `async-trait` | core, lab, conformance tests, engine tests | Object-safe async adapter trait. |
| `uuid` | core | Random `AuditRunId`. |
| `jiff` | core | UTC timestamps with serde support. |
| `tokio`, `tokio-util` | engine, lab, conformance, cli | Async runtime, `JoinSet`, timers, `CancellationToken`. |
| `clap` | cli | Command-line parsing. |
| `clap_complete`, `clap_mangen` | cli | Shell completions and man page generation. |
| `axum` (`http1`, `json`, `query`, `tokio`) | cli | Loopback-only read-only local HTTP server for dashboard/API/metrics (ADR 0013). |
| `tower` (`util`, dev only) | cli tests | In-process `Router::oneshot` HTTP tests. |
| `rustls` (`ring`, `tls12`), `tokio-rustls`, `webpki-roots` | net | Verified TLS transport with pinned roots, PEM CA loading via `rustls-pki-types` and optional `ca_file` (ADR 0011). |
| `russh` (`ring` crypto features) | net | Pure-Rust SSH password authentication and host-key verification. |
| `rcgen` (dev), `rand` (dev), `tempfile` (dev) | net tests | Local test CA/cert generation, deterministic/test SSH key generation, temp CA file. |
| `toml` | cli (and core tests) | TOML configuration parsing and demo snapshot serialization. |
| `rusqlite` (bundled) | store | Versioned SQLite persistence with embedded SQLite, no system library. |
| `anyhow` | cli | Application-boundary error reporting. |
| `tracing`, `tracing-subscriber` | cli | Structured diagnostics on stderr. |
| `proptest` (dev) | core | Property-based invariant tests. |
| `criterion` (dev) | core | Micro-benchmarks. |
| `libfuzzer-sys` | `fuzz/` (standalone, nightly) | Fuzz harness; not part of the workspace build. |
