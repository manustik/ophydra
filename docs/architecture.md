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
| `policy` | `ScopePolicy`, `AuthorizedPlan`, `PolicyViolation`. |
| `config` | Strict TOML-shaped `AuditConfig` schema, `ConfigIssue`, `compile()`. |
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
     and calls `validate_config` for every target;
  3. on failure emits `validation_failed` and returns `EngineError`;
  4. enters `running` (`validation_passed` event);
  5. runs the bounded scheduler (`scheduler.rs`);
  6. enters `completed`, `cancelled` or `timed_out` and emits the matching
     run-level event;
  7. returns `AuditResult`.
- Scheduler: at most `max_concurrency` tasks live in a `JoinSet`. Each attempt
  races adapter `check` against the per-attempt timeout and a child
  cancellation token. The total deadline is checked before launches and while
  waiting. Panics surface as `JoinError` and become `inconclusive` / `internal`
  findings. Findings are finalized in target order.
- `RunControl`: clonable cancellation handle.

### `ophydra-conformance`

Reusable conformance suite for `ProtocolAdapter` implementations (ADR 0007).
It depends only on `ophydra-core`, Tokio time/rt and `serde_json`, and is run
by adapter crates inside their own tests. `ConformanceSuite` is configured
with valid, pending and invalid option samples plus forbidden substrings and
checks:

- non-empty metadata name, version and description;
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

### `ophydra-cli`

Binary `ophydra`, built with Clap.

| Command | Behaviour |
|---|---|
| `ophydra --help` | Usage, options, exit codes. |
| `ophydra version` | Human or JSON build information (version, commit, target, profile). |
| `ophydra config validate <FILE>` | Strict TOML parse → schema → semantic compile → policy authorization → simulator option validation. No execution. Exit `0` valid, `1` invalid, `2` operational error. |
| `ophydra run <FILE>` | Same validation as `config validate`, then executes the compiled plan through the engine and prints the `AuditResult`. Exit `0` when the run completes (even with failed/inconclusive findings), `1` invalid configuration, `2` operational or engine error. |
| `ophydra demo` | Built-in plan with one target per scenario, budget 7 attempts / concurrency 3 / 50 ms attempt timeout / 2500 ms run timeout. Prints human table or `AuditResult` JSON. |
| `ophydra completions <SHELL>` | Prints shell completions for bash, zsh, fish, PowerShell or elvish. |
| `ophydra man` | Prints the generated roff man page. |

`demo` and `run` share the CLI runner: it installs Ctrl+C handling that
cancels the engine's `RunControl`, logs structured audit events at `debug`
level, and renders the result (human table or JSON). JSON Schemas for the
outputs live in `docs/schema/` and are checked by contract tests.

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
per-target options. The same loader backs `config validate` and `run`;
`ophydra run examples/lab.toml` executes exactly the validated plan and
policy through the engine.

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
- Milestone 1 never stores, loads or transmits real credentials.

## Testing layout

- Unit tests inline in core, engine and lab modules.
- Property-based tests: `crates/ophydra-core/tests/properties.rs`.
- Engine integration tests with synthetic adapters and paused Tokio time:
  `crates/ophydra-engine/tests/engine.rs`.
- Simulator tests: `crates/ophydra-lab/tests/simulator.rs`.
- Adapter conformance suite: `ophydra-conformance` with its own contract
  tests using synthetic good/bad adapters, plus the simulator conformance
  test in `crates/ophydra-lab/tests/conformance.rs`.
- CLI end-to-end tests driving the built binary and fixtures:
  `crates/ophydra-cli/tests/cli.rs` (including `run`, completions and man).
- JSON schema contract tests: `crates/ophydra-cli/tests/schema.rs` compare
  live CLI output with `docs/schema/*.schema.json`.
- Fuzzing: `fuzz/` contains cargo-fuzz targets (`parse_config`,
  `sanitize_text`, `identifiers`); CI builds and smoke-runs them on nightly.
- Benchmarks: `crates/ophydra-core/benches/core_benches.rs` (Criterion) covers
  redaction, policy authorization, finding classification and state
  transitions; CI runs them.
- MSRV: `rust-version = "1.85"` is tested in the `msrv` CI job with Rust
  1.85.0; the canonical toolchain for formatting, Clippy and docs is 1.100.1.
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
GitHub Release. No crates.io or other registry publishing is configured. See
ADR 0008 for the rationale.

## Dependencies

| Dependency | Used by | Why |
|---|---|---|
| `serde`, `serde_json` | core, lab, engine tests, conformance, cli | Typed serialization, JSON results/events, strict adapter options. |
| `thiserror` | core, lab, engine | Typed library errors. |
| `async-trait` | core, lab, conformance tests, engine tests | Object-safe async adapter trait. |
| `uuid` | core | Random `AuditRunId`. |
| `jiff` | core | UTC timestamps with serde support. |
| `tokio`, `tokio-util` | engine, lab, conformance, cli | Async runtime, `JoinSet`, timers, `CancellationToken`. |
| `clap` | cli | Command-line parsing. |
| `clap_complete`, `clap_mangen` | cli | Shell completions and man page generation. |
| `toml` | cli (and core tests) | TOML configuration parsing. |
| `anyhow` | cli | Application-boundary error reporting. |
| `tracing`, `tracing-subscriber` | cli | Structured diagnostics on stderr. |
| `proptest` (dev) | core | Property-based invariant tests. |
| `criterion` (dev) | core | Micro-benchmarks. |
| `libfuzzer-sys` | `fuzz/` (standalone, nightly) | Fuzz harness; not part of the workspace build. |
