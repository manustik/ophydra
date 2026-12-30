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

### `ophydra-cli`

Binary `ophydra`, built with Clap.

| Command | Behaviour |
|---|---|
| `ophydra --help` | Usage, options, exit codes. |
| `ophydra version` | Human or JSON build information (version, commit, target, profile). |
| `ophydra config validate <FILE>` | Strict TOML parse → schema → semantic compile → policy authorization → simulator option validation. No execution. Exit `0` valid, `1` invalid, `2` operational error. |
| `ophydra demo` | Built-in plan with one target per scenario, budget 7 attempts / concurrency 3 / 50 ms attempt timeout / 2500 ms run timeout. Prints human table or `AuditResult` JSON. |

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
per-target options.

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
- CLI end-to-end tests driving the built binary and fixtures:
  `crates/ophydra-cli/tests/cli.rs`.

## Dependencies

| Dependency | Used by | Why |
|---|---|---|
| `serde`, `serde_json` | core, lab, engine tests, cli | Typed serialization, JSON results/events, strict adapter options. |
| `thiserror` | core, lab, engine | Typed library errors. |
| `async-trait` | core, lab, engine tests | Object-safe async adapter trait. |
| `uuid` | core | Random `AuditRunId`. |
| `jiff` | core | UTC timestamps with serde support. |
| `tokio`, `tokio-util` | engine, lab, cli | Async runtime, `JoinSet`, timers, `CancellationToken`. |
| `clap` | cli | Command-line parsing. |
| `toml` | cli (and core tests) | TOML configuration parsing. |
| `anyhow` | cli | Application-boundary error reporting. |
| `tracing`, `tracing-subscriber` | cli | Structured diagnostics on stderr. |
| `proptest` (dev) | core | Property-based invariant tests. |
