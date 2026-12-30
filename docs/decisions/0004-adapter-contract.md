# ADR 0004: Protocol adapter contract

- **Status:** Accepted
- **Date:** 2026-12-30

## Context

Protocol integrations must be independent from the core engine. The engine
interacts with a stable interface instead of knowing protocol details, while
adapters must not contain scheduling, retries or other application-level
orchestration. Milestone 1 implements only a simulated adapter.

## Decision

`ProtocolAdapter` (in `ophydra-core::traits`, `async_trait`) has three
operations:

- `metadata() -> &AdapterMetadata` — stable `AdapterId`, human name, version,
  description and `AdapterCapabilities { simulated, network_access }`.
- `validate_config(&AdapterOptions) -> Result<(), AdapterError>` — validates
  per-target options **before** any execution starts. Adapters deserialize
  options into `#[serde(deny_unknown_fields)]` structs.
- `async fn check(&ExecutionContext, CheckRequest) -> CheckResponse` — runs
  one check. `CheckRequest` carries the target id and options; the context
  carries the run id, adapter id and execution mode.

**Result classification.** `CheckResponse` is either
`Outcome(CheckObservation { outcome: CheckOutcome, detail })` or
`Error(AdapterError { category, message })`. `CheckOutcome` values are
`passed`, `failed`, `inconclusive`, `skipped`, `not_applicable`. Errors are
mapped to findings as follows and are never mapped to `passed` or `failed`:

| `ErrorCategory` | Finding outcome |
|---|---|
| `configuration`, `policy_denied`, `budget_exhausted`, `cancelled` | `skipped` |
| `timeout`, `unavailable`, `protocol`, `internal` | `inconclusive` |

**Lifecycle and cleanup.**

- Adapters are statically registered in `AdapterRegistry` under their
  metadata id; duplicate ids are rejected. Dynamic loading is not supported.
- Adapters must be `Send + Sync + 'static` and must not rely on shared mutable
  global state.
- Cancellation and timeouts are enforced by the engine dropping the future
  returned by `check`. Adapters must be cancel-safe: no detached tasks, no
  `spawn` that outlives `check`, and resources must be released when the
  future or the adapter is dropped.
- `AdapterError` sanitizes its message on construction through the centralized
  redaction rules; adapters must still keep secrets out of messages by design.

## Consequences

- The engine never imports a concrete protocol crate; adapters never import
  the engine.
- A panicking or hanging adapter is isolated by the scheduler (panic becomes an
  `internal` inconclusive finding; hangs hit per-attempt or run deadlines).
- Adapter config errors are distinguishable from check outcomes and reported
  before scheduling.
- Adding a protocol crate later requires only implementing this trait and
  registering it in the composition root, subject to the security review gate.

## Alternatives considered

- **Per-module `malloc`-style callbacks/global state (Hydra-like):** rejected;
  not type-safe and hard to test.
- **Dynamic plugin loading:** deferred until a plugin security model exists
  (roadmap Phase 4).
- **Adapter-owned loops/retries:** rejected; scheduling stays in the engine so
  budgets and cancellation apply uniformly.
