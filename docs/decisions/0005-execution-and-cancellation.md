# ADR 0005: Execution, concurrency and cancellation

- **Status:** Accepted
- **Date:** 2026-12-30

## Context

The engine must provide explicit states, bounded resources, structured task
lifetimes, graceful cancellation, deadlines, deterministic state transitions and
predictable shutdown, while remaining testable without external networking or
real time.

## Decision

1. **Explicit state machine.** `ExecutionStatus` is `created`, `validating`,
   `running`, `completed`, `cancelled`, `timed_out` or `failed`.
   `StateTracker` allows only:
   `created -> validating`, `validating -> running | failed`,
   `running -> completed | cancelled | timed_out | failed`.
   Terminal states reject every transition. The engine drives the tracker and
   emits a structured event for each transition.
2. **Bounded task set.** The scheduler owns a Tokio `JoinSet` and never holds
   more than `max_concurrency` attempt tasks. A slot is refilled only after a
   previous task is joined, so the number of spawned tasks is bounded by the
   budget as well.
3. **Per-attempt timeout.** Each attempt races the adapter future against
   `tokio::time::timeout(attempt_timeout, ...)` and the run cancellation token.
   A timeout produces an `inconclusive` finding with `timeout` category.
4. **Total deadline.** The run has a deadline of `start + run_timeout`. Before
   launching an attempt the scheduler checks the deadline; while waiting it
   selects on the remaining time. On expiry the internal run token is cancelled,
   in-flight attempts are interrupted and never-started targets are reported as
   `skipped` with `timeout`. The final status is `timed_out`.
5. **Cancellation.** `RunControl` is a clonable handle around a
   `tokio_util::sync::CancellationToken`. Cancelling it stops new launches and
   interrupts in-flight attempts by dropping the adapter future. In-flight
   interrupted attempts are reported as `skipped` with `cancelled`; targets
   that were never started are `skipped` with `cancelled`; final status is
   `cancelled`. Cancellation before the first launch still validates the plan
   and passes through `running` before terminating as `cancelled`.
6. **Panic isolation.** Each attempt is a Tokio task. If an adapter panics,
   `JoinSet` reports a `JoinError`; the scheduler maps it through the task id to
   the corresponding target as an `inconclusive` finding with `internal`
   category. The run completes.
7. **Deterministic results and events.** Findings are stored by target index
   and returned in plan order regardless of completion order. `attempt_started`
   events are emitted at launch order; `attempt_finished` events are emitted in
   target order after all attempts settle. Repeated runs with the same plan
   produce identical findings and summaries (only the random `run_id` and event
   timestamps differ).
8. **Deterministic tests.** Timers run on Tokio; tests use
   `#[tokio::test(start_paused = true)]` so latency, timeouts and deadlines
   advance virtual time instantly and reproducibly.

## Consequences

- Shutdown is bounded: interrupted tasks observe cancellation by future drop and
  are drained by the scheduler; a panicking adapter cannot crash the process.
- Findings for every target are always present in a result, including skipped
  ones, which keeps JSON output rectangular for consumers.
- Timing-dependent ordering of `attempt_started`/`attempt_finished` events may
  vary between concurrent launches (which targets overlap), while result
  content and order are deterministic.
- `failed` remains available for future fatal runtime errors; current runtime
  attempt errors never set it.

## Alternatives considered

- **Spawn one task per target with a semaphore:** unbounded task creation for
  large plans; rejected in favour of a fixed-size `JoinSet`.
- **Cooperative cancellation only (adapter checks a flag):** an unresponsive
  adapter could hang shutdown; future drop is enforced by the engine.
- **Abort handles with `abort_all`:** harder to report per-target findings;
  cancellation token plus drain gives deterministic skipped findings.
