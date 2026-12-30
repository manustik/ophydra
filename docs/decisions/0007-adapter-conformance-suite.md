# ADR 0007: Adapter conformance suite

- **Status:** Accepted
- **Date:** 2026-12-30
- **Milestone:** 0.2.0 (Hardening)

## Context

ADR 0004 defines the `ProtocolAdapter` contract, and the 0.1.0 simulator is
its only implementation. Before adding more adapters or refining the contract
in Phase 2, the shared obligations of every adapter must be executable rather
than only described in prose. Each adapter crate would otherwise duplicate
slightly different contract tests.

## Decision

1. **New crate `ophydra-conformance`** (depends only on `ophydra-core`,
   `tokio` time/rt and `serde_json`) provides a builder-style `ConformanceSuite`
   that any adapter crate can run in its own tests. It is statically linked and
   has no network, filesystem or process access.
2. **The suite is parameterised by option samples** supplied by the adapter's
   author:
   - valid options: must pass `validate_config`, complete `check` within the
     check timeout (default 2 s), not panic, not leak forbidden substrings in
     responses, and return identical `CheckResponse`s on repeated checks with
     the same context (determinism is on by default and can be disabled for
     intentionally non-deterministic adapters after review);
   - pending options: must pass `validate_config` and keep `check` pending for
     a probe window (default 50 ms). This models simulated hung services whose
     futures are cancelled by the engine timeout, such as the simulator's
     `timeout` scenario;
   - invalid options: `validate_config` must reject them with
     `ErrorCategory::Configuration`, a non-empty message and no forbidden
     substring in the error text.
3. **Static contract checks** cover non-empty metadata name, version and
   description and, by default, the milestone 1 capability rule
   `simulated = true && network_access = false`. Both defaults can be relaxed
   with explicit builder calls only when a future reviewed milestone permits
   them.
4. **Checks run in isolated Tokio tasks** so panics are reported as
   `check_does_not_panic`/`pending_option_does_not_panic` failures instead of
   aborting the test runner. `ConformanceReport` lists passed expectations and
   structured failures; `Display` produces a readable report.
5. **The built-in simulator runs the suite in CI**
   (`crates/ophydra-lab/tests/conformance.rs`), including all seven scenarios
   (six terminating valid samples plus the pending timeout sample), all
   forbidden-substring checks and invalid option samples.

## Consequences

- Future adapter crates have a single, versioned place to encode the shared
  contract; the suite itself is ordinary Rust code reviewed like any other.
- The suite does not replace engine-level integration tests: scheduler bounds,
  cancellation races, deadlines and event ordering remain covered by
  `ophydra-engine` tests.
- `check_terminates` intentionally rejects adapters whose normal checks hang;
  adapters that model hung services must declare those samples as *pending*,
  not *valid*.
- Determinism is required by default; non-deterministic adapters need an
  explicit opt-out and a review note.
- The suite can evolve additively (new checks) in minor releases; breaking
  changes to the builder follow semantic versioning.
