# ADR 0003: Policy and scope model

- **Status:** Accepted
- **Date:** 2026-12-30

## Context

Security controls must be first-class domain components enforced by the core,
not merely validation in the CLI. The first release must operate exclusively in
simulation mode, reject unknown targets by default and bound resource usage.

## Decision

1. **Default deny by allowlist.** `ScopePolicy` stores an explicit
   `BTreeSet<TargetId>` of authorized targets. `ScopePolicy::deny_all(budget)`
   has an empty allowlist and rejects every target. A target that is not listed
   produces `PolicyViolation::TargetNotAllowed`.
2. **Laboratory mode only.** `ExecutionMode` has a single variant,
   `Laboratory`. A configuration using any other mode fails schema
   deserialization. Adding a live mode requires a new ADR and security review.
3. **Policy is enforced by the engine.** `ScopePolicy::authorize(&AuditPlan)`
   returns `AuthorizedPlan`, whose inner plan is private and which can only be
   constructed by the policy module. The engine validates policy before it
   validates adapter options or schedules anything.
4. **Explicit budgets.** `ExecutionBudget` requires non-zero `max_attempts`,
   `max_concurrency`, `attempt_timeout` and `run_timeout`. In milestone 1 one
   attempt is scheduled per target, and a plan requiring more attempts than
   `max_attempts` is denied (`AttemptBudgetExceeded`). An attempt timeout larger
   than the run timeout is valid: the total deadline always caps execution.
5. **Configuration compiles through policy.** `AuditConfig::compile()` builds
   the plan and policy and calls `authorize`; `ophydra config validate` reports
   policy denial (including an empty allowlist) as a configuration issue. The
   engine repeats the same checks at run time.
6. **No secrets in scope data.** Targets and policies are identifiers and
   budgets, not credentials.

## Consequences

- Denied plans fail before any adapter code executes; the run emits
  `validation_failed` with category `policy_denied` and state `failed`.
- `AuthorizedPlan` makes accidental bypass a compile-time error for engine
  callers.
- Policies are static per run; dynamic consent flows are out of scope for
  milestone 1.
- A future live adapter must extend the policy model (for example host/port
  allowlists, authorization evidence) before it can be implemented.

## Alternatives considered

- **Deny-list of forbidden targets:** unsafe default; rejected.
- **CLI-only validation:** bypassable by library callers; rejected.
- **Unbounded concurrency or attempts:** rejected to keep resource usage
  predictable.
