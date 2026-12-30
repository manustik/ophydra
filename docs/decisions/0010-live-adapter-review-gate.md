# ADR 0010: Live adapter security and authorization review gate (proposal)

- **Status:** Proposed — gate not open; Ophydra remains simulation-only
- **Date:** 2026-12-30
- **Phase:** 2 (Protocol architecture)
- **v0.4.0 note:** the inert default-deny network scope data model (`HostPattern`, `IpCidr`, `PortRange`, `NetworkTransport`, `NetworkGrant`, `NetworkScope`, attached to `ScopePolicy` via `with_network_scope`) is implemented in `ophydra-core::scope` with validation and authorization tests. No network code consumes it; the live gate remains closed.

## Context

The project brief requires that any live protocol adapter undergo a separate
security and authorization review before implementation, and that the first
release operate exclusively in simulation mode. `ExecutionMode` currently has
only `Laboratory` and no network/TLS code is linked.

This ADR defines the gate and the scope-policy design that would have to exist
before a live adapter could be proposed. Accepting this ADR would **not**
approve any live adapter; each adapter requires its own review and approval.

## Non-negotiable project boundaries

The following remain out of scope regardless of this gate unless the project
brief itself is amended explicitly: password dictionaries or credential-list
ingestion, automated password guessing or spraying, lockout avoidance,
CAPTCHA/MFA bypass, stealth/anti-detection, proxy rotation, external target
scanning and unauthenticated bulk probing. Live adapters would only be
considered for explicit, authorized, rate-limited verification workflows with
reviewed scope and credentials supplied through an approved secret mechanism.

## Proposed scope policy v2 (`ScopePolicy`)

A future live mode would extend, not relax, the default-deny model:

- **Execution mode:** `ExecutionMode::Live` only constructible behind a build
  feature disabled by default (`live-adapters`); release binaries do not
  enable it until an explicit activation decision.
- **Target scope:** explicit allowlist entries (`HostScope`) with exact
  hostname, constrained DNS suffix, or IP/CIDR, plus explicit ports and
  transport (`tcp`/`tls`). Wildcards over arbitrary hosts, empty allowlists and
  implicit localhost/link-local/cloud-metadata ranges are rejected by default.
- **Budgets and pacing:** `max_attempts`, `max_concurrency`, per-attempt and
  total deadlines (already in `ExecutionBudget`) plus minimum delay/rate limits
  and an optional execution time window. A per-target circuit breaker aborts
  work after configurable failure/rate-limit signals.
- **Authorization evidence:** the operator records a non-secret reference to
  the authorization basis (for example engagement or ticket id) in the plan
  metadata; logs keep it for auditability.
- **Secrets:** credentials are never stored in TOML plans, SQLite history,
  events, findings, reports or replay snapshots. A future credential provider
  is a separate design and requires its own ADR and sensitive-data review.
- **Kill switch:** cancellation must stop new attempts immediately and close
  active connections within the bounded shutdown rules of ADR 0005.
- **Replay:** replays of live runs are rejected or run simulation-only; no
  automatic re-contact with real targets.

## Gate checklist (required before any live adapter code lands)

1. **Written authorization and scope:** documented authorized target set,
   ports, protocols, accounts and time window; abuse and misuse analysis.
2. **Threat-model update:** new assets, trust boundaries, network attack
   surface, credential handling, logging/redaction and failure modes in
   `docs/threat-model.md`.
3. **Contract compliance:** adapter contract v2 (ADR 0009), capability
   metadata, risk flags and versioned interface.
4. **Classification review:** protocol response classification table with
   false-positive/false-negative and misleading-peer tests; errors never map to
   `passed`/`failed`.
5. **Transport security:** TLS per ADR 0011 where credentials or session data
   cross the network; certificate validation cannot be disabled in production
   paths.
6. **Resource and pacing controls:** bounded concurrency, deadlines,
   rate limits and lockout-aware circuit breaking tested.
7. **Secret handling:** no credentials in logs, events, findings, reports,
   SQLite, panic output or config snapshots; dedicated secret provider
   reviewed separately.
8. **Cancellation and shutdown:** future-drop cancellation and bounded
   shutdown verified against a deliberately hanging mock server.
9. **Tests without external targets:** loopback mock-server integration tests
   in CI; no real external targets, public hosts or third-party services in
   CI or fixtures.
10. **Conformance and fuzzing:** `ophydra-conformance` coverage for the adapter
    and fuzz targets for new parsers.
11. **Maintainer approval:** an accepted adapter-specific ADR naming the
    adapter, scope, limits, review date and approver, with release notes
    stating live mode is opt-in.
12. **Activation decision:** separate, explicit approval to enable the build
    feature in published binaries; until then the code must be absent from
    default builds.

## Review and revocation process

1. Proposal issue and draft ADR (no code).
2. Security review against the checklist above; findings recorded in the ADR.
3. Maintainer decision: reject, request changes, or accept the adapter ADR
   with explicit constraints.
4. Feature-gated implementation behind the disabled `live-adapters` feature,
   with loopback tests only.
5. Separate activation approval before any release includes it.
6. If a vulnerability or misuse issue appears, revoke activation in the next
   release, document it in `SECURITY.md`/`CHANGELOG.md` and rotate any affected
   credentials through the maintainer's sensitive-data process.

## Consequences

- Simulation remains the only mode in default builds; nothing in this ADR
  changes current behaviour.
- Future live work has explicit, public, reviewable criteria and cannot land
  silently through a normal pull request.
- The gate is deliberately conservative because the authorization and
  classification mistakes in this domain have real-world consequences.
