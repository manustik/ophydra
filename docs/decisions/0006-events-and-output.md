# ADR 0006: Audit events and JSON output

- **Status:** Accepted
- **Date:** 2026-12-30

## Context

Observability must be structured and traceable, secrets must never appear in
logs or output, and JSON must be stable enough for external tools. Milestone 1
has no dashboard or API, only CLI output and structured events.

## Decision

1. **Event envelope.** Every `AuditEvent` carries `timestamp` (UTC, RFC 3339),
   `run_id`, `component` (`engine`, `policy`, `adapter`, `cli`), `kind`,
   `state`, optional `target`, optional `outcome`, optional `error_category`
   and a `metadata` string map. Event kinds are `validation_started`,
   `validation_passed`, `validation_failed`, `attempt_started`,
   `attempt_finished`, `run_completed`, `run_cancelled` and `run_timed_out`.
2. **Event sink abstraction.** The engine emits to an `EventSink` trait. The
   CLI installs a tracing sink that logs events at `debug` level to **stderr**;
   tests use `CollectingSink`. `NullEventSink` discards events.
3. **Stdout/stderr separation.** Command results (human text or JSON) go to
   stdout. Logs, warnings and errors go to stderr. `--format json` stdout must
   always be a single parseable JSON document, independent of `--log-level`.
4. **Stable result schema.** `AuditResult` serializes `run_id`, `adapter`,
   `status`, `findings[]` (each `target`, `outcome`, `error_category`,
   `detail`) and `summary` (counts per outcome). Fields are always present;
   absent optional values are `null`. Enums serialize as `snake_case`. The
   schema is documented in `docs/json-output.md` and covered by CLI tests.
5. **Redaction by default.** `SecretString` redacts `Debug`, `Display` and
   `Serialize`. `AdapterError` sanitizes messages at construction. Events
   sanitize metadata again. `sanitize_text` masks URL userinfo and
   sensitive-key assignments and strips control characters with a length cap.
   The simulator never includes its synthetic fixture value in observations.
6. **Change management.** Any change to JSON field names, enum values or event
   kinds is a breaking change for consumers and must update
   `docs/json-output.md` and the JSON contract tests.

## Consequences

- External tools can parse `ophydra --format json demo`,
  `ophydra --format json config validate <FILE>` and
  `ophydra --format json version` without scraping human output.
- Event timestamps and `run_id` are non-deterministic by nature; tests assert
  structure, ordering of kinds and redaction rather than exact timestamps.
- Redaction heuristics are defense-in-depth, not a license to put secrets in
  free-form text; adapters and future features must avoid handling real
  credentials in loggable fields.

## Alternatives considered

- **Only human output:** not machine-consumable; rejected.
- **Logs on stdout:** would corrupt JSON output; rejected.
- **Third-party schema/telemetry stack (OpenTelemetry, Prometheus):** deferred
  to roadmap Phase 5; unnecessary for milestone 1.
