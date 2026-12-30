# JSON output contract

This document defines the machine-readable outputs of the `ophydra` CLI. All
enum values use `snake_case`. Fields listed below are always present; optional
values are serialized as `null`.

## General rules

- `--format json` writes exactly one JSON document to **stdout**.
- Logs and errors go to **stderr**; `--log-level` never changes stdout.
- Exit codes: `0` success / valid configuration / completed run (even when
  findings are failed or inconclusive), `1` invalid configuration
  (`config validate` and `run`), `2` operational or runtime failure (also used
  by argument-parser errors).
- Adding new optional fields or new enum values in a backwards-compatible way
  is a minor change. Renaming/removing fields or changing enum spelling is a
  breaking change that must update this document, the machine-readable schemas
  and the contract tests.

## `ophydra --format json version`

```json
{
  "name": "ophydra",
  "version": "0.1.0",
  "commit": "aec4e694102c",
  "target": "x86_64-pc-windows-gnu",
  "profile": "debug"
}
```

| Field | Type | Notes |
|---|---|---|
| `name` | string | Always `ophydra`. |
| `version` | string | Crate version. |
| `commit` | string | Git commit (`OPHYDRA_BUILD_COMMIT` override supported) or `unknown`. |
| `target` | string | Rust target triple of the build. |
| `profile` | string | Cargo profile (`debug`, `release`, ...). |

## `ophydra --format json config validate <FILE>`

Valid file (exit code `0`):

```json
{
  "valid": true,
  "path": "examples/lab.toml",
  "issues": []
}
```

Invalid file (exit code `1`):

```json
{
  "valid": false,
  "path": "config.toml",
  "issues": [
    {
      "code": "target_not_allowed",
      "field": "policy.allowed_targets",
      "message": "target `lab-b` is not authorized by the policy allowlist"
    }
  ]
}
```

| Field | Type | Notes |
|---|---|---|
| `valid` | boolean | Overall result. |
| `path` | string | Path exactly as passed on the command line. |
| `issues` | array | Empty when valid. |
| `issues[].code` | string | Stable code listed below. |
| `issues[].field` | string | Dotted field path, or `""` for document-level issues. |
| `issues[].message` | string | Human-readable explanation. |

Issue codes:

| Code | Typical field | Meaning |
|---|---|---|
| `toml_syntax` | `""` | File is not syntactically valid TOML. |
| `schema` | `""` | Typed schema mismatch, unknown field or invalid enum value. |
| `unsupported_version` | `version` | `version` is not `1`. |
| `empty_targets` | `targets` | No targets declared. |
| `duplicate_target` | `targets[i].id` | Same target id declared more than once. |
| `invalid_label` | `targets[i].label` | Empty, too long or control characters. |
| `invalid_budget` | `budget` | Zero or otherwise invalid budget value. |
| `target_not_allowed` | `policy.allowed_targets` | Target missing from allowlist (default-deny, including empty allowlist). |
| `attempt_budget_exceeded` | `budget.max_attempts` | Plan needs more attempts than allowed. |
| `unknown_adapter` | `adapter` | Adapter id is not registered in this binary. |
| `adapter_options` | `targets[i].options` | Adapter rejected the target options. |

Operational failures (for example unreadable file) exit with code `2`, write
`error: ...` to stderr and nothing to stdout.

## `ophydra --format json demo` and `ophydra --format json run <FILE>`

Both return an `AuditResult`. `run` uses the validated plan and policy from
the configuration file. If the configuration is invalid, `run` instead prints
the `ValidationReport` from `config validate` and exits with code `1`:

```json
{
  "run_id": "82347d76-0793-4b8e-acea-912c0525cd44",
  "adapter": "simulator",
  "status": "completed",
  "findings": [
    {
      "target": "lab-accepted",
      "outcome": "passed",
      "error_category": null,
      "detail": "simulated service accepted synthetic identity `lab-user-07`"
    }
  ],
  "summary": {
    "total": 7,
    "passed": 1,
    "failed": 1,
    "inconclusive": 4,
    "skipped": 1,
    "not_applicable": 0
  }
}
```

The example above is abbreviated for readability (the real `findings` array
has one entry per target).

| Field | Type | Notes |
|---|---|---|
| `run_id` | string (UUID) | Random per run; the only field that differs between identical runs. |
| `adapter` | string | Adapter id (`simulator`). |
| `status` | string | `created`, `validating`, `running`, `completed`, `cancelled`, `timed_out`, `failed`. Results returned by `demo` and `run` are terminal (`completed`, `cancelled` or `timed_out`). |
| `findings` | array | One entry per target, in plan order. |
| `findings[].target` | string | Target id. |
| `findings[].outcome` | string | `passed`, `failed`, `inconclusive`, `skipped`, `not_applicable`. |
| `findings[].error_category` | string or null | `configuration`, `policy_denied`, `budget_exhausted`, `timeout`, `unavailable`, `protocol`, `cancelled`, `internal`. |
| `findings[].detail` | string | Sanitized explanation. |
| `summary` | object | Counts by outcome; `total` equals `findings.len()`. |

Classification rules for errors (never `passed` or `failed`):

- `configuration`, `policy_denied`, `budget_exhausted`, `cancelled` →
  `skipped`;
- `timeout`, `unavailable`, `protocol`, `internal` → `inconclusive`.

Cancellation and deadline handling:

- In-flight attempt interrupted by cancellation → `skipped` / `cancelled`.
- Target never started due to cancellation → `skipped` / `cancelled`.
- In-flight attempt interrupted by the run deadline → `inconclusive` /
  `timeout`.
- Target never started due to the run deadline → `skipped` / `timeout`.

## Audit events (`--log-level debug` or `trace`, stderr)

At `debug` level the CLI emits one tracing line per event whose `event` field
is a JSON document:

```json
{
  "timestamp": "2026-12-30T12:34:56.789Z",
  "run_id": "82347d76-0793-4b8e-acea-912c0525cd44",
  "component": "engine",
  "kind": "attempt_finished",
  "state": "running",
  "target": "lab-timeout",
  "outcome": "inconclusive",
  "error_category": "timeout",
  "metadata": {
    "detail": "attempt exceeded the 50 ms timeout"
  }
}
```

| Field | Type | Notes |
|---|---|---|
| `timestamp` | string | UTC RFC 3339 timestamp. |
| `run_id` | string | Run identifier. |
| `component` | string | `engine`, `policy`, `adapter`, `cli`. |
| `kind` | string | `validation_started`, `validation_passed`, `validation_failed`, `attempt_started`, `attempt_finished`, `run_completed`, `run_cancelled`, `run_timed_out`. |
| `state` | string | Execution state at the time of the event. |
| `target` | string or null | Related target. |
| `outcome` | string or null | Related finding outcome. |
| `error_category` | string or null | Related error category. |
| `metadata` | object (string → string) | Sanitized key/value pairs. |

Event order: `validation_started`, then `validation_passed` (or
`validation_failed` and stop); `attempt_started` in launch order;
`attempt_finished` in target order; one terminal run event
(`run_completed`, `run_cancelled` or `run_timed_out`).

## Machine-readable schemas

The contract is also published as JSON Schema (Draft 2020-12) files:

| Output | Schema |
|---|---|
| `AuditResult` (`demo`, `run`) | [`schema/audit-result.schema.json`](schema/audit-result.schema.json) |
| `ValidationReport` (`config validate`, invalid `run`) | [`schema/validation-report.schema.json`](schema/validation-report.schema.json) |
| `BuildInfo` (`version`) | [`schema/build-info.schema.json`](schema/build-info.schema.json) |
| `AuditEvent` (debug logs) | [`schema/audit-event.schema.json`](schema/audit-event.schema.json) |

Schemas are versioned in their `$id` (`urn:ophydra:schema:<name>:1`).
`crates/ophydra-cli/tests/schema.rs` compares live CLI output and serialized
events against these files; any schema change must be paired with a contract
test update and a compatible change to this document.
