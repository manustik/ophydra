# JSON output contract

This document defines the machine-readable outputs of the `ophydra` CLI. All
enum values use `snake_case`. Fields listed below are always present; optional
values are serialized as `null`.

## General rules

- `--format json` writes exactly one JSON document to **stdout**.
- Logs and errors go to **stderr**; `--log-level` never changes stdout.
- Exit codes: `0` success / valid configuration / completed run (even when
  findings are failed or inconclusive), `1` invalid configuration
  (`config validate` and `run`), `2` operational or runtime failure (including
  history/export/replay errors and argument-parser errors).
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
| `invalid_budget` | `budget` / `budget.max_concurrency` | Zero/invalid budget value, or network-mode `max_concurrency` above 64. |
| `unexpected_network_config` | `authorization` / `network_scope` | Network sections present while `policy.mode = "laboratory"`. |
| `invalid_authorization_reference` | `authorization.reference` | Empty, too long, or control characters in the optional reference. |
| `target_not_allowed` | `policy.allowed_targets` | Target missing from allowlist (default-deny, including empty allowlist). |
| `attempt_budget_exceeded` | `budget.max_attempts` | Plan needs more attempts than allowed. |
| `authorization_required` | `authorization.confirmed` | Network mode requires `[authorization] confirmed = true`. |
| `network_scope_required` | `network_scope.grants` | Network mode requires a non-empty `[network_scope]`. |
| `network_target_not_allowed` | `network_scope` | A target endpoint is outside the configured network scope. |
| `mode_mismatch` | `adapter` | Adapter `network_access` capability does not match `policy.mode`. |
| `network_target_missing` | `targets[i].options` | A network-mode adapter did not declare a target endpoint. |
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
| `findings[].error_category` | string or null | `configuration`, `policy_denied`, `budget_exhausted`, `rate_limited`, `timeout`, `unavailable`, `protocol`, `cancelled`, `internal`. |
| `findings[].detail` | string | Sanitized explanation. |
| `summary` | object | Counts by outcome; `total` equals `findings.len()`. |
| `discovered_credentials` | array (optional) | Present only on `run` with explicit `--show-credentials`; each item has `target`, `username` and `password` strings from an accepted live credential. Ephemeral stdout only: never stored in history, reports, events or logs. Omitted otherwise, so `demo` output keeps the required fields only. |

Credential handling in `run`: live HTTP/SSH checks require user-supplied
credentials (`--user`/`--user-file` with `--password-file` or single
`--password-stdin`, or `--pair-file` with `--pair-format colon|csv|tsv`).
Credential files are read lazily per target (UTF-8, BOM/line-ending normalized,
blank/`#` comment lines skipped, 4096-byte line limit, optional bounded
`--deduplicate`), never stored in config snapshots or history. By default a
target stops at its first accepted credential (`--continue-after-found` keeps
going); `max_attempts` caps total expanded attempts. A target that exhausts a
credential stream reports its last definitive outcome (`passed`/`failed`), or
the terminal error finding if an attempt failed with a non-definitional error;
unfinished targets stopped by the attempt budget report
`skipped`/`budget_exhausted`. Credential values and file paths never appear in
findings, events, logs, history or reports unless `--show-credentials` is
explicitly passed for the current stdout output.

Classification rules for errors (never `passed` or `failed`):

- `configuration`, `policy_denied`, `budget_exhausted`, `rate_limited`,
  `cancelled` → `skipped`;
- `timeout`, `unavailable`, `protocol`, `internal` → `inconclusive`.

Cancellation and deadline handling:

- In-flight attempt interrupted by cancellation → `skipped` / `cancelled`.
- Target never started due to cancellation → `skipped` / `cancelled`.
- In-flight attempt interrupted by the run deadline → `inconclusive` /
  `timeout`.
- Target never started due to the run deadline → `skipped` / `timeout`.

## `ophydra --format json history list`

Returns a `HistoryList` with stored runs newest first:

```json
{
  "runs": [
    {
      "run_id": "82347d76-0793-4b8e-acea-912c0525cd44",
      "recorded_at": "2026-12-30T12:34:56.123456789Z",
      "adapter": "simulator",
      "status": "completed",
      "source": "run",
      "replayed_from": null,
      "summary": {
        "total": 7,
        "passed": 1,
        "failed": 1,
        "inconclusive": 4,
        "skipped": 1,
        "not_applicable": 0
      }
    }
  ]
}
```

`source` is one of `demo`, `run` or `replay`; `replayed_from` is the original
run id (UUID) or `null`; `recorded_at` is UTC RFC 3339. `--limit N` bounds
the list (default 20; `0` is rejected as an operational error).

## `ophydra --format json history show <RUN_ID>`

Returns a `StoredRun`:

```json
{
  "run_id": "82347d76-0793-4b8e-acea-912c0525cd44",
  "recorded_at": "2026-12-30T12:34:56.123456789Z",
  "adapter": "simulator",
  "status": "completed",
  "source": "run",
  "replayed_from": null,
  "config_toml": "version = 1\nadapter = \"simulator\"\n...",
  "result": { "...": "AuditResult as documented above" }
}
```

`config_toml` is the validated configuration snapshot used to execute (and
replay) the run. It is stored locally in the SQLite history database and
contains only configuration and target options; runtime CLI credentials,
credential values and credential-file paths are never stored there or in
`result` (including when `--show-credentials` was used). Live/network runs
cannot be replayed; simulation replays retain their existing behaviour.

## `ophydra export <RUN_ID> --report <json|csv|html>`

`export` writes the selected report format to stdout, or to `--output <PATH>`.
It does not use the global `--format` option (the report format is selected
with `--report`):

- `json`: the stored `AuditResult`, identical to the contract above.
- `csv`: header
  `run_id,adapter,status,target,outcome,error_category,detail` followed by one
  row per finding. Fields containing commas, quotes or newlines are quoted
  with doubled quotes; values starting with `=`, `+`, `-`, `@`, tab or CR are
  prefixed with `'` to mitigate spreadsheet formula injection.
- `html`: a self-contained HTML document with inline CSS only, a restrictive
  Content Security Policy (`default-src 'none'; style-src 'unsafe-inline'`) and
  all dynamic values HTML-escaped. No scripts or external resources are
  referenced.

## Local read-only HTTP API (`ophydra serve`)

`ophydra serve [--bind ADDR]` starts a loopback-only, read-only HTTP/1.1
server (default `127.0.0.1:7878`; non-loopback addresses are rejected with
exit code `2`). It uses the same history database as the CLI (`--db`,
`OPHYDRA_DB` or the platform default) and has no write, replay or execution
endpoints, no CORS headers and no TLS/authentication. Requests must carry a
`Host` header for `localhost`, `127.0.0.1` or `[::1]` (with an optional port
matching the listener); other hosts are rejected with `400 invalid_host`.

| Endpoint | Response |
|---|---|
| `GET /` | Self-contained HTML dashboard listing up to 50 recent runs with links to reports; inline CSS only, no JavaScript or external resources. |
| `GET /api/health` | `{"status":"ok","name":"ophydra","version":"<crate version>"}` |
| `GET /api/version` | `{"name":"ophydra","version":"<crate version>","api_version":1}` |
| `GET /api/capabilities` | API version, `read_only: true`, `loopback_only: true`, endpoint list, report formats, allowed run filter values and pagination bounds. |
| `GET /api/runs` | Paginated `RunSummary` list with `total`, `limit`, `offset` and `has_more` (see below). |
| `GET /api/runs/{run_id}` | `StoredRun` JSON (the `history show` shape above). |
| `GET /api/runs/{run_id}/report/{json\|csv\|html}` | Report in the selected format: `AuditResult` JSON (`application/json; charset=utf-8`), CSV (`text/csv; charset=utf-8`) or self-contained HTML (`text/html; charset=utf-8`). |
| `GET /metrics` | Prometheus text exposition (`text/plain; version=0.0.4; charset=utf-8`). |

`/api/runs` accepts only these optional query parameters (unknown or duplicate
parameters are rejected with `400 invalid_query`):

| Parameter | Values | Default |
|---|---|---|
| `limit` | integer `1..=200` | `20` |
| `offset` | non-negative integer | `0` |
| `status` | `created`, `validating`, `running`, `completed`, `cancelled`, `timed_out`, `failed` | no filter |
| `source` | `demo`, `run`, `replay` | no filter |

Response shape:

```json
{
  "runs": ["RunSummary entries, newest first"],
  "total": 3,
  "limit": 20,
  "offset": 0,
  "has_more": false
}
```

`total` is the number of matching runs before pagination and `has_more` is
`true` when additional matching runs exist after this page. Pagination is
offset-based; concurrent writes can shift offsets between requests. The
`status` and `source` filters combine with logical AND.

Errors use a structured JSON body:

```json
{
  "error": {
    "code": "invalid_limit",
    "message": "limit must be an integer between 1 and 200"
  }
}
```

Error codes: `missing_host`/`invalid_host` (`400`), `invalid_query` (`400`,
unknown/duplicate/malformed query parameters), `invalid_limit` (`400`),
`invalid_offset` (`400`), `invalid_status` (`400`), `invalid_source` (`400`),
`invalid_run_id` (`400`), `unsupported_report_format` (`400`),
`run_not_found` (`404`), `not_found` (`404`) and `internal_error` (`500`,
generic message; details are logged only to stderr). Unsupported HTTP methods
receive `405`.

`/metrics` exposes:

- `ophydra_build_info{version="<crate version>"} 1`
- `ophydra_history_schema_version <u32>`
- `ophydra_history_runs_total <count>`
- `ophydra_history_runs{status="<status>"} <count>` (one series per stored
  status)

Every response includes `Content-Security-Policy: default-src 'none';
style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'`,
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer` and `Cache-Control: no-store`.

## Persistence and error handling

- Runs from `run`, `demo` and `replay` are stored in SQLite by default; use
  `--no-save` to skip persistence. The database path resolves from `--db`, then
  `OPHYDRA_DB`, then the platform data directory.
- `history list`, `history show`, `replay` and `export` return exit code `2`
  and an `error:` message on stderr for an invalid run id, a run that is not
  found, an unreadable/corrupt database, an unsupported future schema version,
  or a stored configuration snapshot that no longer validates.
- `replay` re-validates the stored snapshot through the full configuration
  compiler, policy authorization and adapter option validation before
  executing it again.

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
| `HistoryList` (`history list`) | [`schema/history-list.schema.json`](schema/history-list.schema.json) |
| `StoredRun` (`history show`) | [`schema/stored-run.schema.json`](schema/stored-run.schema.json) |

Schemas are versioned in their `$id` (`urn:ophydra:schema:<name>:1`).
`crates/ophydra-cli/tests/schema.rs` compares live CLI output and serialized
events against these files; any schema change must be paired with a contract
test update and a compatible change to this document.
