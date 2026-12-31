# Threat model (simulation milestones 0.1–0.6)

## Scope and assumptions

Ophydra is a deterministic, in-process simulation tool. It makes no outbound
network connections and handles no real credentials. Since v0.6.0, the
`ophydra serve` command optionally opens a **loopback-only, read-only** HTTP
listener for the local dashboard, JSON API and Prometheus metrics (ADR 0013);
all other commands remain offline. Phase 2/4 designs (live adapters, TLS,
plugins) are documents only and not active. The assets worth protecting are:

- integrity of the policy/authorization decision;
- confidentiality of any value that looks like a credential (including
  synthetic fixtures used to test redaction);
- integrity and determinism of results, events, stored history and reports;
- availability of the CLI when given malformed or hostile configuration input;
- integrity of the local SQLite history database and replay configuration
  snapshots;
- safety of rendered reports (HTML/CSV) opened in other tools;
- supply-chain integrity of dependencies (including bundled SQLite).

## Trust boundaries

| Boundary | Untrusted input | Controls |
|---|---|---|
| Configuration file → CLI | Arbitrary TOML text | Strict schema (`deny_unknown_fields`), typed identifiers, semantic validation, bounded numeric ranges, no panics on malformed input. |
| Configuration → engine | Plans/policies from callers | `ScopePolicy::authorize` returns `AuthorizedPlan`; engine requires it and re-validates adapter options. |
| Adapter → engine | `CheckResponse`, `AdapterError` | Typed classification; error messages sanitized; adapter panic isolated as `JoinError`; attempts bounded by concurrency, per-attempt timeout and total deadline. |
| Event/result → logs/output | Metadata, details | Centralized redaction (`SecretString`, `sanitize_text`, `sanitize_metadata`); JSON stdout kept separate from stderr logs. |
| CLI → SQLite history | Configuration snapshots, results, run ids | Versioned migrations (`PRAGMA user_version`), fail-closed on newer schemas, foreign keys, busy timeout, typed decode errors; replay re-validates snapshots through the normal compiler/policy/adapter checks. |
| Stored result → reports | Target ids, details, outcomes | HTML escaping and restrictive CSP; CSV quoting and formula-injection neutralization; no scripts or external resources in HTML. |
| Local browser/client → `ophydra serve` | HTTP requests, `Host` header, query strings, path segments | Loopback-only bind enforced before opening the database/socket; `Host` allowlist (`localhost`, `127.0.0.1`, `[::1]` with matching port); no CORS; read-only GET routes; bounded `limit` (1–200), non-negative integer `offset`, status/source allowlist filters and rejected unknown/duplicate query parameters; JSON errors without internal details; security headers on every response; HTML dashboard escapes all dynamic values and has no scripts/external resources. |
| Build → runtime | Crate dependencies | `Cargo.lock`, `cargo-deny` (advisories, licenses, bans, sources), `cargo-audit` evaluation in CI. |

## Threats and mitigations

### Unauthorized or out-of-scope execution

- **Threat:** a plan lists a target that was not explicitly authorized.
- **Mitigation:** default-deny allowlist in `ScopePolicy`; empty allowlist
  (`deny_all`) denies everything; the configuration compiler invokes
  authorization and reports `target_not_allowed`; the engine repeats
  authorization before any adapter call. Only `laboratory` mode can be
  deserialized.
- **Residual risk:** a future live adapter would need host/port-level scope
  controls that do not exist yet; live adapters are out of scope.

### Unbounded resource consumption

- **Threat:** a large plan or slow adapter exhausts tasks, memory or time.
- **Mitigation:** `ExecutionBudget` bounds attempts, concurrency, per-attempt
  time and total run time. The scheduler holds at most `max_concurrency`
  tasks, refuses more attempts than `max_attempts`, and enforces the total
  deadline by cancelling the run token. Simulated latency is capped
  (`latency_ms <= 60000`) and validated.
- **Residual risk:** a malicious adapter could allocate memory inside its own
  future; milestone 1 ships only the trusted simulator.

### Secret disclosure

- **Threat:** credentials or credential-like values leak into logs, events,
  errors or JSON.
- **Mitigation:** no real credentials are accepted or stored in milestone 1.
  `SecretString` redacts `Debug`/`Display`/`Serialize`. `AdapterError`
  sanitizes messages at construction, and event metadata is sanitized again.
  `sanitize_text` masks URL userinfo, sensitive assignments and control
  characters, and truncates long text. Tests assert that the synthetic fixture
  value and credential-like inputs never appear in CLI output, events or
  results.
- **Residual risk:** `sanitize_text` is a heuristic; unlabeled secrets in free
  text would not be detected. Adapters and future code must not place secrets
  into free-form messages. CLI config validation errors from TOML may echo
  fragments of the configuration file being validated; configuration files in
  milestone 1 contain no secrets.

### Spoofed or ambiguous outcomes

- **Threat:** a malformed, inconsistent or unavailable service is mistaken for
  an accepted or rejected test.
- **Mitigation:** adapters return `CheckResponse::Outcome` or
  `CheckResponse::Error(ErrorCategory)`. Errors map only to `inconclusive` or
  `skipped`, never to `passed` or `failed`. Engine timeouts, run-deadline
  interruptions and cancellations follow the same mapping and are covered by
  tests, including property tests over the classification table.
- **Residual risk:** none observed for the simulator; future real adapters
  must re-evaluate their response heuristics against misleading peers.

### Adapter failure or misbehaviour

- **Threat:** an adapter panics, hangs or returns bad configuration.
- **Mitigation:** configuration is validated before execution; each attempt
  runs in its own Tokio task and panics become `inconclusive`/`internal`
  findings; per-attempt timeouts and the run deadline drop hung futures;
  cancellation drops in-flight futures.
- **Residual risk:** a panic message might include adapter-internal data in
  the finding detail; tests check that the message is sanitized and contains
  no synthetic fixture value.

### Malformed input causing panic

- **Threat:** hostile TOML or identifiers crash the CLI.
- **Mitigation:** parsing returns typed errors converted to `ConfigIssue`s;
  identifier and label validation rejects bad input; no `unwrap`/`expect` in
  production parsing paths (only documented static invariants in adapter
  construction). CLI tests exercise syntax errors, schema violations, unknown
  values and missing files.

### Persistence, replay and report injection

- **Threat:** a tampered or corrupted history database injects a malicious
  configuration snapshot or malicious text into reports; a replayed snapshot
  bypasses policy; reports execute script or spreadsheet formulas when opened.
- **Mitigation:** SQLite schema is versioned and future versions fail closed;
  decoding errors are reported instead of guessed. `replay` never trusts the
  snapshot blindly: it re-parses TOML, checks strict schema and semantics,
  re-authorizes through `ScopePolicy` (including allowlist and attempt budget)
  and validates adapter options before execution. HTML reports escape every
  dynamic value (`& < > " '`) and embed `default-src 'none'; style-src
  'unsafe-inline'` with no scripts or external URLs. CSV fields are quoted and
  values starting with `=`, `+`, `-`, `@`, tab or CR are prefixed with `'`.
  Unit and CLI tests cover corruption, unknown schemas, missing runs,
  replay linking and injection strings.
- **Residual risk:** the SQLite file is stored locally with operating-system
  default file permissions under the user's data directory or the path given
  with `--db`. The database contains only synthetic simulation data and
  validated non-secret configuration; no real credentials are stored. A local
  attacker who can write the database can already modify the user's files and
  binary, which is outside the threat model. HTML reports are self-contained
  but should still be opened in a current browser.

### Local HTTP API, dashboard and metrics (v0.6.0)

- **Threat:** remote or LAN exposure of the local history, or a non-loopback
  bind accidentally enabled.
- **Mitigation:** `ophydra serve --bind` is rejected with exit code `2` unless
  the address is loopback; the default is `127.0.0.1:7878`. There is no TLS or
  authentication because the listener is not reachable off-host. Remote
  access would require a separate reviewed design.
- **Threat:** DNS rebinding or a malicious website fetching the local API
  through the user's browser (cross-origin reads/writes).
- **Mitigation:** every request must present a `Host` of `localhost`,
  `127.0.0.1` or `[::1]` (optional port must match the listener); no CORS
  headers are emitted; only `GET` routes exist (no write, delete, replay or
  execution endpoints), so even a cross-origin simple request cannot mutate
  state or trigger audits.
- **Threat:** stored text (finding details, ids) injects script into the
  dashboard or API report HTML.
- **Mitigation:** the dashboard is server-rendered with all dynamic values
  escaped via `html_escape`, contains inline CSS only (no JavaScript or
  external URLs) and every response carries CSP
  `default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none';
  base-uri 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer` and `Cache-Control: no-store`. HTML reports
  reuse the `ophydra-report` escaping/CSP renderer.
- **Threat:** unbounded query parameters or unsupported paths cause resource
  exhaustion or information disclosure.
- **Mitigation:** `/api/runs` accepts only `limit` in `1..=200` (default 20),
  `offset` as a non-negative integer (`u32`), `status` in the
  `ExecutionStatus` allowlist and `source` in the `RunSource` allowlist, with
  unknown, duplicate or malformed parameters rejected before any store query;
  run ids must parse as `AuditRunId` UUIDs; report formats are an explicit
  allowlist; error responses use a generic `{"error":{"code","message"}}` shape
  and internal store failures are logged without paths or details; the
  dashboard is capped at 50 runs. `/api/version` and `/api/capabilities` expose
  only static build/API metadata.
- **Residual risk:** any local process or user with access to the loopback
  interface can read the same synthetic simulation history available to the
  local CLI; this matches the existing local-file trust model and the database
  contains no real credentials. Browser-based attack resistance depends on the
  `Host`/CSP protections above and on using a current browser. The API is not a
  multi-user service and does not defend against a malicious local operator who
  can already run code as the same user.

### Supply chain

- **Threat:** vulnerable or incompatible dependency.
- **Mitigation:** minimal dependency tree (no TLS, regex, async HTTP client or
  external frontend assets; the local server adds `axum`/Hyper HTTP/1 parsing
  and reuses the existing Tokio and SQLite dependencies), committed
  `Cargo.lock`, pinned toolchain, `cargo deny check` (advisories, license
  allowlist, banned wildcards, source restrictions) in CI.

## Explicit non-goals for the simulation milestones

- Preventing misuse of future live auditing features; those are gated behind
  a separate security and authorization review.
- Hardening against a malicious local operator who can modify the binary or
  configuration by design.
- Side-channel or traffic analysis resistance.
- Multi-user isolation, persistence security and network service hardening.
- Remote (non-loopback) access, authentication, TLS or write/execution
  endpoints for the local API; these require a separate ADR and review.

## Future review triggers

A new threat-model review is required before: adding any live network/TLS code,
accepting credential material, exposing the API/dashboard beyond loopback,
adding write/execution API endpoints, supporting dynamic plugins, or changing
`ExecutionMode`. The proposed gates in ADR 0010 (live adapters and scope policy
v2), ADR 0011 (TLS abstraction) and ADR 0012 (plugin/extensibility model) are
not active; accepting any of them requires an explicit maintainer decision and
an updated threat model. ADR 0009 is implemented as metadata and
interface-versioning checks only, and the network scope data model is inert and
default-deny; neither adds network capability. ADR 0013 is implemented as the
loopback-only, read-only local API/dashboard/metrics described above and does
not add outbound network access or audit execution over HTTP.

Persistence was added in v0.3.0 with the controls above (synthetic data only,
versioned schema, re-validated replay, escaped reports); it does not by itself
authorize storing real credentials, which remains out of scope.
