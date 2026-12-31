# Threat model (simulation milestones and accepted Phase 6 live design)

## Scope and assumptions

Current releases are deterministic, in-process simulation tools. They make no
outbound network connections and handle no real credentials. Since v0.6.0, the
`ophydra serve` command optionally opens a **loopback-only, read-only** HTTP
listener for the local dashboard, JSON API and Prometheus metrics (ADR 0013);
all other commands remain offline.

On 2026-12-31 the maintainer accepted the Phase 6 live-mode design in ADR 0010
(authorization/scope gate), ADR 0011 (`rustls` TLS) and ADR 0014 (credential,
pacing and laboratory policy). **Phase 6C** landed the network-mode
configuration/policy gates, engine scope/pacing/circuit-breaker enforcement
and TCP runtime; **Phase 6D** adds verified `rustls` TLS, built-in `http` and
`ssh` password adapters and static CLI registration; **Phase 6E** adds lazy
multi-credential streaming (`--user`/`--user-file` + password file/stdin or
pair file), bounded deduplication, stop-on-first-success/continue, a global
`max_attempts` cap and ephemeral `--show-credentials`. **Phase 7** adds the
wave-2 `ftp` adapter: a control-only plaintext `USER`/`PASS` check with strict
options, bounded multiline reply parsing and no data-channel commands or file
transfers. Live mode is opt-in and requires explicit
authorization/scope/credential; simulation remains the default. The assets
worth protecting are:

- integrity of the policy/authorization decision and scope allowlist;
- confidentiality of credential material, credential files and any real target
  details supplied for live runs;
- integrity and determinism of results, events, stored history and reports;
- availability of the CLI and of authorized targets (no lockout/DoS through
  uncontrolled pacing);
- availability of the CLI when given malformed or hostile configuration input;
- integrity of the local SQLite history database and replay configuration
  snapshots;
- safety of rendered reports (HTML/CSV) opened in other tools;
- supply-chain integrity of dependencies (including bundled SQLite and future
  TLS/SSH crates).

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
| Credential input → CLI (Phase 6D/6E delivered) | User-supplied `--user`/`--user-file`, password files/stdin, pair files (colon/CSV/TSV) | Passwords only via file/stdin (never argv); files are UTF-8, normalized for BOM/line endings, skip blank/`#` comments, reject control characters and lines >4096 bytes; Cartesian product streamed lazily with per-target cursors and bounded 4096-entry dedup cache; `max_attempts` caps total attempts; `Credential`/cursors redact `Debug`/`Display` and errors omit values; runtime injection via `CheckRequest.credential`; adapter details never include credentials. `--show-credentials` is explicit stdout-only and ephemeral. |
| CLI/engine → authorized network targets (Phase 6C/6D/6E, Phase 7 FTP delivered) | Remote service banners, certificates, protocol responses | `mode = "network"` + `confirmed = true` + non-empty `network_scope` + `--authorized`; policy/compiler/engine reject lab/network mode mismatches, missing endpoints, missing credentials and out-of-scope endpoints and revalidate scope before every attempt; scheduler serializes per endpoint with `min_interval_ms` pacing and rate-limit circuit breaker; `ophydra-net` resolves/connects only scope-authorized endpoints; `rustls` verification always enabled with pinned `webpki-roots`/optional `ca_file`; SSH verifies host keys via known_hosts/fingerprint; FTP is control-only plaintext (`USER`/`PASS`, no data channel/file transfer), rejects control characters in credentials, limits replies to 16 KiB/64 lines and maps `421` to `rate_limited`; no plugins. |
| Live lab/benchmark → targets (Phase 6B/7 delivered) | Synthetic credentials, local containers | `lab/` Compose services bind host ports to `127.0.0.1`; HTTP server suppresses request logging (GET-form credentials stay out of logs); SSH permits only two synthetic users; control-only FTP server suppresses error/credential logging and accepts only two synthetic users; standard images only; official Hydra container is an optional profile on the Compose network; no AGPL/GPL code copied; no external targets in CI. |
| Build → runtime | Crate dependencies | `Cargo.lock`, `cargo-deny` (advisories, licenses, bans, sources), `cargo-audit` evaluation in CI. |

## Threats and mitigations

### Unauthorized or out-of-scope execution

- **Threat:** a plan lists a target that was not explicitly authorized.
- **Mitigation:** default-deny allowlist in `ScopePolicy`; empty allowlist
  (`deny_all`) denies everything; the configuration compiler invokes
  authorization and reports `target_not_allowed`; the engine repeats
  authorization before any adapter call. Phase 6C implements `network` mode
  behind `[authorization] confirmed = true`, a non-empty `network_scope` and
  `--authorized`; network adapters must declare endpoints via
  `ProtocolAdapter::network_target`, and policy/CLI validation plus the engine
  reject lab/network mode mismatches, missing endpoints and out-of-scope
  endpoints. The scheduler revalidates scope before each attempt and
  `ophydra-net` connects only resolved addresses from authorized endpoints.
- **Residual risk:** live `http`/`ssh`/`ftp` adapters are opt-in and require
  explicit flags/scope/credential, but an operator with valid machine access
  can still run them; authorization confirmation is not proof of legal
  permission. FTP sends credentials in plaintext on the control channel and has
  no TLS/FTPS option in wave 2; it is intended only for explicitly authorized
  legacy targets or the loopback synthetic lab. Credential lists are supplied
  by the operator and streamed lazily; further protocol adapters and any
  credential-model changes remain future reviewed work.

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
- **Mitigation:** current releases accept and store no real credentials; live
  credential handling is governed by ADR 0014 and listed below. `SecretString`
  redacts `Debug`/`Display`/`Serialize`. `AdapterError`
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

### Accepted live-mode design (Phase 6, not yet implemented)

These controls are recorded in ADR 0010/0011/0014 and must be implemented and
tested before live mode activates. No current release has outbound network or
TLS code.

- **Threat:** an operator or misconfigured plan contacts targets outside the
  authorized scope, including through DNS changes/rebinding or implicit
  localhost/metadata ranges.
- **Mitigation:** `ExecutionMode::Network` requires `[authorization]
  confirmed = true`, a non-empty explicit `[network_scope]` (host/suffix/IP/
  CIDR, ports, transport) and `--authorized`; empty/default-deny scopes and
  implicit ranges are rejected. The engine revalidates each target and every
  resolved address before each attempt. The local API/dashboard remains
  read-only and cannot execute audits. Cancellation stops new attempts and
  closes sockets.
- **Residual risk:** confirmation is an acknowledgement, not proof of legal
  authorization; the operator remains responsible for permission. A compromised
  local binary or a malicious operator with valid credentials for the machine
  is outside the threat model.
- **Threat:** credentials or credential files leak into logs, events, reports,
  SQLite history, replay snapshots, API responses or process listings.
- **Mitigation:** passwords are supplied through files/stdin, not argv by
  default; the credential product is generated lazily through independent
  per-target cursors with bounded line length and bounded dedup cache; the
  global `max_attempts` budget caps expansion; `SecretString`/centralized
  redaction and credential errors never include values; live config snapshots
  contain no CLI credentials or file paths; findings, events, reports and
  history contain no raw credentials; `--show-credentials` is explicit and
  ephemeral stdout-only (JSON `discovered_credentials`); replay of live runs is
  disabled in the MVP. No bundled lists or automatic downloads exist.
- **Residual risk:** credential files remain on disk under the operator's
  filesystem permissions; heuristic redaction cannot detect an unlabeled
  secret placed in an adapter's free-form text. FTP transmits credentials in
  plaintext to the authorized target; there is no on-wire confidentiality and
  no FTPS support in wave 2. Adapter reviews and tests must enforce
  sanitization and operators must restrict FTP to the loopback lab or explicit
  authorized legacy targets.
- **Phase 7 FTP adapter review (v0.11.0):** `FtpAdapter` lives in `ophydra-net`
  with strict `{ host, port }` options, contract v2 live metadata
  (`TransportKind::Tcp`, password auth), scope-checked `connect_tcp`, overall
  connect/IO timeouts and cancel-safe drop semantics. It parses bounded FTP
  replies (16 KiB total, 64 lines), validates usernames/passwords against
  control characters and command injection, classifies `230` accepted,
  `430`/`530` rejected, `421` rate-limited/lockout (opens circuit breaker),
  `4xx` unavailable and `5xx`/unexpected protocol errors, and never sends
  data-channel commands or transfers files. Loopback tests cover accepted,
  rejected, multiline greeting, `421`, malformed replies and injection before
  connect; the CLI statically registers `ftp` and the lab adds a synthetic
  control-only FTP service. Docker/Hydra execution remains external validation
  tracked in repository issues.
- **Threat:** uncontrolled concurrency or retries lock out accounts or degrade
  authorized services.
- **Mitigation:** `max_concurrency` (default 4, range 1–64) and
  `min_interval_ms` (default 1000, range 0–60000 with warnings below 100) are
  configurable and enforced by the Phase 6C scheduler; per-endpoint attempts are
  serialized and spaced, `max_attempts` is mandatory, and a per-endpoint
  circuit breaker opens on `rate_limited` errors (mapped to `skipped`) so
  pending targets for that endpoint are not launched; no stealth, jitter, proxy
  rotation or lockout-evasion retries.
- **Residual risk:** detection of lockout is protocol-specific and best effort
  (Phase 6D adapters must classify lockout/rate-limit responses as
  `rate_limited`); low `min_interval_ms` values are intended only for local
  lab/benchmark use.
- **Phase 6C/6D/6E status:** runtime/scope/pacing/breaker, TLS verification,
  HTTP Basic/Form and SSH password adapters, host-key verification, lazy
  streaming credential sources (single/user files/pair files/stdin), bounded
  deduplication, stop/continue semantics, attempt-budget capping and ephemeral
  `--show-credentials` are implemented and covered by loopback/budget tests.
  Phase 7 adds the control-only plaintext FTP adapter with the same scope,
  pacing, credential, budget and redaction controls.
- **Phase 6F hardening review (v0.10.0):** pure credential pair parsing and
  username/password validation moved into `ophydra-core::credentials` and
  added as the `credential_pairs` cargo-fuzz target alongside the existing
  config/sanitization/identifier targets; CLI credential parsing tests cover
  BOM/CRLF/CR normalization, comments/blanks, size/UTF-8/control limits,
  colon/CSV/TSV quoting, bounded deduplication and redacted errors; loopback
  HTTP tests cover streaming files/stdin, ephemeral display and history/export
  non-persistence; engine tests cover multi-credential budgets, breaker and
  cancellation interactions. Local review found no new critical/high issue
  beyond the operator-authorization and heuristic-redaction residuals already
  listed here. Docker Compose lab validation, Hydra comparison benchmarks and
  live end-to-end lab checks cannot run without Docker/Hydra and remain
  tracked in the repository issues (see `lab/README.md`); they are not claimed
  as locally verified.
- **Threat:** TLS misconfiguration or a vulnerable crypto/SSH dependency
  exposes credentials or breaks cross-platform builds.
- **Mitigation:** `ophydra-net` uses `rustls` with verification always enabled,
  pinned `webpki-roots` and optional per-target `ca_file` for lab/private CAs;
  no insecure verifier or accept-any flag; SSH uses pure-Rust `russh` with
  required known_hosts/fingerprint host-key verification; `cargo deny`, MSRV
  1.89, local TLS CA/negative-certificate tests and local SSH server tests
  apply. Core/engine/simulator remain free of network/TLS dependencies.
- **Threat:** hostile or misleading service responses cause false `passed`/
  `failed` results or parser crashes.
- **Mitigation:** each live adapter requires a reviewed response-classification
  table, false-positive/negative tests, conformance coverage, parser fuzzing
  where new parsers are added, timeouts and panic isolation; errors never map
  to `passed`/`failed`.
- **Threat:** comparison lab or CI accidentally contacts real targets or
  copies AGPL/GPL code.
- **Mitigation:** `lab/` Compose services bind loopback or an isolated network
  with synthetic credentials; CI uses deterministic loopback mocks (Rust mock
  HTTP/TLS/SSH/FTP servers); Hydra is invoked only as an external process/container
  for manual benchmarks; no Hydra (AGPL-3.0) or Legba (GPL-3.0)
  code/config/fixtures are copied.

### Supply chain

- **Threat:** vulnerable or incompatible dependency.
- **Mitigation:** minimal dependency tree (no TLS or async HTTP client in
  current releases; the local server adds `axum`/Hyper HTTP/1 parsing and
  reuses the existing Tokio and SQLite dependencies; Phase 6 will isolate
  `rustls`/SSH crates in `ophydra-net`), committed `Cargo.lock`, pinned
  toolchain, `cargo deny check` (advisories, license allowlist, banned
  wildcards, source restrictions) in CI.

## Explicit non-goals

- Proving legal authorization; the confirmation flag is an acknowledgement and
  the operator is responsible for having permission to test targets.
- Preventing an operator with valid machine access from misusing the binary or
  configuration by design.
- Lockout avoidance, CAPTCHA/MFA bypass, stealth/anti-detection, proxy
  rotation, bundled dictionaries/credential lists or unauthenticated bulk
  probing.
- Hardening against a malicious local operator who can modify the binary or
  configuration by design.
- Side-channel or traffic analysis resistance.
- Multi-user isolation, persistence security and network service hardening.
- Remote (non-loopback) access, authentication, TLS or write/execution
  endpoints for the local API; these require a separate ADR and review.

## Future review triggers

A new threat-model review and explicit maintainer decision are required before:
activating additional live adapters/releases, changing the credential model
(for example adding transformations or more credential sources), relaxing
pacing/lockout limits, changing trust-store/`rustls` choices, exposing the
API/dashboard beyond loopback, adding write/execution API endpoints,
supporting dynamic plugins, or changing `ExecutionMode`. ADR 0010, ADR 0011
and ADR 0014 are accepted; Phases 6C/6D/6E implement the runtime/config/scope/
pacing/breaker foundation, verified TLS, wave-1 HTTP/SSH adapters, wave-2 FTP
control-only adapter, lazy streaming credential sources, bounded deduplication
and ephemeral `--show-credentials`; Phase 6F adds credential-parser fuzzing,
benchmark harness/documentation and a local hardening review, with external
Docker/Hydra validation tracked in repository issues. ADR 0012 Stages 2-3
(manifest discovery, out-of-process plugins,
optional WASM) remain **Proposed** and inactive. ADR 0013 is implemented as the
loopback-only, read-only local API/dashboard/metrics described above and does
not add outbound network access or audit execution over HTTP.

Persistence was added in v0.3.0 with the controls above (synthetic data only,
versioned schema, re-validated replay, escaped reports); live runs may be
persisted only with redacted configuration/findings and no replay in the MVP.
Live runs in 6D/6E contain no credential or credential-file path in the config
snapshot because credentials are supplied only through CLI flags/files/stdin.
`--show-credentials` adds an ephemeral top-level `discovered_credentials`
array to the current stdout JSON (or human lines); it is never written to
history, reports, events or logs.
