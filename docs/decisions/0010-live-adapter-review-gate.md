# ADR 0010: Live adapter security and authorization review gate

- **Status:** Accepted as the Phase 6 security and authorization design; Phase 6C delivered the foundation, Phase 6D delivered the reviewed wave-1 `http`/`ssh` adapters, Phase 6E delivered lazy streaming multi-credential input (v0.9.0), Phase 6F hardened/fuzzed the credential path (v0.10.0) and Phase 7 added the reviewed wave-2 control-only `ftp` adapter (v0.11.0)
- **Date:** 2026-12-30 (decision package closed 2026-12-31)
- **Phase:** 2 (Protocol architecture) / 6 (Live auditing)
- **v0.4.0 note:** the inert default-deny network scope data model (`HostPattern`,
  `IpCidr`, `PortRange`, `NetworkTransport`, `NetworkGrant`, `NetworkScope`,
  attached to `ScopePolicy` via `with_network_scope`) is implemented in
  `ophydra-core::scope` with validation and authorization tests. No network code
  consumes it yet.
- **Phase 6 decision package (2026-12-31):** the maintainer explicitly approved live auditing
  under the controls below and in ADR 0011/ADR 0014. The project brief is
  amended only to permit **user-supplied** credentials and bounded verification
  workflows; bundled dictionaries/credential lists, downloads, stealth,
  lockout evasion, proxy rotation and unauthenticated bulk probing remain
  forbidden. Phase 6 code has not landed yet.

## Context

The original project brief required any live protocol adapter to undergo a
separate security and authorization review before implementation, with the
first release operating exclusively in simulation mode. `ExecutionMode`
currently has only `Laboratory` and no network/TLS code is linked.

This ADR defines the gate and the scope-policy design that must be implemented
before live adapters can ship. Accepting this design does **not** approve any
specific adapter; each adapter still requires its own review and approval.

## Non-negotiable boundaries

The following remain out of scope regardless of this gate:

- bundled password dictionaries or credential lists, automatic downloading of
  lists, credential stuffing or spraying, and unauthenticated bulk probing;
- lockout avoidance, CAPTCHA/MFA bypass, stealth/anti-detection, tampering with
  rate limits, proxies/rotating egress and external target scanning;
- reaching targets that are not explicitly present in the configured
  `network_scope`, and any implicit default-allow behaviour;
- storing credentials in TOML plans, SQLite history, events, findings, reports,
  API responses or replay snapshots.

Live mode is limited to explicit, authorized, rate-limited verification with
credentials supplied by the operator through the mechanisms in ADR 0014.

## Decision

### Execution mode and authorization gates

- Add `ExecutionMode::Network` (serialized as `"network"`). Laboratory mode
  remains the default and is unchanged.
- Network mode requires all of the following:
  1. `[authorization] confirmed = true` in the configuration;
  2. a non-empty `[network_scope]` allowlist with explicit hosts/CIDRs, ports
     and transports (`tcp`/`tls`);
  3. the CLI flag `--authorized` passed to `ophydra run` for live execution.
- `config validate` and a dry-run inspection may work without `--authorized`,
  but they must never open network connections. Execution without every gate
  fails closed before any adapter is invoked.
- The engine revalidates each target against `network_scope` immediately before
  every attempt, not only in the CLI/config compiler. Hostname grants
  authorize only that hostname; IP/CIDR grants require every resolved address
  to remain inside the grant.
- Authorization confirmation is an operator acknowledgement, not proof of legal
  authorization; the operator remains responsible for having permission to
  test the targets. An optional non-secret engagement/ticket reference may be
  recorded for auditability and is safe to persist.

### Scope policy v2 (`ScopePolicy`)

- Explicit allowlist entries for exact hostname, constrained DNS suffix,
  IP/CIDR, ports and transport (`tcp`/`tls`).
- Wildcards over arbitrary hosts, empty allowlists and implicit
  localhost/link-local/cloud-metadata ranges are rejected unless explicitly
  listed.
- Rate limits, budgets, deadlines and circuit breaking apply per target and
  globally as described below.
- Cancellation must stop new attempts immediately and close active connections
  within the bounded shutdown rules of ADR 0005.
- No adapter may bypass the policy layer or open connections during
  `validate_config`.

### Budgets, pacing and lockout safety

- `[budget] max_concurrency`: global maximum concurrent attempts, default `4`,
  configurable `1..=64`.
- `[network_scope] min_interval_ms`: minimum spacing between attempts against
  the same target, default `1000`, configurable `0..=60000`; values below `100`
  are accepted with an explicit warning because they are intended for local
  laboratory/benchmark use only.
- One concurrent attempt per target by default (per-target serialization), even
  when the global concurrency allows work on multiple targets.
- `max_attempts` is mandatory in network mode; per-attempt and total deadlines
  remain enforced by the engine.
- A per-target circuit breaker stops further attempts when a reviewed adapter
  detects lockout or rate-limit signals (for example HTTP `423`/`429`, FTP
  `421`, or protocol-specific lockout messages). It must never retry in a way
  designed to evade a lockout.
- Credential handling, connection reuse and stopping rules follow ADR 0014.

### Secrets, persistence and replay

- Credentials are supplied only through the approved sources in ADR 0014;
  never in TOML plans or command-line password arguments by default.
- Credentials must never appear in debug logs, events, findings, panic
  messages, HTML/CSV/JSON reports, API responses, configuration snapshots or
  replay records. Adapters use `SecretString`/redaction helpers and sanitized
  adapter errors.
- Live runs are persisted with a redacted configuration snapshot (credentials,
  credential paths and secret-like fields removed) and redacted findings by
  default. `--no-save` remains available.
- Replay of live runs is disabled in the MVP: no automatic re-contact with real
  targets. The local read-only API/dashboard can display redacted history only
  and never executes audits.

### TLS

TLS follows ADR 0011: `rustls`, verification always enabled, optional per-target
`ca_file` for private/test CAs, no insecure verifier in production paths.

### Registration and crate boundary

- Live runtime and built-in adapters live in the dedicated `ophydra-net` crate,
  statically compiled and registered through `AdapterRegistry`; no dynamic
  plugins or out-of-process loading (ADR 0012 Stages 2–3 remain closed).
- `ophydra-core` remains pure domain/policy code without Tokio or network/TLS
  dependencies; `ophydra-engine` remains orchestration; `ophydra-cli` composes
  the registry.
- `ophydra-net` is the eighth publishable crate; the first publication
  requires a temporary crates.io token registered in the sensitive-data
  process and removed afterwards, after which Trusted Publishing applies.

### Protocol waves

- **Wave 1:** `http` (Basic and Form GET/POST over HTTP/HTTPS) and `ssh`.
- **Wave 2:** `ftp`, `smb`, `rdp`, and database protocols.
- Each adapter requires its own review, metadata, classification tests,
  conformance coverage, local-lab tests and release notes before activation.

## Gate checklist (required before any live adapter code ships)

1. **Written authorization and scope:** documented authorized target set,
   ports, protocols, accounts and time window; abuse and misuse analysis.
2. **Threat-model update:** new assets, trust boundaries, network attack
   surface, credential handling, logging/redaction and failure modes in
   `docs/threat-model.md` (design completed; update per adapter).
3. **Contract compliance:** adapter contract v2 (ADR 0009), live capability
   metadata (`simulated = false`, `network_access = true`, transport,
   authentication, determinism, risk flags, check modes) and versioned
   interface.
4. **Classification review:** protocol response classification table with
   false-positive/false-negative and misleading-peer tests; errors never map to
   `passed`/`failed`.
5. **Transport security:** TLS per ADR 0011 where credentials or session data
   cross the network; certificate validation cannot be disabled in production
   paths.
6. **Resource and pacing controls:** bounded concurrency, deadlines, rate
   limits and lockout-aware circuit breaking tested under concurrency.
7. **Secret handling:** no credentials in logs, events, findings, reports,
   SQLite, panic output or config snapshots; credential sources reviewed under
   ADR 0014.
8. **Cancellation and shutdown:** future-drop cancellation and bounded
   shutdown verified against a deliberately hanging mock server.
9. **Tests without external targets:** loopback mock-server/lab integration
   tests in CI; no real external targets, public hosts or third-party services
   in CI or fixtures.
10. **Conformance and fuzzing:** `ophydra-conformance` coverage for the adapter
    and fuzz targets for new parsers.
11. **Maintainer approval:** an accepted adapter-specific ADR or documented
    review record naming the adapter, scope, limits, review date and approver,
    with release notes stating live mode is opt-in.
12. **Release activation:** live mode is activated in a release only after the
    checklist above and CI/security review are green; release notes document
    the activation and the runtime gates (`mode = "network"`, confirmed
    authorization, explicit scope and `--authorized`).

## Review and revocation process

1. Proposal issue/draft ADR for a new adapter (no code or with loopback-only
   mock tests).
2. Security review against the checklist above; findings recorded in the ADR
   or review record.
3. Maintainer decision: reject, request changes, or accept the adapter with
   explicit constraints.
4. Implementation with loopback/lab tests only.
5. Release activation after checks are green.
6. If a vulnerability or misuse issue appears, revoke live activation in the
   next release, document it in `SECURITY.md`/`CHANGELOG.md` and rotate any
   affected credentials through the maintainer's sensitive-data process.

## Consequences

- Simulation remains the default; Phases 6C/6D/6E implement opt-in network
  mode, reviewed wave-1 adapters and streaming credentials. Each additional
  adapter still requires review.
- Live work has explicit, public, reviewable criteria and cannot land
  silently through a normal pull request.
- The brief is explicitly amended to allow user-supplied credentials under
  ADR 0014, while bundled lists, lockout evasion, stealth and unauthenticated
  probing remain prohibited.
- The gate is deliberately conservative because authorization and
  classification mistakes in this domain have real-world consequences.

## Implementation notes (v0.7.0 — Phase 6C foundation)

- `ExecutionMode::Network`, top-level `[authorization]` (`confirmed`, optional
  non-secret `reference`) and `[network_scope]` (default `min_interval_ms =
  1000`, grants validated, range `0..=60000`) are implemented in
  `ophydra-core`.
- `ScopePolicy` requires confirmed authorization, a non-empty scope and
  `max_concurrency <= 64` in network mode, carries the authorized
  `NetworkScope` into `AuthorizedPlan`, and exposes target/endpoint
  authorization.
- `ProtocolAdapter::network_target(options)` defaults to `None` for simulated
  adapters; live adapters must return a validated `NetworkTarget`.
- `ophydra-engine` rejects lab/network capability mismatches, missing
  endpoints and out-of-scope endpoints during validation, revalidates scope
  before each attempt, serializes per endpoint, enforces `min_interval_ms`, and
  opens a per-endpoint circuit breaker on `ErrorCategory::RateLimited`.
- CLI `run` requires `--authorized` for network mode; `config validate` checks
  mode/endpoint compatibility without connecting; replay of network runs is
  rejected. Phase 6D (below) then adds the reviewed wave-1 adapters and
  static CLI registration.

## Implementation notes (v0.8.0 — Phase 6D wave 1)

- `ophydra-net` adds verified `rustls` TLS (`webpki-roots` + optional `ca_file`)
  and the built-in `http` (Basic/Form GET/POST HTTP/HTTPS) and `ssh` (password
  auth with required host-key verification via known_hosts/fingerprint)
  adapters; both declare live metadata, require a runtime credential and are
  statically registered in `ophydra-cli`.
- `Credential` in `ophydra-core::credentials` is non-serializable and redacts
  `Debug`/`Display`; `CheckRequest.credential`, `ExecutionContext.network_scope`,
  `ProtocolAdapter::requires_credential`, `Engine::run_with_credential` and
  `EngineError::CredentialRequired` wire runtime credentials without persisting
  them.
- CLI `run --user <USER> --password-file <PATH>` supplies one credential for
  network mode (streaming lists/pairs and `--show-credentials` follow in
  Phase 6E, below).

## Implementation notes (v0.9.0 - Phase 6E streaming credentials)

- `ophydra-core::credentials` adds `CredentialSource`/`CredentialCursor` traits
  and `CredentialSourceError` (messages never include credential values).
  `Engine::run_with_credentials` validates a non-empty source and schedules one
  lazy cursor per target; `RunOutcome` returns accepted `DiscoveredCredential`s
  in memory only.
- Scheduler advances a target's cursor only on a definitive `failed`; accepted
  credentials stop the target by default (`continue_after_found` continues);
  non-definitional errors stop that target; `rate_limited` opens the
  per-endpoint breaker; the global `max_attempts` budget caps total expanded
  attempts across targets and marks unfinished targets `budget_exhausted`.
- CLI `run` accepts `--user`/`--user-file` with `--password-file` or single
  `--password-stdin`, or `--pair-file` (`--pair-format colon|csv|tsv`), with
  UTF-8 BOM/CRLF/CR/LF normalization, blank/`#` comment skipping, 4096-byte
  line and bounded 4096-entry `--deduplicate` caches, and control-character
  rejection. `--continue-after-found` and `--show-credentials` are network-mode
  only; `--show-credentials` emits ephemeral stdout only (JSON
  `discovered_credentials`), never history/reports/events/logs.

## Implementation notes (v0.11.0 - Phase 7 wave-2 FTP adapter review)

- `FtpAdapter` (`ftp`) in `ophydra-net` adds strict `{ host, port }` options,
  contract v2 live metadata (`TransportKind::Tcp`, password auth), required
  runtime credential, scope-checked `connect_tcp`, 30 s connect / 10 s IO
  timeouts and cancel-safe socket drop. It performs only control-channel
  `USER`/`PASS` and never sends data-channel commands or transfers files;
  plaintext FTP is restricted to explicitly authorized legacy targets/local
  lab.
- Response parsing is bounded (16 KiB total, 64 lines) and classifies `220`
  greeting/`230` accepted, `430`/`530` rejected, `421` rate-limit/lockout
  (`rate_limited`, opening the per-endpoint breaker), `4xx` unavailable and
  `5xx`/malformed/unexpected protocol errors; credential username/password
  control characters and overlong values are rejected before connecting.
- Loopback tests cover accepted/rejected, multiline greeting, `421` banner and
  PASS, malformed replies and injection rejection; CLI registers `ftp`
  statically; `lab/ftp` is a synthetic control-only Python lab service with
  Compose wiring, smoke support, benchmark support and loopback local
  verification. Docker/Hydra validation is tracked in repository issues.
