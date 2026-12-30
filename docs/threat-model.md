# Threat model (milestone 1)

## Scope and assumptions

Milestone 1 is a deterministic, in-process simulation tool. It makes no network
connections, opens no listening sockets and handles no real credentials. The
assets worth protecting are therefore:

- integrity of the policy/authorization decision;
- confidentiality of any value that looks like a credential (including
  synthetic fixtures used to test redaction);
- integrity and determinism of results and events;
- availability of the CLI when given malformed or hostile configuration input;
- supply-chain integrity of dependencies.

## Trust boundaries

| Boundary | Untrusted input | Controls |
|---|---|---|
| Configuration file → CLI | Arbitrary TOML text | Strict schema (`deny_unknown_fields`), typed identifiers, semantic validation, bounded numeric ranges, no panics on malformed input. |
| Configuration → engine | Plans/policies from callers | `ScopePolicy::authorize` returns `AuthorizedPlan`; engine requires it and re-validates adapter options. |
| Adapter → engine | `CheckResponse`, `AdapterError` | Typed classification; error messages sanitized; adapter panic isolated as `JoinError`; attempts bounded by concurrency, per-attempt timeout and total deadline. |
| Event/result → logs/output | Metadata, details | Centralized redaction (`SecretString`, `sanitize_text`, `sanitize_metadata`); JSON stdout kept separate from stderr logs. |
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

### Supply chain

- **Threat:** vulnerable or incompatible dependency.
- **Mitigation:** minimal dependency tree (no TLS, database, networking, regex
  or HTTP crates), committed `Cargo.lock`, pinned toolchain,
  `cargo deny check` (advisories, license allowlist, banned wildcards, source
  restrictions) in CI.

## Explicit non-goals for milestone 1

- Preventing misuse of future live auditing features; those are gated behind
  a separate security and authorization review.
- Hardening against a malicious local operator who can modify the binary or
  configuration by design.
- Side-channel or traffic analysis resistance.
- Multi-user isolation, persistence security and network service hardening.

## Future review triggers

A new threat-model review is required before: adding any network/TLS code,
accepting credential material, adding persistence, exposing an API/dashboard,
supporting dynamic plugins, or changing `ExecutionMode`.
