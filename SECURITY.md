# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x (milestone 1, simulation-only) | Yes |

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub Security
Advisories ("Report a vulnerability" in the repository Security tab) rather
than opening a public issue. Include:

- affected version or commit;
- reproduction steps or a minimal proof of concept;
- impact assessment;
- whether the issue involves a bypass of policy, redaction, classification,
  cancellation, deadlines or parser robustness.

Do not include real credentials, tokens or personal data in reports. Use
synthetic examples.

## Scope

Milestone 1 is a deterministic, in-process simulation tool. It performs no
network access and handles no real credentials. In-scope examples:

- bypassing `ScopePolicy` authorization or execution budgets;
- mapping an error/timeout/malformed response to `passed` or `failed`;
- leaks of `SecretString`, synthetic fixture values or credential-like values
  into stdout, stderr, events, errors or JSON;
- panics or unbounded resource use caused by malformed configuration;
- adapter panics or hangs that escape engine isolation;
- dependency vulnerabilities (also tracked by `cargo-deny`).

Out of scope: issues that require modifying the binary or configuration
outside the documented contracts, and anything related to live network
auditing (not implemented in this milestone).

## Security design summary

- Default-deny target allowlist and laboratory-only execution mode.
- Policy authorization produces an `AuthorizedPlan` required by the engine.
- Errors are categorized and never classified as legitimate `passed`/`failed`
  outcomes.
- Bounded concurrency, per-attempt timeouts, total run deadline and future-drop
  cancellation.
- Centralized redaction rules and `SecretString`.
- `#![forbid(unsafe_code)]` workspace lint, minimal dependency tree,
  `Cargo.lock` committed, `cargo-deny` checks in CI.

See `docs/threat-model.md` for the full threat model and ADRs 0003–0006 for
the details.
