# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.11.x (Phase 7 wave-2 FTP adapter; opt-in live HTTP/SSH/FTP; simulation default) | Yes |
| 0.10.x | Best effort; upgrade recommended |
| 0.9.x and earlier | Unsupported |

## Reporting a vulnerability

**Please do not open a public GitHub issue, discussion or pull request for
security vulnerabilities.**

Use GitHub's private vulnerability reporting:

1. Go to the repository's **Security** tab
   (<https://github.com/manustik/ophydra/security>).
2. Click **Report a vulnerability** (GitHub Security Advisories) or use
   <https://github.com/manustik/ophydra/security/advisories/new>.
3. Include:
   - affected version/commit and component (core, engine, lab, CLI, CI/tooling);
   - reproduction steps or a minimal proof of concept;
   - impact and realistic attack scenario;
   - any suggested fix or mitigation.

Do not include real credentials, tokens or personal data in reports. Simulation
remains the default; use synthetic examples and fixture values, and never
include real target credentials or secrets in a report (use redacted examples).

Please give us reasonable time to investigate and release a fix before public
disclosure. We aim to acknowledge reports within a few working days and agree on
a disclosure timeline (usually up to 90 days). Credit is given in the advisory
and release notes unless you prefer to stay anonymous.

## Scope

Ophydra defaults to deterministic, in-process simulation and performs no
outbound network access unless the operator explicitly runs the opt-in live
mode. Phase 6D/6E add verified `rustls` TLS, built-in HTTP/SSH password
adapters and streaming user-supplied credential sources (single user/password,
user/password files, stdin password, colon/CSV/TSV pair files, bounded
deduplication, stop-on-first-success/continue and ephemeral
`--show-credentials`) under ADR 0010/0011/0014; Phase 7 adds the wave-2 `ftp`
control-only plaintext `USER`/`PASS` adapter (no data channel or file transfer;
plaintext FTP only for explicitly authorized targets/local lab). Bundled
dictionaries/credential lists, stealth, lockout evasion and unauthenticated
probing remain out of scope. In scope:

- bypassing `ScopePolicy` authorization (allowlist/default-deny) or execution
  budgets;
- mapping an error, timeout, malformed or inconsistent response to `passed` or
  `failed`, or otherwise spoofing check outcomes;
- leaks of `SecretString`, synthetic fixture values or credential-like values
  into stdout, stderr, events, errors, panic output or JSON;
- panics, hangs or unbounded resource use caused by malformed configuration or
  adapter responses escaping engine isolation (bounded concurrency, per-attempt
  timeout, total deadline, cancellation);
- vulnerabilities in CLI parsing, configuration validation or output formatting;
- persistence and reporting: schema migration/version bypass, corrupt database
  handling, replay executing a tampered or unauthorized stored configuration,
  leakage of secrets into SQLite/config snapshots, HTML/script injection or CSV
  formula injection in exported reports;
- local API/dashboard (`ophydra serve`): bypassing loopback-only bind
  enforcement, `Host` header validation or security headers/CSP, cross-origin
  access via missing CORS restrictions, script injection in the dashboard or
  API HTML reports, unexpected write/execution capability, or disclosure of
  internal details through API errors;
- vulnerabilities in repository automation, CI workflows, dependency handling or
  published package contents;
- **Phase 6 live mode (when implemented):** bypassing `mode = "network"`
  authorization/scope gates or `--authorized`, out-of-scope/DNS-rebinding
  network connections, credential leakage via argv/files/logs/events/reports/
  history/API, insecure TLS or hostname verification, pacing/lockout-circuit
  bypass, unsafe credential-file handling, or local lab/Hydra comparison
  scripts contacting external targets.

Out of scope:

- live network auditing against public/third-party targets without
  authorization; bundled credential lists, stealth, lockout evasion, proxy
  rotation or unauthenticated probing are not features and are not implemented
  (Phase 6 live mode is opt-in with user-supplied credentials only);
- issues that require modifying the binary or configuration outside documented
  contracts;
- third-party services, GitHub itself, or upstream dependencies (report those to
  their vendors; Dependabot and `cargo deny` track dependency advisories);
- heuristic redaction missing an unlabeled secret in free-form text when no
  secret-like key or URL userinfo is present (documented limitation in
  `docs/threat-model.md`).

## How the repository and releases are protected

### Repository governance

- `main` is protected by the active repository ruleset `protect-main`:
  - changes go through a pull request and require the checks
    `quality (ubuntu-latest)`, `quality (windows-latest)`, `msrv`, `cargo-deny`,
    `dependency-review`, `fuzz`, `bench`, `coverage` and `security-guard`;
  - required checks are strict (the branch must be up to date), review
    conversations must be resolved, and stale reviews are dismissed on new
    pushes;
  - force pushes and branch deletion are blocked and linear history is required
    (merge commits disabled; squash and rebase merges allowed; head branches are
    deleted automatically on merge).
- Release tags matching `refs/tags/v*` are protected against deletion and
  updates.
- Only the maintainer (@manustik) has write access; external contributors work
  from forks. The single maintainer retains an explicit admin bypass on the
  `main` ruleset for maintenance; external contributors cannot bypass rules and
  must use pull requests with the required checks. CODEOWNERS assigns
  `@manustik` as owner of the repository.
- GitHub Discussions is enabled for questions and ideas; the wiki and projects
  are disabled so documentation and planning live in reviewed files.
- Secret scanning with push protection, Dependabot alerts, automated security
  fixes (Dependabot security updates) and private vulnerability reporting are
  enabled. Dependabot version updates for Cargo and GitHub Actions are
  configured in `.github/dependabot.yml` (weekly, grouped, capped at five open
  PRs per ecosystem). Dependabot PRs pass through the same checks and review as
  any other change.
- Commits are expected to carry a DCO `Signed-off-by:` trailer
  (`git commit -s`), and web-based commits require sign-off.

### GitHub Actions

- Default workflow permissions are **read-only**; Actions cannot approve pull
  requests. Every workflow declares its own least-privilege `permissions`.
- Repository-level **SHA pinning enforcement** is enabled: every third-party
  action must be pinned to a full commit SHA. No workflow uses
  `pull_request_target`, repository secrets or publishing tokens.
- Pull request workflows run from forks without repository secrets. CI runs
  formatting, Clippy with `-D warnings`, tests, build and rustdoc with `-D
  warnings` on Ubuntu and Windows; tests on the declared MSRV (Rust 1.85.0);
  `cargo-deny` (advisories, licenses, bans and sources); cargo-fuzz target
  builds and bounded smoke runs on nightly; Criterion benchmarks for core hot
  paths; and an informational `cargo-llvm-cov` coverage summary. The adapter
  conformance suite (`ophydra-conformance`) runs against the built-in simulator
  as part of the test suite. Dependency review fails PRs that introduce
  high-severity vulnerable dependencies. OpenSSF Scorecard runs on pushes to
  `main`, branch protection changes, a weekly schedule and manual dispatch.
- A **base-branch security guard** (`.github/workflows/security-guard.yml`,
  required status check `security-guard`) runs with `workflow_run` from the
  protected default branch after `CI` finishes on a pull request, so a PR cannot
  change the guard for itself. It never checks out or executes pull request
  code, uses no third-party actions and no repository secrets; it reads the PR
  file list and labels through the API with read-only permissions (plus
  `checks: write` only to publish its own `security-guard` check run on the PR
  head commit). It fails if the PR touches `.github/**`, `crates/**`,
  `fuzz/**`, `scripts/**`, `packaging/**`, `examples/**`, `lab/**`, `Cargo.toml`,
  `Cargo.lock`, `deny.toml`, `rust-toolchain.toml`, `rustfmt.toml`,
  `SECURITY.md`, `CONTRIBUTING.md`, `LICENSE`, `.gitattributes`, `.gitignore`,
  `docs/json-output.md`, `docs/schema/**`, `docs/releasing.md`,
  `docs/adapters.md`, `docs/threat-model.md` or `docs/decisions/**` until the
  maintainer has reviewed those changes and added the `security-approved`
  label. External contributors cannot add labels. After adding the label, the
  maintainer re-runs the Security guard workflow (`gh run rerun <run-id>`) to
  publish the passing check.
- Persistence notes (v0.3.0): the SQLite history database stores only
  synthetic simulation results and validated configuration snapshots; no real
  credentials exist in this milestone. Schema migrations are versioned and
  future versions fail closed. `replay` re-validates stored snapshots through
  the full compiler, policy authorization and adapter option validation.
  HTML reports escape all dynamic values and use a restrictive CSP; CSV
  neutralizes formula-leading values. ADR 0009 is implemented as
  metadata/versioning checks only and the network scope types are inert and
  default-deny. ADR 0012 Stage 1 is implemented as an adapter author kit
  (`ophydra-conformance` re-exports + `simulated_metadata`), `docs/adapters.md`
  and a non-published simulated example crate; the default CLI does not load
  external code. ADR 0013 (v0.6.0) adds a loopback-only, read-only local HTTP
  dashboard/API/metrics command (`ophydra serve`) with Host-header validation,
  restrictive CSP/security headers, no CORS and no write/execution endpoints;
  it makes no outbound connections and has no TLS or authentication because it
  is not reachable off-host. ADR 0010 (live authorization/scope gate), ADR 0011
  (`rustls` TLS) and ADR 0014 (credential, pacing and laboratory policy) are
  accepted as the Phase 6 design; Phase 6B delivered the local lab (`lab/`),
  Phase 6C delivered the network mode gates/runtime/pacing/circuit breaker,
  Phase 6D delivered verified `rustls` TLS, built-in HTTP/SSH adapters,
  host-key verification and static adapter registration, and Phase 6E delivered
  lazy multi-credential streaming (`--user`/`--user-file` + password file/stdin
  or `--pair-file`), bounded deduplication, stop-on-first-success/continue and
  ephemeral `--show-credentials`. Live mode is opt-in and requires
  `mode = "network"`, `[authorization] confirmed = true`, a non-empty
  `network_scope`, `--authorized`, and user-supplied runtime credentials;
  simulation remains the default. Credential values and paths are never stored
  in history/reports/events/logs. Phase 6F adds `credential_pairs` fuzzing,
  core pair-parser hardening, a manual Docker/Hydra benchmark harness and a
  threat-model review; Docker/Hydra execution is tracked in repository issues
  and was not run in the maintainer environment. Phase 7 adds the wave-2 `ftp`
  adapter (control-only plaintext `USER`/`PASS`, strict options, bounded reply
  parsing, `421` rate-limit classification, no data channel) and a synthetic
  loopback FTP lab service; FTP credentials are not confidential on the wire,
  so use is restricted to explicit authorization/local lab. ADR 0012 Stages
  2-3 plugins remain Proposed and inactive. Additional adapters require their own review,
  loopback-only tests, `cargo-deny`, MSRV and updated threat-model checks.
- Pull request CI has no publishing rights: even a tampered CI run cannot
  publish a crate, upload release assets or modify protected release tags.
- The release workflow (`.github/workflows/release.yml`) runs from a protected
  `v*` tag push or a manual build-only dispatch. Build jobs are read-only and
  receive `id-token: write` and `attestations: write` only to create GitHub
  build provenance attestations; the Linux x86_64 static musl archive is
  smoke-tested in Ubuntu 22.04/24.04, Debian 12, Fedora, Kali Rolling and
  Alpine containers. The `packages` job builds `.deb`/`.rpm` packages from the
  verified static Linux archives with `nfpm` and smoke-tests installation and
  execution in Ubuntu 22.04 and Fedora containers. Only the tag-gated
  `publish` job has `contents: write`, scoped to verifying `SHA256SUMS` and
  uploading archives, packages and checksums to the GitHub Release.
- `.github/workflows/publish-crates.yml` is manual-only (never triggered by a
  tag push). It uses crates.io Trusted Publishing through GitHub OIDC with
  `id-token: write` and `contents: read`; no crates.io token is stored in
  GitHub. The maintainer must configure a Trusted Publisher for each crate on
  crates.io; the workflow publishes in dependency order only after
  fmt/clippy/test/rustdoc checks pass.
- `.github/workflows/macos-smoke.yml` runs after a release is published (or
  manually) on a macOS runner with read-only permissions to execute the
  downloaded macOS archives (`version`, `demo`, `run`); it is not a release
  gate. There are no personal access tokens, crates.io tokens or other
  registry credentials stored in CI.

### Limits of in-repo CI

Workflows live in this repository, so a pull request can propose changes to
them. External contributors cannot merge or push to `main`, and the required
`security-guard` check runs from the base branch and requires the
`security-approved` label for CI/security/source/test/dependency files. That
makes CI tampering an explicit, reviewed maintainer decision rather than a
silent bypass. A self-hosted "auto-restore" workflow would not be a real
security boundary because anyone able to merge workflow changes could disable it
first. On a personal-account repository the rulesets API does not provide
organization-level "workflows from another repository" enforcement; if Ophydra
moves to an organization, requiring a workflow from a separate org-owned
repository is a recommended next hardening step.

## Handling test fixtures and malicious samples

Ophydra never uses real credentials, personal data or executable malware in
tests, fixtures, issues or pull requests. Milestone 1 fixtures are synthetic
(simulator scenarios and a synthetic identity whose fixture value is wrapped in
`SecretString`). Defang any example hostnames or addresses and clearly mark
samples as synthetic.

## Safe harbor

We support good-faith security research on Ophydra itself. If you act in good
faith, avoid privacy violations, data destruction and disruption of others'
systems, and report findings privately, we will not pursue legal action or ask
GitHub to take action against your account.

## Incident response reminder

If you believe a machine, dependency account or repository was compromised:

- keep affected repositories closed to agents and automation until reviewed;
- on a potentially infected machine, inspect for credential-exfiltration and
  revocation-triggered payloads before rotating tokens; isolate the host and
  consult a trusted incident responder;
- rotate tokens from a clean device, then remove injected workflows or
  configuration and unknown repositories.
