# Contributing to Ophydra

Thank you for your interest in Ophydra. The project prioritises engineering
quality, safety and clarity over feature quantity.

Please read [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) and
[`SECURITY.md`](SECURITY.md) first. Report vulnerabilities privately through
GitHub Security Advisories, never as public issues or pull requests.

## Ground rules

- Ophydra is for **authorized** security auditing. Simulation is the default;
  live protocol adapters and outbound network/TLS code may only be added under
  the accepted ADR 0010 (authorization/scope gate), ADR 0011 (`rustls` TLS) and
  ADR 0014 (credential, pacing and lab policy), with per-adapter review and
  maintainer approval. Phase 6D/7 provide the built-in `http`/`ssh`/`ftp`
  adapters in `ophydra-net` (FTP is control-only plaintext and lab/legacy-only);
  external adapter crates remain simulated-only. Bundled
  credential lists or dictionaries, automatic downloads, password spraying,
  lockout avoidance, stealth, proxies/rotating egress and external scanning are
  always prohibited.
- Do not copy code, comments, fixtures or configs from THC Hydra (AGPL-3.0),
  Legba (GPL-3.0) or any other project without compatible licensing and
  explicit review. Lab benchmarks may invoke the official Hydra container as
  an external process only.
- Never include real credentials, tokens, personal data, private keys or real
  target details in code, tests, fixtures, issues or pull requests. Use the
  synthetic simulator fixtures or minimal synthetic examples.
- Internal identifiers, source comments, documentation and commit messages are
  in English.
- Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`,
  `fix:`, `docs:`, `test:`, `refactor:`, `chore:`, `ci:`) and sign off every
  commit under the [Developer Certificate of Origin](https://developercertificate.org/):
  `git commit -s` adds the required `Signed-off-by:` trailer. By contributing you
  agree your contributions are licensed under Apache-2.0 (inbound = outbound).
- Write idiomatic Rust. `unsafe` code is forbidden at workspace level. Avoid
  `unwrap()`/`expect()` in production paths unless the invariant is documented
  and trivially verifiable.
- New dependencies need a concrete reason and must pass `cargo deny check`.
- Keep changes small and independently verifiable. Do not implement features
  outside the current milestone without a documented value and maintainer
  approval.

## Development setup

- Rust `1.100.1` (pinned in `rust-toolchain.toml`) with `rustfmt` and `clippy`.
  This is the canonical CI toolchain; the crate declares `rust-version = 1.89`,
  but formatting, Clippy and rustdoc gates are evaluated with `1.100.1`.
- On Windows machines that only have the GNU host toolchain, run
  `rustup override set stable-x86_64-pc-windows-gnu` once in the repository.
- Optional: `cargo install cargo-deny --locked` for supply-chain checks.

```bash
git clone https://github.com/manustik/ophydra.git
cd ophydra
cargo test --workspace --locked
cargo run -p ophydra-cli -- demo
```

## Quality gates

Every change must pass locally and in CI:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
cargo build --workspace --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo deny check
cargo bench -p ophydra-core --locked
```

CI runs the first five on Ubuntu and Windows (canonical Rust `1.100.1`), plus
separate jobs for the declared MSRV (`cargo +1.89.0 test --workspace --locked`),
`cargo-deny`, dependency review, fuzzing (`fuzz/`: build and smoke-run with
cargo-fuzz on nightly), Criterion benchmarks and informational coverage
(`cargo llvm-cov --workspace --locked --summary-only`). The pipeline runs 64-bit
Linux and Windows builds.

## Tests

- Add unit tests next to the code for domain rules.
- Use `crates/ophydra-core/tests/properties.rs` for invariants suitable for
  property-based testing.
- Engine tests should use the simulator or small in-test adapters and paused
  Tokio time (`#[tokio::test(start_paused = true)]`) so they stay deterministic
  and fast.
- CLI behaviour is covered end to end in `crates/ophydra-cli/tests/cli.rs`;
  JSON output against the published schemas in `crates/ophydra-cli/tests/schema.rs`.
- Local API behaviour is covered by router tests in
  `crates/ophydra-cli/src/commands/serve.rs` and the real-socket smoke test in
  `crates/ophydra-cli/tests/serve.rs`; add tests for new routes, headers, error
  shapes or escaping rules.
- Local live-adapter smoke tests against the Phase 6B lab are manual:
  `lab/README.md` documents `docker compose -f lab/compose.yaml up -d --build`
  and `python lab/scripts/smoke.py`; lab ports are loopback-only and fixtures
  are synthetic. Do not add real credentials, real targets or external CI
  dependencies on Docker/Hydra.
- Phase 6C/6D/6E runtime, adapter and credential tests live in
  `crates/ophydra-net/tests/runtime.rs`, `crates/ophydra-net/tests/adapters.rs`
  (in-process HTTP/TLS/SSH/FTP servers), `crates/ophydra-engine/tests/engine.rs`
  (network mode scope, pacing, circuit breaker, lazy multi-credential streaming
  and budgets with paused Tokio time), `crates/ophydra-cli/src/credentials.rs`
  (streaming file/pair parsing and bounded dedup; pure pair parsing/validation
  lives in `ophydra-core::credentials` and is covered by the
  `fuzz/fuzz_targets/credential_pairs.rs` target) and loopback HTTP CLI tests
  in `crates/ophydra-cli/tests/cli.rs`; keep new network-mode tests
  offline/loopback and deterministic. `lab/scripts/benchmark.py` is a manual
  local-lab harness only and must never become a CI dependency or target
  non-loopback hosts.
- Every adapter must pass the shared conformance suite from
  `ophydra-conformance` (see `crates/ophydra-lab/tests/conformance.rs` and
  ADR 0007); add valid, pending and invalid option samples for your adapter.
  Live adapters (Phase 6) must additionally have loopback/lab integration
  tests, response-classification false-positive/false-negative tests, negative
  TLS/certificate tests, cancellation/timeout tests and lockout/rate-limit
  circuit-breaker tests; CI must never contact external targets and uses
  synthetic credentials only.
- Malformed input must never cause an uncontrolled panic. Add or update fuzz
  targets in `fuzz/` for new parsers or sanitizers, and a deterministic
  regression test for every fuzzer finding and bug fix.
- Add benchmarks under `crates/ophydra-core/benches/` for new hot paths that
  justify measurement.
- Update `docs/schema/*.schema.json` and `docs/json-output.md` when JSON output
  changes; `missing_docs` is a workspace warning and docs are built with
  `-D warnings`.

## Security and redaction rules

- Never log, print, serialize or include secrets in error messages, events,
  findings, panic output or fixtures. Wrap secret-like values in `SecretString`
  and pass free-form text through the centralized redaction helpers.
- Adapters must classify errors separately from legitimate outcomes; errors must
  never become `passed` or `failed` (see ADR 0004).
- Adapters must be cancel-safe: no detached tasks, and resources released when
  the future is dropped.
- Any change to policy, redaction, classification, concurrency, cancellation or
  deadlines must update `docs/threat-model.md` if the security properties change
  and add or update tests.
- Security-sensitive changes are guarded by the `security-guard` check described
  below.

## Persistence and reporting rules

- SQLite schema changes must be numbered migrations tracked with
  `PRAGMA user_version`; never renumber an applied migration. Opening a newer
  schema must keep failing closed, and corrupt rows must surface as typed
  errors rather than panics.
- Never store real credentials in the history database, configuration
  snapshots, reports, API responses or replay data. Persisted configuration
  snapshots are re-validated through the full compiler, policy and adapter
  validation on replay. Live runs (Phase 6) persist only redacted
  configuration/findings; credential values, credential files and paths are
  removed, and live replay is disabled in the MVP.
- Report renderers must HTML-escape every dynamic value, keep the restrictive
  CSP with no scripts/external resources, quote CSV fields and neutralize
  formula-leading values. Add regression tests for injection strings.
- Phase 2/4/6 design ADRs (0009-0014): ADR 0009 is implemented (metadata/
  versioning), ADR 0012 Stage 1 is implemented (static external adapter author
  kit/example), and ADR 0010 (live authorization/scope gate), ADR 0011
  (`rustls` TLS) and ADR 0014 (credential/pacing/lab policy) are accepted and
  implemented for Phase 6C/6D/6E/6F and Phase 7 wave-2 `ftp` (`http`/`ssh`/
  `ftp`, verified TCP/TLS/SSH checks, lazy streaming credential sources,
  ephemeral display, fuzzing and manual benchmark harness).
  ADR 0012 Stages 2-3 plugins remain Proposed and inactive. Do not add live adapters, network/TLS
  code, dynamic plugin loading or other gated features without the explicit
  maintainer approval required by those ADRs. External adapter contributions
  must follow `docs/adapters.md` and pass `ophydra-conformance`.
- Live mode rules (ADR 0010/0011/0014): `mode = "network"` requires
  `[authorization] confirmed = true`, a non-empty `[network_scope]` and the CLI
  `--authorized` flag; the engine revalidates scope before every attempt.
  Credential input is user-supplied only (no argv password, no bundled lists or
  transforms): single/user files + password files or single stdin password, or
  pair files (colon/CSV/TSV), streamed lazily per target with bounded line and
  dedup buffers; `max_attempts` caps expanded attempts, stop-on-first-success is
  the default (`--continue-after-found` opts out), and `--show-credentials` is
  explicit ephemeral stdout only. Pacing defaults
  (`max_concurrency` 4, `min_interval_ms` 1000, one attempt per target,
  mandatory `max_attempts`, lockout circuit breaker) must stay enforced and
  configurable within their documented ranges. TLS uses `rustls` with
  verification always enabled and optional `ca_file`; SSH requires host-key
  verification (`known_hosts_file` and/or `server_fingerprint`); FTP is
  control-only plaintext for authorized legacy targets/local lab (no data
  channel or file transfer, no FTPS in wave 2); live adapters live in the
  static `ophydra-net` crate (`http`, `ssh`, `ftp`) with no plugins.
  Credential values must never enter findings, events, reports, history or
  logs. Local lab benchmarks use loopback/isolated Compose with synthetic
  credentials and may invoke the official Hydra container externally only.
- Local API/dashboard rules (ADR 0013): `ophydra serve` stays loopback-only
  and read-only. Non-loopback binds, TLS, authentication, CORS, write/delete/
  replay/execution endpoints or outbound network calls from the API are out of
  scope and require a new ADR, threat-model update and maintainer approval.
  Keep `Host` validation, security headers/CSP and HTML escaping intact, and
  add tests for every new route or response header.

## Architecture decisions

Create a short ADR in `docs/decisions/` (next free number) for any decision
with meaningful long-term impact, such as new crates, new dependencies with
security relevance, output schema breaks, persistence, new execution modes or
adapter-contract changes. Keep `docs/architecture.md`, `docs/json-output.md`,
`SECURITY.md` and `CHANGELOG.md` aligned with the implementation.

## Pull requests and protected branches

1. Branch from `main` (one branch/worktree per task) or fork the repository.
2. Keep changes small, update tests and documentation, and add a
   `CHANGELOG.md` entry under `Unreleased` for user-facing changes.
3. Sign off commits (`git commit -s`) and fill in the pull request template.
4. Open a pull request. Required checks must be green before merge:
   - `quality (ubuntu-latest)` and `quality (windows-latest)`;
   - `msrv`;
   - `cargo-deny`;
   - `dependency-review`;
   - `fuzz`, `bench` and `coverage`;
   - `security-guard`.
5. `main` is protected: pull request required, strict up-to-date checks,
   resolved review conversations, linear history (squash or rebase only), no
   force pushes and no branch deletion. Head branches are deleted on merge.
6. **Sensitive paths:** pull requests touching `.github/**`, `crates/**`,
   `fuzz/**`, `scripts/**`, `packaging/**`, `examples/**`, `lab/**`, `Cargo.toml`, `Cargo.lock`, `deny.toml`,
   `rust-toolchain.toml`, `rustfmt.toml`, `SECURITY.md`, `CONTRIBUTING.md`,
   `LICENSE`, `.gitattributes`, `.gitignore`, `docs/json-output.md`,
   `docs/schema/**`, `docs/releasing.md`, `docs/adapters.md`,
   `docs/threat-model.md` or `docs/decisions/**` make
   `security-guard` fail until the maintainer has reviewed the changes, added
   the `security-approved` label and re-run the Security guard workflow.
   External contributors cannot add labels; this is expected, not a failure of
   your PR.
7. Dependabot pull requests and external contributions follow the same review,
   checks and guard rules.
8. Only the maintainer merges to `main` and creates releases/tags from a
   reviewed `main`. No workflow publishes packages or has registry tokens.

## Releases

The complete maintainer checklist lives in [`docs/releasing.md`](docs/releasing.md).

1. Bump `[workspace.package].version` in `Cargo.toml` (and workspace path
   dependency versions, plus `Cargo.lock`), move `CHANGELOG.md` entries from
   `Unreleased` into the new version section, and merge the change through a
   reviewed pull request.
2. Create and push an annotated tag `vX.Y.Z` from the reviewed `main` commit.
   Protected `v*` tags must never be moved or deleted.
3. `.github/workflows/release.yml` builds Linux x86_64/aarch64 static musl,
   Windows x86_64 and macOS x86_64/aarch64 archives, builds `.deb`/`.rpm`
   packages for amd64/arm64 from the static binaries with `nfpm`, attests
   build provenance, smoke-tests the Linux archives and packages across
   Ubuntu/Debian/Fedora/Kali/Alpine containers and publishes archives, packages
   plus `SHA256SUMS` to the GitHub Release. `macos-smoke.yml` verifies the
   macOS binaries on a macOS runner when capacity is available.
4. crates.io publication is a separate manual, tag-based Trusted Publishing
   workflow (`publish-crates.yml`); it requires maintainer configuration of
   Trusted Publishers for every crate on crates.io and explicit dispatch. No
   tokens are stored in GitHub. Redact or never include secrets in release
   notes, and register any credential created outside CI in the sensitive-data
   registry.

## License

By contributing you agree that your contributions are licensed under the
Apache License, Version 2.0 (see `LICENSE`).
