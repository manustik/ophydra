## Summary

<!-- What does this PR change and why? -->

## Related issue

<!-- Closes #123 / Refs #456 -->

## Type of change

- [ ] Bug fix
- [ ] New feature / adapter contract improvement (simulation-only unless separately approved)
- [ ] Documentation / tooling / CI
- [ ] Refactor / maintenance
- [ ] Security hardening

## Testing

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`
- [ ] `cargo test --workspace --locked`
- [ ] `cargo build --workspace --locked`
- [ ] `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`
- [ ] `cargo deny check` (when dependencies or `deny.toml` change)
- [ ] `cargo bench -p ophydra-core --locked` / fuzz targets (when hot paths, parsers or sanitizers change)

## Checklist

- [ ] I read `CONTRIBUTING.md` and my change follows the ground rules.
- [ ] Commits are signed off under the DCO (`git commit -s`).
- [ ] Tests added or updated for the change.
- [ ] Docs updated when behaviour, CLI, policy, adapter contract or JSON output changed.
- [ ] `docs/json-output.md` and `docs/schema/*.schema.json` updated when JSON output or events changed.
- [ ] Adapter changes pass the `ophydra-conformance` suite with valid, pending and invalid samples.
- [ ] `CHANGELOG.md` updated under `Unreleased` when the change is user-facing.
- [ ] No real credentials, network targets, personal data or `unsafe` code were introduced.
- [ ] Security-sensitive changes (policy, redaction, classification, execution, CI, dependencies) were considered against `docs/threat-model.md`.
- [ ] New dependencies are justified and pass `cargo deny check`.
- [ ] Persistence changes use numbered `PRAGMA user_version` migrations with tests; report changes keep HTML escaping/CSP and CSV formula neutralization.
- [ ] No live adapter, network/TLS code, dynamic plugin loading or other gated feature was added without the approval required by ADRs 0009–0012.

> Pull requests touching source, tests, examples, CI, dependencies, security or release
> files are reviewed through the `security-guard` check. External contributors cannot add
> labels; the maintainer labels the PR `security-approved` and re-runs the guard after review.
