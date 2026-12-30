# Contributing to Ophydra

Thank you for your interest in Ophydra. The project prioritises engineering
quality, safety and clarity over feature quantity.

## Ground rules

- Ophydra is for **authorized** security auditing. Milestone 1 is
  simulation-only: contributions must not add network access, credential
  lists, password spraying, lockout avoidance, stealth, proxies or external
  scanning. Live protocol adapters require a separate security and
  authorization review and an accepted ADR first.
- Do not copy code, comments or tests from THC Hydra (AGPL-3.0) or any other
  project without compatible licensing and explicit review.
- Internal identifiers, source comments, documentation and commit messages are
  in English.
- Use Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`,
  `chore:`, `ci:`).
- Write idiomatic Rust. `unsafe` code is forbidden at workspace level. Avoid
  `unwrap()`/`expect()` in production paths unless the invariant is documented
  and trivially verifiable.
- New dependencies need a concrete reason and must pass `cargo deny check`.

## Development setup

- Rust `1.100.1` (see `rust-toolchain.toml`) with `rustfmt` and `clippy`.
- On Windows machines that only have the GNU host toolchain, run
  `rustup override set stable-x86_64-pc-windows-gnu` once in the repository.
- Optional: `cargo install cargo-deny --locked` for supply-chain checks.

## Quality gates

Every change must pass:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
cargo build --workspace --locked
cargo deny check
```

CI runs these on Linux and Windows.

## Tests

- Add unit tests next to the code for domain rules.
- Use `crates/ophydra-core/tests/properties.rs` for invariants suitable for
  property-based testing.
- Engine tests should use the simulator or small in-test adapters and paused
  Tokio time (`#[tokio::test(start_paused = true)]`) so they stay deterministic
  and fast.
- CLI behaviour is covered end to end in `crates/ophydra-cli/tests/cli.rs`.
- Malformed input must never cause an uncontrolled panic.

## Architecture decisions

Create a short ADR in `docs/decisions/` (next free number) for any decision
with meaningful long-term impact, such as new crates, new dependencies with
security relevance, output schema breaks, persistence, new execution modes or
adapter-contract changes. Keep `docs/architecture.md`, `docs/json-output.md`
and this repository's docs aligned with the implementation.

## Pull requests

1. Branch from `main` (one branch/worktree per task).
2. Keep changes small and independently verifiable.
3. Update tests and documentation.
4. Open a pull request; CI must be green before merge.

## License

By contributing you agree that your contributions are licensed under the
Apache License, Version 2.0 (see `LICENSE`).
