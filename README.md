# Ophydra

[![CI](https://github.com/manustik/ophydra/actions/workflows/ci.yml/badge.svg)](https://github.com/manustik/ophydra/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**One core. Multiple heads.** *(provisional tagline)*

Ophydra is an open-source, memory-safe framework for **authorized** network
authentication security auditing, written in Rust. It is inspired by THC
Hydra's modular protocol model but is an independent implementation: no Hydra
code, comments or tests are used.

> **Milestone 1 status: simulation-only.** Ophydra runs a deterministic,
> in-process laboratory. It makes **no network connections**, performs no
> credential guessing and attempts no real-world authentication. There are no
> password dictionaries, credential lists, lockout-avoidance or stealth
> features.

## What works today

- Typed domain model, explicit execution state machine and error/outcome
  taxonomy (`ophydra-core`).
- Default-deny scope policy with explicit target allowlist and execution
  budgets, enforced by the engine, not only by the CLI.
- Bounded asynchronous engine with per-attempt timeouts, total run deadline,
  cooperative cancellation, panic isolation and structured events.
- Deterministic in-process simulator covering seven scenarios: accepted,
  rejected, unavailable, timeout, protocol error, inconsistent response and
  invalid configuration.
- `ophydra` CLI with human and stable JSON output.
- Unit, integration, property-based and CLI end-to-end tests, plus CI.

## Quick start

Requirements: Rust `1.100.1` (pinned in `rust-toolchain.toml`). If your
machine only has a GNU-host Windows toolchain installed, set a local override:

```bash
rustup override set stable-x86_64-pc-windows-gnu
```

```bash
# Show version and build information
cargo run -p ophydra-cli -- version

# Validate the example laboratory configuration (no execution, no network)
cargo run -p ophydra-cli -- config validate examples/lab.toml

# Run the deterministic simulation demo
cargo run -p ophydra-cli -- demo

# Machine-readable output
cargo run -p ophydra-cli -- --format json demo
cargo run -p ophydra-cli -- --format json config validate examples/lab.toml
```

After `cargo install --path crates/ophydra-cli` the binary is simply `ophydra`.

Example demo output:

```text
Ophydra simulation demo
run: 82347d76-0793-4b8e-acea-912c0525cd44
adapter: simulator
status: completed

TARGET                     OUTCOME       ERROR          DETAIL
lab-accepted               passed        -              simulated service accepted synthetic identity `lab-user-07`
lab-rejected               failed        -              simulated service rejected synthetic identity `lab-user-07`
lab-unavailable            inconclusive  unavailable    simulated service is unavailable
lab-timeout                inconclusive  timeout        attempt exceeded the 50 ms timeout
lab-protocol-error         inconclusive  protocol       simulated service returned a malformed protocol response
lab-inconsistent-response  inconclusive  -              simulated service returned contradictory responses for the same synthetic identity
lab-invalid-config         skipped       configuration  simulated target configuration is rejected by the service

summary: total=7 passed=1 failed=1 inconclusive=4 skipped=1 not_applicable=0
```

## CLI

| Command | Purpose |
|---|---|
| `ophydra --help` | Usage, options and exit codes. |
| `ophydra version` | Version, commit, target triple and build profile. |
| `ophydra config validate <FILE>` | Strict TOML validation: syntax, schema, policy authorization and adapter options. |
| `ophydra demo` | Built-in deterministic simulation across every scenario. |

Global options:

- `--format human|json` — output format for command results (default `human`).
- `--log-level error|warn|info|debug|trace` — diagnostics on **stderr**
  (default `warn`). At `debug` and above, structured audit events are logged
  as JSON lines.

Exit codes: `0` success or valid configuration, `1` invalid configuration,
`2` operational or runtime failure.

The JSON contract is documented in [`docs/json-output.md`](docs/json-output.md).

## Configuration

`examples/lab.toml` declares the simulator adapter, a laboratory policy with an
explicit target allowlist, an execution budget and seven synthetic targets.
The schema rejects unknown fields and any mode other than `laboratory`.
See [`docs/architecture.md`](docs/architecture.md#configuration-model) for the
full schema and validation order.

## Workspace layout

```text
ophydra/
├── Cargo.toml / Cargo.lock / rust-toolchain.toml / rustfmt.toml / deny.toml
├── .github/workflows/ci.yml
├── LICENSE                      Apache-2.0
├── README.md / CONTRIBUTING.md / SECURITY.md
├── docs/
│   ├── vision.md / architecture.md / threat-model.md / roadmap.md
│   ├── json-output.md
│   ├── research/hydra-analysis.md
│   └── decisions/0001..0006-*.md
├── examples/lab.toml
└── crates/
    ├── ophydra-core/            domain, policy, config, redaction, events, adapter trait
    ├── ophydra-lab/             deterministic simulator, scenarios, synthetic fixtures
    ├── ophydra-engine/          registry, lifecycle, bounded scheduler, cancellation
    └── ophydra-cli/             `ophydra` binary, commands, output, tests
```

## Development

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
cargo build --workspace --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo deny check
```

See [`CONTRIBUTING.md`](CONTRIBUTING.md), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)
and [`SECURITY.md`](SECURITY.md); notable changes are tracked in
[`CHANGELOG.md`](CHANGELOG.md). Architecture decisions are recorded in
[`docs/decisions/`](docs/decisions/0001-initial-architecture.md), including the
Apache-2.0 licensing rationale (ADR 0002).

## Governance and repository protections

- `main` is protected by the active `protect-main` ruleset: pull requests are
  required, checks must be green and the branch up to date, review conversations
  must be resolved, history is linear (squash or rebase only), and force pushes
  and branch deletion are blocked. Required checks: `quality (ubuntu-latest)`,
  `quality (windows-latest)`, `cargo-deny`, `dependency-review` and
  `security-guard`.
- Release tags matching `v*` are protected against deletion and updates.
- Commits are signed off under the DCO (`git commit -s`); issues use forms and
  blank issues are disabled; pull requests follow the repository template.
- `security-guard` runs from the protected default branch after CI on a pull
  request. It fails for changes to source, tests, examples, CI, dependencies,
  security, contract or release files until the maintainer reviews them and adds
  the `security-approved` label.
- Secret scanning with push protection, Dependabot alerts and security updates,
  private vulnerability reporting, read-only default workflow permissions and
  SHA pinning enforcement for GitHub Actions are enabled. See
  [`SECURITY.md`](SECURITY.md) for details.
- Only the maintainer (@manustik) has write access; external contributors work
  from forks and all CI has read-only permissions and no publishing tokens.

## Safety boundaries

Milestone 1 deliberately excludes live protocol adapters, network access,
credential lists, persistence, plugins, APIs and dashboards. Any future live
adapter requires a separate security and authorization review and a new ADR
before implementation. See [`docs/threat-model.md`](docs/threat-model.md).

## License

Licensed under the Apache License, Version 2.0. See [`LICENSE`](LICENSE).
