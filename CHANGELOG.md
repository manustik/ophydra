# Changelog

All notable changes to Ophydra are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.1] - 2026-12-30

Release engineering: downloadable, verifiable binaries published from tags.

### Added

- `.github/workflows/release.yml`: on `v*` tag push (and manual dispatch for a
  build-only dry run) builds, packages, attests and publishes prebuilt
  binaries for Linux x86_64/aarch64 (static musl) and macOS x86_64/aarch64
  (all cross-built on Ubuntu 22.04 with `cargo-zigbuild`), plus Windows
  x86_64 (MSVC). Archives
  contain the binary, LICENSE, README and CHANGELOG. A `publish` job (tags
  only) aggregates `SHA256SUMS`, verifies them with `sha256sum -c` and
  uploads the archives plus checksums to the GitHub Release.
- Build provenance attestations for every archive via
  `actions/attest-build-provenance` (verifiable with
  `gh attestation verify <archive> --repo manustik/ophydra`).
- `smoke-linux` job: asserts the Linux x86_64 binary is statically linked and
  executes `version`, `demo` and `run examples/lab.toml` inside Ubuntu 22.04,
  Ubuntu 24.04, Debian 12, Fedora, Kali Rolling and Alpine containers.
- `scripts/package_release.py`: cross-platform archive/checksum packager used
  by the release workflow.
- `scripts/**` added to the sensitive paths guarded by `security-guard` and
  documented in `SECURITY.md`/`CONTRIBUTING.md`.
- ADR 0008 records the release distribution decision (static musl per
  architecture, attestations, container smoke tests, no registry publishing).

### Changed

- Workspace version bumped to `0.2.1`.
- Documentation: README distribution section, architecture release packaging
  notes, roadmap updated (binary distribution delivered; crates.io
  publication remains pending maintainer approval).

## [0.2.0] - 2026-12-30

Hardening release: execution of validated configurations, adapter conformance
suite, fuzzing, benchmarks, machine-readable schemas and stronger CI.

### Added

- `ophydra run <FILE>`: validates and executes a TOML laboratory configuration
  through the engine. Exit codes: `0` run completed (even with failed or
  inconclusive findings), `1` invalid configuration, `2` operational or engine
  error. Shares validation, Ctrl+C handling and result rendering with
  `config validate` and `demo`.
- `ophydra-conformance` crate: reusable `ProtocolAdapter` conformance suite
  checking metadata, simulation-only capabilities, strict configuration
  rejection with `configuration` category, bounded execution, panic isolation,
  deterministic responses, redaction of forbidden substrings and optional
  pending behaviour for simulated hung services. The built-in simulator passes
  the suite in CI.
- `fuzz/` cargo-fuzz targets (`parse_config`, `sanitize_text`, `identifiers`)
  with a CI job that builds and smoke-runs them on nightly.
- Criterion benchmarks in `crates/ophydra-core/benches/core_benches.rs` for
  redaction, policy authorization, finding classification and the state
  machine, run in CI.
- JSON Schema files under `docs/schema/` for `AuditResult`,
  `ValidationReport`, `BuildInfo` and `AuditEvent`, plus CLI contract tests
  that compare live output against them.
- CLI subcommands `completions <SHELL>` (bash, zsh, fish, PowerShell, elvish)
  and `man`.
- CI jobs `msrv` (Rust 1.85.0), `fuzz`, `bench` and informational `coverage`
  (`cargo-llvm-cov`), alongside the existing quality, cargo-deny, dependency
  review and security guard jobs.
- Workspace `missing_docs = "warn"` lint; the documentation gate keeps
  `RUSTDOCFLAGS="-D warnings"`.

### Changed

- Dependencies updated by Dependabot: `jiff` 1.1.1 and `toml` 1.2.3; added
  `clap_complete`, `clap_mangen` and dev-dependency `criterion`.
- `security-guard` now also treats `fuzz/**` and `docs/schema/**` as sensitive
  paths.
- Documentation updated for `run`, conformance, fuzzing, benchmarks, schemas
  and the expanded CI (ADR 0007 added).

## [0.1.0] - 2026-12-30

Milestone 1: Core + Simulation Lab (simulation-only, no network access).

### Added

- Rust workspace with `ophydra-core`, `ophydra-lab`, `ophydra-engine` and
  `ophydra-cli`; pinned Rust `1.100.1` toolchain and `Cargo.lock`.
- `ophydra-core`: typed identifiers and domain models, explicit execution
  state machine, `CheckOutcome`/`ErrorCategory` taxonomy, default-deny
  `ScopePolicy` with `AuthorizedPlan`, strict TOML configuration compilation,
  centralized redaction (`SecretString`, `sanitize_text`, `sanitize_metadata`),
  structured `AuditEvent`s and the static `ProtocolAdapter` contract.
- `ophydra-lab`: deterministic in-process simulator covering `accepted`,
  `rejected`, `unavailable`, `timeout`, `protocol_error`,
  `inconsistent_response` and `invalid_config`; synthetic fixtures only.
- `ophydra-engine`: static `AdapterRegistry`, bounded `JoinSet` scheduler,
  per-attempt timeout, total run deadline, `RunControl` cancellation, panic
  isolation, deterministic findings and structured events.
- `ophydra-cli`: `ophydra --help`, `version`, `config validate <FILE>` and
  `demo`; human and stable JSON output; logs and audit events only on stderr;
  documented exit codes.
- Tests: unit, property-based (proptest), engine concurrency/cancellation/
  deadline/panic tests with paused Tokio time, simulator tests and CLI
  end-to-end tests (83 tests).
- Documentation: README, CONTRIBUTING, SECURITY, vision, architecture, threat
  model, roadmap, JSON output contract, THC Hydra v9.9 reference analysis and
  ADRs 0001–0006.
- Governance: Apache-2.0 license, Contributor Covenant 2.1, issue forms and PR
  template, CODEOWNERS, Dependabot (Cargo and GitHub Actions), OpenSSF
  Scorecard, dependency review, base-branch `security-guard` workflow, and
  protected `main` and `v*` tags through repository rulesets.
- CI: formatting, Clippy (`-D warnings`), tests, build and rustdoc (`-D
  warnings`) on Ubuntu and Windows, plus `cargo-deny` (advisories, licenses,
  bans, sources).

### Security

- Milestone 1 is simulation-only: no network access, TLS, database,
  credential lists or real authentication attempts.
- Policy authorization is enforced by the engine, not only by the CLI; errors
  are never classified as `passed` or `failed`.
- Bounded concurrency, per-attempt timeouts, total deadline, future-drop
  cancellation and panic isolation for adapter code.
- Repository hardening: read-only default workflow permissions, SHA-pinned
  third-party actions, no repository secrets in CI, secret scanning with push
  protection, Dependabot alerts and security updates, and private vulnerability
  reporting.

[Unreleased]: https://github.com/manustik/ophydra/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/manustik/ophydra/releases/tag/v0.2.1
[0.2.0]: https://github.com/manustik/ophydra/releases/tag/v0.2.0
[0.1.0]: https://github.com/manustik/ophydra/releases/tag/v0.1.0
