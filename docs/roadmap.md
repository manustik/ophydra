# Roadmap

The roadmap follows the project brief. Items are directions, not commitments;
architectural decisions are reassessed after each phase.

## Phase 1 — Foundation (milestone 1, delivered)

- Rust workspace with pinned toolchain and strict lints.
- `ophydra-core`: domain models, state machine, error/outcome taxonomy,
  default-deny policy, strict configuration, redaction, adapter contract.
- `ophydra-engine`: bounded scheduler, deadlines, cancellation, panic
  isolation, structured events.
- `ophydra-lab`: deterministic in-process simulator with seven scenarios.
- `ophydra-cli`: `version`, `config validate`, `demo`; human and JSON output.
- Unit, integration, property-based and CLI tests; CI with fmt, clippy, tests,
  build and `cargo-deny`.
- Documentation, ADRs and Hydra reference analysis.

Explicitly **not** in Phase 1: live protocols, dictionaries/credential lists,
external targets, persistence, API, dashboard, plugin loading.

## Hardening — v0.2.0 (delivered)

- `ophydra run <FILE>`: execute validated laboratory configurations through
  the engine.
- `ophydra-conformance`: reusable adapter conformance suite (also run against
  the built-in simulator in CI).
- Fuzzing (`fuzz/`: `parse_config`, `sanitize_text`, `identifiers`),
  Criterion benchmarks for core hot paths, MSRV CI job (Rust 1.85.0),
  informational coverage job and `missing_docs` lint.
- JSON Schemas (`docs/schema/`) with contract tests, plus CLI shell
  completions and man page generation.

## Phase 2 — Protocol architecture

- Refine the adapter contract based on simulator experience and external
  contributor feedback.
- Define protocol capability metadata (loopback/lab-only first).
- ~~Establish protocol conformance test suites.~~ Delivered in v0.2.0 as
  `ophydra-conformance`; maintain and version it with the contract.
- Define the security and authorization review process that any live adapter
  must pass before implementation.
- Design a TLS abstraction only when a concrete reviewed adapter requires it.
- Release engineering: prebuilt binaries with checksums/attestations and a
  reviewed crates.io publishing process (no registry tokens in CI without
  approval).

## Phase 3 — Persistence and reporting

- Versioned, schema-validated SQLite persistence with explicit migrations.
- Historical audit results with retention rules.
- JSON and CSV export, HTML reports.
- Reproducible test sessions (replay of plans and results).
- No raw credential storage.

## Phase 4 — Extensibility

- Adapter registration for external crates.
- Versioned interfaces.
- Plugin security model and compatibility tests.
- Contributor documentation for external adapters.

## Phase 5 — Operational tooling (evaluate)

- REST API, dashboard, remote laboratory management.
- Prometheus metrics and OpenTelemetry integration.
- Containerized test environments.

Each phase requires ADRs for decisions with long-term impact and a threat
model update before widening the security boundary.
