# ADR 0001: Initial architecture

- **Status:** Accepted
- **Date:** 2026-12-30
- **Milestone:** 1 (Core + Simulation Lab)

## Context

Ophydra starts as a greenfield Rust project for authorized network
authentication security auditing, inspired by THC Hydra's modular protocol
organisation but not derived from its code (see
`docs/research/hydra-analysis.md`). Milestone 1 must deliver a clean foundation
that works entirely offline: typed domain, default-deny policy, bounded
execution engine, deterministic simulator, CLI and tests. No real authentication
attempts are allowed in this milestone.

## Decision

1. **Modular monolith workspace** with four crates and one-way dependencies:
   - `ophydra-core`: pure domain, policy, configuration schema, redaction,
     adapter contract and events. No Tokio, no I/O, no protocol code.
   - `ophydra-lab`: deterministic in-process simulator implementing the adapter
     contract. Depends on `ophydra-core` only.
   - `ophydra-engine`: static registry, lifecycle, scheduler, deadlines,
     cancellation and result assembly. Depends on `ophydra-core`; uses Tokio.
   - `ophydra-cli`: `ophydra` binary, Clap commands, TOML loading, output
     formatting and logging. Depends on the three crates above.
2. **Static adapter registration** through `AdapterRegistry`; no dynamic
   loading, no plugin ABI, no trait-object discovery magic.
3. **Dependencies are introduced only with a concrete requirement.** Milestone 1
   adds no networking, TLS or database dependency. Allowed dependencies are
   pinned in `Cargo.lock` and checked by `cargo-deny`.
4. **Simulation only.** The only adapter linked into the binary is the
   simulator (`capabilities.simulated = true`,
   `capabilities.network_access = false`). Adding a live adapter requires a
   separate security and authorization review, a new ADR and an explicit
   milestone decision.
5. **Typed data at boundaries.** Internal APIs use newtypes and enums instead of
   free-form strings; errors (`ErrorCategory`) are distinct from legitimate
   check outcomes (`CheckOutcome`).
6. **Documentation and decisions are versioned with the code.** User-facing
   strings, source comments and docs are in English; Conventional Commits are
   used.

## Consequences

- `ophydra-core` can be tested deterministically without a runtime or network.
- The engine can only execute plans that pass `ScopePolicy::authorize`; the CLI
  cannot bypass policy checks.
- Protocol adapters cannot perform orchestration or spawn unbounded work.
- Adding an adapter changes code in `ophydra-lab`/future adapter crates and the
  bootstrap list, not the engine.
- More crates than a single `src/` tree, justified by independent
  responsibilities and compile-time boundaries.
- Future features (persistence, live protocols, API) require new ADRs and must
  not silently widen the milestone 1 security boundary.

## Alternatives considered

- **Single crate:** simpler layout but mixes presentation, policy and execution
  concerns and makes it harder to enforce dependency direction.
- **Dynamic plugins (`libloading`):** unnecessary for one adapter and would add
  an unvetted code-loading surface; deferred to the roadmap.
- **Microservices or distributed execution:** explicitly out of scope for the
  initial modular monolith.
