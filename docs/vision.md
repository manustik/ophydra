# Ophydra vision

**One core. Multiple heads.** *(provisional tagline)*

Ophydra is a new-generation, open-source framework for **authorized** network
authentication security auditing. It takes inspiration from THC Hydra's modular
protocol model, but is an independent implementation written from the ground up
in Rust. It is not a port or fork of Hydra, and no Hydra code is used.

## Why

Hydra proved that a modular, protocol-oriented auditor is useful. Its C
implementation also shows the cost of a monolithic, globally coupled design:
memory-safety fixes, untyped error handling and a large attack surface, as
documented in `research/hydra-analysis.md`.

Ophydra aims for a foundation that can grow without accumulating architectural
debt:

- memory safety through Rust;
- protocol adapters isolated behind a stable contract;
- errors always distinguishable from genuine check outcomes;
- bounded, explicit concurrency with cancellation and deadlines;
- default-deny policy enforced by the core, not only by the CLI;
- structured, redacted observability with a stable JSON contract;
- deterministic tests and a fast, offline developer experience.

## Safety stance

Ophydra is intended for legitimate security auditing with explicit
authorization. Milestone 1 is **simulation-only**:

- no network access, TLS or real authentication attempts;
- no password dictionaries or credential-list ingestion;
- no spraying, lockout avoidance, CAPTCHA/MFA bypass, stealth, proxies or
  external scanning;
- synthetic fixtures and a deterministic in-process laboratory only.

Live protocol adapters are a future phase and require a separate security and
authorization review before any implementation. Engineering quality comes
before feature quantity.

## Principles

1. **Memory safety** — `#![forbid(unsafe_code)]` at workspace level.
2. **Modularity** — the core never depends on a concrete protocol.
3. **Reliability** — typed errors and explicit outcome classification.
4. **Concurrency** — bounded resources, explicit lifecycles, cooperative
   cancellation.
5. **Extensibility** — new capabilities do not modify unrelated components.
6. **Observability** — structured events and stable result documents.
7. **Testability** — deterministic, offline, property-based where suitable.
8. **Security by design** — explicit authorization, scoped execution, safe
   defaults and centralized redaction.

## Name

"Ophydra" is a working name; it has not been trademark- or domain-cleared. The
project is not published under any organization or domain without explicit
approval.
