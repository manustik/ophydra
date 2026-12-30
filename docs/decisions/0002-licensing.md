# ADR 0002: Project license (Apache-2.0)

- **Status:** Accepted
- **Date:** 2026-12-30
- **Decision owner:** Project maintainer

## Context

The brief requires Ophydra to be Open Source, asks for an evaluation of
Apache-2.0 and MIT with a recommendation, and forbids copying AGPL-covered
Hydra implementation. The maintainer selected **Apache-2.0**.

## Options considered

| Aspect | MIT | Apache-2.0 |
|---|---|---|
| Simplicity | Very short, easy to understand and apply | Longer text with more obligations |
| Permissiveness | Permissive, OSI-approved | Permissive, OSI-approved |
| Patent grant | None explicit | Explicit patent license from contributors |
| Patent retaliation | None | Patent litigation against the project terminates the grant |
| Trademark | Silent | Explicitly does not grant trademark rights |
| Redistribution duties | Preserve notice and license text | Preserve license, NOTICE where applicable, mark modified files |
| Compatibility with Rust ecosystem | Widely used (`MIT OR Apache-2.0` is common) | Widely used; common in security tooling and corporate adoption |

## Decision

Ophydra is licensed under **Apache-2.0** (full text in `LICENSE`).

Rationale:

- The explicit patent grant and patent-retaliation clause give users and
  contributors clearer protection than MIT, which is valuable for a security
  tool that companies and auditors may evaluate or integrate.
- The permissive terms still allow broad use, modification and redistribution.
- It keeps a clear boundary from Hydra's AGPL-3.0 code: Ophydra is an
  independent Apache-2.0 implementation with no copied code.

## Consequences

- Every source file is covered by the root `LICENSE`; contributors agree to
  license contributions under Apache-2.0 (see `CONTRIBUTING.md`).
- `deny.toml` enforces an allowlist of OSI-approved compatible licenses for
  dependencies and forbids unknown registries and git sources.
- Dependencies that are copyleft (AGPL/GPL) are rejected by `cargo-deny` unless
  an explicit exception is recorded in a future ADR.
- Attribution/NOTICE requirements must be satisfied by redistributors.

## Recommendation recorded for the brief

Dual `MIT OR Apache-2.0` was the usual Rust ecosystem default, but
single-license Apache-2.0 was chosen because it provides explicit patent terms
without making users reason about a choice of licenses.
