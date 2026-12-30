# ADR 0009: Adapter contract v2 and capability metadata

- **Status:** Accepted — implemented in v0.4.0 (metadata/versioning and conformance checks only; no live adapter, network or TLS code)
- **Date:** 2026-12-30
- **Phase:** 2 (Protocol architecture)
- **Implemented by:** `ophydra-core` metadata v2 types (`interface_version`, `TransportKind`, `AuthMechanism`, `Determinism`, `RiskProfile`, `CheckMode`, `config_schema_version`), engine interface-version rejection, simulator metadata, and expanded `ophydra-conformance` metadata checks. See "Implementation notes" at the end.

## Context

The v1 contract (`metadata`, `validate_config`, `check`) plus
`ophydra-conformance` is sufficient for the deterministic simulator. Before
any real protocol integration, callers and reviewers need to know more about
an adapter than its id and whether it is simulated: what transport and
authentication mechanisms it uses, how deterministic it is, what configuration
schema version it accepts and which operational risks (account lockout, rate
limits) it can create.

This ADR is a proposal for discussion and explicit approval. Nothing here is
implemented and no live adapter is permitted by it.

## Proposed metadata additions

`AdapterMetadata` would gain an `interface_version: u16` and a richer
`AdapterCapabilities` object:

| Field | Type | Meaning |
|---|---|---|
| `simulated` | bool | Existing flag: deterministic in-process simulation. |
| `network_access` | bool | Existing flag: may open network connections. |
| `transport` | enum `TransportKind` | `in_process`, `tcp`, `tls`, `udp`, `other` (`#[non_exhaustive]`). |
| `authentication` | list of `AuthMechanism` | Descriptive mechanisms such as `password`, `public_key`, `token`, `challenge_response`, `certificate`. |
| `config_schema_version` | u16 | Version of the strict per-target option schema accepted by `validate_config`. |
| `determinism` | enum `Determinism` | `deterministic`, `timing_dependent`, `non_deterministic`; replaces the suite's single global determinism switch with per-adapter expectations. |
| `risk` | struct `RiskProfile` | `account_lockout_possible: bool`, `rate_limit_sensitive: bool`, `destructive_actions: bool`. Informational until live adapters are approved. |
| `check_modes` | list of `CheckMode` | What a single `check` verifies (for example `connection_reachability`, `synthetic_handshake`, `credential_validation`); future live modes require ADR 0010 approval. |

### Interface versioning

- `interface_version` starts at `2` for the first metadata-v2 adapter; v1
  adapters report `1`.
- The engine refuses to run an adapter whose `interface_version` is greater
  than the engine's supported maximum.
- Adding optional metadata fields or new enum variants is a minor change;
  removing/renaming fields or changing the meaning of existing classifications
  is a major change with a migration note in `CHANGELOG.md`.
- `ophydra-conformance` is versioned together with the contract and checks the
  metadata invariants:
  - `network_access == false` for milestone 1/2 laboratory adapters and
    `simulated == true` implies `transport == in_process`;
  - `config_schema_version >= 1`;
  - `determinism == deterministic` matches the conformance determinism check;
  - risk flags and check modes are present and meaningful.

## Lifecycle and configuration

- The v1 lifecycle shape is retained: stateless `validate_config` before
  scheduling and one `check` per attempt, bounded by the engine. No
  adapter-owned connection pool or `prepare` hook is introduced until a
  reviewed concrete adapter demonstrates the need; adding such hooks requires
  an update to this ADR and the cancellation rules in ADR 0005.
- Per-target options remain strict adapter-owned data validated before
  execution. `config_schema_version` lets the conformance suite and docs pin
  expectations per adapter release.
- Error categories stay as defined in ADR 0004. New categories (for example
  rate limiting or certificate validation) require an ADR and JSON contract
  update because enum values are part of the public JSON contract.

## Migration path

1. Approve the field set and semantics in this ADR.
2. Add the metadata fields with defaults in `ophydra-core`, update the
   simulator metadata and extend `ophydra-conformance`.
3. Keep the engine compatibility check and document the version matrix.
4. Only then consider concrete protocol crates, still subject to ADR 0010.

## Open questions for review

- Should capability metadata live only in code (`ProtocolAdapter::metadata`)
  or also in a static manifest file for external plugin discovery (ADR 0012)?
- Should `check_modes` be informational or enforced by policy (for example
  laboratory policy only allowing `synthetic_handshake`)?
- Do we need structured per-protocol configuration documentation generated
  from the adapter, or is `config_schema_version` plus docs sufficient?

## Consequences if accepted

- Policy, CLI validation and reports can explain adapter capabilities without
  hard-coding protocol knowledge.
- The conformance suite becomes the executable specification for the expanded
  metadata.
- The change is additive and does not alter milestone 1–3 behaviour.

## Implementation notes (v0.4.0)

- `SUPPORTED_ADAPTER_INTERFACE_VERSION = 2`; the engine rejects adapters with
  `interface_version == 0` or greater than the supported maximum with
  `EngineError::UnsupportedInterfaceVersion` (configuration error, emitted as
  a `validation_failed` event before scheduling).
- `AdapterCapabilities` now carries `simulated`, `network_access`, `transport`,
  `authentication` (non-empty), `config_schema_version` (>= 1), `determinism`,
  `risk` and `check_modes` (non-empty).
- The built-in simulator declares `interface_version = 2`, `in_process`
  transport, `synthetic` authentication, schema version 1, deterministic
  behaviour, zero risk flags and `synthetic_handshake` check mode.
- `ophydra-conformance` enforces interface version, schema version, non-empty
  authentication/check modes, simulated/transport/network consistency and
  determinism metadata.
- Still out of scope and not activated: additional lifecycle hooks, live
  adapters, network access and TLS.
