# ADR 0012: Extensibility and plugin security model

- **Status:** Stage 1 accepted and implemented in v0.5.0; Stages 2–3 remain Proposed — no dynamic plugin loading or out-of-process execution is active
- **Date:** 2026-12-30
- **Phase:** 4 (Extensibility)

## Context

Phase 4 should let contributors extend Ophydra without weakening the core
security guarantees (memory safety, bounded execution, redaction, default-deny
policy). The v1 architecture uses static registration in `AdapterRegistry` via
`Arc<dyn ProtocolAdapter>` and the contract is versioned by ADR 0009. Adding
third-party code raises three questions: how code is loaded, how its
capabilities are constrained and how compatibility is verified.

This ADR compares options and proposes a staged model. Activating any plugin
mechanism beyond statically linked, maintainer-vetted crates requires explicit
maintainer approval.

## Options compared

| Option | Isolation | ABI stability | Secrets/redaction | Complexity | Verdict |
|---|---|---|---|---|---|
| Dynamic libraries (`libloading`, C ABI) | None (same process, native code) | No stable Rust ABI; requires `unsafe`/FFI | Plugin can read process memory | Medium-high | **Rejected** — defeats memory-safety boundary |
| Statically linked crates (Cargo feature/registration) | Same as core | Rust compiler checks types | Reviewable with the crate | Low | **Adopt first** for vetted adapters |
| Out-of-process plugin (JSON-RPC over stdio) | Process boundary | Versioned JSON protocol | Plugin cannot read core memory; only receives dispatched requests | Medium | **Recommended default for third-party** |
| WASM/WASI sandbox | Strong sandbox, capability-based | Requires WIT/interface versioning, separate toolchain | Strong isolation; host-controlled imports | High | **Optional** for pure deterministic logic/simulators |

## Proposed staged model

### Stage 1 — Vetted static integrations (near term)

- External adapter crates are compiled into an Ophydra build only through
  explicit opt-in Cargo features or a custom build; there is no runtime
  loading.
- Every adapter passes `ophydra-conformance`, exposes metadata v2 (ADR 0009)
  and is reviewed against the relevant parts of ADR 0010.
- This is sufficient for first-party or maintainer-vetted protocol crates and
  keeps the current threat model unchanged.

### Stage 2 — Out-of-process plugins (recommended for third-party code)

- A plugin is a separate executable speaking a versioned JSON-RPC protocol
  over stdin/stdout. It receives one `check` request at a time with the
  already-validated options and execution context; it returns the same
  `CheckResponse` classification structure.
- The engine owns scheduling, budgets, timeouts and cancellation. Cancelling
  kills the plugin process tree; a hung or crashed plugin produces an
  `inconclusive` / `internal` finding, never `passed`/`failed`.
- **Capability declaration and enforcement:** the manifest declares requested
  capabilities (for example `network`, `filesystem`, `env`). Ophydra refuses to
  dispatch to a plugin requesting capabilities outside the current mode:
  `network` requires the ADR 0010 live gate; `filesystem` and `env` default to
  denied. OS-level sandboxing (containers, seccomp, namespaces) is desirable
  but cannot be assumed cross-platform; the manifest and policy check are the
  minimum enforcement.
- **No core secrets by default:** plugin requests contain only what a check
  needs. Any future credential provider must be capability-scoped and
  explicitly granted per plugin.
- **Manifest sketch** (TOML/YAML, exact schema to be designed during
  implementation):

  ```toml
  schema_version = 1
  id = "example-protocol"
  name = "Example protocol adapter"
  version = "0.1.0"
  interface_version = 2
  entrypoint = "ophydra-plugin-example"
  capabilities = { network = false, filesystem = false, env = [] }
  sha256 = "<archive or binary digest>"
  signature = "<optional detached signature>"
  ```

- **Trust and signatures:** third-party plugins require an explicitly
  installed trust decision (TOFU or pinned public key); signed manifests are
  recommended and the signature verification design needs its own ADR before
  activation. Plugins are disabled by default (`plugins.enabled = false`).
- **Compatibility:** the plugin protocol has its own `protocol_version`;
  Ophydra negotiates it, runs a handshake (metadata + conformance probes) and
  rejects incompatible plugins before scheduling work.

### Stage 3 — WASM/WASI (optional, evaluate later)

- A good fit for deterministic pure-logic adapters or simulators with no
  ambient authority; WASI socket support and cross-language tooling are still
  evolving and would add a runtime dependency (`wasmtime`).
- Not proposed for network adapters until the capability model and live gate
  are mature.

## Testing and review requirements before activation

- Protocol schema tests, malformed/hostile plugin message tests and fuzz
  targets for the plugin codec.
- Process-kill/cancellation tests, timeout tests, crash/restart isolation
  tests and capability-refusal tests.
- Supply-chain review of any runtime dependency and manifest signature design.
- Threat-model update and an accepted ADR recording the maintainer's
  activation decision; no plugin loading is enabled in release binaries before
  that is approved.

## Consequences

- No dynamic library loading is ever introduced into the core.
- Phase 4 work can begin safely with documentation, manifest schema design and
  static external-crate support without opening a code-execution surface.
- Third-party extensibility, if pursued, defaults to process isolation with
  explicit capabilities rather than in-process plugins.

## Implementation notes (v0.5.0 — Stage 1 only)

- `ophydra-conformance` 0.5.0 doubles as the **adapter author kit**: it
  re-exports the core modules (`models`, `traits`, `ids`, `errors`, `events`,
  `policy`, `state`), `async_trait` and `serde`, and provides
  `ADAPTER_INTERFACE_VERSION` plus `simulated_metadata(...)` for conformant
  laboratory metadata.
- `docs/adapters.md` documents writing an external adapter crate, the contract
  rules, conformance requirements, static registration and the review
  checklist.
- `examples/custom-adapter` (`ophydra-adapter-example`, `publish = false`) is
  a workspace member that implements an external simulated adapter using only
  the published adapter author kit and `ophydra-engine`; it passes
  `ophydra-conformance` and runs through `Engine` in workspace CI. It is not
  linked into the default `ophydra` CLI and is not published.
- No manifest-based plugin discovery, signing, out-of-process protocol or WASM
  runtime is implemented. Stage 2 (out-of-process capability-scoped plugins)
  and Stage 3 (optional WASM) require explicit maintainer approval, a manifest
  and signature ADR, threat-model update and separate compatibility tests
  before activation.
