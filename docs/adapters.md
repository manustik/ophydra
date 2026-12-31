# Writing external adapters (Stage 1: static integration)

This guide is for authors of external Ophydra adapter crates using **ADR 0012
Stage 1**: vetted crates linked statically into a binary. Ophydra does not
dynamically load libraries, does not execute out-of-process plugins, and the
default `ophydra` CLI links only the built-in simulator. Stages 2–3 of ADR 0012
(out-of-process plugins, optional WASM) remain proposals and require explicit
maintainer approval.

Live protocol adapters (any adapter that performs network access or touches
real services) are **not** permitted by this guide. ADR 0010/0011/0014 are
accepted; Phase 6D/7 provide the built-in reviewed `http`, `ssh` and `ftp`
adapters in `ophydra-net`. External adapter crates remain simulated-only, and
additional live adapters still require their own review under ADR 0010 and the
`ophydra-net` crate boundary.

A complete compiling example lives in
[`examples/custom-adapter/`](../examples/custom-adapter) (workspace member,
`publish = false`, exercised by CI).

## 1. Add the adapter author kit

An adapter crate only needs `ophydra-conformance` (which re-exports the core
modules, `async_trait` and `serde`) and, for engine integration tests,
`ophydra-engine`:

```toml
[dependencies]
ophydra-conformance = "0.5"
serde = { version = "1", features = ["derive"] }

[dev-dependencies]
ophydra-engine = "0.5"
serde_json = "1"
tokio = { version = "1", features = ["rt", "macros"] }
```

`serde` must be a direct dependency so `#[derive(Deserialize)]` resolves; the
kit re-exports `async_trait` (used through `use ophydra_conformance::async_trait`)
and the core modules. `ophydra-engine` is only needed by the binary that embeds
the adapter or by engine integration tests.

Requirements:

- Adapter interface version: `ophydra_conformance::ADAPTER_INTERFACE_VERSION`
  (currently `2`). The engine refuses adapters with an unsupported version.
- Rust edition 2024 and current MSRV (see `Cargo.toml` of Ophydra).
- Keep external adapters covered by this guide **simulated and in-process**
  (`simulated = true`, `network_access = false`, `transport = in_process`).
  Live adapters are built-in static adapters in `ophydra-net` (currently
  `http`, `ssh` and `ftp`) after their adapter-specific review under
  ADR 0010/0011/0014.

## 2. Implement the contract

```rust
use ophydra_conformance::async_trait;
use ophydra_conformance::errors::AdapterError;
use ophydra_conformance::ids::AdapterId;
use ophydra_conformance::models::{
    AdapterMetadata, AdapterOptions, CheckOutcome, ExecutionContext,
};
use ophydra_conformance::simulated_metadata;
use serde::Deserialize;
use ophydra_conformance::traits::{CheckRequest, CheckResponse, ProtocolAdapter};

pub const ADAPTER_ID: &str = "example-echo";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Options {
    mode: Mode,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Accept,
    Reject,
}

#[derive(Debug)]
pub struct ExampleAdapter {
    metadata: AdapterMetadata,
}

impl ExampleAdapter {
    pub fn new() -> Self {
        let id = AdapterId::new(ADAPTER_ID).expect("static id is valid");
        Self {
            metadata: simulated_metadata(
                id,
                "Example adapter",
                env!("CARGO_PKG_VERSION"),
                "Simulated example adapter; never opens sockets.",
            ),
        }
    }
}

#[async_trait]
impl ProtocolAdapter for ExampleAdapter {
    fn metadata(&self) -> &AdapterMetadata {
        &self.metadata
    }

    fn validate_config(&self, options: &AdapterOptions) -> Result<(), AdapterError> {
        let _: Options = options
            .to_typed()
            .map_err(|error| AdapterError::configuration(format!("invalid options: {error}")))?;
        Ok(())
    }

    async fn check(&self, _context: &ExecutionContext, request: CheckRequest) -> CheckResponse {
        match request.options.to_typed::<Options>() {
            Ok(options) => match options.mode {
                Mode::Accept => CheckResponse::outcome(
                    CheckOutcome::Passed,
                    "simulated acceptance",
                ),
                Mode::Reject => CheckResponse::outcome(
                    CheckOutcome::Failed,
                    "simulated rejection",
                ),
            },
            Err(error) => CheckResponse::error(AdapterError::configuration(error.to_string())),
        }
    }
}
```

### Rules

- **Metadata:** use `simulated_metadata(...)` for laboratory adapters, or
  construct `AdapterMetadata` explicitly only with reviewed capability values.
  Required metadata fields: non-empty name/version/description, valid
  `interface_version`, `config_schema_version >= 1`, non-empty `authentication`
  and `check_modes`, consistent transport/network flags, and `determinism`
  matching the actual behaviour.
- **Strict options:** every adapter option struct must use
  `#[serde(deny_unknown_fields)]` (and ideally `#[serde(default)]` only where a
  missing value is safe). `validate_config` must reject invalid options with
  `AdapterError::configuration(...)`; never accept unknown fields.
- **Outcome vs error:** return `CheckResponse::Outcome` only for definitive
  classifications (`passed`, `failed`, `inconclusive`, `skipped`,
  `not_applicable`). Transport failures, timeouts, malformed responses and
  configuration errors must be `CheckResponse::Error(AdapterError)` with the
  appropriate `ErrorCategory`; errors are never mapped to `passed`/`failed`.
- **Cancellation and cleanup:** the engine cancels a check by dropping its
  future and enforces deadlines. Do not spawn detached tasks or leave resources
  that outlive the future. Release resources on drop.
- **Redaction:** never put secrets in metadata, options, errors, details or
  logs. `AdapterError::new` sanitizes messages, but design should keep secrets
  out of free-form text. If a target is intentionally unresponsive, model it as
  a *pending* option sample (see below) instead of blocking a normal check.
- **Determinism:** simulated adapters must return identical responses for
  identical input. If an adapter is intentionally non-deterministic, document
  why, set `determinism` accordingly, and disable the determinism requirement
  only with reviewer approval.

## 3. Run the conformance suite

Add valid, pending (optionally) and invalid option samples and run the suite in
an async test:

```rust
use std::sync::Arc;
use std::time::Duration;
use ophydra_conformance::{ConformanceSuite, models::AdapterOptions};
# use serde_json::{Value, json};

#[tokio::test]
async fn passes_conformance() {
    let report = ConformanceSuite::new(Arc::new(ExampleAdapter::new()))
        .with_valid_options([AdapterOptions::from_map(
            /* {"mode":"accept"} */ serde_json::Map::new(),
        )])
        .with_invalid_options([/* unknown field, bad enum, missing field */])
        .with_forbidden_substring("top-secret")
        .with_check_timeout(Duration::from_millis(500))
        .run()
        .await;
    assert!(report.is_ok(), "{report}");
}
```

The suite checks:

- metadata name/version/description, interface version, config schema version,
  non-empty authentication/check modes, simulated/transport/network consistency
  and determinism metadata;
- valid options pass `validate_config`, complete within the check timeout, do
  not panic, do not leak forbidden substrings, and return equal responses when
  run twice;
- pending options pass `validate_config` and keep `check` pending for the probe
  window (for simulated hung services that rely on the engine timeout);
- invalid options are rejected with `ErrorCategory::Configuration`, a non-empty
  sanitized message and no forbidden substring.

## 4. Register statically

External adapters are wired into a binary by registering them in an
`AdapterRegistry`; the engine and default CLI need no changes:

```rust
use std::sync::Arc;
use ophydra_engine::{AdapterRegistry, Engine};

let mut registry = AdapterRegistry::new();
registry.register(Arc::new(ExampleAdapter::new()))?;
let engine = Engine::new(registry);
```

The default `ophydra` CLI does not auto-load external crates. A team using an
external adapter builds its own binary embedding both `ophydra-engine` and the
adapter crate, or provides its own composition root. Dynamic discovery and
out-of-process plugins are explicitly out of scope for Stage 1.

## 5. Versioning and review checklist

- Follow Semantic Versioning for the adapter crate; keep the declared
  `interface_version` accurate. A breaking change to required metadata or
  check semantics requires coordinating with Ophydra's contract version.
- Keep the adapter's dependency tree minimal; run `cargo deny check` against
  your crate if it introduces new dependencies.
- Before sharing an adapter outside your team: run `cargo fmt --check`,
  `cargo clippy -- -D warnings`, `cargo test`, the conformance suite, and a
  security review of option parsing, error messages and redaction.
- **Live adapters:** stop for external crates. Network access, TLS, credentials
  or real-service interaction are governed by the accepted Phase 6 design (ADR
  0010 authorization/scope gate, ADR 0011 `rustls`, ADR 0014
  credentials/pacing/lab), are implemented only in the built-in static
  `ophydra-net` crate (`http`/`ssh` in 6D, control-only `ftp` in Phase 7), and
  still require an accepted adapter-specific review, updated threat model and
  loopback/lab tests before activation of any new adapter. External adapter
  crates remain simulated-only.
