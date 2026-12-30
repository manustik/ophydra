//! Example external adapter for Ophydra (ADR 0012 Stage 1 static integration).
//!
//! This crate lives outside the published Ophydra crates and demonstrates how
//! an external crate implements [`ProtocolAdapter`] using the adapter author
//! kit from `ophydra-conformance`, passes the conformance suite, and is
//! registered statically with `ophydra-engine`. It is simulated only and never
//! performs network access.

use ophydra_conformance::async_trait;
use ophydra_conformance::errors::AdapterError;
use ophydra_conformance::ids::AdapterId;
use ophydra_conformance::models::{
    AdapterMetadata, AdapterOptions, CheckOutcome, ExecutionContext,
};
use ophydra_conformance::simulated_metadata;
use ophydra_conformance::traits::{CheckRequest, CheckResponse, ProtocolAdapter};
use serde::Deserialize;

/// Stable identifier of the example adapter.
pub const ADAPTER_ID: &str = "example-echo";

/// Scripted simulated outcome for the example adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExampleMode {
    /// Report a simulated acceptance.
    Accept,
    /// Report a simulated rejection.
    Reject,
}

/// Strict per-target options accepted by the example adapter.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExampleOptions {
    /// Scripted outcome.
    pub mode: ExampleMode,
}

/// Deterministic external simulated adapter used as an integration example.
#[derive(Debug)]
pub struct ExampleEchoAdapter {
    metadata: AdapterMetadata,
}

impl ExampleEchoAdapter {
    /// Creates the example adapter with contract v2 metadata.
    #[must_use]
    pub fn new() -> Self {
        // Invariant: the static identifier only contains allowed characters.
        let id = AdapterId::new(ADAPTER_ID).expect("static example adapter id is valid");
        Self {
            metadata: simulated_metadata(
                id,
                "Example echo adapter",
                env!("CARGO_PKG_VERSION"),
                "External simulated adapter example; never opens sockets or contacts real services.",
            ),
        }
    }

    /// Parses and validates strict per-target options.
    pub fn parse_options(options: &AdapterOptions) -> Result<ExampleOptions, AdapterError> {
        options.to_typed().map_err(|error| {
            AdapterError::configuration(format!("invalid example-echo options: {error}"))
        })
    }
}

impl Default for ExampleEchoAdapter {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ProtocolAdapter for ExampleEchoAdapter {
    fn metadata(&self) -> &AdapterMetadata {
        &self.metadata
    }

    fn validate_config(&self, options: &AdapterOptions) -> Result<(), AdapterError> {
        Self::parse_options(options).map(|_| ())
    }

    async fn check(&self, _context: &ExecutionContext, request: CheckRequest) -> CheckResponse {
        match Self::parse_options(&request.options) {
            Ok(options) => match options.mode {
                ExampleMode::Accept => CheckResponse::outcome(
                    CheckOutcome::Passed,
                    "example adapter simulated acceptance",
                ),
                ExampleMode::Reject => CheckResponse::outcome(
                    CheckOutcome::Failed,
                    "example adapter simulated rejection",
                ),
            },
            Err(error) => CheckResponse::error(error),
        }
    }
}
