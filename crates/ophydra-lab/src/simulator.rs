//! Deterministic in-process authentication simulator adapter.

use std::time::Duration;

use async_trait::async_trait;
use ophydra_core::errors::AdapterError;
use ophydra_core::ids::AdapterId;
use ophydra_core::models::{
    AdapterCapabilities, AdapterMetadata, AdapterOptions, AuthMechanism, CheckMode, CheckOutcome,
    Determinism, ExecutionContext, RiskProfile, SUPPORTED_ADAPTER_INTERFACE_VERSION, TransportKind,
};
use ophydra_core::traits::{CheckRequest, CheckResponse, ProtocolAdapter};
use serde::Deserialize;

use crate::fixtures::SyntheticIdentity;
use crate::scenarios::Scenario;

/// Identifier of the simulator adapter.
pub const ADAPTER_ID: &str = "simulator";
/// Human-readable adapter name.
pub const ADAPTER_NAME: &str = "Simulated authentication laboratory";
/// Adapter version.
pub const ADAPTER_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Upper bound accepted for simulated latency.
pub const MAX_LATENCY_MS: u64 = 60_000;

/// Strict per-target options of the simulator adapter.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimulatorOptions {
    /// Scenario scripted for the target.
    pub scenario: Scenario,
    /// Optional simulated service latency in milliseconds.
    #[serde(default)]
    pub latency_ms: u64,
}

/// In-process simulator implementing [`ProtocolAdapter`].
///
/// The adapter never performs network access and always produces the same
/// outcome for the same options (timing depends only on the simulated latency
/// and the engine's timeouts).
#[derive(Debug)]
pub struct SimulatedAuthAdapter {
    metadata: AdapterMetadata,
}

impl SimulatedAuthAdapter {
    /// Creates the simulator adapter.
    #[must_use]
    pub fn new() -> Self {
        // Invariant: the static identifier only contains allowed characters and
        // is shorter than the identifier limit; the test suite checks this.
        let id = AdapterId::new(ADAPTER_ID).expect("static simulator identifier is valid");
        Self {
            metadata: AdapterMetadata {
                id,
                name: ADAPTER_NAME.to_owned(),
                version: ADAPTER_VERSION.to_owned(),
                interface_version: SUPPORTED_ADAPTER_INTERFACE_VERSION,
                description:
                    "Deterministic in-process simulator; never opens sockets or contacts real services."
                        .to_owned(),
                capabilities: AdapterCapabilities {
                    simulated: true,
                    network_access: false,
                    transport: TransportKind::InProcess,
                    authentication: vec![AuthMechanism::Synthetic],
                    config_schema_version: 1,
                    determinism: Determinism::Deterministic,
                    risk: RiskProfile::default(),
                    check_modes: vec![CheckMode::SyntheticHandshake],
                },
            },
        }
    }

    /// Parses and validates simulator options.
    pub fn parse_options(options: &AdapterOptions) -> Result<SimulatorOptions, AdapterError> {
        let parsed: SimulatorOptions = options.to_typed().map_err(|error| {
            AdapterError::configuration(format!("invalid simulator options: {error}"))
        })?;
        if parsed.latency_ms > MAX_LATENCY_MS {
            return Err(AdapterError::configuration(format!(
                "latency_ms must not exceed {MAX_LATENCY_MS}"
            )));
        }
        Ok(parsed)
    }
}

impl Default for SimulatedAuthAdapter {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ProtocolAdapter for SimulatedAuthAdapter {
    fn metadata(&self) -> &AdapterMetadata {
        &self.metadata
    }

    fn validate_config(&self, options: &AdapterOptions) -> Result<(), AdapterError> {
        Self::parse_options(options).map(|_| ())
    }

    async fn check(&self, _context: &ExecutionContext, request: CheckRequest) -> CheckResponse {
        let options = match Self::parse_options(&request.options) {
            Ok(options) => options,
            Err(error) => return CheckResponse::Error(error),
        };

        if options.latency_ms > 0 && !matches!(options.scenario, Scenario::Timeout) {
            tokio::time::sleep(Duration::from_millis(options.latency_ms)).await;
        }

        let identity = SyntheticIdentity::new();
        match options.scenario {
            Scenario::Accepted => CheckResponse::outcome(
                CheckOutcome::Passed,
                format!(
                    "simulated service accepted synthetic identity `{}`",
                    identity.username
                ),
            ),
            Scenario::Rejected => CheckResponse::outcome(
                CheckOutcome::Failed,
                format!(
                    "simulated service rejected synthetic identity `{}`",
                    identity.username
                ),
            ),
            Scenario::Unavailable => CheckResponse::error(AdapterError::unavailable(
                "simulated service is unavailable",
            )),
            Scenario::Timeout => std::future::pending::<CheckResponse>().await,
            Scenario::ProtocolError => CheckResponse::error(AdapterError::protocol(
                "simulated service returned a malformed protocol response",
            )),
            Scenario::InconsistentResponse => CheckResponse::outcome(
                CheckOutcome::Inconclusive,
                "simulated service returned contradictory responses for the same synthetic identity",
            ),
            Scenario::InvalidConfig => CheckResponse::error(AdapterError::configuration(
                "simulated target configuration is rejected by the service",
            )),
        }
    }
}
