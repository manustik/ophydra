//! Protocol adapter contract.
//!
//! Adapters are statically registered and receive one check at a time. The
//! engine owns scheduling, concurrency limits, timeouts, cancellation and
//! result aggregation; adapters only implement protocol-specific configuration
//! validation and a single check.

use async_trait::async_trait;
use serde::Serialize;

use crate::credentials::Credential;
use crate::errors::AdapterError;
use crate::ids::TargetId;
use crate::models::{AdapterMetadata, AdapterOptions, CheckOutcome, ExecutionContext};
use crate::scope::NetworkTarget;

/// Request passed to [`ProtocolAdapter::check`] for one target.
#[derive(Debug, Clone, PartialEq)]
pub struct CheckRequest {
    /// Target being checked.
    pub target: TargetId,
    /// Adapter-specific target options (already validated).
    pub options: AdapterOptions,
    /// Runtime credential for live authentication checks (never persisted).
    pub credential: Option<Credential>,
}

/// Definitive observation returned by an adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckObservation {
    /// Legitimate outcome of the check.
    pub outcome: CheckOutcome,
    /// Human-readable, sanitized explanation.
    pub detail: String,
}

/// Result of a single adapter check.
///
/// Errors are represented explicitly and are never interpreted as an
/// authentication outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum CheckResponse {
    /// The check completed with a classification.
    Outcome(CheckObservation),
    /// The check could not be classified due to an error.
    Error(AdapterError),
}

impl CheckResponse {
    /// Builds a definitive outcome response.
    #[must_use]
    pub fn outcome(outcome: CheckOutcome, detail: impl Into<String>) -> Self {
        Self::Outcome(CheckObservation {
            outcome,
            detail: detail.into(),
        })
    }

    /// Builds an error response.
    #[must_use]
    pub fn error(error: AdapterError) -> Self {
        Self::Error(error)
    }
}

/// Contract implemented by every protocol adapter.
///
/// Lifecycle rules (see `docs/decisions/0004-adapter-contract.md`):
///
/// - `metadata` must return a stable identifier; the engine uses it for
///   static registration.
/// - `validate_config` is called for every target before execution starts.
/// - `check` must not perform network access unless `network_access` is
///   declared in its capabilities and the milestone permits it.
/// - Cancellation and timeouts are enforced by the engine by dropping the
///   future returned from `check`; adapters must therefore be cancel-safe and
///   must not detach background tasks or resources that outlive the future.
/// - Any resource owned by the adapter is released when the future is dropped
///   or the adapter itself is dropped.
#[async_trait]
pub trait ProtocolAdapter: Send + Sync {
    /// Returns static adapter metadata.
    fn metadata(&self) -> &AdapterMetadata;

    /// Validates adapter-specific options for a single target.
    fn validate_config(&self, options: &AdapterOptions) -> Result<(), AdapterError>;

    /// Returns the network endpoint targeted by validated options.
    ///
    /// Simulated adapters and external laboratory adapters return `None`. Live
    /// network adapters must return `Some` so the engine can enforce
    /// `network_scope` before validation and before every attempt (ADR 0010).
    fn network_target(
        &self,
        _options: &AdapterOptions,
    ) -> Result<Option<NetworkTarget>, AdapterError> {
        Ok(None)
    }

    /// Returns `true` when this adapter needs a runtime credential to run.
    ///
    /// Simulated adapters return `false`; live authentication adapters return
    /// `true` and the engine refuses to run them without a credential.
    fn requires_credential(&self) -> bool {
        false
    }

    /// Runs a single check against a target.
    async fn check(&self, context: &ExecutionContext, request: CheckRequest) -> CheckResponse;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::ErrorCategory;

    #[test]
    fn response_constructors_preserve_classification() {
        let outcome = CheckResponse::outcome(CheckOutcome::Passed, "accepted");
        assert!(matches!(
            outcome,
            CheckResponse::Outcome(CheckObservation {
                outcome: CheckOutcome::Passed,
                ..
            })
        ));

        let error = CheckResponse::error(AdapterError::timeout("slow"));
        assert!(matches!(
            error,
            CheckResponse::Error(ref adapter_error) if adapter_error.category() == ErrorCategory::Timeout
        ));
    }
}
