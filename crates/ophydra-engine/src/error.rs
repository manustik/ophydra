//! Engine-level errors.

use ophydra_core::errors::ErrorCategory;
use ophydra_core::events::Component;
use ophydra_core::ids::{AdapterId, TargetId};
use ophydra_core::models::ExecutionMode;
use ophydra_core::policy::PolicyViolation;
use ophydra_core::state::InvalidTransition;

/// Error returned when registering adapters fails.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegistryError {
    /// An adapter with the same identifier is already registered.
    #[error("adapter `{0}` is already registered")]
    Duplicate(AdapterId),
}

/// Error returned when a run cannot start or complete successfully.
///
/// Per-attempt failures do not surface as `EngineError`; they become findings.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EngineError {
    /// The plan names an adapter that is not registered.
    #[error("adapter `{0}` is not registered")]
    AdapterNotRegistered(AdapterId),
    /// The scope policy rejected the plan.
    #[error("policy denied the plan: {0}")]
    Policy(#[from] PolicyViolation),
    /// The adapter rejected the options of a target during validation.
    #[error("adapter rejected the configuration of target `{target}`: {message}")]
    AdapterConfig {
        /// Target whose options were rejected.
        target: TargetId,
        /// Sanitized error description.
        message: String,
    },
    /// The adapter declares an interface version this engine cannot run.
    #[error(
        "adapter `{adapter}` declares unsupported interface version {found}; supported versions are 1..={supported}"
    )]
    UnsupportedInterfaceVersion {
        /// Adapter whose metadata was rejected.
        adapter: AdapterId,
        /// Interface version declared by the adapter.
        found: u16,
        /// Highest interface version supported by this engine.
        supported: u16,
    },
    /// The adapter's network capability does not match the selected mode.
    #[error(
        "adapter `{adapter}` declares network_access={network_access} which is incompatible with `{mode}` mode"
    )]
    AdapterModeMismatch {
        /// Adapter whose metadata was rejected.
        adapter: AdapterId,
        /// Mode requested by the policy.
        mode: ExecutionMode,
        /// Whether the adapter declared network access.
        network_access: bool,
    },
    /// A network-mode adapter did not declare a network endpoint for a target.
    #[error("network adapter did not declare a network endpoint for target `{target}`")]
    NetworkTargetMissing {
        /// Target missing an endpoint.
        target: TargetId,
    },
    /// A live authentication adapter requires a runtime credential.
    #[error("adapter `{adapter}` requires a runtime credential")]
    CredentialRequired {
        /// Adapter that requires a credential.
        adapter: AdapterId,
    },
    /// A runtime credential source could not be opened or produced no credentials.
    #[error("credential source error: {message}")]
    CredentialSource {
        /// Sanitized description that never contains credential values.
        message: String,
    },
    /// An internal lifecycle transition was rejected.
    #[error(transparent)]
    State(#[from] InvalidTransition),
}

impl EngineError {
    /// Error category reported in events.
    #[must_use]
    pub fn category(&self) -> ErrorCategory {
        match self {
            Self::AdapterNotRegistered(_)
            | Self::AdapterConfig { .. }
            | Self::UnsupportedInterfaceVersion { .. }
            | Self::AdapterModeMismatch { .. }
            | Self::NetworkTargetMissing { .. }
            | Self::CredentialRequired { .. }
            | Self::CredentialSource { .. } => ErrorCategory::Configuration,
            Self::Policy(_) => ErrorCategory::PolicyDenied,
            Self::State(_) => ErrorCategory::Internal,
        }
    }

    /// Component responsible for the error.
    #[must_use]
    pub fn component(&self) -> Component {
        match self {
            Self::Policy(_) => Component::Policy,
            Self::AdapterNotRegistered(_)
            | Self::AdapterConfig { .. }
            | Self::UnsupportedInterfaceVersion { .. }
            | Self::AdapterModeMismatch { .. }
            | Self::NetworkTargetMissing { .. }
            | Self::CredentialRequired { .. }
            | Self::CredentialSource { .. }
            | Self::State(_) => Component::Engine,
        }
    }
}
