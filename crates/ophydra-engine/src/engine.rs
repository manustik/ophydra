//! Audit orchestration engine.

use std::sync::Arc;

use ophydra_core::credentials::Credential;
use ophydra_core::events::{EventKind, EventSink};
use ophydra_core::ids::AuditRunId;
use ophydra_core::models::{
    AuditPlan, AuditResult, ExecutionContext, ExecutionMode, SUPPORTED_ADAPTER_INTERFACE_VERSION,
};
use ophydra_core::policy::{AuthorizedPlan, ScopePolicy};
use ophydra_core::scope::NetworkTarget;
use ophydra_core::state::ExecutionStatus;
use ophydra_core::traits::ProtocolAdapter;

use crate::control::RunControl;
use crate::error::EngineError;
use crate::lifecycle::Lifecycle;
use crate::registry::AdapterRegistry;
use crate::scheduler::{NetworkExecution, Termination, execute_attempts};

struct Validated {
    adapter: Arc<dyn ProtocolAdapter>,
    authorized: AuthorizedPlan,
    network_targets: Vec<NetworkTarget>,
}

/// Orchestrates validation, bounded execution and result assembly.
#[derive(Debug, Clone)]
pub struct Engine {
    registry: AdapterRegistry,
}

impl Engine {
    /// Creates an engine backed by the given adapter registry.
    #[must_use]
    pub fn new(registry: AdapterRegistry) -> Self {
        Self { registry }
    }

    /// Returns the adapter registry.
    #[must_use]
    pub fn registry(&self) -> &AdapterRegistry {
        &self.registry
    }

    /// Validates, authorizes and executes a plan.
    ///
    /// Validation failures are returned as [`EngineError`] and emit a
    /// `validation_failed` event. Attempt-level errors never abort the run:
    /// they become findings, and the run completes with status `completed`,
    /// `cancelled` or `timed_out`.
    pub async fn run(
        &self,
        plan: &AuditPlan,
        policy: &ScopePolicy,
        control: &RunControl,
        sink: &dyn EventSink,
    ) -> Result<AuditResult, EngineError> {
        self.run_with_credential(plan, policy, control, sink, None)
            .await
    }

    /// Validates, authorizes and executes a plan with an optional runtime
    /// credential for live authentication adapters.
    pub async fn run_with_credential(
        &self,
        plan: &AuditPlan,
        policy: &ScopePolicy,
        control: &RunControl,
        sink: &dyn EventSink,
        credential: Option<Credential>,
    ) -> Result<AuditResult, EngineError> {
        let run_id = AuditRunId::generate();
        let mut lifecycle = Lifecycle::begin(run_id, sink)?;

        let validated = self.validate(plan, policy, credential.as_ref());
        let Validated {
            adapter,
            authorized,
            network_targets,
        } = match validated {
            Ok(validated) => validated,
            Err(error) => {
                lifecycle.validation_failed(&error)?;
                return Err(error);
            }
        };

        lifecycle.start_running(&authorized.plan().adapter)?;

        let targets = authorized.plan().targets.clone();
        let context = ExecutionContext {
            run_id,
            adapter: authorized.plan().adapter.clone(),
            mode: authorized.mode(),
            network_scope: (authorized.mode() == ExecutionMode::Network)
                .then(|| authorized.network_scope().clone()),
        };
        let network = (authorized.mode() == ExecutionMode::Network).then_some(NetworkExecution {
            scope: authorized.network_scope(),
            endpoints: &network_targets,
        });
        let (findings, termination) = execute_attempts(
            run_id,
            adapter,
            &context,
            &targets,
            authorized.budget(),
            network,
            credential,
            control.token(),
            sink,
        )
        .await;

        let (status, kind) = match termination {
            Termination::Completed => (ExecutionStatus::Completed, EventKind::RunCompleted),
            Termination::Cancelled => (ExecutionStatus::Cancelled, EventKind::RunCancelled),
            Termination::TimedOut => (ExecutionStatus::TimedOut, EventKind::RunTimedOut),
        };
        lifecycle.finish(status, kind)?;

        Ok(AuditResult::new(
            run_id,
            authorized.plan().adapter.clone(),
            status,
            findings,
        ))
    }

    fn validate(
        &self,
        plan: &AuditPlan,
        policy: &ScopePolicy,
        credential: Option<&Credential>,
    ) -> Result<Validated, EngineError> {
        let adapter = self
            .registry
            .get(&plan.adapter)
            .ok_or_else(|| EngineError::AdapterNotRegistered(plan.adapter.clone()))?;
        let interface_version = adapter.metadata().interface_version;
        if interface_version == 0 || interface_version > SUPPORTED_ADAPTER_INTERFACE_VERSION {
            return Err(EngineError::UnsupportedInterfaceVersion {
                adapter: plan.adapter.clone(),
                found: interface_version,
                supported: SUPPORTED_ADAPTER_INTERFACE_VERSION,
            });
        }
        let authorized = policy.authorize(plan)?;
        let network_mode = policy.mode() == ExecutionMode::Network;
        let network_access = adapter.metadata().capabilities.network_access;
        if network_access != network_mode {
            return Err(EngineError::AdapterModeMismatch {
                adapter: plan.adapter.clone(),
                mode: policy.mode(),
                network_access,
            });
        }
        if adapter.requires_credential() && credential.is_none() {
            return Err(EngineError::CredentialRequired {
                adapter: plan.adapter.clone(),
            });
        }
        for target in &plan.targets {
            adapter.validate_config(&target.options).map_err(|error| {
                EngineError::AdapterConfig {
                    target: target.id.clone(),
                    message: error.to_string(),
                }
            })?;
        }
        let mut network_targets = Vec::new();
        if network_mode {
            for target in &plan.targets {
                let endpoint = adapter
                    .network_target(&target.options)
                    .map_err(|error| EngineError::AdapterConfig {
                        target: target.id.clone(),
                        message: error.to_string(),
                    })?
                    .ok_or_else(|| EngineError::NetworkTargetMissing {
                        target: target.id.clone(),
                    })?;
                policy.authorize_network_target(&target.id, &endpoint)?;
                network_targets.push(endpoint);
            }
        }
        Ok(Validated {
            adapter,
            authorized,
            network_targets,
        })
    }
}
