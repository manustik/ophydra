//! Audit orchestration engine.

use std::sync::Arc;

use ophydra_core::events::{EventKind, EventSink};
use ophydra_core::ids::AuditRunId;
use ophydra_core::models::{
    AuditPlan, AuditResult, ExecutionContext, SUPPORTED_ADAPTER_INTERFACE_VERSION,
};
use ophydra_core::policy::{AuthorizedPlan, ScopePolicy};
use ophydra_core::state::ExecutionStatus;
use ophydra_core::traits::ProtocolAdapter;

use crate::control::RunControl;
use crate::error::EngineError;
use crate::lifecycle::Lifecycle;
use crate::registry::AdapterRegistry;
use crate::scheduler::{Termination, execute_attempts};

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
        let run_id = AuditRunId::generate();
        let mut lifecycle = Lifecycle::begin(run_id, sink)?;

        let validated = self.validate(plan, policy);
        let (adapter, authorized) = match validated {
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
            mode: policy.mode(),
        };
        let (findings, termination) = execute_attempts(
            run_id,
            adapter,
            &context,
            &targets,
            authorized.budget(),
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
    ) -> Result<(Arc<dyn ProtocolAdapter>, AuthorizedPlan), EngineError> {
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
        for target in &plan.targets {
            adapter.validate_config(&target.options).map_err(|error| {
                EngineError::AdapterConfig {
                    target: target.id.clone(),
                    message: error.to_string(),
                }
            })?;
        }
        Ok((adapter, authorized))
    }
}
