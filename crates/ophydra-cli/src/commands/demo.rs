//! `ophydra demo` implementation: deterministic built-in simulation.

use std::process::ExitCode;
use std::time::Duration;

use ophydra_core::ids::{AdapterId, TargetId};
use ophydra_core::models::{
    AdapterOptions, AuditPlan, ExecutionBudget, ExecutionMode, TargetDescriptor, TargetLabel,
};
use ophydra_core::policy::ScopePolicy;
use ophydra_lab::{ADAPTER_ID, Scenario};
use serde_json::{Map, Value};

use crate::bootstrap::build_registry;
use crate::cli::OutputFormat;
use crate::runner;

const DEMO_ATTEMPT_TIMEOUT_MS: u64 = 50;
const DEMO_RUN_TIMEOUT_MS: u64 = 2_500;
const DEMO_MAX_CONCURRENCY: u32 = 3;

/// Runs the built-in simulation across every laboratory scenario.
pub async fn run(format: OutputFormat) -> anyhow::Result<ExitCode> {
    let registry = build_registry()?;
    let plan = demo_plan()?;
    let policy = demo_policy(&plan)?;
    runner::execute(
        registry,
        &plan,
        &policy,
        format,
        Some("Ophydra simulation demo"),
    )
    .await
}

fn demo_plan() -> anyhow::Result<AuditPlan> {
    let mut targets = Vec::with_capacity(Scenario::ALL.len());
    for scenario in Scenario::ALL {
        let id = TargetId::new(format!("lab-{}", scenario.name().replace('_', "-")))?;
        let label = TargetLabel::new(format!("Synthetic lab target ({scenario})"))?;
        let mut options = Map::new();
        options.insert(
            "scenario".to_owned(),
            Value::String(scenario.name().to_owned()),
        );
        targets.push(TargetDescriptor {
            id,
            label,
            options: AdapterOptions::from_map(options),
        });
    }
    let adapter = AdapterId::new(ADAPTER_ID)?;
    Ok(AuditPlan::new(adapter, targets))
}

fn demo_policy(plan: &AuditPlan) -> anyhow::Result<ScopePolicy> {
    let max_attempts = u32::try_from(plan.targets.len())?;
    let budget = ExecutionBudget::new(
        max_attempts,
        DEMO_MAX_CONCURRENCY,
        Duration::from_millis(DEMO_ATTEMPT_TIMEOUT_MS),
        Duration::from_millis(DEMO_RUN_TIMEOUT_MS),
    )?;
    let allowlist = plan.targets.iter().map(|target| target.id.clone());
    Ok(ScopePolicy::new(
        ExecutionMode::Laboratory,
        budget,
        allowlist,
    ))
}
