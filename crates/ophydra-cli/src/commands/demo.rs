//! `ophydra demo` implementation: deterministic built-in simulation.

use std::process::ExitCode;
use std::time::Duration;

use ophydra_core::errors::ErrorCategory;
use ophydra_core::events::{AuditEvent, EventSink};
use ophydra_core::ids::{AdapterId, TargetId};
use ophydra_core::models::{
    AdapterOptions, AuditPlan, AuditResult, ExecutionBudget, ExecutionMode, TargetDescriptor,
    TargetLabel,
};
use ophydra_core::policy::ScopePolicy;
use ophydra_engine::{Engine, RunControl};
use ophydra_lab::{ADAPTER_ID, Scenario};
use serde_json::{Map, Value};

use crate::bootstrap::build_registry;
use crate::cli::OutputFormat;

const DEMO_ATTEMPT_TIMEOUT_MS: u64 = 50;
const DEMO_RUN_TIMEOUT_MS: u64 = 2_500;
const DEMO_MAX_CONCURRENCY: u32 = 3;

/// Runs the built-in simulation across every laboratory scenario.
pub async fn run(format: OutputFormat) -> anyhow::Result<ExitCode> {
    let engine = Engine::new(build_registry()?);
    let plan = demo_plan()?;
    let policy = demo_policy(&plan)?;
    let control = RunControl::new();

    let signal_control = control.clone();
    let signal_task = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            signal_control.cancel();
        }
    });

    let sink = LoggingEventSink;
    let outcome = engine.run(&plan, &policy, &control, &sink).await;
    signal_task.abort();

    let result = outcome.map_err(|error| anyhow::anyhow!("demo run failed: {error}"))?;
    match format {
        OutputFormat::Human => render_human(&result),
        OutputFormat::Json => {
            let json = serde_json::to_string_pretty(&result)?;
            println!("{json}");
        }
    }
    Ok(ExitCode::SUCCESS)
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

fn render_human(result: &AuditResult) {
    println!("Ophydra simulation demo");
    println!("run: {}", result.run_id);
    println!("adapter: {}", result.adapter);
    println!("status: {}", result.status);
    println!();

    let target_width = column_width("TARGET", result.findings.iter().map(|f| f.target.as_str()));
    let outcome_width = column_width(
        "OUTCOME",
        result.findings.iter().map(|f| f.outcome.as_str()),
    );
    let error_width = column_width(
        "ERROR",
        result
            .findings
            .iter()
            .map(|f| f.error_category.map_or("-", ErrorCategory::as_str)),
    );

    println!(
        "{:<target_width$}  {:<outcome_width$}  {:<error_width$}  DETAIL",
        "TARGET", "OUTCOME", "ERROR"
    );
    for finding in &result.findings {
        let error = finding.error_category.map_or("-", ErrorCategory::as_str);
        println!(
            "{:<target_width$}  {:<outcome_width$}  {:<error_width$}  {}",
            finding.target.as_str(),
            finding.outcome.as_str(),
            error,
            finding.detail
        );
    }
    println!();

    let summary = result.summary;
    println!(
        "summary: total={} passed={} failed={} inconclusive={} skipped={} not_applicable={}",
        summary.total,
        summary.passed,
        summary.failed,
        summary.inconclusive,
        summary.skipped,
        summary.not_applicable
    );
}

fn column_width<'a>(header: &str, values: impl Iterator<Item = &'a str>) -> usize {
    values.map(str::len).fold(header.len(), usize::max)
}

/// Emits structured audit events to the `tracing` debug log on stderr.
#[derive(Debug, Clone, Copy, Default)]
struct LoggingEventSink;

impl EventSink for LoggingEventSink {
    fn emit(&self, event: &AuditEvent) {
        if tracing::enabled!(tracing::Level::DEBUG) {
            match serde_json::to_string(event) {
                Ok(json) => tracing::debug!(event = %json, "audit event"),
                Err(error) => tracing::debug!(%error, "failed to serialize audit event"),
            }
        }
    }
}
