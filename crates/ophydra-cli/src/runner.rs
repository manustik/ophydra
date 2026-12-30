//! Shared execution path for `demo` and `run`: engine, Ctrl+C handling and output.

use std::process::ExitCode;

use ophydra_core::events::{AuditEvent, EventSink};
use ophydra_core::models::{AuditPlan, AuditResult};
use ophydra_core::policy::ScopePolicy;
use ophydra_engine::{AdapterRegistry, Engine, RunControl};

use crate::cli::OutputFormat;
use crate::output::render_result_human;

/// Executes a validated plan through the engine and prints its result.
///
/// Cancellation via Ctrl+C is forwarded to the engine's [`RunControl`].
pub(crate) async fn execute(
    registry: AdapterRegistry,
    plan: &AuditPlan,
    policy: &ScopePolicy,
    format: OutputFormat,
    heading: Option<&str>,
) -> anyhow::Result<ExitCode> {
    let engine = Engine::new(registry);
    let control = RunControl::new();

    let signal_control = control.clone();
    let signal_task = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            signal_control.cancel();
        }
    });

    let sink = LoggingEventSink;
    let outcome = engine.run(plan, policy, &control, &sink).await;
    signal_task.abort();

    let result = outcome.map_err(|error| anyhow::anyhow!("audit run failed: {error}"))?;
    print_result(format, heading, &result)?;
    Ok(ExitCode::SUCCESS)
}

fn print_result(
    format: OutputFormat,
    heading: Option<&str>,
    result: &AuditResult,
) -> anyhow::Result<()> {
    match format {
        OutputFormat::Human => print!("{}", render_result_human(heading, result)),
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(result)?),
    }
    Ok(())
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
