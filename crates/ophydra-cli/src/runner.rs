//! Shared execution path for `demo`, `run` and `replay`: engine, Ctrl+C
//! handling, optional persistence and output.

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Context;
use ophydra_core::credentials::Credential;
use ophydra_core::events::{AuditEvent, EventSink};
use ophydra_core::ids::AuditRunId;
use ophydra_core::models::{AuditPlan, AuditResult};
use ophydra_core::policy::ScopePolicy;
use ophydra_engine::{AdapterRegistry, Engine, RunControl};
use ophydra_store::{RunSource, RunStore, StoredRun};

use crate::cli::OutputFormat;
use crate::output::render_result_human;

/// Persistence settings for an executed run.
pub(crate) struct PersistOptions {
    /// Path to the SQLite history database.
    pub(crate) db_path: PathBuf,
    /// How the run was produced.
    pub(crate) source: RunSource,
    /// Validated configuration snapshot used to execute (and replay) the run.
    pub(crate) config_toml: String,
    /// Original run id when this execution is a replay.
    pub(crate) replayed_from: Option<AuditRunId>,
}

/// Executes a validated plan through the engine, optionally saves it to the
/// history database and prints its result.
///
/// Cancellation via Ctrl+C is forwarded to the engine's [`RunControl`].
pub(crate) async fn execute(
    registry: AdapterRegistry,
    plan: &AuditPlan,
    policy: &ScopePolicy,
    credential: Option<Credential>,
    format: OutputFormat,
    heading: Option<&str>,
    persist: Option<PersistOptions>,
) -> anyhow::Result<ExitCode> {
    let store = match &persist {
        Some(options) => Some(RunStore::open(&options.db_path).with_context(|| {
            format!(
                "cannot open history database `{}`",
                options.db_path.display()
            )
        })?),
        None => None,
    };

    let engine = Engine::new(registry);
    let control = RunControl::new();

    let signal_control = control.clone();
    let signal_task = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            signal_control.cancel();
        }
    });

    let sink = LoggingEventSink;
    let outcome = engine
        .run_with_credential(plan, policy, &control, &sink, credential)
        .await;
    signal_task.abort();

    let result = outcome.map_err(|error| anyhow::anyhow!("audit run failed: {error}"))?;

    if let (Some(store), Some(options)) = (store, persist) {
        let stored = StoredRun::new(
            result.clone(),
            options.source,
            options.config_toml,
            options.replayed_from,
        );
        store.save_run(&stored).with_context(|| {
            format!(
                "cannot save run `{}` to history database `{}`",
                result.run_id,
                options.db_path.display()
            )
        })?;
    }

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
