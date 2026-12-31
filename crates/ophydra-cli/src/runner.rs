//! Shared execution path for `demo`, `run` and `replay`: engine, Ctrl+C
//! handling, optional persistence and output.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::Context;
use ophydra_core::credentials::CredentialSource;
use ophydra_core::events::{AuditEvent, EventSink};
use ophydra_core::ids::AuditRunId;
use ophydra_core::models::{AuditPlan, AuditResult};
use ophydra_core::policy::ScopePolicy;
use ophydra_engine::{AdapterRegistry, DiscoveredCredential, Engine, RunControl};
use ophydra_store::{RunSource, RunStore, StoredRun};
use serde::Serialize;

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
#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute(
    registry: AdapterRegistry,
    plan: &AuditPlan,
    policy: &ScopePolicy,
    credentials: Option<Arc<dyn CredentialSource>>,
    continue_after_found: bool,
    show_credentials: bool,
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
        .run_with_credentials(
            plan,
            policy,
            &control,
            &sink,
            credentials,
            continue_after_found,
        )
        .await;
    signal_task.abort();

    let outcome = outcome.map_err(|error| anyhow::anyhow!("audit run failed: {error}"))?;
    let result = outcome.result;
    let discovered = outcome.discovered;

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

    print_result(
        format,
        heading,
        &result,
        show_credentials.then_some(discovered.as_slice()),
    )?;
    Ok(ExitCode::SUCCESS)
}

fn print_result(
    format: OutputFormat,
    heading: Option<&str>,
    result: &AuditResult,
    discovered: Option<&[DiscoveredCredential]>,
) -> anyhow::Result<()> {
    match format {
        OutputFormat::Human => {
            print!("{}", render_result_human(heading, result));
            if let Some(discovered) = discovered {
                if discovered.is_empty() {
                    println!("discovered credentials: none");
                } else {
                    println!("discovered credentials (ephemeral; never saved):");
                    for item in discovered {
                        println!(
                            "  target={} username={} password={}",
                            item.target,
                            item.credential.username(),
                            item.credential.expose_password()
                        );
                    }
                }
            }
        }
        OutputFormat::Json => {
            let ephemeral = discovered.map(|items| {
                items
                    .iter()
                    .map(|item| DiscoveredCredentialJson {
                        target: item.target.as_str(),
                        username: item.credential.username(),
                        password: item.credential.expose_password(),
                    })
                    .collect::<Vec<_>>()
            });
            let output = RunJson {
                result,
                discovered_credentials: ephemeral,
            };
            println!("{}", serde_json::to_string_pretty(&output)?);
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct RunJson<'a> {
    #[serde(flatten)]
    result: &'a AuditResult,
    #[serde(skip_serializing_if = "Option::is_none")]
    discovered_credentials: Option<Vec<DiscoveredCredentialJson<'a>>>,
}

#[derive(Serialize)]
struct DiscoveredCredentialJson<'a> {
    target: &'a str,
    username: &'a str,
    password: &'a str,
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
