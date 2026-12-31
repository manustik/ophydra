//! `ophydra replay <RUN_ID>` implementation.

use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context, bail};
use ophydra_core::ids::AuditRunId;
use ophydra_core::models::ExecutionMode;
use ophydra_store::RunSource;

use crate::bootstrap::build_registry;
use crate::cli::OutputFormat;
use crate::config_io::validate_text;
use crate::db::{open_store, resolve_db_path};
use crate::runner::{self, PersistOptions};

/// Loads the stored configuration snapshot of `raw_run_id`, validates and
/// executes it again, and stores the new run as a replay linked to the original.
pub async fn run(
    raw_run_id: &str,
    format: OutputFormat,
    db: Option<&Path>,
) -> anyhow::Result<ExitCode> {
    let run_id: AuditRunId = raw_run_id
        .parse()
        .with_context(|| format!("invalid run id `{raw_run_id}`"))?;
    let store = open_store(db)?;
    let Some(stored) = store.get_run(run_id)? else {
        bail!("run `{run_id}` was not found in the history database");
    };
    drop(store);

    let registry = build_registry()?;
    let compiled = match validate_text(&stored.config_toml, &registry) {
        Ok(compiled) => compiled,
        Err(issues) => {
            let details = issues
                .iter()
                .map(|issue| format!("[{}] {}: {}", issue.code, issue.field, issue.message))
                .collect::<Vec<_>>()
                .join("; ");
            bail!("stored configuration for run `{run_id}` is no longer valid: {details}");
        }
    };
    if compiled.policy.mode() == ExecutionMode::Network {
        bail!(
            "network/live runs cannot be replayed; re-run the configuration explicitly with credentials"
        );
    }
    let persist = PersistOptions {
        db_path: resolve_db_path(db),
        source: RunSource::Replay,
        config_toml: stored.config_toml,
        replayed_from: Some(run_id),
    };
    runner::execute(
        registry,
        &compiled.plan,
        &compiled.policy,
        None,
        false,
        false,
        format,
        None,
        Some(persist),
    )
    .await
}
