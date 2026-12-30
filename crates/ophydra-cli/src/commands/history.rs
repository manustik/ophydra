//! `ophydra history list|show` implementation.

use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context, bail};
use ophydra_core::ids::AuditRunId;
use ophydra_store::RunSummary;
use serde::Serialize;

use crate::cli::{HistoryCommand, OutputFormat};
use crate::db::open_store;
use crate::output::render_result_human;

#[derive(Debug, Serialize)]
struct HistoryList<'a> {
    runs: &'a [RunSummary],
}

/// Runs a history subcommand against the history database.
pub fn run(
    command: &HistoryCommand,
    format: OutputFormat,
    db: Option<&Path>,
) -> anyhow::Result<ExitCode> {
    match command {
        HistoryCommand::List { limit } => list(*limit, format, db),
        HistoryCommand::Show { run_id } => show(run_id, format, db),
    }
}

fn list(limit: u32, format: OutputFormat, db: Option<&Path>) -> anyhow::Result<ExitCode> {
    if limit == 0 {
        bail!("--limit must be greater than zero");
    }
    let store = open_store(db)?;
    let runs = store.list_runs(limit)?;
    match format {
        OutputFormat::Human => {
            if runs.is_empty() {
                println!("no runs stored");
                return Ok(ExitCode::SUCCESS);
            }
            println!(
                "{:<36}  {:<30}  {:<10}  {:<10}  {:<6}  SUMMARY",
                "RUN ID", "RECORDED AT", "ADAPTER", "STATUS", "SOURCE"
            );
            for run in &runs {
                let summary = run.summary;
                println!(
                    "{:<36}  {:<30}  {:<10}  {:<10}  {:<6}  total={} passed={} failed={} inconclusive={} skipped={} not_applicable={}",
                    run.run_id,
                    run.recorded_at,
                    run.adapter,
                    run.status,
                    run.source.as_str(),
                    summary.total,
                    summary.passed,
                    summary.failed,
                    summary.inconclusive,
                    summary.skipped,
                    summary.not_applicable
                );
            }
        }
        OutputFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&HistoryList { runs: &runs })?
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn show(raw_run_id: &str, format: OutputFormat, db: Option<&Path>) -> anyhow::Result<ExitCode> {
    let run_id: AuditRunId = raw_run_id
        .parse()
        .with_context(|| format!("invalid run id `{raw_run_id}`"))?;
    let store = open_store(db)?;
    let Some(stored) = store.get_run(run_id)? else {
        bail!("run `{run_id}` was not found in the history database");
    };
    match format {
        OutputFormat::Human => {
            println!("recorded: {}", stored.recorded_at);
            println!("source: {}", stored.source.as_str());
            if let Some(replayed_from) = stored.replayed_from {
                println!("replayed_from: {replayed_from}");
            }
            println!();
            print!("{}", render_result_human(None, &stored.result));
        }
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&stored)?);
        }
    }
    Ok(ExitCode::SUCCESS)
}
