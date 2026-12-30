//! `ophydra export <RUN_ID>` implementation.

use std::fs;
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context, bail};
use ophydra_core::ids::AuditRunId;
use ophydra_report::{render_csv, render_html, render_json};

use crate::cli::ReportFormat;
use crate::db::open_store;

/// Exports a stored run as JSON, CSV or HTML to stdout or a file.
pub fn run(
    raw_run_id: &str,
    report: ReportFormat,
    output: Option<&Path>,
    db: Option<&Path>,
) -> anyhow::Result<ExitCode> {
    let run_id: AuditRunId = raw_run_id
        .parse()
        .with_context(|| format!("invalid run id `{raw_run_id}`"))?;
    let store = open_store(db)?;
    let Some(stored) = store.get_run(run_id)? else {
        bail!("run `{run_id}` was not found in the history database");
    };
    let content = match report {
        ReportFormat::Json => render_json(&stored.result)?,
        ReportFormat::Csv => render_csv(&stored.result),
        ReportFormat::Html => render_html(&stored.result),
    };
    match output {
        Some(path) => {
            fs::write(path, content)
                .with_context(|| format!("cannot write report to `{}`", path.display()))?;
        }
        None => print!("{content}"),
    }
    Ok(ExitCode::SUCCESS)
}
