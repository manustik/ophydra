//! `ophydra config validate <FILE>` implementation.

use std::path::Path;
use std::process::ExitCode;

use ophydra_core::config::{CompiledConfig, ConfigIssue};
use ophydra_core::models::ExecutionMode;
use serde::Serialize;

use crate::bootstrap::build_registry;
use crate::cli::OutputFormat;
use crate::config_io::load_config_file;
use crate::exit;

#[derive(Debug, Serialize)]
struct ValidationReport<'a> {
    valid: bool,
    path: String,
    issues: &'a [ConfigIssue],
}

/// Validates a TOML configuration file without executing or networking.
///
/// Exit code `1` means the file was read but is invalid. Operational errors
/// (for example an unreadable file) are returned as `Err` and exit with `2`.
pub fn run(path: &Path, format: OutputFormat) -> anyhow::Result<ExitCode> {
    let registry = build_registry()?;
    let outcome = load_config_file(path, &registry)?;

    match outcome {
        Ok(compiled) => {
            print_network_warnings(&compiled);
            print_valid_config(path, &compiled, format)?;
            Ok(ExitCode::from(exit::SUCCESS))
        }
        Err(issues) => {
            print_invalid_config(path, &issues, format)?;
            Ok(ExitCode::from(exit::INVALID_CONFIG))
        }
    }
}

pub(crate) fn print_network_warnings(compiled: &CompiledConfig) {
    if compiled.policy.mode() == ExecutionMode::Network
        && compiled.policy.network_scope().min_interval_ms() < 100
    {
        eprintln!(
            "warning: network_scope.min_interval_ms is below 100 ms; this is intended for local laboratory/benchmark use only"
        );
    }
}

pub(crate) fn print_valid_config(
    path: &Path,
    compiled: &CompiledConfig,
    format: OutputFormat,
) -> anyhow::Result<()> {
    let report = ValidationReport {
        valid: true,
        path: path.display().to_string(),
        issues: &[],
    };
    match format {
        OutputFormat::Human => {
            println!("OK: {} is valid", report.path);
            println!(
                "  adapter={} mode={} targets={} allowed_targets={} max_attempts={} max_concurrency={}",
                compiled.plan.adapter,
                compiled.policy.mode(),
                compiled.plan.targets.len(),
                compiled.policy.allowed_targets().len(),
                compiled.policy.budget().max_attempts(),
                compiled.policy.budget().max_concurrency()
            );
        }
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
    }
    Ok(())
}

pub(crate) fn print_invalid_config(
    path: &Path,
    issues: &[ConfigIssue],
    format: OutputFormat,
) -> anyhow::Result<()> {
    let report = ValidationReport {
        valid: false,
        path: path.display().to_string(),
        issues,
    };
    match format {
        OutputFormat::Human => {
            println!("INVALID: {}", report.path);
            for issue in report.issues {
                let field = if issue.field.is_empty() {
                    "(document)"
                } else {
                    issue.field.as_str()
                };
                println!("  [{}] {}: {}", issue.code, field, issue.message);
            }
        }
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
    }
    Ok(())
}
