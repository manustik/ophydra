//! `ophydra config validate <FILE>` implementation.

use std::fs;
use std::path::Path;
use std::process::ExitCode;

use anyhow::Context;
use ophydra_core::config::{AuditConfig, CompiledConfig, ConfigIssue};
use ophydra_engine::AdapterRegistry;
use serde::Serialize;

use crate::bootstrap::build_registry;
use crate::cli::OutputFormat;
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
    let text = fs::read_to_string(path)
        .with_context(|| format!("cannot read configuration file `{}`", path.display()))?;
    let registry = build_registry()?;
    let outcome = validate_text(&text, &registry);
    let path_display = path.display().to_string();

    match outcome {
        Ok(compiled) => {
            let report = ValidationReport {
                valid: true,
                path: path_display,
                issues: &[],
            };
            print_report(format, &report, Some(&compiled))?;
            Ok(ExitCode::from(exit::SUCCESS))
        }
        Err(issues) => {
            let report = ValidationReport {
                valid: false,
                path: path_display,
                issues: &issues,
            };
            print_report(format, &report, None)?;
            Ok(ExitCode::from(exit::INVALID_CONFIG))
        }
    }
}

fn validate_text(
    text: &str,
    registry: &AdapterRegistry,
) -> Result<CompiledConfig, Vec<ConfigIssue>> {
    let table: toml::Table = match toml::from_str(text) {
        Ok(table) => table,
        Err(error) => {
            return Err(vec![ConfigIssue::new("toml_syntax", "", error.to_string())]);
        }
    };
    let config: AuditConfig = match table.try_into() {
        Ok(config) => config,
        Err(error) => {
            return Err(vec![ConfigIssue::new("schema", "", error.to_string())]);
        }
    };
    let compiled = config.compile()?;

    let mut issues = Vec::new();
    match registry.get(&compiled.plan.adapter) {
        None => issues.push(ConfigIssue::new(
            "unknown_adapter",
            "adapter",
            format!("adapter `{}` is not registered", compiled.plan.adapter),
        )),
        Some(adapter) => {
            for (index, target) in compiled.plan.targets.iter().enumerate() {
                if let Err(error) = adapter.validate_config(&target.options) {
                    issues.push(ConfigIssue::new(
                        "adapter_options",
                        format!("targets[{index}].options"),
                        error.to_string(),
                    ));
                }
            }
        }
    }

    if issues.is_empty() {
        Ok(compiled)
    } else {
        Err(issues)
    }
}

fn print_report(
    format: OutputFormat,
    report: &ValidationReport<'_>,
    compiled: Option<&CompiledConfig>,
) -> anyhow::Result<()> {
    match format {
        OutputFormat::Human => {
            if report.valid {
                println!("OK: {} is valid", report.path);
                if let Some(compiled) = compiled {
                    println!(
                        "  adapter={} targets={} allowed_targets={} max_attempts={} max_concurrency={}",
                        compiled.plan.adapter,
                        compiled.plan.targets.len(),
                        compiled.policy.allowed_targets().len(),
                        compiled.policy.budget().max_attempts(),
                        compiled.policy.budget().max_concurrency()
                    );
                }
            } else {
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
        }
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(report)?);
        }
    }
    Ok(())
}
