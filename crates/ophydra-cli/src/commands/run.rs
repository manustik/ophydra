//! `ophydra run <FILE>` implementation: execute a validated laboratory configuration.

use std::path::Path;
use std::process::ExitCode;

use crate::bootstrap::build_registry;
use crate::cli::OutputFormat;
use crate::commands::config_validate::print_invalid_config;
use crate::config_io::load_config_file;
use crate::exit;
use crate::runner;

/// Loads, validates and executes a TOML configuration through the engine.
///
/// Exit codes: `0` when the run completes (even if findings are failed or
/// inconclusive), `1` when the configuration is invalid, `2` on operational or
/// engine errors.
pub async fn run(file: &Path, format: OutputFormat) -> anyhow::Result<ExitCode> {
    let registry = build_registry()?;
    match load_config_file(file, &registry)? {
        Ok(compiled) => {
            runner::execute(registry, &compiled.plan, &compiled.policy, format, None).await
        }
        Err(issues) => {
            print_invalid_config(file, &issues, format)?;
            Ok(ExitCode::from(exit::INVALID_CONFIG))
        }
    }
}
