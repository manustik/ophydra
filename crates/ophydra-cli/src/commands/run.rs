//! `ophydra run <FILE>` implementation: execute a validated laboratory configuration.

use std::path::Path;
use std::process::ExitCode;

use ophydra_core::models::ExecutionMode;
use ophydra_store::RunSource;

use crate::bootstrap::build_registry;
use crate::cli::OutputFormat;
use crate::commands::config_validate::{print_invalid_config, print_network_warnings};
use crate::config_io::{read_config_text, validate_text};
use crate::db::resolve_db_path;
use crate::exit;
use crate::runner::{self, PersistOptions};

/// Loads, validates and executes a TOML configuration through the engine.
///
/// Exit codes: `0` when the run completes (even if findings are failed or
/// inconclusive), `1` when the configuration is invalid, `2` on operational or
/// engine errors. Unless `--no-save` is given, the run and its configuration
/// snapshot are stored in the history database.
pub async fn run(
    file: &Path,
    format: OutputFormat,
    no_save: bool,
    db: Option<&Path>,
    authorized: bool,
) -> anyhow::Result<ExitCode> {
    let registry = build_registry()?;
    let text = read_config_text(file)?;
    match validate_text(&text, &registry) {
        Ok(compiled) => {
            if compiled.policy.mode() == ExecutionMode::Network && !authorized {
                anyhow::bail!(
                    "network mode requires explicit authorization: pass --authorized to run this plan"
                );
            }
            print_network_warnings(&compiled);
            let persist = if no_save {
                None
            } else {
                Some(PersistOptions {
                    db_path: resolve_db_path(db),
                    source: RunSource::Run,
                    config_toml: text,
                    replayed_from: None,
                })
            };
            runner::execute(
                registry,
                &compiled.plan,
                &compiled.policy,
                format,
                None,
                persist,
            )
            .await
        }
        Err(issues) => {
            print_invalid_config(file, &issues, format)?;
            Ok(ExitCode::from(exit::INVALID_CONFIG))
        }
    }
}
