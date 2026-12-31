//! `ophydra run <FILE>` implementation: execute a validated configuration.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::bail;
use ophydra_core::models::ExecutionMode;
use ophydra_store::RunSource;

use crate::bootstrap::build_registry;
use crate::cli::{OutputFormat, PairFormat};
use crate::commands::config_validate::{print_invalid_config, print_network_warnings};
use crate::config_io::{read_config_text, validate_text};
use crate::credentials::{self, CredentialOptions};
use crate::db::resolve_db_path;
use crate::exit;
use crate::runner::{self, PersistOptions};

/// Options for `ophydra run`.
pub(crate) struct RunOptions {
    pub(crate) format: OutputFormat,
    pub(crate) no_save: bool,
    pub(crate) authorized: bool,
    pub(crate) user: Option<String>,
    pub(crate) user_file: Option<PathBuf>,
    pub(crate) password_file: Option<PathBuf>,
    pub(crate) password_stdin: bool,
    pub(crate) pair_file: Option<PathBuf>,
    pub(crate) pair_format: PairFormat,
    pub(crate) deduplicate: bool,
    pub(crate) continue_after_found: bool,
    pub(crate) show_credentials: bool,
}

/// Loads, validates and executes a TOML configuration through the engine.
///
/// Exit codes: `0` when the run completes (even if findings are failed or
/// inconclusive), `1` when the configuration is invalid, `2` on operational or
/// engine errors. Unless `--no-save` is given, the run and its configuration
/// snapshot are stored in the history database.
pub async fn run(file: &Path, db: Option<&Path>, options: &RunOptions) -> anyhow::Result<ExitCode> {
    let registry = build_registry()?;
    let text = read_config_text(file)?;
    match validate_text(&text, &registry) {
        Ok(compiled) => {
            if compiled.policy.mode() == ExecutionMode::Network && !options.authorized {
                bail!(
                    "network mode requires explicit authorization: pass --authorized to run this plan"
                );
            }
            let source = credentials::load(
                compiled.policy.mode(),
                &CredentialOptions {
                    user: options.user.as_deref(),
                    user_file: options.user_file.as_deref(),
                    password_file: options.password_file.as_deref(),
                    password_stdin: options.password_stdin,
                    pair_file: options.pair_file.as_deref(),
                    pair_format: options.pair_format,
                    deduplicate: options.deduplicate,
                    continue_after_found: options.continue_after_found,
                    show_credentials: options.show_credentials,
                },
            )?;
            print_network_warnings(&compiled);
            let persist = if options.no_save {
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
                source,
                options.continue_after_found,
                options.show_credentials,
                options.format,
                None,
                persist,
            )
            .await
        }
        Err(issues) => {
            print_invalid_config(file, &issues, options.format)?;
            Ok(ExitCode::from(exit::INVALID_CONFIG))
        }
    }
}
