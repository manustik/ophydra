//! `ophydra run <FILE>` implementation: execute a validated laboratory configuration.

use std::fs;
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context, bail};
use ophydra_core::credentials::Credential;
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
    user: Option<&str>,
    password_file: Option<&Path>,
) -> anyhow::Result<ExitCode> {
    let registry = build_registry()?;
    let text = read_config_text(file)?;
    match validate_text(&text, &registry) {
        Ok(compiled) => {
            if compiled.policy.mode() == ExecutionMode::Network && !authorized {
                bail!(
                    "network mode requires explicit authorization: pass --authorized to run this plan"
                );
            }
            let credential = load_credential(compiled.policy.mode(), user, password_file)?;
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
                credential,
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

fn load_credential(
    mode: ExecutionMode,
    user: Option<&str>,
    password_file: Option<&Path>,
) -> anyhow::Result<Option<Credential>> {
    let credential = match (user, password_file) {
        (None, None) => None,
        (Some(user), Some(path)) => {
            if mode != ExecutionMode::Network {
                bail!("--user and --password-file are only valid in network mode");
            }
            if user.is_empty() || user.chars().any(char::is_control) {
                bail!("--user must be non-empty and must not contain control characters");
            }
            let password = read_single_password(path)?;
            Some(Credential::new(user, password))
        }
        _ => bail!("--user and --password-file must be provided together"),
    };
    Ok(credential)
}

fn read_single_password(path: &Path) -> anyhow::Result<String> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("cannot read password file `{}`", path.display()))?;
    let password = raw
        .strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(raw.as_str());
    if password.is_empty() {
        bail!("password file `{}` is empty", path.display());
    }
    if password.contains(['\r', '\n']) {
        bail!(
            "password file `{}` must contain a single password (multi-line credential inputs arrive in Phase 6E)",
            path.display()
        );
    }
    Ok(password.to_owned())
}
