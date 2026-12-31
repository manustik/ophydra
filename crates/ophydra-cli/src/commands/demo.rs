//! `ophydra demo` implementation: deterministic built-in simulation.

use std::path::Path;
use std::process::ExitCode;

use ophydra_core::config::{AuditConfig, BudgetConfig, PolicyConfig, TargetConfig};
use ophydra_core::ids::{AdapterId, TargetId};
use ophydra_core::models::{AdapterOptions, ExecutionMode};
use ophydra_lab::{ADAPTER_ID, Scenario};
use ophydra_store::RunSource;
use serde_json::{Map, Value};

use crate::bootstrap::build_registry;
use crate::cli::OutputFormat;
use crate::db::resolve_db_path;
use crate::runner::{self, PersistOptions};

const DEMO_ATTEMPT_TIMEOUT_MS: u64 = 50;
const DEMO_RUN_TIMEOUT_MS: u64 = 2_500;
const DEMO_MAX_CONCURRENCY: u32 = 3;

/// Runs the built-in simulation across every laboratory scenario.
///
/// Unless `--no-save` is given, the run and a TOML snapshot of its built-in
/// configuration are stored in the history database so it can be replayed.
pub async fn run(
    format: OutputFormat,
    no_save: bool,
    db: Option<&Path>,
) -> anyhow::Result<ExitCode> {
    let registry = build_registry()?;
    let config = demo_config()?;
    let compiled = config.compile().map_err(|issues| {
        let details = issues
            .iter()
            .map(|issue| issue.message.clone())
            .collect::<Vec<_>>()
            .join("; ");
        anyhow::anyhow!("built-in demo configuration failed validation: {details}")
    })?;
    let config_toml = toml::to_string_pretty(&config)?;
    let persist = if no_save {
        None
    } else {
        Some(PersistOptions {
            db_path: resolve_db_path(db),
            source: RunSource::Demo,
            config_toml,
            replayed_from: None,
        })
    };
    runner::execute(
        registry,
        &compiled.plan,
        &compiled.policy,
        None,
        false,
        false,
        format,
        Some("Ophydra simulation demo"),
        persist,
    )
    .await
}

fn demo_config() -> anyhow::Result<AuditConfig> {
    let mut targets = Vec::with_capacity(Scenario::ALL.len());
    let mut allowed_targets = Vec::with_capacity(Scenario::ALL.len());
    for scenario in Scenario::ALL {
        let id = TargetId::new(format!("lab-{}", scenario.name().replace('_', "-")))?;
        allowed_targets.push(id.clone());
        let label = format!("Synthetic lab target ({scenario})");
        let mut options = Map::new();
        options.insert(
            "scenario".to_owned(),
            Value::String(scenario.name().to_owned()),
        );
        targets.push(TargetConfig {
            id,
            label,
            options: AdapterOptions::from_map(options),
        });
    }
    let max_attempts = u32::try_from(targets.len())?;
    let adapter = AdapterId::new(ADAPTER_ID)?;
    Ok(AuditConfig {
        version: ophydra_core::config::CONFIG_VERSION,
        adapter,
        policy: PolicyConfig {
            mode: ExecutionMode::Laboratory,
            allowed_targets,
        },
        budget: BudgetConfig {
            max_attempts,
            max_concurrency: DEMO_MAX_CONCURRENCY,
            attempt_timeout_ms: DEMO_ATTEMPT_TIMEOUT_MS,
            run_timeout_ms: DEMO_RUN_TIMEOUT_MS,
        },
        targets,
        authorization: None,
        network_scope: None,
    })
}
