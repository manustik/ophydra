//! Shared configuration loading and validation for `config validate` and `run`.

use std::fs;
use std::path::Path;

use anyhow::Context;
use ophydra_core::config::{AuditConfig, CompiledConfig, ConfigIssue};
use ophydra_core::models::ExecutionMode;
use ophydra_engine::AdapterRegistry;

/// Reads a configuration file as UTF-8 text.
pub(crate) fn read_config_text(path: &Path) -> anyhow::Result<String> {
    fs::read_to_string(path)
        .with_context(|| format!("cannot read configuration file `{}`", path.display()))
}

/// Reads a TOML configuration file and validates it without executing anything.
///
/// Operational errors (unreadable file) are returned as `Err`; invalid
/// configuration is returned as `Ok(Err(issues))`.
pub(crate) fn load_config_file(
    path: &Path,
    registry: &AdapterRegistry,
) -> anyhow::Result<Result<CompiledConfig, Vec<ConfigIssue>>> {
    let text = read_config_text(path)?;
    Ok(validate_text(&text, registry))
}

/// Validates TOML text: syntax, strict schema, semantic compilation, policy
/// authorization and adapter option validation.
pub(crate) fn validate_text(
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
            let mut options_valid = vec![true; compiled.plan.targets.len()];
            for (index, target) in compiled.plan.targets.iter().enumerate() {
                if let Err(error) = adapter.validate_config(&target.options) {
                    options_valid[index] = false;
                    issues.push(ConfigIssue::new(
                        "adapter_options",
                        format!("targets[{index}].options"),
                        error.to_string(),
                    ));
                }
            }
            let network_mode = compiled.policy.mode() == ExecutionMode::Network;
            let network_access = adapter.metadata().capabilities.network_access;
            if network_access != network_mode {
                issues.push(ConfigIssue::new(
                    "mode_mismatch",
                    "adapter",
                    format!(
                        "adapter `{}` declares network_access={network_access} which is incompatible with `{}` mode",
                        compiled.plan.adapter,
                        compiled.policy.mode()
                    ),
                ));
            } else if network_mode {
                for (index, target) in compiled.plan.targets.iter().enumerate() {
                    if !options_valid[index] {
                        continue;
                    }
                    match adapter.network_target(&target.options) {
                        Ok(Some(endpoint)) => {
                            if let Err(violation) = compiled
                                .policy
                                .network_scope()
                                .authorize_target(&endpoint)
                            {
                                issues.push(ConfigIssue::new(
                                    "network_target_not_allowed",
                                    "network_scope",
                                    format!("target `{}`: {violation}", target.id),
                                ));
                            }
                        }
                        Ok(None) => issues.push(ConfigIssue::new(
                            "network_target_missing",
                            format!("targets[{index}].options"),
                            format!(
                                "network adapter did not declare a network endpoint for target `{}`",
                                target.id
                            ),
                        )),
                        Err(error) => issues.push(ConfigIssue::new(
                            "adapter_options",
                            format!("targets[{index}].options"),
                            error.to_string(),
                        )),
                    }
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
