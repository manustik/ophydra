//! Strict configuration schema and semantic compilation.
//!
//! The TOML file is deserialized into these structures (unknown fields are
//! rejected), then [`AuditConfig::compile`] validates semantics and runs the
//! policy layer. Adapter-specific target options are validated separately by
//! the selected adapter.

use std::collections::BTreeSet;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::ids::{AdapterId, TargetId};
use crate::models::{
    AdapterOptions, AuditPlan, ExecutionBudget, ExecutionMode, TargetDescriptor, TargetLabel,
};
use crate::policy::{PolicyViolation, ScopePolicy};

/// Only configuration version understood by this milestone.
pub const CONFIG_VERSION: u32 = 1;

/// Root configuration document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    /// Schema version; must be [`CONFIG_VERSION`].
    pub version: u32,
    /// Adapter that executes the plan.
    pub adapter: AdapterId,
    /// Scope policy configuration.
    pub policy: PolicyConfig,
    /// Execution budget configuration.
    pub budget: BudgetConfig,
    /// Targets to audit.
    pub targets: Vec<TargetConfig>,
}

/// Scope policy section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// Execution mode; only `laboratory` is accepted.
    pub mode: ExecutionMode,
    /// Explicit allowlist of authorized target identifiers.
    pub allowed_targets: Vec<TargetId>,
}

/// Execution budget section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetConfig {
    /// Maximum number of attempts.
    pub max_attempts: u32,
    /// Maximum number of attempts running at the same time.
    pub max_concurrency: u32,
    /// Per-attempt timeout in milliseconds.
    pub attempt_timeout_ms: u64,
    /// Total run timeout in milliseconds.
    pub run_timeout_ms: u64,
}

/// Target section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetConfig {
    /// Unique target identifier.
    pub id: TargetId,
    /// Human-readable label.
    pub label: String,
    /// Adapter-specific options, validated by the adapter.
    #[serde(default)]
    pub options: AdapterOptions,
}

/// Machine-readable configuration validation issue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigIssue {
    /// Stable issue code (for example `target_not_allowed`).
    pub code: &'static str,
    /// Dotted field path inside the document.
    pub field: String,
    /// Human-readable description.
    pub message: String,
}

impl ConfigIssue {
    /// Creates a configuration issue.
    #[must_use]
    pub fn new(code: &'static str, field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code,
            field: field.into(),
            message: message.into(),
        }
    }
}

/// Validated configuration ready to be authorized and validated by an adapter.
#[derive(Debug, Clone, PartialEq)]
pub struct CompiledConfig {
    /// Plan built from the declared targets.
    pub plan: AuditPlan,
    /// Policy built from the policy and budget sections.
    pub policy: ScopePolicy,
}

impl AuditConfig {
    /// Validates semantics, builds the plan and authorizes it with the policy.
    ///
    /// Returns every semantic issue found; schema errors are returned earlier
    /// by deserialization.
    pub fn compile(&self) -> Result<CompiledConfig, Vec<ConfigIssue>> {
        let mut issues = Vec::new();

        if self.version != CONFIG_VERSION {
            issues.push(ConfigIssue::new(
                "unsupported_version",
                "version",
                format!(
                    "unsupported configuration version {}; expected {CONFIG_VERSION}",
                    self.version
                ),
            ));
        }

        if self.targets.is_empty() {
            issues.push(ConfigIssue::new(
                "empty_targets",
                "targets",
                "at least one target is required",
            ));
        }

        let mut seen = BTreeSet::new();
        let mut descriptors = Vec::with_capacity(self.targets.len());
        for (index, target) in self.targets.iter().enumerate() {
            let field = format!("targets[{index}]");
            if !seen.insert(target.id.clone()) {
                issues.push(ConfigIssue::new(
                    "duplicate_target",
                    format!("{field}.id"),
                    format!("target `{}` is declared more than once", target.id),
                ));
            }
            match TargetLabel::new(&target.label) {
                Ok(label) => descriptors.push(TargetDescriptor {
                    id: target.id.clone(),
                    label,
                    options: target.options.clone(),
                }),
                Err(error) => issues.push(ConfigIssue::new(
                    "invalid_label",
                    format!("{field}.label"),
                    error.to_string(),
                )),
            }
        }

        let budget = match ExecutionBudget::new(
            self.budget.max_attempts,
            self.budget.max_concurrency,
            Duration::from_millis(self.budget.attempt_timeout_ms),
            Duration::from_millis(self.budget.run_timeout_ms),
        ) {
            Ok(budget) => Some(budget),
            Err(error) => {
                issues.push(ConfigIssue::new(
                    "invalid_budget",
                    "budget",
                    error.to_string(),
                ));
                None
            }
        };

        let Some(budget) = budget else {
            return Err(issues);
        };
        if !issues.is_empty() {
            return Err(issues);
        }

        let plan = AuditPlan::new(self.adapter.clone(), descriptors);
        let policy = ScopePolicy::new(
            self.policy.mode,
            budget,
            self.policy.allowed_targets.iter().cloned(),
        );

        match policy.authorize(&plan) {
            Ok(_authorized) => Ok(CompiledConfig { plan, policy }),
            Err(violation) => Err(vec![policy_issue(&violation)]),
        }
    }
}

fn policy_issue(violation: &PolicyViolation) -> ConfigIssue {
    match violation {
        PolicyViolation::EmptyPlan => {
            ConfigIssue::new("empty_targets", "targets", violation.to_string())
        }
        PolicyViolation::TargetNotAllowed { .. } => ConfigIssue::new(
            "target_not_allowed",
            "policy.allowed_targets",
            violation.to_string(),
        ),
        PolicyViolation::AttemptBudgetExceeded { .. } => ConfigIssue::new(
            "attempt_budget_exceeded",
            "budget.max_attempts",
            violation.to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"
        version = 1
        adapter = "simulator"

        [policy]
        mode = "laboratory"
        allowed_targets = ["lab-a", "lab-b"]

        [budget]
        max_attempts = 4
        max_concurrency = 2
        attempt_timeout_ms = 200
        run_timeout_ms = 2000

        [[targets]]
        id = "lab-a"
        label = "Lab A"
        [targets.options]
        scenario = "accepted"

        [[targets]]
        id = "lab-b"
        label = "Lab B"
        [targets.options]
        scenario = "rejected"
    "#;

    fn parse(text: &str) -> AuditConfig {
        toml::from_str::<AuditConfig>(text).expect("valid schema")
    }

    #[test]
    fn valid_configuration_compiles() {
        let config = parse(VALID);
        let compiled = config.compile().expect("compiles");
        assert_eq!(compiled.plan.adapter.as_str(), "simulator");
        assert_eq!(compiled.plan.targets.len(), 2);
        assert_eq!(compiled.policy.budget().max_concurrency(), 2);
        assert_eq!(
            compiled.plan.targets[0]
                .options
                .get("scenario")
                .and_then(|v| v.as_str()),
            Some("accepted")
        );
    }

    #[test]
    fn unknown_fields_are_rejected_by_the_schema() {
        let error = toml::from_str::<AuditConfig>(&format!("unexpected = true\n{VALID}"))
            .expect_err("must reject unknown field");
        assert!(error.to_string().contains("unexpected"));
    }

    #[test]
    fn unknown_execution_mode_is_rejected_by_the_schema() {
        let text = VALID.replace("mode = \"laboratory\"", "mode = \"live\"");
        assert!(toml::from_str::<AuditConfig>(&text).is_err());
    }

    #[test]
    fn unsupported_version_is_reported() {
        let text = VALID.replace("version = 1", "version = 2");
        let issues = parse(&text).compile().expect_err("must fail");
        assert_eq!(issues[0].code, "unsupported_version");
    }

    #[test]
    fn duplicate_and_empty_targets_are_reported() {
        let duplicate = VALID.replace("id = \"lab-b\"", "id = \"lab-a\"");
        let issues = parse(&duplicate).compile().expect_err("must fail");
        assert!(issues.iter().any(|issue| issue.code == "duplicate_target"));

        let empty = parse(&VALID.replace("id = \"lab-b\"", "id = \"lab-c\""))
            .compile()
            .expect_err("lab-c is not authorized");
        assert_eq!(empty[0].code, "target_not_allowed");

        let no_targets = r#"
            version = 1
            adapter = "simulator"
            targets = []
            [policy]
            mode = "laboratory"
            allowed_targets = []
            [budget]
            max_attempts = 4
            max_concurrency = 2
            attempt_timeout_ms = 200
            run_timeout_ms = 2000
        "#;
        let issues = parse(no_targets).compile().expect_err("must fail");
        assert!(issues.iter().any(|issue| issue.code == "empty_targets"));
    }

    #[test]
    fn invalid_budget_is_reported() {
        let text = VALID
            .replace("max_concurrency = 2", "max_concurrency = 0")
            .replace("attempt_timeout_ms = 200", "attempt_timeout_ms = 5000");
        let issues = parse(&text).compile().expect_err("must fail");
        assert!(issues.iter().any(|issue| issue.code == "invalid_budget"));
    }

    #[test]
    fn attempt_budget_is_enforced_during_compilation() {
        let text = VALID.replace("max_attempts = 4", "max_attempts = 1");
        let issues = parse(&text).compile().expect_err("must fail");
        assert_eq!(issues[0].code, "attempt_budget_exceeded");
        assert_eq!(issues[0].field, "budget.max_attempts");
    }

    #[test]
    fn default_deny_when_allowlist_is_empty() {
        let text = VALID.replace(
            "allowed_targets = [\"lab-a\", \"lab-b\"]",
            "allowed_targets = []",
        );
        let issues = parse(&text).compile().expect_err("must fail");
        assert_eq!(issues[0].code, "target_not_allowed");
    }

    #[test]
    fn invalid_label_is_reported() {
        let text = VALID.replace("label = \"Lab A\"", "label = \"   \"");
        let issues = parse(&text).compile().expect_err("must fail");
        assert!(issues.iter().any(|issue| issue.code == "invalid_label"));
    }
}
