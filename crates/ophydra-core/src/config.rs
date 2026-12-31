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
use crate::scope::NetworkScope;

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
    /// Explicit authorization acknowledgement for network mode (ADR 0010).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<AuthorizationConfig>,
    /// Explicit network scope for network mode (ADR 0010/0014).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_scope: Option<NetworkScope>,
}

/// Operator authorization acknowledgement for network mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationConfig {
    /// Must be `true` to execute network mode.
    pub confirmed: bool,
    /// Optional non-secret authorization/engagement reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
}

impl AuthorizationConfig {
    fn validate_reference(&self) -> Result<(), ConfigIssue> {
        let Some(raw) = self.reference.as_deref() else {
            return Ok(());
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ConfigIssue::new(
                "invalid_authorization_reference",
                "authorization.reference",
                "authorization reference must not be empty",
            ));
        }
        if trimmed.chars().count() > 120 {
            return Err(ConfigIssue::new(
                "invalid_authorization_reference",
                "authorization.reference",
                "authorization reference must not exceed 120 characters",
            ));
        }
        if trimmed.chars().any(char::is_control) {
            return Err(ConfigIssue::new(
                "invalid_authorization_reference",
                "authorization.reference",
                "authorization reference must not contain control characters",
            ));
        }
        Ok(())
    }
}

/// Scope policy section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// Execution mode: `laboratory` (default) or `network` (gated).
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

        if self.policy.mode == ExecutionMode::Laboratory {
            if self.authorization.is_some() {
                issues.push(ConfigIssue::new(
                    "unexpected_network_config",
                    "authorization",
                    "authorization section is only valid when policy.mode = \"network\"",
                ));
            }
            if self.network_scope.is_some() {
                issues.push(ConfigIssue::new(
                    "unexpected_network_config",
                    "network_scope",
                    "network_scope section is only valid when policy.mode = \"network\"",
                ));
            }
        } else if let Some(authorization) = &self.authorization
            && let Err(issue) = authorization.validate_reference()
        {
            issues.push(issue);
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
        )
        .with_network_scope(
            self.network_scope
                .clone()
                .unwrap_or_else(NetworkScope::deny_all),
        )
        .with_network_authorization(
            self.policy.mode == ExecutionMode::Network
                && self
                    .authorization
                    .as_ref()
                    .is_some_and(|authorization| authorization.confirmed),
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
        PolicyViolation::AuthorizationNotConfirmed => ConfigIssue::new(
            "authorization_required",
            "authorization.confirmed",
            "network mode requires [authorization] confirmed = true",
        ),
        PolicyViolation::NetworkScopeRequired => ConfigIssue::new(
            "network_scope_required",
            "network_scope.grants",
            "network mode requires a non-empty [network_scope]",
        ),
        PolicyViolation::ConcurrencyLimitExceeded { .. } => ConfigIssue::new(
            "invalid_budget",
            "budget.max_concurrency",
            violation.to_string(),
        ),
        PolicyViolation::NetworkTargetNotAllowed { .. } => ConfigIssue::new(
            "network_target_not_allowed",
            "network_scope",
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

    const NETWORK_VALID: &str = r#"
        version = 1
        adapter = "http"

        [policy]
        mode = "network"
        allowed_targets = ["lab-http"]

        [authorization]
        confirmed = true
        reference = "ENG-123"

        [network_scope]
        min_interval_ms = 250

        [[network_scope.grants]]
        host = "127.0.0.1"
        ports = ["8080"]
        transports = ["tcp"]

        [budget]
        max_attempts = 4
        max_concurrency = 4
        attempt_timeout_ms = 200
        run_timeout_ms = 2000

        [[targets]]
        id = "lab-http"
        label = "Local lab HTTP"
        [targets.options]
        scenario = "accepted"
    "#;

    #[test]
    fn network_configuration_compiles_with_authorization_and_scope() {
        let config = parse(NETWORK_VALID);
        let compiled = config.compile().expect("network config compiles");
        assert_eq!(compiled.policy.mode(), ExecutionMode::Network);
        assert!(compiled.policy.is_network_authorized());
        assert_eq!(compiled.policy.network_scope().min_interval_ms(), 250);
        assert_eq!(compiled.policy.network_scope().grants().len(), 1);
        assert_eq!(compiled.plan.adapter.as_str(), "http");
    }

    #[test]
    fn network_mode_requires_authorization_and_non_empty_scope() {
        let without_authorization = NETWORK_VALID.replace(
            "[authorization]\n        confirmed = true\n        reference = \"ENG-123\"\n",
            "",
        );
        let issues = parse(&without_authorization)
            .compile()
            .expect_err("must require authorization");
        assert!(
            issues
                .iter()
                .any(|issue| issue.code == "authorization_required"),
            "issues: {issues:?}"
        );

        let unconfirmed = NETWORK_VALID.replace("confirmed = true", "confirmed = false");
        let issues = parse(&unconfirmed)
            .compile()
            .expect_err("must require confirmed authorization");
        assert_eq!(issues[0].code, "authorization_required");

        let without_scope = NETWORK_VALID.replace(
            "[network_scope]\n        min_interval_ms = 250\n\n        [[network_scope.grants]]\n        host = \"127.0.0.1\"\n        ports = [\"8080\"]\n        transports = [\"tcp\"]\n",
            "",
        );
        let issues = parse(&without_scope)
            .compile()
            .expect_err("must require scope");
        assert!(
            issues
                .iter()
                .any(|issue| issue.code == "network_scope_required"),
            "issues: {issues:?}"
        );

        let empty_scope = NETWORK_VALID.replace(
            "[[network_scope.grants]]\n        host = \"127.0.0.1\"\n        ports = [\"8080\"]\n        transports = [\"tcp\"]\n",
            "",
        );
        let issues = parse(&empty_scope)
            .compile()
            .expect_err("must require non-empty scope");
        assert!(
            issues
                .iter()
                .any(|issue| issue.code == "network_scope_required"),
            "issues: {issues:?}"
        );
    }

    #[test]
    fn network_mode_validates_reference_concurrency_and_lab_exclusivity() {
        let bad_reference = NETWORK_VALID.replace("reference = \"ENG-123\"", "reference = \"   \"");
        let issues = parse(&bad_reference)
            .compile()
            .expect_err("invalid reference");
        assert_eq!(issues[0].code, "invalid_authorization_reference");

        let too_concurrent = NETWORK_VALID.replace("max_concurrency = 4", "max_concurrency = 65");
        let issues = parse(&too_concurrent)
            .compile()
            .expect_err("concurrency limit");
        assert_eq!(issues[0].code, "invalid_budget");
        assert_eq!(issues[0].field, "budget.max_concurrency");

        let lab_with_network = VALID.replace(
            "[policy]",
            "authorization = { confirmed = true }\n\n[policy]",
        );
        let issues = parse(&lab_with_network)
            .compile()
            .expect_err("lab mode rejects network sections");
        assert!(
            issues
                .iter()
                .any(|issue| issue.code == "unexpected_network_config"),
            "issues: {issues:?}"
        );
    }

    #[test]
    fn invalid_network_min_interval_is_rejected_by_schema() {
        let invalid = NETWORK_VALID.replace("min_interval_ms = 250", "min_interval_ms = 60001");
        assert!(toml::from_str::<AuditConfig>(&invalid).is_err());
    }
}
