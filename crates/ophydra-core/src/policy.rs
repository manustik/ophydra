//! Scope policy: default-deny authorization and execution budgets.

use std::collections::BTreeSet;

use thiserror::Error;

use crate::ids::TargetId;
use crate::models::{AuditPlan, ExecutionBudget, ExecutionMode};
use crate::scope::NetworkScope;

/// Reason why a plan was not authorized by the policy.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PolicyViolation {
    /// The plan does not contain any target.
    #[error("plan contains no targets")]
    EmptyPlan,
    /// A target is not present in the explicit allowlist.
    #[error("target `{target}` is not authorized by the policy allowlist")]
    TargetNotAllowed {
        /// Rejected target.
        target: TargetId,
    },
    /// The plan requires more attempts than the budget allows.
    #[error(
        "plan requires {planned_attempts} attempts but the policy budget allows at most {max_attempts}"
    )]
    AttemptBudgetExceeded {
        /// Number of attempts required by the plan.
        planned_attempts: u32,
        /// Maximum attempts allowed by the policy.
        max_attempts: u32,
    },
}

/// A plan that passed [`ScopePolicy::authorize`].
///
/// The inner plan is private, so the engine can only obtain an authorized plan
/// through policy evaluation; CLI validation cannot be bypassed.
#[derive(Debug, Clone, PartialEq)]
pub struct AuthorizedPlan {
    plan: AuditPlan,
    budget: ExecutionBudget,
}

impl AuthorizedPlan {
    /// Returns the authorized plan.
    #[must_use]
    pub fn plan(&self) -> &AuditPlan {
        &self.plan
    }

    /// Returns the budget attached to the authorizing policy.
    #[must_use]
    pub fn budget(&self) -> ExecutionBudget {
        self.budget
    }
}

/// Explicit authorization scope enforced by the core engine.
///
/// Policies are default-deny: only targets listed in `allowed_targets` can be
/// authorized. `deny_all` produces a policy that rejects every plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopePolicy {
    mode: ExecutionMode,
    allowed_targets: BTreeSet<TargetId>,
    budget: ExecutionBudget,
    network_scope: NetworkScope,
}

impl ScopePolicy {
    /// Builds a policy for the given mode, budget and explicit allowlist.
    ///
    /// The network scope defaults to deny-all and is inert in simulation mode
    /// until live adapters are approved under ADR 0010.
    #[must_use]
    pub fn new(
        mode: ExecutionMode,
        budget: ExecutionBudget,
        allowed_targets: impl IntoIterator<Item = TargetId>,
    ) -> Self {
        Self {
            mode,
            allowed_targets: allowed_targets.into_iter().collect(),
            budget,
            network_scope: NetworkScope::deny_all(),
        }
    }

    /// Attaches an explicit network scope (default-deny data model, ADR 0010).
    #[must_use]
    pub fn with_network_scope(mut self, network_scope: NetworkScope) -> Self {
        self.network_scope = network_scope;
        self
    }

    /// Network scope attached to this policy.
    #[must_use]
    pub fn network_scope(&self) -> &NetworkScope {
        &self.network_scope
    }

    /// Builds a policy that denies every target.
    #[must_use]
    pub fn deny_all(budget: ExecutionBudget) -> Self {
        Self::new(ExecutionMode::Laboratory, budget, [])
    }

    /// Execution mode authorized by this policy.
    #[must_use]
    pub fn mode(&self) -> ExecutionMode {
        self.mode
    }

    /// Budget enforced by this policy.
    #[must_use]
    pub fn budget(&self) -> ExecutionBudget {
        self.budget
    }

    /// Explicit target allowlist.
    #[must_use]
    pub fn allowed_targets(&self) -> &BTreeSet<TargetId> {
        &self.allowed_targets
    }

    /// Returns `true` when the target is in the allowlist.
    #[must_use]
    pub fn is_target_allowed(&self, target: &TargetId) -> bool {
        self.allowed_targets.contains(target)
    }

    /// Evaluates a plan against this policy.
    ///
    /// One attempt is scheduled per target, so the required attempt count is
    /// the number of targets in the plan.
    pub fn authorize(&self, plan: &AuditPlan) -> Result<AuthorizedPlan, PolicyViolation> {
        if plan.targets.is_empty() {
            return Err(PolicyViolation::EmptyPlan);
        }
        for target in &plan.targets {
            if !self.allowed_targets.contains(&target.id) {
                return Err(PolicyViolation::TargetNotAllowed {
                    target: target.id.clone(),
                });
            }
        }
        let planned_attempts = match u32::try_from(plan.targets.len()) {
            Ok(count) => count,
            Err(_) => {
                return Err(PolicyViolation::AttemptBudgetExceeded {
                    planned_attempts: u32::MAX,
                    max_attempts: self.budget.max_attempts(),
                });
            }
        };
        if planned_attempts > self.budget.max_attempts() {
            return Err(PolicyViolation::AttemptBudgetExceeded {
                planned_attempts,
                max_attempts: self.budget.max_attempts(),
            });
        }
        Ok(AuthorizedPlan {
            plan: plan.clone(),
            budget: self.budget,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::AdapterId;
    use crate::models::{AdapterOptions, TargetDescriptor, TargetLabel};
    use std::time::Duration;

    fn budget(max_attempts: u32) -> ExecutionBudget {
        ExecutionBudget::new(
            max_attempts,
            2,
            Duration::from_millis(100),
            Duration::from_secs(5),
        )
        .expect("valid budget")
    }

    fn target(raw: &str) -> TargetDescriptor {
        TargetDescriptor {
            id: TargetId::new(raw).expect("valid id"),
            label: TargetLabel::new(format!("Target {raw}")).expect("valid label"),
            options: AdapterOptions::empty(),
        }
    }

    fn plan(targets: &[&str]) -> AuditPlan {
        AuditPlan::new(
            AdapterId::new("simulator").expect("valid adapter"),
            targets.iter().map(|raw| target(raw)).collect(),
        )
    }

    #[test]
    fn deny_all_rejects_every_target() {
        let policy = ScopePolicy::deny_all(budget(10));
        let violation = policy
            .authorize(&plan(&["lab-auth-01"]))
            .expect_err("must deny");
        assert_eq!(
            violation,
            PolicyViolation::TargetNotAllowed {
                target: TargetId::new("lab-auth-01").expect("valid")
            }
        );
    }

    #[test]
    fn allowlist_is_strict() {
        let allowlist = [TargetId::new("lab-auth-01").expect("valid")];
        let policy = ScopePolicy::new(ExecutionMode::Laboratory, budget(10), allowlist);
        assert!(policy.authorize(&plan(&["lab-auth-01"])).is_ok());
        let violation = policy
            .authorize(&plan(&["lab-auth-01", "lab-auth-02"]))
            .expect_err("unknown target is denied");
        assert_eq!(
            violation,
            PolicyViolation::TargetNotAllowed {
                target: TargetId::new("lab-auth-02").expect("valid")
            }
        );
    }

    #[test]
    fn empty_plan_is_rejected() {
        let policy = ScopePolicy::new(ExecutionMode::Laboratory, budget(10), []);
        assert_eq!(
            policy.authorize(&plan(&[])).expect_err("must reject"),
            PolicyViolation::EmptyPlan
        );
    }

    #[test]
    fn attempt_count_is_bounded_by_budget() {
        let allowlist = [
            TargetId::new("lab-1").expect("valid"),
            TargetId::new("lab-2").expect("valid"),
            TargetId::new("lab-3").expect("valid"),
        ];
        let policy = ScopePolicy::new(ExecutionMode::Laboratory, budget(2), allowlist);
        assert_eq!(
            policy
                .authorize(&plan(&["lab-1", "lab-2", "lab-3"]))
                .expect_err("exceeds budget"),
            PolicyViolation::AttemptBudgetExceeded {
                planned_attempts: 3,
                max_attempts: 2
            }
        );
    }

    #[test]
    fn authorized_plan_exposes_policy_budget() {
        let allowlist = [TargetId::new("lab-1").expect("valid")];
        let policy = ScopePolicy::new(ExecutionMode::Laboratory, budget(4), allowlist);
        let authorized = policy.authorize(&plan(&["lab-1"])).expect("authorized");
        assert_eq!(authorized.budget().max_attempts(), 4);
        assert_eq!(authorized.plan().targets.len(), 1);
    }

    #[test]
    fn network_scope_defaults_to_deny_all_and_can_be_attached() {
        let policy = ScopePolicy::deny_all(budget(4));
        assert!(policy.network_scope().is_empty());
        assert_eq!(
            policy.network_scope().authorize(
                "api.example.test",
                443,
                crate::scope::NetworkTransport::Tls
            ),
            Err(crate::scope::NetworkScopeViolation::TargetNotAllowed {
                host: "api.example.test".to_owned(),
                port: 443,
                transport: crate::scope::NetworkTransport::Tls
            })
        );

        let grant = crate::scope::NetworkGrant::new(
            crate::scope::HostPattern::parse("api.example.test").expect("host"),
            vec![crate::scope::PortRange::parse("443").expect("port")],
            vec![crate::scope::NetworkTransport::Tls],
        )
        .expect("grant");
        let scope = NetworkScope::new(vec![grant], 100).expect("scope");
        let policy = ScopePolicy::deny_all(budget(4)).with_network_scope(scope.clone());
        assert_eq!(policy.network_scope(), &scope);
        assert!(
            policy
                .network_scope()
                .authorize("api.example.test", 443, crate::scope::NetworkTransport::Tls)
                .is_ok()
        );
    }
}
