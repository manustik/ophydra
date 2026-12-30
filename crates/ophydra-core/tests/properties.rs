//! Property-based tests for domain invariants.

use std::time::Duration;

use ophydra_core::ids::{AdapterId, TargetId};
use ophydra_core::models::{
    AdapterOptions, AuditPlan, ExecutionBudget, ExecutionMode, TargetDescriptor, TargetLabel,
};
use ophydra_core::policy::ScopePolicy;
use ophydra_core::redaction::{MAX_TEXT_CHARS, REDACTED, SecretString, sanitize_text};
use ophydra_core::state::{ExecutionStatus, StateTracker};
use proptest::prelude::*;

fn budget(max_attempts: u32) -> ExecutionBudget {
    ExecutionBudget::new(
        max_attempts,
        2,
        Duration::from_millis(50),
        Duration::from_secs(1),
    )
    .expect("valid budget")
}

fn descriptor(index: u8) -> TargetDescriptor {
    let id = format!("lab-{index}");
    TargetDescriptor {
        id: TargetId::new(id.clone()).expect("valid id"),
        label: TargetLabel::new(format!("Lab {id}")).expect("valid label"),
        options: AdapterOptions::empty(),
    }
}

fn status(index: u8) -> ExecutionStatus {
    match index % 7 {
        0 => ExecutionStatus::Created,
        1 => ExecutionStatus::Validating,
        2 => ExecutionStatus::Running,
        3 => ExecutionStatus::Completed,
        4 => ExecutionStatus::Cancelled,
        5 => ExecutionStatus::TimedOut,
        _ => ExecutionStatus::Failed,
    }
}

proptest! {
    #[test]
    fn secret_string_outputs_are_always_redacted(secret in "\\PC{0,64}") {
        let wrapped = SecretString::new(secret);
        prop_assert_eq!(format!("{wrapped}"), REDACTED);
        prop_assert_eq!(format!("{wrapped:?}"), "SecretString([REDACTED])");
        prop_assert_eq!(serde_json::to_string(&wrapped).expect("serializes"), "\"[REDACTED]\"");
    }

    #[test]
    fn sanitize_text_never_leaves_control_characters(
        input in "\\PC{0,2000}",
    ) {
        let sanitized = sanitize_text(&input);
        prop_assert!(!sanitized.chars().any(char::is_control));
        prop_assert!(sanitized.chars().count() <= MAX_TEXT_CHARS + 3);
    }

    #[test]
    fn assigned_secret_values_are_masked(
        secret in "[a-z0-9]{8,32}",
        key in prop::sample::select(vec!["password", "token", "secret", "api_key", "passphrase"]),
        separator in prop::sample::select(vec!['=', ':']),
    ) {
        let input = format!("request failed {key}{separator}{secret} and was retried");
        let sanitized = sanitize_text(&input);
        prop_assert!(!sanitized.contains(&secret));
        prop_assert!(sanitized.contains(REDACTED));
        prop_assert!(sanitized.contains("retried"));
    }

    #[test]
    fn policy_authorization_matches_default_deny_rules(
        target_indices in prop::collection::vec(0u8..6, 0..10),
        allow_flags in prop::collection::vec(any::<bool>(), 6),
        max_attempts in 1u32..10,
    ) {
        let targets: Vec<TargetDescriptor> = target_indices.iter().copied().map(descriptor).collect();
        let allowed: Vec<TargetId> = allow_flags
            .iter()
            .enumerate()
            .filter(|(_, allowed)| **allowed)
            .map(|(index, _)| TargetId::new(format!("lab-{index}")).expect("valid id"))
            .collect();
        let plan = AuditPlan::new(AdapterId::new("simulator").expect("valid adapter"), targets.clone());
        let policy = ScopePolicy::new(ExecutionMode::Laboratory, budget(max_attempts), allowed);

        let expected_ok = !targets.is_empty()
            && targets.len() <= usize::try_from(max_attempts).expect("fits")
            && targets.iter().all(|target| policy.is_target_allowed(&target.id));

        let result = policy.authorize(&plan);
        prop_assert_eq!(result.is_ok(), expected_ok);
    }

    #[test]
    fn state_tracker_only_allows_documented_transitions(
        steps in prop::collection::vec(0u8..7, 0..20),
    ) {
        let mut tracker = StateTracker::new();
        let mut expected = ExecutionStatus::Created;
        for step in steps {
            let next = status(step);
            let allowed = expected.can_transition_to(next);
            let result = tracker.transition(next);
            prop_assert_eq!(result.is_ok(), allowed);
            if allowed {
                expected = next;
            }
            prop_assert_eq!(tracker.current(), expected);
        }
    }
}
