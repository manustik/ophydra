//! Conformance and static engine integration tests for the example adapter.

use std::sync::Arc;
use std::time::Duration;

use ophydra_adapter_example::{ADAPTER_ID, ExampleEchoAdapter};
use ophydra_conformance::events::CollectingSink;
use ophydra_conformance::ids::{AdapterId, TargetId};
use ophydra_conformance::models::{
    AdapterOptions, AuditPlan, CheckOutcome, ExecutionBudget, ExecutionMode, TargetDescriptor,
    TargetLabel,
};
use ophydra_conformance::policy::ScopePolicy;
use ophydra_conformance::state::ExecutionStatus;
use ophydra_conformance::{ConformanceReport, ConformanceSuite};
use ophydra_engine::{AdapterRegistry, Engine, RunControl};
use serde_json::{Value, json};

fn options(value: Value) -> AdapterOptions {
    let Value::Object(map) = value else {
        panic!("options must be an object");
    };
    AdapterOptions::from_map(map)
}

#[tokio::test]
async fn example_adapter_passes_the_conformance_suite() {
    let adapter = Arc::new(ExampleEchoAdapter::new());
    let report: ConformanceReport = ConformanceSuite::new(adapter)
        .with_valid_options([
            options(json!({ "mode": "accept" })),
            options(json!({ "mode": "reject" })),
        ])
        .with_invalid_options([
            options(json!({})),
            options(json!({ "mode": "maybe" })),
            options(json!({ "mode": "accept", "unexpected": true })),
        ])
        .with_forbidden_substring("top-secret")
        .with_check_timeout(Duration::from_millis(500))
        .run()
        .await;
    assert!(report.is_ok(), "{report}");
}

#[tokio::test]
async fn external_adapter_runs_through_the_engine_without_core_changes() {
    let mut registry = AdapterRegistry::new();
    registry
        .register(Arc::new(ExampleEchoAdapter::new()))
        .expect("example adapter registers");
    let engine = Engine::new(registry);

    let targets = vec![
        TargetDescriptor {
            id: TargetId::new("example-accept").expect("valid target id"),
            label: TargetLabel::new("Example accept target").expect("valid label"),
            options: options(json!({ "mode": "accept" })),
        },
        TargetDescriptor {
            id: TargetId::new("example-reject").expect("valid target id"),
            label: TargetLabel::new("Example reject target").expect("valid label"),
            options: options(json!({ "mode": "reject" })),
        },
    ];
    let plan = AuditPlan::new(
        AdapterId::new(ADAPTER_ID).expect("valid adapter id"),
        targets,
    );
    let budget = ExecutionBudget::new(2, 2, Duration::from_millis(200), Duration::from_secs(2))
        .expect("valid budget");
    let policy = ScopePolicy::new(
        ExecutionMode::Laboratory,
        budget,
        plan.targets.iter().map(|target| target.id.clone()),
    );
    let sink = CollectingSink::new();
    let result = engine
        .run(&plan, &policy, &RunControl::new(), &sink)
        .await
        .expect("engine run succeeds with the external adapter");

    assert_eq!(result.status, ExecutionStatus::Completed);
    assert_eq!(result.adapter.as_str(), ADAPTER_ID);
    assert_eq!(result.findings.len(), 2);
    assert_eq!(result.findings[0].outcome, CheckOutcome::Passed);
    assert_eq!(result.findings[1].outcome, CheckOutcome::Failed);
    assert_eq!(result.summary.passed, 1);
    assert_eq!(result.summary.failed, 1);
}
