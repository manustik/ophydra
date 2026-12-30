//! Runs the shared adapter conformance suite against the built-in simulator.

use std::sync::Arc;
use std::time::Duration;

use ophydra_conformance::ConformanceSuite;
use ophydra_core::models::AdapterOptions;
use ophydra_core::traits::ProtocolAdapter;
use ophydra_lab::fixtures::SYNTHETIC_FIXTURE_VALUE;
use ophydra_lab::{Scenario, SimulatedAuthAdapter};
use serde_json::{Value, json};

fn options(value: Value) -> AdapterOptions {
    let Value::Object(map) = value else {
        panic!("options must be an object");
    };
    AdapterOptions::from_map(map)
}

#[tokio::test]
async fn simulator_passes_the_adapter_conformance_suite() {
    let adapter: Arc<dyn ProtocolAdapter> = Arc::new(SimulatedAuthAdapter::new());

    let valid = Scenario::ALL
        .into_iter()
        .filter(|scenario| !matches!(scenario, Scenario::Timeout))
        .map(|scenario| options(json!({ "scenario": scenario.name() })));

    let pending = [options(json!({ "scenario": "timeout" }))];

    let invalid = [
        options(json!({})),
        options(json!({ "scenario": "not-a-scenario" })),
        options(json!({ "scenario": "accepted", "unexpected": true })),
        options(json!({ "scenario": "accepted", "latency_ms": 60_001 })),
        options(json!({ "scenario": "accepted", "latency_ms": -1 })),
    ];

    let report = ConformanceSuite::new(adapter)
        .with_valid_options(valid)
        .with_pending_options(pending)
        .with_invalid_options(invalid)
        .with_forbidden_substring(SYNTHETIC_FIXTURE_VALUE)
        .with_check_timeout(Duration::from_millis(500))
        .with_pending_probe(Duration::from_millis(20))
        .run()
        .await;

    assert!(report.is_ok(), "{report}");
    assert!(report.failures.is_empty());
    assert!(
        report.passed >= 30,
        "expected many passing checks: {report}"
    );
}
