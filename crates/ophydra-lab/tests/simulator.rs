//! Behavioural tests for the deterministic laboratory adapter.

use std::time::Duration;

use ophydra_core::errors::ErrorCategory;
use ophydra_core::ids::AuditRunId;
use ophydra_core::models::{AdapterOptions, CheckOutcome, ExecutionContext, ExecutionMode};
use ophydra_core::traits::{CheckRequest, CheckResponse, ProtocolAdapter};
use ophydra_lab::fixtures::SYNTHETIC_FIXTURE_VALUE;
use ophydra_lab::{Scenario, SimulatedAuthAdapter, SimulatorOptions};
use serde_json::{Map, Value, json};

fn options(value: Value) -> AdapterOptions {
    let Value::Object(map) = value else {
        panic!("options must be an object");
    };
    AdapterOptions::from_map(map)
}

fn context(adapter: &SimulatedAuthAdapter) -> ExecutionContext {
    ExecutionContext {
        run_id: AuditRunId::generate(),
        adapter: adapter.metadata().id.clone(),
        mode: ExecutionMode::Laboratory,
        network_scope: None,
    }
}

fn request(value: Value) -> CheckRequest {
    CheckRequest {
        target: ophydra_core::ids::TargetId::new("lab-target").expect("valid id"),
        options: options(value),
        credential: None,
    }
}

#[test]
fn metadata_declares_a_simulated_adapter_without_network_access() {
    let adapter = SimulatedAuthAdapter::new();
    let metadata = adapter.metadata();
    assert_eq!(metadata.id.as_str(), "simulator");
    assert!(metadata.capabilities.simulated);
    assert!(!metadata.capabilities.network_access);
    assert!(metadata.description.contains("never opens sockets"));
}

#[test]
fn validate_config_accepts_valid_options_and_defaults_latency() {
    let adapter = SimulatedAuthAdapter::new();
    let parsed = SimulatorOptions {
        scenario: Scenario::Accepted,
        latency_ms: 0,
    };
    let opts = options(json!({ "scenario": "accepted" }));
    assert!(adapter.validate_config(&opts).is_ok());
    assert_eq!(
        SimulatedAuthAdapter::parse_options(&opts).expect("parses"),
        parsed
    );
}

#[test]
fn validate_config_rejects_bad_options() {
    let adapter = SimulatedAuthAdapter::new();
    let cases = [
        json!({}),
        json!({ "scenario": "definitely-not-a-scenario" }),
        json!({ "scenario": "accepted", "unexpected": true }),
        json!({ "scenario": "accepted", "latency_ms": -1 }),
        json!({ "scenario": "accepted", "latency_ms": 60001 }),
        json!({ "scenario": 7 }),
    ];
    for case in cases {
        let error = adapter
            .validate_config(&options(case.clone()))
            .expect_err("must reject");
        assert_eq!(
            error.category(),
            ErrorCategory::Configuration,
            "case: {case}"
        );
        assert!(!error.message().is_empty(), "case: {case}");
    }

    let error = adapter
        .validate_config(&options(
            json!({ "scenario": "accepted", "latency_ms": 60001 }),
        ))
        .expect_err("latency must be bounded");
    assert!(error.message().contains("latency_ms"));
}

#[tokio::test]
async fn deterministic_scenarios_map_to_expected_classifications() {
    let adapter = SimulatedAuthAdapter::new();
    let ctx = context(&adapter);

    let expected = [
        ("accepted", CheckOutcome::Passed, None),
        ("rejected", CheckOutcome::Failed, None),
        (
            "unavailable",
            CheckOutcome::Inconclusive,
            Some(ErrorCategory::Unavailable),
        ),
        (
            "protocol_error",
            CheckOutcome::Inconclusive,
            Some(ErrorCategory::Protocol),
        ),
        ("inconsistent_response", CheckOutcome::Inconclusive, None),
        (
            "invalid_config",
            CheckOutcome::Skipped,
            Some(ErrorCategory::Configuration),
        ),
    ];

    for (scenario, outcome, category) in expected {
        let response = adapter
            .check(&ctx, request(json!({ "scenario": scenario })))
            .await;
        let target = ophydra_core::ids::TargetId::new("lab-target").expect("valid id");
        let finding = ophydra_core::models::AuditFinding::from_adapter_response(target, &response);
        assert_eq!(finding.outcome, outcome, "scenario: {scenario}");
        assert_eq!(finding.error_category, category, "scenario: {scenario}");
    }
}

#[tokio::test(start_paused = true)]
async fn timeout_scenario_never_completes_on_its_own() {
    let adapter = SimulatedAuthAdapter::new();
    let ctx = context(&adapter);
    let result = tokio::time::timeout(
        Duration::from_millis(25),
        adapter.check(&ctx, request(json!({ "scenario": "timeout" }))),
    )
    .await;
    assert!(
        result.is_err(),
        "timeout scenario must rely on an external timeout"
    );
}

#[tokio::test(start_paused = true)]
async fn latency_is_bounded_by_configured_milliseconds() {
    let adapter = SimulatedAuthAdapter::new();
    let ctx = context(&adapter);
    let started = tokio::time::Instant::now();
    let response = adapter
        .check(
            &ctx,
            request(json!({ "scenario": "accepted", "latency_ms": 150 })),
        )
        .await;
    assert!(matches!(response, CheckResponse::Outcome(_)));
    assert!(started.elapsed() >= Duration::from_millis(150));
}

#[tokio::test]
async fn simulated_output_never_contains_the_synthetic_fixture_value() {
    let adapter = SimulatedAuthAdapter::new();
    let ctx = context(&adapter);
    for scenario in Scenario::ALL {
        if matches!(scenario, Scenario::Timeout) {
            continue;
        }
        let response = adapter
            .check(&ctx, request(json!({ "scenario": scenario.name() })))
            .await;
        let debug = format!("{response:?}");
        let json = serde_json::to_string(&response).unwrap_or_default();
        assert!(!debug.contains(SYNTHETIC_FIXTURE_VALUE), "{scenario}");
        assert!(!json.contains(SYNTHETIC_FIXTURE_VALUE), "{scenario}");
    }
}

#[tokio::test]
async fn invalid_options_return_a_configuration_error_at_check_time() {
    let adapter = SimulatedAuthAdapter::new();
    let ctx = context(&adapter);
    let mut map = Map::new();
    map.insert("scenario".to_owned(), Value::String("accepted".to_owned()));
    map.insert("bogus".to_owned(), Value::Bool(true));
    let response = adapter
        .check(
            &ctx,
            CheckRequest {
                target: ophydra_core::ids::TargetId::new("lab-target").expect("valid id"),
                options: AdapterOptions::from_map(map),
                credential: None,
            },
        )
        .await;
    assert!(matches!(
        response,
        CheckResponse::Error(ref error) if error.category() == ErrorCategory::Configuration
    ));
}
