//! Integration tests for the execution engine.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use ophydra_core::credentials::{
    Credential, CredentialCursor, CredentialSource, CredentialSourceError,
};
use ophydra_core::errors::{AdapterError, ErrorCategory};
use ophydra_core::events::{CollectingSink, Component, EventKind};
use ophydra_core::ids::{AdapterId, TargetId};
use ophydra_core::models::{
    AdapterCapabilities, AdapterMetadata, AdapterOptions, AuditPlan, AuthMechanism, CheckMode,
    CheckOutcome, Determinism, ExecutionBudget, ExecutionContext, ExecutionMode, RiskProfile,
    SUPPORTED_ADAPTER_INTERFACE_VERSION, TargetDescriptor, TargetLabel, TransportKind,
};
use ophydra_core::policy::{PolicyViolation, ScopePolicy};
use ophydra_core::scope::{
    HostPattern, NetworkGrant, NetworkScope, NetworkTarget, NetworkTransport, PortRange,
};
use ophydra_core::state::ExecutionStatus;
use ophydra_core::traits::{CheckRequest, CheckResponse, ProtocolAdapter};
use ophydra_engine::{AdapterRegistry, Engine, EngineError, RunControl};
use ophydra_lab::SimulatedAuthAdapter;
use serde_json::{Value, json};

fn metadata(id: &str) -> AdapterMetadata {
    AdapterMetadata {
        id: AdapterId::new(id).expect("valid test adapter id"),
        name: format!("Test adapter {id}"),
        version: "0.1.0-test".to_owned(),
        interface_version: SUPPORTED_ADAPTER_INTERFACE_VERSION,
        description: "Adapter used by engine tests".to_owned(),
        capabilities: AdapterCapabilities {
            simulated: true,
            network_access: false,
            transport: TransportKind::InProcess,
            authentication: vec![AuthMechanism::Synthetic],
            config_schema_version: 1,
            determinism: Determinism::Deterministic,
            risk: RiskProfile::default(),
            check_modes: vec![CheckMode::SyntheticHandshake],
        },
    }
}

fn options(value: Value) -> AdapterOptions {
    let Value::Object(map) = value else {
        panic!("options must be an object");
    };
    AdapterOptions::from_map(map)
}

fn target(id: &str, value: Value) -> TargetDescriptor {
    TargetDescriptor {
        id: TargetId::new(id).expect("valid test target id"),
        label: TargetLabel::new(format!("Synthetic target {id}")).expect("valid label"),
        options: options(value),
    }
}

fn plan(adapter: &str, targets: Vec<TargetDescriptor>) -> AuditPlan {
    AuditPlan::new(AdapterId::new(adapter).expect("valid adapter id"), targets)
}

fn policy_for(
    plan: &AuditPlan,
    max_attempts: u32,
    max_concurrency: u32,
    attempt_timeout_ms: u64,
    run_timeout_ms: u64,
) -> ScopePolicy {
    let budget = ExecutionBudget::new(
        max_attempts,
        max_concurrency,
        Duration::from_millis(attempt_timeout_ms),
        Duration::from_millis(run_timeout_ms),
    )
    .expect("valid test budget");
    ScopePolicy::new(
        ExecutionMode::Laboratory,
        budget,
        plan.targets.iter().map(|target| target.id.clone()),
    )
}

fn engine_with_simulator() -> Engine {
    let mut registry = AdapterRegistry::new();
    registry
        .register(Arc::new(SimulatedAuthAdapter::new()))
        .expect("simulator registers");
    Engine::new(registry)
}

fn engine_with(adapter: Arc<dyn ProtocolAdapter>) -> Engine {
    let mut registry = AdapterRegistry::new();
    registry.register(adapter).expect("adapter registers");
    Engine::new(registry)
}

#[derive(Debug)]
struct SlowAdapter {
    metadata: AdapterMetadata,
    delay: Duration,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    calls: AtomicUsize,
}

impl SlowAdapter {
    fn new(delay: Duration) -> Self {
        Self {
            metadata: metadata("slow"),
            delay,
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl ProtocolAdapter for SlowAdapter {
    fn metadata(&self) -> &AdapterMetadata {
        &self.metadata
    }

    fn validate_config(&self, _options: &AdapterOptions) -> Result<(), AdapterError> {
        Ok(())
    }

    async fn check(&self, _context: &ExecutionContext, _request: CheckRequest) -> CheckResponse {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let current = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_in_flight.fetch_max(current, Ordering::SeqCst);
        tokio::time::sleep(self.delay).await;
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        CheckResponse::outcome(CheckOutcome::Passed, "slow check finished")
    }
}

#[derive(Debug)]
struct PendingAdapter {
    metadata: AdapterMetadata,
}

impl PendingAdapter {
    fn new() -> Self {
        Self {
            metadata: metadata("pending"),
        }
    }
}

#[async_trait]
impl ProtocolAdapter for PendingAdapter {
    fn metadata(&self) -> &AdapterMetadata {
        &self.metadata
    }

    fn validate_config(&self, _options: &AdapterOptions) -> Result<(), AdapterError> {
        Ok(())
    }

    async fn check(&self, _context: &ExecutionContext, _request: CheckRequest) -> CheckResponse {
        std::future::pending::<CheckResponse>().await
    }
}

#[derive(Debug)]
struct PanicAdapter {
    metadata: AdapterMetadata,
}

#[async_trait]
impl ProtocolAdapter for PanicAdapter {
    fn metadata(&self) -> &AdapterMetadata {
        &self.metadata
    }

    fn validate_config(&self, _options: &AdapterOptions) -> Result<(), AdapterError> {
        Ok(())
    }

    async fn check(&self, _context: &ExecutionContext, _request: CheckRequest) -> CheckResponse {
        panic!("synthetic adapter panic for test");
    }
}

#[derive(Debug)]
struct LeakyErrorAdapter {
    metadata: AdapterMetadata,
}

#[async_trait]
impl ProtocolAdapter for LeakyErrorAdapter {
    fn metadata(&self) -> &AdapterMetadata {
        &self.metadata
    }

    fn validate_config(&self, _options: &AdapterOptions) -> Result<(), AdapterError> {
        Ok(())
    }

    async fn check(&self, _context: &ExecutionContext, _request: CheckRequest) -> CheckResponse {
        CheckResponse::error(AdapterError::new(
            ErrorCategory::Protocol,
            "upstream echoed password=supersecret123 then closed the connection",
        ))
    }
}

#[tokio::test(start_paused = true)]
async fn simulator_plan_covers_every_scenario_with_expected_findings() {
    let targets = vec![
        target("lab-accepted", json!({ "scenario": "accepted" })),
        target("lab-rejected", json!({ "scenario": "rejected" })),
        target("lab-unavailable", json!({ "scenario": "unavailable" })),
        target("lab-timeout", json!({ "scenario": "timeout" })),
        target(
            "lab-protocol-error",
            json!({ "scenario": "protocol_error" }),
        ),
        target(
            "lab-inconsistent",
            json!({ "scenario": "inconsistent_response" }),
        ),
        target(
            "lab-invalid-config",
            json!({ "scenario": "invalid_config" }),
        ),
    ];
    let plan = plan("simulator", targets);
    let policy = policy_for(&plan, 7, 3, 40, 2_000);
    let engine = engine_with_simulator();
    let control = RunControl::new();
    let sink = CollectingSink::new();

    let result = engine
        .run(&plan, &policy, &control, &sink)
        .await
        .expect("run completes");

    assert_eq!(result.status, ExecutionStatus::Completed);
    assert_eq!(result.findings.len(), 7);

    let expected = [
        ("lab-accepted", CheckOutcome::Passed, None),
        ("lab-rejected", CheckOutcome::Failed, None),
        (
            "lab-unavailable",
            CheckOutcome::Inconclusive,
            Some(ErrorCategory::Unavailable),
        ),
        (
            "lab-timeout",
            CheckOutcome::Inconclusive,
            Some(ErrorCategory::Timeout),
        ),
        (
            "lab-protocol-error",
            CheckOutcome::Inconclusive,
            Some(ErrorCategory::Protocol),
        ),
        ("lab-inconsistent", CheckOutcome::Inconclusive, None),
        (
            "lab-invalid-config",
            CheckOutcome::Skipped,
            Some(ErrorCategory::Configuration),
        ),
    ];
    for (finding, (id, outcome, category)) in result.findings.iter().zip(expected) {
        assert_eq!(finding.target.as_str(), id);
        assert_eq!(finding.outcome, outcome, "target {id}");
        assert_eq!(finding.error_category, category, "target {id}");
    }
    assert_eq!(result.summary.total, 7);
    assert_eq!(result.summary.passed, 1);
    assert_eq!(result.summary.failed, 1);
    assert_eq!(result.summary.inconclusive, 4);
    assert_eq!(result.summary.skipped, 1);
    assert_eq!(result.summary.not_applicable, 0);

    let events = sink.snapshot();
    assert_eq!(events[0].kind, EventKind::ValidationStarted);
    assert_eq!(events[0].state, ExecutionStatus::Validating);
    assert_eq!(events[1].kind, EventKind::ValidationPassed);
    assert_eq!(events[1].state, ExecutionStatus::Running);
    let last = events.last().expect("events exist");
    assert_eq!(last.kind, EventKind::RunCompleted);
    assert_eq!(last.state, ExecutionStatus::Completed);
    assert_eq!(
        events
            .iter()
            .filter(|event| event.kind == EventKind::AttemptStarted)
            .count(),
        7
    );
    let finished: Vec<_> = events
        .iter()
        .filter(|event| event.kind == EventKind::AttemptFinished)
        .collect();
    assert_eq!(finished.len(), 7);
    for (event, finding) in finished.iter().zip(&result.findings) {
        assert_eq!(event.target.as_ref(), Some(&finding.target));
        assert_eq!(event.outcome, Some(finding.outcome));
        assert_eq!(event.error_category, finding.error_category);
    }
    assert!(events.iter().all(|event| event.run_id == result.run_id));
    assert_eq!(result.adapter.as_str(), "simulator");
}

#[tokio::test]
async fn unregistered_adapter_fails_validation() {
    let plan = plan(
        "missing",
        vec![target("lab-1", json!({ "scenario": "accepted" }))],
    );
    let policy = policy_for(&plan, 2, 1, 100, 1_000);
    let engine = Engine::new(AdapterRegistry::new());
    let sink = CollectingSink::new();

    let error = engine
        .run(&plan, &policy, &RunControl::new(), &sink)
        .await
        .expect_err("adapter is not registered");
    assert_eq!(
        error,
        EngineError::AdapterNotRegistered(AdapterId::new("missing").expect("valid id"))
    );
    let events = sink.snapshot();
    let last = events.last().expect("events exist");
    assert_eq!(last.kind, EventKind::ValidationFailed);
    assert_eq!(last.state, ExecutionStatus::Failed);
    assert_eq!(last.error_category, Some(ErrorCategory::Configuration));
    assert_eq!(last.component, Component::Engine);
    assert!(
        !events
            .iter()
            .any(|event| event.kind == EventKind::AttemptStarted)
    );
}

#[tokio::test]
async fn unsupported_adapter_interface_version_fails_validation() {
    let mut future_metadata = metadata("future");
    future_metadata.interface_version = SUPPORTED_ADAPTER_INTERFACE_VERSION + 1;
    let engine = engine_with(Arc::new(PanicAdapter {
        metadata: future_metadata,
    }));
    let plan = plan("future", vec![target("lab-1", json!({}))]);
    let policy = policy_for(&plan, 1, 1, 100, 1_000);
    let sink = CollectingSink::new();

    let error = engine
        .run(&plan, &policy, &RunControl::new(), &sink)
        .await
        .expect_err("unsupported interface version is rejected");
    assert!(matches!(
        error,
        EngineError::UnsupportedInterfaceVersion {
            found,
            supported,
            ..
        } if found == SUPPORTED_ADAPTER_INTERFACE_VERSION + 1
            && supported == SUPPORTED_ADAPTER_INTERFACE_VERSION
    ));
    let events = sink.snapshot();
    let last = events.last().expect("events exist");
    assert_eq!(last.kind, EventKind::ValidationFailed);
    assert_eq!(last.error_category, Some(ErrorCategory::Configuration));
    assert!(
        !events
            .iter()
            .any(|event| event.kind == EventKind::AttemptStarted)
    );
}

#[tokio::test]
async fn policy_denial_is_enforced_by_the_engine() {
    let plan = plan(
        "simulator",
        vec![target("lab-1", json!({ "scenario": "accepted" }))],
    );
    let budget = ExecutionBudget::new(4, 2, Duration::from_millis(100), Duration::from_secs(1))
        .expect("valid budget");
    let policy = ScopePolicy::deny_all(budget);
    let engine = engine_with_simulator();
    let sink = CollectingSink::new();

    let error = engine
        .run(&plan, &policy, &RunControl::new(), &sink)
        .await
        .expect_err("deny-all policy rejects the plan");
    assert!(matches!(
        error,
        EngineError::Policy(PolicyViolation::TargetNotAllowed { .. })
    ));
    let events = sink.snapshot();
    let last = events.last().expect("events exist");
    assert_eq!(last.kind, EventKind::ValidationFailed);
    assert_eq!(last.state, ExecutionStatus::Failed);
    assert_eq!(last.error_category, Some(ErrorCategory::PolicyDenied));
    assert_eq!(last.component, Component::Policy);
    assert!(
        !events
            .iter()
            .any(|event| event.kind == EventKind::AttemptStarted)
    );
}

#[tokio::test]
async fn adapter_config_validation_runs_before_execution() {
    let plan = plan(
        "simulator",
        vec![target("lab-1", json!({ "scenario": "not-a-scenario" }))],
    );
    let policy = policy_for(&plan, 2, 1, 100, 1_000);
    let engine = engine_with_simulator();
    let sink = CollectingSink::new();

    let error = engine
        .run(&plan, &policy, &RunControl::new(), &sink)
        .await
        .expect_err("invalid options are rejected");
    assert!(matches!(
        error,
        EngineError::AdapterConfig { ref target, .. } if target.as_str() == "lab-1"
    ));
    let events = sink.snapshot();
    let last = events.last().expect("events exist");
    assert_eq!(last.kind, EventKind::ValidationFailed);
    assert_eq!(last.error_category, Some(ErrorCategory::Configuration));
    assert!(
        !events
            .iter()
            .any(|event| event.kind == EventKind::AttemptStarted)
    );
}

#[tokio::test(start_paused = true)]
async fn concurrency_never_exceeds_budget_and_all_attempts_complete() {
    let adapter = Arc::new(SlowAdapter::new(Duration::from_millis(10)));
    let engine = engine_with(adapter.clone());
    let targets: Vec<TargetDescriptor> = (0..8)
        .map(|index| target(&format!("lab-{index}"), json!({})))
        .collect();
    let plan = plan("slow", targets);
    let policy = policy_for(&plan, 8, 2, 100, 5_000);
    let sink = CollectingSink::new();

    let result = engine
        .run(&plan, &policy, &RunControl::new(), &sink)
        .await
        .expect("run completes");

    assert_eq!(result.status, ExecutionStatus::Completed);
    assert!(
        result
            .findings
            .iter()
            .all(|f| f.outcome == CheckOutcome::Passed)
    );
    assert_eq!(adapter.calls.load(Ordering::SeqCst), 8);
    assert_eq!(adapter.max_in_flight.load(Ordering::SeqCst), 2);

    let ids: Vec<&str> = result
        .findings
        .iter()
        .map(|finding| finding.target.as_str())
        .collect();
    let expected: Vec<String> = (0..8).map(|index| format!("lab-{index}")).collect();
    assert_eq!(ids, expected.iter().map(String::as_str).collect::<Vec<_>>());
}

#[tokio::test(start_paused = true)]
async fn cancellation_interrupts_in_flight_and_skips_pending_targets() {
    let engine = engine_with(Arc::new(PendingAdapter::new()));
    let targets = vec![
        target("lab-1", json!({})),
        target("lab-2", json!({})),
        target("lab-3", json!({})),
    ];
    let plan = plan("pending", targets);
    let policy = policy_for(&plan, 3, 1, 5_000, 20_000);
    let control = RunControl::new();
    let task_control = control.clone();
    let sink = Arc::new(CollectingSink::new());
    let task_sink = Arc::clone(&sink);

    let handle = tokio::spawn(async move {
        engine
            .run(&plan, &policy, &task_control, task_sink.as_ref())
            .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    control.cancel();
    let result = handle
        .await
        .expect("task joins")
        .expect("run returns result");

    assert_eq!(result.status, ExecutionStatus::Cancelled);
    assert_eq!(result.findings.len(), 3);
    for finding in &result.findings {
        assert_eq!(finding.outcome, CheckOutcome::Skipped);
        assert_eq!(finding.error_category, Some(ErrorCategory::Cancelled));
    }
    assert!(
        result.findings[0]
            .detail
            .contains("before the attempt completed")
    );
    assert!(
        result.findings[1]
            .detail
            .contains("before the attempt started")
    );
    assert!(
        result.findings[2]
            .detail
            .contains("before the attempt started")
    );

    let events = sink.snapshot();
    let last = events.last().expect("events exist");
    assert_eq!(last.kind, EventKind::RunCancelled);
    assert_eq!(last.state, ExecutionStatus::Cancelled);
    assert!(
        !events
            .iter()
            .any(|event| event.kind == EventKind::RunCompleted)
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| event.kind == EventKind::AttemptStarted)
            .count(),
        1
    );
}

#[tokio::test]
async fn cancellation_before_start_skips_every_target() {
    let plan = plan(
        "simulator",
        vec![
            target("lab-1", json!({ "scenario": "accepted" })),
            target("lab-2", json!({ "scenario": "accepted" })),
        ],
    );
    let policy = policy_for(&plan, 2, 1, 100, 1_000);
    let engine = engine_with_simulator();
    let control = RunControl::new();
    control.cancel();
    let sink = CollectingSink::new();

    let result = engine
        .run(&plan, &policy, &control, &sink)
        .await
        .expect("run returns result");
    assert_eq!(result.status, ExecutionStatus::Cancelled);
    assert!(
        result
            .findings
            .iter()
            .all(|finding| finding.outcome == CheckOutcome::Skipped
                && finding.error_category == Some(ErrorCategory::Cancelled))
    );
    let events = sink.snapshot();
    assert!(
        events
            .iter()
            .any(|event| event.kind == EventKind::ValidationPassed)
    );
    assert_eq!(
        events.last().map(|event| event.kind),
        Some(EventKind::RunCancelled)
    );
    assert!(
        !events
            .iter()
            .any(|event| event.kind == EventKind::AttemptStarted)
    );
}

#[tokio::test(start_paused = true)]
async fn run_deadline_interrupts_in_flight_and_marks_remaining_timeout() {
    let engine = engine_with(Arc::new(PendingAdapter::new()));
    let targets = vec![
        target("lab-1", json!({})),
        target("lab-2", json!({})),
        target("lab-3", json!({})),
    ];
    let plan = plan("pending", targets);
    let policy = policy_for(&plan, 3, 1, 5_000, 100);
    let sink = CollectingSink::new();

    let result = engine
        .run(&plan, &policy, &RunControl::new(), &sink)
        .await
        .expect("run returns result");

    assert_eq!(result.status, ExecutionStatus::TimedOut);
    assert_eq!(result.findings[0].outcome, CheckOutcome::Inconclusive);
    assert_eq!(
        result.findings[0].error_category,
        Some(ErrorCategory::Timeout)
    );
    assert!(
        result.findings[0]
            .detail
            .contains("before the attempt completed")
    );
    for finding in &result.findings[1..] {
        assert_eq!(finding.outcome, CheckOutcome::Skipped);
        assert_eq!(finding.error_category, Some(ErrorCategory::Timeout));
        assert!(finding.detail.contains("before the attempt started"));
    }
    let events = sink.snapshot();
    let last = events.last().expect("events exist");
    assert_eq!(last.kind, EventKind::RunTimedOut);
    assert_eq!(last.state, ExecutionStatus::TimedOut);
}

#[tokio::test(start_paused = true)]
async fn attempt_timeout_is_inconclusive_and_does_not_abort_the_run() {
    let plan = plan(
        "simulator",
        vec![
            target("lab-slow", json!({ "scenario": "timeout" })),
            target("lab-ok", json!({ "scenario": "accepted" })),
        ],
    );
    let policy = policy_for(&plan, 2, 2, 30, 2_000);
    let engine = engine_with_simulator();
    let sink = CollectingSink::new();

    let result = engine
        .run(&plan, &policy, &RunControl::new(), &sink)
        .await
        .expect("run completes");

    assert_eq!(result.status, ExecutionStatus::Completed);
    assert_eq!(result.findings[0].outcome, CheckOutcome::Inconclusive);
    assert_eq!(
        result.findings[0].error_category,
        Some(ErrorCategory::Timeout)
    );
    assert!(result.findings[0].detail.contains("30 ms"));
    assert_eq!(result.findings[1].outcome, CheckOutcome::Passed);
    assert_eq!(result.findings[1].error_category, None);
}

#[tokio::test]
async fn adapter_panic_is_isolated_as_internal_error() {
    let adapter = Arc::new(PanicAdapter {
        metadata: metadata("panicking"),
    });
    let engine = engine_with(adapter);
    let plan = plan("panicking", vec![target("lab-1", json!({}))]);
    let policy = policy_for(&plan, 1, 1, 100, 1_000);
    let sink = CollectingSink::new();

    let result = engine
        .run(&plan, &policy, &RunControl::new(), &sink)
        .await
        .expect("panic is isolated, run completes");

    assert_eq!(result.status, ExecutionStatus::Completed);
    assert_eq!(result.findings[0].outcome, CheckOutcome::Inconclusive);
    assert_eq!(
        result.findings[0].error_category,
        Some(ErrorCategory::Internal)
    );
    assert!(result.findings[0].detail.contains("panicked"));
    assert_eq!(
        sink.snapshot().last().map(|event| event.kind),
        Some(EventKind::RunCompleted)
    );
}

#[tokio::test]
async fn adapter_errors_are_redacted_in_results_and_events() {
    let adapter = Arc::new(LeakyErrorAdapter {
        metadata: metadata("leaky"),
    });
    let engine = engine_with(adapter);
    let plan = plan("leaky", vec![target("lab-1", json!({}))]);
    let policy = policy_for(&plan, 1, 1, 100, 1_000);
    let sink = CollectingSink::new();

    let result = engine
        .run(&plan, &policy, &RunControl::new(), &sink)
        .await
        .expect("run completes");

    assert_eq!(result.findings[0].outcome, CheckOutcome::Inconclusive);
    assert_eq!(
        result.findings[0].error_category,
        Some(ErrorCategory::Protocol)
    );
    assert!(result.findings[0].detail.contains("[REDACTED]"));

    let result_json = serde_json::to_string(&result).expect("result serializes");
    let events_json = serde_json::to_string(&sink.snapshot()).expect("events serialize");
    assert!(!result_json.contains("supersecret123"));
    assert!(!events_json.contains("supersecret123"));
}

#[tokio::test(start_paused = true)]
async fn repeated_runs_are_deterministic() {
    let targets = vec![
        target("lab-accepted", json!({ "scenario": "accepted" })),
        target("lab-rejected", json!({ "scenario": "rejected" })),
        target("lab-timeout", json!({ "scenario": "timeout" })),
    ];
    let plan = plan("simulator", targets);
    let policy = policy_for(&plan, 3, 2, 25, 1_000);

    let sink_a = CollectingSink::new();
    let first = engine_with_simulator()
        .run(&plan, &policy, &RunControl::new(), &sink_a)
        .await
        .expect("first run");
    let sink_b = CollectingSink::new();
    let second = engine_with_simulator()
        .run(&plan, &policy, &RunControl::new(), &sink_b)
        .await
        .expect("second run");

    assert_ne!(first.run_id, second.run_id);
    assert_eq!(first.status, second.status);
    assert_eq!(first.findings, second.findings);
    assert_eq!(first.summary, second.summary);

    let kinds = |sink: &CollectingSink| -> Vec<EventKind> {
        sink.snapshot()
            .into_iter()
            .map(|event| event.kind)
            .collect()
    };
    assert_eq!(kinds(&sink_a), kinds(&sink_b));
}

#[derive(Debug)]
struct NetworkAdapter {
    metadata: AdapterMetadata,
    delay: Duration,
    calls: AtomicUsize,
    call_log: Mutex<Vec<(String, tokio::time::Instant)>>,
    active: AtomicUsize,
    max_active: AtomicUsize,
}

impl NetworkAdapter {
    fn new(delay: Duration) -> Self {
        Self {
            metadata: AdapterMetadata {
                id: AdapterId::new("network-test").expect("valid adapter id"),
                name: "Network test adapter".to_owned(),
                version: "0.1.0-test".to_owned(),
                interface_version: SUPPORTED_ADAPTER_INTERFACE_VERSION,
                description: "Loopback-only network mode test adapter".to_owned(),
                capabilities: AdapterCapabilities {
                    simulated: false,
                    network_access: true,
                    transport: TransportKind::Tcp,
                    authentication: vec![AuthMechanism::Password],
                    config_schema_version: 1,
                    determinism: Determinism::Deterministic,
                    risk: RiskProfile {
                        account_lockout_possible: true,
                        rate_limit_sensitive: true,
                        destructive_actions: false,
                    },
                    check_modes: vec![CheckMode::CredentialValidation],
                },
            },
            delay,
            calls: AtomicUsize::new(0),
            call_log: Mutex::new(Vec::new()),
            active: AtomicUsize::new(0),
            max_active: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn call_log(&self) -> Vec<(String, tokio::time::Instant)> {
        self.call_log.lock().expect("call log lock").clone()
    }

    fn max_active(&self) -> usize {
        self.max_active.load(Ordering::SeqCst)
    }
}

fn network_options(options: &AdapterOptions) -> Result<(NetworkTarget, String), AdapterError> {
    let host = options
        .get("host")
        .and_then(Value::as_str)
        .ok_or_else(|| AdapterError::configuration("host option is required"))?;
    let port = options
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|raw| u16::try_from(raw).ok())
        .filter(|port| *port != 0)
        .ok_or_else(|| AdapterError::configuration("port option must be 1..=65535"))?;
    let target = NetworkTarget::new(host, port, NetworkTransport::Tcp)
        .map_err(|error| AdapterError::configuration(error.to_string()))?;
    let behavior = options
        .get("behavior")
        .and_then(Value::as_str)
        .unwrap_or("pass")
        .to_owned();
    Ok((target, behavior))
}

#[async_trait]
impl ProtocolAdapter for NetworkAdapter {
    fn metadata(&self) -> &AdapterMetadata {
        &self.metadata
    }

    fn validate_config(&self, options: &AdapterOptions) -> Result<(), AdapterError> {
        network_options(options).map(|_| ())
    }

    fn network_target(
        &self,
        options: &AdapterOptions,
    ) -> Result<Option<NetworkTarget>, AdapterError> {
        let (target, behavior) = network_options(options)?;
        if behavior == "missing_endpoint" {
            Ok(None)
        } else {
            Ok(Some(target))
        }
    }

    async fn check(&self, _context: &ExecutionContext, request: CheckRequest) -> CheckResponse {
        let Ok((_, behavior)) = network_options(&request.options) else {
            return CheckResponse::error(AdapterError::configuration("invalid network options"));
        };
        self.calls.fetch_add(1, Ordering::SeqCst);
        let now = tokio::time::Instant::now();
        self.call_log
            .lock()
            .expect("call log lock")
            .push((request.target.as_str().to_owned(), now));
        let current = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_active.fetch_max(current, Ordering::SeqCst);
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        self.active.fetch_sub(1, Ordering::SeqCst);
        if behavior == "rate_limited" {
            CheckResponse::error(AdapterError::rate_limited("synthetic rate limit response"))
        } else {
            CheckResponse::outcome(CheckOutcome::Passed, "synthetic network check passed")
        }
    }
}

fn network_grant(host: &str, port: u16) -> NetworkGrant {
    NetworkGrant::new(
        HostPattern::parse(host).expect("valid host pattern"),
        vec![PortRange::parse(&port.to_string()).expect("valid port")],
        vec![NetworkTransport::Tcp],
    )
    .expect("valid grant")
}

fn network_scope(grants: Vec<NetworkGrant>, min_interval_ms: u64) -> NetworkScope {
    NetworkScope::new(grants, min_interval_ms).expect("valid scope")
}

fn network_policy_for(
    plan: &AuditPlan,
    scope: NetworkScope,
    max_attempts: u32,
    max_concurrency: u32,
    attempt_timeout_ms: u64,
    run_timeout_ms: u64,
) -> ScopePolicy {
    let budget = ExecutionBudget::new(
        max_attempts,
        max_concurrency,
        Duration::from_millis(attempt_timeout_ms),
        Duration::from_millis(run_timeout_ms),
    )
    .expect("valid test budget");
    ScopePolicy::new(
        ExecutionMode::Network,
        budget,
        plan.targets.iter().map(|target| target.id.clone()),
    )
    .with_network_authorization(true)
    .with_network_scope(scope)
}

#[tokio::test]
async fn network_mode_enforces_scope_capabilities_and_endpoints() {
    let adapter = Arc::new(NetworkAdapter::new(Duration::ZERO));
    let engine = engine_with(adapter.clone());
    let authorized_plan = plan(
        "network-test",
        vec![target(
            "net-1",
            json!({ "host": "127.0.0.1", "port": 8080 }),
        )],
    );
    let policy = network_policy_for(
        &authorized_plan,
        network_scope(vec![network_grant("127.0.0.1", 8080)], 0),
        1,
        1,
        500,
        2_000,
    );
    let result = engine
        .run(
            &authorized_plan,
            &policy,
            &RunControl::new(),
            &CollectingSink::new(),
        )
        .await
        .expect("authorized network target runs");
    assert_eq!(result.status, ExecutionStatus::Completed);
    assert_eq!(result.findings[0].outcome, CheckOutcome::Passed);
    assert_eq!(adapter.calls(), 1);

    let denied_plan = plan(
        "network-test",
        vec![target(
            "net-1",
            json!({ "host": "127.0.0.1", "port": 8081 }),
        )],
    );
    let denied_policy = network_policy_for(
        &denied_plan,
        network_scope(vec![network_grant("127.0.0.1", 8080)], 0),
        1,
        1,
        500,
        2_000,
    );
    let sink = CollectingSink::new();
    let error = engine
        .run(&denied_plan, &denied_policy, &RunControl::new(), &sink)
        .await
        .expect_err("out-of-scope target is denied");
    assert!(matches!(
        error,
        EngineError::Policy(PolicyViolation::NetworkTargetNotAllowed { .. })
    ));
    assert_eq!(adapter.calls(), 1, "denied target must not execute");
    assert_eq!(
        sink.snapshot().last().map(|event| event.kind),
        Some(EventKind::ValidationFailed)
    );

    let missing_plan = plan(
        "network-test",
        vec![target(
            "net-missing",
            json!({ "host": "127.0.0.1", "port": 8080, "behavior": "missing_endpoint" }),
        )],
    );
    let missing_policy = network_policy_for(
        &missing_plan,
        network_scope(vec![network_grant("127.0.0.1", 8080)], 0),
        1,
        1,
        500,
        2_000,
    );
    let error = engine
        .run(
            &missing_plan,
            &missing_policy,
            &RunControl::new(),
            &CollectingSink::new(),
        )
        .await
        .expect_err("missing endpoint is rejected");
    assert!(matches!(error, EngineError::NetworkTargetMissing { .. }));

    let lab_engine = engine_with_simulator();
    let lab_plan = plan(
        "simulator",
        vec![target("lab-1", json!({ "scenario": "accepted" }))],
    );
    let wrong_mode = network_policy_for(
        &lab_plan,
        network_scope(vec![network_grant("127.0.0.1", 8080)], 0),
        1,
        1,
        500,
        2_000,
    );
    let error = lab_engine
        .run(
            &lab_plan,
            &wrong_mode,
            &RunControl::new(),
            &CollectingSink::new(),
        )
        .await
        .expect_err("simulated adapter cannot run in network mode");
    assert!(matches!(error, EngineError::AdapterModeMismatch { .. }));

    let lab_policy = policy_for(&denied_plan, 1, 1, 500, 2_000);
    let error = engine
        .run(
            &denied_plan,
            &lab_policy,
            &RunControl::new(),
            &CollectingSink::new(),
        )
        .await
        .expect_err("network adapter cannot run in laboratory mode");
    assert!(matches!(error, EngineError::AdapterModeMismatch { .. }));
}

#[tokio::test(start_paused = true)]
async fn network_mode_serializes_per_endpoint_and_spaces_attempts() {
    let adapter = Arc::new(NetworkAdapter::new(Duration::from_millis(10)));
    let engine = engine_with(adapter.clone());
    let paced_plan = plan(
        "network-test",
        vec![
            target("net-1", json!({ "host": "127.0.0.1", "port": 8080 })),
            target("net-2", json!({ "host": "127.0.0.1", "port": 8080 })),
        ],
    );
    let policy = network_policy_for(
        &paced_plan,
        network_scope(vec![network_grant("127.0.0.1", 8080)], 100),
        2,
        4,
        1_000,
        5_000,
    );
    let result = engine
        .run(
            &paced_plan,
            &policy,
            &RunControl::new(),
            &CollectingSink::new(),
        )
        .await
        .expect("paced network run completes");
    assert_eq!(result.summary.passed, 2);
    assert_eq!(adapter.calls(), 2);
    assert_eq!(adapter.max_active(), 1, "endpoint attempts are serialized");
    let log = adapter.call_log();
    assert_eq!(log.len(), 2);
    assert_eq!(log[0].0, "net-1");
    assert_eq!(log[1].0, "net-2");
    assert!(
        log[1].1.duration_since(log[0].1) >= Duration::from_millis(100),
        "min_interval_ms must space attempts on the same endpoint: {:?}",
        log[1].1.duration_since(log[0].1)
    );

    let parallel_adapter = Arc::new(NetworkAdapter::new(Duration::from_millis(50)));
    let parallel_engine = engine_with(parallel_adapter.clone());
    let parallel_plan = plan(
        "network-test",
        vec![
            target("net-a", json!({ "host": "127.0.0.1", "port": 8081 })),
            target("net-b", json!({ "host": "127.0.0.1", "port": 8082 })),
        ],
    );
    let parallel_policy = network_policy_for(
        &parallel_plan,
        network_scope(
            vec![
                network_grant("127.0.0.1", 8081),
                network_grant("127.0.0.1", 8082),
            ],
            0,
        ),
        2,
        2,
        1_000,
        5_000,
    );
    let result = parallel_engine
        .run(
            &parallel_plan,
            &parallel_policy,
            &RunControl::new(),
            &CollectingSink::new(),
        )
        .await
        .expect("parallel distinct endpoints complete");
    assert_eq!(result.summary.passed, 2);
    assert_eq!(
        parallel_adapter.max_active(),
        2,
        "different endpoints can run within global concurrency"
    );
}

#[tokio::test(start_paused = true)]
async fn rate_limit_opens_circuit_breaker_for_the_endpoint() {
    let adapter = Arc::new(NetworkAdapter::new(Duration::ZERO));
    let engine = engine_with(adapter.clone());
    let breaker_plan = plan(
        "network-test",
        vec![
            target(
                "a1",
                json!({ "host": "127.0.0.1", "port": 8080, "behavior": "rate_limited" }),
            ),
            target("a2", json!({ "host": "127.0.0.1", "port": 8080 })),
            target("b1", json!({ "host": "127.0.0.1", "port": 8081 })),
        ],
    );
    let policy = network_policy_for(
        &breaker_plan,
        network_scope(
            vec![
                network_grant("127.0.0.1", 8080),
                network_grant("127.0.0.1", 8081),
            ],
            0,
        ),
        3,
        2,
        1_000,
        5_000,
    );
    let result = engine
        .run(
            &breaker_plan,
            &policy,
            &RunControl::new(),
            &CollectingSink::new(),
        )
        .await
        .expect("run completes with circuit breaker");
    assert_eq!(result.status, ExecutionStatus::Completed);
    assert_eq!(result.findings.len(), 3);

    assert_eq!(result.findings[0].target.as_str(), "a1");
    assert_eq!(result.findings[0].outcome, CheckOutcome::Skipped);
    assert_eq!(
        result.findings[0].error_category,
        Some(ErrorCategory::RateLimited)
    );
    assert_eq!(result.findings[1].target.as_str(), "a2");
    assert_eq!(result.findings[1].outcome, CheckOutcome::Skipped);
    assert_eq!(
        result.findings[1].error_category,
        Some(ErrorCategory::RateLimited)
    );
    assert!(result.findings[1].detail.contains("circuit breaker"));
    assert_eq!(result.findings[2].target.as_str(), "b1");
    assert_eq!(result.findings[2].outcome, CheckOutcome::Passed);

    let called: Vec<String> = adapter
        .call_log()
        .into_iter()
        .map(|(target, _)| target)
        .collect();
    assert_eq!(called, vec!["a1", "b1"]);
    assert_eq!(adapter.calls(), 2);
}

#[derive(Debug)]
struct TestCredentialSource {
    pairs: Vec<(String, String)>,
}

impl TestCredentialSource {
    fn new(pairs: &[(&str, &str)]) -> Self {
        Self {
            pairs: pairs
                .iter()
                .map(|(user, password)| ((*user).to_owned(), (*password).to_owned()))
                .collect(),
        }
    }
}

struct TestCredentialCursor {
    pairs: Vec<Credential>,
    index: usize,
}

impl CredentialCursor for TestCredentialCursor {
    fn next_credential(&mut self) -> Result<Option<Credential>, CredentialSourceError> {
        if self.index >= self.pairs.len() {
            return Ok(None);
        }
        let credential = self.pairs[self.index].clone();
        self.index += 1;
        Ok(Some(credential))
    }
}

impl CredentialSource for TestCredentialSource {
    fn cursor(&self) -> Result<Box<dyn CredentialCursor>, CredentialSourceError> {
        Ok(Box::new(TestCredentialCursor {
            pairs: self
                .pairs
                .iter()
                .map(|(user, password)| Credential::new(user.clone(), password.clone()))
                .collect(),
            index: 0,
        }))
    }
}

#[derive(Debug)]
struct CredentialAdapter {
    metadata: AdapterMetadata,
    attempts: Mutex<Vec<(String, String, String)>>,
}

impl CredentialAdapter {
    fn new() -> Self {
        Self {
            metadata: metadata("credential-test"),
            attempts: Mutex::new(Vec::new()),
        }
    }

    fn attempts(&self) -> Vec<(String, String, String)> {
        self.attempts.lock().expect("attempt log lock").clone()
    }
}

#[async_trait]
impl ProtocolAdapter for CredentialAdapter {
    fn metadata(&self) -> &AdapterMetadata {
        &self.metadata
    }

    fn validate_config(&self, _options: &AdapterOptions) -> Result<(), AdapterError> {
        Ok(())
    }

    fn requires_credential(&self) -> bool {
        true
    }

    async fn check(&self, _context: &ExecutionContext, request: CheckRequest) -> CheckResponse {
        let Some(credential) = request.credential.as_ref() else {
            return CheckResponse::error(AdapterError::configuration("missing test credential"));
        };
        let username = credential.username().to_owned();
        let password = credential.expose_password().to_owned();
        self.attempts.lock().expect("attempt log lock").push((
            request.target.as_str().to_owned(),
            username,
            password.clone(),
        ));
        let option = |key: &str| request.options.get(key).and_then(Value::as_str);
        if option("error_on") == Some(password.as_str()) {
            return CheckResponse::error(AdapterError::unavailable("synthetic unavailable"));
        }
        if option("rate_on") == Some(password.as_str()) {
            return CheckResponse::error(AdapterError::rate_limited("synthetic rate limit"));
        }
        if option("accept") == Some(password.as_str())
            || option("accept_prefix").is_some_and(|prefix| password.starts_with(prefix))
        {
            return CheckResponse::outcome(CheckOutcome::Passed, "synthetic credential accepted");
        }
        CheckResponse::outcome(CheckOutcome::Failed, "synthetic credential rejected")
    }
}

fn credential_plan(targets: Vec<TargetDescriptor>) -> AuditPlan {
    plan("credential-test", targets)
}

#[tokio::test(start_paused = true)]
async fn multi_credential_stops_at_first_success_and_reports_discovery() {
    let adapter = Arc::new(CredentialAdapter::new());
    let engine = engine_with(adapter.clone());
    let audit_plan = credential_plan(vec![target("cred-1", json!({ "accept": "p2" }))]);
    let policy = policy_for(&audit_plan, 3, 1, 100, 2_000);
    let source = Arc::new(TestCredentialSource::new(&[
        ("u1", "p1"),
        ("u2", "p2"),
        ("u3", "p3"),
    ]));
    let sink = CollectingSink::new();
    let outcome = engine
        .run_with_credentials(
            &audit_plan,
            &policy,
            &RunControl::new(),
            &sink,
            Some(source),
            false,
        )
        .await
        .expect("run completes");

    assert_eq!(outcome.result.findings.len(), 1);
    assert_eq!(outcome.result.findings[0].outcome, CheckOutcome::Passed);
    assert_eq!(
        adapter.attempts(),
        vec![
            ("cred-1".to_owned(), "u1".to_owned(), "p1".to_owned()),
            ("cred-1".to_owned(), "u2".to_owned(), "p2".to_owned()),
        ]
    );
    assert_eq!(outcome.discovered.len(), 1);
    assert_eq!(outcome.discovered[0].target.as_str(), "cred-1");
    assert_eq!(outcome.discovered[0].credential.username(), "u2");
    assert_eq!(outcome.discovered[0].credential.expose_password(), "p2");

    let debug = format!("{outcome:?}");
    assert!(!debug.contains("u1"));
    assert!(!debug.contains("u2"));
    assert!(!debug.contains("p1"));
    assert!(!debug.contains("p2"));
    let events = sink.snapshot();
    assert_eq!(
        events
            .iter()
            .filter(|event| event.kind == EventKind::AttemptStarted)
            .count(),
        2
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| event.kind == EventKind::AttemptFinished)
            .count(),
        2
    );
    let serialized = serde_json::to_string(&events).expect("events serialize");
    assert!(!serialized.contains("p1"));
    assert!(!serialized.contains("p2"));
    assert!(!serialized.contains("u2"));
}

#[tokio::test(start_paused = true)]
async fn multi_credential_exhaustion_keeps_last_definitional_failure() {
    let adapter = Arc::new(CredentialAdapter::new());
    let engine = engine_with(adapter.clone());
    let audit_plan = credential_plan(vec![target("cred-1", json!({ "accept": "absent" }))]);
    let policy = policy_for(&audit_plan, 3, 1, 100, 2_000);
    let source = Arc::new(TestCredentialSource::new(&[
        ("u1", "p1"),
        ("u2", "p2"),
        ("u3", "p3"),
    ]));
    let sink = CollectingSink::new();
    let outcome = engine
        .run_with_credentials(
            &audit_plan,
            &policy,
            &RunControl::new(),
            &sink,
            Some(source),
            false,
        )
        .await
        .expect("run completes");

    assert_eq!(outcome.result.findings[0].outcome, CheckOutcome::Failed);
    assert_eq!(outcome.result.findings[0].error_category, None);
    assert_eq!(outcome.discovered.len(), 0);
    assert_eq!(adapter.attempts().len(), 3);
    assert_eq!(
        sink.snapshot()
            .iter()
            .filter(|event| event.kind == EventKind::AttemptFinished)
            .count(),
        3
    );
}

#[tokio::test(start_paused = true)]
async fn continue_after_found_collects_multiple_matches() {
    let adapter = Arc::new(CredentialAdapter::new());
    let engine = engine_with(adapter.clone());
    let audit_plan = credential_plan(vec![target("cred-1", json!({ "accept_prefix": "good" }))]);
    let policy = policy_for(&audit_plan, 3, 1, 100, 2_000);
    let source = Arc::new(TestCredentialSource::new(&[
        ("u1", "good1"),
        ("u2", "bad"),
        ("u3", "good2"),
    ]));
    let outcome = engine
        .run_with_credentials(
            &audit_plan,
            &policy,
            &RunControl::new(),
            &CollectingSink::new(),
            Some(source),
            true,
        )
        .await
        .expect("run completes");

    assert_eq!(outcome.result.findings[0].outcome, CheckOutcome::Passed);
    assert_eq!(adapter.attempts().len(), 3);
    let discovered: Vec<_> = outcome
        .discovered
        .iter()
        .map(|item| item.credential.username().to_owned())
        .collect();
    assert_eq!(discovered, vec!["u1", "u3"]);
}

#[tokio::test(start_paused = true)]
async fn non_definitional_credential_error_stops_the_target() {
    let adapter = Arc::new(CredentialAdapter::new());
    let engine = engine_with(adapter.clone());
    let audit_plan = credential_plan(vec![target("cred-1", json!({ "error_on": "bad" }))]);
    let policy = policy_for(&audit_plan, 3, 1, 100, 2_000);
    let source = Arc::new(TestCredentialSource::new(&[
        ("u1", "bad"),
        ("u2", "later"),
        ("u3", "other"),
    ]));
    let outcome = engine
        .run_with_credentials(
            &audit_plan,
            &policy,
            &RunControl::new(),
            &CollectingSink::new(),
            Some(source),
            false,
        )
        .await
        .expect("run completes");

    assert_eq!(
        outcome.result.findings[0].outcome,
        CheckOutcome::Inconclusive
    );
    assert_eq!(
        outcome.result.findings[0].error_category,
        Some(ErrorCategory::Unavailable)
    );
    assert_eq!(adapter.attempts().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn attempt_budget_caps_multi_credential_expansion() {
    let adapter = Arc::new(CredentialAdapter::new());
    let engine = engine_with(adapter.clone());
    let audit_plan = credential_plan(vec![
        target("cred-1", json!({ "accept": "absent" })),
        target("cred-2", json!({ "accept": "absent" })),
    ]);
    let policy = policy_for(&audit_plan, 3, 1, 100, 2_000);
    let source = Arc::new(TestCredentialSource::new(&[
        ("u1", "p1"),
        ("u2", "p2"),
        ("u3", "p3"),
    ]));
    let outcome = engine
        .run_with_credentials(
            &audit_plan,
            &policy,
            &RunControl::new(),
            &CollectingSink::new(),
            Some(source),
            false,
        )
        .await
        .expect("run completes");

    assert_eq!(adapter.attempts().len(), 3);
    assert_eq!(outcome.result.findings.len(), 2);
    for finding in &outcome.result.findings {
        assert_eq!(finding.outcome, CheckOutcome::Skipped);
        assert_eq!(finding.error_category, Some(ErrorCategory::BudgetExhausted));
        assert!(finding.detail.contains("attempt budget exhausted"));
    }
}

#[tokio::test(start_paused = true)]
async fn empty_or_failing_credential_source_fails_validation() {
    let adapter = Arc::new(CredentialAdapter::new());
    let engine = engine_with(adapter.clone());
    let audit_plan = credential_plan(vec![target("cred-1", json!({ "accept": "p1" }))]);
    let policy = policy_for(&audit_plan, 1, 1, 100, 2_000);
    let sink = CollectingSink::new();
    let error = engine
        .run_with_credentials(
            &audit_plan,
            &policy,
            &RunControl::new(),
            &sink,
            Some(Arc::new(TestCredentialSource::new(&[]))),
            false,
        )
        .await
        .expect_err("empty source is rejected");
    assert!(matches!(error, EngineError::CredentialSource { .. }));
    assert!(error.to_string().contains("no credentials"));
    assert_eq!(adapter.attempts().len(), 0);
    assert_eq!(
        sink.snapshot().last().map(|event| event.kind),
        Some(EventKind::ValidationFailed)
    );
}
