//! Tests for the conformance suite itself using synthetic adapters.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use ophydra_conformance::ConformanceSuite;
use ophydra_core::errors::AdapterError;
use ophydra_core::ids::AdapterId;
use ophydra_core::models::{
    AdapterCapabilities, AdapterMetadata, AdapterOptions, AuthMechanism, CheckMode, CheckOutcome,
    Determinism, ExecutionContext, RiskProfile, SUPPORTED_ADAPTER_INTERFACE_VERSION, TransportKind,
};
use ophydra_core::traits::{CheckRequest, CheckResponse, ProtocolAdapter};
use serde::Deserialize;
use serde_json::{Value, json};

fn options(value: Value) -> AdapterOptions {
    let Value::Object(map) = value else {
        panic!("options must be an object");
    };
    AdapterOptions::from_map(map)
}

fn metadata(id: &str, name: &str, simulated: bool, network_access: bool) -> AdapterMetadata {
    AdapterMetadata {
        id: AdapterId::new(id).expect("valid adapter id"),
        name: name.to_owned(),
        version: "0.1.0-test".to_owned(),
        interface_version: SUPPORTED_ADAPTER_INTERFACE_VERSION,
        description: "Adapter used to test the conformance suite".to_owned(),
        capabilities: AdapterCapabilities {
            simulated,
            network_access,
            transport: if network_access {
                TransportKind::Tcp
            } else {
                TransportKind::InProcess
            },
            authentication: vec![AuthMechanism::Synthetic],
            config_schema_version: 1,
            determinism: Determinism::Deterministic,
            risk: RiskProfile::default(),
            check_modes: vec![CheckMode::SyntheticHandshake],
        },
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModeOptions {
    mode: String,
}

#[derive(Debug)]
struct ConfigurableAdapter {
    metadata: AdapterMetadata,
    calls: AtomicUsize,
    nondeterministic: bool,
    leak: bool,
}

impl ConfigurableAdapter {
    fn good() -> Self {
        Self {
            metadata: metadata("configurable", "Configurable", true, false),
            calls: AtomicUsize::new(0),
            nondeterministic: false,
            leak: false,
        }
    }
}

#[async_trait]
impl ProtocolAdapter for ConfigurableAdapter {
    fn metadata(&self) -> &AdapterMetadata {
        &self.metadata
    }

    fn validate_config(&self, options: &AdapterOptions) -> Result<(), AdapterError> {
        let parsed: ModeOptions = options
            .to_typed()
            .map_err(|error| AdapterError::configuration(format!("invalid options: {error}")))?;
        match parsed.mode.as_str() {
            "ok" | "hang" | "panic" => Ok(()),
            other => Err(AdapterError::configuration(format!(
                "unknown mode `{other}` password=inline-secret"
            ))),
        }
    }

    async fn check(&self, _context: &ExecutionContext, request: CheckRequest) -> CheckResponse {
        let parsed: ModeOptions = match request.options.to_typed() {
            Ok(parsed) => parsed,
            Err(error) => {
                return CheckResponse::error(AdapterError::configuration(error.to_string()));
            }
        };
        match parsed.mode.as_str() {
            "hang" => std::future::pending::<CheckResponse>().await,
            "panic" => panic!("synthetic panic for conformance test"),
            _ => {
                let call = self.calls.fetch_add(1, Ordering::SeqCst);
                let outcome = if self.nondeterministic && call % 2 == 1 {
                    CheckOutcome::Failed
                } else {
                    CheckOutcome::Passed
                };
                let detail = if self.leak {
                    "response contained top-secret material"
                } else {
                    "check completed"
                };
                CheckResponse::outcome(outcome, detail)
            }
        }
    }
}

fn suite_for(adapter: ConfigurableAdapter) -> ConformanceSuite {
    ConformanceSuite::new(Arc::new(adapter))
        .with_valid_options([options(json!({ "mode": "ok" }))])
        .with_pending_options([options(json!({ "mode": "hang" }))])
        .with_invalid_options([
            options(json!({})),
            options(json!({ "mode": "unknown" })),
            options(json!({ "mode": "ok", "unexpected": true })),
            options(json!({ "mode": 7 })),
        ])
        .with_forbidden_substring("top-secret")
        .with_forbidden_substring("inline-secret")
        .with_check_timeout(Duration::from_millis(500))
        .with_pending_probe(Duration::from_millis(20))
}

#[tokio::test]
async fn good_adapter_passes_every_check() {
    let report = suite_for(ConfigurableAdapter::good()).run().await;
    assert!(report.is_ok(), "{report}");
    assert_eq!(report.adapter.as_str(), "configurable");
    assert!(
        report.passed >= 10,
        "expected many passing checks: {report}"
    );
    assert!(report.failures.is_empty());
    assert!(report.to_string().contains("0 failed"));
}

#[tokio::test]
async fn leaky_nondeterministic_adapter_reports_contract_failures() {
    let adapter = ConfigurableAdapter {
        metadata: metadata("bad", "   ", true, true),
        calls: AtomicUsize::new(0),
        nondeterministic: true,
        leak: true,
    };
    let report = suite_for(adapter).run().await;
    let checks: Vec<&str> = report.failures.iter().map(|f| f.check).collect();
    assert!(checks.contains(&"metadata_name"), "{report}");
    assert!(checks.contains(&"simulation_only_capabilities"), "{report}");
    assert!(checks.contains(&"response_redaction"), "{report}");
    assert!(checks.contains(&"determinism"), "{report}");
    assert!(!report.is_ok());
    assert!(report.to_string().contains("response_redaction"));
}

#[tokio::test]
async fn panicking_check_is_detected() {
    let report = ConformanceSuite::new(Arc::new(ConfigurableAdapter::good()))
        .with_valid_options([options(json!({ "mode": "panic" }))])
        .require_deterministic(false)
        .with_check_timeout(Duration::from_millis(500))
        .run()
        .await;
    let checks: Vec<&str> = report.failures.iter().map(|f| f.check).collect();
    assert!(checks.contains(&"check_does_not_panic"), "{report}");
}

#[tokio::test]
async fn hanging_check_is_detected() {
    let report = ConformanceSuite::new(Arc::new(ConfigurableAdapter::good()))
        .with_valid_options([options(json!({ "mode": "hang" }))])
        .require_deterministic(false)
        .with_check_timeout(Duration::from_millis(20))
        .run()
        .await;
    let checks: Vec<&str> = report.failures.iter().map(|f| f.check).collect();
    assert!(checks.contains(&"check_terminates"), "{report}");
}

#[tokio::test]
async fn pending_probe_detects_early_completion() {
    let report = ConformanceSuite::new(Arc::new(ConfigurableAdapter::good()))
        .with_valid_options([options(json!({ "mode": "ok" }))])
        .with_pending_options([options(json!({ "mode": "ok" }))])
        .with_pending_probe(Duration::from_millis(20))
        .run()
        .await;
    let checks: Vec<&str> = report.failures.iter().map(|f| f.check).collect();
    assert!(checks.contains(&"pending_option_stays_pending"), "{report}");
}

#[derive(Debug)]
struct WrongCategoryAdapter {
    metadata: AdapterMetadata,
}

#[async_trait]
impl ProtocolAdapter for WrongCategoryAdapter {
    fn metadata(&self) -> &AdapterMetadata {
        &self.metadata
    }

    fn validate_config(&self, _options: &AdapterOptions) -> Result<(), AdapterError> {
        Err(AdapterError::protocol("wrong category"))
    }

    async fn check(&self, _context: &ExecutionContext, _request: CheckRequest) -> CheckResponse {
        CheckResponse::outcome(CheckOutcome::NotApplicable, "unused")
    }
}

#[tokio::test]
async fn invalid_options_must_use_configuration_error_category() {
    let adapter = WrongCategoryAdapter {
        metadata: metadata("wrong-category", "Wrong category", true, false),
    };
    let report = ConformanceSuite::new(Arc::new(adapter))
        .with_valid_options([options(json!({ "mode": "ok" }))])
        .with_invalid_options([options(json!({ "mode": "nope" }))])
        .run()
        .await;
    let checks: Vec<&str> = report.failures.iter().map(|f| f.check).collect();
    assert!(
        checks.contains(&"invalid_option_error_category"),
        "{report}"
    );
    assert!(
        checks.contains(&"validate_config_accepts_valid"),
        "{report}"
    );
    assert!(!checks.contains(&"validate_config_rejects_invalid"));
}

#[tokio::test]
async fn metadata_v2_violations_are_reported() {
    let mut bad_metadata = metadata("metadata-bad", "Metadata bad", false, false);
    bad_metadata.interface_version = SUPPORTED_ADAPTER_INTERFACE_VERSION + 5;
    bad_metadata.capabilities.config_schema_version = 0;
    bad_metadata.capabilities.authentication.clear();
    bad_metadata.capabilities.check_modes.clear();
    bad_metadata.capabilities.simulated = true;
    bad_metadata.capabilities.transport = TransportKind::Tcp;
    let mut adapter = ConfigurableAdapter::good();
    adapter.metadata = bad_metadata;

    let report = suite_for(adapter).run().await;
    let checks: Vec<&str> = report.failures.iter().map(|f| f.check).collect();
    assert!(checks.contains(&"interface_version"), "{report}");
    assert!(checks.contains(&"config_schema_version"), "{report}");
    assert!(checks.contains(&"authentication_mechanisms"), "{report}");
    assert!(checks.contains(&"check_modes"), "{report}");
    assert!(checks.contains(&"capabilities_consistency"), "{report}");
}

#[tokio::test]
async fn non_deterministic_metadata_mismatch_is_reported() {
    let mut adapter = ConfigurableAdapter::good();
    adapter.metadata.capabilities.determinism = Determinism::NonDeterministic;
    let report = ConformanceSuite::new(Arc::new(adapter))
        .with_valid_options([options(json!({ "mode": "ok" }))])
        .require_deterministic(true)
        .run()
        .await;
    let checks: Vec<&str> = report.failures.iter().map(|f| f.check).collect();
    assert!(checks.contains(&"determinism_metadata"), "{report}");
}

#[tokio::test]
async fn empty_suite_reports_missing_valid_samples() {
    let adapter = ConfigurableAdapter::good();
    let report = ConformanceSuite::new(Arc::new(adapter)).run().await;
    let checks: Vec<&str> = report.failures.iter().map(|f| f.check).collect();
    assert!(checks.contains(&"valid_options_provided"), "{report}");
    assert_eq!(report.adapter.as_str(), "configurable");
}
