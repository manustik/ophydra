//! Adapter author kit and reusable conformance suite for [`ProtocolAdapter`]
//! implementations (ADR 0009 and ADR 0012 Stage 1).
//!
//! External adapter crates depend on this crate to get:
//!
//! - re-exports of the core modules an adapter needs (`models`, `traits`,
//!   `ids`, `errors`, `events`, `policy`, `state`), plus `async_trait` and
//!   `serde` re-exports so an adapter crate can implement the contract without
//!   duplicating dependency declarations;
//! - [`ADAPTER_INTERFACE_VERSION`] and [`simulated_metadata`] for building
//!   conformant laboratory adapter metadata;
//! - [`ConformanceSuite`], which exercises the observable contract from
//!   ADR 0004/0009 without knowing anything about a concrete protocol:
//!   metadata quality, simulation-only capabilities, strict and redacted
//!   configuration rejection, bounded execution, absence of panics,
//!   determinism and optional pending behaviour for simulated hung services.
//!
//! Adapters are registered statically through `ophydra-engine`'s
//! `AdapterRegistry` in the binary that embeds them; the default `ophydra`
//! CLI links only the built-in simulator. No dynamic loading or
//! out-of-process plugin execution is performed by this crate (ADR 0012
//! Stage 1; Stages 2–3 remain proposed).
//!
//! See `docs/adapters.md` and the complete example under
//! `examples/custom-adapter`. Typical conformance usage:
//!
//! ```ignore
//! let report = ConformanceSuite::new(adapter)
//!     .with_valid_options(valid_samples)
//!     .with_invalid_options(invalid_samples)
//!     .with_forbidden_substring("fixture-value-not-a-credential")
//!     .run()
//!     .await;
//! assert!(report.is_ok(), "{report}");
//! ```

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use ophydra_core::errors::ErrorCategory;
use ophydra_core::ids::{AdapterId, AuditRunId, TargetId};
use ophydra_core::models::{
    AdapterCapabilities, AdapterMetadata, AdapterOptions, AuthMechanism, CheckMode, Determinism,
    ExecutionContext, ExecutionMode, RiskProfile, SUPPORTED_ADAPTER_INTERFACE_VERSION,
    TransportKind,
};
use ophydra_core::traits::{CheckRequest, CheckResponse, ProtocolAdapter};
use tokio::time::timeout;

/// Re-export of the async-trait attribute macro used to implement the adapter trait.
pub use async_trait::async_trait;
/// Re-export of the core modules an adapter author needs (errors, events, ids,
/// models, policy, state and traits).
pub use ophydra_core::{errors, events, ids, models, policy, state, traits};
/// Re-export of `serde`, used to derive strict adapter option structures.
pub use serde;

/// Adapter interface version implemented by this kit.
pub const ADAPTER_INTERFACE_VERSION: u16 = SUPPORTED_ADAPTER_INTERFACE_VERSION;

/// Default maximum time a normal check may take before it is considered hung.
pub const DEFAULT_CHECK_TIMEOUT: Duration = Duration::from_secs(2);
/// Default window used to probe options that are expected to remain pending.
pub const DEFAULT_PENDING_PROBE: Duration = Duration::from_millis(50);

/// Builds metadata for a deterministic, in-process simulated adapter.
///
/// The returned metadata declares `interface_version = ADAPTER_INTERFACE_VERSION`,
/// `simulated = true`, `network_access = false`, `transport = in_process`,
/// `synthetic` authentication, config schema version 1, deterministic
/// behaviour, zero risk flags and `synthetic_handshake` check mode. Use a
/// struct literal instead when an adapter needs different (reviewed)
/// capabilities.
#[must_use]
pub fn simulated_metadata(
    id: AdapterId,
    name: impl Into<String>,
    version: impl Into<String>,
    description: impl Into<String>,
) -> AdapterMetadata {
    AdapterMetadata {
        id,
        name: name.into(),
        version: version.into(),
        interface_version: ADAPTER_INTERFACE_VERSION,
        description: description.into(),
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

/// A single failed conformance expectation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConformanceFailure {
    /// Stable check name (for example `check_terminates`).
    pub check: &'static str,
    /// Target id of the option sample, when the check is sample-specific.
    pub target: Option<TargetId>,
    /// Human-readable description of the failure.
    pub message: String,
}

impl fmt::Display for ConformanceFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.target {
            Some(target) => write!(f, "[{}] {target}: {}", self.check, self.message),
            None => write!(f, "[{}] {}", self.check, self.message),
        }
    }
}

/// Outcome of running a conformance suite against an adapter.
#[derive(Debug, Clone)]
pub struct ConformanceReport {
    /// Identifier of the adapter under test.
    pub adapter: AdapterId,
    /// Number of expectations that passed.
    pub passed: usize,
    /// Expectations that failed. Empty means the adapter conforms.
    pub failures: Vec<ConformanceFailure>,
}

impl ConformanceReport {
    /// Returns `true` when every expectation passed.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.failures.is_empty()
    }
}

impl fmt::Display for ConformanceReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "conformance for adapter `{}`: {} passed, {} failed",
            self.adapter,
            self.passed,
            self.failures.len()
        )?;
        for failure in &self.failures {
            writeln!(f, "  - {failure}")?;
        }
        Ok(())
    }
}

/// Builder for a conformance run against one adapter instance.
pub struct ConformanceSuite {
    adapter: Arc<dyn ProtocolAdapter>,
    valid_options: Vec<AdapterOptions>,
    pending_options: Vec<AdapterOptions>,
    invalid_options: Vec<AdapterOptions>,
    forbidden_substrings: Vec<String>,
    check_timeout: Duration,
    pending_probe: Duration,
    require_simulation_only: bool,
    require_deterministic: bool,
}

impl fmt::Debug for ConformanceSuite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConformanceSuite")
            .field("adapter", &self.adapter.metadata().id)
            .field("valid_options", &self.valid_options.len())
            .field("pending_options", &self.pending_options.len())
            .field("invalid_options", &self.invalid_options.len())
            .field("check_timeout", &self.check_timeout)
            .field("pending_probe", &self.pending_probe)
            .field("require_simulation_only", &self.require_simulation_only)
            .field("require_deterministic", &self.require_deterministic)
            .finish()
    }
}

impl ConformanceSuite {
    /// Creates a suite with simulation-only and determinism checks enabled.
    #[must_use]
    pub fn new(adapter: Arc<dyn ProtocolAdapter>) -> Self {
        Self {
            adapter,
            valid_options: Vec::new(),
            pending_options: Vec::new(),
            invalid_options: Vec::new(),
            forbidden_substrings: Vec::new(),
            check_timeout: DEFAULT_CHECK_TIMEOUT,
            pending_probe: DEFAULT_PENDING_PROBE,
            require_simulation_only: true,
            require_deterministic: true,
        }
    }

    /// Adds option samples that must validate and complete deterministically.
    #[must_use]
    pub fn with_valid_options(mut self, options: impl IntoIterator<Item = AdapterOptions>) -> Self {
        self.valid_options.extend(options);
        self
    }

    /// Adds option samples that must validate and keep `check` pending (for
    /// simulated hung services that rely on the engine timeout).
    #[must_use]
    pub fn with_pending_options(
        mut self,
        options: impl IntoIterator<Item = AdapterOptions>,
    ) -> Self {
        self.pending_options.extend(options);
        self
    }

    /// Adds option samples that `validate_config` must reject with a
    /// `configuration` error and a non-empty, sanitized message.
    #[must_use]
    pub fn with_invalid_options(
        mut self,
        options: impl IntoIterator<Item = AdapterOptions>,
    ) -> Self {
        self.invalid_options.extend(options);
        self
    }

    /// Adds a substring that must never appear in responses or error messages.
    #[must_use]
    pub fn with_forbidden_substring(mut self, substring: impl Into<String>) -> Self {
        self.forbidden_substrings.push(substring.into());
        self
    }

    /// Overrides the maximum time a normal check may take.
    #[must_use]
    pub fn with_check_timeout(mut self, limit: Duration) -> Self {
        self.check_timeout = limit;
        self
    }

    /// Overrides the window used to verify pending options.
    #[must_use]
    pub fn with_pending_probe(mut self, probe: Duration) -> Self {
        self.pending_probe = probe;
        self
    }

    /// Requires `simulated = true` and `network_access = false` when `true`.
    #[must_use]
    pub fn require_simulation_only(mut self, required: bool) -> Self {
        self.require_simulation_only = required;
        self
    }

    /// Requires two checks with identical input to return equal responses.
    #[must_use]
    pub fn require_deterministic(mut self, required: bool) -> Self {
        self.require_deterministic = required;
        self
    }

    /// Runs all configured checks and returns a report.
    pub async fn run(self) -> ConformanceReport {
        let mut passed = 0usize;
        let mut failures = Vec::new();
        let metadata = self.adapter.metadata().clone();

        report_text_check(
            &mut passed,
            &mut failures,
            "metadata_name",
            metadata.name.trim().is_empty(),
            "adapter metadata name must not be empty",
        );
        report_text_check(
            &mut passed,
            &mut failures,
            "metadata_version",
            metadata.version.trim().is_empty(),
            "adapter metadata version must not be empty",
        );
        report_text_check(
            &mut passed,
            &mut failures,
            "metadata_description",
            metadata.description.trim().is_empty(),
            "adapter metadata description must not be empty",
        );
        let interface_ok = metadata.interface_version >= 1
            && metadata.interface_version <= SUPPORTED_ADAPTER_INTERFACE_VERSION;
        record(
            interface_ok,
            &mut passed,
            &mut failures,
            "interface_version",
            None,
            format!(
                "interface_version must be between 1 and {SUPPORTED_ADAPTER_INTERFACE_VERSION}, got {}",
                metadata.interface_version
            ),
        );
        record(
            metadata.capabilities.config_schema_version >= 1,
            &mut passed,
            &mut failures,
            "config_schema_version",
            None,
            "config_schema_version must be at least 1",
        );
        record(
            !metadata.capabilities.authentication.is_empty(),
            &mut passed,
            &mut failures,
            "authentication_mechanisms",
            None,
            "capabilities.authentication must declare at least one mechanism",
        );
        record(
            !metadata.capabilities.check_modes.is_empty(),
            &mut passed,
            &mut failures,
            "check_modes",
            None,
            "capabilities.check_modes must declare at least one check mode",
        );
        let simulated_consistent = !metadata.capabilities.simulated
            || (!metadata.capabilities.network_access
                && metadata.capabilities.transport == TransportKind::InProcess);
        let network_consistent = !metadata.capabilities.network_access
            || metadata.capabilities.transport != TransportKind::InProcess;
        record(
            simulated_consistent && network_consistent,
            &mut passed,
            &mut failures,
            "capabilities_consistency",
            None,
            "simulated adapters must use transport in_process without network_access; network_access requires a non-in_process transport",
        );
        if self.require_deterministic {
            record(
                metadata.capabilities.determinism == Determinism::Deterministic,
                &mut passed,
                &mut failures,
                "determinism_metadata",
                None,
                "capabilities.determinism must be `deterministic` when the suite requires deterministic checks",
            );
        }
        if self.require_simulation_only {
            let conforms = metadata.capabilities.simulated && !metadata.capabilities.network_access;
            record(
                conforms,
                &mut passed,
                &mut failures,
                "simulation_only_capabilities",
                None,
                "adapter must declare simulated = true and network_access = false in milestone 1",
            );
        }

        if self.valid_options.is_empty() {
            record(
                false,
                &mut passed,
                &mut failures,
                "valid_options_provided",
                None,
                "at least one valid option sample is required",
            );
        }

        for (index, options) in self.valid_options.iter().cloned().enumerate() {
            let Some(target) = sample_target("valid", index) else {
                continue;
            };
            if let Err(error) = self.adapter.validate_config(&options) {
                record(
                    false,
                    &mut passed,
                    &mut failures,
                    "validate_config_accepts_valid",
                    Some(target),
                    format!("valid option sample was rejected: {error}"),
                );
                continue;
            }
            passed += 1;

            let context = context_for(&metadata.id);
            let request = CheckRequest {
                target: target.clone(),
                options,
                credential: None,
            };
            let first = run_check(
                Arc::clone(&self.adapter),
                context.clone(),
                request.clone(),
                self.check_timeout,
            )
            .await;

            match first {
                CheckRun::Response(response) => {
                    passed += 1;
                    self.check_redaction(&response, &target, &mut passed, &mut failures);

                    if self.require_deterministic {
                        let second = run_check(
                            Arc::clone(&self.adapter),
                            context,
                            request,
                            self.check_timeout,
                        )
                        .await;
                        match second {
                            CheckRun::Response(again) => record(
                                response == again,
                                &mut passed,
                                &mut failures,
                                "determinism",
                                Some(target),
                                "two checks with identical input returned different responses",
                            ),
                            CheckRun::TimedOut => record(
                                false,
                                &mut passed,
                                &mut failures,
                                "determinism",
                                Some(target),
                                "second check did not complete within the check timeout",
                            ),
                            CheckRun::Panicked(message) => record(
                                false,
                                &mut passed,
                                &mut failures,
                                "check_does_not_panic",
                                Some(target),
                                format!("second check panicked: {message}"),
                            ),
                        }
                    }
                }
                CheckRun::TimedOut => record(
                    false,
                    &mut passed,
                    &mut failures,
                    "check_terminates",
                    Some(target),
                    format!(
                        "check did not complete within {} ms",
                        self.check_timeout.as_millis()
                    ),
                ),
                CheckRun::Panicked(message) => record(
                    false,
                    &mut passed,
                    &mut failures,
                    "check_does_not_panic",
                    Some(target),
                    format!("check panicked: {message}"),
                ),
            }
        }

        for (index, options) in self.pending_options.iter().cloned().enumerate() {
            let Some(target) = sample_target("pending", index) else {
                continue;
            };
            if let Err(error) = self.adapter.validate_config(&options) {
                record(
                    false,
                    &mut passed,
                    &mut failures,
                    "validate_config_accepts_pending",
                    Some(target),
                    format!("pending option sample was rejected: {error}"),
                );
                continue;
            }
            passed += 1;

            let context = context_for(&metadata.id);
            let request = CheckRequest {
                target: target.clone(),
                options,
                credential: None,
            };
            let pending_adapter = Arc::clone(&self.adapter);
            let mut handle =
                tokio::spawn(async move { pending_adapter.check(&context, request).await });
            match timeout(self.pending_probe, &mut handle).await {
                Err(_) => {
                    handle.abort();
                    let _ = handle.await;
                    passed += 1;
                }
                Ok(Ok(_response)) => record(
                    false,
                    &mut passed,
                    &mut failures,
                    "pending_option_stays_pending",
                    Some(target),
                    "check completed before the pending probe window elapsed",
                ),
                Ok(Err(join_error)) => record(
                    false,
                    &mut passed,
                    &mut failures,
                    "pending_option_does_not_panic",
                    Some(target),
                    format!("pending check panicked: {join_error}"),
                ),
            }
        }

        for (index, options) in self.invalid_options.iter().enumerate() {
            let Some(target) = sample_target("invalid", index) else {
                continue;
            };
            match self.adapter.validate_config(options) {
                Ok(()) => record(
                    false,
                    &mut passed,
                    &mut failures,
                    "validate_config_rejects_invalid",
                    Some(target),
                    "invalid option sample was accepted",
                ),
                Err(error) => {
                    let mut ok = true;
                    if error.category() != ErrorCategory::Configuration {
                        ok = false;
                        failures.push(ConformanceFailure {
                            check: "invalid_option_error_category",
                            target: Some(target.clone()),
                            message: format!(
                                "invalid options must fail with category `configuration`, got `{}`",
                                error.category()
                            ),
                        });
                    }
                    if error.message().trim().is_empty() {
                        ok = false;
                        failures.push(ConformanceFailure {
                            check: "invalid_option_message",
                            target: Some(target.clone()),
                            message: "invalid option error message must not be empty".to_owned(),
                        });
                    }
                    for forbidden in &self.forbidden_substrings {
                        if !forbidden.is_empty() && error.to_string().contains(forbidden.as_str()) {
                            ok = false;
                            failures.push(ConformanceFailure {
                                check: "invalid_option_redaction",
                                target: Some(target.clone()),
                                message: "invalid option error leaked a forbidden substring"
                                    .to_owned(),
                            });
                        }
                    }
                    if ok {
                        passed += 1;
                    }
                }
            }
        }

        ConformanceReport {
            adapter: metadata.id,
            passed,
            failures,
        }
    }

    fn check_redaction(
        &self,
        response: &CheckResponse,
        target: &TargetId,
        passed: &mut usize,
        failures: &mut Vec<ConformanceFailure>,
    ) {
        let debug = format!("{response:?}");
        let json = serde_json::to_string(response).unwrap_or_default();
        let mut leaks = Vec::new();
        for forbidden in &self.forbidden_substrings {
            if forbidden.is_empty() {
                continue;
            }
            if debug.contains(forbidden.as_str()) || json.contains(forbidden.as_str()) {
                leaks.push(forbidden.clone());
            }
        }
        let ok = leaks.is_empty();
        let message = format!(
            "response leaked forbidden substring(s): {}",
            leaks.join(", ")
        );
        record(
            ok,
            passed,
            failures,
            "response_redaction",
            Some(target.clone()),
            message,
        );
    }
}

enum CheckRun {
    Response(CheckResponse),
    TimedOut,
    Panicked(String),
}

async fn run_check(
    adapter: Arc<dyn ProtocolAdapter>,
    context: ExecutionContext,
    request: CheckRequest,
    limit: Duration,
) -> CheckRun {
    let mut handle = tokio::spawn(async move { adapter.check(&context, request).await });
    match timeout(limit, &mut handle).await {
        Ok(Ok(response)) => CheckRun::Response(response),
        Ok(Err(join_error)) => CheckRun::Panicked(join_error.to_string()),
        Err(_) => {
            handle.abort();
            let _ = handle.await;
            CheckRun::TimedOut
        }
    }
}

fn sample_target(kind: &str, index: usize) -> Option<TargetId> {
    TargetId::new(format!("conformance-{kind}-{index}")).ok()
}

fn context_for(adapter: &AdapterId) -> ExecutionContext {
    ExecutionContext {
        run_id: AuditRunId::generate(),
        adapter: adapter.clone(),
        mode: ExecutionMode::Laboratory,
        network_scope: None,
    }
}

fn report_text_check(
    passed: &mut usize,
    failures: &mut Vec<ConformanceFailure>,
    check: &'static str,
    is_empty: bool,
    message: &str,
) {
    record(!is_empty, passed, failures, check, None, message);
}

fn record(
    ok: bool,
    passed: &mut usize,
    failures: &mut Vec<ConformanceFailure>,
    check: &'static str,
    target: Option<TargetId>,
    message: impl Into<String>,
) {
    if ok {
        *passed += 1;
    } else {
        failures.push(ConformanceFailure {
            check,
            target,
            message: message.into(),
        });
    }
}
