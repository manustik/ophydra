//! Core domain models shared by every crate.

use std::fmt;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::errors::ErrorCategory;
use crate::ids::{AdapterId, AuditRunId, TargetId};
use crate::redaction::sanitize_text;
use crate::scope::NetworkScope;
use crate::state::ExecutionStatus;
use crate::traits::CheckResponse;

/// Maximum number of characters in a target label.
pub const MAX_LABEL_CHARS: usize = 120;

/// Error returned when a target label is invalid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidLabel {
    /// The label was empty or whitespace only.
    #[error("label must not be empty")]
    Empty,
    /// The label exceeded [`MAX_LABEL_CHARS`].
    #[error("label must not exceed {MAX_LABEL_CHARS} characters")]
    TooLong,
    /// The label contained control characters.
    #[error("label must not contain control characters")]
    ControlCharacters,
}

/// Human-readable label of a target.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TargetLabel(String);

impl TargetLabel {
    /// Creates a validated label (trimmed, non-empty, bounded, no control characters).
    pub fn new(raw: impl AsRef<str>) -> Result<Self, InvalidLabel> {
        let trimmed = raw.as_ref().trim();
        if trimmed.is_empty() {
            return Err(InvalidLabel::Empty);
        }
        if trimmed.chars().count() > MAX_LABEL_CHARS {
            return Err(InvalidLabel::TooLong);
        }
        if trimmed.chars().any(char::is_control) {
            return Err(InvalidLabel::ControlCharacters);
        }
        Ok(Self(trimmed.to_owned()))
    }

    /// Returns the label as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TargetLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for TargetLabel {
    type Error = InvalidLabel;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<TargetLabel> for String {
    fn from(value: TargetLabel) -> Self {
        value.0
    }
}

/// Execution mode supported by the policy layer.
///
/// Laboratory mode is the default simulation-only mode. Network mode is the
/// explicitly gated live mode from ADR 0010/0014 and requires authorization,
/// a non-empty network scope and adapter metadata declaring network access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    /// Deterministic in-process simulation only; no external network access.
    Laboratory,
    /// Authorized live network execution under the network scope and pacing rules.
    Network,
}

impl ExecutionMode {
    /// Returns the stable snake_case representation used in JSON output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Laboratory => "laboratory",
            Self::Network => "network",
        }
    }
}

impl fmt::Display for ExecutionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when an [`ExecutionBudget`] is invalid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BudgetError {
    /// `max_attempts` was zero.
    #[error("max_attempts must be greater than zero")]
    ZeroAttempts,
    /// `max_concurrency` was zero.
    #[error("max_concurrency must be greater than zero")]
    ZeroConcurrency,
    /// The per-attempt timeout was zero.
    #[error("attempt timeout must be greater than zero")]
    ZeroAttemptTimeout,
    /// The run timeout was zero.
    #[error("run timeout must be greater than zero")]
    ZeroRunTimeout,
}

/// Resource bound enforced by the core policy layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionBudget {
    max_attempts: u32,
    max_concurrency: u32,
    attempt_timeout: Duration,
    run_timeout: Duration,
}

impl ExecutionBudget {
    /// Validates and builds a budget.
    pub fn new(
        max_attempts: u32,
        max_concurrency: u32,
        attempt_timeout: Duration,
        run_timeout: Duration,
    ) -> Result<Self, BudgetError> {
        if max_attempts == 0 {
            return Err(BudgetError::ZeroAttempts);
        }
        if max_concurrency == 0 {
            return Err(BudgetError::ZeroConcurrency);
        }
        if attempt_timeout.is_zero() {
            return Err(BudgetError::ZeroAttemptTimeout);
        }
        if run_timeout.is_zero() {
            return Err(BudgetError::ZeroRunTimeout);
        }
        Ok(Self {
            max_attempts,
            max_concurrency,
            attempt_timeout,
            run_timeout,
        })
    }

    /// Maximum number of attempts the run may execute.
    #[must_use]
    pub const fn max_attempts(&self) -> u32 {
        self.max_attempts
    }

    /// Maximum number of attempts executing at the same time.
    #[must_use]
    pub const fn max_concurrency(&self) -> u32 {
        self.max_concurrency
    }

    /// Per-attempt timeout.
    #[must_use]
    pub const fn attempt_timeout(&self) -> Duration {
        self.attempt_timeout
    }

    /// Total run deadline.
    #[must_use]
    pub const fn run_timeout(&self) -> Duration {
        self.run_timeout
    }
}

/// Adapter-specific options for a target.
///
/// Options are validated by the concrete adapter through
/// [`crate::traits::ProtocolAdapter::validate_config`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AdapterOptions(serde_json::Map<String, Value>);

impl AdapterOptions {
    /// Returns an empty option set.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Wraps an existing JSON object.
    #[must_use]
    pub fn from_map(map: serde_json::Map<String, Value>) -> Self {
        Self(map)
    }

    /// Returns `true` when no options are set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Looks up a raw option value.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.0.get(key)
    }

    /// Deserializes the options into a typed, strict structure.
    pub fn to_typed<T: DeserializeOwned>(&self) -> Result<T, serde_json::Error> {
        serde_json::from_value(Value::Object(self.0.clone()))
    }
}

/// Legitimate classification of a single simulated/live check.
///
/// Errors are represented separately through [`ErrorCategory`]; this enum
/// only describes definitive outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckOutcome {
    /// The test authentication was accepted (or the positive check passed).
    Passed,
    /// The test authentication was rejected (negative result).
    Failed,
    /// No definitive classification could be established.
    Inconclusive,
    /// The check was not executed (cancelled, invalid configuration, ...).
    Skipped,
    /// The check does not apply to this target.
    NotApplicable,
}

impl CheckOutcome {
    /// Every possible outcome, in stable display order.
    pub const ALL: [Self; 5] = [
        Self::Passed,
        Self::Failed,
        Self::Inconclusive,
        Self::Skipped,
        Self::NotApplicable,
    ];

    /// Returns the stable snake_case representation used in JSON output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Inconclusive => "inconclusive",
            Self::Skipped => "skipped",
            Self::NotApplicable => "not_applicable",
        }
    }
}

impl fmt::Display for CheckOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Target declared in an [`AuditPlan`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TargetDescriptor {
    /// Unique target identifier inside the plan.
    pub id: TargetId,
    /// Human-readable label.
    pub label: TargetLabel,
    /// Adapter-specific options validated by the adapter.
    pub options: AdapterOptions,
}

/// Complete description of what an adapter should audit.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AuditPlan {
    /// Adapter that executes the plan.
    pub adapter: AdapterId,
    /// Targets to check, in execution order.
    pub targets: Vec<TargetDescriptor>,
}

impl AuditPlan {
    /// Creates a plan.
    #[must_use]
    pub fn new(adapter: AdapterId, targets: Vec<TargetDescriptor>) -> Self {
        Self { adapter, targets }
    }
}

/// Sanitized context handed to an adapter for a single run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionContext {
    /// Identifier of the audit run.
    pub run_id: AuditRunId,
    /// Adapter selected by the plan.
    pub adapter: AdapterId,
    /// Policy execution mode authorized for the run.
    pub mode: ExecutionMode,
    /// Authorized network scope in network mode; `None` in laboratory mode.
    pub network_scope: Option<NetworkScope>,
}

/// Classification of a single target after an attempt finishes (or is interrupted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFinding {
    /// Target this finding belongs to.
    pub target: TargetId,
    /// Definitive or inconclusive outcome.
    pub outcome: CheckOutcome,
    /// Error category when the attempt ended with an error.
    pub error_category: Option<ErrorCategory>,
    /// Sanitized human-readable explanation.
    pub detail: String,
}

impl AuditFinding {
    /// Maps an adapter response to a finding using the documented classification table.
    ///
    /// Error categories are never mapped to [`CheckOutcome::Passed`] or
    /// [`CheckOutcome::Failed`]:
    ///
    /// | Error category | Outcome |
    /// |---|---|
    /// | `configuration`, `policy_denied`, `budget_exhausted`, `rate_limited`, `cancelled` | `skipped` |
    /// | `timeout`, `unavailable`, `protocol`, `internal` | `inconclusive` |
    #[must_use]
    pub fn from_adapter_response(target: TargetId, response: &CheckResponse) -> Self {
        match response {
            CheckResponse::Outcome(observation) => Self {
                target,
                outcome: observation.outcome,
                error_category: None,
                detail: sanitize_text(&observation.detail),
            },
            CheckResponse::Error(error) => {
                let category = error.category();
                let outcome = match category {
                    ErrorCategory::Configuration
                    | ErrorCategory::PolicyDenied
                    | ErrorCategory::BudgetExhausted
                    | ErrorCategory::RateLimited
                    | ErrorCategory::Cancelled => CheckOutcome::Skipped,
                    ErrorCategory::Timeout
                    | ErrorCategory::Unavailable
                    | ErrorCategory::Protocol
                    | ErrorCategory::Internal => CheckOutcome::Inconclusive,
                };
                Self {
                    target,
                    outcome,
                    error_category: Some(category),
                    detail: sanitize_text(error.message()),
                }
            }
        }
    }
}

/// Aggregated counts derived from a list of findings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultSummary {
    /// Total number of findings.
    pub total: usize,
    /// Findings with outcome `passed`.
    pub passed: usize,
    /// Findings with outcome `failed`.
    pub failed: usize,
    /// Findings with outcome `inconclusive`.
    pub inconclusive: usize,
    /// Findings with outcome `skipped`.
    pub skipped: usize,
    /// Findings with outcome `not_applicable`.
    pub not_applicable: usize,
}

impl ResultSummary {
    /// Counts outcomes in the given findings.
    #[must_use]
    pub fn from_findings(findings: &[AuditFinding]) -> Self {
        let mut summary = Self {
            total: findings.len(),
            ..Self::default()
        };
        for finding in findings {
            match finding.outcome {
                CheckOutcome::Passed => summary.passed += 1,
                CheckOutcome::Failed => summary.failed += 1,
                CheckOutcome::Inconclusive => summary.inconclusive += 1,
                CheckOutcome::Skipped => summary.skipped += 1,
                CheckOutcome::NotApplicable => summary.not_applicable += 1,
            }
        }
        summary
    }
}

/// Final structured result of an audit run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditResult {
    /// Identifier of the run.
    pub run_id: AuditRunId,
    /// Adapter that executed the run.
    pub adapter: AdapterId,
    /// Terminal execution status.
    pub status: ExecutionStatus,
    /// Findings in deterministic target order.
    pub findings: Vec<AuditFinding>,
    /// Aggregated counts.
    pub summary: ResultSummary,
}

impl AuditResult {
    /// Builds a result and computes its summary.
    #[must_use]
    pub fn new(
        run_id: AuditRunId,
        adapter: AdapterId,
        status: ExecutionStatus,
        findings: Vec<AuditFinding>,
    ) -> Self {
        let summary = ResultSummary::from_findings(&findings);
        Self {
            run_id,
            adapter,
            status,
            findings,
            summary,
        }
    }
}

/// Highest adapter interface version supported by this engine.
///
/// Adapters declaring a higher version are rejected before execution (ADR 0009).
pub const SUPPORTED_ADAPTER_INTERFACE_VERSION: u16 = 2;

/// Transport used by a protocol adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportKind {
    /// Runs entirely in-process without network transport.
    InProcess,
    /// Plain TCP transport.
    Tcp,
    /// TLS-protected TCP transport.
    Tls,
    /// UDP transport.
    Udp,
    /// Another transport family.
    Other,
}

/// Descriptive authentication mechanism implemented or simulated by an adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMechanism {
    /// Synthetic laboratory identity only; no real credential handling.
    Synthetic,
    /// Password-based authentication.
    Password,
    /// Public/private key authentication.
    PublicKey,
    /// Bearer or API token authentication.
    Token,
    /// Challenge-response authentication.
    ChallengeResponse,
    /// Client certificate authentication.
    Certificate,
}

/// Determinism expectation advertised by an adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Determinism {
    /// Identical input produces identical responses.
    Deterministic,
    /// Responses may vary with timing or remote scheduling.
    TimingDependent,
    /// Responses may vary for reasons unrelated to timing.
    NonDeterministic,
}

/// High-level kind of check performed by an adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckMode {
    /// Deterministic in-process synthetic handshake.
    SyntheticHandshake,
    /// Connection reachability check.
    ConnectionReachability,
    /// Credential validation against a service.
    CredentialValidation,
}

/// Operational risk flags advertised by an adapter.
///
/// Informational in simulation milestones; future live adapters must account
/// for these flags under the ADR 0010 review gate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RiskProfile {
    /// Attempts may contribute to account lockout on the target service.
    pub account_lockout_possible: bool,
    /// The service is sensitive to request rates.
    pub rate_limit_sensitive: bool,
    /// The adapter can perform destructive actions.
    pub destructive_actions: bool,
}

/// Capabilities advertised by a protocol adapter (contract v2, ADR 0009).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterCapabilities {
    /// The adapter is a deterministic in-process simulation.
    pub simulated: bool,
    /// The adapter may perform external network access.
    pub network_access: bool,
    /// Transport family used by the adapter.
    pub transport: TransportKind,
    /// Descriptive authentication mechanisms; must not be empty.
    pub authentication: Vec<AuthMechanism>,
    /// Version of the strict per-target option schema accepted by `validate_config`.
    pub config_schema_version: u16,
    /// Determinism expectation of `check` responses.
    pub determinism: Determinism,
    /// Informational operational risk flags.
    pub risk: RiskProfile,
    /// Kinds of checks a single invocation may perform; must not be empty.
    pub check_modes: Vec<CheckMode>,
}

/// Self-description of a protocol adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterMetadata {
    /// Stable adapter identifier.
    pub id: AdapterId,
    /// Human-readable name.
    pub name: String,
    /// Adapter version.
    pub version: String,
    /// Adapter interface version implemented by this adapter (see
    /// [`SUPPORTED_ADAPTER_INTERFACE_VERSION`]).
    pub interface_version: u16,
    /// Short description of what the adapter does.
    pub description: String,
    /// Capability metadata.
    pub capabilities: AdapterCapabilities,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::AdapterError;
    use crate::traits::CheckObservation;

    fn target() -> TargetId {
        TargetId::new("lab-target").expect("valid id")
    }

    #[test]
    fn labels_are_trimmed_and_validated() {
        assert_eq!(
            TargetLabel::new("  Synthetic lab target  ")
                .expect("valid")
                .as_str(),
            "Synthetic lab target"
        );
        assert_eq!(TargetLabel::new("   "), Err(InvalidLabel::Empty));
        assert_eq!(
            TargetLabel::new("a\nb"),
            Err(InvalidLabel::ControlCharacters)
        );
        assert_eq!(
            TargetLabel::new("x".repeat(MAX_LABEL_CHARS + 1)),
            Err(InvalidLabel::TooLong)
        );
    }

    #[test]
    fn budgets_reject_invalid_values() {
        let second = Duration::from_secs(1);
        assert_eq!(
            ExecutionBudget::new(0, 1, second, second),
            Err(BudgetError::ZeroAttempts)
        );
        assert_eq!(
            ExecutionBudget::new(1, 0, second, second),
            Err(BudgetError::ZeroConcurrency)
        );
        assert_eq!(
            ExecutionBudget::new(1, 1, Duration::ZERO, second),
            Err(BudgetError::ZeroAttemptTimeout)
        );
        assert_eq!(
            ExecutionBudget::new(1, 1, second, Duration::ZERO),
            Err(BudgetError::ZeroRunTimeout)
        );
        // A per-attempt timeout larger than the run timeout is allowed: the
        // run deadline still caps the attempt.
        assert!(ExecutionBudget::new(1, 1, Duration::from_secs(2), second).is_ok());
        assert!(ExecutionBudget::new(4, 2, second, Duration::from_secs(10)).is_ok());
    }

    #[test]
    fn outcomes_from_adapter_observations_are_preserved() {
        for outcome in CheckOutcome::ALL {
            let response = CheckResponse::Outcome(CheckObservation {
                outcome,
                detail: "detail".to_owned(),
            });
            let finding = AuditFinding::from_adapter_response(target(), &response);
            assert_eq!(finding.outcome, outcome);
            assert_eq!(finding.error_category, None);
        }
    }

    #[test]
    fn errors_never_map_to_passed_or_failed() {
        let expected = [
            (ErrorCategory::Configuration, CheckOutcome::Skipped),
            (ErrorCategory::PolicyDenied, CheckOutcome::Skipped),
            (ErrorCategory::BudgetExhausted, CheckOutcome::Skipped),
            (ErrorCategory::RateLimited, CheckOutcome::Skipped),
            (ErrorCategory::Cancelled, CheckOutcome::Skipped),
            (ErrorCategory::Timeout, CheckOutcome::Inconclusive),
            (ErrorCategory::Unavailable, CheckOutcome::Inconclusive),
            (ErrorCategory::Protocol, CheckOutcome::Inconclusive),
            (ErrorCategory::Internal, CheckOutcome::Inconclusive),
        ];
        for (category, outcome) in expected {
            let response = CheckResponse::Error(AdapterError::new(category, "password=leak-me"));
            let finding = AuditFinding::from_adapter_response(target(), &response);
            assert_eq!(finding.outcome, outcome);
            assert_eq!(finding.error_category, Some(category));
            assert!(matches!(
                finding.outcome,
                CheckOutcome::Inconclusive | CheckOutcome::Skipped
            ));
            assert!(!finding.detail.contains("leak-me"));
        }
    }

    #[test]
    fn summary_counts_every_outcome() {
        let findings: Vec<AuditFinding> = CheckOutcome::ALL
            .iter()
            .map(|outcome| AuditFinding {
                target: target(),
                outcome: *outcome,
                error_category: None,
                detail: String::new(),
            })
            .collect();
        let summary = ResultSummary::from_findings(&findings);
        assert_eq!(summary.total, 5);
        assert_eq!(summary.passed, 1);
        assert_eq!(summary.failed, 1);
        assert_eq!(summary.inconclusive, 1);
        assert_eq!(summary.skipped, 1);
        assert_eq!(summary.not_applicable, 1);
    }

    #[test]
    fn audit_results_round_trip_through_json() {
        let findings = vec![
            AuditFinding {
                target: target(),
                outcome: CheckOutcome::Passed,
                error_category: None,
                detail: "accepted".to_owned(),
            },
            AuditFinding {
                target: target(),
                outcome: CheckOutcome::Inconclusive,
                error_category: Some(ErrorCategory::Timeout),
                detail: "timed out".to_owned(),
            },
        ];
        let result = AuditResult::new(
            AuditRunId::generate(),
            AdapterId::new("simulator").expect("valid adapter"),
            ExecutionStatus::Completed,
            findings,
        );
        let json = serde_json::to_string(&result).expect("serializes");
        let parsed: AuditResult = serde_json::from_str(&json).expect("deserializes");
        assert_eq!(parsed, result);
    }

    #[test]
    fn options_are_strict_when_deserialized_by_adapter() {
        #[derive(Debug, Deserialize, PartialEq)]
        #[serde(deny_unknown_fields)]
        struct DemoOptions {
            scenario: String,
        }

        let options = AdapterOptions::empty();
        assert!(options.is_empty());
        assert!(options.to_typed::<DemoOptions>().is_err());

        let mut map = serde_json::Map::new();
        map.insert("scenario".to_owned(), Value::String("accepted".to_owned()));
        map.insert("unexpected".to_owned(), Value::Bool(true));
        let options = AdapterOptions::from_map(map);
        assert!(options.to_typed::<DemoOptions>().is_err());
    }
}
