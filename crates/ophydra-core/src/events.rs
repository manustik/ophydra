//! Structured audit events and sinks.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use jiff::Timestamp;
use serde::Serialize;

use crate::errors::ErrorCategory;
use crate::ids::{AuditRunId, TargetId};
use crate::models::CheckOutcome;
use crate::redaction::sanitize_metadata;
use crate::state::ExecutionStatus;

/// Component that produced an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Component {
    /// Core engine lifecycle and scheduling.
    Engine,
    /// Policy evaluation.
    Policy,
    /// Protocol adapter invocation.
    Adapter,
    /// Command-line layer.
    Cli,
}

/// Kind of lifecycle event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// Validation started (`created -> validating`).
    ValidationStarted,
    /// Validation succeeded (`validating -> running`).
    ValidationPassed,
    /// Validation failed (`validating -> failed`).
    ValidationFailed,
    /// An attempt was scheduled.
    AttemptStarted,
    /// An attempt produced a finding.
    AttemptFinished,
    /// All attempts finished (`running -> completed`).
    RunCompleted,
    /// The run was cancelled (`running -> cancelled`).
    RunCancelled,
    /// The run exceeded its total deadline (`running -> timed_out`).
    RunTimedOut,
}

impl EventKind {
    /// Returns the stable snake_case representation used in JSON output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ValidationStarted => "validation_started",
            Self::ValidationPassed => "validation_passed",
            Self::ValidationFailed => "validation_failed",
            Self::AttemptStarted => "attempt_started",
            Self::AttemptFinished => "attempt_finished",
            Self::RunCompleted => "run_completed",
            Self::RunCancelled => "run_cancelled",
            Self::RunTimedOut => "run_timed_out",
        }
    }
}

/// Structured, self-describing audit event.
///
/// The event schema is documented in `docs/json-output.md`. Metadata values
/// are sanitized before insertion.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AuditEvent {
    /// UTC timestamp at which the event was created.
    pub timestamp: Timestamp,
    /// Run this event belongs to.
    pub run_id: AuditRunId,
    /// Component that emitted the event.
    pub component: Component,
    /// Event category.
    pub kind: EventKind,
    /// Run state at the time of the event.
    pub state: ExecutionStatus,
    /// Target related to the event, when applicable.
    pub target: Option<TargetId>,
    /// Outcome related to the event, when applicable.
    pub outcome: Option<CheckOutcome>,
    /// Error category related to the event, when applicable.
    pub error_category: Option<ErrorCategory>,
    /// Sanitized key/value metadata.
    pub metadata: BTreeMap<String, String>,
}

impl AuditEvent {
    /// Creates a lifecycle event with the current timestamp.
    #[must_use]
    pub fn new(
        run_id: AuditRunId,
        component: Component,
        kind: EventKind,
        state: ExecutionStatus,
    ) -> Self {
        Self {
            timestamp: Timestamp::now(),
            run_id,
            component,
            kind,
            state,
            target: None,
            outcome: None,
            error_category: None,
            metadata: BTreeMap::new(),
        }
    }

    /// Attaches a target.
    #[must_use]
    pub fn with_target(mut self, target: TargetId) -> Self {
        self.target = Some(target);
        self
    }

    /// Attaches a check outcome.
    #[must_use]
    pub fn with_outcome(mut self, outcome: CheckOutcome) -> Self {
        self.outcome = Some(outcome);
        self
    }

    /// Attaches an error category.
    #[must_use]
    pub fn with_error_category(mut self, category: ErrorCategory) -> Self {
        self.error_category = Some(category);
        self
    }

    /// Merges sanitized metadata entries into the event.
    #[must_use]
    pub fn with_metadata<I, K, V>(mut self, entries: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.metadata.extend(sanitize_metadata(entries));
        self
    }
}

/// Destination for structured events emitted by the engine.
pub trait EventSink: Send + Sync {
    /// Receives a borrowed event and must not block for long.
    fn emit(&self, event: &AuditEvent);
}

/// Sink that discards every event.
#[derive(Debug, Clone, Copy, Default)]
pub struct NullEventSink;

impl EventSink for NullEventSink {
    fn emit(&self, _event: &AuditEvent) {}
}

/// Thread-safe sink that records events in memory (useful for tests and tooling).
#[derive(Debug, Default)]
pub struct CollectingSink {
    events: Mutex<Vec<AuditEvent>>,
}

impl CollectingSink {
    /// Creates an empty collecting sink.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a snapshot of the recorded events.
    #[must_use]
    pub fn snapshot(&self) -> Vec<AuditEvent> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl EventSink for CollectingSink {
    fn emit(&self, event: &AuditEvent) {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(event.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_serialize_with_stable_field_names() {
        let event = AuditEvent::new(
            AuditRunId::generate(),
            Component::Engine,
            EventKind::AttemptFinished,
            ExecutionStatus::Running,
        )
        .with_target(TargetId::new("lab-auth-01").expect("valid"))
        .with_outcome(CheckOutcome::Inconclusive)
        .with_error_category(ErrorCategory::Timeout)
        .with_metadata([("password", "must-not-leak"), ("detail", "token: abc123")]);

        let value = serde_json::to_value(&event).expect("serializes");
        assert_eq!(value["component"], "engine");
        assert_eq!(value["kind"], "attempt_finished");
        assert_eq!(value["state"], "running");
        assert_eq!(value["outcome"], "inconclusive");
        assert_eq!(value["error_category"], "timeout");
        assert_eq!(value["metadata"]["password"], "[REDACTED]");
        let detail = value["metadata"]["detail"]
            .as_str()
            .expect("detail is a string");
        assert!(!detail.contains("abc123"));
        assert!(detail.contains("[REDACTED]"));
        assert!(value["timestamp"].as_str().is_some());
    }

    #[test]
    fn collecting_sink_records_events() {
        let sink = CollectingSink::new();
        assert!(sink.snapshot().is_empty());
        let event = AuditEvent::new(
            AuditRunId::generate(),
            Component::Engine,
            EventKind::ValidationStarted,
            ExecutionStatus::Validating,
        );
        sink.emit(&event);
        assert_eq!(sink.snapshot(), vec![event]);
    }
}
