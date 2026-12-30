//! Run lifecycle tracking and lifecycle event emission.

use ophydra_core::events::{AuditEvent, Component, EventKind, EventSink};
use ophydra_core::ids::{AdapterId, AuditRunId};
use ophydra_core::state::{ExecutionStatus, InvalidTransition, StateTracker};

use crate::error::EngineError;

pub(crate) struct Lifecycle<'a> {
    run_id: AuditRunId,
    tracker: StateTracker,
    sink: &'a dyn EventSink,
}

impl<'a> Lifecycle<'a> {
    /// Enters `validating` and emits `validation_started`.
    pub(crate) fn begin(
        run_id: AuditRunId,
        sink: &'a dyn EventSink,
    ) -> Result<Self, InvalidTransition> {
        let mut lifecycle = Self {
            run_id,
            tracker: StateTracker::new(),
            sink,
        };
        let state = lifecycle.tracker.transition(ExecutionStatus::Validating)?;
        let event = AuditEvent::new(
            run_id,
            Component::Engine,
            EventKind::ValidationStarted,
            state,
        );
        lifecycle.sink.emit(&event);
        Ok(lifecycle)
    }

    /// Enters `failed`, emits `validation_failed` and consumes the lifecycle.
    pub(crate) fn validation_failed(
        mut self,
        error: &EngineError,
    ) -> Result<(), InvalidTransition> {
        let state = self.tracker.transition(ExecutionStatus::Failed)?;
        let event = AuditEvent::new(
            self.run_id,
            error.component(),
            EventKind::ValidationFailed,
            state,
        )
        .with_error_category(error.category())
        .with_metadata([("detail", error.to_string())]);
        self.sink.emit(&event);
        Ok(())
    }

    /// Enters `running` and emits `validation_passed`.
    pub(crate) fn start_running(&mut self, adapter: &AdapterId) -> Result<(), InvalidTransition> {
        let state = self.tracker.transition(ExecutionStatus::Running)?;
        let event = AuditEvent::new(
            self.run_id,
            Component::Engine,
            EventKind::ValidationPassed,
            state,
        )
        .with_metadata([("adapter", adapter.as_str())]);
        self.sink.emit(&event);
        Ok(())
    }

    /// Enters a terminal state and emits the matching run-level event.
    pub(crate) fn finish(
        mut self,
        status: ExecutionStatus,
        kind: EventKind,
    ) -> Result<(), InvalidTransition> {
        let state = self.tracker.transition(status)?;
        let event = AuditEvent::new(self.run_id, Component::Engine, kind, state);
        self.sink.emit(&event);
        Ok(())
    }
}
