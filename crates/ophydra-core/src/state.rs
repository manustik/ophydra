//! Explicit execution lifecycle states and transition rules.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Lifecycle state of a single audit run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStatus {
    /// The run object exists but has not started.
    Created,
    /// Policy, configuration and adapter are being validated.
    Validating,
    /// Validated attempts are being executed.
    Running,
    /// Every scheduled attempt produced a finding.
    Completed,
    /// The run was cancelled before every attempt could finish.
    Cancelled,
    /// The run exceeded its total deadline.
    TimedOut,
    /// The run failed before or during execution.
    Failed,
}

impl ExecutionStatus {
    /// Returns the stable snake_case representation used in JSON output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Validating => "validating",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
            Self::Failed => "failed",
        }
    }

    /// Returns `true` when no further transition is allowed.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Cancelled | Self::TimedOut | Self::Failed
        )
    }

    /// Returns `true` when `next` is a legal transition from this state.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Created, Self::Validating)
                | (Self::Validating, Self::Running | Self::Failed)
                | (
                    Self::Running,
                    Self::Completed | Self::Cancelled | Self::TimedOut | Self::Failed
                )
        )
    }
}

impl fmt::Display for ExecutionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when a lifecycle transition is not allowed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid execution state transition: {from} -> {to}")]
pub struct InvalidTransition {
    /// State before the rejected transition.
    pub from: ExecutionStatus,
    /// State that was requested.
    pub to: ExecutionStatus,
}

/// Small deterministic state machine enforcing [`ExecutionStatus`] transitions.
#[derive(Debug, Clone)]
pub struct StateTracker {
    current: ExecutionStatus,
}

impl Default for StateTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl StateTracker {
    /// Creates a tracker in the [`ExecutionStatus::Created`] state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            current: ExecutionStatus::Created,
        }
    }

    /// Returns the current state.
    #[must_use]
    pub const fn current(&self) -> ExecutionStatus {
        self.current
    }

    /// Attempts a transition, returning the new state on success.
    pub fn transition(
        &mut self,
        next: ExecutionStatus,
    ) -> Result<ExecutionStatus, InvalidTransition> {
        if self.current.can_transition_to(next) {
            self.current = next;
            Ok(next)
        } else {
            Err(InvalidTransition {
                from: self.current,
                to: next,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn happy_path_transitions() {
        let mut tracker = StateTracker::new();
        assert_eq!(tracker.current(), ExecutionStatus::Created);
        assert_eq!(
            tracker.transition(ExecutionStatus::Validating),
            Ok(ExecutionStatus::Validating)
        );
        assert_eq!(
            tracker.transition(ExecutionStatus::Running),
            Ok(ExecutionStatus::Running)
        );
        assert_eq!(
            tracker.transition(ExecutionStatus::Completed),
            Ok(ExecutionStatus::Completed)
        );
    }

    #[test]
    fn terminal_states_reject_all_transitions() {
        for terminal in [
            ExecutionStatus::Completed,
            ExecutionStatus::Cancelled,
            ExecutionStatus::TimedOut,
            ExecutionStatus::Failed,
        ] {
            assert!(terminal.is_terminal());
            for next in [
                ExecutionStatus::Created,
                ExecutionStatus::Validating,
                ExecutionStatus::Running,
                ExecutionStatus::Completed,
                ExecutionStatus::Cancelled,
                ExecutionStatus::TimedOut,
                ExecutionStatus::Failed,
            ] {
                assert!(!terminal.can_transition_to(next));
            }
        }
    }

    #[test]
    fn cannot_skip_validation() {
        let mut tracker = StateTracker::new();
        let error = tracker
            .transition(ExecutionStatus::Running)
            .expect_err("must be rejected");
        assert_eq!(
            error,
            InvalidTransition {
                from: ExecutionStatus::Created,
                to: ExecutionStatus::Running
            }
        );
        assert_eq!(tracker.current(), ExecutionStatus::Created);
    }

    #[test]
    fn status_serializes_as_snake_case() {
        assert_eq!(
            serde_json::to_string(&ExecutionStatus::TimedOut).expect("serializes"),
            "\"timed_out\""
        );
        assert_eq!(
            serde_json::to_string(&ExecutionStatus::Cancelled).expect("serializes"),
            "\"cancelled\""
        );
    }
}
