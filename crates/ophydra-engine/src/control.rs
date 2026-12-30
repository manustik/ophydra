//! Cooperative run cancellation handle.

use tokio_util::sync::CancellationToken;

/// Clonable handle used to request cancellation of a running audit.
///
/// Cancellation is observed by the scheduler between attempts and interrupts
/// in-flight attempts by dropping their future. Remaining targets are reported
/// as skipped with error category `cancelled`.
#[derive(Debug, Clone, Default)]
pub struct RunControl {
    cancellation: CancellationToken,
}

impl RunControl {
    /// Creates a fresh, non-cancelled control handle.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Requests cancellation. Idempotent.
    pub fn cancel(&self) {
        self.cancellation.cancel();
    }

    /// Returns `true` once cancellation has been requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancellation.is_cancelled()
    }

    pub(crate) fn token(&self) -> CancellationToken {
        self.cancellation.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancel_is_visible_to_clones() {
        let control = RunControl::new();
        let clone = control.clone();
        assert!(!control.is_cancelled());
        clone.cancel();
        assert!(control.is_cancelled());
    }
}
