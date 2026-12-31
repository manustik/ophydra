//! Error categories and adapter-level errors.
//!
//! Errors are deliberately separated from [`crate::models::CheckOutcome`]: a
//! transport failure, timeout or malformed response is never a definitive
//! authentication result.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::redaction::sanitize_text;

/// Machine-readable category attached to every error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCategory {
    /// Invalid configuration or options.
    Configuration,
    /// The operation was denied by the scope policy.
    PolicyDenied,
    /// An execution budget was exhausted.
    BudgetExhausted,
    /// The target service reported a rate limit or account lockout signal.
    RateLimited,
    /// An attempt or the whole run exceeded its deadline.
    Timeout,
    /// The target or service is unavailable.
    Unavailable,
    /// The peer returned a malformed or unexpected protocol response.
    Protocol,
    /// The operation was cancelled before completion.
    Cancelled,
    /// An unexpected internal failure occurred.
    Internal,
}

impl ErrorCategory {
    /// Returns the stable snake_case representation used in JSON output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Configuration => "configuration",
            Self::PolicyDenied => "policy_denied",
            Self::BudgetExhausted => "budget_exhausted",
            Self::RateLimited => "rate_limited",
            Self::Timeout => "timeout",
            Self::Unavailable => "unavailable",
            Self::Protocol => "protocol",
            Self::Cancelled => "cancelled",
            Self::Internal => "internal",
        }
    }
}

impl fmt::Display for ErrorCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned by a protocol adapter.
///
/// Messages are sanitized on construction so that adapter errors cannot leak
/// credential-looking values into events, findings or JSON output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, thiserror::Error)]
#[error("adapter error ({category}): {message}")]
pub struct AdapterError {
    category: ErrorCategory,
    message: String,
}

impl AdapterError {
    /// Creates an adapter error, sanitizing the message.
    #[must_use]
    pub fn new(category: ErrorCategory, message: impl AsRef<str>) -> Self {
        Self {
            category,
            message: sanitize_text(message.as_ref()),
        }
    }

    /// Normalized error category.
    #[must_use]
    pub fn category(&self) -> ErrorCategory {
        self.category
    }

    /// Sanitized, human-readable message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Creates a configuration error.
    #[must_use]
    pub fn configuration(message: impl AsRef<str>) -> Self {
        Self::new(ErrorCategory::Configuration, message)
    }

    /// Creates a timeout error.
    #[must_use]
    pub fn timeout(message: impl AsRef<str>) -> Self {
        Self::new(ErrorCategory::Timeout, message)
    }

    /// Creates a rate-limit/lockout error.
    #[must_use]
    pub fn rate_limited(message: impl AsRef<str>) -> Self {
        Self::new(ErrorCategory::RateLimited, message)
    }

    /// Creates an unavailable-service error.
    #[must_use]
    pub fn unavailable(message: impl AsRef<str>) -> Self {
        Self::new(ErrorCategory::Unavailable, message)
    }

    /// Creates a protocol error.
    #[must_use]
    pub fn protocol(message: impl AsRef<str>) -> Self {
        Self::new(ErrorCategory::Protocol, message)
    }

    /// Creates a cancellation error.
    #[must_use]
    pub fn cancelled(message: impl AsRef<str>) -> Self {
        Self::new(ErrorCategory::Cancelled, message)
    }

    /// Creates an internal error.
    #[must_use]
    pub fn internal(message: impl AsRef<str>) -> Self {
        Self::new(ErrorCategory::Internal, message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adapter_errors_redact_secret_like_values() {
        let error = AdapterError::protocol("upstream said password=hunter2-token then closed");
        assert!(!error.message().contains("hunter2-token"));
        assert!(error.message().contains("[REDACTED]"));
        assert_eq!(error.category(), ErrorCategory::Protocol);
    }

    #[test]
    fn error_categories_serialize_as_snake_case() {
        let json = serde_json::to_string(&ErrorCategory::PolicyDenied).expect("serializes");
        assert_eq!(json, "\"policy_denied\"");
        let json = serde_json::to_string(&ErrorCategory::RateLimited).expect("serializes");
        assert_eq!(json, "\"rate_limited\"");
        assert_eq!(ErrorCategory::RateLimited.as_str(), "rate_limited");
    }
}
