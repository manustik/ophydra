//! Credential material passed to live authentication adapters.
//!
//! Credentials are intentionally not serializable and redact themselves in
//! `Debug`/`Display` output. They are supplied by the CLI at runtime and never
//! written to configuration snapshots, history, events or reports (ADR 0014).
//! Streaming sources expose independent lazy cursors so the engine never
//! materializes the full credential product in memory.

use std::fmt;

use thiserror::Error;

use crate::redaction::{REDACTED, SecretString};

/// A single username/password pair for one authentication check.
#[derive(Clone, PartialEq, Eq)]
pub struct Credential {
    username: String,
    password: SecretString,
}

impl Credential {
    /// Builds a credential from a username and secret password.
    #[must_use]
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: SecretString::new(password),
        }
    }

    /// Username to present to the target service.
    #[must_use]
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Secret password wrapper.
    #[must_use]
    pub fn password(&self) -> &SecretString {
        &self.password
    }

    /// Explicitly exposes the secret password for an adapter request.
    #[must_use]
    pub fn expose_password(&self) -> &str {
        self.password.expose_secret()
    }
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credential")
            .field("username", &REDACTED)
            .field("password", &REDACTED)
            .finish()
    }
}

impl fmt::Display for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// Error returned while opening or advancing a runtime credential source.
///
/// Messages must never include credential values. File paths and line numbers
/// are allowed for operator diagnostics because they are not persisted.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct CredentialSourceError {
    message: String,
}

impl CredentialSourceError {
    /// Creates a credential-source error from a sanitized message.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// Returns the sanitized error message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// Lazy cursor over a single target's credentials.
///
/// Cursors are independent per target; the engine never stores the complete
/// credential product. Returning `Ok(None)` means the source is exhausted.
pub trait CredentialCursor: Send {
    /// Yields the next credential or `Ok(None)` when exhausted.
    fn next_credential(&mut self) -> Result<Option<Credential>, CredentialSourceError>;
}

/// Factory for independent lazy credential cursors.
///
/// Implementations must be safe to call concurrently from the engine's
/// per-target scheduler tasks. They must not log or persist credential values.
pub trait CredentialSource: Send + Sync + fmt::Debug {
    /// Opens a fresh cursor over the source.
    fn cursor(&self) -> Result<Box<dyn CredentialCursor>, CredentialSourceError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_redact_debug_and_display() {
        let credential = Credential::new("labuser", "labpass");
        let debug = format!("{credential:?}");
        let display = format!("{credential}");
        assert!(!debug.contains("labuser"));
        assert!(!debug.contains("labpass"));
        assert!(!display.contains("labuser"));
        assert!(!display.contains("labpass"));
        assert_eq!(credential.username(), "labuser");
        assert_eq!(credential.expose_password(), "labpass");
    }
}
