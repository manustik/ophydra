//! Credential material passed to live authentication adapters.
//!
//! Credentials are intentionally not serializable and redact themselves in
//! `Debug`/`Display` output. They are supplied by the CLI at runtime and never
//! written to configuration snapshots, history, events or reports (ADR 0014).

use std::fmt;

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
