//! Synthetic fixtures used by the simulator.
//!
//! Nothing in this module represents a real account or credential. The
//! fixture value exists only to exercise centralized redaction.

use ophydra_core::redaction::SecretString;

/// Synthetic username shown in simulated observations.
pub const SYNTHETIC_USERNAME: &str = "lab-user-07";

/// Synthetic fixture value that must never appear in output.
pub const SYNTHETIC_FIXTURE_VALUE: &str = "fixture-value-not-a-credential";

/// Synthetic identity used by the laboratory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntheticIdentity {
    /// Synthetic username.
    pub username: String,
    /// Synthetic fixture value wrapped in [`SecretString`].
    pub secret: SecretString,
}

impl SyntheticIdentity {
    /// Builds the built-in synthetic identity.
    #[must_use]
    pub fn new() -> Self {
        Self {
            username: SYNTHETIC_USERNAME.to_owned(),
            secret: SecretString::new(SYNTHETIC_FIXTURE_VALUE),
        }
    }
}

impl Default for SyntheticIdentity {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_identity_is_never_printed() {
        let identity = SyntheticIdentity::new();
        let debug = format!("{identity:?}");
        assert!(!debug.contains(SYNTHETIC_FIXTURE_VALUE));
        assert!(
            !identity
                .secret
                .to_string()
                .contains(SYNTHETIC_FIXTURE_VALUE)
        );
        assert_eq!(identity.username, SYNTHETIC_USERNAME);
    }
}
