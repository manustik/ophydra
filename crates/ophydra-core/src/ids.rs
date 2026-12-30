//! Strongly typed identifiers used across the domain.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Maximum accepted length of a textual identifier.
pub const MAX_IDENTIFIER_LEN: usize = 64;

/// Error returned when a textual identifier violates the identifier rules.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid identifier `{value}`: {reason}")]
pub struct InvalidIdentifier {
    /// The rejected value.
    pub value: String,
    /// Human-readable reason for the rejection.
    pub reason: &'static str,
}

fn validate_identifier(value: &str) -> Result<(), InvalidIdentifier> {
    let reject = |reason: &'static str| {
        Err(InvalidIdentifier {
            value: value.to_owned(),
            reason,
        })
    };

    if value.is_empty() {
        return reject("must not be empty");
    }
    if value.len() > MAX_IDENTIFIER_LEN {
        return reject("must not exceed 64 characters");
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
    {
        return reject("only ASCII letters, digits, '-', '_', '.' and ':' are allowed");
    }
    Ok(())
}

macro_rules! string_identifier {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            /// Creates an identifier after validating its syntax.
            pub fn new(raw: impl Into<String>) -> Result<Self, InvalidIdentifier> {
                let raw = raw.into();
                validate_identifier(&raw)?;
                Ok(Self(raw))
            }

            /// Returns the identifier as a string slice.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = InvalidIdentifier;

            fn from_str(raw: &str) -> Result<Self, Self::Err> {
                Self::new(raw)
            }
        }

        impl TryFrom<String> for $name {
            type Error = InvalidIdentifier;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }
    };
}

string_identifier!(
    /// Identifier of a protocol adapter, for example `simulator`.
    AdapterId
);
string_identifier!(
    /// Identifier of a target inside an audit plan and its scope policy.
    TargetId
);

/// Unique identifier of a single audit run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AuditRunId(Uuid);

impl AuditRunId {
    /// Generates a new random run identifier.
    #[must_use]
    pub fn generate() -> Self {
        Self(Uuid::new_v4())
    }

    /// Wraps an existing UUID.
    #[must_use]
    pub fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }

    /// Returns the underlying UUID.
    #[must_use]
    pub fn as_uuid(&self) -> Uuid {
        self.0
    }
}

impl fmt::Display for AuditRunId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl FromStr for AuditRunId {
    type Err = uuid::Error;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Ok(Self(Uuid::parse_str(raw.trim())?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_reasonable_identifiers() {
        assert!(TargetId::new("lab-auth-01").is_ok());
        assert!(AdapterId::new("simulator").is_ok());
        assert!(TargetId::new("a.b:c_d").is_ok());
    }

    #[test]
    fn rejects_invalid_identifiers() {
        assert!(TargetId::new("").is_err());
        assert!(TargetId::new("has space").is_err());
        assert!(TargetId::new("x".repeat(MAX_IDENTIFIER_LEN + 1)).is_err());
        assert!(TargetId::new("emoji-\u{1f600}").is_err());
    }

    #[test]
    fn identifiers_round_trip_through_json() {
        let id = TargetId::new("lab-auth-01").expect("valid id");
        let json = serde_json::to_string(&id).expect("serializes");
        assert_eq!(json, "\"lab-auth-01\"");
        let parsed: TargetId = serde_json::from_str(&json).expect("deserializes");
        assert_eq!(parsed, id);
    }

    #[test]
    fn invalid_identifier_fails_deserialization() {
        let parsed: Result<TargetId, _> = serde_json::from_str("\"has space\"");
        assert!(parsed.is_err());
    }

    #[test]
    fn generated_run_ids_are_unique() {
        assert_ne!(AuditRunId::generate(), AuditRunId::generate());
    }

    #[test]
    fn run_ids_parse_and_format_round_trip() {
        let id = AuditRunId::generate();
        let text = id.to_string();
        let parsed: AuditRunId = text.parse().expect("valid run id");
        assert_eq!(parsed, id);
        assert!("not-a-uuid".parse::<AuditRunId>().is_err());
    }
}
