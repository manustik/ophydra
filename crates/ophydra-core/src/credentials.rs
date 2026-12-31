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

/// Delimiter format for user-supplied credential pair lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialPairFormat {
    /// `username:password`, split at the first colon.
    Colon,
    /// Two-field CSV with optional double-quote escaping.
    Csv,
    /// Two-field TSV with optional double-quote escaping.
    Tsv,
}

/// Error returned when a credential line, pair or value fails validation.
///
/// Messages are static descriptions and never echo the rejected value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct CredentialFormatError {
    message: &'static str,
}

impl CredentialFormatError {
    /// Returns the static, value-free error message.
    #[must_use]
    pub const fn message(self) -> &'static str {
        self.message
    }
}

/// Validates a username value read from a credential file or CLI flag.
///
/// Usernames must be non-empty and must not contain control characters.
pub fn validate_credential_username(raw: &str) -> Result<(), CredentialFormatError> {
    if raw.is_empty() || raw.chars().any(char::is_control) {
        return Err(CredentialFormatError {
            message: "username must be non-empty and must not contain control characters",
        });
    }
    Ok(())
}

/// Validates a password value read from a credential file or stdin.
///
/// Passwords must be non-empty and must not contain control characters.
pub fn validate_credential_password(raw: &str) -> Result<(), CredentialFormatError> {
    if raw.is_empty() {
        return Err(CredentialFormatError {
            message: "password must be non-empty",
        });
    }
    if raw.chars().any(char::is_control) {
        return Err(CredentialFormatError {
            message: "password must not contain control characters",
        });
    }
    Ok(())
}

/// Parses and validates one `username:password`, CSV or TSV pair line.
///
/// The returned error describes the format problem without echoing values.
pub fn parse_credential_pair(
    line: &str,
    format: CredentialPairFormat,
) -> Result<Credential, CredentialFormatError> {
    let (username, password) = match format {
        CredentialPairFormat::Colon => {
            let Some((username, password)) = line.split_once(':') else {
                return Err(CredentialFormatError {
                    message: "expected username:password",
                });
            };
            (username.to_owned(), password.to_owned())
        }
        CredentialPairFormat::Csv => parse_delimited_pair(line, ',')?,
        CredentialPairFormat::Tsv => parse_delimited_pair(line, '\t')?,
    };
    validate_credential_username(&username)?;
    validate_credential_password(&password)?;
    Ok(Credential::new(username, password))
}

fn parse_delimited_pair(
    line: &str,
    delimiter: char,
) -> Result<(String, String), CredentialFormatError> {
    let chars: Vec<char> = line.chars().collect();
    let mut fields: Vec<String> = Vec::new();
    let mut index = 0;
    loop {
        let mut field = String::new();
        if index < chars.len() && chars[index] == '"' {
            index += 1;
            let mut closed = false;
            while index < chars.len() {
                if chars[index] == '"' {
                    if index + 1 < chars.len() && chars[index + 1] == '"' {
                        field.push('"');
                        index += 2;
                    } else {
                        index += 1;
                        closed = true;
                        break;
                    }
                } else {
                    field.push(chars[index]);
                    index += 1;
                }
            }
            if !closed {
                return Err(CredentialFormatError {
                    message: "unterminated quoted field",
                });
            }
            if index < chars.len() && chars[index] != delimiter {
                return Err(CredentialFormatError {
                    message: "unexpected characters after closing quote",
                });
            }
        } else {
            while index < chars.len() && chars[index] != delimiter {
                if chars[index] == '"' {
                    return Err(CredentialFormatError {
                        message: "unexpected quote in unquoted field",
                    });
                }
                field.push(chars[index]);
                index += 1;
            }
        }
        fields.push(field);
        if index >= chars.len() {
            break;
        }
        index += 1;
        if fields.len() >= 2 {
            return Err(CredentialFormatError {
                message: "expected exactly two fields",
            });
        }
    }
    if fields.len() != 2 {
        return Err(CredentialFormatError {
            message: "expected exactly two fields",
        });
    }
    Ok((fields.remove(0), fields.remove(0)))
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

    #[test]
    fn pair_parser_handles_colon_csv_tsv_and_rejects_malformed_values() {
        let colon = parse_credential_pair("alice:p:a:ss", CredentialPairFormat::Colon)
            .expect("colon pair parses");
        assert_eq!(colon.username(), "alice");
        assert_eq!(colon.expose_password(), "p:a:ss");

        let csv = parse_credential_pair("\"alice,one\",\"p\"\"ass\"", CredentialPairFormat::Csv)
            .expect("csv pair parses");
        assert_eq!(csv.username(), "alice,one");
        assert_eq!(csv.expose_password(), "p\"ass");

        let tsv = parse_credential_pair("alice\t\"pass with spaces\"", CredentialPairFormat::Tsv)
            .expect("tsv pair parses");
        assert_eq!(tsv.username(), "alice");
        assert_eq!(tsv.expose_password(), "pass with spaces");

        let error = parse_credential_pair("no-delimiter", CredentialPairFormat::Colon)
            .expect_err("missing colon rejected");
        assert_eq!(error.message(), "expected username:password");
        assert!(!error.to_string().contains("no-delimiter"));

        let error = parse_credential_pair("alice:bad\u{0001}", CredentialPairFormat::Colon)
            .expect_err("control character rejected");
        assert!(!error.to_string().contains("bad"));
        assert_eq!(
            parse_credential_pair("\"unterminated,pass", CredentialPairFormat::Csv)
                .expect_err("unterminated quote rejected")
                .message(),
            "unterminated quoted field"
        );
    }
}
