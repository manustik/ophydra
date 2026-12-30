//! Centralized redaction rules for secrets and credential-like values.
//!
//! Ophydra never stores or logs real credentials in its simulation milestone.
//! These helpers exist so that accidental inclusion of credential-looking
//! values in messages or metadata is masked consistently in one place.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Serialize, Serializer};

/// Replacement text used for every redacted value.
pub const REDACTED: &str = "[REDACTED]";

/// Maximum number of characters kept by [`sanitize_text`].
pub const MAX_TEXT_CHARS: usize = 512;

const SENSITIVE_MARKERS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "credential",
    "apikey",
    "authorization",
    "cookie",
    "privatekey",
];

/// Returns `true` when a key name looks like it carries secret material.
///
/// Comparison is case-insensitive and ignores non-alphanumeric separators, so
/// `api_key`, `API-KEY` and `apiKey` are all treated as sensitive.
#[must_use]
pub fn is_sensitive_key(key: &str) -> bool {
    let normalized: String = key
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    SENSITIVE_MARKERS
        .iter()
        .any(|marker| normalized.contains(marker))
}

/// A value that must never be printed, logged or serialized.
///
/// `Debug`, `Display` and `Serialize` all emit `[REDACTED]`. Access to the
/// underlying value requires an explicit [`SecretString::expose_secret`] call.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    /// Wraps a secret value.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Explicitly exposes the secret value.
    ///
    /// Callers are responsible for not logging or serializing the result.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(")
            .and_then(|()| f.write_str(REDACTED))
            .and_then(|()| f.write_str(")"))
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl Serialize for SecretString {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(REDACTED)
    }
}

/// Best-effort sanitization of free-form text.
///
/// The function:
///
/// 1. replaces control characters with spaces,
/// 2. masks URL user information (`scheme://user:pass@host`),
/// 3. masks values assigned to sensitive keys (`password=...`, `token: ...`),
/// 4. truncates the result to [`MAX_TEXT_CHARS`] characters.
///
/// It is a defense-in-depth heuristic and cannot detect unlabeled secrets.
/// Adapters must still keep secrets out of free-form messages by design.
#[must_use]
pub fn sanitize_text(input: &str) -> String {
    let hard_limit = MAX_TEXT_CHARS.saturating_mul(4);
    let cleaned: Vec<char> = input
        .chars()
        .take(hard_limit)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let urls_masked = mask_url_credentials(&cleaned);
    let assignments_masked = mask_assignments(&urls_masked);
    let mut output: String = assignments_masked
        .into_iter()
        .take(MAX_TEXT_CHARS)
        .collect();
    if input.chars().count() > MAX_TEXT_CHARS {
        output.push_str("...");
    }
    output
}

fn mask_url_credentials(chars: &[char]) -> Vec<char> {
    let mut output = Vec::with_capacity(chars.len());
    let mut index = 0;
    while index < chars.len() {
        if index + 2 < chars.len()
            && chars[index] == ':'
            && chars[index + 1] == '/'
            && chars[index + 2] == '/'
        {
            output.push(':');
            output.push('/');
            output.push('/');
            let mut cursor = index + 3;
            let mut at_position = None;
            while cursor < chars.len() && !chars[cursor].is_whitespace() {
                if chars[cursor] == '@' {
                    at_position = Some(cursor);
                }
                cursor += 1;
            }
            if let Some(at) = at_position {
                if at > index + 3 {
                    output.extend(REDACTED.chars());
                }
                output.push('@');
                index = at + 1;
                continue;
            }
            index += 3;
            continue;
        }
        output.push(chars[index]);
        index += 1;
    }
    output
}

fn mask_assignments(chars: &[char]) -> Vec<char> {
    let mut output = Vec::with_capacity(chars.len());
    let mut index = 0;
    while index < chars.len() {
        if chars[index].is_whitespace() {
            output.push(chars[index]);
            index += 1;
            continue;
        }
        let start = index;
        while index < chars.len() && !chars[index].is_whitespace() {
            index += 1;
        }
        let token = &chars[start..index];
        if let Some(separator) = token.iter().position(|c| *c == '=' || *c == ':') {
            let key: String = token[..separator]
                .iter()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                .collect();
            if !key.is_empty() && is_sensitive_key(&key) {
                output.extend(&token[..=separator]);
                output.extend(REDACTED.chars());
                if separator + 1 == token.len() {
                    // `key: value` with whitespace: consume the following
                    // whitespace and the value token as well.
                    while index < chars.len() && chars[index].is_whitespace() {
                        index += 1;
                    }
                    while index < chars.len() && !chars[index].is_whitespace() {
                        index += 1;
                    }
                }
                continue;
            }
        }
        output.extend(token);
    }
    output
}

/// Sanitizes a metadata map, replacing the value of sensitive keys entirely.
#[must_use]
pub fn sanitize_metadata<I, K, V>(entries: I) -> BTreeMap<String, String>
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<String>,
    V: Into<String>,
{
    entries
        .into_iter()
        .map(|(key, value)| {
            let key = key.into();
            let raw_value = value.into();
            let value = if is_sensitive_key(&key) {
                REDACTED.to_owned()
            } else {
                sanitize_text(&raw_value)
            };
            (key, value)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_keys_are_detected_case_insensitively() {
        for key in [
            "password",
            "PASSWORD",
            "user_password",
            "api-key",
            "apiKey",
            "access_token",
            "Authorization",
            "secret",
            "passphrase",
        ] {
            assert!(is_sensitive_key(key), "{key} should be sensitive");
        }
        for key in ["username", "target", "latency_ms", "scenario", "detail"] {
            assert!(!is_sensitive_key(key), "{key} should not be sensitive");
        }
    }

    #[test]
    fn secret_string_never_exposes_its_value() {
        let secret = SecretString::new("synthetic-fixture-value-123");
        assert_eq!(format!("{secret}"), REDACTED);
        assert_eq!(format!("{secret:?}"), "SecretString([REDACTED])");
        assert_eq!(
            serde_json::to_string(&secret).expect("serializes"),
            "\"[REDACTED]\""
        );
        assert_eq!(secret.expose_secret(), "synthetic-fixture-value-123");
    }

    #[test]
    fn sanitize_text_masks_assignments() {
        let sanitized = sanitize_text("login failed password=hunter2 token: abc123 user=alice");
        assert!(!sanitized.contains("hunter2"));
        assert!(!sanitized.contains("abc123"));
        assert!(sanitized.contains("user=alice"));
        assert!(sanitized.contains("[REDACTED]"));
    }

    #[test]
    fn sanitize_text_masks_url_userinfo() {
        let sanitized = sanitize_text("cannot reach postgres://admin:s3cr3t@db.internal:5432/app");
        assert!(!sanitized.contains("admin"));
        assert!(!sanitized.contains("s3cr3t"));
        assert!(sanitized.contains("postgres://[REDACTED]@db.internal:5432/app"));
    }

    #[test]
    fn sanitize_text_strips_control_characters_and_truncates() {
        let sanitized = sanitize_text(&format!("line1\nline2\u{0007}{}", "x".repeat(2000)));
        assert!(!sanitized.chars().any(char::is_control));
        assert!(sanitized.ends_with("..."));
        assert!(sanitized.chars().count() <= MAX_TEXT_CHARS + 3);
    }

    #[test]
    fn sanitize_metadata_redacts_sensitive_keys() {
        let metadata = sanitize_metadata([
            ("password", "hunter2"),
            ("detail", "failed with token=abc"),
            ("target", "lab-auth-01"),
        ]);
        assert_eq!(metadata.get("password").map(String::as_str), Some(REDACTED));
        assert_eq!(
            metadata.get("target").map(String::as_str),
            Some("lab-auth-01")
        );
        assert!(!metadata.get("detail").expect("present").contains("abc"));
    }
}
