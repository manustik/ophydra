#![no_main]

use libfuzzer_sys::fuzz_target;
use ophydra_core::redaction::{MAX_TEXT_CHARS, REDACTED, sanitize_metadata, sanitize_text};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let sanitized = sanitize_text(text);
    assert!(!sanitized.chars().any(char::is_control));
    assert!(sanitized.chars().count() <= MAX_TEXT_CHARS + 3);

    let metadata = sanitize_metadata([("password", text), ("detail", text)]);
    assert_eq!(metadata.get("password").map(String::as_str), Some(REDACTED));
    let detail = metadata.get("detail").map(String::as_str).unwrap_or_default();
    assert!(!detail.chars().any(char::is_control));
});
