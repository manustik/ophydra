#![no_main]

use libfuzzer_sys::fuzz_target;
use ophydra_core::credentials::{
    CredentialPairFormat, parse_credential_pair, validate_credential_password,
    validate_credential_username,
};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    for format in [
        CredentialPairFormat::Colon,
        CredentialPairFormat::Csv,
        CredentialPairFormat::Tsv,
    ] {
        if let Ok(credential) = parse_credential_pair(text, format) {
            let username = credential.username();
            let password = credential.expose_password();
            assert!(!username.is_empty());
            assert!(!password.is_empty());
            assert!(!username.chars().any(char::is_control));
            assert!(!password.chars().any(char::is_control));
            assert_eq!(validate_credential_username(username), Ok(()));
            assert_eq!(validate_credential_password(password), Ok(()));
        }
    }

    if validate_credential_username(text).is_ok() {
        assert!(!text.is_empty());
        assert!(!text.chars().any(char::is_control));
    }
    if validate_credential_password(text).is_ok() {
        assert!(!text.is_empty());
        assert!(!text.chars().any(char::is_control));
    }
});
