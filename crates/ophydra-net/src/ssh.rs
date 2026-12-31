//! Built-in SSH password authentication adapter (Phase 6D).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use ophydra_core::errors::{AdapterError, ErrorCategory};
use ophydra_core::models::{
    AdapterCapabilities, AdapterMetadata, AdapterOptions, AuthMechanism, CheckMode, CheckOutcome,
    Determinism, ExecutionContext, RiskProfile, SUPPORTED_ADAPTER_INTERFACE_VERSION, TransportKind,
};
use ophydra_core::scope::{NetworkTarget, NetworkTransport};
use ophydra_core::traits::{CheckRequest, CheckResponse, ProtocolAdapter};
use russh::client::Handler;
use russh::keys::{HashAlg, PublicKeyOrCertificate};
use serde::Deserialize;

use crate::{NetworkRuntimeError, connect_tcp};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SshOptions {
    host: String,
    port: u16,
    #[serde(default)]
    known_hosts_file: Option<PathBuf>,
    #[serde(default)]
    server_fingerprint: Option<String>,
}

impl SshOptions {
    fn validate(&self) -> Result<(), AdapterError> {
        if self.port == 0 {
            return Err(AdapterError::configuration("port must be 1..=65535"));
        }
        NetworkTarget::new(self.host.as_str(), self.port, NetworkTransport::Tcp)
            .map_err(|error| AdapterError::configuration(error.to_string()))?;
        let fingerprint = self.fingerprint();
        if self.known_hosts_file.is_none() && fingerprint.is_none() {
            return Err(AdapterError::configuration(
                "ssh requires known_hosts_file and/or server_fingerprint host-key verification",
            ));
        }
        if let Some(fingerprint) = fingerprint
            && (fingerprint.len() > 128
                || !fingerprint.starts_with("SHA256:")
                || fingerprint.len() <= "SHA256:".len()
                || fingerprint.chars().any(char::is_whitespace))
        {
            return Err(AdapterError::configuration(
                "server_fingerprint must be a SHA256:<base64> fingerprint",
            ));
        }
        Ok(())
    }

    fn fingerprint(&self) -> Option<&str> {
        self.server_fingerprint
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
    }

    fn target(&self) -> Result<NetworkTarget, AdapterError> {
        NetworkTarget::new(self.host.as_str(), self.port, NetworkTransport::Tcp)
            .map_err(|error| AdapterError::configuration(error.to_string()))
    }
}

fn parse_options(options: &AdapterOptions) -> Result<SshOptions, AdapterError> {
    let parsed: SshOptions = options
        .to_typed()
        .map_err(|error| AdapterError::configuration(format!("invalid ssh options: {error}")))?;
    parsed.validate()?;
    Ok(parsed)
}

struct HostKeyVerifier {
    host: String,
    port: u16,
    known_hosts_file: Option<PathBuf>,
    fingerprint: Option<String>,
}

impl Handler for HostKeyVerifier {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let public_key = server_public_key.public_key();
        let mut checks = 0;
        let mut verified = true;
        if let Some(expected) = &self.fingerprint {
            checks += 1;
            let actual = public_key.fingerprint(HashAlg::Sha256).to_string();
            verified &= actual == *expected;
        }
        if let Some(path) = &self.known_hosts_file {
            checks += 1;
            verified &=
                russh::keys::check_known_hosts_path(&self.host, self.port, &public_key, path)
                    .unwrap_or(false);
        }
        Ok(checks > 0 && verified)
    }
}

fn ssh_error(error: &russh::Error) -> AdapterError {
    let category = match error {
        russh::Error::ConnectionTimeout
        | russh::Error::InactivityTimeout
        | russh::Error::KeepaliveTimeout => ErrorCategory::Timeout,
        russh::Error::Disconnect | russh::Error::HUP => ErrorCategory::Unavailable,
        russh::Error::UnknownKey
        | russh::Error::WrongServerSig
        | russh::Error::KeyChanged { .. } => ErrorCategory::Protocol,
        _ => ErrorCategory::Protocol,
    };
    AdapterError::new(category, format!("SSH operation failed: {error}"))
}

fn network_error(error: NetworkRuntimeError) -> AdapterError {
    error.to_adapter_error()
}

/// Built-in SSH password authentication adapter.
#[derive(Debug)]
pub struct SshAdapter {
    metadata: AdapterMetadata,
}

impl Default for SshAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl SshAdapter {
    /// Creates the built-in `ssh` adapter.
    #[must_use]
    pub fn new() -> Self {
        Self {
            metadata: AdapterMetadata {
                id: ophydra_core::ids::AdapterId::new("ssh").expect("static adapter id"),
                name: "SSH password authentication".to_owned(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
                interface_version: SUPPORTED_ADAPTER_INTERFACE_VERSION,
                description: "Checks SSH password authentication with verified host keys"
                    .to_owned(),
                capabilities: AdapterCapabilities {
                    simulated: false,
                    network_access: true,
                    transport: TransportKind::Tcp,
                    authentication: vec![AuthMechanism::Password],
                    config_schema_version: 1,
                    determinism: Determinism::TimingDependent,
                    risk: RiskProfile {
                        account_lockout_possible: true,
                        rate_limit_sensitive: true,
                        destructive_actions: false,
                    },
                    check_modes: vec![CheckMode::CredentialValidation],
                },
            },
        }
    }
}

#[async_trait]
impl ProtocolAdapter for SshAdapter {
    fn metadata(&self) -> &AdapterMetadata {
        &self.metadata
    }

    fn validate_config(&self, options: &AdapterOptions) -> Result<(), AdapterError> {
        parse_options(options).map(|_| ())
    }

    fn network_target(
        &self,
        options: &AdapterOptions,
    ) -> Result<Option<NetworkTarget>, AdapterError> {
        let parsed = parse_options(options)?;
        Ok(Some(parsed.target()?))
    }

    fn requires_credential(&self) -> bool {
        true
    }

    async fn check(&self, context: &ExecutionContext, request: CheckRequest) -> CheckResponse {
        let Some(credential) = request.credential.as_ref() else {
            return CheckResponse::error(AdapterError::configuration(
                "ssh adapter requires a runtime credential",
            ));
        };
        let options = match parse_options(&request.options) {
            Ok(options) => options,
            Err(error) => return CheckResponse::error(error),
        };
        let Some(scope) = context.network_scope.as_ref() else {
            return CheckResponse::error(AdapterError::configuration(
                "ssh adapter requires an authorized network scope",
            ));
        };
        let target = match options.target() {
            Ok(target) => target,
            Err(error) => return CheckResponse::error(error),
        };
        let stream = match connect_tcp(scope, &target, CONNECT_TIMEOUT).await {
            Ok(stream) => stream,
            Err(error) => return CheckResponse::error(network_error(error)),
        };
        let handler = HostKeyVerifier {
            host: options.host.trim().to_ascii_lowercase(),
            port: options.port,
            known_hosts_file: options.known_hosts_file.clone(),
            fingerprint: options.fingerprint().map(str::to_owned),
        };
        let mut config = russh::client::Config::default();
        config.inactivity_timeout = Some(Duration::from_secs(30));
        let config = Arc::new(config);
        let mut session = match russh::client::connect_stream(config, stream, handler).await {
            Ok(session) => session,
            Err(error) => return CheckResponse::error(ssh_error(&error)),
        };
        let auth = session
            .authenticate_password(credential.username(), credential.expose_password())
            .await;
        let response = match auth {
            Ok(result) if result.success() => {
                CheckResponse::outcome(CheckOutcome::Passed, "SSH password authentication accepted")
            }
            Ok(_) => {
                CheckResponse::outcome(CheckOutcome::Failed, "SSH password authentication rejected")
            }
            Err(error) => CheckResponse::error(ssh_error(&error)),
        };
        let _ = session
            .disconnect(russh::Disconnect::ByApplication, "", "English")
            .await;
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_options_require_host_key_verification() {
        let missing: SshOptions = serde_json::from_value(serde_json::json!({
            "host": "127.0.0.1",
            "port": 2222
        }))
        .expect("schema parses");
        assert!(missing.validate().is_err());

        let bad_fingerprint: SshOptions = serde_json::from_value(serde_json::json!({
            "host": "127.0.0.1",
            "port": 2222,
            "server_fingerprint": "md5:abc"
        }))
        .expect("schema parses");
        assert!(bad_fingerprint.validate().is_err());

        let valid: SshOptions = serde_json::from_value(serde_json::json!({
            "host": "127.0.0.1",
            "port": 2222,
            "server_fingerprint": "SHA256:abc123"
        }))
        .expect("schema parses");
        valid.validate().expect("validates");
    }
}
