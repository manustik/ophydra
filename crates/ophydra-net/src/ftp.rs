//! Built-in FTP password authentication adapter (Phase 7 wave 2).
//!
//! The adapter performs only the control-channel `USER`/`PASS` exchange and
//! closes the connection immediately; it never transfers files or data. FTP
//! credentials are sent in plaintext, so use this adapter only against
//! explicitly authorized targets or the local synthetic lab (ADR 0010/0014).

use std::time::Duration;

use async_trait::async_trait;
use ophydra_core::errors::{AdapterError, ErrorCategory};
use ophydra_core::models::{
    AdapterCapabilities, AdapterMetadata, AdapterOptions, AuthMechanism, CheckMode, CheckOutcome,
    Determinism, ExecutionContext, RiskProfile, SUPPORTED_ADAPTER_INTERFACE_VERSION, TransportKind,
};
use ophydra_core::scope::{NetworkTarget, NetworkTransport};
use ophydra_core::traits::{CheckRequest, CheckResponse, ProtocolAdapter};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::connect_tcp;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REPLY_BYTES: usize = 16 * 1024;
const MAX_REPLY_LINES: usize = 64;
const MAX_CREDENTIAL_BYTES: usize = 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FtpOptions {
    host: String,
    port: u16,
}

impl FtpOptions {
    fn validate(&self) -> Result<(), AdapterError> {
        if self.port == 0 {
            return Err(AdapterError::configuration("port must be 1..=65535"));
        }
        NetworkTarget::new(self.host.as_str(), self.port, NetworkTransport::Tcp)
            .map_err(|error| AdapterError::configuration(error.to_string()))?;
        Ok(())
    }

    fn target(&self) -> Result<NetworkTarget, AdapterError> {
        NetworkTarget::new(self.host.as_str(), self.port, NetworkTransport::Tcp)
            .map_err(|error| AdapterError::configuration(error.to_string()))
    }
}

fn parse_options(options: &AdapterOptions) -> Result<FtpOptions, AdapterError> {
    let parsed: FtpOptions = options
        .to_typed()
        .map_err(|error| AdapterError::configuration(format!("invalid ftp options: {error}")))?;
    parsed.validate()?;
    Ok(parsed)
}

fn validate_ftp_argument(value: &str, field: &str) -> Result<(), AdapterError> {
    if value.is_empty() || value.len() > MAX_CREDENTIAL_BYTES {
        return Err(AdapterError::configuration(format!(
            "FTP {field} must be 1..={MAX_CREDENTIAL_BYTES} bytes"
        )));
    }
    if value.chars().any(char::is_control) {
        return Err(AdapterError::configuration(format!(
            "FTP {field} must not contain control characters"
        )));
    }
    Ok(())
}

struct FtpReply {
    code: u16,
}

struct FtpControl {
    stream: tokio::net::TcpStream,
    buffer: Vec<u8>,
}

impl FtpControl {
    fn new(stream: tokio::net::TcpStream) -> Self {
        Self {
            stream,
            buffer: Vec::new(),
        }
    }

    async fn send_command(&mut self, command: &str) -> Result<(), AdapterError> {
        let line = format!("{command}\r\n");
        tokio::time::timeout(IO_TIMEOUT, async {
            self.stream
                .write_all(line.as_bytes())
                .await
                .map_err(|error| AdapterError::unavailable(format!("FTP write failed: {error}")))?;
            self.stream
                .flush()
                .await
                .map_err(|error| AdapterError::unavailable(format!("FTP flush failed: {error}")))
        })
        .await
        .map_err(|_| AdapterError::timeout("FTP command timed out"))?
    }

    async fn read_reply(&mut self) -> Result<FtpReply, AdapterError> {
        tokio::time::timeout(IO_TIMEOUT, self.read_reply_inner())
            .await
            .map_err(|_| AdapterError::timeout("FTP reply timed out"))?
    }

    async fn read_reply_inner(&mut self) -> Result<FtpReply, AdapterError> {
        let mut total_bytes = 0usize;
        let mut line_count = 0usize;
        let first = self.read_line(&mut total_bytes).await?;
        line_count += 1;
        let (code, separator) = parse_reply_line(&first)?;
        if separator != Some(b'-') {
            return Ok(FtpReply { code });
        }
        let prefix = format!("{code:03}");
        let prefix = prefix.as_bytes();
        loop {
            let line = self.read_line(&mut total_bytes).await?;
            line_count += 1;
            if line_count > MAX_REPLY_LINES {
                return Err(AdapterError::protocol(
                    "FTP multiline reply has too many lines",
                ));
            }
            if line.len() >= 4 && line[3] == b' ' && &line[..3] == prefix {
                return Ok(FtpReply { code });
            }
        }
    }

    async fn read_line(&mut self, total_bytes: &mut usize) -> Result<Vec<u8>, AdapterError> {
        loop {
            if let Some(position) = self.buffer.iter().position(|byte| *byte == b'\n') {
                let mut line: Vec<u8> = self.buffer.drain(..=position).collect();
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                *total_bytes = total_bytes.saturating_add(line.len() + 1);
                if *total_bytes > MAX_REPLY_BYTES {
                    return Err(AdapterError::protocol("FTP reply exceeds the size limit"));
                }
                return Ok(line);
            }
            if self.buffer.len() > MAX_REPLY_BYTES {
                return Err(AdapterError::protocol("FTP reply exceeds the size limit"));
            }
            let mut chunk = [0u8; 1024];
            let read =
                self.stream.read(&mut chunk).await.map_err(|error| {
                    AdapterError::unavailable(format!("FTP read failed: {error}"))
                })?;
            if read == 0 {
                return Err(AdapterError::protocol(
                    "FTP connection closed before a complete reply",
                ));
            }
            self.buffer.extend_from_slice(&chunk[..read]);
        }
    }
}

fn parse_reply_line(line: &[u8]) -> Result<(u16, Option<u8>), AdapterError> {
    if line.len() < 3 || !line[..3].iter().all(u8::is_ascii_digit) {
        return Err(AdapterError::protocol("malformed FTP reply status line"));
    }
    let code = u16::from(line[0] - b'0') * 100
        + u16::from(line[1] - b'0') * 10
        + u16::from(line[2] - b'0');
    if !(100..=599).contains(&code) {
        return Err(AdapterError::protocol("invalid FTP reply status code"));
    }
    if line.len() == 3 {
        return Ok((code, None));
    }
    match line[3] {
        b' ' => Ok((code, Some(b' '))),
        b'-' => Ok((code, Some(b'-'))),
        _ => Err(AdapterError::protocol("malformed FTP reply separator")),
    }
}

fn rejected_response() -> CheckResponse {
    CheckResponse::outcome(CheckOutcome::Failed, "FTP authentication rejected")
}

fn accepted_response() -> CheckResponse {
    CheckResponse::outcome(CheckOutcome::Passed, "FTP authentication accepted")
}

fn rate_limited_response() -> CheckResponse {
    CheckResponse::error(AdapterError::new(
        ErrorCategory::RateLimited,
        "FTP server returned 421 rate-limit/lockout response",
    ))
}

fn classify_unexpected(code: u16, stage: &str) -> CheckResponse {
    let category = match code {
        500..=599 => ErrorCategory::Protocol,
        400..=499 => ErrorCategory::Unavailable,
        _ => ErrorCategory::Protocol,
    };
    CheckResponse::error(AdapterError::new(
        category,
        format!("unexpected FTP {stage} response status {code}"),
    ))
}

/// Built-in FTP password authentication adapter.
#[derive(Debug)]
pub struct FtpAdapter {
    metadata: AdapterMetadata,
}

impl Default for FtpAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl FtpAdapter {
    /// Creates the built-in `ftp` adapter.
    #[must_use]
    pub fn new() -> Self {
        Self {
            metadata: AdapterMetadata {
                id: ophydra_core::ids::AdapterId::new("ftp").expect("static adapter id"),
                name: "FTP password authentication".to_owned(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
                interface_version: SUPPORTED_ADAPTER_INTERFACE_VERSION,
                description: "Checks FTP USER/PASS authentication over plaintext TCP".to_owned(),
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
impl ProtocolAdapter for FtpAdapter {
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
                "ftp adapter requires a runtime credential",
            ));
        };
        let options = match parse_options(&request.options) {
            Ok(options) => options,
            Err(error) => return CheckResponse::error(error),
        };
        let Some(scope) = context.network_scope.as_ref() else {
            return CheckResponse::error(AdapterError::configuration(
                "ftp adapter requires an authorized network scope",
            ));
        };
        if let Err(error) = validate_ftp_argument(credential.username(), "username") {
            return CheckResponse::error(error);
        }
        if let Err(error) = validate_ftp_argument(credential.expose_password(), "password") {
            return CheckResponse::error(error);
        }
        let target = match options.target() {
            Ok(target) => target,
            Err(error) => return CheckResponse::error(error),
        };
        let stream = match connect_tcp(scope, &target, CONNECT_TIMEOUT).await {
            Ok(stream) => stream,
            Err(error) => return CheckResponse::error(error.to_adapter_error()),
        };
        let mut control = FtpControl::new(stream);

        let banner = match control.read_reply().await {
            Ok(reply) => reply,
            Err(error) => return CheckResponse::error(error),
        };
        match banner.code {
            220 => {}
            421 => return rate_limited_response(),
            code => return classify_unexpected(code, "greeting"),
        }

        let username = credential.username();
        if let Err(error) = control.send_command(&format!("USER {username}")).await {
            return CheckResponse::error(error);
        }
        let user_reply = match control.read_reply().await {
            Ok(reply) => reply,
            Err(error) => return CheckResponse::error(error),
        };
        match user_reply.code {
            230 => return accepted_response(),
            331 => {}
            421 => return rate_limited_response(),
            430 | 530 => return rejected_response(),
            332 => {
                return CheckResponse::error(AdapterError::protocol(
                    "FTP server requires an ACCT account step, which is not supported",
                ));
            }
            code => return classify_unexpected(code, "USER"),
        }

        let password = credential.expose_password();
        if let Err(error) = control.send_command(&format!("PASS {password}")).await {
            return CheckResponse::error(error);
        }
        let pass_reply = match control.read_reply().await {
            Ok(reply) => reply,
            Err(error) => return CheckResponse::error(error),
        };
        match pass_reply.code {
            230 => accepted_response(),
            421 => rate_limited_response(),
            430 | 530 => rejected_response(),
            332 => CheckResponse::error(AdapterError::protocol(
                "FTP server requires an ACCT account step, which is not supported",
            )),
            code => classify_unexpected(code, "PASS"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_are_strict_and_reject_zero_port() {
        let valid: FtpOptions =
            serde_json::from_value(serde_json::json!({ "host": "127.0.0.1", "port": 2121 }))
                .expect("valid options parse");
        valid.validate().expect("valid options");

        let zero: FtpOptions =
            serde_json::from_value(serde_json::json!({ "host": "127.0.0.1", "port": 0 }))
                .expect("schema parses");
        assert!(zero.validate().is_err());

        let unknown = serde_json::from_value::<FtpOptions>(serde_json::json!({
            "host": "127.0.0.1", "port": 2121, "tls": true
        }));
        assert!(unknown.is_err());
    }

    #[test]
    fn credential_arguments_reject_control_characters_and_oversize_values() {
        assert!(validate_ftp_argument("labuser", "username").is_ok());
        assert!(validate_ftp_argument("", "username").is_err());
        assert!(validate_ftp_argument("user\r\nQUIT", "username").is_err());
        assert!(validate_ftp_argument(&"x".repeat(MAX_CREDENTIAL_BYTES + 1), "password").is_err());
    }

    #[test]
    fn reply_parser_checks_status_and_separator() {
        assert_eq!(parse_reply_line(b"220 Ready").expect("valid").0, 220);
        assert_eq!(parse_reply_line(b"220").expect("valid").1, None);
        assert_eq!(parse_reply_line(b"220-Hello").expect("valid").1, Some(b'-'));
        assert!(parse_reply_line(b"22").is_err());
        assert!(parse_reply_line(b"999 Bad").is_err());
        assert!(parse_reply_line(b"220xBad").is_err());
        assert!(parse_reply_line(b"abc Bad").is_err());
    }
}
