//! Built-in HTTP Basic and form authentication adapter (Phase 6D).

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
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{connect_tcp, connect_tls};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpOptions {
    host: String,
    port: u16,
    #[serde(default)]
    tls: bool,
    #[serde(default)]
    ca_file: Option<std::path::PathBuf>,
    mode: HttpMode,
    #[serde(default = "default_path")]
    path: String,
    #[serde(default = "default_username_field")]
    username_field: String,
    #[serde(default = "default_password_field")]
    password_field: String,
    #[serde(default)]
    failure_text: Option<String>,
    #[serde(default)]
    success_text: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum HttpMode {
    Basic,
    FormGet,
    FormPost,
}

fn default_path() -> String {
    "/".to_owned()
}

fn default_username_field() -> String {
    "username".to_owned()
}

fn default_password_field() -> String {
    "password".to_owned()
}

impl HttpOptions {
    fn validate(&self) -> Result<(), AdapterError> {
        if self.port == 0 {
            return Err(AdapterError::configuration("port must be 1..=65535"));
        }
        NetworkTarget::new(
            self.host.as_str(),
            self.port,
            if self.tls {
                NetworkTransport::Tls
            } else {
                NetworkTransport::Tcp
            },
        )
        .map_err(|error| AdapterError::configuration(error.to_string()))?;
        if self.path.len() > 2048
            || !self.path.starts_with('/')
            || self.path.chars().any(char::is_control)
        {
            return Err(AdapterError::configuration(
                "path must start with `/`, be at most 2048 characters and contain no control characters",
            ));
        }
        if self.ca_file.is_some() && !self.tls {
            return Err(AdapterError::configuration("ca_file requires tls = true"));
        }
        if !matches!(self.mode, HttpMode::Basic) {
            validate_form_field(&self.username_field, "username_field")?;
            validate_form_field(&self.password_field, "password_field")?;
            if self.failure_text.is_none() && self.success_text.is_none() {
                return Err(AdapterError::configuration(
                    "form modes require failure_text and/or success_text",
                ));
            }
            for (name, value) in [
                ("failure_text", self.failure_text.as_deref()),
                ("success_text", self.success_text.as_deref()),
            ] {
                if let Some(text) = value
                    && (text.is_empty() || text.chars().count() > 1024)
                {
                    return Err(AdapterError::configuration(format!(
                        "{name} must be non-empty and at most 1024 characters"
                    )));
                }
            }
        }
        Ok(())
    }

    fn transport(&self) -> NetworkTransport {
        if self.tls {
            NetworkTransport::Tls
        } else {
            NetworkTransport::Tcp
        }
    }

    fn target(&self) -> Result<NetworkTarget, AdapterError> {
        NetworkTarget::new(self.host.as_str(), self.port, self.transport())
            .map_err(|error| AdapterError::configuration(error.to_string()))
    }
}

fn validate_form_field(value: &str, name: &str) -> Result<(), AdapterError> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Err(AdapterError::configuration(format!(
            "{name} must be 1..=64 ASCII alphanumeric/underscore/dash/dot characters"
        )));
    }
    Ok(())
}

fn parse_options(options: &AdapterOptions) -> Result<HttpOptions, AdapterError> {
    let parsed: HttpOptions = options
        .to_typed()
        .map_err(|error| AdapterError::configuration(format!("invalid http options: {error}")))?;
    parsed.validate()?;
    Ok(parsed)
}

/// Built-in HTTP Basic/form authentication adapter.
#[derive(Debug)]
pub struct HttpAdapter {
    metadata: AdapterMetadata,
}

impl Default for HttpAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpAdapter {
    /// Creates the built-in `http` adapter.
    #[must_use]
    pub fn new() -> Self {
        Self {
            metadata: AdapterMetadata {
                id: ophydra_core::ids::AdapterId::new("http").expect("static adapter id"),
                name: "HTTP Basic/Form authentication".to_owned(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
                interface_version: SUPPORTED_ADAPTER_INTERFACE_VERSION,
                description: "Checks HTTP Basic and form credentials over HTTP/HTTPS".to_owned(),
                capabilities: AdapterCapabilities {
                    simulated: false,
                    network_access: true,
                    transport: TransportKind::Other,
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
impl ProtocolAdapter for HttpAdapter {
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
                "http adapter requires a runtime credential",
            ));
        };
        let options = match parse_options(&request.options) {
            Ok(options) => options,
            Err(error) => return CheckResponse::error(error),
        };
        let Some(scope) = context.network_scope.as_ref() else {
            return CheckResponse::error(AdapterError::configuration(
                "http adapter requires an authorized network scope",
            ));
        };
        let target = match options.target() {
            Ok(target) => target,
            Err(error) => return CheckResponse::error(error),
        };
        let request_bytes = match build_request(
            &options,
            target.host(),
            target.port(),
            credential.username(),
            credential.expose_password(),
        ) {
            Ok(bytes) => bytes,
            Err(error) => return CheckResponse::error(error),
        };

        let exchange_result = if options.tls {
            match connect_tls(scope, &target, CONNECT_TIMEOUT, options.ca_file.as_deref()).await {
                Ok(stream) => exchange(stream, &request_bytes).await,
                Err(error) => Err(error.to_adapter_error()),
            }
        } else {
            match connect_tcp(scope, &target, CONNECT_TIMEOUT).await {
                Ok(stream) => exchange(stream, &request_bytes).await,
                Err(error) => Err(error.to_adapter_error()),
            }
        };
        let response = match exchange_result {
            Ok(response) => response,
            Err(error) => return CheckResponse::error(error),
        };
        classify_response(options.mode, &options, &response)
    }
}

fn build_request(
    options: &HttpOptions,
    host: &str,
    port: u16,
    username: &str,
    password: &str,
) -> Result<Vec<u8>, AdapterError> {
    let mut path = options.path.clone();
    let mut method = "GET";
    let mut body = String::new();
    let mut extra_headers = String::new();
    match options.mode {
        HttpMode::Basic => {
            let token = base64_encode(format!("{username}:{password}").as_bytes());
            extra_headers.push_str(&format!("Authorization: Basic {token}\r\n"));
        }
        HttpMode::FormGet => {
            let query = format!(
                "{}={}&{}={}",
                percent_encode(&options.username_field),
                percent_encode(username),
                percent_encode(&options.password_field),
                percent_encode(password)
            );
            path.push(if path.contains('?') { '&' } else { '?' });
            path.push_str(&query);
        }
        HttpMode::FormPost => {
            method = "POST";
            body = format!(
                "{}={}&{}={}",
                percent_encode(&options.username_field),
                percent_encode(username),
                percent_encode(&options.password_field),
                percent_encode(password)
            );
            extra_headers.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
            extra_headers.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
    }
    let host_header = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: ophydra/{}\r\nAccept: */*\r\nConnection: close\r\n{extra_headers}\r\n",
        env!("CARGO_PKG_VERSION")
    );
    request.push_str(&body);
    Ok(request.into_bytes())
}

fn percent_encode(raw: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else if byte == b' ' {
            encoded.push('+');
        } else {
            encoded.push('%');
            encoded.push(char::from(HEX[usize::from(byte >> 4)]));
            encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    encoded
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).map_or(0, |b| u32::from(*b));
        let b2 = chunk.get(2).map_or(0, |b| u32::from(*b));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        output.push(char::from(TABLE[((triple >> 18) & 0x3f) as usize]));
        output.push(char::from(TABLE[((triple >> 12) & 0x3f) as usize]));
        if chunk.len() > 1 {
            output.push(char::from(TABLE[((triple >> 6) & 0x3f) as usize]));
        } else {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(char::from(TABLE[(triple & 0x3f) as usize]));
        } else {
            output.push('=');
        }
    }
    output
}

struct HttpResponse {
    status: u16,
    body: String,
}

async fn exchange<S>(mut stream: S, request: &[u8]) -> Result<HttpResponse, AdapterError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream
        .write_all(request)
        .await
        .map_err(|error| AdapterError::unavailable(format!("HTTP write failed: {error}")))?;
    stream
        .flush()
        .await
        .map_err(|error| AdapterError::unavailable(format!("HTTP flush failed: {error}")))?;

    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(position) = find_bytes(&buffer, b"\r\n\r\n") {
            break position;
        }
        if buffer.len() >= MAX_HEADER_BYTES {
            return Err(AdapterError::protocol("HTTP response headers too large"));
        }
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|error| AdapterError::unavailable(format!("HTTP read failed: {error}")))?;
        if read == 0 {
            return Err(AdapterError::protocol(
                "HTTP connection closed before response headers",
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    let header_text = std::str::from_utf8(&buffer[..header_end])
        .map_err(|_| AdapterError::protocol("HTTP response headers are not valid UTF-8"))?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| AdapterError::protocol("missing HTTP status line"))?;
    let mut status_parts = status_line.split_whitespace();
    let version = status_parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(AdapterError::protocol("unsupported HTTP version"));
    }
    let status = status_parts
        .next()
        .and_then(|raw| raw.parse::<u16>().ok())
        .filter(|code| (100..=599).contains(code))
        .ok_or_else(|| AdapterError::protocol("invalid HTTP status code"))?;

    let mut content_length = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "content-length" {
            let parsed = value
                .parse::<usize>()
                .map_err(|_| AdapterError::protocol("invalid Content-Length header"))?;
            if parsed > MAX_BODY_BYTES {
                return Err(AdapterError::protocol("HTTP response body too large"));
            }
            content_length = Some(parsed);
        } else if name == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked") {
            chunked = true;
        }
    }

    let mut body = buffer.split_off(header_end + 4);
    if body.len() > MAX_BODY_BYTES {
        return Err(AdapterError::protocol("HTTP response body too large"));
    }
    let body =
        if chunked {
            read_chunked_body(&mut stream, body).await?
        } else if let Some(length) = content_length {
            while body.len() < length {
                let read = stream.read(&mut chunk).await.map_err(|error| {
                    AdapterError::unavailable(format!("HTTP read failed: {error}"))
                })?;
                if read == 0 {
                    return Err(AdapterError::protocol(
                        "HTTP connection closed before Content-Length bytes were read",
                    ));
                }
                body.extend_from_slice(&chunk[..read]);
                if body.len() > MAX_BODY_BYTES {
                    return Err(AdapterError::protocol("HTTP response body too large"));
                }
            }
            body.truncate(length);
            body
        } else {
            loop {
                let read = stream.read(&mut chunk).await.map_err(|error| {
                    AdapterError::unavailable(format!("HTTP read failed: {error}"))
                })?;
                if read == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..read]);
                if body.len() > MAX_BODY_BYTES {
                    return Err(AdapterError::protocol("HTTP response body too large"));
                }
            }
            body
        };
    let body = String::from_utf8_lossy(&body).into_owned();
    Ok(HttpResponse { status, body })
}

async fn read_chunked_body<S>(stream: &mut S, mut buffer: Vec<u8>) -> Result<Vec<u8>, AdapterError>
where
    S: AsyncRead + Unpin,
{
    let mut body = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let line_end = loop {
            if let Some(position) = find_bytes(&buffer, b"\r\n") {
                break position;
            }
            if buffer.len() > 1024 {
                return Err(AdapterError::protocol("HTTP chunk header too large"));
            }
            let read = stream
                .read(&mut chunk)
                .await
                .map_err(|error| AdapterError::unavailable(format!("HTTP read failed: {error}")))?;
            if read == 0 {
                return Err(AdapterError::protocol(
                    "HTTP connection closed inside chunked body",
                ));
            }
            buffer.extend_from_slice(&chunk[..read]);
        };
        let line = std::str::from_utf8(&buffer[..line_end])
            .map_err(|_| AdapterError::protocol("invalid HTTP chunk size"))?;
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| AdapterError::protocol("invalid HTTP chunk size"))?;
        buffer.drain(..line_end + 2);
        if size == 0 {
            return Ok(body);
        }
        if body.len().saturating_add(size) > MAX_BODY_BYTES {
            return Err(AdapterError::protocol("HTTP response body too large"));
        }
        while buffer.len() < size + 2 {
            let read = stream
                .read(&mut chunk)
                .await
                .map_err(|error| AdapterError::unavailable(format!("HTTP read failed: {error}")))?;
            if read == 0 {
                return Err(AdapterError::protocol(
                    "HTTP connection closed inside chunked body",
                ));
            }
            buffer.extend_from_slice(&chunk[..read]);
        }
        if &buffer[size..size + 2] != b"\r\n" {
            return Err(AdapterError::protocol("malformed HTTP chunk terminator"));
        }
        body.extend_from_slice(&buffer[..size]);
        buffer.drain(..size + 2);
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn classify_response(
    mode: HttpMode,
    options: &HttpOptions,
    response: &HttpResponse,
) -> CheckResponse {
    if matches!(response.status, 423 | 429) {
        return CheckResponse::error(AdapterError::rate_limited(format!(
            "HTTP status {} indicates rate limiting or lockout",
            response.status
        )));
    }
    if (500..=599).contains(&response.status) {
        return CheckResponse::error(AdapterError::unavailable(format!(
            "HTTP server returned status {}",
            response.status
        )));
    }
    match mode {
        HttpMode::Basic => {
            if (200..=399).contains(&response.status) {
                CheckResponse::outcome(
                    CheckOutcome::Passed,
                    format!(
                        "HTTP Basic authentication accepted (status {})",
                        response.status
                    ),
                )
            } else if matches!(response.status, 401 | 403) {
                CheckResponse::outcome(
                    CheckOutcome::Failed,
                    format!(
                        "HTTP Basic authentication rejected (status {})",
                        response.status
                    ),
                )
            } else {
                CheckResponse::error(AdapterError::new(
                    ErrorCategory::Protocol,
                    format!("unexpected HTTP status {} for Basic auth", response.status),
                ))
            }
        }
        HttpMode::FormGet | HttpMode::FormPost => {
            let failure_match = options
                .failure_text
                .as_deref()
                .map(|text| response.body.contains(text))
                .unwrap_or(false);
            let success_match = options
                .success_text
                .as_deref()
                .map(|text| response.body.contains(text))
                .unwrap_or(false);
            if failure_match && success_match {
                return CheckResponse::error(AdapterError::protocol(
                    "HTTP form response matched both failure and success markers",
                ));
            }
            if success_match {
                return CheckResponse::outcome(
                    CheckOutcome::Passed,
                    format!(
                        "HTTP form authentication accepted (status {})",
                        response.status
                    ),
                );
            }
            if failure_match {
                return CheckResponse::outcome(
                    CheckOutcome::Failed,
                    format!(
                        "HTTP form authentication rejected (status {})",
                        response.status
                    ),
                );
            }
            if matches!(response.status, 401 | 403) {
                return CheckResponse::outcome(
                    CheckOutcome::Failed,
                    format!(
                        "HTTP form authentication rejected (status {})",
                        response.status
                    ),
                );
            }
            if options.failure_text.is_some() && options.success_text.is_none() {
                return CheckResponse::outcome(
                    CheckOutcome::Passed,
                    format!(
                        "HTTP form authentication accepted: failure marker absent (status {})",
                        response.status
                    ),
                );
            }
            if options.success_text.is_some() && options.failure_text.is_none() {
                return CheckResponse::outcome(
                    CheckOutcome::Failed,
                    format!(
                        "HTTP form authentication rejected: success marker absent (status {})",
                        response.status
                    ),
                );
            }
            CheckResponse::error(AdapterError::protocol(
                "HTTP form response matched neither failure nor success marker",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_encoding_and_base64_match_known_vectors() {
        assert_eq!(percent_encode("lab user+1&x=y"), "lab+user%2B1%26x%3Dy");
        assert_eq!(base64_encode(b"labuser:labpass"), "bGFidXNlcjpsYWJwYXNz");
        assert_eq!(base64_encode(b"a"), "YQ==");
        assert_eq!(base64_encode(b"ab"), "YWI=");
        assert_eq!(base64_encode(b"abc"), "YWJj");
    }

    #[test]
    fn options_validation_rejects_bad_shapes() {
        let valid: HttpOptions = serde_json::from_value(serde_json::json!({
            "host": "127.0.0.1",
            "port": 8080,
            "mode": "basic",
            "path": "/basic"
        }))
        .expect("valid options");
        valid.validate().expect("validates");

        let bad_path: HttpOptions = serde_json::from_value(serde_json::json!({
            "host": "127.0.0.1",
            "port": 8080,
            "mode": "basic",
            "path": "no-slash"
        }))
        .expect("schema parses");
        assert!(bad_path.validate().is_err());

        let form_without_marker: HttpOptions = serde_json::from_value(serde_json::json!({
            "host": "127.0.0.1",
            "port": 8080,
            "mode": "form_post",
            "path": "/login"
        }))
        .expect("schema parses");
        assert!(form_without_marker.validate().is_err());

        let ca_without_tls: HttpOptions = serde_json::from_value(serde_json::json!({
            "host": "127.0.0.1",
            "port": 8080,
            "mode": "basic",
            "ca_file": "ca.pem"
        }))
        .expect("schema parses");
        assert!(ca_without_tls.validate().is_err());
    }
}
