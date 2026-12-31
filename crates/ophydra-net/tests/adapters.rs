//! Loopback-only integration tests for the built-in HTTP and SSH adapters,
//! including TLS verification and host-key verification.

use std::sync::Arc;
use std::time::Duration;

use ophydra_core::credentials::Credential;
use ophydra_core::errors::ErrorCategory;
use ophydra_core::ids::{AdapterId, AuditRunId, TargetId};
use ophydra_core::models::{AdapterOptions, CheckOutcome, ExecutionContext, ExecutionMode};
use ophydra_core::scope::{HostPattern, NetworkGrant, NetworkScope, NetworkTransport, PortRange};
use ophydra_core::traits::{CheckRequest, CheckResponse, ProtocolAdapter};
use ophydra_net::{HttpAdapter, SshAdapter};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

fn options(value: Value) -> AdapterOptions {
    let Value::Object(map) = value else {
        panic!("options must be an object");
    };
    AdapterOptions::from_map(map)
}

fn scope(host: &str, port: u16, transport: NetworkTransport) -> NetworkScope {
    let grant = NetworkGrant::new(
        HostPattern::parse(host).expect("valid host"),
        vec![PortRange::parse(&port.to_string()).expect("valid port")],
        vec![transport],
    )
    .expect("valid grant");
    NetworkScope::new(vec![grant], 0).expect("valid scope")
}

fn context(adapter: &str, scope: NetworkScope) -> ExecutionContext {
    ExecutionContext {
        run_id: AuditRunId::generate(),
        adapter: AdapterId::new(adapter).expect("valid adapter id"),
        mode: ExecutionMode::Network,
        network_scope: Some(scope),
    }
}

fn request(target: &str, options: AdapterOptions, credential: Option<Credential>) -> CheckRequest {
    CheckRequest {
        target: TargetId::new(target).expect("valid target id"),
        options,
        credential,
    }
}

fn outcome(response: CheckResponse) -> (CheckOutcome, Option<ErrorCategory>) {
    match response {
        CheckResponse::Outcome(observation) => (observation.outcome, None),
        CheckResponse::Error(error) => (CheckOutcome::Inconclusive, Some(error.category())),
    }
}

async fn serve_one_http<S, F>(mut stream: S, handler: Arc<F>)
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(&str, &[u8]) -> (&'static str, String) + Send + Sync,
{
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break position;
        }
        let Ok(read) = stream.read(&mut chunk).await else {
            return;
        };
        if read == 0 {
            return;
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    let headers = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
    let content_length = headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while buffer.len() < header_end + 4 + content_length {
        let Ok(read) = stream.read(&mut chunk).await else {
            return;
        };
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    let body_start = header_end + 4;
    let body_end = (body_start + content_length).min(buffer.len());
    let body = &buffer[body_start..body_end];
    let (status, response_body) = handler(&headers, body);
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
        response_body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

async fn spawn_http_server<F>(handler: F) -> (u16, tokio::task::JoinHandle<()>)
where
    F: Fn(&str, &[u8]) -> (&'static str, String) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
    let port = listener.local_addr().expect("local addr").port();
    let handler = Arc::new(handler);
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                serve_one_http(stream, handler).await;
            });
        }
    });
    (port, task)
}

fn tls_material() -> (String, CertificateDer<'static>, Vec<u8>) {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("empty CA params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::CrlSign,
    ];
    let ca_key = KeyPair::generate().expect("CA key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("CA cert");
    let issuer = Issuer::new(ca_params, ca_key);

    let mut leaf_params =
        CertificateParams::new(vec!["localhost".to_owned()]).expect("leaf params");
    leaf_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    let leaf_key = KeyPair::generate().expect("leaf key");
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &issuer)
        .expect("leaf cert");
    (
        ca_cert.pem(),
        leaf_cert.der().clone(),
        leaf_key.serialize_der(),
    )
}

#[allow(deprecated)]
fn tls_server_config(cert: CertificateDer<'static>, key: Vec<u8>) -> Arc<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key));
    Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("server config"),
    )
}

async fn spawn_tls_http_server<F>(handler: F) -> (u16, String, tokio::task::JoinHandle<()>)
where
    F: Fn(&str, &[u8]) -> (&'static str, String) + Send + Sync + 'static,
{
    let (ca_pem, cert, key) = tls_material();
    let acceptor = TlsAcceptor::from(tls_server_config(cert, key));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
    let port = listener.local_addr().expect("local addr").port();
    let handler = Arc::new(handler);
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                if let Ok(stream) = acceptor.accept(stream).await {
                    serve_one_http(stream, handler).await;
                }
            });
        }
    });
    (port, ca_pem, task)
}

#[tokio::test]
async fn http_basic_and_form_adapters_classify_responses() {
    let (port, task) = spawn_http_server(|headers, body| {
        if headers.starts_with("GET /basic ") {
            if headers.contains("Authorization: Basic bGFidXNlcjpsYWJwYXNz") {
                ("200 OK", "ok".to_owned())
            } else {
                ("401 Unauthorized", "rejected".to_owned())
            }
        } else if headers.starts_with("POST /login ") {
            if body == b"username=labuser&password=labpass" {
                ("200 OK", "Login succeeded".to_owned())
            } else {
                ("200 OK", "Login failed".to_owned())
            }
        } else if headers.starts_with("GET /login?") {
            if headers.starts_with("GET /login?username=labuser&password=labpass HTTP/1.1") {
                ("200 OK", "Login succeeded".to_owned())
            } else {
                ("200 OK", "Login failed".to_owned())
            }
        } else if headers.starts_with("GET /limited ") {
            ("429 Too Many Requests", "slow down".to_owned())
        } else {
            ("404 Not Found", "no".to_owned())
        }
    })
    .await;
    let adapter = HttpAdapter::new();
    let ctx = context("http", scope("127.0.0.1", port, NetworkTransport::Tcp));

    let basic_options = options(json!({
        "host": "127.0.0.1", "port": port, "mode": "basic", "path": "/basic"
    }));
    let basic = adapter
        .check(
            &ctx,
            request(
                "http-basic",
                basic_options,
                Some(Credential::new("labuser", "labpass")),
            ),
        )
        .await;
    assert_eq!(
        outcome(basic),
        (CheckOutcome::Passed, None),
        "basic accepted"
    );

    let basic_wrong = adapter
        .check(
            &ctx,
            request(
                "http-basic",
                options(json!({
                    "host": "127.0.0.1", "port": port, "mode": "basic", "path": "/basic"
                })),
                Some(Credential::new("labuser", "wrong")),
            ),
        )
        .await;
    assert_eq!(
        outcome(basic_wrong),
        (CheckOutcome::Failed, None),
        "basic rejected"
    );

    let form_post_options = options(json!({
        "host": "127.0.0.1",
        "port": port,
        "mode": "form_post",
        "path": "/login",
        "failure_text": "Login failed"
    }));
    let post_ok = adapter
        .check(
            &ctx,
            request(
                "http-form-post",
                form_post_options.clone(),
                Some(Credential::new("labuser", "labpass")),
            ),
        )
        .await;
    assert_eq!(
        outcome(post_ok),
        (CheckOutcome::Passed, None),
        "form post accepted"
    );
    let post_bad = adapter
        .check(
            &ctx,
            request(
                "http-form-post",
                form_post_options,
                Some(Credential::new("labuser", "wrong")),
            ),
        )
        .await;
    assert_eq!(
        outcome(post_bad),
        (CheckOutcome::Failed, None),
        "form post rejected"
    );

    let form_get_options = options(json!({
        "host": "127.0.0.1",
        "port": port,
        "mode": "form_get",
        "path": "/login",
        "success_text": "Login succeeded"
    }));
    let get_ok = adapter
        .check(
            &ctx,
            request(
                "http-form-get",
                form_get_options.clone(),
                Some(Credential::new("labuser", "labpass")),
            ),
        )
        .await;
    assert_eq!(
        outcome(get_ok),
        (CheckOutcome::Passed, None),
        "form get accepted"
    );
    let get_bad = adapter
        .check(
            &ctx,
            request(
                "http-form-get",
                form_get_options,
                Some(Credential::new("labuser", "wrong")),
            ),
        )
        .await;
    assert_eq!(
        outcome(get_bad),
        (CheckOutcome::Failed, None),
        "form get rejected"
    );

    let limited = adapter
        .check(
            &ctx,
            request(
                "http-limited",
                options(json!({
                    "host": "127.0.0.1", "port": port, "mode": "basic", "path": "/limited"
                })),
                Some(Credential::new("labuser", "labpass")),
            ),
        )
        .await;
    assert_eq!(
        outcome(limited),
        (CheckOutcome::Inconclusive, Some(ErrorCategory::RateLimited))
    );

    let missing_credential = adapter
        .check(
            &ctx,
            request(
                "http-missing-cred",
                options(json!({
                    "host": "127.0.0.1", "port": port, "mode": "basic", "path": "/basic"
                })),
                None,
            ),
        )
        .await;
    assert_eq!(
        outcome(missing_credential),
        (
            CheckOutcome::Inconclusive,
            Some(ErrorCategory::Configuration)
        )
    );

    task.abort();
}

#[tokio::test]
async fn http_adapter_works_over_verified_tls() {
    let (port, ca_pem, task) = spawn_tls_http_server(|headers, _body| {
        if headers.contains("Authorization: Basic bGFidXNlcjpsYWJwYXNz") {
            ("200 OK", "ok".to_owned())
        } else {
            ("401 Unauthorized", "rejected".to_owned())
        }
    })
    .await;
    let dir = tempfile::tempdir().expect("tempdir");
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, ca_pem).expect("writes CA");

    let adapter = HttpAdapter::new();
    let ctx = context("http", scope("localhost", port, NetworkTransport::Tls));
    let response = adapter
        .check(
            &ctx,
            request(
                "https-basic",
                options(json!({
                    "host": "localhost",
                    "port": port,
                    "tls": true,
                    "ca_file": ca_path.to_string_lossy(),
                    "mode": "basic",
                    "path": "/basic"
                })),
                Some(Credential::new("labuser", "labpass")),
            ),
        )
        .await;
    assert_eq!(
        outcome(response),
        (CheckOutcome::Passed, None),
        "verified TLS accepted"
    );

    // Without the lab CA the self-signed chain must fail verification.
    let untrusted = adapter
        .check(
            &ctx,
            request(
                "https-basic-untrusted",
                options(json!({
                    "host": "localhost",
                    "port": port,
                    "tls": true,
                    "mode": "basic",
                    "path": "/basic"
                })),
                Some(Credential::new("labuser", "labpass")),
            ),
        )
        .await;
    assert_eq!(
        outcome(untrusted),
        (CheckOutcome::Inconclusive, Some(ErrorCategory::Protocol)),
        "untrusted TLS certificate must fail closed"
    );

    task.abort();
}

struct PasswordServer;

impl russh::server::Handler for PasswordServer {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<russh::server::Auth, Self::Error> {
        Ok(if user == "labuser" && password == "labpass" {
            russh::server::Auth::Accept
        } else {
            russh::server::Auth::reject()
        })
    }
}

async fn spawn_ssh_server() -> (u16, String, tokio::task::JoinHandle<()>) {
    let key = russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)
        .expect("generate test host key");
    let fingerprint = key
        .public_key()
        .fingerprint(russh::keys::HashAlg::Sha256)
        .to_string();
    let mut config = russh::server::Config::default();
    config.keys = vec![key];
    config.auth_rejection_time = Duration::ZERO;
    config.auth_rejection_time_initial = Some(Duration::ZERO);
    config.inactivity_timeout = Some(Duration::from_secs(10));
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
    let port = listener.local_addr().expect("local addr").port();
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let config = Arc::clone(&config);
            tokio::spawn(async move {
                if let Ok((_handle, session)) =
                    russh::server::start_stream(config, stream, PasswordServer).await
                {
                    let _ = session.await;
                }
            });
        }
    });
    (port, fingerprint, task)
}

#[tokio::test]
async fn ssh_adapter_classifies_authentication_and_host_key_checks() {
    let (port, fingerprint, task) = spawn_ssh_server().await;
    let adapter = SshAdapter::new();
    let ctx = context("ssh", scope("127.0.0.1", port, NetworkTransport::Tcp));
    let ssh_options = options(json!({
        "host": "127.0.0.1",
        "port": port,
        "server_fingerprint": fingerprint.clone()
    }));

    let accepted = adapter
        .check(
            &ctx,
            request(
                "ssh-target",
                ssh_options.clone(),
                Some(Credential::new("labuser", "labpass")),
            ),
        )
        .await;
    assert_eq!(
        outcome(accepted),
        (CheckOutcome::Passed, None),
        "valid SSH password accepted"
    );

    let rejected = adapter
        .check(
            &ctx,
            request(
                "ssh-target",
                ssh_options,
                Some(Credential::new("labuser", "wrong")),
            ),
        )
        .await;
    assert_eq!(
        outcome(rejected),
        (CheckOutcome::Failed, None),
        "invalid SSH password rejected"
    );

    let wrong_key = adapter
        .check(
            &ctx,
            request(
                "ssh-target",
                options(json!({
                    "host": "127.0.0.1",
                    "port": port,
                    "server_fingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                })),
                Some(Credential::new("labuser", "labpass")),
            ),
        )
        .await;
    assert_eq!(
        outcome(wrong_key),
        (CheckOutcome::Inconclusive, Some(ErrorCategory::Protocol)),
        "wrong SSH host key must fail closed"
    );

    let missing_credential = adapter
        .check(
            &ctx,
            request(
                "ssh-target",
                options(json!({
                    "host": "127.0.0.1",
                    "port": port,
                    "server_fingerprint": fingerprint
                })),
                None,
            ),
        )
        .await;
    assert_eq!(
        outcome(missing_credential),
        (
            CheckOutcome::Inconclusive,
            Some(ErrorCategory::Configuration)
        )
    );

    task.abort();
}
