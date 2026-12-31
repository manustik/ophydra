//! TLS connector using `rustls` with verification always enabled (ADR 0011).

use std::fs::File;
use std::io::BufReader;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ophydra_core::scope::{NetworkScope, NetworkTarget, NetworkTransport};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::{NetworkRuntimeError, connect_tcp};

fn root_store(ca_file: Option<&Path>) -> Result<RootCertStore, NetworkRuntimeError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = ca_file {
        let file = File::open(path).map_err(|error| NetworkRuntimeError::InvalidCaFile {
            detail: format!("cannot open CA file: {error}"),
        })?;
        let mut reader = BufReader::new(file);
        let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| NetworkRuntimeError::InvalidCaFile {
                detail: format!("cannot parse CA file: {error}"),
            })?;
        if certs.is_empty() {
            return Err(NetworkRuntimeError::InvalidCaFile {
                detail: "CA file contains no PEM certificates".to_owned(),
            });
        }
        for cert in certs {
            roots
                .add(cert)
                .map_err(|error| NetworkRuntimeError::InvalidCaFile {
                    detail: format!("invalid CA certificate: {error}"),
                })?;
        }
    }
    Ok(roots)
}

#[allow(deprecated)] // ring provider is selected for portability; PQ suites are not required here.
fn client_config(ca_file: Option<&Path>) -> Result<Arc<ClientConfig>, NetworkRuntimeError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| NetworkRuntimeError::InvalidCaFile {
            detail: format!("invalid TLS protocol configuration: {error}"),
        })?
        .with_root_certificates(root_store(ca_file)?)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

fn server_name(target: &NetworkTarget) -> Result<ServerName<'static>, NetworkRuntimeError> {
    if let Ok(ip) = target.host().parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(target.host().to_owned()).map_err(|error| NetworkRuntimeError::Tls {
        host: target.host().to_owned(),
        port: target.port(),
        detail: format!("invalid server name: {error}"),
    })
}

/// Opens a verified TLS stream to an authorized target within an overall
/// timeout.
///
/// Verification is always enabled: system roots are loaded from
/// `webpki-roots`, plus optional certificates from `ca_file` (intended for
/// private/laboratory CAs). There is no insecure verifier or "accept any
/// certificate" option.
pub async fn connect_tls(
    scope: &NetworkScope,
    target: &NetworkTarget,
    timeout: Duration,
    ca_file: Option<&Path>,
) -> Result<TlsStream<TcpStream>, NetworkRuntimeError> {
    if target.transport() != NetworkTransport::Tls {
        return Err(NetworkRuntimeError::InvalidTransport {
            expected: NetworkTransport::Tls,
            actual: target.transport(),
        });
    }
    let connector = TlsConnector::from(client_config(ca_file)?);
    let name = server_name(target)?;
    let started = tokio::time::Instant::now();
    let stream = connect_tcp(scope, target, timeout).await?;
    let remaining = timeout.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return Err(NetworkRuntimeError::Timeout {
            host: target.host().to_owned(),
            port: target.port(),
        });
    }
    tokio::time::timeout(remaining, connector.connect(name, stream))
        .await
        .map_err(|_| NetworkRuntimeError::Timeout {
            host: target.host().to_owned(),
            port: target.port(),
        })?
        .map_err(|error| NetworkRuntimeError::Tls {
            host: target.host().to_owned(),
            port: target.port(),
            detail: error.to_string(),
        })
}
