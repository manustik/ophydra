//! Network runtime and built-in live adapters for Ophydra (Phase 6C/6D/7).
//!
//! This crate isolates outbound network code from `ophydra-core`, the engine
//! and the simulator (ADR 0010/0011/0014). It provides scope-checked DNS
//! resolution, cancel-safe TCP/TLS connectors and the built-in HTTP, SSH and
//! FTP password authentication adapters. TLS verification is always enabled;
//! the control-only FTP adapter is plaintext and intended for explicitly
//! authorized targets or the local synthetic lab.

mod error;
mod ftp;
mod http;
mod ssh;
mod tls;

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use ophydra_core::scope::{NetworkScope, NetworkTarget, NetworkTransport};
use tokio::net::{TcpStream, lookup_host};

pub use error::NetworkRuntimeError;
pub use ftp::FtpAdapter;
pub use http::HttpAdapter;
pub use ssh::SshAdapter;
pub use tls::connect_tls;

/// Resolves and authorizes a network target.
///
/// The host/port/transport must first match the explicit network scope. IP
/// literals bypass DNS; DNS hostnames are resolved and all resulting addresses
/// are returned with the configured port. The caller must use only the
/// returned addresses for the actual connection.
pub async fn resolve_and_authorize(
    scope: &NetworkScope,
    target: &NetworkTarget,
) -> Result<Vec<SocketAddr>, NetworkRuntimeError> {
    scope.authorize_target(target)?;
    if let Ok(ip) = target.host().parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, target.port())]);
    }
    let resolved = lookup_host((target.host(), target.port()))
        .await
        .map_err(|error| NetworkRuntimeError::Resolution {
            host: target.host().to_owned(),
            port: target.port(),
            detail: error.to_string(),
        })?;
    let addresses: Vec<SocketAddr> = resolved.collect();
    if addresses.is_empty() {
        return Err(NetworkRuntimeError::NoAddresses {
            host: target.host().to_owned(),
            port: target.port(),
        });
    }
    Ok(addresses)
}

/// Opens a TCP stream to an authorized target within an overall timeout.
///
/// Scope authorization and DNS resolution happen inside the timeout, and the
/// future is cancel-safe: dropping it closes any pending connection attempt.
/// For `tls` targets this returns the raw TCP stream for [`connect_tls`] to
/// wrap; `udp` is rejected.
pub async fn connect_tcp(
    scope: &NetworkScope,
    target: &NetworkTarget,
    timeout: Duration,
) -> Result<TcpStream, NetworkRuntimeError> {
    if target.transport() == NetworkTransport::Udp {
        return Err(NetworkRuntimeError::UnsupportedTransport(
            target.transport(),
        ));
    }
    tokio::time::timeout(timeout, async {
        let addresses = resolve_and_authorize(scope, target).await?;
        let mut last_error = None;
        for address in addresses {
            match TcpStream::connect(address).await {
                Ok(stream) => {
                    stream
                        .set_nodelay(true)
                        .map_err(|error| NetworkRuntimeError::Connect {
                            host: target.host().to_owned(),
                            port: target.port(),
                            detail: error.to_string(),
                        })?;
                    return Ok(stream);
                }
                Err(error) => {
                    last_error = Some(error.to_string());
                }
            }
        }
        Err(NetworkRuntimeError::Connect {
            host: target.host().to_owned(),
            port: target.port(),
            detail: last_error.unwrap_or_else(|| "no connection attempt succeeded".to_owned()),
        })
    })
    .await
    .map_err(|_| NetworkRuntimeError::Timeout {
        host: target.host().to_owned(),
        port: target.port(),
    })?
}
