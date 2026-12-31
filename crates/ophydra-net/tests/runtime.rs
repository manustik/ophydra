//! Loopback-only tests for the network runtime.

use std::time::Duration;

use ophydra_core::scope::{
    HostPattern, NetworkGrant, NetworkScope, NetworkTarget, NetworkTransport, PortRange,
};
use ophydra_net::{NetworkRuntimeError, connect_tcp, resolve_and_authorize};
use tokio::net::TcpListener;

fn scope_for(host: &str, port: u16, transport: NetworkTransport) -> NetworkScope {
    let grant = NetworkGrant::new(
        HostPattern::parse(host).expect("valid host pattern"),
        vec![PortRange::parse(&port.to_string()).expect("valid port")],
        vec![transport],
    )
    .expect("valid grant");
    NetworkScope::new(vec![grant], 0).expect("valid scope")
}

#[tokio::test]
async fn resolves_and_authorizes_loopback_ip() {
    let target = NetworkTarget::new("127.0.0.1", 8080, NetworkTransport::Tcp).expect("target");
    let scope = scope_for("127.0.0.1", 8080, NetworkTransport::Tcp);
    let addresses = resolve_and_authorize(&scope, &target)
        .await
        .expect("authorized");
    assert_eq!(addresses.len(), 1);
    assert_eq!(addresses[0].ip().to_string(), "127.0.0.1");
    assert_eq!(addresses[0].port(), 8080);

    let wrong_port = NetworkTarget::new("127.0.0.1", 8081, NetworkTransport::Tcp).expect("target");
    assert!(matches!(
        resolve_and_authorize(&scope, &wrong_port).await,
        Err(NetworkRuntimeError::ScopeDenied(_))
    ));

    let wrong_transport =
        NetworkTarget::new("127.0.0.1", 8080, NetworkTransport::Tls).expect("target");
    assert!(matches!(
        resolve_and_authorize(&scope, &wrong_transport).await,
        Err(NetworkRuntimeError::ScopeDenied(_))
    ));

    let wrong_host = NetworkTarget::new("127.0.0.2", 8080, NetworkTransport::Tcp).expect("target");
    assert!(matches!(
        resolve_and_authorize(&scope, &wrong_host).await,
        Err(NetworkRuntimeError::ScopeDenied(_))
    ));
}

#[tokio::test]
async fn connects_to_authorized_loopback_listener() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("binds loopback listener");
    let port = listener.local_addr().expect("local addr").port();
    let accept = tokio::spawn(async move { listener.accept().await });

    let target = NetworkTarget::new("127.0.0.1", port, NetworkTransport::Tcp).expect("target");
    let scope = scope_for("127.0.0.1", port, NetworkTransport::Tcp);
    let stream = connect_tcp(&scope, &target, Duration::from_secs(2))
        .await
        .expect("connects");
    assert!(stream.peer_addr().is_ok());
    let accepted = accept.await.expect("accept task completes");
    assert!(accepted.is_ok());
}

#[tokio::test]
async fn rejects_denied_and_unsupported_transports_before_connecting() {
    let target = NetworkTarget::new("127.0.0.1", 9, NetworkTransport::Tcp).expect("target");
    let scope = scope_for("127.0.0.1", 10, NetworkTransport::Tcp);
    assert!(matches!(
        connect_tcp(&scope, &target, Duration::from_millis(50)).await,
        Err(NetworkRuntimeError::ScopeDenied(_))
    ));

    let udp = NetworkTarget::new("127.0.0.1", 9, NetworkTransport::Udp).expect("target");
    let udp_scope = scope_for("127.0.0.1", 9, NetworkTransport::Udp);
    assert!(matches!(
        connect_tcp(&udp_scope, &udp, Duration::from_millis(50)).await,
        Err(NetworkRuntimeError::UnsupportedTransport(
            NetworkTransport::Udp
        ))
    ));
}

#[tokio::test]
async fn runtime_errors_map_to_sanitized_adapter_errors() {
    let error = NetworkRuntimeError::Timeout {
        host: "example.test".to_owned(),
        port: 443,
    };
    let adapter_error = error.to_adapter_error();
    assert_eq!(
        adapter_error.category(),
        ophydra_core::errors::ErrorCategory::Timeout
    );

    let scope_error = NetworkRuntimeError::ScopeDenied(
        scope_for("127.0.0.1", 1, NetworkTransport::Tcp)
            .authorize("127.0.0.1", 2, NetworkTransport::Tcp)
            .expect_err("denied"),
    );
    assert_eq!(
        scope_error.to_adapter_error().category(),
        ophydra_core::errors::ErrorCategory::PolicyDenied
    );
}
