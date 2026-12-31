//! Static wiring of built-in protocol adapters.

use std::sync::Arc;

use anyhow::Context;
use ophydra_engine::AdapterRegistry;
use ophydra_lab::SimulatedAuthAdapter;
use ophydra_net::{FtpAdapter, HttpAdapter, SshAdapter};

/// Builds the registry with the adapters statically linked into this binary.
///
/// The deterministic simulator is available in laboratory mode; `http`, `ssh`
/// and `ftp` live adapters are only accepted in gated network mode with a
/// runtime credential and explicit network scope (ADR 0010/0014).
pub fn build_registry() -> anyhow::Result<AdapterRegistry> {
    let mut registry = AdapterRegistry::new();
    for adapter in [
        Arc::new(SimulatedAuthAdapter::new()) as Arc<dyn ophydra_core::traits::ProtocolAdapter>,
        Arc::new(HttpAdapter::new()) as Arc<dyn ophydra_core::traits::ProtocolAdapter>,
        Arc::new(SshAdapter::new()) as Arc<dyn ophydra_core::traits::ProtocolAdapter>,
        Arc::new(FtpAdapter::new()) as Arc<dyn ophydra_core::traits::ProtocolAdapter>,
    ] {
        registry
            .register(adapter)
            .context("failed to register built-in adapters")?;
    }
    Ok(registry)
}
