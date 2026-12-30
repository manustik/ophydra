//! Static wiring of built-in protocol adapters.

use std::sync::Arc;

use anyhow::Context;
use ophydra_engine::AdapterRegistry;
use ophydra_lab::SimulatedAuthAdapter;

/// Builds the registry with the adapters linked into this binary.
///
/// Milestone 1 registers only the deterministic simulator. Live protocol
/// adapters must not be added without a separate security review.
pub fn build_registry() -> anyhow::Result<AdapterRegistry> {
    let mut registry = AdapterRegistry::new();
    registry
        .register(Arc::new(SimulatedAuthAdapter::new()))
        .context("failed to register built-in adapters")?;
    Ok(registry)
}
