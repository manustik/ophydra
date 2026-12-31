//! Static wiring of built-in protocol adapters.

use std::sync::Arc;

use anyhow::Context;
use ophydra_engine::AdapterRegistry;
use ophydra_lab::SimulatedAuthAdapter;

/// Builds the registry with the adapters linked into this binary.
///
/// Current release binaries register only the deterministic simulator. Live
/// built-in adapters from `ophydra-net` will be registered in Phase 6D after
/// their per-adapter review (ADR 0010).
pub fn build_registry() -> anyhow::Result<AdapterRegistry> {
    let mut registry = AdapterRegistry::new();
    registry
        .register(Arc::new(SimulatedAuthAdapter::new()))
        .context("failed to register built-in adapters")?;
    Ok(registry)
}
