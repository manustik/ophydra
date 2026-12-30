//! Static adapter registry.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use ophydra_core::ids::AdapterId;
use ophydra_core::models::AdapterMetadata;
use ophydra_core::traits::ProtocolAdapter;

use crate::error::RegistryError;

/// Registry of statically linked protocol adapters, keyed by adapter id.
#[derive(Clone, Default)]
pub struct AdapterRegistry {
    adapters: HashMap<AdapterId, Arc<dyn ProtocolAdapter>>,
}

impl fmt::Debug for AdapterRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdapterRegistry")
            .field("adapters", &self.ids())
            .finish()
    }
}

impl AdapterRegistry {
    /// Creates an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an adapter under its metadata id.
    pub fn register(&mut self, adapter: Arc<dyn ProtocolAdapter>) -> Result<(), RegistryError> {
        let id = adapter.metadata().id.clone();
        if self.adapters.contains_key(&id) {
            return Err(RegistryError::Duplicate(id));
        }
        self.adapters.insert(id, adapter);
        Ok(())
    }

    /// Looks up an adapter by id.
    #[must_use]
    pub fn get(&self, id: &AdapterId) -> Option<Arc<dyn ProtocolAdapter>> {
        self.adapters.get(id).cloned()
    }

    /// Returns `true` when an adapter with this id is registered.
    #[must_use]
    pub fn contains(&self, id: &AdapterId) -> bool {
        self.adapters.contains_key(id)
    }

    /// Number of registered adapters.
    #[must_use]
    pub fn len(&self) -> usize {
        self.adapters.len()
    }

    /// Returns `true` when no adapter is registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.adapters.is_empty()
    }

    /// Registered adapter identifiers in deterministic order.
    #[must_use]
    pub fn ids(&self) -> Vec<AdapterId> {
        let mut ids: Vec<AdapterId> = self.adapters.keys().cloned().collect();
        ids.sort();
        ids
    }

    /// Metadata of all registered adapters in deterministic order.
    #[must_use]
    pub fn metadata(&self) -> Vec<AdapterMetadata> {
        self.ids()
            .into_iter()
            .filter_map(|id| {
                self.adapters
                    .get(&id)
                    .map(|adapter| adapter.metadata().clone())
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use ophydra_core::errors::AdapterError;
    use ophydra_core::models::{
        AdapterCapabilities, AdapterOptions, AuthMechanism, CheckMode, Determinism,
        ExecutionContext, RiskProfile, SUPPORTED_ADAPTER_INTERFACE_VERSION, TransportKind,
    };
    use ophydra_core::traits::{CheckRequest, CheckResponse};

    #[derive(Debug)]
    struct DummyAdapter {
        metadata: AdapterMetadata,
    }

    impl DummyAdapter {
        fn new(id: &str) -> Self {
            Self {
                metadata: AdapterMetadata {
                    id: AdapterId::new(id).expect("valid test id"),
                    name: "Dummy".to_owned(),
                    version: "0.0.0".to_owned(),
                    interface_version: SUPPORTED_ADAPTER_INTERFACE_VERSION,
                    description: "test adapter".to_owned(),
                    capabilities: AdapterCapabilities {
                        simulated: true,
                        network_access: false,
                        transport: TransportKind::InProcess,
                        authentication: vec![AuthMechanism::Synthetic],
                        config_schema_version: 1,
                        determinism: Determinism::Deterministic,
                        risk: RiskProfile::default(),
                        check_modes: vec![CheckMode::SyntheticHandshake],
                    },
                },
            }
        }
    }

    #[async_trait]
    impl ProtocolAdapter for DummyAdapter {
        fn metadata(&self) -> &AdapterMetadata {
            &self.metadata
        }

        fn validate_config(&self, _options: &AdapterOptions) -> Result<(), AdapterError> {
            Ok(())
        }

        async fn check(
            &self,
            _context: &ExecutionContext,
            _request: CheckRequest,
        ) -> CheckResponse {
            CheckResponse::outcome(ophydra_core::models::CheckOutcome::NotApplicable, "dummy")
        }
    }

    #[test]
    fn registers_and_looks_up_adapters() {
        let mut registry = AdapterRegistry::new();
        assert!(registry.is_empty());
        registry
            .register(Arc::new(DummyAdapter::new("one")))
            .expect("registers");
        let id = AdapterId::new("one").expect("valid id");
        assert!(registry.contains(&id));
        assert_eq!(registry.len(), 1);
        assert!(registry.get(&id).is_some());
        assert!(
            registry
                .get(&AdapterId::new("two").expect("valid"))
                .is_none()
        );
    }

    #[test]
    fn rejects_duplicate_identifiers() {
        let mut registry = AdapterRegistry::new();
        registry
            .register(Arc::new(DummyAdapter::new("one")))
            .expect("registers");
        let error = registry
            .register(Arc::new(DummyAdapter::new("one")))
            .expect_err("duplicate");
        assert_eq!(
            error,
            RegistryError::Duplicate(AdapterId::new("one").expect("valid"))
        );
    }

    #[test]
    fn ids_and_metadata_are_sorted() {
        let mut registry = AdapterRegistry::new();
        for id in ["zeta", "alpha", "mid"] {
            registry
                .register(Arc::new(DummyAdapter::new(id)))
                .expect("registers");
        }
        let names: Vec<String> = registry
            .ids()
            .into_iter()
            .map(|id| id.as_str().to_owned())
            .collect();
        assert_eq!(names, ["alpha", "mid", "zeta"]);
        assert_eq!(registry.metadata().len(), 3);
    }
}
