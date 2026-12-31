//! Bounded asynchronous execution engine for Ophydra.
//!
//! The engine validates plans against the core scope policy and adapter
//! configuration, schedules at most `max_concurrency` attempts, enforces
//! per-attempt and total deadlines, supports cooperative cancellation through
//! [`RunControl`] and assembles deterministic [`AuditResult`] values.
//!
//! [`AuditResult`]: ophydra_core::models::AuditResult

mod control;
mod credentials;
mod engine;
mod error;
mod lifecycle;
mod registry;
mod scheduler;

pub use control::RunControl;
pub use credentials::{DiscoveredCredential, RunOutcome};
pub use engine::Engine;
pub use error::{EngineError, RegistryError};
pub use registry::AdapterRegistry;
