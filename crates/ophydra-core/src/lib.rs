//! Core domain for Ophydra.
//!
//! This crate contains no I/O, no runtime and no protocol implementations. It
//! defines the typed domain model, the explicit execution state machine, the
//! default-deny scope policy, centralized redaction rules, configuration
//! compilation and the [`traits::ProtocolAdapter`] contract that every adapter
//! and the execution engine share.

pub mod config;
pub mod credentials;
pub mod errors;
pub mod events;
pub mod ids;
pub mod models;
pub mod policy;
pub mod redaction;
pub mod scope;
pub mod state;
pub mod traits;
