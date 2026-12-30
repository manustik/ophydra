//! Deterministic, in-process simulated authentication laboratory.
//!
//! The crate provides [`SimulatedAuthAdapter`], an implementation of
//! [`ophydra_core::traits::ProtocolAdapter`] that never touches the network
//! and scripts deterministic outcomes for seven scenarios (see [`Scenario`]).

pub mod fixtures;
pub mod scenarios;
pub mod simulator;

pub use scenarios::{Scenario, UnknownScenario};
pub use simulator::{
    ADAPTER_ID, ADAPTER_NAME, ADAPTER_VERSION, MAX_LATENCY_MS, SimulatedAuthAdapter,
    SimulatorOptions,
};
