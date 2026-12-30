//! Deterministic scenarios simulated by the laboratory adapter.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Outcome scripted for a simulated target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scenario {
    /// The synthetic authentication is accepted.
    Accepted,
    /// The synthetic authentication is rejected.
    Rejected,
    /// The simulated service is unavailable.
    Unavailable,
    /// The simulated service never answers; the engine timeout must fire.
    Timeout,
    /// The simulated service returns a malformed protocol response.
    ProtocolError,
    /// The simulated service returns contradictory responses.
    InconsistentResponse,
    /// The simulated target configuration is rejected by the service.
    InvalidConfig,
}

impl Scenario {
    /// Every scenario, in documentation order.
    pub const ALL: [Self; 7] = [
        Self::Accepted,
        Self::Rejected,
        Self::Unavailable,
        Self::Timeout,
        Self::ProtocolError,
        Self::InconsistentResponse,
        Self::InvalidConfig,
    ];

    /// Stable snake_case name used in configuration and JSON output.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Unavailable => "unavailable",
            Self::Timeout => "timeout",
            Self::ProtocolError => "protocol_error",
            Self::InconsistentResponse => "inconsistent_response",
            Self::InvalidConfig => "invalid_config",
        }
    }
}

impl fmt::Display for Scenario {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Error returned when parsing an unknown scenario name.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown scenario `{0}`")]
pub struct UnknownScenario(pub String);

impl FromStr for Scenario {
    type Err = UnknownScenario;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|scenario| scenario.name() == raw)
            .ok_or_else(|| UnknownScenario(raw.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scenarios_round_trip_through_json() {
        for scenario in Scenario::ALL {
            let json = serde_json::to_string(&scenario).expect("serializes");
            assert_eq!(json, format!("\"{}\"", scenario.name()));
            let parsed: Scenario = serde_json::from_str(&json).expect("deserializes");
            assert_eq!(parsed, scenario);
            assert_eq!(
                scenario.name().parse::<Scenario>().expect("parses"),
                scenario
            );
        }
    }

    #[test]
    fn unknown_scenario_is_rejected() {
        assert!("live_fire".parse::<Scenario>().is_err());
    }
}
