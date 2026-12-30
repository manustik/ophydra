//! Process exit codes used by the `ophydra` binary.

/// Command succeeded (or configuration is valid).
pub const SUCCESS: u8 = 0;
/// Configuration validation found issues.
pub const INVALID_CONFIG: u8 = 1;
/// Operational or runtime failure (including CLI usage errors reported by clap).
pub const FAILURE: u8 = 2;
