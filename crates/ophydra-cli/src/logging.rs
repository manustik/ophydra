//! Logging initialization (stderr only, so stdout stays machine-readable).

use crate::cli::LogLevel;

/// Initializes tracing on stderr with the requested maximum level.
///
/// Failures to install the subscriber are ignored: logging is diagnostic and
/// must never prevent a command from producing its result.
pub fn init(level: LogLevel) {
    let max_level: tracing::Level = level.into();
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_target(false)
        .with_max_level(max_level)
        .try_init();
}
