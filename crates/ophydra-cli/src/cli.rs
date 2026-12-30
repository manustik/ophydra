//! Command-line interface definition.

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

/// Output format for command results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    /// Human-readable text.
    Human,
    /// Stable JSON document written to stdout.
    Json,
}

/// Log verbosity written to stderr.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LogLevel {
    /// Only errors.
    Error,
    /// Warnings and errors.
    Warn,
    /// Informational messages.
    Info,
    /// Debug diagnostics, including structured audit events.
    Debug,
    /// Trace diagnostics.
    Trace,
}

impl From<LogLevel> for tracing::Level {
    fn from(level: LogLevel) -> Self {
        match level {
            LogLevel::Error => Self::ERROR,
            LogLevel::Warn => Self::WARN,
            LogLevel::Info => Self::INFO,
            LogLevel::Debug => Self::DEBUG,
            LogLevel::Trace => Self::TRACE,
        }
    }
}

/// Ophydra: authorized network authentication security auditing framework.
///
/// This milestone is simulation-only: every command operates on a
/// deterministic in-process laboratory and never opens network connections.
#[derive(Debug, Parser)]
#[command(
    name = "ophydra",
    version,
    about = "Authorized authentication security auditing framework (simulation-only milestone)",
    long_about = "Ophydra is an open-source framework for authorized network authentication \
security auditing.\n\nThis milestone is simulation-only: Ophydra runs a deterministic, \
in-process laboratory and never performs network access, credential guessing or real-world \
authentication attempts.",
    after_help = "Exit codes:\n  0  success (or configuration is valid)\n  1  configuration is invalid\n  2  operational or runtime failure"
)]
pub struct Cli {
    /// Output format for command results.
    #[arg(long, global = true, value_enum, default_value_t = OutputFormat::Human)]
    pub format: OutputFormat,

    /// Log verbosity written to stderr.
    #[arg(long, global = true, value_enum, default_value_t = LogLevel::Warn)]
    pub log_level: LogLevel,

    /// Command to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Display version and build information.
    Version,

    /// Inspect configuration files without executing anything.
    Config {
        /// Configuration subcommand.
        #[command(subcommand)]
        command: ConfigCommand,
    },

    /// Validate and execute a laboratory configuration through the engine.
    Run {
        /// Path to the TOML configuration file.
        file: PathBuf,
    },

    /// Execute the built-in deterministic simulation and show its results.
    Demo,

    /// Generate shell completions to stdout.
    Completions {
        /// Shell to generate completions for.
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },

    /// Generate a man page (roff) to stdout.
    Man,
}

/// Configuration subcommands.
#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Validate a TOML configuration file without network access or execution.
    Validate {
        /// Path to the TOML configuration file.
        file: PathBuf,
    },
}
