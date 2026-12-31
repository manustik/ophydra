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

/// Report format for `ophydra export`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReportFormat {
    /// Stable `AuditResult` JSON.
    Json,
    /// One CSV row per finding.
    Csv,
    /// Self-contained HTML report with escaped values and no scripts.
    Html,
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
    after_help = "Exit codes:\n  0  success (or configuration is valid)\n  1  configuration is invalid\n  2  operational or runtime failure\n\n\
Environment:\n  OPHYDRA_DB  Overrides the default SQLite history database path"
)]
pub struct Cli {
    /// Output format for command results.
    #[arg(long, global = true, value_enum, default_value_t = OutputFormat::Human)]
    pub format: OutputFormat,

    /// Log verbosity written to stderr.
    #[arg(long, global = true, value_enum, default_value_t = LogLevel::Warn)]
    pub log_level: LogLevel,

    /// Path to the SQLite history database (defaults to the platform data directory).
    #[arg(long, global = true, value_name = "PATH")]
    pub db: Option<PathBuf>,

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

    /// Validate and execute a configuration through the engine.
    Run {
        /// Path to the TOML configuration file.
        file: PathBuf,
        /// Do not save this run to the history database.
        #[arg(long)]
        no_save: bool,
        /// Confirm explicit authorization to execute a network-mode plan.
        #[arg(long)]
        authorized: bool,
        /// Username for a live authentication check (network mode only).
        #[arg(long, value_name = "USER")]
        user: Option<String>,
        /// File containing the single password for a live check (network mode only).
        #[arg(long, value_name = "PATH")]
        password_file: Option<std::path::PathBuf>,
    },

    /// Execute the built-in deterministic simulation and show its results.
    Demo {
        /// Do not save this run to the history database.
        #[arg(long)]
        no_save: bool,
    },

    /// Inspect stored audit runs.
    History {
        /// History subcommand.
        #[command(subcommand)]
        command: HistoryCommand,
    },

    /// Re-execute the stored configuration snapshot of a previous run.
    Replay {
        /// Identifier of the run to replay.
        run_id: String,
    },

    /// Export a stored run as JSON, CSV or HTML.
    Export {
        /// Identifier of the run to export.
        run_id: String,
        /// Report format.
        #[arg(long, value_enum, default_value_t = ReportFormat::Json)]
        report: ReportFormat,
        /// Output file (defaults to stdout).
        #[arg(long, value_name = "PATH")]
        output: Option<PathBuf>,
    },

    /// Serve the read-only local dashboard, JSON API and Prometheus metrics.
    Serve {
        /// Loopback address and port to listen on (non-loopback binds are rejected).
        #[arg(long, value_name = "ADDR", default_value = "127.0.0.1:7878")]
        bind: std::net::SocketAddr,
    },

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

/// History subcommands.
#[derive(Debug, Subcommand)]
pub enum HistoryCommand {
    /// List recent runs stored in the history database.
    List {
        /// Maximum number of runs to show.
        #[arg(long, default_value_t = 20)]
        limit: u32,
    },
    /// Show one stored run and its result.
    Show {
        /// Identifier of the run to show.
        run_id: String,
    },
}
