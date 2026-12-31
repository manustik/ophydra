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

/// Delimiter format for `run --pair-file`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PairFormat {
    /// `username:password` split at the first colon.
    Colon,
    /// Comma-separated two-field CSV with optional double-quote escaping.
    Csv,
    /// Tab-separated two-field TSV with optional double-quote escaping.
    Tsv,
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
/// Simulation is the default; live HTTP/SSH checks require explicit network
/// mode, authorization, scope and user-supplied runtime credentials.
#[derive(Debug, Parser)]
#[command(
    name = "ophydra",
    version,
    about = "Authorized authentication security auditing framework (simulation by default)",
    long_about = "Ophydra is an open-source framework for authorized network authentication \
security auditing.\n\nOphydra runs simulation by default and never performs network access \
unless live mode is explicitly enabled. Opt-in live HTTP/SSH/FTP checks require mode = \"network\", \
confirmed authorization, a non-empty network scope, --authorized and user-supplied runtime \
credentials. FTP is plaintext and intended only for authorized legacy targets or the local \
synthetic lab. Credential lists are never bundled or downloaded, and passwords are only accepted \
via files or stdin, never argv.",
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
        /// Single username for a live authentication check (network mode only).
        #[arg(long, value_name = "USER")]
        user: Option<String>,
        /// Local username file for a live check (one username per line; network mode only).
        #[arg(long, value_name = "PATH")]
        user_file: Option<std::path::PathBuf>,
        /// Local password file for live checks (one password per line; network mode only).
        #[arg(long, value_name = "PATH")]
        password_file: Option<std::path::PathBuf>,
        /// Read a single password for --user from stdin instead of a file (network mode only).
        #[arg(long)]
        password_stdin: bool,
        /// Local `username:password`/CSV/TSV pair file for live checks (network mode only).
        #[arg(long, value_name = "PATH")]
        pair_file: Option<std::path::PathBuf>,
        /// Pair-file delimiter/format (network mode only).
        #[arg(long, value_enum, default_value_t = PairFormat::Colon)]
        pair_format: PairFormat,
        /// Deduplicate credential inputs with a bounded memory cache (network mode only).
        #[arg(long)]
        deduplicate: bool,
        /// Keep trying a target after a credential is accepted (network mode only).
        #[arg(long)]
        continue_after_found: bool,
        /// Explicitly print accepted credentials to stdout for this run (ephemeral; never saved).
        #[arg(long)]
        show_credentials: bool,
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
