//! `ophydra` command-line entry point.
#![allow(clippy::print_stdout, clippy::print_stderr)]

mod bootstrap;
mod cli;
mod commands;
mod config_io;
mod exit;
mod logging;
mod output;
mod runner;

use std::process::ExitCode;

use clap::Parser;

use crate::cli::{Cli, Command, ConfigCommand};

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    logging::init(cli.log_level);

    let outcome = match cli.command {
        Command::Version => Ok(commands::version::run(cli.format)),
        Command::Config {
            command: ConfigCommand::Validate { file },
        } => commands::config_validate::run(&file, cli.format),
        Command::Run { file } => commands::run::run(&file, cli.format).await,
        Command::Demo => commands::demo::run(cli.format).await,
        Command::Completions { shell } => Ok(commands::generate::completions(shell)),
        Command::Man => commands::generate::man(),
    };

    match outcome {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::from(exit::FAILURE)
        }
    }
}
