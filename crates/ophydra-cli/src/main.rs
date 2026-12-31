//! `ophydra` command-line entry point.
#![allow(clippy::print_stdout, clippy::print_stderr)]

mod bootstrap;
mod cli;
mod commands;
mod config_io;
mod credentials;
mod db;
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
    let format = cli.format;
    let db = cli.db.as_deref();

    let outcome = match cli.command {
        Command::Version => Ok(commands::version::run(format)),
        Command::Config {
            command: ConfigCommand::Validate { file },
        } => commands::config_validate::run(&file, format),
        Command::Run {
            file,
            no_save,
            authorized,
            user,
            user_file,
            password_file,
            password_stdin,
            pair_file,
            pair_format,
            deduplicate,
            continue_after_found,
            show_credentials,
        } => {
            let options = commands::run::RunOptions {
                format,
                no_save,
                authorized,
                user,
                user_file,
                password_file,
                password_stdin,
                pair_file,
                pair_format,
                deduplicate,
                continue_after_found,
                show_credentials,
            };
            commands::run::run(&file, db, &options).await
        }
        Command::Demo { no_save } => commands::demo::run(format, no_save, db).await,
        Command::History { command } => commands::history::run(&command, format, db),
        Command::Replay { run_id } => commands::replay::run(&run_id, format, db).await,
        Command::Export {
            run_id,
            report,
            output,
        } => commands::export::run(&run_id, report, output.as_deref(), db),
        Command::Serve { bind } => commands::serve::run(bind, db).await,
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
