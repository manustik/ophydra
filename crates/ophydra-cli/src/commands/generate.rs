//! `ophydra completions <SHELL>` and `ophydra man` implementations.

use std::io::{self, Write};
use std::process::ExitCode;

use clap::CommandFactory;
use clap_complete::{Shell, generate};
use clap_mangen::Man;

use crate::cli::Cli;

/// Writes a shell completion script for `ophydra` to stdout.
pub fn completions(shell: Shell) -> ExitCode {
    let mut command = Cli::command();
    let mut stdout = io::stdout();
    generate(shell, &mut command, "ophydra", &mut stdout);
    ExitCode::SUCCESS
}

/// Writes a generated roff man page for `ophydra` to stdout.
pub fn man() -> anyhow::Result<ExitCode> {
    let man = Man::new(Cli::command());
    let mut buffer = Vec::new();
    man.render(&mut buffer)?;
    let mut stdout = io::stdout();
    stdout.write_all(&buffer)?;
    Ok(ExitCode::SUCCESS)
}
