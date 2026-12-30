//! `ophydra version` implementation.

use std::process::ExitCode;

use serde::Serialize;

use crate::cli::OutputFormat;
use crate::exit;

const NAME: &str = "ophydra";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const COMMIT: &str = env!("OPHYDRA_GIT_COMMIT");
const TARGET: &str = env!("OPHYDRA_BUILD_TARGET");
const PROFILE: &str = env!("OPHYDRA_BUILD_PROFILE");

#[derive(Debug, Serialize)]
struct BuildInfo<'a> {
    name: &'a str,
    version: &'a str,
    commit: &'a str,
    target: &'a str,
    profile: &'a str,
}

/// Prints version and build information.
pub fn run(format: OutputFormat) -> ExitCode {
    let info = BuildInfo {
        name: NAME,
        version: VERSION,
        commit: COMMIT,
        target: TARGET,
        profile: PROFILE,
    };
    match format {
        OutputFormat::Human => {
            println!("{} {}", info.name, info.version);
            println!("commit: {}", info.commit);
            println!("target: {}", info.target);
            println!("profile: {}", info.profile);
            ExitCode::SUCCESS
        }
        OutputFormat::Json => match serde_json::to_string_pretty(&info) {
            Ok(json) => {
                println!("{json}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("error: failed to serialize build information: {error}");
                ExitCode::from(exit::FAILURE)
            }
        },
    }
}
