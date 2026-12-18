use std::process::ExitCode;

use clap::Parser;
use integration_hash::app::{self, EXIT_ERROR};
use integration_hash::cli::Cli;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match app::run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("integration-hash: error: {err:#}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}
