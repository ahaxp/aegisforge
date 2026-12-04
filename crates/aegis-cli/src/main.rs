//! `aegis` — the AegisForge command line interface.
//!
//! Exit codes: `0` success, `1` unexpected error, `2` invalid configuration or
//! manifest, `3` out-of-scope target, `4` tool run failed or timed out, `130`
//! interrupted with Ctrl+C.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod app;
mod cli;
mod commands;
mod error;
mod style;
mod tui;

use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    // Forward Ctrl+C into the engine: the runner kills the child and records
    // the run as `interrupted`, so a workflow can be resumed afterwards.
    if let Err(error) = ctrlc::set_handler(|| aegis_core::interrupt::global().request()) {
        eprintln!(
            "{} could not install the Ctrl+C handler: {error}",
            style::warn()
        );
    }
    let cli = cli::Cli::parse();
    match commands::dispatch(cli) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("{} {error}", style::deny());
            ExitCode::from(1)
        }
    }
}
