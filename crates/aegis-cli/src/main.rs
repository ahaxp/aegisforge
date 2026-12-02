//! `aegis` — the AegisForge command line interface.
//!
//! Exit codes: `0` success, `1` unexpected error, `2` invalid configuration or
//! manifest, `3` out-of-scope target, `4` tool run failed or timed out.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod app;
mod cli;
mod commands;
mod error;
mod report;
mod style;
mod tui;

use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    let cli = cli::Cli::parse();
    match commands::dispatch(cli) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("{} {error}", style::deny());
            ExitCode::from(1)
        }
    }
}
