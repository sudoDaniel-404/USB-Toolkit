mod app;
mod cli;
mod config;
mod error;
mod netutil;
mod output;

mod forensics;
mod network;
mod password;
mod recon;
mod reports;
mod system;
mod web;

use clap::Parser;
use std::process::ExitCode;

fn main() -> ExitCode {
    let cli = cli::Cli::parse();
    app::run(cli)
}
