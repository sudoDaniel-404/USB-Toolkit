//! Top-level dispatcher: turns parsed CLI args into a module call, then
//! renders the resulting `Report` (table / JSON / HTML) consistently.

use std::process::ExitCode;

use crate::cli::{Cli, Module};
use crate::config::Config;
use crate::error::ToolResult;
use crate::output::{Report, Severity};

pub fn run(cli: Cli) -> ExitCode {
    let cfg = Config::from_cli(
        cli.no_color,
        cli.json,
        cli.html_out.clone(),
        cli.json_out.clone(),
    );

    let result: ToolResult<Report> = match cli.module {
        Module::Password(cmd) => crate::password::handle(cmd),
        Module::Forensics(cmd) => crate::forensics::handle(cmd),
        Module::System(cmd) => crate::system::handle(cmd),
        Module::Network(cmd) => crate::network::handle(cmd),
        Module::Recon(cmd) => crate::recon::handle(cmd),
        Module::Web(cmd) => crate::web::handle(cmd),
    };

    match result {
        Ok(report) => {
            emit(&report, &cfg);
            match report.highest_severity() {
                Some(s) if s >= Severity::High => ExitCode::from(2),
                _ => ExitCode::SUCCESS,
            }
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn emit(report: &Report, cfg: &Config) {
    if cfg.json {
        match serde_json::to_string_pretty(report) {
            Ok(s) => println!("{s}"),
            Err(e) => eprintln!("error: failed to serialize report: {e}"),
        }
    } else {
        report.print_table(cfg.color);
    }

    if let Some(path) = &cfg.json_out {
        match serde_json::to_string_pretty(report) {
            Ok(s) => {
                if let Err(e) = std::fs::write(path, s) {
                    eprintln!("error: failed to write JSON to {path}: {e}");
                }
            }
            Err(e) => eprintln!("error: failed to serialize report: {e}"),
        }
    }

    if let Some(path) = &cfg.html_out {
        let html = crate::reports::html::render(report);
        if let Err(e) = std::fs::write(path, html) {
            eprintln!("error: failed to write HTML to {path}: {e}");
        }
    }
}
