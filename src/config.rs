//! Global run-time configuration shared across modules.

use std::io::IsTerminal;

#[derive(Debug, Clone)]
pub struct Config {
    pub color: bool,
    pub json: bool,
    pub html_out: Option<String>,
    pub json_out: Option<String>,
}

impl Config {
    pub fn from_cli(
        no_color: bool,
        json: bool,
        html_out: Option<String>,
        json_out: Option<String>,
    ) -> Self {
        Config {
            color: !no_color && std::io::stdout().is_terminal(),
            json,
            html_out,
            json_out,
        }
    }
}
