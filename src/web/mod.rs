pub mod cookies;
pub mod cors;
pub mod headers;
pub mod tls;

use crate::cli::WebCmd;
use crate::error::ToolResult;
use crate::output::Report;

pub fn handle(cmd: WebCmd) -> ToolResult<Report> {
    match cmd {
        WebCmd::Cookies { url } => cookies::audit(&url),
        WebCmd::Cors { url, origin } => cors::probe(&url, &origin),
        WebCmd::Headers { url } => headers::audit(&url),
        WebCmd::Tls { host, port } => tls::inspect(&host, port),
    }
}
