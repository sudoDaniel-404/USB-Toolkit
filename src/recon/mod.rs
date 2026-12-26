pub mod dns;
pub mod headers;
pub mod ip;
pub mod tls;
pub mod whois;

use crate::cli::ReconCmd;
use crate::error::ToolResult;
use crate::output::Report;

pub fn handle(cmd: ReconCmd) -> ToolResult<Report> {
    match cmd {
        ReconCmd::Ip { target } => ip::inspect(&target, None, 3000),
        ReconCmd::Dns {
            domain,
            record_type,
            server,
            timeout_ms,
        } => {
            let rt = dns::RecordType::parse(&record_type)?;
            dns::query(&domain, rt, server.as_deref(), timeout_ms)
        }
        ReconCmd::Whois { domain, timeout_ms } => whois::lookup(&domain, timeout_ms),
        ReconCmd::Headers { url, timeout_ms } => headers::fetch(&url, timeout_ms),
        ReconCmd::Tls {
            host,
            port,
            timeout_ms,
        } => tls::inspect(&host, port, timeout_ms),
    }
}
