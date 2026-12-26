pub mod interfaces;
pub mod ping;
pub mod port;
pub mod routes;

use crate::cli::NetworkCmd;
use crate::error::ToolResult;
use crate::output::Report;

pub fn handle(cmd: NetworkCmd) -> ToolResult<Report> {
    match cmd {
        NetworkCmd::Ping {
            host,
            count,
            probe_port,
            timeout_ms,
        } => ping::ping(&host, probe_port, count, timeout_ms),
        NetworkCmd::Port {
            host,
            ports,
            timeout_ms,
            threads,
        } => port::scan(&host, &ports, timeout_ms, threads),
        NetworkCmd::Interfaces => interfaces::list(),
        NetworkCmd::Routes => routes::list(),
    }
}
