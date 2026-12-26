pub mod firewall;
pub mod listeners;
pub mod permissions;
pub mod processes;

use crate::cli::SystemCmd;
use crate::error::ToolResult;
use crate::output::Report;

pub fn handle(cmd: SystemCmd) -> ToolResult<Report> {
    match cmd {
        SystemCmd::Processes { filter } => processes::list(filter.as_deref()),
        SystemCmd::Permissions { path, recursive } => permissions::audit(&path, recursive),
        SystemCmd::Listeners => listeners::list(),
        SystemCmd::Firewall => firewall::summarize(),
    }
}
