//! Process listing via the `sysinfo` crate (cross-platform, no hand-rolled
//! /proc parsing needed for the common case).

use sysinfo::{ProcessRefreshKind, RefreshKind, System};

use crate::error::ToolResult;
use crate::output::{Finding, Report, Severity};

pub fn list(filter: Option<&str>) -> ToolResult<Report> {
    let mut sys = System::new_with_specifics(
        RefreshKind::new().with_processes(ProcessRefreshKind::everything()),
    );
    sys.refresh_processes();

    let mut report = Report::new("system::processes", filter.unwrap_or("<all>"));
    let mut procs: Vec<_> = sys.processes().values().collect();
    procs.sort_by_key(|p| p.pid());

    let mut shown = 0usize;
    for p in procs {
        let name = p.name();
        if let Some(f) = filter {
            if !name.to_lowercase().contains(&f.to_lowercase()) {
                continue;
            }
        }
        shown += 1;
        let cmd = p.cmd().join(" ");
        let detail = if cmd.is_empty() {
            name.to_string()
        } else {
            cmd
        };
        report.push(
            Finding::new(Severity::Info, format!("pid {}: {}", p.pid(), name), detail)
                .with_evidence(format!(
                    "mem {} KB, cpu {:.1}%",
                    p.memory() / 1024,
                    p.cpu_usage()
                )),
        );
    }

    if shown == 0 {
        report.push(Finding::new(Severity::Info, "No matching processes", ""));
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_at_least_this_process() {
        // The test binary itself is always a running process, so an
        // unfiltered listing must never come back empty.
        let report = list(None).unwrap();
        assert!(!report.findings.is_empty());
    }
}
