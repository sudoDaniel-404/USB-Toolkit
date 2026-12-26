//! Best-effort local firewall rule summary.
//!
//! This is read-only: it shells out to standard rule-listing commands
//! (`nft list ruleset`, `iptables -L -n`, `ufw status`) that only print the
//! current configuration; it never modifies firewall state. Whichever tool
//! is actually installed and usable is used; if none are, this says so
//! plainly instead of fabricating a result.

use std::process::Command;

use crate::error::ToolResult;
use crate::output::{Finding, Report, Severity};

fn try_run(cmd: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(cmd).args(args).output().ok()?;
    if output.status.success() && !output.stdout.is_empty() {
        Some(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        None
    }
}

pub fn summarize() -> ToolResult<Report> {
    let mut report = Report::new("system::firewall", "localhost");

    if let Some(out) = try_run("nft", &["list", "ruleset"]) {
        let rule_lines = out
            .lines()
            .filter(|l| {
                l.trim_start().starts_with("accept")
                    || l.trim_start().starts_with("drop")
                    || l.trim_start().starts_with("reject")
            })
            .count();
        report.push(Finding::new(Severity::Info, "Backend", "nftables"));
        report.push(Finding::new(
            Severity::Info,
            "Rule lines found",
            rule_lines.to_string(),
        ));
        if out.contains("policy drop") || out.contains("policy accept") {
            let default_accept = out.contains("policy accept");
            let sev = if default_accept {
                Severity::Medium
            } else {
                Severity::Info
            };
            report.push(Finding::new(
                sev,
                "Default policy",
                if default_accept {
                    "ACCEPT (permissive)"
                } else {
                    "DROP/REJECT (restrictive)"
                },
            ));
        }
        return Ok(report);
    }

    if let Some(out) = try_run("iptables", &["-L", "-n"]) {
        let chains: Vec<&str> = out.lines().filter(|l| l.starts_with("Chain")).collect();
        report.push(Finding::new(Severity::Info, "Backend", "iptables"));
        for chain_line in &chains {
            report.push(Finding::new(
                Severity::Info,
                "Chain",
                chain_line.to_string(),
            ));
            if chain_line.contains("policy ACCEPT") {
                report.push(Finding::new(
                    Severity::Medium,
                    "Permissive default policy",
                    chain_line.to_string(),
                ));
            }
        }
        let rule_count = out.lines().count().saturating_sub(chains.len() * 2);
        report.push(Finding::new(
            Severity::Info,
            "Approx. rule lines",
            rule_count.to_string(),
        ));
        return Ok(report);
    }

    if let Some(out) = try_run("ufw", &["status", "verbose"]) {
        report.push(Finding::new(Severity::Info, "Backend", "ufw"));
        let active = out.to_lowercase().contains("status: active");
        report.push(Finding::new(
            if active {
                Severity::Info
            } else {
                Severity::Medium
            },
            "Status",
            if active { "active" } else { "inactive" },
        ));
        return Ok(report);
    }

    report.push(Finding::new(
        Severity::Medium,
        "No firewall backend detected",
        "None of nft, iptables, or ufw produced output (not installed, not permitted without elevated privileges, or this platform uses a different mechanism). This does not necessarily mean no firewall is active - it means this check could not confirm one.",
    ));
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_panics_regardless_of_available_tools() {
        // Whatever this sandbox has installed, summarize() must return Ok
        // with a non-empty report rather than erroring or panicking.
        let report = summarize().unwrap();
        assert!(!report.findings.is_empty());
    }
}
