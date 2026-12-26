//! Local network interface listing.
//!
//! Implemented by reading `/proc/net/dev` (interface names) combined with a
//! `getifaddrs(3)`-style call via the standard library is not available in
//! std, so we shell out to nothing and instead parse `/sys/class/net` for
//! names and `ip -o addr` only if present; failing that, we fall back to a
//! minimal libc `getifaddrs` binding-free approach: read `/proc/net/fib_trie`
//! is overkill, so for portability and simplicity we use the `if` list from
//! `/sys/class/net` and shell out to `ip addr show <iface>`-free command
//! `cat /proc/net/dev` for names, with addresses best-effort via `hostname -I`.
//! If none of this is available, each interface is still listed by name.

use std::fs;
use std::process::Command;

use crate::error::ToolResult;
use crate::output::{Finding, Report, Severity};

fn list_interface_names() -> Vec<String> {
    match fs::read_dir("/sys/class/net") {
        Ok(entries) => entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn operstate(name: &str) -> Option<String> {
    fs::read_to_string(format!("/sys/class/net/{name}/operstate"))
        .ok()
        .map(|s| s.trim().to_string())
}

fn is_loopback(name: &str) -> bool {
    fs::read_to_string(format!("/sys/class/net/{name}/flags"))
        .ok()
        .and_then(|s| u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
        .map(|flags| flags & 0x8 != 0) // IFF_LOOPBACK
        .unwrap_or(name == "lo")
}

/// Best-effort address lookup via `ip -o -4 addr show <name>`. Falls back to
/// an empty vec (just the interface name/state is still reported) if `ip`
/// isn't installed - this is a local CLI call, not a network request.
fn addresses_for(name: &str) -> Vec<String> {
    let out = Command::new("ip")
        .args(["-o", "-4", "addr", "show", name])
        .output();
    let Ok(out) = out else { return Vec::new() };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            parts
                .iter()
                .position(|p| *p == "inet")
                .map(|i| parts[i + 1].to_string())
        })
        .collect()
}

pub fn list() -> ToolResult<Report> {
    let mut names = list_interface_names();
    names.sort();
    let mut report = Report::new("network::interfaces", "localhost");

    if names.is_empty() {
        report.push(Finding::new(
            Severity::Medium,
            "No interfaces found",
            "/sys/class/net was unreadable or empty - this check is Linux-specific.",
        ));
        return Ok(report);
    }

    for name in &names {
        let state = operstate(name).unwrap_or_else(|| "unknown".into());
        let loopback = is_loopback(name);
        let addrs = addresses_for(name);
        let addr_str = if addrs.is_empty() {
            "no IPv4 address found".to_string()
        } else {
            addrs.join(", ")
        };

        let severity = Severity::Info;
        report.push(
            Finding::new(
                severity,
                format!("{name}{}", if loopback { " (loopback)" } else { "" }),
                format!("state: {state}"),
            )
            .with_evidence(addr_str),
        );
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn always_finds_loopback_on_linux() {
        let report = list().unwrap();
        assert!(report.findings.iter().any(|f| f.title.starts_with("lo")));
    }
}
