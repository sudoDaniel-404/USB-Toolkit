//! Local routing table summary, read from `/proc/net/route` (Linux kernel
//! text interface - no raw sockets, no external network traffic).

use std::fs;

use crate::error::ToolResult;
use crate::output::{Finding, Report, Severity};

fn hex_to_ipv4(hex: &str) -> Option<String> {
    if hex.len() != 8 {
        return None;
    }
    let bytes: Vec<u8> = (0..4)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0))
        .collect();
    // /proc/net/route stores these little-endian too.
    Some(format!(
        "{}.{}.{}.{}",
        bytes[3], bytes[2], bytes[1], bytes[0]
    ))
}

pub fn list() -> ToolResult<Report> {
    let mut report = Report::new("network::routes", "localhost");
    let content = match fs::read_to_string("/proc/net/route") {
        Ok(c) => c,
        Err(e) => {
            report.push(Finding::new(
                Severity::Medium,
                "Unavailable",
                format!("could not read /proc/net/route: {e} (this check is Linux-specific)"),
            ));
            return Ok(report);
        }
    };

    let mut count = 0;
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 {
            continue;
        }
        let iface = fields[0];
        let dest = hex_to_ipv4(fields[1]).unwrap_or_else(|| fields[1].to_string());
        let gateway = hex_to_ipv4(fields[2]).unwrap_or_else(|| fields[2].to_string());
        let mask = hex_to_ipv4(fields[7]).unwrap_or_else(|| fields[7].to_string());
        count += 1;

        let dest_display = if dest == "0.0.0.0" {
            "default".to_string()
        } else {
            format!("{dest}/{mask}")
        };
        report.push(Finding::new(
            Severity::Info,
            format!("{iface}: {dest_display}"),
            format!("via {gateway}"),
        ));
    }

    if count == 0 {
        report.push(Finding::new(Severity::Info, "No routes found", ""));
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_little_endian_hex_ip() {
        assert_eq!(hex_to_ipv4("0100007F"), Some("127.0.0.1".to_string()));
    }

    #[test]
    fn live_route_listing_does_not_error() {
        assert!(list().is_ok());
    }
}
