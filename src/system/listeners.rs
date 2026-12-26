//! Local listening-socket enumeration by reading `/proc/net/{tcp,tcp6,udp,udp6}`.
//!
//! This reads kernel-exposed text files directly - no raw sockets, no
//! `netstat`/`ss` binary dependency, and nothing sent over the network.
//! Linux-only (the one platform guaranteed to be available in this build/
//! test environment); other platforms get an honest "unsupported" error
//! rather than fabricated output.

use std::fs;

use crate::error::{ToolError, ToolResult};
use crate::output::{Finding, Report, Severity};

const TCP_LISTEN_STATE: &str = "0A";

fn hex_to_u16(s: &str) -> Option<u16> {
    u16::from_str_radix(s, 16).ok()
}

/// Parses the funky little-endian hex IPv4 address format `/proc/net/tcp`
/// uses (e.g. "0100007F" -> 127.0.0.1) and the equivalent for the port.
fn parse_ipv4_addr(field: &str) -> Option<(String, u16)> {
    let (ip_hex, port_hex) = field.split_once(':')?;
    if ip_hex.len() != 8 {
        return None;
    }
    let bytes: Vec<u8> = (0..4)
        .map(|i| u8::from_str_radix(&ip_hex[i * 2..i * 2 + 2], 16).unwrap_or(0))
        .collect();
    // Stored little-endian: reverse to get network byte order.
    let ip = format!("{}.{}.{}.{}", bytes[3], bytes[2], bytes[1], bytes[0]);
    let port = hex_to_u16(port_hex)?;
    Some((ip, port))
}

fn well_known_service(port: u16) -> Option<&'static str> {
    match port {
        20 | 21 => Some("FTP"),
        22 => Some("SSH"),
        23 => Some("Telnet (unencrypted - avoid)"),
        25 => Some("SMTP"),
        53 => Some("DNS"),
        80 => Some("HTTP"),
        110 => Some("POP3"),
        143 => Some("IMAP"),
        443 => Some("HTTPS"),
        445 => Some("SMB"),
        3306 => Some("MySQL"),
        3389 => Some("RDP"),
        5432 => Some("PostgreSQL"),
        6379 => Some("Redis"),
        8080 | 8000 => Some("HTTP-alt"),
        _ => None,
    }
}

struct Entry {
    proto: &'static str,
    ip: String,
    port: u16,
}

fn read_proc_net(path: &str, proto: &'static str, tcp: bool) -> Vec<Entry> {
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        let local = fields[1];
        let state = fields[3];
        if tcp && state != TCP_LISTEN_STATE {
            continue;
        }
        if let Some((ip, port)) = parse_ipv4_addr(local) {
            out.push(Entry { proto, ip, port });
        }
    }
    out
}

pub fn list() -> ToolResult<Report> {
    if !std::path::Path::new("/proc/net/tcp").exists() {
        return Err(ToolError::Unsupported(
            "listener enumeration via /proc/net/* is only implemented for Linux".into(),
        ));
    }

    let mut entries = Vec::new();
    entries.extend(read_proc_net("/proc/net/tcp", "TCP", true));
    entries.extend(read_proc_net("/proc/net/tcp6", "TCP6", true));
    entries.extend(read_proc_net("/proc/net/udp", "UDP", false));
    entries.extend(read_proc_net("/proc/net/udp6", "UDP6", false));
    entries.sort_by_key(|e| e.port);
    entries.dedup_by(|a, b| a.port == b.port && a.proto == b.proto && a.ip == b.ip);

    let mut report = Report::new("system::listeners", "localhost");
    for e in &entries {
        let service = well_known_service(e.port)
            .map(|s| format!(" ({s})"))
            .unwrap_or_default();
        let exposed_externally = e.ip != "127.0.0.1" && e.ip != "0.0.0.0" && e.ip != "::1";
        let severity = if e.ip == "0.0.0.0" && matches!(e.port, 23 | 3389 | 445) {
            Severity::High
        } else if e.ip == "0.0.0.0" {
            Severity::Low
        } else {
            Severity::Info
        };
        report.push(
            Finding::new(
                severity,
                format!("{}/{}{}", e.proto, e.port, service),
                format!("bound to {}", e.ip),
            )
            .with_evidence(if e.ip == "0.0.0.0" {
                "listening on all interfaces".to_string()
            } else if exposed_externally {
                "bound to a specific non-loopback address".to_string()
            } else {
                "loopback only".to_string()
            }),
        );
    }
    if entries.is_empty() {
        report.push(Finding::new(
            Severity::Info,
            "No listening sockets found",
            "",
        ));
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_loopback_address_and_port() {
        // 127.0.0.1:80 encoded little-endian + hex port 0050
        let (ip, port) = parse_ipv4_addr("0100007F:0050").unwrap();
        assert_eq!(ip, "127.0.0.1");
        assert_eq!(port, 80);
    }

    #[test]
    fn parses_any_address() {
        let (ip, port) = parse_ipv4_addr("00000000:1F90").unwrap();
        assert_eq!(ip, "0.0.0.0");
        assert_eq!(port, 8080);
    }

    #[test]
    fn live_system_listing_does_not_crash() {
        // This sandbox is Linux, so /proc/net/tcp exists; just assert the
        // call succeeds and produces a well-formed report either way.
        let result = list();
        assert!(result.is_ok());
    }
}
