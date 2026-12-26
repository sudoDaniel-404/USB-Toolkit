//! IP address classification and reverse-DNS (PTR) lookup.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::{ToolError, ToolResult};
use crate::output::{Finding, Report, Severity};

use super::dns::{self, RecordType};

fn classify_v4(ip: Ipv4Addr) -> Vec<&'static str> {
    let mut tags = Vec::new();
    if ip.is_loopback() {
        tags.push("loopback");
    }
    if ip.is_private() {
        tags.push("private (RFC 1918)");
    }
    if ip.is_link_local() {
        tags.push("link-local");
    }
    if ip.is_multicast() {
        tags.push("multicast");
    }
    if ip.is_broadcast() {
        tags.push("broadcast");
    }
    if ip.is_documentation() {
        tags.push("documentation (TEST-NET, RFC 5737)");
    }
    if tags.is_empty() {
        tags.push("public/routable");
    }
    tags
}

fn classify_v6(ip: Ipv6Addr) -> Vec<&'static str> {
    let mut tags = Vec::new();
    if ip.is_loopback() {
        tags.push("loopback");
    }
    if ip.is_multicast() {
        tags.push("multicast");
    }
    if (ip.segments()[0] & 0xfe00) == 0xfc00 {
        tags.push("unique local (ULA, fc00::/7)");
    }
    if (ip.segments()[0] & 0xffc0) == 0xfe80 {
        tags.push("link-local");
    }
    if tags.is_empty() {
        tags.push("public/routable (best-effort - IPv6 special-range coverage here is partial)");
    }
    tags
}

fn reverse_lookup_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut nibbles = Vec::with_capacity(32);
            for byte in v6.octets().iter().rev() {
                nibbles.push(format!("{:x}", byte & 0xF));
                nibbles.push(format!("{:x}", byte >> 4));
            }
            format!("{}.ip6.arpa", nibbles.join("."))
        }
    }
}

pub fn inspect(target: &str, server: Option<&str>, timeout_ms: u64) -> ToolResult<Report> {
    let ip: IpAddr = target.parse().map_err(|_| {
        ToolError::InvalidInput(format!("'{target}' is not a valid IPv4/IPv6 address"))
    })?;
    let mut report = Report::new("recon::ip", target);

    report.push(Finding::new(
        Severity::Info,
        "Version",
        if ip.is_ipv4() { "IPv4" } else { "IPv6" },
    ));

    let tags = match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    };
    let is_private_ish = tags.iter().any(|t| {
        t.starts_with("private")
            || t.starts_with("loopback")
            || t.starts_with("link-local")
            || t.starts_with("unique local")
    });
    report.push(Finding::new(
        Severity::Info,
        "Classification",
        tags.join(", "),
    ));
    if is_private_ish {
        report.push(Finding::new(Severity::Low, "Not internet-routable", "This address belongs to a private/special-use range and will not resolve or route on the public internet."));
    }

    let ptr_name = reverse_lookup_name(ip);
    match dns::query(&ptr_name, RecordType::Ptr, server, timeout_ms) {
        Ok(ptr_report) => {
            for f in ptr_report.findings {
                if f.title == "Ptr record" {
                    report.push(Finding::new(Severity::Info, "Reverse DNS (PTR)", f.detail));
                }
            }
        }
        Err(e) => {
            report.push(Finding::new(
                Severity::Low,
                "Reverse DNS lookup failed",
                e.to_string(),
            ));
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_private_v4() {
        let tags = classify_v4("192.168.1.1".parse().unwrap());
        assert!(tags.contains(&"private (RFC 1918)"));
    }

    #[test]
    fn classifies_loopback_v4() {
        let tags = classify_v4("127.0.0.1".parse().unwrap());
        assert!(tags.contains(&"loopback"));
    }

    #[test]
    fn builds_correct_reverse_name_for_v4() {
        let name = reverse_lookup_name("1.2.3.4".parse().unwrap());
        assert_eq!(name, "4.3.2.1.in-addr.arpa");
    }

    #[test]
    fn rejects_garbage_input() {
        assert!(inspect("not-an-ip", None, 1000).is_err());
    }
}
