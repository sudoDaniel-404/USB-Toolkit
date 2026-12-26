//! Multithreaded TCP connect-scan port scanner.
//!
//! Plain TCP-connect scanning only (completes the full three-way handshake),
//! no SYN/stealth scanning, which needs raw sockets and elevated
//! privileges and crosses into attack-tool territory this project
//! deliberately stays out of. This is the same technique `nc -z` uses.

use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use crate::error::{ToolError, ToolResult};
use crate::output::{Finding, Report, Severity};

pub fn parse_ports(spec: &str) -> ToolResult<Vec<u16>> {
    let mut ports = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((a, b)) = part.split_once('-') {
            let start: u16 = a
                .trim()
                .parse()
                .map_err(|_| ToolError::InvalidInput(format!("bad port range '{part}'")))?;
            let end: u16 = b
                .trim()
                .parse()
                .map_err(|_| ToolError::InvalidInput(format!("bad port range '{part}'")))?;
            if start > end {
                return Err(ToolError::InvalidInput(format!(
                    "range start > end in '{part}'"
                )));
            }
            ports.extend(start..=end);
        } else {
            let p: u16 = part
                .parse()
                .map_err(|_| ToolError::InvalidInput(format!("bad port '{part}'")))?;
            ports.push(p);
        }
    }
    ports.sort_unstable();
    ports.dedup();
    if ports.is_empty() {
        return Err(ToolError::InvalidInput("no ports specified".into()));
    }
    Ok(ports)
}

fn well_known_service(port: u16) -> Option<&'static str> {
    match port {
        21 => Some("FTP"),
        22 => Some("SSH"),
        23 => Some("Telnet"),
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
        _ => None,
    }
}

pub fn scan(host: &str, port_spec: &str, timeout_ms: u64, threads: usize) -> ToolResult<Report> {
    let ports = parse_ports(port_spec)?;
    let ip: IpAddr = match host.parse() {
        Ok(ip) => ip,
        Err(_) => {
            let addrs: Vec<SocketAddr> = format!("{host}:0")
                .to_socket_addrs()
                .map_err(|e| ToolError::Network(format!("could not resolve {host}: {e}")))?
                .collect();
            addrs
                .first()
                .map(|a| a.ip())
                .ok_or_else(|| ToolError::Network(format!("no addresses resolved for {host}")))?
        }
    };

    let mut report = Report::new("network::port", format!("{host} ({ip})"));
    let next_idx = AtomicUsize::new(0);
    let threads = threads.max(1).min(ports.len().max(1));
    let (tx, rx) = mpsc::channel::<(u16, bool)>();

    std::thread::scope(|scope| {
        for _ in 0..threads {
            let ports = &ports;
            let next_idx = &next_idx;
            let tx = tx.clone();
            scope.spawn(move || loop {
                let i = next_idx.fetch_add(1, Ordering::Relaxed);
                if i >= ports.len() {
                    break;
                }
                let port = ports[i];
                let addr = SocketAddr::new(ip, port);
                let open =
                    TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms)).is_ok();
                let _ = tx.send((port, open));
            });
        }
        drop(tx);

        let mut open_ports: Vec<u16> = Vec::new();
        for (port, open) in rx {
            if open {
                open_ports.push(port);
            }
        }
        open_ports.sort_unstable();

        for port in &open_ports {
            let service = well_known_service(*port)
                .map(|s| format!(" ({s})"))
                .unwrap_or_default();
            let severity = match port {
                23 => Severity::High, // telnet - unencrypted remote admin
                21 | 445 | 3389 => Severity::Medium,
                _ => Severity::Info,
            };
            report.push(Finding::new(
                severity,
                format!("Port {port} open{service}"),
                "",
            ));
        }
        report.push(Finding::new(
            Severity::Info,
            "Summary",
            format!("{} open out of {} scanned", open_ports.len(), ports.len()),
        ));
    });

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn parses_mixed_list_and_ranges() {
        let ports = parse_ports("22,80,443,8000-8002").unwrap();
        assert_eq!(ports, vec![22, 80, 443, 8000, 8001, 8002]);
    }

    #[test]
    fn rejects_backwards_range() {
        assert!(parse_ports("100-10").is_err());
    }

    #[test]
    fn finds_an_actually_open_local_port_among_closed_ones() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let open_port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for _ in 0..4 {
                let _ = listener.accept();
            }
        });

        // Two definitely-closed ports (bound then dropped) plus the real one.
        let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed1 = l2.local_addr().unwrap().port();
        drop(l2);
        let l3 = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed2 = l3.local_addr().unwrap().port();
        drop(l3);

        let spec = format!("{open_port},{closed1},{closed2}");
        let report = scan("127.0.0.1", &spec, 300, 4).unwrap();
        assert!(report
            .findings
            .iter()
            .any(|f| f.title.starts_with(&format!("Port {open_port} open"))));
        assert!(!report
            .findings
            .iter()
            .any(|f| f.title.starts_with(&format!("Port {closed1} open"))));
    }
}
