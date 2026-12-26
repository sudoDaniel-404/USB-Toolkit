//! Host reachability check via TCP connect timing ("tcping" style),
//! deliberately *not* raw ICMP.
//!
//! Raw ICMP sockets require elevated privileges (root, or `CAP_NET_RAW`) on
//! every major OS, which a portable USB-run tool can't assume it has. A
//! TCP-connect probe against a given port needs no special privileges,
//! works through the same firewalls/NAT a real client would hit, and is a
//! well-established alternative reachability signal (this is what tools
//! like `tcping` and `nc -zv` do). The port defaults to 80/443-style probe
//! ports but is configurable, since the target may not run a web service.

use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::error::{ToolError, ToolResult};
use crate::output::{Finding, Report, Severity};

pub fn ping(host: &str, port: u16, count: u32, timeout_ms: u64) -> ToolResult<Report> {
    let mut report = Report::new("network::ping", format!("{host}:{port}"));
    let addr_str = format!("{host}:{port}");
    let mut addrs = addr_str
        .to_socket_addrs()
        .map_err(|e| ToolError::Network(format!("could not resolve {host}: {e}")))?;
    let addr = addrs
        .next()
        .ok_or_else(|| ToolError::Network(format!("no addresses resolved for {host}")))?;

    report.push(Finding::new(
        Severity::Info,
        "Resolved address",
        addr.to_string(),
    ));

    let mut successes = 0u32;
    let mut times_ms: Vec<f64> = Vec::new();

    for i in 1..=count {
        let start = Instant::now();
        match TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms)) {
            Ok(_) => {
                let elapsed = start.elapsed().as_secs_f64() * 1000.0;
                times_ms.push(elapsed);
                successes += 1;
                report.push(
                    Finding::new(Severity::Info, format!("Probe {i}/{count}"), "connected")
                        .with_evidence(format!("{elapsed:.1} ms")),
                );
            }
            Err(e) => {
                report.push(Finding::new(
                    Severity::Low,
                    format!("Probe {i}/{count}"),
                    format!("failed: {e}"),
                ));
            }
        }
    }

    let loss_pct = 100.0 * (count - successes) as f64 / count as f64;
    let sev = if successes == 0 {
        Severity::Medium
    } else if loss_pct > 0.0 {
        Severity::Low
    } else {
        Severity::Info
    };
    report.push(Finding::new(
        sev,
        "Summary",
        format!("{successes}/{count} succeeded ({loss_pct:.0}% loss)"),
    ));

    if !times_ms.is_empty() {
        let avg = times_ms.iter().sum::<f64>() / times_ms.len() as f64;
        let min = times_ms.iter().cloned().fold(f64::INFINITY, f64::min);
        let max = times_ms.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
        report.push(Finding::new(
            Severity::Info,
            "Round-trip (min/avg/max)",
            format!("{min:.1} / {avg:.1} / {max:.1} ms"),
        ));
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn reaches_a_real_local_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        // Accept connections in the background so connect() succeeds.
        std::thread::spawn(move || {
            for _ in 0..3 {
                let _ = listener.accept();
            }
        });

        let report = ping("127.0.0.1", port, 2, 500).unwrap();
        assert!(report
            .findings
            .iter()
            .any(|f| f.title == "Summary" && f.detail.starts_with("2/2")));
    }

    #[test]
    fn reports_failure_against_a_closed_port_without_crashing() {
        // Bind then drop to get a port that's (almost certainly) closed.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let report = ping("127.0.0.1", port, 1, 300).unwrap();
        assert!(report
            .findings
            .iter()
            .any(|f| f.title == "Summary" && f.detail.starts_with("0/1")));
    }
}
