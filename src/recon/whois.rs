//! A minimal hand-rolled WHOIS client (RFC 3912: connect to TCP port 43,
//! send "<query>\r\n", read until the server closes the connection).
//!
//! WHOIS has no registry-of-registries protocol step built in - the
//! standard approach (and the one used here) is to ask IANA's WHOIS server
//! which registry is authoritative for a TLD, then query that registry
//! directly. This keeps the implementation honest about multi-hop lookups
//! instead of hardcoding one server.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use crate::error::{ToolError, ToolResult};
use crate::output::{Finding, Report, Severity};

const IANA_WHOIS: &str = "whois.iana.org";

fn raw_query_port(server: &str, port: u16, query: &str, timeout_ms: u64) -> ToolResult<String> {
    let mut stream = TcpStream::connect((server, port))
        .map_err(|e| ToolError::Network(format!("could not connect to {server}:{port} - {e}")))?;
    stream.set_read_timeout(Some(Duration::from_millis(timeout_ms)))?;
    stream.set_write_timeout(Some(Duration::from_millis(timeout_ms)))?;
    stream.write_all(format!("{query}\r\n").as_bytes())?;

    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).map_err(|e| {
        ToolError::Network(format!("error reading WHOIS response from {server}: {e}"))
    })?;
    Ok(String::from_utf8_lossy(&buf).to_string())
}

fn raw_query(server: &str, query: &str, timeout_ms: u64) -> ToolResult<String> {
    raw_query_port(server, 43, query, timeout_ms)
}

/// Parses a "refer:" or "whois:" line out of an IANA WHOIS referral response.
fn find_referral(text: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        for prefix in ["refer:", "whois:"] {
            if let Some(rest) = line.to_lowercase().strip_prefix(prefix) {
                let server = rest.trim().to_string();
                if !server.is_empty() {
                    return Some(server);
                }
            }
        }
    }
    None
}

pub fn lookup(domain: &str, timeout_ms: u64) -> ToolResult<Report> {
    let mut report = Report::new("recon::whois", domain);

    let iana_response = raw_query(IANA_WHOIS, domain, timeout_ms)?;
    let authoritative_server = find_referral(&iana_response);

    let (final_server, final_text) = match &authoritative_server {
        Some(server) => {
            report.push(Finding::new(
                Severity::Info,
                "Authoritative registry (via IANA referral)",
                server.clone(),
            ));
            let text = raw_query(server, domain, timeout_ms)?;
            (server.clone(), text)
        }
        None => {
            report.push(Finding::new(
                Severity::Low,
                "No referral found",
                "IANA did not return a 'refer:'/'whois:' line; showing the IANA response as-is.",
            ));
            (IANA_WHOIS.to_string(), iana_response)
        }
    };

    report.push(Finding::new(Severity::Info, "Queried server", final_server));

    let mut found_any_field = false;
    for line in final_text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('%') || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once(':') {
            let key = key.trim();
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            let lower = key.to_lowercase();
            if lower.contains("registrar")
                || lower.contains("creation")
                || lower.contains("registered")
                || lower.contains("expir")
                || lower.contains("updated")
                || lower.contains("name server")
                || lower.contains("nserver")
                || lower.contains("status")
                || lower.contains("domain name")
                || lower == "domain"
            {
                found_any_field = true;
                report.push(Finding::new(
                    Severity::Info,
                    key.to_string(),
                    value.to_string(),
                ));
            }
        }
    }

    if !found_any_field {
        report.push(Finding::new(
            Severity::Low,
            "No structured fields recognized",
            "The registry's WHOIS output format wasn't recognized by this parser's field list; raw response follows.",
        ));
        let truncated: String = final_text.chars().take(1000).collect();
        report.push(Finding::new(
            Severity::Info,
            "Raw response (truncated to 1000 chars)",
            truncated,
        ));
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn referral_line_is_parsed_case_insensitively() {
        let text = "% IANA WHOIS\nrefer:  whois.example-registry.net\n";
        assert_eq!(
            find_referral(text),
            Some("whois.example-registry.net".to_string())
        );
    }

    #[test]
    fn raw_query_round_trips_against_a_local_fake_whois_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server_thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 256];
            let n = stream.read(&mut buf).unwrap();
            let received = String::from_utf8_lossy(&buf[..n]).to_string();
            assert_eq!(received, "example.test\r\n");
            stream
                .write_all(b"Domain Name: EXAMPLE.TEST\r\nRegistrar: Test Registrar Inc.\r\n")
                .unwrap();
            // Dropping the stream closes it, which is what signals EOF to read_to_end on the client.
        });

        let response = raw_query_port("127.0.0.1", port, "example.test", 1000)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(response.contains("Test Registrar"));
        server_thread.join().unwrap();
    }
}
