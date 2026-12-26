//! Security-relevant HTTP response header auditing (CSP, HSTS, framing
//! protection, MIME-sniffing protection, referrer/permissions policy).

use crate::error::ToolResult;
use crate::netutil;
use crate::output::{Finding, Report, Severity};

pub fn audit(url: &str) -> ToolResult<Report> {
    let resp = netutil::get(url, 5000)?;
    let mut report = Report::new("web::headers", url);
    let status_sev = if resp.status_code >= 500 {
        Severity::Low
    } else {
        Severity::Info
    };
    report.push(Finding::new(status_sev, "Status", resp.status_line.clone()));

    let is_https = url.starts_with("https://");

    match resp.header("Strict-Transport-Security") {
        Some(v) => {
            report.push(Finding::new(Severity::Info, "Strict-Transport-Security", v.to_string()));
            let max_age: u64 = v
                .split(';')
                .find_map(|p| p.trim().strip_prefix("max-age="))
                .and_then(|n| n.parse().ok())
                .unwrap_or(0);
            if max_age < 15552000 {
                // 180 days - a common minimum recommendation
                report.push(Finding::new(Severity::Low, "HSTS max-age is short", format!("{max_age}s (~{} days); 180+ days is the common recommendation", max_age / 86400)));
            }
        }
        None if is_https => report.push(Finding::new(Severity::Medium, "Missing Strict-Transport-Security", "Without HSTS, a user who types the bare domain (or follows an http:// link) can be downgraded to plain HTTP by a network attacker.")),
        None => {}
    }

    match resp.header("Content-Security-Policy") {
        Some(v) => {
            report.push(Finding::new(Severity::Info, "Content-Security-Policy", v.to_string()));
            if v.contains("unsafe-inline") {
                report.push(Finding::new(Severity::Medium, "CSP allows 'unsafe-inline'", "Significantly weakens CSP's protection against injected/XSS scripts."));
            }
            if v.contains('*') && v.contains("script-src") {
                report.push(Finding::new(Severity::Medium, "CSP script-src may be overly broad", "A wildcard in script-src defeats much of CSP's purpose - verify this is intentional."));
            }
        }
        None => report.push(Finding::new(Severity::Low, "Missing Content-Security-Policy", "CSP is defense-in-depth against XSS; its absence isn't a vulnerability by itself but removes a mitigation layer.")),
    }

    match resp.header("X-Frame-Options") {
        Some(v) => report.push(Finding::new(Severity::Info, "X-Frame-Options", v.to_string())),
        None => report.push(Finding::new(Severity::Low, "Missing X-Frame-Options", "Without this (or a CSP frame-ancestors directive), the page can potentially be framed by another site for clickjacking.")),
    }

    match resp.header("X-Content-Type-Options") {
        Some(v) if v.eq_ignore_ascii_case("nosniff") => report.push(Finding::new(Severity::Info, "X-Content-Type-Options", v.to_string())),
        Some(v) => report.push(Finding::new(Severity::Low, "X-Content-Type-Options present but not 'nosniff'", v.to_string())),
        None => report.push(Finding::new(Severity::Low, "Missing X-Content-Type-Options", "Without 'nosniff', some browsers may MIME-sniff responses, which has enabled content-type-confusion attacks in the past.")),
    }

    match resp.header("Referrer-Policy") {
        Some(v) => report.push(Finding::new(Severity::Info, "Referrer-Policy", v.to_string())),
        None => report.push(Finding::new(Severity::Info, "Missing Referrer-Policy", "Browser default (usually strict-origin-when-cross-origin in modern browsers) will apply.")),
    }

    if let Some(v) = resp.header("Server") {
        report.push(Finding::new(
            Severity::Low,
            "Server header reveals software",
            v.to_string(),
        ));
    }
    if let Some(v) = resp.header("X-Powered-By") {
        report.push(Finding::new(
            Severity::Low,
            "X-Powered-By reveals technology stack",
            v.to_string(),
        ));
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn serve_once(response: &'static str) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            stream.write_all(response.as_bytes()).unwrap();
        });
        port
    }

    #[test]
    fn flags_missing_security_headers() {
        let port = serve_once("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let report = audit(&format!("http://127.0.0.1:{port}/")).unwrap();
        assert!(report
            .findings
            .iter()
            .any(|f| f.title == "Missing Content-Security-Policy"));
        assert!(report
            .findings
            .iter()
            .any(|f| f.title == "Missing X-Frame-Options"));
    }

    #[test]
    fn recognizes_present_headers() {
        let port = serve_once("HTTP/1.1 200 OK\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Length: 0\r\n\r\n");
        let report = audit(&format!("http://127.0.0.1:{port}/")).unwrap();
        assert!(report
            .findings
            .iter()
            .any(|f| f.title == "X-Content-Type-Options" && f.detail == "nosniff"));
        assert!(!report
            .findings
            .iter()
            .any(|f| f.title == "Missing X-Frame-Options"));
    }
}
