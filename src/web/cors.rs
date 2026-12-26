//! CORS policy probing: sends a request with an attacker-controlled Origin
//! and inspects how the server's `Access-Control-Allow-*` headers respond.

use crate::error::ToolResult;
use crate::netutil;
use crate::output::{Finding, Report, Severity};

pub fn probe(url: &str, origin: &str) -> ToolResult<Report> {
    let resp = netutil::get_with_header(url, 5000, Some(("Origin", origin)))?;
    let mut report = Report::new("web::cors", url);
    report.push(Finding::new(
        Severity::Info,
        "Probed Origin",
        origin.to_string(),
    ));

    let allow_origin = resp.header("Access-Control-Allow-Origin");
    let allow_creds = resp.header("Access-Control-Allow-Credentials");

    match allow_origin {
        None => {
            report.push(Finding::new(Severity::Info, "Access-Control-Allow-Origin", "(not present - CORS not enabled for this origin, or endpoint doesn't handle CORS at all)"));
        }
        Some(value) => {
            report.push(Finding::new(
                Severity::Info,
                "Access-Control-Allow-Origin",
                value.to_string(),
            ));

            let reflects_arbitrary_origin = value == origin;
            let wildcard = value.trim() == "*";
            let creds_allowed = allow_creds
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);

            if wildcard && creds_allowed {
                // Per the Fetch spec this combination is actually invalid/ignored by
                // browsers, but a server sending it indicates confused CORS config.
                report.push(Finding::new(Severity::High, "Wildcard origin with credentials", "Server sent Access-Control-Allow-Origin: * together with Allow-Credentials: true. Browsers refuse this combination, but it signals the server doesn't understand its own CORS policy."));
            } else if wildcard {
                report.push(Finding::new(Severity::Low, "Wildcard CORS origin", "Any website can read this response via JavaScript. Fine for public, non-sensitive endpoints; a problem if the response contains user-specific or sensitive data."));
            } else if reflects_arbitrary_origin {
                let sev = if creds_allowed {
                    Severity::Critical
                } else {
                    Severity::High
                };
                report.push(Finding::new(
                    sev,
                    "Reflects arbitrary Origin",
                    if creds_allowed {
                        format!("The server echoed back our made-up Origin '{origin}' AND allows credentials - any website can make authenticated requests to this endpoint on a logged-in user's behalf and read the response. This is a serious CORS misconfiguration.")
                    } else {
                        format!("The server echoed back our made-up Origin '{origin}' verbatim, meaning ANY origin is allowed (credentials are not, which limits - but does not eliminate - impact).")
                    },
                ));
            }

            if creds_allowed && !wildcard && !reflects_arbitrary_origin {
                report.push(Finding::new(Severity::Info, "Credentials allowed for this origin", "Access-Control-Allow-Credentials: true, but only for a specific allow-listed origin - this is the correct pattern if that origin is trusted."));
            }
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn serve_once(response: &'static str) -> (u16, std::thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).to_string();
            stream.write_all(response.as_bytes()).unwrap();
            request
        });
        (port, handle)
    }

    #[test]
    fn flags_reflected_origin_with_credentials_as_critical() {
        let (port, handle) = serve_once(
            "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://evil.example.com\r\nAccess-Control-Allow-Credentials: true\r\nContent-Length: 0\r\n\r\n",
        );
        let report = probe(
            &format!("http://127.0.0.1:{port}/api"),
            "https://evil.example.com",
        )
        .unwrap();
        assert!(report
            .findings
            .iter()
            .any(|f| f.title == "Reflects arbitrary Origin" && f.severity == Severity::Critical));
        let request = handle.join().unwrap();
        assert!(request.contains("Origin: https://evil.example.com"));
    }

    #[test]
    fn wildcard_without_credentials_is_low_severity() {
        let (port, _handle) = serve_once(
            "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\n\r\n",
        );
        let report = probe(
            &format!("http://127.0.0.1:{port}/api"),
            "https://evil.example.com",
        )
        .unwrap();
        assert!(report
            .findings
            .iter()
            .any(|f| f.title == "Wildcard CORS origin" && f.severity == Severity::Low));
    }
}
