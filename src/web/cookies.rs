//! Set-Cookie flag auditing: Secure, HttpOnly, SameSite.

use crate::error::ToolResult;
use crate::netutil;
use crate::output::{Finding, Report, Severity};

struct CookieFlags {
    name: String,
    secure: bool,
    http_only: bool,
    same_site: Option<String>,
}

fn parse_set_cookie(raw: &str) -> CookieFlags {
    let mut parts = raw.split(';');
    let first = parts.next().unwrap_or("").trim();
    let name = first
        .split_once('=')
        .map(|(k, _)| k.trim().to_string())
        .unwrap_or_else(|| first.to_string());

    let mut secure = false;
    let mut http_only = false;
    let mut same_site = None;

    for attr in parts {
        let attr = attr.trim();
        let lower = attr.to_lowercase();
        if lower == "secure" {
            secure = true;
        } else if lower == "httponly" {
            http_only = true;
        } else if let Some(v) = lower.strip_prefix("samesite=") {
            same_site = Some(v.to_string());
        }
    }

    CookieFlags {
        name,
        secure,
        http_only,
        same_site,
    }
}

pub fn audit(url: &str) -> ToolResult<Report> {
    let resp = netutil::get(url, 5000)?;
    let mut report = Report::new("web::cookies", url);

    let raw_cookies = resp.header_all("Set-Cookie");
    if raw_cookies.is_empty() {
        report.push(Finding::new(
            Severity::Info,
            "No cookies set",
            "This response did not include any Set-Cookie headers.",
        ));
        return Ok(report);
    }

    let is_https = url.starts_with("https://");

    for raw in raw_cookies {
        let c = parse_set_cookie(raw);
        report.push(Finding::new(
            Severity::Info,
            format!("Cookie: {}", c.name),
            raw.to_string(),
        ));

        if is_https && !c.secure {
            report.push(Finding::new(Severity::Medium, format!("{}: missing Secure flag", c.name), "Served over HTTPS without Secure - this cookie could still be sent over a future plain-HTTP connection to the same host."));
        }
        if !c.http_only {
            report.push(Finding::new(Severity::Medium, format!("{}: missing HttpOnly flag", c.name), "Readable by JavaScript - an XSS bug on this site could steal this cookie directly."));
        }
        match c.same_site.as_deref() {
            None => report.push(Finding::new(Severity::Low, format!("{}: no SameSite attribute", c.name), "Browser default varies; setting SameSite explicitly (Lax or Strict) reduces CSRF exposure.")),
            Some("none") if !c.secure => report.push(Finding::new(Severity::High, format!("{}: SameSite=None without Secure", c.name), "Browsers reject SameSite=None cookies that aren't also Secure - this cookie may be silently dropped, or indicates a misconfiguration.")),
            _ => {}
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_flags() {
        let c = parse_set_cookie("sessionid=abc123; Secure; HttpOnly; SameSite=Strict; Path=/");
        assert_eq!(c.name, "sessionid");
        assert!(c.secure);
        assert!(c.http_only);
        assert_eq!(c.same_site.as_deref(), Some("strict"));
    }

    #[test]
    fn missing_flags_parsed_as_false_none() {
        let c = parse_set_cookie("tracking=xyz; Path=/");
        assert!(!c.secure);
        assert!(!c.http_only);
        assert!(c.same_site.is_none());
    }
}
