//! Fetch and display the raw HTTP response headers for a URL.
//!
//! This is the recon-side "just show me what the server sends back" view.
//! Security-specific header *auditing* (CSP, HSTS, etc.) lives in
//! `web::headers`, which reuses this same HTTP client.

use crate::error::ToolResult;
use crate::netutil;
use crate::output::{Finding, Report, Severity};

pub fn fetch(url: &str, timeout_ms: u64) -> ToolResult<Report> {
    let resp = netutil::get(url, timeout_ms)?;
    let mut report = Report::new("recon::headers", url);

    report.push(Finding::new(
        Severity::Info,
        "Status",
        resp.status_line.clone(),
    ));
    for (k, v) in &resp.headers {
        report.push(Finding::new(Severity::Info, k.clone(), v.clone()));
    }
    if resp.headers.is_empty() {
        report.push(Finding::new(Severity::Low, "No headers returned", ""));
    }

    Ok(report)
}
