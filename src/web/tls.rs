//! Web-facing TLS check: a thin wrapper over `recon::tls`, re-labeled under
//! the `web` module since a web security audit naturally includes "is this
//! site's TLS configuration sound" alongside headers/cookies/CORS.

use crate::error::ToolResult;
use crate::output::Report;

pub fn inspect(host: &str, port: u16) -> ToolResult<Report> {
    let mut report = crate::recon::tls::inspect(host, port, 5000)?;
    report.module = "web::tls".to_string();
    Ok(report)
}
