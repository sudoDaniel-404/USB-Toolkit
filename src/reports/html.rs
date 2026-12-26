//! Self-contained HTML report rendering (no external CSS/JS/fonts - the
//! file works standalone, offline, and is safe to open from a USB drive on
//! a machine with no internet access).

use crate::output::{Report, Severity};

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn severity_class(s: Severity) -> &'static str {
    match s {
        Severity::Info => "sev-info",
        Severity::Low => "sev-low",
        Severity::Medium => "sev-medium",
        Severity::High => "sev-high",
        Severity::Critical => "sev-critical",
    }
}

/// Render a single report as a complete, standalone HTML document.
///
/// All dynamic content (titles, details, evidence - some of which may come
/// from untrusted remote sources such as HTTP headers or WHOIS text) is
/// HTML-escaped before being embedded, since this file may be opened
/// directly in a browser.
pub fn render(report: &Report) -> String {
    let mut rows = String::new();
    for f in &report.findings {
        rows.push_str(&format!(
            "<tr class=\"{}\"><td class=\"sev\">{}</td><td>{}</td><td>{}</td><td class=\"evidence\">{}</td></tr>\n",
            severity_class(f.severity),
            escape(f.severity.label()),
            escape(&f.title),
            escape(&f.detail),
            f.evidence.as_deref().map(escape).unwrap_or_default(),
        ));
    }

    if report.findings.is_empty() {
        rows.push_str("<tr><td colspan=\"4\" class=\"empty\">No findings.</td></tr>\n");
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>USB-Toolkit report - {module}</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif; margin: 2rem; background: #0f1115; color: #e6e6e6; }}
  h1 {{ font-size: 1.25rem; margin-bottom: 0.25rem; }}
  .meta {{ color: #9aa0a6; font-size: 0.85rem; margin-bottom: 1.5rem; }}
  table {{ border-collapse: collapse; width: 100%; }}
  th, td {{ text-align: left; padding: 0.5rem 0.75rem; border-bottom: 1px solid #2a2d34; vertical-align: top; }}
  th {{ color: #9aa0a6; font-weight: 600; font-size: 0.8rem; text-transform: uppercase; }}
  td.sev {{ font-weight: 700; white-space: nowrap; }}
  td.evidence {{ font-family: ui-monospace, monospace; font-size: 0.85rem; color: #c8c8c8; }}
  td.empty {{ text-align: center; color: #9aa0a6; padding: 2rem; }}
  .sev-info td.sev {{ color: #6ec1ff; }}
  .sev-low td.sev {{ color: #6edb8f; }}
  .sev-medium td.sev {{ color: #e6c15c; }}
  .sev-high td.sev {{ color: #e67e5c; }}
  .sev-critical td.sev {{ color: #ff5c5c; }}
</style>
</head>
<body>
  <h1>USB-Toolkit &mdash; {module}</h1>
  <div class="meta">Target: {target} &middot; Generated: {generated_at}</div>
  <table>
    <thead><tr><th>Severity</th><th>Finding</th><th>Detail</th><th>Evidence</th></tr></thead>
    <tbody>
{rows}    </tbody>
  </table>
</body>
</html>
"#,
        module = escape(&report.module),
        target = escape(&report.target),
        generated_at = escape(&report.generated_at),
        rows = rows,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::Finding;

    #[test]
    fn escapes_hostile_content() {
        let mut r = Report::new("test", "x");
        r.push(Finding::new(
            Severity::Info,
            "<script>alert(1)</script>",
            "detail",
        ));
        let html = render(&r);
        assert!(!html.contains("<script>alert"));
        assert!(html.contains("&lt;script&gt;"));
    }

    #[test]
    fn empty_report_renders_placeholder_row() {
        let r = Report::new("test", "x");
        let html = render(&r);
        assert!(html.contains("No findings"));
    }
}
