//! Shared result/reporting data model.
//!
//! Every module (recon, network, web, password, forensics, system) produces
//! a `Report` made of `Finding`s. This keeps the CLI, JSON export, and HTML
//! export all working off one shape instead of each module inventing its own
//! printable format.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }

    /// ANSI color code for terminal output.
    pub fn color(self) -> &'static str {
        match self {
            Severity::Info => "\x1b[36m",       // cyan
            Severity::Low => "\x1b[32m",        // green
            Severity::Medium => "\x1b[33m",     // yellow
            Severity::High => "\x1b[31m",       // red
            Severity::Critical => "\x1b[1;31m", // bold red
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    /// Optional raw evidence (a header value, a hash, a port number, etc.)
    pub evidence: Option<String>,
}

impl Finding {
    pub fn new(severity: Severity, title: impl Into<String>, detail: impl Into<String>) -> Self {
        Finding {
            severity,
            title: title.into(),
            detail: detail.into(),
            evidence: None,
        }
    }

    pub fn with_evidence(mut self, evidence: impl Into<String>) -> Self {
        self.evidence = Some(evidence.into());
        self
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub module: String,
    pub target: String,
    pub generated_at: String,
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn new(module: impl Into<String>, target: impl Into<String>) -> Self {
        Report {
            module: module.into(),
            target: target.into(),
            generated_at: chrono::Local::now().to_rfc3339(),
            findings: Vec::new(),
        }
    }

    pub fn push(&mut self, finding: Finding) {
        self.findings.push(finding);
    }

    pub fn highest_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }

    /// Human-readable table printed straight to stdout, colorized if the
    /// terminal supports it.
    pub fn print_table(&self, color: bool) {
        println!("== {} :: {} ==", self.module, self.target);
        if self.findings.is_empty() {
            println!("  (no findings)");
            return;
        }
        for f in &self.findings {
            let (c, r) = if color {
                (f.severity.color(), "\x1b[0m")
            } else {
                ("", "")
            };
            print!("  {c}[{:<8}]{r} {}", f.severity.label(), f.title);
            if let Some(ev) = &f.evidence {
                print!("  ({ev})");
            }
            println!();
            if !f.detail.is_empty() {
                println!("             {}", f.detail);
            }
        }
    }
}
