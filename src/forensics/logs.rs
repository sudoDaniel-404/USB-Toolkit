//! Lightweight log scanning: flags suspicious lines in a text log file by
//! pattern, and surfaces repeat-offender IPs/users for auth-style logs.
//!
//! This is read-only and purely informational - it does not touch the log
//! file, block anything, or take any action against what it finds.

use std::collections::HashMap;

use regex::Regex;

use crate::error::ToolResult;
use crate::output::{Finding, Report, Severity};

struct Pattern {
    re: Regex,
    label: &'static str,
    severity: Severity,
}

fn patterns_for(kind: &str) -> Vec<Pattern> {
    match kind {
        "ssh" | "auth" => vec![
            Pattern {
                re: Regex::new(r"(?i)failed password").unwrap(),
                label: "SSH/auth failed login attempt",
                severity: Severity::Medium,
            },
            Pattern {
                re: Regex::new(r"(?i)invalid user").unwrap(),
                label: "Login attempt for a nonexistent user",
                severity: Severity::Medium,
            },
            Pattern {
                re: Regex::new(r"(?i)authentication failure").unwrap(),
                label: "Authentication failure",
                severity: Severity::Medium,
            },
            Pattern {
                re: Regex::new(r"(?i)accepted (password|publickey)").unwrap(),
                label: "Successful login",
                severity: Severity::Info,
            },
            Pattern {
                re: Regex::new(r"(?i)root login").unwrap(),
                label: "Direct root login activity",
                severity: Severity::High,
            },
            Pattern {
                re: Regex::new(r"(?i)(sudo:.*COMMAND=|session opened for user root)").unwrap(),
                label: "Privileged (root/sudo) session activity",
                severity: Severity::Low,
            },
        ],
        _ => vec![
            Pattern {
                re: Regex::new(r"(?i)error").unwrap(),
                label: "Error logged",
                severity: Severity::Low,
            },
            Pattern {
                re: Regex::new(r"(?i)critical|fatal").unwrap(),
                label: "Critical/fatal event logged",
                severity: Severity::Medium,
            },
            Pattern {
                re: Regex::new(r"(?i)denied|forbidden|unauthorized").unwrap(),
                label: "Access denied event",
                severity: Severity::Medium,
            },
        ],
    }
}

/// Extracts a leading IPv4 address from a line, if present - used to tally
/// repeat-offender source addresses in auth logs. Deliberately simple
/// (first dotted-quad found), since this is a hygiene/triage aid, not a
/// full syslog parser.
fn first_ipv4(line: &str) -> Option<String> {
    let re = Regex::new(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b").unwrap();
    re.captures(line).map(|c| c[1].to_string())
}

pub fn scan(path: &str, kind: &str) -> ToolResult<Report> {
    let content = std::fs::read_to_string(path)?;
    let patterns = patterns_for(kind);
    let mut report = Report::new(format!("forensics::logs::{kind}"), path);

    let mut counts: HashMap<&'static str, usize> = HashMap::new();
    let mut failed_ips: HashMap<String, usize> = HashMap::new();
    let mut total_lines = 0usize;

    for line in content.lines() {
        total_lines += 1;
        for p in &patterns {
            if p.re.is_match(line) {
                *counts.entry(p.label).or_insert(0) += 1;
                if p.label.contains("failed login") || p.label.contains("nonexistent user") {
                    if let Some(ip) = first_ipv4(line) {
                        *failed_ips.entry(ip).or_insert(0) += 1;
                    }
                }
            }
        }
    }

    report.push(Finding::new(
        Severity::Info,
        "Lines scanned",
        total_lines.to_string(),
    ));

    for p in &patterns {
        if let Some(&n) = counts.get(p.label) {
            report.push(
                Finding::new(p.severity, p.label, format!("{n} matching line(s)"))
                    .with_evidence(n.to_string()),
            );
        }
    }

    let mut offenders: Vec<(&String, &usize)> = failed_ips.iter().collect();
    offenders.sort_by(|a, b| b.1.cmp(a.1));
    for (ip, count) in offenders.into_iter().take(10) {
        let sev = if *count >= 10 {
            Severity::High
        } else if *count >= 3 {
            Severity::Medium
        } else {
            Severity::Low
        };
        report.push(
            Finding::new(sev, "Repeat failed-login source", ip.clone())
                .with_evidence(format!("{count} failed attempt(s)")),
        );
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_failed_logins_and_repeat_offender() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("auth.log");
        let content = "\
Dec 25 10:00:01 host sshd[123]: Failed password for invalid user admin from 10.0.0.5 port 4444 ssh2
Dec 25 10:00:05 host sshd[123]: Failed password for invalid user admin from 10.0.0.5 port 4444 ssh2
Dec 25 10:00:09 host sshd[123]: Failed password for root from 10.0.0.5 port 4444 ssh2
Dec 25 10:01:00 host sshd[456]: Accepted publickey for alice from 192.168.1.2 port 51000 ssh2
";
        std::fs::write(&log_path, content).unwrap();

        let report = scan(log_path.to_str().unwrap(), "auth").unwrap();
        assert!(report
            .findings
            .iter()
            .any(|f| f.title == "Repeat failed-login source"
                && f.detail == "10.0.0.5"
                && f.severity == Severity::Medium));
        assert!(report
            .findings
            .iter()
            .any(|f| f.title == "Successful login"));
    }

    #[test]
    fn generic_kind_flags_errors() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("app.log");
        std::fs::write(
            &log_path,
            "INFO started\nERROR could not connect\nFATAL: out of memory\n",
        )
        .unwrap();
        let report = scan(log_path.to_str().unwrap(), "generic").unwrap();
        assert!(report.findings.iter().any(|f| f.title == "Error logged"));
        assert!(report
            .findings
            .iter()
            .any(|f| f.title == "Critical/fatal event logged"));
    }
}
