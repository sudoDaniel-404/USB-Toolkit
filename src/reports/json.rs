//! JSON export helpers.
//!
//! Report serialization itself is handled by `#[derive(Serialize)]` on
//! `output::Report` (see `src/output.rs`); this module exists for the one
//! piece of JSON logic that isn't "just serialize the struct": combining
//! several reports (e.g. a full multi-module scan) into one document.

use serde::Serialize;

use crate::output::Report;

#[derive(Serialize)]
pub struct Bundle<'a> {
    pub generated_at: String,
    pub reports: &'a [Report],
}

/// Reserved for a future "run every module and export one combined JSON"
/// command; not wired into the CLI yet (each subcommand currently emits
/// exactly one `Report`), but covered by its own test below so the
/// behavior is locked in before anything depends on it.
#[allow(dead_code)]
pub fn bundle_to_string(reports: &[Report]) -> Result<String, serde_json::Error> {
    let bundle = Bundle {
        generated_at: chrono::Local::now().to_rfc3339(),
        reports,
    };
    serde_json::to_string_pretty(&bundle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::{Finding, Severity};

    #[test]
    fn bundle_serializes_all_reports() {
        let mut r = Report::new("test", "x");
        r.push(Finding::new(Severity::Info, "a", "b"));
        let s = bundle_to_string(std::slice::from_ref(&r)).unwrap();
        assert!(s.contains("\"module\": \"test\""));
    }
}
