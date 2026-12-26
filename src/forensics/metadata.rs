//! Filesystem metadata inspection: times, size, ownership/permission bits.
//!
//! This reuses the same ethos as the earlier Python forensics tools in this
//! toolkit's lineage (SysSentinel/WebSecScan): report facts about a file
//! without altering it.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::SystemTime;

use crate::error::ToolResult;
use crate::output::{Finding, Report, Severity};

fn fmt_time(t: std::io::Result<SystemTime>) -> String {
    match t {
        Ok(t) => match t.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(d) => chrono::DateTime::<chrono::Utc>::from(SystemTime::UNIX_EPOCH + d).to_rfc3339(),
            Err(_) => "before epoch".into(),
        },
        Err(_) => "unavailable on this platform".into(),
    }
}

pub fn inspect(path: &str) -> ToolResult<Report> {
    let p = Path::new(path);
    let meta = std::fs::symlink_metadata(p)?;
    let mut report = Report::new("forensics::metadata", path);

    let kind = if meta.is_symlink() {
        "symlink"
    } else if meta.is_dir() {
        "directory"
    } else if meta.is_file() {
        "file"
    } else {
        "other"
    };
    report.push(Finding::new(Severity::Info, "Type", kind));
    report.push(
        Finding::new(Severity::Info, "Size", format!("{} bytes", meta.len()))
            .with_evidence(meta.len().to_string()),
    );

    report.push(Finding::new(
        Severity::Info,
        "Modified",
        fmt_time(meta.modified()),
    ));
    report.push(Finding::new(
        Severity::Info,
        "Accessed",
        fmt_time(meta.accessed()),
    ));
    report.push(Finding::new(
        Severity::Info,
        "Created",
        fmt_time(meta.created()),
    ));

    let mode = meta.permissions().mode();
    report.push(
        Finding::new(Severity::Info, "Mode", format!("{:o}", mode & 0o7777))
            .with_evidence(format!("{:o}", mode & 0o7777)),
    );
    report.push(Finding::new(
        Severity::Info,
        "Owner UID:GID",
        format!("{}:{}", meta.uid(), meta.gid()),
    ));

    if mode & 0o002 != 0 {
        report.push(Finding::new(
            Severity::High,
            "World-writable",
            "Any local user can modify this file/directory - a common integrity risk and a frequent tamper vector.",
        ));
    }
    if mode & 0o4000 != 0 {
        report.push(Finding::new(
            Severity::Medium,
            "SUID bit set",
            "This file executes with the owner's privileges regardless of who runs it.",
        ));
    }
    if mode & 0o2000 != 0 {
        report.push(Finding::new(
            Severity::Low,
            "SGID bit set",
            "This file/directory executes with, or inherits, the owning group's privileges.",
        ));
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn reports_basic_fields_for_a_real_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sample.txt");
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(b"hello").unwrap();
        drop(f);

        let report = inspect(path.to_str().unwrap()).unwrap();
        assert!(report
            .findings
            .iter()
            .any(|f| f.title == "Size" && f.evidence.as_deref() == Some("5")));
        assert!(report
            .findings
            .iter()
            .any(|f| f.title == "Type" && f.detail == "file"));
    }

    #[test]
    fn flags_world_writable_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("loose.txt");
        std::fs::File::create(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();

        let report = inspect(path.to_str().unwrap()).unwrap();
        assert!(report
            .findings
            .iter()
            .any(|f| f.title == "World-writable" && f.severity == Severity::High));
    }

    #[test]
    fn nonexistent_path_errors_cleanly() {
        assert!(inspect("/this/path/does/not/exist/hopefully").is_err());
    }
}
