//! Filesystem permission auditing: world-writable files/dirs, SUID/SGID
//! binaries. A directory-tree generalization of `forensics::metadata`'s
//! single-file permission checks.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use crate::error::{ToolError, ToolResult};
use crate::output::{Finding, Report, Severity};

pub fn audit(path: &str, recursive: bool) -> ToolResult<Report> {
    let root = Path::new(path);
    if !root.exists() {
        return Err(ToolError::NotFound(path.to_string()));
    }
    let mut report = Report::new("system::permissions", path);

    let mut stack = vec![root.to_path_buf()];
    let mut world_writable = 0;
    let mut suid = 0;
    let mut sgid = 0;
    let mut scanned = 0;

    while let Some(current) = stack.pop() {
        let meta = match std::fs::symlink_metadata(&current) {
            Ok(m) => m,
            Err(_) => continue, // permission denied / race - skip, don't abort the whole scan
        };
        if meta.is_symlink() {
            continue;
        }
        scanned += 1;
        let mode = meta.permissions().mode();

        if mode & 0o002 != 0 {
            world_writable += 1;
            let kind = if meta.is_dir() { "directory" } else { "file" };
            report.push(
                Finding::new(
                    Severity::High,
                    format!("World-writable {kind}"),
                    current.display().to_string(),
                )
                .with_evidence(format!("{:o}", mode & 0o7777)),
            );
        }
        if meta.is_file() {
            if mode & 0o4000 != 0 {
                suid += 1;
                report.push(
                    Finding::new(
                        Severity::Medium,
                        "SUID binary",
                        current.display().to_string(),
                    )
                    .with_evidence(format!("owner uid {}", meta.uid())),
                );
            }
            if mode & 0o2000 != 0 {
                sgid += 1;
                report.push(
                    Finding::new(Severity::Low, "SGID binary", current.display().to_string())
                        .with_evidence(format!("owner gid {}", meta.gid())),
                );
            }
        }

        if recursive && meta.is_dir() {
            if let Ok(entries) = std::fs::read_dir(&current) {
                for e in entries.flatten() {
                    stack.push(e.path());
                }
            }
        }
    }

    report.push(Finding::new(
        Severity::Info,
        "Summary",
        format!(
            "{scanned} path(s) scanned: {world_writable} world-writable, {suid} SUID, {sgid} SGID"
        ),
    ));

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_world_writable_file_recursively() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        let f = sub.join("loose.txt");
        std::fs::write(&f, "x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o666)).unwrap();

        let report = audit(dir.path().to_str().unwrap(), true).unwrap();
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.title == "World-writable file"
                && finding.detail.ends_with("loose.txt")));
    }

    #[test]
    fn nonrecursive_does_not_descend() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        let f = sub.join("loose.txt");
        std::fs::write(&f, "x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o666)).unwrap();

        let report = audit(dir.path().to_str().unwrap(), false).unwrap();
        assert!(!report
            .findings
            .iter()
            .any(|finding| finding.detail.ends_with("loose.txt")));
    }

    #[test]
    fn missing_path_errors() {
        assert!(audit("/definitely/not/here", false).is_err());
    }
}
