//! File integrity hashing and directory-tree baselining.
//!
//! Hashing uses the audited RustCrypto crates (`sha2`, `sha1`, `md-5`).
//! MD5/SHA-1 are offered only for legacy compatibility/comparison against
//! existing manifests - they are flagged as cryptographically broken for
//! any adversarial-integrity use (an attacker who can forge a collision
//! defeats them), with SHA-256 as the recommended default.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use md5::Md5;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::error::{ToolError, ToolResult};
use crate::output::{Finding, Report, Severity};

pub fn hash_file(path: &Path, algo: &str) -> ToolResult<String> {
    let mut file = std::fs::File::open(path)?;
    let mut buf = [0u8; 65536];

    let hex = match algo.to_lowercase().as_str() {
        "sha256" => {
            let mut hasher = Sha256::new();
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            format!("{:x}", hasher.finalize())
        }
        "sha1" => {
            let mut hasher = Sha1::new();
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            format!("{:x}", hasher.finalize())
        }
        "md5" => {
            let mut hasher = Md5::new();
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            format!("{:x}", hasher.finalize())
        }
        other => {
            return Err(ToolError::InvalidInput(format!(
                "unknown hash algorithm '{other}' (expected sha256, sha1, or md5)"
            )))
        }
    };
    Ok(hex)
}

pub fn hash_report(path: &str, algo: &str) -> ToolResult<Report> {
    let p = Path::new(path);
    let digest = hash_file(p, algo)?;
    let mut report = Report::new(format!("forensics::hash::{}", algo.to_lowercase()), path);

    let mut finding = Finding::new(
        Severity::Info,
        format!("{} digest", algo.to_uppercase()),
        "",
    )
    .with_evidence(digest);
    if algo.eq_ignore_ascii_case("md5") || algo.eq_ignore_ascii_case("sha1") {
        finding = Finding::new(
            Severity::Low,
            format!("{} digest (legacy)", algo.to_uppercase()),
            "MD5 and SHA-1 are cryptographically broken against a deliberate attacker (collisions are practical); use them only to match an existing legacy manifest, and prefer SHA-256 for new integrity baselines.",
        ).with_evidence(finding.evidence.unwrap());
    }
    report.push(finding);
    Ok(report)
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Baseline {
    pub algo: String,
    /// relative path -> hash
    pub files: BTreeMap<String, String>,
}

fn walk_files(root: &Path) -> ToolResult<Vec<std::path::PathBuf>> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                continue; // never follow symlinks while baselining
            } else if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                out.push(path);
            }
        }
    }
    out.sort();
    Ok(out)
}

pub fn create_baseline(dir: &str, output: &str) -> ToolResult<Report> {
    let root = Path::new(dir);
    if !root.is_dir() {
        return Err(ToolError::InvalidInput(format!("{dir} is not a directory")));
    }
    let files = walk_files(root)?;
    let mut map = BTreeMap::new();
    for f in &files {
        let rel = f
            .strip_prefix(root)
            .unwrap_or(f)
            .to_string_lossy()
            .replace('\\', "/");
        let digest = hash_file(f, "sha256")?;
        map.insert(rel, digest);
    }
    let baseline = Baseline {
        algo: "sha256".into(),
        files: map,
    };
    let json = serde_json::to_string_pretty(&baseline)
        .map_err(|e| ToolError::Parse(format!("failed to serialize baseline: {e}")))?;
    std::fs::write(output, json)?;

    let mut report = Report::new("forensics::baseline::create", dir);
    report.push(Finding::new(
        Severity::Info,
        "Files hashed",
        baseline.files.len().to_string(),
    ));
    report.push(Finding::new(
        Severity::Info,
        "Baseline written",
        output.to_string(),
    ));
    Ok(report)
}

pub fn check_baseline(dir: &str, baseline_path: &str) -> ToolResult<Report> {
    let root = Path::new(dir);
    let raw = std::fs::read_to_string(baseline_path)?;
    let baseline: Baseline = serde_json::from_str(&raw)
        .map_err(|e| ToolError::Parse(format!("not a valid baseline file: {e}")))?;

    let current_files = walk_files(root)?;
    let mut current: BTreeMap<String, String> = BTreeMap::new();
    for f in &current_files {
        let rel = f
            .strip_prefix(root)
            .unwrap_or(f)
            .to_string_lossy()
            .replace('\\', "/");
        current.insert(rel, hash_file(f, &baseline.algo)?);
    }

    let mut report = Report::new("forensics::baseline::check", dir);
    let mut modified = 0;
    let mut removed = 0;
    let mut added = 0;

    for (path, old_hash) in &baseline.files {
        match current.get(path) {
            None => {
                removed += 1;
                report.push(Finding::new(
                    Severity::High,
                    "File removed since baseline",
                    path.clone(),
                ));
            }
            Some(new_hash) if new_hash != old_hash => {
                modified += 1;
                report.push(
                    Finding::new(
                        Severity::Critical,
                        "File modified since baseline",
                        path.clone(),
                    )
                    .with_evidence(format!("was {old_hash}, now {new_hash}")),
                );
            }
            _ => {}
        }
    }
    for path in current.keys() {
        if !baseline.files.contains_key(path) {
            added += 1;
            report.push(Finding::new(
                Severity::Medium,
                "New file not in baseline",
                path.clone(),
            ));
        }
    }

    report.push(Finding::new(
        Severity::Info,
        "Summary",
        format!(
            "{modified} modified, {removed} removed, {added} added, {} unchanged",
            baseline.files.len().saturating_sub(modified + removed)
        ),
    ));

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn sha256_known_vector() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f");
        std::fs::write(&p, b"abc").unwrap();
        let h = hash_file(&p, "sha256").unwrap();
        assert_eq!(
            h,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn baseline_detects_modification_addition_removal() {
        let src = tempfile::tempdir().unwrap();
        std::fs::write(src.path().join("a.txt"), b"one").unwrap();
        std::fs::write(src.path().join("b.txt"), b"two").unwrap();

        let baseline_file = src.path().join("baseline.json");
        create_baseline(
            src.path().to_str().unwrap(),
            baseline_file.to_str().unwrap(),
        )
        .unwrap();

        // Modify a.txt, remove b.txt, add c.txt
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(src.path().join("a.txt"))
            .unwrap();
        f.write_all(b"one-changed").unwrap();
        drop(f);
        std::fs::remove_file(src.path().join("b.txt")).unwrap();
        std::fs::write(src.path().join("c.txt"), b"three").unwrap();

        let report = check_baseline(
            src.path().to_str().unwrap(),
            baseline_file.to_str().unwrap(),
        )
        .unwrap();
        assert!(report
            .findings
            .iter()
            .any(|f| f.title == "File modified since baseline" && f.detail == "a.txt"));
        assert!(report
            .findings
            .iter()
            .any(|f| f.title == "File removed since baseline" && f.detail == "b.txt"));
        assert!(report
            .findings
            .iter()
            .any(|f| f.title == "New file not in baseline" && f.detail == "c.txt"));
    }
}
