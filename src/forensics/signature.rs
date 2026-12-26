//! Ed25519 digital signatures for evidence/report integrity.
//!
//! Uses `ed25519-dalek` (audited, widely used) rather than a hand-rolled
//! signature scheme. Keys and signatures are stored as lowercase hex so
//! they're easy to inspect, diff, and paste without binary-safety concerns.

use std::path::Path;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;

use crate::error::{ToolError, ToolResult};
use crate::output::{Finding, Report, Severity};

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(s: &str) -> ToolResult<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err(ToolError::InvalidInput("hex string has odd length".into()));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16)
                .map_err(|e| ToolError::InvalidInput(format!("invalid hex: {e}")))
        })
        .collect()
}

pub fn keygen(output_prefix: &str) -> ToolResult<Report> {
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();

    let priv_path = format!("{output_prefix}.key");
    let pub_path = format!("{output_prefix}.pub");

    std::fs::write(&priv_path, to_hex(signing_key.to_bytes().as_slice()))?;
    std::fs::write(&pub_path, to_hex(verifying_key.to_bytes().as_slice()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&priv_path, std::fs::Permissions::from_mode(0o600))?;
    }

    let mut report = Report::new("forensics::signature::keygen", output_prefix);
    report.push(
        Finding::new(Severity::Info, "Private key written", priv_path.clone())
            .with_evidence("mode 600"),
    );
    report.push(Finding::new(Severity::High, "Keep the private key secret", "Anyone with this file can forge signatures that verify as yours. Treat it like a password."));
    report.push(Finding::new(Severity::Info, "Public key written", pub_path));
    Ok(report)
}

pub fn sign(path: &str, key_path: &str) -> ToolResult<Report> {
    let key_hex = std::fs::read_to_string(key_path)?;
    let key_bytes = from_hex(&key_hex)?;
    let key_arr: [u8; 32] = key_bytes.try_into().map_err(|_| {
        ToolError::InvalidInput("private key file must contain exactly 32 bytes of hex".into())
    })?;
    let signing_key = SigningKey::from_bytes(&key_arr);

    let data = std::fs::read(path)?;
    let signature: Signature = signing_key.sign(&data);

    let sig_path = format!("{path}.sig");
    std::fs::write(&sig_path, to_hex(&signature.to_bytes()))?;

    let mut report = Report::new("forensics::signature::sign", path);
    report.push(
        Finding::new(Severity::Info, "Signature written", sig_path)
            .with_evidence(to_hex(&signature.to_bytes())),
    );
    Ok(report)
}

pub fn verify(path: &str, signature_path: &str, pubkey_path: &str) -> ToolResult<Report> {
    let pub_hex = std::fs::read_to_string(pubkey_path)?;
    let pub_bytes = from_hex(&pub_hex)?;
    let pub_arr: [u8; 32] = pub_bytes.try_into().map_err(|_| {
        ToolError::InvalidInput("public key file must contain exactly 32 bytes of hex".into())
    })?;
    let verifying_key = VerifyingKey::from_bytes(&pub_arr)
        .map_err(|e| ToolError::InvalidInput(format!("invalid public key: {e}")))?;

    let sig_hex = std::fs::read_to_string(signature_path)?;
    let sig_bytes = from_hex(&sig_hex)?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
        ToolError::InvalidInput("signature file must contain exactly 64 bytes of hex".into())
    })?;
    let signature = Signature::from_bytes(&sig_arr);

    let data = std::fs::read(path)?;
    let mut report = Report::new("forensics::signature::verify", path);
    match verifying_key.verify(&data, &signature) {
        Ok(()) => report.push(Finding::new(Severity::Info, "Signature valid", "The file's contents match the signature under this public key.")),
        Err(_) => report.push(Finding::new(Severity::Critical, "Signature INVALID", "The file does not match this signature/key - it may have been altered, or the wrong key/signature was supplied.")),
    }
    Ok(report)
}

#[allow(dead_code)]
pub fn path_exists(p: &str) -> bool {
    Path::new(p).exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_then_verify_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("id").to_str().unwrap().to_string();
        keygen(&prefix).unwrap();

        let data_path = dir.path().join("evidence.txt");
        std::fs::write(&data_path, b"important forensic evidence").unwrap();

        sign(data_path.to_str().unwrap(), &format!("{prefix}.key")).unwrap();

        let report = verify(
            data_path.to_str().unwrap(),
            &format!("{}.sig", data_path.to_str().unwrap()),
            &format!("{prefix}.pub"),
        )
        .unwrap();
        assert!(report.findings.iter().any(|f| f.title == "Signature valid"));
    }

    #[test]
    fn tampered_file_fails_verification() {
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("id").to_str().unwrap().to_string();
        keygen(&prefix).unwrap();

        let data_path = dir.path().join("evidence.txt");
        std::fs::write(&data_path, b"original content").unwrap();
        sign(data_path.to_str().unwrap(), &format!("{prefix}.key")).unwrap();

        // Tamper after signing.
        std::fs::write(&data_path, b"tampered content").unwrap();

        let report = verify(
            data_path.to_str().unwrap(),
            &format!("{}.sig", data_path.to_str().unwrap()),
            &format!("{prefix}.pub"),
        )
        .unwrap();
        assert!(report
            .findings
            .iter()
            .any(|f| f.title == "Signature INVALID" && f.severity == Severity::Critical));
    }
}
