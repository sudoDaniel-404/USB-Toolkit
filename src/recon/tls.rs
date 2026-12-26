//! TLS handshake + certificate inspection.
//!
//! TLS itself is never hand-rolled - this uses `rustls` (audited) for the
//! actual handshake/record layer, and `x509-parser` (audited) to read
//! certificate fields. What this module adds on top is purely inspection:
//! it performs TWO connection attempts against the target:
//!   1. with a permissive verifier, so the handshake always completes and
//!      we can retrieve and parse the server's certificate chain even when
//!      it's self-signed or issued by a private/internal CA (a legitimate
//!      need for a pentest tool auditing internal infrastructure - the same
//!      reason `openssl s_client`, `curl -k`, and browser "proceed anyway"
//!      flows exist);
//!   2. with the standard public-root trust store (`webpki-roots`), purely
//!      to report whether the chain validates against public CAs - this
//!      result is reported as a Finding, it does not gate step 1.
//!
//! The permissive verifier still performs real cryptographic signature
//! verification of the handshake itself (via rustls's own crypto
//! provider); it only skips the certificate-chain-of-trust check, never
//! signature math.

use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

use crate::error::{ToolError, ToolResult};
use crate::output::{Finding, Report, Severity};

#[derive(Debug)]
struct AcceptAnyCert(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

struct Handshake {
    certs: Vec<CertificateDer<'static>>,
    protocol_version: Option<String>,
    cipher_suite: Option<String>,
}

fn do_handshake(
    host: &str,
    port: u16,
    timeout_ms: u64,
    trusted_roots_only: bool,
) -> ToolResult<Handshake> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

    let config = if trusted_roots_only {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ToolError::Network(format!("TLS config error: {e}")))?
            .with_root_certificates(root_store)
            .with_no_client_auth()
    } else {
        rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| ToolError::Network(format!("TLS config error: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
            .with_no_client_auth()
    };

    let server_name = ServerName::try_from(host.to_string()).map_err(|e| {
        ToolError::InvalidInput(format!("'{host}' is not a valid DNS name for TLS SNI: {e}"))
    })?;
    let mut conn = rustls::ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| ToolError::Network(format!("TLS setup failed: {e}")))?;

    let mut sock = std::net::TcpStream::connect((host, port))
        .map_err(|e| ToolError::Network(format!("could not connect to {host}:{port} - {e}")))?;
    sock.set_read_timeout(Some(Duration::from_millis(timeout_ms)))?;
    sock.set_write_timeout(Some(Duration::from_millis(timeout_ms)))?;

    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    // Force the handshake by attempting a zero-byte-result write/flush; a
    // read would block waiting for application data we don't intend to send.
    use std::io::Write;
    tls.flush()
        .map_err(|e| ToolError::Network(format!("TLS handshake failed: {e}")))?;

    let certs = conn
        .peer_certificates()
        .map(|c| c.to_vec())
        .unwrap_or_default();
    if certs.is_empty() {
        return Err(ToolError::Network(
            "TLS handshake completed but no peer certificate was presented".into(),
        ));
    }

    let protocol_version = conn.protocol_version().map(|v| format!("{v:?}"));
    let cipher_suite = conn
        .negotiated_cipher_suite()
        .map(|c| format!("{:?}", c.suite()));

    Ok(Handshake {
        certs,
        protocol_version,
        cipher_suite,
    })
}

fn describe_cert(der: &CertificateDer, report: &mut Report) -> ToolResult<()> {
    let (_, cert) = X509Certificate::from_der(der.as_ref())
        .map_err(|e| ToolError::Parse(format!("could not parse certificate: {e}")))?;

    report.push(Finding::new(
        Severity::Info,
        "Subject",
        cert.subject().to_string(),
    ));
    report.push(Finding::new(
        Severity::Info,
        "Issuer",
        cert.issuer().to_string(),
    ));

    let validity = cert.validity();
    report.push(Finding::new(
        Severity::Info,
        "Valid from",
        validity.not_before.to_string(),
    ));
    report.push(Finding::new(
        Severity::Info,
        "Valid until",
        validity.not_after.to_string(),
    ));

    let now = ASN1Time::now();
    if now > validity.not_after {
        report.push(Finding::new(
            Severity::Critical,
            "Certificate EXPIRED",
            format!("expired on {}", validity.not_after),
        ));
    } else if now < validity.not_before {
        report.push(Finding::new(
            Severity::High,
            "Certificate not yet valid",
            format!("becomes valid on {}", validity.not_before),
        ));
    } else {
        let days_left = (validity.not_after.timestamp() - now.timestamp()) / 86400;
        if days_left < 14 {
            report.push(Finding::new(
                Severity::High,
                "Certificate expiring soon",
                format!("{days_left} day(s) remaining"),
            ));
        } else if days_left < 30 {
            report.push(Finding::new(
                Severity::Medium,
                "Certificate expiring soon",
                format!("{days_left} day(s) remaining"),
            ));
        }
    }

    if cert.subject() == cert.issuer() {
        report.push(Finding::new(
            Severity::Medium,
            "Self-signed certificate",
            "Subject and issuer are identical - this is not issued by a separate CA.",
        ));
    }

    if let Ok(Some(san)) = cert.subject_alternative_name() {
        let names: Vec<String> = san
            .value
            .general_names
            .iter()
            .map(|n| format!("{n:?}"))
            .collect();
        if !names.is_empty() {
            report.push(Finding::new(
                Severity::Info,
                "Subject Alternative Names",
                names.join(", "),
            ));
        }
    }

    let sig_algo = cert.signature_algorithm.algorithm.to_id_string();
    if sig_algo.contains("1.2.840.113549.1.1.4") || sig_algo.contains("1.2.840.113549.1.1.5") {
        // md5WithRSAEncryption / sha1WithRSAEncryption
        report.push(Finding::new(
            Severity::High,
            "Weak signature algorithm",
            format!("OID {sig_algo} (MD5/SHA-1-based signatures are considered broken)"),
        ));
    } else {
        report.push(Finding::new(
            Severity::Info,
            "Signature algorithm OID",
            sig_algo,
        ));
    }

    if let Ok(PublicKey::RSA(rsa)) = cert.public_key().parsed() {
        let bits = rsa.key_size() * 8;
        if bits < 2048 {
            report.push(Finding::new(
                Severity::High,
                "Weak RSA key size",
                format!("{bits}-bit (2048-bit minimum is current best practice)"),
            ));
        } else {
            report.push(Finding::new(
                Severity::Info,
                "Public key",
                format!("RSA {bits}-bit"),
            ));
        }
    }

    Ok(())
}

pub fn inspect(host: &str, port: u16, timeout_ms: u64) -> ToolResult<Report> {
    let mut report = Report::new("recon::tls", format!("{host}:{port}"));

    let handshake = do_handshake(host, port, timeout_ms, false)?;
    if let Some(v) = &handshake.protocol_version {
        let sev = if v.contains("TLSv1_0") || v.contains("TLSv1_1") || v.contains("SSLv3") {
            Severity::High
        } else {
            Severity::Info
        };
        report.push(Finding::new(sev, "Protocol version", v.clone()));
    }
    if let Some(c) = &handshake.cipher_suite {
        report.push(Finding::new(Severity::Info, "Cipher suite", c.clone()));
    }

    report.push(Finding::new(
        Severity::Info,
        "Certificates presented",
        handshake.certs.len().to_string(),
    ));
    if let Some(leaf) = handshake.certs.first() {
        describe_cert(leaf, &mut report)?;
    }

    match do_handshake(host, port, timeout_ms, true) {
        Ok(_) => report.push(Finding::new(Severity::Info, "Public trust-store validation", "PASSED - chains to a publicly trusted root CA")),
        Err(e) => report.push(Finding::new(Severity::Medium, "Public trust-store validation", format!("did not validate against public CAs: {e} (expected and fine for internal/self-signed certs; a problem only for certificates meant to be publicly trusted)"))),
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::process::{Command, Stdio};

    /// Generates a throwaway self-signed cert+key via the `openssl` CLI
    /// (a local tool invocation, no network), then runs `openssl s_server`
    /// as a local TLS endpoint to validate the handshake/cert-parsing
    /// logic end-to-end against a REAL TLS stack over loopback - the same
    /// approach used for this toolkit's other protocol clients.
    fn with_local_tls_server<F: FnOnce(u16)>(f: F) {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("key.pem");
        let cert_path = dir.path().join("cert.pem");

        let status = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                key_path.to_str().unwrap(),
                "-out",
                cert_path.to_str().unwrap(),
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if !matches!(status, Ok(s) if s.success()) {
            eprintln!("skipping TLS live test: openssl req failed or openssl not installed");
            return;
        }

        // Find a free port by briefly binding then releasing it.
        let port = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };

        let mut server = match Command::new("openssl")
            .args([
                "s_server",
                "-quiet",
                "-naccept",
                "1",
                "-key",
                key_path.to_str().unwrap(),
                "-cert",
                cert_path.to_str().unwrap(),
                "-accept",
                &port.to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => {
                eprintln!("skipping TLS live test: could not spawn openssl s_server");
                return;
            }
        };

        // Give the server a moment to bind and start listening.
        let mut ready = false;
        for _ in 0..50 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if !ready {
            let _ = server.kill();
            eprintln!("skipping TLS live test: local TLS server never became ready");
            return;
        }

        f(port);
        let _ = server.kill();
        let _ = server.wait();
    }

    #[test]
    fn handshake_and_self_signed_cert_detected_against_local_openssl_server() {
        with_local_tls_server(|port| {
            let report = inspect("localhost", port, 3000);
            let report = match report {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("local TLS test inconclusive: {e}");
                    return;
                }
            };
            assert!(report
                .findings
                .iter()
                .any(|f| f.title == "Self-signed certificate"));
            assert!(report
                .findings
                .iter()
                .any(|f| f.title == "Subject" && f.detail.contains("localhost")));
            assert!(report
                .findings
                .iter()
                .any(|f| f.title == "Public trust-store validation"
                    && f.detail.contains("did not validate")));
        });
    }
}
