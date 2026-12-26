//! Shared minimal HTTP/HTTPS client and URL parsing used by both the
//! `recon` and `web` modules (header fetching, cookie/CORS inspection).
//!
//! Hand-rolled HTTP/1.1 request/response handling (no `reqwest`/`hyper`),
//! consistent with this project's approach of writing protocol logic
//! itself. TLS itself is NOT hand-rolled - it uses `rustls`, an audited
//! TLS implementation, since hand-rolling TLS is a cryptography task and
//! this project's rule is: never hand-roll crypto.
//!
//! The URL parser only covers the common case (scheme://host[:port][/path[?query]]);
//! it does not handle userinfo, IDNA, or IPv6 literal `[::1]` hosts. That is
//! an adequate match for a recon/security-auditing CLI's scope, and is
//! documented here rather than silently assumed.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use crate::error::{ToolError, ToolResult};

pub struct ParsedUrl {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

pub fn parse_url(url: &str) -> ToolResult<ParsedUrl> {
    let (scheme, rest) = url.split_once("://").ok_or_else(|| {
        ToolError::InvalidInput(format!(
            "'{url}' is missing a scheme (expected http:// or https://)"
        ))
    })?;
    let https = match scheme.to_lowercase().as_str() {
        "https" => true,
        "http" => false,
        other => {
            return Err(ToolError::InvalidInput(format!(
                "unsupported scheme '{other}' (expected http or https)"
            )))
        }
    };

    let (authority, path_and_query) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    let path_and_query = if path_and_query.is_empty() {
        "/".to_string()
    } else {
        path_and_query
    };

    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => {
            let port: u16 = p
                .parse()
                .map_err(|_| ToolError::InvalidInput(format!("invalid port in '{authority}'")))?;
            (h.to_string(), port)
        }
        _ => (authority.to_string(), if https { 443 } else { 80 }),
    };

    if host.is_empty() {
        return Err(ToolError::InvalidInput(format!("'{url}' has no host")));
    }

    Ok(ParsedUrl {
        https,
        host,
        port,
        path_and_query,
    })
}

pub struct HttpResponse {
    pub status_code: u16,
    pub status_line: String,
    /// Headers in the order received; a name may repeat (e.g. Set-Cookie).
    pub headers: Vec<(String, String)>,
    /// First ~2000 bytes of the response body. Reserved for future modules
    /// (e.g. detecting a login form, a WAF block page, or a default
    /// install page) - not read by any module yet.
    #[allow(dead_code)]
    pub body_snippet: String,
}

impl HttpResponse {
    pub fn header_all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.header_all(name).into_iter().next()
    }
}

fn tls_connect(
    host: &str,
    port: u16,
    timeout_ms: u64,
) -> ToolResult<rustls::StreamOwned<rustls::ClientConnection, TcpStream>> {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ToolError::Network(format!("TLS config error: {e}")))?
        .with_root_certificates(root_store)
        .with_no_client_auth();

    let server_name = rustls_pki_types::ServerName::try_from(host.to_string()).map_err(|e| {
        ToolError::InvalidInput(format!("'{host}' is not a valid DNS name for TLS SNI: {e}"))
    })?;
    let conn = rustls::ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| ToolError::Network(format!("TLS setup failed: {e}")))?;

    let sock = TcpStream::connect((host, port))
        .map_err(|e| ToolError::Network(format!("could not connect to {host}:{port} - {e}")))?;
    sock.set_read_timeout(Some(Duration::from_millis(timeout_ms)))?;
    sock.set_write_timeout(Some(Duration::from_millis(timeout_ms)))?;

    Ok(rustls::StreamOwned::new(conn, sock))
}

const MAX_BODY_BYTES: usize = 1_000_000;

fn read_all_capped<R: Read>(mut r: R) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = match r.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(e),
        };
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() >= MAX_BODY_BYTES {
            break;
        }
    }
    Ok(buf)
}

fn parse_http_bytes(raw: &[u8]) -> ToolResult<HttpResponse> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| {
            ToolError::Parse("response has no end-of-headers marker (\\r\\n\\r\\n)".into())
        })?;
    let header_text = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let body = &raw[(header_end + 4).min(raw.len())..];

    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().unwrap_or_default().to_string();
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| {
            ToolError::Parse(format!("could not parse status code from '{status_line}'"))
        })?;

    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    let body_snippet = String::from_utf8_lossy(&body[..body.len().min(2000)]).to_string();

    Ok(HttpResponse {
        status_code,
        status_line,
        headers,
        body_snippet,
    })
}

/// Performs a single GET request against `url`, following no redirects
/// (the caller sees the raw response, including any 3xx - redirect
/// handling is a security-relevant decision best left visible, not hidden).
pub fn get(url: &str, timeout_ms: u64) -> ToolResult<HttpResponse> {
    get_with_header(url, timeout_ms, None)
}

/// Same as `get`, but allows adding one extra request header (used by
/// `web::cors` to send a specific `Origin:`).
pub fn get_with_header(
    url: &str,
    timeout_ms: u64,
    extra_header: Option<(&str, &str)>,
) -> ToolResult<HttpResponse> {
    let parsed = parse_url(url)?;
    let mut request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: usbtoolkit/1.0 (+security audit tool)\r\nAccept: */*\r\nConnection: close\r\n",
        parsed.path_and_query, parsed.host
    );
    if let Some((k, v)) = extra_header {
        request.push_str(&format!("{k}: {v}\r\n"));
    }
    request.push_str("\r\n");

    let raw = if parsed.https {
        let mut stream = tls_connect(&parsed.host, parsed.port, timeout_ms)?;
        stream.write_all(request.as_bytes())?;
        read_all_capped(&mut stream)?
    } else {
        let mut stream = TcpStream::connect((parsed.host.as_str(), parsed.port)).map_err(|e| {
            ToolError::Network(format!(
                "could not connect to {}:{} - {e}",
                parsed.host, parsed.port
            ))
        })?;
        stream.set_read_timeout(Some(Duration::from_millis(timeout_ms)))?;
        stream.set_write_timeout(Some(Duration::from_millis(timeout_ms)))?;
        stream.write_all(request.as_bytes())?;
        read_all_capped(&mut stream)?
    };

    parse_http_bytes(&raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_simple_https_url() {
        let p = parse_url("https://example.com/path?x=1").unwrap();
        assert!(p.https);
        assert_eq!(p.host, "example.com");
        assert_eq!(p.port, 443);
        assert_eq!(p.path_and_query, "/path?x=1");
    }

    #[test]
    fn parses_http_url_with_explicit_port_and_no_path() {
        let p = parse_url("http://localhost:8080").unwrap();
        assert!(!p.https);
        assert_eq!(p.host, "localhost");
        assert_eq!(p.port, 8080);
        assert_eq!(p.path_and_query, "/");
    }

    #[test]
    fn rejects_missing_scheme() {
        assert!(parse_url("example.com/path").is_err());
    }

    #[test]
    fn plain_http_get_against_local_server() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSet-Cookie: a=1; Secure\r\nSet-Cookie: b=2\r\nContent-Length: 2\r\n\r\nhi")
                .unwrap();
        });

        let resp = get(&format!("http://127.0.0.1:{port}/"), 1000).unwrap();
        assert_eq!(resp.status_code, 200);
        assert_eq!(resp.header_all("Set-Cookie").len(), 2);
        assert_eq!(resp.body_snippet, "hi");
        server.join().unwrap();
    }
}
