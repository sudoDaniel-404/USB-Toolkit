//! Command-line interface definition (clap derive).
//!
//! The tool is organized as `usbtoolkit <module> <command> [args]`, mirroring
//! the module layout: recon, network, web, password, forensics, system.

use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "usbtoolkit",
    version,
    about = "Portable security toolkit for authorized penetration testing and system auditing",
    long_about = "USB-Toolkit: a portable, professional security toolkit intended for use by \
authorized/ethical security testers on systems they own or are contracted to assess. \
It performs reconnaissance, network diagnostics, web security checks, password hygiene \
operations, digital forensics, and local system auditing. It contains no exploitation, \
brute-force, or unauthorized-access functionality."
)]
pub struct Cli {
    /// Disable ANSI color even on a terminal
    #[arg(long, global = true)]
    pub no_color: bool,

    /// Print the report as JSON to stdout instead of a human table
    #[arg(long, global = true)]
    pub json: bool,

    /// Write the report as JSON to this file (in addition to stdout output)
    #[arg(long, global = true, value_name = "FILE")]
    pub json_out: Option<String>,

    /// Write the report as a self-contained HTML file
    #[arg(long, global = true, value_name = "FILE")]
    pub html_out: Option<String>,

    #[command(subcommand)]
    pub module: Module,
}

#[derive(Subcommand, Debug)]
pub enum Module {
    /// Reconnaissance: IP info, DNS, WHOIS, HTTP headers, TLS certificates
    #[command(subcommand)]
    Recon(ReconCmd),
    /// Network diagnostics: ping, port scan, interfaces, routes
    #[command(subcommand)]
    Network(NetworkCmd),
    /// Web security checks: cookies, CORS, headers, TLS
    #[command(subcommand)]
    Web(WebCmd),
    /// Password hygiene: generation, strength checking, hashing
    #[command(subcommand)]
    Password(PasswordCmd),
    /// Digital forensics: metadata, integrity hashing, signatures, log scanning
    #[command(subcommand)]
    Forensics(ForensicsCmd),
    /// Local system security auditing: processes, permissions, listeners, firewall
    #[command(subcommand)]
    System(SystemCmd),
}

#[derive(Subcommand, Debug)]
pub enum ReconCmd {
    /// Show information about an IP address (version, private/public, PTR)
    Ip { target: String },
    /// Query DNS records for a domain
    Dns {
        domain: String,
        #[arg(short = 't', long = "type", default_value = "A")]
        record_type: String,
        /// DNS server to query (default: system resolver from /etc/resolv.conf)
        #[arg(short, long)]
        server: Option<String>,
        #[arg(long, default_value_t = 3000)]
        timeout_ms: u64,
    },
    /// WHOIS lookup for a domain (TCP port 43)
    Whois {
        domain: String,
        #[arg(long, default_value_t = 3000)]
        timeout_ms: u64,
    },
    /// Fetch and display HTTP response headers for a URL
    Headers {
        url: String,
        #[arg(long, default_value_t = 5000)]
        timeout_ms: u64,
    },
    /// Perform a TLS handshake and inspect the certificate chain
    Tls {
        host: String,
        #[arg(short, long, default_value_t = 443)]
        port: u16,
        #[arg(long, default_value_t = 5000)]
        timeout_ms: u64,
    },
}

#[derive(Subcommand, Debug)]
pub enum NetworkCmd {
    /// Check host reachability (TCP-connect based; no raw ICMP socket required)
    Ping {
        host: String,
        #[arg(short, long, default_value_t = 4)]
        count: u32,
        #[arg(short = 'P', long, default_value_t = 80)]
        probe_port: u16,
        #[arg(long, default_value_t = 2000)]
        timeout_ms: u64,
    },
    /// Scan TCP ports on a host
    Port {
        host: String,
        /// Port list/ranges, e.g. "22,80,443,8000-8100"
        #[arg(short, long, default_value = "1-1024")]
        ports: String,
        #[arg(long, default_value_t = 300)]
        timeout_ms: u64,
        #[arg(short, long, default_value_t = 100)]
        threads: usize,
    },
    /// List local network interfaces and their addresses
    Interfaces,
    /// Show the local routing table (best-effort, platform-dependent)
    Routes,
}

#[derive(Subcommand, Debug)]
pub enum WebCmd {
    /// Fetch a URL and audit Set-Cookie flags (Secure/HttpOnly/SameSite)
    Cookies { url: String },
    /// Probe a URL's CORS policy
    Cors {
        url: String,
        #[arg(long, default_value = "https://evil.example.com")]
        origin: String,
    },
    /// Audit security-relevant HTTP response headers
    Headers { url: String },
    /// Inspect the TLS configuration of a web host
    Tls {
        host: String,
        #[arg(short, long, default_value_t = 443)]
        port: u16,
    },
}

#[derive(Subcommand, Debug)]
pub enum PasswordCmd {
    /// Generate cryptographically random passwords
    Generate {
        #[arg(short, long, default_value_t = 20)]
        length: usize,
        #[arg(short, long, default_value_t = 1)]
        count: usize,
        #[arg(long)]
        no_symbols: bool,
        #[arg(long)]
        no_digits: bool,
    },
    /// Check the strength of a password
    Strength { password: String },
    /// Hash a password with Argon2id
    Hash { password: String },
    /// Verify a password against an Argon2 hash
    Verify { password: String, hash: String },
}

#[derive(Subcommand, Debug)]
pub enum ForensicsCmd {
    /// Show filesystem metadata for a file (times, size, permissions)
    Metadata { path: String },
    /// Compute cryptographic hashes of a file
    Hash {
        path: String,
        #[arg(short, long, default_value = "sha256")]
        algo: String,
    },
    /// Create an integrity baseline (hash manifest) of a directory tree
    BaselineCreate { dir: String, output: String },
    /// Check a directory tree against a previously created baseline
    BaselineCheck { dir: String, baseline: String },
    /// Generate an Ed25519 keypair for signing evidence/reports
    Keygen { output_prefix: String },
    /// Sign a file with an Ed25519 private key
    Sign { path: String, key: String },
    /// Verify a file's Ed25519 signature
    Verify {
        path: String,
        signature: String,
        pubkey: String,
    },
    /// Scan a log file for suspicious patterns (auth failures, etc.)
    Logs {
        path: String,
        #[arg(short = 'k', long, default_value = "auth")]
        kind: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum SystemCmd {
    /// List running processes
    Processes {
        #[arg(short, long)]
        filter: Option<String>,
    },
    /// Audit filesystem permissions (world-writable files, SUID/SGID binaries)
    Permissions {
        path: String,
        #[arg(short, long)]
        recursive: bool,
    },
    /// List local listening sockets (TCP/UDP)
    Listeners,
    /// Show a best-effort summary of local firewall rules
    Firewall,
}
