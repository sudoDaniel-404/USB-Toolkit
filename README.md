# USB-Toolkit

A portable, professional security toolkit written in Rust, intended to be run
from a USB drive by an authorized/ethical penetration tester or system
administrator auditing systems they own or are contracted to assess.

Published at [github.com/sudoDaniel-404/USB-Toolkit](https://github.com/sudoDaniel-404/USB-Toolkit).

It covers six areas: reconnaissance, network diagnostics, web security
checks, password hygiene, digital forensics, and local system auditing.

**Scope and ethics.** This tool is defensive/diagnostic/informational only.
It contains no exploitation, no credential brute-forcing or password
cracking, and no attack-capable network primitives (no deauth, no raw SYN
scanning, no packet injection). Every network probe it performs is a
plain, complete protocol exchange (a full TCP handshake, a normal DNS
query, a standard TLS handshake) - the same category of action a normal
client performs, just automated and reported on.

## Building

```sh
cargo build --release
./target/release/usbtoolkit --help
```

Requires Rust 1.75+ (`rustup` is the easiest way to get a current
toolchain: <https://rustup.rs>).

## Command reference

All commands share these global flags (place them before the module name):

| Flag | Effect |
|---|---|
| `--no-color` | disable ANSI color in table output |
| `--json` | print the report as JSON instead of a table |
| `--json-out FILE` | also write the report as JSON to a file |
| `--html-out FILE` | write a self-contained HTML report |

### `recon` - reconnaissance

```sh
usbtoolkit recon ip <ip-address>              # classify an IP, reverse-DNS (PTR) lookup
usbtoolkit recon dns <domain> -t A|AAAA|MX|TXT|NS|CNAME|PTR [--server <dns-ip>]
usbtoolkit recon whois <domain>                # IANA referral -> authoritative registry
usbtoolkit recon headers <url>                 # raw HTTP response headers
usbtoolkit recon tls <host> [-p 443]           # TLS handshake + certificate inspection
```

### `network` - network diagnostics

```sh
usbtoolkit network ping <host> [-c 4] [-P 80]  # TCP-connect reachability (no raw ICMP needed)
usbtoolkit network port <host> -p 1-1024       # multithreaded TCP connect-scan
usbtoolkit network interfaces                  # local NICs and their IPv4 addresses
usbtoolkit network routes                      # local routing table
```

### `web` - web security checks

```sh
usbtoolkit web cookies <url>                   # Secure/HttpOnly/SameSite audit
usbtoolkit web cors <url> [--origin <origin>]  # probes CORS reflection/credentials handling
usbtoolkit web headers <url>                   # CSP/HSTS/X-Frame-Options/etc. audit
usbtoolkit web tls <host> [-p 443]             # same engine as `recon tls`
```

### `password` - password hygiene

```sh
usbtoolkit password generate -l 24 -c 5        # cryptographically random passwords
usbtoolkit password strength "<password>"      # entropy estimate + weakness checks
usbtoolkit password hash "<password>"          # Argon2id hash (for storing credentials)
usbtoolkit password verify "<password>" <hash> # verify against an Argon2id hash
```

### `forensics` - digital forensics

```sh
usbtoolkit forensics metadata <path>                      # times, size, owner, perms
usbtoolkit forensics hash <path> -a sha256|sha1|md5        # file digest
usbtoolkit forensics baseline-create <dir> <out.json>      # integrity manifest (SHA-256)
usbtoolkit forensics baseline-check <dir> <baseline.json>  # detect added/removed/modified files
usbtoolkit forensics keygen <key-prefix>                   # Ed25519 keypair for signing evidence
usbtoolkit forensics sign <path> <key-file>                # sign a file
usbtoolkit forensics verify <path> <sig-file> <pubkey-file># verify a signature
usbtoolkit forensics logs <path> -k auth|generic           # scan a log for suspicious lines
```

### `system` - local system auditing

```sh
usbtoolkit system processes [-f <name-substring>]  # running processes
usbtoolkit system permissions <path> [-r]          # world-writable files, SUID/SGID binaries
usbtoolkit system listeners                        # local listening TCP/UDP sockets
usbtoolkit system firewall                         # best-effort nft/iptables/ufw summary
```

## Design notes

**Cryptography is never hand-rolled.** Password hashing (Argon2id),
random generation (OS CSPRNG via `rand`), file hashing (SHA-256/SHA-1/MD5),
digital signatures (Ed25519), and TLS itself all go through audited,
widely used crates (`argon2`, `rand`, `sha2`/`sha1`/`md-5`,
`ed25519-dalek`, `rustls`, `x509-parser`). MD5/SHA-1 are offered only for
legacy-manifest compatibility and are explicitly flagged as broken for any
adversarial-integrity use.

**Protocol logic is hand-rolled.** The DNS client (`recon::dns`) encodes
and parses raw RFC 1035 wire-format messages itself, including name
compression pointers. The WHOIS client (`recon::whois`) speaks RFC 3912
directly (connect to TCP/43, send the query line, read to EOF) and
performs the IANA-referral-then-authoritative-registry lookup pattern
rather than hardcoding one server. The minimal HTTP/1.1 client
(`netutil`) is also hand-written. This is deliberate: these are simple,
well-specified protocols, and writing them directly keeps the tool
free of a large dependency surface for logic this project can own and
test precisely.

**TLS inspection design.** `recon::tls` (reused by `web::tls`) performs
*two* handshakes against the target: one with a permissive certificate
verifier so the tool can retrieve and display certificate details even for
self-signed or internally-issued certificates (a real need when auditing
internal infrastructure - the same reason `openssl s_client`/`curl -k`
exist), and a second with the standard public trust store
(`webpki-roots`) purely to report whether the certificate validates
against public CAs. The permissive verifier still performs genuine
cryptographic signature verification of the handshake itself via rustls's
crypto provider; it only skips the chain-of-trust check, never signature
math - so it never creates a false sense of a "secure" connection, it
only allows *inspection* to proceed.

**Port scanning** is plain TCP-connect only (`nc -z` style) - no raw
SYN/stealth scanning, which needs elevated privileges and sits closer to
an offensive tool than this project's defensive/diagnostic scope allows.

## Testing

All 58 unit/integration tests run against real local infrastructure this
project spins up itself, not just compile-time checks:

- the DNS client against a hand-written fake UDP DNS server (full
  query/response wire-format round-trip);
- the WHOIS client against a local TCP/43 fake server;
- the HTTP client against a local plain-HTTP server;
- the TLS/certificate inspector against a **real local TLS server**
  (`openssl s_server` with a freshly generated self-signed certificate) -
  this exercises the actual rustls handshake and x509-parser certificate
  parsing end-to-end, not a mock;
- the port scanner and ping/reachability check against real local
  listening sockets (some open, some deliberately closed);
- filesystem/process/permission checks against the real local filesystem
  and process table;
- `system listeners`/`system routes`/`system firewall` against this
  machine's real `/proc/net/*` and `iptables`/`nft` state.

```sh
cargo fmt --check
cargo clippy --all-targets
cargo test
cargo build --release
```

**Honest disclosure:** live queries against real internet hosts (a public
domain's DNS/WHOIS/TLS, a public website's headers) were not possible to
exercise from the sandbox this tool was built in - outbound network
access there is restricted by policy, independent of this tool's own
code. The protocol logic itself is standards-correct and has been
validated end-to-end against real local servers speaking the same wire
protocols (see above); only testing against the live public internet was
unavailable here. Run it against a real target to confirm, and please
report back if anything needs adjustment.

## Project layout

```
src/
  main.rs, app.rs, cli.rs, config.rs, error.rs, output.rs, netutil.rs
  recon/      ip.rs, dns.rs, whois.rs, headers.rs, tls.rs
  network/    ping.rs, port.rs, interfaces.rs, routes.rs
  web/        cookies.rs, cors.rs, headers.rs, tls.rs
  password/   generator.rs, strength.rs, hash.rs
  forensics/  metadata.rs, integrity.rs, signature.rs, logs.rs
  system/     processes.rs, permissions.rs, listeners.rs, firewall.rs
  reports/    html.rs, json.rs
```

`netutil.rs` (shared HTTP(S) client + URL parsing) and the top-level
`app.rs`/`config.rs`/`output.rs` (shared CLI dispatch and report
formatting) were added beyond the originally sketched layout - the rest
of the module tree matches it exactly.

## License

MIT. See `LICENSE`.
