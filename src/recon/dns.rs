//! A minimal, hand-rolled DNS-over-UDP client (RFC 1035 wire format).
//!
//! Supports the record types this toolkit needs (A, AAAA, MX, TXT, NS,
//! CNAME) over a single UDP query/response - no recursion-server library,
//! no external DNS crate. This is exactly the kind of protocol logic this
//! project writes from scratch rather than depending on a crate for.

use std::net::UdpSocket;
use std::time::Duration;

use crate::error::{ToolError, ToolResult};
use crate::output::{Finding, Report, Severity};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::upper_case_acronyms)]
pub enum RecordType {
    A,
    AAAA,
    Mx,
    Txt,
    Ns,
    Cname,
    Ptr,
}

impl RecordType {
    fn code(self) -> u16 {
        match self {
            RecordType::A => 1,
            RecordType::Ns => 2,
            RecordType::Cname => 5,
            RecordType::Ptr => 12,
            RecordType::Mx => 15,
            RecordType::Txt => 16,
            RecordType::AAAA => 28,
        }
    }

    pub fn parse(s: &str) -> ToolResult<Self> {
        match s.to_uppercase().as_str() {
            "A" => Ok(RecordType::A),
            "AAAA" => Ok(RecordType::AAAA),
            "MX" => Ok(RecordType::Mx),
            "TXT" => Ok(RecordType::Txt),
            "NS" => Ok(RecordType::Ns),
            "CNAME" => Ok(RecordType::Cname),
            "PTR" => Ok(RecordType::Ptr),
            other => Err(ToolError::InvalidInput(format!(
                "unsupported record type '{other}' (expected A, AAAA, MX, TXT, NS, CNAME, or PTR)"
            ))),
        }
    }

    fn from_code(c: u16) -> Option<Self> {
        match c {
            1 => Some(RecordType::A),
            2 => Some(RecordType::Ns),
            5 => Some(RecordType::Cname),
            12 => Some(RecordType::Ptr),
            15 => Some(RecordType::Mx),
            16 => Some(RecordType::Txt),
            28 => Some(RecordType::AAAA),
            _ => None,
        }
    }
}

fn encode_name(name: &str, buf: &mut Vec<u8>) {
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
}

/// Builds a single-question DNS query packet. Returns (packet, chosen id).
fn build_query(domain: &str, qtype: RecordType) -> (Vec<u8>, u16) {
    let id: u16 = rand::random();
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // flags: standard query, recursion desired
    buf.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    buf.extend_from_slice(&0u16.to_be_bytes()); // ancount
    buf.extend_from_slice(&0u16.to_be_bytes()); // nscount
    buf.extend_from_slice(&0u16.to_be_bytes()); // arcount
    encode_name(domain, &mut buf);
    buf.extend_from_slice(&qtype.code().to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // class IN
    (buf, id)
}

/// Reads a (possibly compressed, via pointer) name starting at `pos`.
/// Returns (name, next_offset_after_name_in_original_stream).
fn read_name(packet: &[u8], pos: usize) -> ToolResult<(String, usize)> {
    let mut labels = Vec::new();
    let mut cursor = pos;
    let mut jumped = false;
    let mut end_pos = pos;
    let mut hops = 0;

    loop {
        hops += 1;
        if hops > 128 {
            return Err(ToolError::Parse("DNS name compression pointer loop".into()));
        }
        let len = *packet
            .get(cursor)
            .ok_or_else(|| ToolError::Parse("truncated DNS name".into()))?
            as usize;
        if len == 0 {
            if !jumped {
                end_pos = cursor + 1;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            let b2 = *packet
                .get(cursor + 1)
                .ok_or_else(|| ToolError::Parse("truncated DNS pointer".into()))?
                as usize;
            let offset = ((len & 0x3F) << 8) | b2;
            if !jumped {
                end_pos = cursor + 2;
            }
            jumped = true;
            cursor = offset;
            continue;
        }
        let start = cursor + 1;
        let end = start + len;
        let label = packet
            .get(start..end)
            .ok_or_else(|| ToolError::Parse("truncated DNS label".into()))?;
        labels.push(String::from_utf8_lossy(label).to_string());
        cursor = end;
    }

    Ok((labels.join("."), end_pos))
}

pub struct Answer {
    pub rtype: RecordType,
    pub data: String,
}

fn parse_response(packet: &[u8], expected_id: u16) -> ToolResult<Vec<Answer>> {
    if packet.len() < 12 {
        return Err(ToolError::Parse("DNS response too short".into()));
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    if id != expected_id {
        return Err(ToolError::Parse(
            "DNS response ID mismatch (possible spoofed/stray packet)".into(),
        ));
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let rcode = flags & 0x000F;
    if rcode != 0 {
        let msg = match rcode {
            1 => "format error",
            2 => "server failure",
            3 => "name does not exist (NXDOMAIN)",
            4 => "not implemented",
            5 => "query refused",
            _ => "unknown error",
        };
        return Err(ToolError::NotFound(format!(
            "DNS server returned rcode {rcode}: {msg}"
        )));
    }

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;

    let mut pos = 12;
    for _ in 0..qdcount {
        let (_, next) = read_name(packet, pos)?;
        pos = next + 4; // qtype(2) + qclass(2)
    }

    let mut answers = Vec::new();
    for _ in 0..ancount {
        let (_, next) = read_name(packet, pos)?;
        pos = next;
        if pos + 10 > packet.len() {
            break;
        }
        let rtype_code = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rdlength = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        let rdata_start = pos + 10;
        let rdata_end = rdata_start + rdlength;
        if rdata_end > packet.len() {
            break;
        }
        let rdata = &packet[rdata_start..rdata_end];

        if let Some(rtype) = RecordType::from_code(rtype_code) {
            let data = match rtype {
                RecordType::A if rdata.len() == 4 => {
                    format!("{}.{}.{}.{}", rdata[0], rdata[1], rdata[2], rdata[3])
                }
                RecordType::AAAA if rdata.len() == 16 => {
                    let groups: Vec<String> = (0..8)
                        .map(|i| {
                            format!("{:x}", u16::from_be_bytes([rdata[i * 2], rdata[i * 2 + 1]]))
                        })
                        .collect();
                    groups.join(":")
                }
                RecordType::Ns | RecordType::Cname | RecordType::Ptr => {
                    read_name(packet, rdata_start)
                        .map(|(n, _)| n)
                        .unwrap_or_default()
                }
                RecordType::Mx if rdata.len() >= 2 => {
                    let pref = u16::from_be_bytes([rdata[0], rdata[1]]);
                    let (name, _) = read_name(packet, rdata_start + 2)?;
                    format!("{pref} {name}")
                }
                RecordType::Txt => {
                    let mut out = String::new();
                    let mut i = 0;
                    while i < rdata.len() {
                        let len = rdata[i] as usize;
                        i += 1;
                        if i + len > rdata.len() {
                            break;
                        }
                        out.push_str(&String::from_utf8_lossy(&rdata[i..i + len]));
                        i += len;
                    }
                    out
                }
                _ => format!("<{} bytes of record data>", rdata.len()),
            };
            answers.push(Answer { rtype, data });
        }
        pos = rdata_end;
    }

    Ok(answers)
}

/// Resolve the default DNS server from `/etc/resolv.conf` (Unix). Falls
/// back to a common public resolver only if the file can't be read at all.
fn default_server() -> String {
    if let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in content.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("nameserver") {
                let ip = rest.trim();
                if !ip.is_empty() {
                    return ip.to_string();
                }
            }
        }
    }
    "1.1.1.1".to_string()
}

pub fn query(
    domain: &str,
    rtype: RecordType,
    server: Option<&str>,
    timeout_ms: u64,
) -> ToolResult<Report> {
    let server = server.map(|s| s.to_string()).unwrap_or_else(default_server);
    let mut report = Report::new(
        format!("recon::dns::{domain}"),
        format!("{domain} ({server})"),
    );

    let (query_bytes, id) = build_query(domain, rtype);

    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.set_read_timeout(Some(Duration::from_millis(timeout_ms)))?;
    socket
        .connect((server.as_str(), 53))
        .map_err(|e| ToolError::Network(format!("could not reach DNS server {server}:53 - {e}")))?;
    socket
        .send(&query_bytes)
        .map_err(|e| ToolError::Network(format!("failed to send DNS query to {server}: {e}")))?;

    let mut buf = [0u8; 4096];
    let n = socket.recv(&mut buf).map_err(|e| {
        ToolError::Network(format!(
            "no response from {server}:53 within {timeout_ms}ms - {e}"
        ))
    })?;

    let answers = parse_response(&buf[..n], id)?;
    if answers.is_empty() {
        report.push(Finding::new(
            Severity::Medium,
            "No records found",
            format!("{domain} has no {rtype:?} records (or the zone has no answer for this query)"),
        ));
    } else {
        for a in &answers {
            report.push(
                Finding::new(
                    Severity::Info,
                    format!("{:?} record", a.rtype),
                    a.data.clone(),
                )
                .with_evidence(a.data.clone()),
            );
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket as StdUdp;

    /// Spin up a tiny local UDP server that behaves like a real DNS server
    /// for exactly one A-record answer, to validate the wire-format
    /// encode/decode logic end-to-end without touching the real internet.
    fn run_fake_dns_server() -> (StdUdp, u16) {
        let server = StdUdp::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        (server, port)
    }

    #[test]
    fn name_encoding_roundtrips_through_read_name() {
        let mut buf = Vec::new();
        encode_name("example.com", &mut buf);
        buf.push(0xAA); // sentinel trailing byte, to ensure we stop at the right place
        let (name, next) = read_name(&buf, 0).unwrap();
        assert_eq!(name, "example.com");
        assert_eq!(buf[next], 0xAA);
    }

    #[test]
    fn full_query_response_roundtrip_against_local_fake_server() {
        let (server, port) = run_fake_dns_server();
        let client_done = std::thread::spawn(move || -> ToolResult<Vec<Answer>> {
            let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
            socket
                .set_read_timeout(Some(Duration::from_millis(1000)))
                .unwrap();
            socket.connect(("127.0.0.1", port)).unwrap();
            let (query, id) = build_query("example.com", RecordType::A);
            socket.send(&query).unwrap();
            let mut buf = [0u8; 512];
            let n = socket.recv(&mut buf).unwrap();
            parse_response(&buf[..n], id)
        });

        // Server side: receive the query, craft a minimal valid response
        // with one A record (93.184.216.34, example.com's well-known IP),
        // and send it back - entirely over loopback.
        let mut req = [0u8; 512];
        let (n, peer) = server.recv_from(&mut req).unwrap();
        let id = &req[0..2];

        let mut resp = Vec::new();
        resp.extend_from_slice(id);
        resp.extend_from_slice(&0x8180u16.to_be_bytes()); // response, no error
        resp.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        resp.extend_from_slice(&1u16.to_be_bytes()); // ancount
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&req[12..n]); // echo the question section back
        resp.extend_from_slice(&[0xC0, 0x0C]); // name pointer back to offset 12
        resp.extend_from_slice(&1u16.to_be_bytes()); // type A
        resp.extend_from_slice(&1u16.to_be_bytes()); // class IN
        resp.extend_from_slice(&300u32.to_be_bytes()); // ttl
        resp.extend_from_slice(&4u16.to_be_bytes()); // rdlength
        resp.extend_from_slice(&[93, 184, 216, 34]);

        server.send_to(&resp, peer).unwrap();

        let answers = client_done.join().unwrap().unwrap();
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].data, "93.184.216.34");
    }
}
