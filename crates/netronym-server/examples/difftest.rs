//! Differential tester: sends the same queries to two DNS servers
//! and reports response differences, ignoring the message ID and the order of records within a
//! section.
//!
//! Usage: `difftest <reference addr> <candidate addr> <queries file>`. Exits non-zero on any
//! difference. See `scripts/difftest.sh`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::process::ExitCode;
use std::time::Duration;

use netronym_proto::edns::Edns;
use netronym_proto::{Message, Name, Question, ResourceRecord, Rtype};

fn query(addr: SocketAddr, wire: &[u8], tcp: bool) -> Result<Vec<u8>, String> {
    let timeout = Some(Duration::from_secs(3));
    if tcp {
        let mut s =
            TcpStream::connect_timeout(&addr, Duration::from_secs(3)).map_err(|e| e.to_string())?;
        s.set_read_timeout(timeout).map_err(|e| e.to_string())?;
        let mut framed = (wire.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(wire);
        s.write_all(&framed).map_err(|e| e.to_string())?;
        let mut len = [0u8; 2];
        s.read_exact(&mut len).map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
        s.read_exact(&mut buf).map_err(|e| e.to_string())?;
        Ok(buf)
    } else {
        let bind = if addr.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let s = UdpSocket::bind(bind).map_err(|e| e.to_string())?;
        s.set_read_timeout(timeout).map_err(|e| e.to_string())?;
        s.send_to(wire, addr).map_err(|e| e.to_string())?;
        let mut buf = [0u8; 65535];
        let n = s.recv(&mut buf).map_err(|e| e.to_string())?;
        Ok(buf[..n].to_vec())
    }
}

fn section(rrs: &[ResourceRecord]) -> Vec<String> {
    let mut v: Vec<String> = rrs.iter().map(ToString::to_string).collect();
    v.sort();
    v
}

/// A comparable rendering of a response without the ID.
fn normalize(raw: Result<Vec<u8>, String>) -> Vec<String> {
    let raw = match raw {
        Ok(r) => r,
        Err(e) => return vec![format!("no response: {e}")],
    };
    let m = match Message::from_wire(&raw) {
        Ok(m) => m,
        Err(e) => return vec![format!("unparsable response: {e}")],
    };
    let h = m.header;
    let mut out = vec![
        format!(
            "rcode={} opcode={} qr={} aa={} tc={} rd={} ra={} ad={} cd={}",
            m.rcode, h.opcode, h.qr, h.aa, h.tc, h.rd, h.ra, h.ad, h.cd
        ),
        format!(
            "question: {:?}",
            m.questions
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        ),
    ];
    for (name, rrs) in [
        ("answer", &m.answers),
        ("authority", &m.authority),
        ("additional", &m.additional),
    ] {
        for line in section(rrs) {
            out.push(format!("{name}: {line}"));
        }
    }
    match &m.edns {
        None => out.push("edns: none".into()),
        Some(e) => out.push(format!(
            "edns: version={} do={} udp={} options={:?}",
            e.version, e.dnssec_ok, e.udp_payload_size, e.options
        )),
    }
    out
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [reference, candidate, file] = args.as_slice() else {
        eprintln!("usage: difftest <reference addr> <candidate addr> <queries file>");
        return ExitCode::from(2);
    };
    let reference: SocketAddr = reference.parse().expect("reference address");
    let candidate: SocketAddr = candidate.parse().expect("candidate address");
    let text = std::fs::read_to_string(file).expect("queries file");
    let (mut total, mut failed, mut diverged) = (0, 0, 0);
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let name = Name::parse(parts.next().unwrap()).expect("query name");
        let qtype = Rtype::from_mnemonic(parts.next().expect("query type")).expect("query type");
        let flags: Vec<&str> = parts.collect();
        let mut q = Message::query(0x4242 + i as u16, Question::new(name, qtype));
        q.header.rd = false;
        if flags.contains(&"edns") || flags.contains(&"do") {
            q.edns = Some(Edns {
                dnssec_ok: flags.contains(&"do"),
                ..Edns::default()
            });
        }
        let wire = q.to_wire().unwrap();
        let tcp = flags.contains(&"tcp");
        let a = normalize(query(reference, &wire, tcp));
        let b = normalize(query(candidate, &wire, tcp));
        total += 1;
        if a != b {
            if flags.contains(&"diverges") {
                diverged += 1;
                println!("KNOWN {line}");
            } else {
                failed += 1;
                println!("DIFF {line}");
            }
            for l in &a {
                if !b.contains(l) {
                    println!("  - {l}");
                }
            }
            for l in &b {
                if !a.contains(l) {
                    println!("  + {l}");
                }
            }
        }
    }
    println!(
        "{} of {total} queries matched, {diverged} known divergences, {failed} unexpected differences",
        total - failed - diverged
    );
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
