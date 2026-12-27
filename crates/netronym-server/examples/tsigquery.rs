//! Sends one TSIG-signed query over UDP and verifies the signed response with
//! `netronym_proto::tsig`. Used by `scripts/tsig-interop.sh` to check Netronym's client-side TSIG
//! against other servers.
//!
//! Usage: `tsigquery <server addr> <key name> <algorithm> <base64 secret> <qname> <qtype>`.
//! Prints `OK <rcode> answers=<n>` or `FAIL <reason>`; exits non-zero on failure.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{SocketAddr, UdpSocket};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use netronym_proto::tsig::{DEFAULT_FUDGE, ResponseVerifier, TsigAlgorithm, TsigKey, sign_request};
use netronym_proto::{Message, Name, Question, Rtype};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [server, key_name, alg, secret, qname, qtype] = args.as_slice() else {
        eprintln!("usage: tsigquery <server> <key name> <algorithm> <secret> <qname> <qtype>");
        return ExitCode::from(2);
    };
    let server: SocketAddr = server.parse().expect("server address");
    let alg = TsigAlgorithm::from_name(alg).expect("algorithm");
    let key = TsigKey::from_secret_str(Name::parse(key_name).expect("key name"), alg, secret);
    let qtype: Rtype = qtype.parse().expect("qtype");
    let mut req = Message::query(
        fastrand::u16(..),
        Question::new(Name::parse(qname).expect("qname"), qtype),
    );
    req.header.rd = false;
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let (wire, mac) = sign_request(&req.to_wire().unwrap(), &key, DEFAULT_FUDGE, now()).unwrap();
    let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    sock.send_to(&wire, server).unwrap();
    let mut buf = vec![0u8; 65535];
    let len = match sock.recv(&mut buf) {
        Ok(l) => l,
        Err(e) => {
            println!("FAIL no response: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut v = ResponseVerifier::new(key, mac);
    match v.verify(&buf[..len], now()) {
        Ok(Some(m)) => {
            println!("OK {} answers={}", m.rcode, m.answers.len());
            ExitCode::SUCCESS
        }
        Ok(None) => {
            println!("FAIL unsigned response");
            ExitCode::FAILURE
        }
        Err(e) => {
            println!("FAIL {e}");
            ExitCode::FAILURE
        }
    }
}
