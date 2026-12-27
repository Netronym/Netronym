//! `netronymd healthcheck`: exits 0 when the server answers a DNS query on its first listen
//! address (the loopback address for a wildcard one), for container health checks without
//! curl or dig.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::Path;
use std::time::Duration;

use netronym_proto::{Message, Name, Question, Rtype};

pub const USAGE: &str = "netronymd [-c FILE] healthcheck
    Exits 0 when the server answers a DNS query on its first listen address (127.0.0.1 or ::1
    for a wildcard address), 1 otherwise. For container health checks.";

/// Where to ask: the first configured listener, with a wildcard address made loopback.
pub fn target(listen: &[SocketAddr]) -> Option<SocketAddr> {
    let mut a = *listen.first()?;
    if a.ip().is_unspecified() {
        a.set_ip(match a.ip() {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        });
    }
    Some(a)
}

/// Any well-formed answer with our id counts: the server is up, whatever its policy says.
pub fn ask(addr: SocketAddr, timeout: Duration) -> Result<(), String> {
    let bind: SocketAddr = if addr.is_ipv4() {
        "0.0.0.0:0".parse().map_err(|_| "address")?
    } else {
        "[::]:0".parse().map_err(|_| "address")?
    };
    let sock = UdpSocket::bind(bind).map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    let id = (std::process::id() as u16) ^ 0x5a5a;
    let name = Name::parse("localhost.").map_err(|e| e.to_string())?;
    let mut q = Message::query(id, Question::new(name, Rtype::A));
    q.header.rd = false;
    let wire = q.to_wire().map_err(|e| e.to_string())?;
    let mut buf = [0u8; 4096];
    for _ in 0..3 {
        sock.send_to(&wire, addr).map_err(|e| e.to_string())?;
        if let Ok((len, from)) = sock.recv_from(&mut buf)
            && from == addr
            && Message::from_wire(&buf[..len]).is_ok_and(|m| m.header.id == id)
        {
            return Ok(());
        }
    }
    Err(format!("no DNS answer from {addr}"))
}

pub fn run(config_path: &Path) -> Result<(), String> {
    let cfg = netronym_server::Config::from_file(config_path).map_err(|e| e.to_string())?;
    let addr = target(&cfg.listen)
        .ok_or("no plain DNS listener (listen) to check; check the encrypted ones another way")?;
    ask(addr, Duration::from_secs(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_addresses_become_loopback() {
        let t = |s: &str| target(&[s.parse().unwrap()]).unwrap().to_string();
        assert_eq!(t("0.0.0.0:53"), "127.0.0.1:53");
        assert_eq!(t("[::]:5353"), "[::1]:5353");
        assert_eq!(t("192.0.2.1:53"), "192.0.2.1:53");
        assert!(target(&[]).is_none());
    }

    #[test]
    fn nothing_listening_is_unhealthy() {
        let free = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = free.local_addr().unwrap();
        drop(free);
        assert!(ask(addr, Duration::from_millis(100)).is_err());
    }
}
