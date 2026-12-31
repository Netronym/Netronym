//! `netronymd healthcheck`: exits 0 when the server answers a DNS query on its first listen
//! address (the loopback address for a wildcard one), for container health checks without
//! curl or dig. It asks the probe name the running server wrote to `<data_dir>/probe.token`
//! (answered locally and kept out of the query log), or `localhost.` when there is none.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use netronym_proto::Name;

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

/// The name to ask: the running server's probe name, else `localhost.`.
pub fn name(data_dir: &Path) -> Name {
    netronym_server::probes::read_token_file(data_dir)
        .and_then(|t| netronym_server::probes::name_for(&t))
        .or_else(|| Name::parse("localhost.").ok())
        .unwrap_or_else(Name::root)
}

/// Any well-formed answer with our id counts: the server is up, whatever its policy says.
pub fn ask(addr: SocketAddr, name: &Name, timeout: Duration) -> Result<(), String> {
    for _ in 0..3 {
        if netronym_server::probes::ask_udp_blocking(addr, name, timeout) {
            return Ok(());
        }
    }
    Err(format!("no DNS answer from {addr}"))
}

pub fn run(config_path: &Path) -> Result<(), String> {
    let cfg = netronym_server::Config::from_file(config_path).map_err(|e| e.to_string())?;
    let addr = target(&cfg.listen)
        .ok_or("no plain DNS listener (listen) to check; check the encrypted ones another way")?;
    ask(addr, &name(&cfg.data_dir), Duration::from_secs(1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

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
        assert!(
            ask(
                addr,
                &name(Path::new("/nonexistent")),
                Duration::from_millis(100)
            )
            .is_err()
        );
    }

    #[test]
    fn the_probe_token_is_used_when_there_is_one() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(name(dir.path()), Name::parse("localhost.").unwrap());
        netronym_server::probes::write_token_file(dir.path()).unwrap();
        assert_eq!(name(dir.path()), netronym_server::probes::probe_name());
    }
}
