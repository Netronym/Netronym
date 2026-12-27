//! Listener addresses in the configuration: `192.0.2.1:53`, `[::]:53`, or `iface:eth0:53` for
//! every address the interface has when the configuration is loaded (Pi-hole's "listen on
//! interface"). IPv6 link-local addresses are left out: clients rarely use them for DNS.

use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Deserializer};

/// Serde `deserialize_with` for a list of listener addresses.
pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<SocketAddr>, D::Error> {
    let raw = Vec::<String>::deserialize(d)?;
    let mut out = Vec::new();
    for s in raw {
        for a in parse(&s).map_err(serde::de::Error::custom)? {
            if !out.contains(&a) {
                out.push(a);
            }
        }
    }
    Ok(out)
}

/// One entry: an address, or `iface:NAME:PORT`.
pub fn parse(s: &str) -> Result<Vec<SocketAddr>, String> {
    let s = s.trim();
    let Some(rest) = s.strip_prefix("iface:") else {
        return s.parse().map(|a| vec![a]).map_err(|_| {
            format!("invalid listen address {s:?}: expected 192.0.2.1:53, [::]:53 or iface:eth0:53")
        });
    };
    let (name, port) = rest
        .rsplit_once(':')
        .ok_or_else(|| format!("{s:?}: expected iface:NAME:PORT"))?;
    let port: u16 = port
        .parse()
        .map_err(|_| format!("{s:?}: invalid port {port:?}"))?;
    let addrs = interface_addresses(name)?;
    if addrs.is_empty() {
        return Err(format!("{s:?}: interface {name} has no usable addresses"));
    }
    Ok(addrs
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}

fn usable(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(_) => true,
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) != 0xfe80,
    }
}

/// Every usable address of one family on this host's interfaces (for binding each address
/// when the wildcard address is taken).
#[cfg(unix)]
pub fn local_addresses(v6: bool) -> Vec<IpAddr> {
    let Ok(all) = nix::ifaddrs::getifaddrs() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ifa in all {
        let Some(addr) = ifa.address else { continue };
        let ip = match (addr.as_sockaddr_in(), addr.as_sockaddr_in6()) {
            (Some(v4), _) if !v6 => IpAddr::V4(v4.ip()),
            (_, Some(a)) if v6 => IpAddr::V6(a.ip()),
            _ => continue,
        };
        if usable(&ip) && !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

#[cfg(not(unix))]
pub fn local_addresses(_v6: bool) -> Vec<IpAddr> {
    Vec::new()
}

#[cfg(unix)]
fn interface_addresses(name: &str) -> Result<Vec<IpAddr>, String> {
    let all = nix::ifaddrs::getifaddrs().map_err(|e| format!("listing interfaces: {e}"))?;
    let mut found = false;
    let mut out = Vec::new();
    for ifa in all.filter(|i| i.interface_name == name) {
        found = true;
        let Some(addr) = ifa.address else { continue };
        let ip = if let Some(v4) = addr.as_sockaddr_in() {
            IpAddr::V4(v4.ip())
        } else if let Some(v6) = addr.as_sockaddr_in6() {
            IpAddr::V6(v6.ip())
        } else {
            continue;
        };
        if usable(&ip) && !out.contains(&ip) {
            out.push(ip);
        }
    }
    if !found {
        return Err(format!("no network interface named {name:?}"));
    }
    Ok(out)
}

#[cfg(not(unix))]
fn interface_addresses(name: &str) -> Result<Vec<IpAddr>, String> {
    Err(format!(
        "listening by interface name ({name}) needs a Unix system"
    ))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn addresses_and_interfaces() {
        assert_eq!(
            parse("192.0.2.1:53").unwrap(),
            ["192.0.2.1:53".parse().unwrap()]
        );
        assert_eq!(parse(" [::]:853 ").unwrap(), ["[::]:853".parse().unwrap()]);
        let lo = parse("iface:lo:5353").unwrap();
        assert!(lo.contains(&"127.0.0.1:5353".parse().unwrap()), "{lo:?}");
        assert!(lo.iter().all(|a| a.port() == 5353 && a.ip().is_loopback()));
        for bad in [
            "iface:lo",
            "iface:lo:x",
            "iface:no-such-if0:53",
            "eth0:53",
            "nope",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        let v4 = local_addresses(false);
        assert!(v4.contains(&"127.0.0.1".parse().unwrap()), "{v4:?}");
        assert!(local_addresses(true).iter().all(IpAddr::is_ipv6));
        assert!(!usable(&"fe80::1".parse().unwrap()));
        assert!(usable(&"fd00::1".parse().unwrap()));
    }

    #[test]
    fn in_a_config_list() {
        #[derive(Deserialize)]
        struct T {
            #[serde(deserialize_with = "deserialize")]
            listen: Vec<SocketAddr>,
        }
        let t: T =
            toml::from_str(r#"listen = ["iface:lo:53", "127.0.0.1:53", "[::]:53"]"#).unwrap();
        assert_eq!(
            t.listen
                .iter()
                .filter(|a| a.to_string() == "127.0.0.1:53")
                .count(),
            1
        );
        assert!(t.listen.contains(&"[::]:53".parse().unwrap()));
        let e = toml::from_str::<T>(r#"listen = ["iface:nothere0:53"]"#)
            .err()
            .unwrap();
        assert!(e.to_string().contains("nothere0"), "{e}");
    }
}
