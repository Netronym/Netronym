//! Answers from hosts files (AdGuard Home `internal/filtering/hosts.go`, golibs `hostsfile`):
//! A and AAAA queries for a listed name get its addresses, PTR queries for a listed address
//! get its names. The server reads the files (`/etc/hosts` and any configured ones).
//!
//! Derived from AdGuard Home `internal/filtering/hosts.go` (GPL-3.0), translated to Rust and
//! modified.

use std::collections::HashMap;
use std::net::IpAddr;

use netronym_proto::Rtype;

/// The names and addresses of hosts files.
#[derive(Debug, Clone, Default)]
pub struct HostsTable {
    by_name: HashMap<String, Vec<IpAddr>>,
    by_addr: HashMap<IpAddr, Vec<String>>,
}

/// What a hosts file says about a query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostsAnswer {
    /// Addresses of the query's type (possibly none: the name is listed with other types).
    Addresses(Vec<IpAddr>),
    /// Names for a PTR query.
    Names(Vec<String>),
}

impl HostsTable {
    /// Reads hosts-file text; may be called for several files. Lines that aren't
    /// `address name...` are skipped.
    pub fn add(&mut self, text: &str) {
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or_default();
            let mut fields = line.split_whitespace();
            let Some(addr) = fields
                .next()
                .and_then(|a| a.split('%').next()?.parse::<IpAddr>().ok())
            else {
                continue;
            };
            for name in fields {
                let name = name.trim_end_matches('.').to_ascii_lowercase();
                if name.is_empty() || name.parse::<IpAddr>().is_ok() {
                    continue;
                }
                let addrs = self.by_name.entry(name.clone()).or_default();
                if !addrs.contains(&addr) {
                    addrs.push(addr);
                }
                let names = self.by_addr.entry(addr).or_default();
                if !names.contains(&name) {
                    names.push(name);
                }
            }
        }
    }

    /// Whether the table is empty.
    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }

    /// The answer for `host` and `qtype`, if the files list it.
    pub fn check(&self, host: &str, qtype: Rtype) -> Option<HostsAnswer> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        match qtype {
            Rtype::A | Rtype::AAAA => {
                let addrs = self.by_name.get(&host)?;
                let want_v4 = qtype == Rtype::A;
                Some(HostsAnswer::Addresses(
                    addrs
                        .iter()
                        .copied()
                        .filter(|a| a.is_ipv4() == want_v4)
                        .collect(),
                ))
            }
            Rtype::PTR => {
                let names = self.by_addr.get(&reverse_to_ip(&host)?)?;
                Some(HostsAnswer::Names(names.clone()))
            }
            _ => None,
        }
    }

    /// The first name listed for `ip`, for naming runtime clients.
    pub fn name_of(&self, ip: IpAddr) -> Option<&str> {
        self.by_addr
            .get(&ip)
            .and_then(|n| n.first())
            .map(String::as_str)
    }
}

/// `4.3.2.1.in-addr.arpa` → 1.2.3.4; nibble form for `ip6.arpa`.
pub(crate) fn reverse_to_ip(name: &str) -> Option<IpAddr> {
    if let Some(v4) = name.strip_suffix(".in-addr.arpa") {
        let mut parts: Vec<&str> = v4.split('.').collect();
        if parts.len() != 4 {
            return None;
        }
        parts.reverse();
        return parts.join(".").parse().ok();
    }
    let v6 = name.strip_suffix(".ip6.arpa")?;
    let nibbles: Vec<&str> = v6.split('.').collect();
    if nibbles.len() != 32 || nibbles.iter().any(|n| n.len() != 1) {
        return None;
    }
    let hex: String = nibbles.iter().rev().copied().collect();
    let value = u128::from_str_radix(&hex, 16).ok()?;
    Some(IpAddr::V6(value.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookups() {
        let mut t = HostsTable::default();
        t.add("127.0.0.1 localhost\n::1 localhost ip6-localhost # comment\n192.168.1.10  NAS.lan nas\nbad line\n#10.0.0.1 off\nfe80::1%eth0 router");
        t.add("192.168.1.10 nas.lan backup.lan");
        assert_eq!(
            t.check("localhost", Rtype::A),
            Some(HostsAnswer::Addresses(vec!["127.0.0.1".parse().unwrap()]))
        );
        assert_eq!(
            t.check("LOCALHOST.", Rtype::AAAA),
            Some(HostsAnswer::Addresses(vec!["::1".parse().unwrap()]))
        );
        assert_eq!(
            t.check("ip6-localhost", Rtype::A),
            Some(HostsAnswer::Addresses(vec![]))
        );
        assert_eq!(t.check("localhost", Rtype::MX), None);
        assert_eq!(t.check("off", Rtype::A), None);
        assert_eq!(
            t.check("router", Rtype::AAAA),
            Some(HostsAnswer::Addresses(vec!["fe80::1".parse().unwrap()]))
        );
        assert_eq!(
            t.check("10.1.168.192.in-addr.arpa", Rtype::PTR),
            Some(HostsAnswer::Names(vec![
                "nas.lan".into(),
                "nas".into(),
                "backup.lan".into()
            ]))
        );
        let v6 = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa";
        assert_eq!(
            t.check(v6, Rtype::PTR),
            Some(HostsAnswer::Names(vec![
                "localhost".into(),
                "ip6-localhost".into()
            ]))
        );
        assert_eq!(t.check("1.2.3.in-addr.arpa", Rtype::PTR), None);
        assert_eq!(t.name_of("192.168.1.10".parse().unwrap()), Some("nas.lan"));
    }
}
