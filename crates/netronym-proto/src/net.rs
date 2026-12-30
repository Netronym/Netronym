//! IP networks, access control lists and address classification.
//!
//! Derived from TechnitiumLibrary `TechnitiumLibrary.Net/NetworkAddress.cs`,
//! `TechnitiumLibrary.Net/NetworkAccessControl.cs` and `TechnitiumLibrary.Net/NetUtilities.cs`
//! (`IsPrivateIP`) (GPL-3.0).

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use crate::edns::mask;

/// An address with a prefix length (`192.0.2.0/24`, `2001:db8::/32`, or a host address).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Subnet {
    address: IpAddr,
    prefix: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid network address: {0}")]
pub struct SubnetError(pub String);

fn max_prefix(ip: IpAddr) -> u8 {
    if ip.is_ipv4() { 32 } else { 128 }
}

/// Unwraps IPv4-mapped IPv6 addresses (`::ffff:192.0.2.1`) before matching.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

impl Subnet {
    /// The network containing `address` with `prefix` bits (host bits are cleared).
    pub fn new(address: IpAddr, prefix: u8) -> Self {
        let prefix = prefix.min(max_prefix(address));
        Subnet {
            address: mask(address, prefix),
            prefix,
        }
    }

    pub fn host(address: IpAddr) -> Self {
        Subnet::new(address, max_prefix(address))
    }

    pub fn address(&self) -> IpAddr {
        self.address
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn is_host(&self) -> bool {
        self.prefix == max_prefix(self.address)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical_ip(ip);
        ip.is_ipv4() == self.address.is_ipv4() && mask(ip, self.prefix) == self.address
    }
}

impl fmt::Display for Subnet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix)
    }
}

impl FromStr for Subnet {
    type Err = SubnetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let err = || SubnetError(s.to_string());
        match s.split_once('/') {
            Some((a, p)) => {
                let ip: IpAddr = a.trim().parse().map_err(|_| err())?;
                let p: u8 = p.trim().parse().map_err(|_| err())?;
                if p > max_prefix(ip) {
                    return Err(err());
                }
                Ok(Subnet::new(ip, p))
            }
            None => Ok(Subnet::host(s.parse().map_err(|_| err())?)),
        }
    }
}

/// One access control entry; `!` in front denies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AccessControl {
    pub network: Subnet,
    pub deny: bool,
}

impl AccessControl {
    /// `Some(allowed)` when the entry matches `ip`.
    pub fn matches(&self, ip: IpAddr) -> Option<bool> {
        self.network.contains(ip).then_some(!self.deny)
    }
}

impl FromStr for AccessControl {
    type Err = SubnetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let (deny, rest) = match s.strip_prefix('!') {
            Some(r) => (true, r.trim_start()),
            None => (false, s),
        };
        Ok(AccessControl {
            network: rest.parse()?,
            deny,
        })
    }
}

impl fmt::Display for AccessControl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.deny {
            f.write_str("!")?;
        }
        if self.network.is_host() {
            write!(f, "{}", self.network.address())
        } else {
            write!(f, "{}", self.network)
        }
    }
}

/// The first matching entry decides; with no
/// match the address is denied (loopback is allowed when `allow_loopback_when_no_match`).
pub fn is_address_allowed(
    ip: IpAddr,
    acl: &[AccessControl],
    allow_loopback_when_no_match: bool,
) -> bool {
    let ip = canonical_ip(ip);
    for ac in acl {
        if let Some(allowed) = ac.matches(ip) {
            return allowed;
        }
    }
    allow_loopback_when_no_match && ip.is_loopback()
}

/// RFC 1918, loopback, CGNAT (100.64/10) and link-local for
/// IPv4; anything outside global unicast (2000::/3) for IPv6.
pub fn is_private_ip(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(a) => {
            let o = a.octets();
            match o[0] {
                127 | 10 => true,
                100 => o[1] & 192 == 64,
                169 => o[1] == 254,
                172 => o[1] & 240 == 16,
                192 => o[1] == 168,
                _ => false,
            }
        }
        IpAddr::V6(a) => a.octets()[0] & 0xe0 != 0x20,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn subnets() {
        let n: Subnet = "192.168.1.77/24".parse().unwrap();
        assert_eq!(n.to_string(), "192.168.1.0/24");
        assert!(n.contains(ip("192.168.1.200")));
        assert!(n.contains(ip("::ffff:192.168.1.9")));
        assert!(!n.contains(ip("192.168.2.1")));
        assert!(!n.contains(ip("::1")));
        assert!("10.0.0.1".parse::<Subnet>().unwrap().is_host());
        assert!("10.0.0.0/33".parse::<Subnet>().is_err());
        assert!(
            "2001:db8::/32"
                .parse::<Subnet>()
                .unwrap()
                .contains(ip("2001:db8:ffff::1"))
        );
        assert!(
            "0.0.0.0/0"
                .parse::<Subnet>()
                .unwrap()
                .contains(ip("8.8.8.8"))
        );
    }

    #[test]
    fn acl_first_match_wins() {
        let acl: Vec<AccessControl> = ["!192.168.10.2", "192.168.10.0/24", "!0.0.0.0/0"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        assert!(!is_address_allowed(ip("192.168.10.2"), &acl, false));
        assert!(is_address_allowed(ip("192.168.10.3"), &acl, false));
        assert!(!is_address_allowed(ip("8.8.8.8"), &acl, true));
        assert!(
            !is_address_allowed(ip("127.0.0.1"), &acl, true),
            "explicit deny-all matches first"
        );
        assert!(is_address_allowed(ip("127.0.0.1"), &[], true));
        assert!(!is_address_allowed(ip("127.0.0.1"), &[], false));
        assert_eq!(acl[0].to_string(), "!192.168.10.2");
    }

    #[test]
    fn private_addresses() {
        for p in [
            "10.1.1.1",
            "127.0.0.1",
            "100.64.0.1",
            "100.127.255.1",
            "169.254.1.1",
            "172.16.0.1",
            "172.31.0.1",
            "192.168.0.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(is_private_ip(ip(p)), "{p}");
        }
        for p in [
            "8.8.8.8",
            "100.128.0.1",
            "172.32.0.1",
            "192.169.0.1",
            "2001:db8::1",
            "2606:4700::1111",
        ] {
            assert!(!is_private_ip(ip(p)), "{p}");
        }
    }
}
