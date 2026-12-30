//! DHCP options (RFC 2132 and later option RFCs).
//!
//! Derived from Technitium DNS Server `DnsServerCore/Dhcp/DhcpOption.cs` and
//! `DnsServerCore/Dhcp/Options/*` (GPL-3.0), translated to Rust and modified.
//!
//! Options are kept as raw values by code (the instances of a code concatenated, RFC 3396) and
//! read or built through [`DhcpOption`].

use std::net::Ipv4Addr;

use crate::DhcpError;

/// Option codes used by the server.
pub mod code {
    pub const PAD: u8 = 0;
    pub const SUBNET_MASK: u8 = 1;
    pub const ROUTER: u8 = 3;
    pub const DNS_SERVERS: u8 = 6;
    pub const HOST_NAME: u8 = 12;
    pub const DOMAIN_NAME: u8 = 15;
    pub const BROADCAST_ADDRESS: u8 = 28;
    pub const STATIC_ROUTE: u8 = 33;
    pub const NTP_SERVERS: u8 = 42;
    pub const VENDOR_SPECIFIC: u8 = 43;
    pub const NETBIOS_NAME_SERVERS: u8 = 44;
    pub const REQUESTED_IP: u8 = 50;
    pub const LEASE_TIME: u8 = 51;
    pub const OVERLOAD: u8 = 52;
    pub const MESSAGE_TYPE: u8 = 53;
    pub const SERVER_ID: u8 = 54;
    pub const PARAMETER_REQUEST_LIST: u8 = 55;
    pub const MESSAGE: u8 = 56;
    pub const MAX_MESSAGE_SIZE: u8 = 57;
    pub const RENEWAL_TIME: u8 = 58;
    pub const REBINDING_TIME: u8 = 59;
    pub const VENDOR_CLASS: u8 = 60;
    pub const CLIENT_ID: u8 = 61;
    pub const TFTP_SERVER_NAME: u8 = 66;
    pub const BOOTFILE_NAME: u8 = 67;
    pub const RAPID_COMMIT: u8 = 80;
    pub const CLIENT_FQDN: u8 = 81;
    pub const DOMAIN_SEARCH: u8 = 119;
    pub const CLASSLESS_STATIC_ROUTE: u8 = 121;
    pub const CAPWAP_AC: u8 = 138;
    pub const TFTP_SERVERS: u8 = 150;
    pub const END: u8 = 255;
}

/// DHCP message types (option 53).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    Discover,
    Offer,
    Request,
    Decline,
    Ack,
    Nak,
    Release,
    Inform,
}

impl MessageType {
    pub fn from_u8(v: u8) -> Option<MessageType> {
        Some(match v {
            1 => MessageType::Discover,
            2 => MessageType::Offer,
            3 => MessageType::Request,
            4 => MessageType::Decline,
            5 => MessageType::Ack,
            6 => MessageType::Nak,
            7 => MessageType::Release,
            8 => MessageType::Inform,
            _ => return None,
        })
    }

    pub fn to_u8(self) -> u8 {
        match self {
            MessageType::Discover => 1,
            MessageType::Offer => 2,
            MessageType::Request => 3,
            MessageType::Decline => 4,
            MessageType::Ack => 5,
            MessageType::Nak => 6,
            MessageType::Release => 7,
            MessageType::Inform => 8,
        }
    }
}

/// A classless static route (RFC 3442).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    pub destination: Ipv4Addr,
    pub prefix: u8,
    pub router: Ipv4Addr,
}

/// Client FQDN flags (RFC 4702 section 2.1).
pub mod fqdn_flags {
    /// S: the server should update the A record.
    pub const S: u8 = 1;
    /// O: the server overrode the client's S.
    pub const O: u8 = 2;
    /// E: the name is in DNS wire format.
    pub const E: u8 = 4;
    /// N: the server should not update DNS.
    pub const N: u8 = 8;
}

/// The Client FQDN option (RFC 4702).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientFqdn {
    pub flags: u8,
    /// Lower case, without a trailing dot; `None` when the client sent none (or garbage).
    pub name: Option<String>,
    /// Whether the name was complete (wire format ending in the root label, or ASCII ending in
    /// a dot); a partial name gets the scope's domain appended.
    pub complete: bool,
}

/// A typed option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DhcpOption {
    SubnetMask(Ipv4Addr),
    Router(Vec<Ipv4Addr>),
    DnsServers(Vec<Ipv4Addr>),
    HostName(String),
    DomainName(String),
    BroadcastAddress(Ipv4Addr),
    NtpServers(Vec<Ipv4Addr>),
    VendorSpecific(Vec<u8>),
    NetBiosNameServers(Vec<Ipv4Addr>),
    RequestedIp(Ipv4Addr),
    LeaseTime(u32),
    Overload(u8),
    MessageType(MessageType),
    ServerId(Ipv4Addr),
    ParameterRequestList(Vec<u8>),
    Message(String),
    MaxMessageSize(u16),
    RenewalTime(u32),
    RebindingTime(u32),
    VendorClass(Vec<u8>),
    /// Type byte, then the identifier (RFC 2132 9.14).
    ClientId(Vec<u8>),
    TftpServerName(String),
    BootfileName(String),
    ClientFqdn(ClientFqdn),
    DomainSearch(Vec<String>),
    ClasslessStaticRoutes(Vec<Route>),
    CapwapAc(Vec<Ipv4Addr>),
    TftpServers(Vec<Ipv4Addr>),
    /// Any other code, raw.
    Other(u8, Vec<u8>),
}

fn addr(d: &[u8]) -> Result<Ipv4Addr, DhcpError> {
    match d {
        [a, b, c, e] => Ok(Ipv4Addr::new(*a, *b, *c, *e)),
        _ => Err(DhcpError::Option("an address needs 4 bytes".into())),
    }
}

fn addrs(d: &[u8]) -> Result<Vec<Ipv4Addr>, DhcpError> {
    if d.is_empty() || d.len() % 4 != 0 {
        return Err(DhcpError::Option("an address list needs 4n bytes".into()));
    }
    Ok(d.chunks(4)
        .map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]))
        .collect())
}

fn u32_of(d: &[u8]) -> Result<u32, DhcpError> {
    let b: [u8; 4] = d
        .try_into()
        .map_err(|_| DhcpError::Option("a 32-bit value needs 4 bytes".into()))?;
    Ok(u32::from_be_bytes(b))
}

/// Text option values: up to the first NUL, invalid UTF-8 replaced.
fn text(d: &[u8]) -> String {
    let end = d.iter().position(|&b| b == 0).unwrap_or(d.len());
    String::from_utf8_lossy(&d[..end]).into_owned()
}

fn put_addrs(out: &mut Vec<u8>, a: &[Ipv4Addr]) {
    for x in a {
        out.extend_from_slice(&x.octets());
    }
}

/// DNS names in wire format with RFC 1035 compression (RFC 3397), relative to `data`.
fn read_names(data: &[u8]) -> Result<Vec<String>, DhcpError> {
    let mut names = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let (name, next) = read_name(data, pos)?;
        names.push(name);
        pos = next;
    }
    Ok(names)
}

/// One name at `pos`; returns it and the position after it.
fn read_name(data: &[u8], mut pos: usize) -> Result<(String, usize), DhcpError> {
    let mut labels: Vec<String> = Vec::new();
    let mut next = None;
    let mut jumps = 0;
    loop {
        let len = *data
            .get(pos)
            .ok_or_else(|| DhcpError::Option("truncated name".into()))? as usize;
        match len {
            0 => {
                pos += 1;
                break;
            }
            l if l & 0xc0 == 0xc0 => {
                let lo = *data
                    .get(pos + 1)
                    .ok_or_else(|| DhcpError::Option("truncated pointer".into()))?
                    as usize;
                let target = ((l & 0x3f) << 8) | lo;
                if next.is_none() {
                    next = Some(pos + 2);
                }
                jumps += 1;
                if jumps > 32 || target >= data.len() {
                    return Err(DhcpError::Option("bad compression pointer".into()));
                }
                pos = target;
            }
            l if l <= 63 => {
                let label = data
                    .get(pos + 1..pos + 1 + l)
                    .ok_or_else(|| DhcpError::Option("truncated label".into()))?;
                labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
                pos += 1 + l;
            }
            _ => return Err(DhcpError::Option("bad label length".into())),
        }
    }
    Ok((labels.join("."), next.unwrap_or(pos)))
}

fn label_ok(l: &str) -> bool {
    !l.is_empty() && l.len() <= 63
}

/// Names in wire format, later names pointing at suffixes already written.
fn write_names(names: &[String]) -> Result<Vec<u8>, DhcpError> {
    let mut out = Vec::new();
    // Suffix (lower case) → offset.
    let mut seen: Vec<(String, usize)> = Vec::new();
    for name in names {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let labels: Vec<&str> = if name.is_empty() {
            Vec::new()
        } else {
            name.split('.').collect()
        };
        if !labels.iter().all(|l| label_ok(l)) || name.len() > 253 {
            return Err(DhcpError::Option(format!("bad domain name {name:?}")));
        }
        let mut done = false;
        for i in 0..labels.len() {
            let suffix = labels[i..].join(".");
            if let Some((_, off)) = seen.iter().find(|(s, _)| *s == suffix) {
                let off = *off;
                out.extend_from_slice(&[0xc0 | (off >> 8) as u8, off as u8]);
                done = true;
                break;
            }
            if out.len() < 0x3fff {
                seen.push((suffix, out.len()));
            }
            out.push(labels[i].len() as u8);
            out.extend_from_slice(labels[i].as_bytes());
        }
        if !done {
            out.push(0);
        }
    }
    Ok(out)
}

fn read_routes(d: &[u8]) -> Result<Vec<Route>, DhcpError> {
    let mut routes = Vec::new();
    let mut pos = 0;
    while pos < d.len() {
        let prefix = d[pos];
        if prefix > 32 {
            return Err(DhcpError::Option("route prefix over 32".into()));
        }
        let n = prefix.div_ceil(8) as usize;
        let dest = d
            .get(pos + 1..pos + 1 + n)
            .ok_or_else(|| DhcpError::Option("truncated route".into()))?;
        let router = d
            .get(pos + 1 + n..pos + 5 + n)
            .ok_or_else(|| DhcpError::Option("truncated route".into()))?;
        let mut b = [0u8; 4];
        b[..n].copy_from_slice(dest);
        routes.push(Route {
            destination: Ipv4Addr::from(b),
            prefix,
            router: addr(router)?,
        });
        pos += 5 + n;
    }
    Ok(routes)
}

fn read_fqdn(d: &[u8]) -> Result<ClientFqdn, DhcpError> {
    if d.len() < 3 {
        return Err(DhcpError::Option("client FQDN under 3 bytes".into()));
    }
    let flags = d[0];
    let rest = &d[3..];
    let valid = |n: &str| {
        !n.is_empty()
            && n.len() <= 253
            && n.split('.').all(|l| {
                label_ok(l)
                    && l.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
    };
    let (name, complete) = if flags & fqdn_flags::E != 0 {
        // Wire format: complete when it ends in the root label. Some clients send ASCII
        // despite E; fall back to that.
        match read_wire_name(rest) {
            Some(r) => r,
            None => {
                let t = text(rest).to_ascii_lowercase();
                (t.trim_end_matches('.').to_string(), t.ends_with('.'))
            }
        }
    } else {
        let t = text(rest).to_ascii_lowercase();
        (t.trim_end_matches('.').to_string(), t.ends_with('.'))
    };
    Ok(ClientFqdn {
        flags,
        name: valid(&name).then_some(name),
        complete,
    })
}

/// A name in uncompressed wire format; `None` if it is not one.
fn read_wire_name(d: &[u8]) -> Option<(String, bool)> {
    let mut labels = Vec::new();
    let mut pos = 0;
    while pos < d.len() {
        let l = d[pos] as usize;
        if l == 0 {
            return (pos + 1 == d.len()).then(|| (labels.join("."), true));
        }
        if l > 63 {
            return None;
        }
        let label = d.get(pos + 1..pos + 1 + l)?;
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        pos += 1 + l;
    }
    (!labels.is_empty()).then(|| (labels.join("."), false))
}

fn write_fqdn(f: &ClientFqdn) -> Vec<u8> {
    let mut out = vec![f.flags, 255, 255];
    let Some(name) = &f.name else {
        return out;
    };
    if f.flags & fqdn_flags::E != 0 {
        for l in name.split('.').filter(|l| !l.is_empty()) {
            out.push(l.len().min(63) as u8);
            out.extend_from_slice(&l.as_bytes()[..l.len().min(63)]);
        }
        if f.complete {
            out.push(0);
        }
    } else {
        out.extend_from_slice(name.as_bytes());
        if f.complete {
            out.push(b'.');
        }
    }
    out
}

impl DhcpOption {
    pub fn code(&self) -> u8 {
        use code::*;
        match self {
            DhcpOption::SubnetMask(_) => SUBNET_MASK,
            DhcpOption::Router(_) => ROUTER,
            DhcpOption::DnsServers(_) => DNS_SERVERS,
            DhcpOption::HostName(_) => HOST_NAME,
            DhcpOption::DomainName(_) => DOMAIN_NAME,
            DhcpOption::BroadcastAddress(_) => BROADCAST_ADDRESS,
            DhcpOption::NtpServers(_) => NTP_SERVERS,
            DhcpOption::VendorSpecific(_) => VENDOR_SPECIFIC,
            DhcpOption::NetBiosNameServers(_) => NETBIOS_NAME_SERVERS,
            DhcpOption::RequestedIp(_) => REQUESTED_IP,
            DhcpOption::LeaseTime(_) => LEASE_TIME,
            DhcpOption::Overload(_) => OVERLOAD,
            DhcpOption::MessageType(_) => MESSAGE_TYPE,
            DhcpOption::ServerId(_) => SERVER_ID,
            DhcpOption::ParameterRequestList(_) => PARAMETER_REQUEST_LIST,
            DhcpOption::Message(_) => MESSAGE,
            DhcpOption::MaxMessageSize(_) => MAX_MESSAGE_SIZE,
            DhcpOption::RenewalTime(_) => RENEWAL_TIME,
            DhcpOption::RebindingTime(_) => REBINDING_TIME,
            DhcpOption::VendorClass(_) => VENDOR_CLASS,
            DhcpOption::ClientId(_) => CLIENT_ID,
            DhcpOption::TftpServerName(_) => TFTP_SERVER_NAME,
            DhcpOption::BootfileName(_) => BOOTFILE_NAME,
            DhcpOption::ClientFqdn(_) => CLIENT_FQDN,
            DhcpOption::DomainSearch(_) => DOMAIN_SEARCH,
            DhcpOption::ClasslessStaticRoutes(_) => CLASSLESS_STATIC_ROUTE,
            DhcpOption::CapwapAc(_) => CAPWAP_AC,
            DhcpOption::TftpServers(_) => TFTP_SERVERS,
            DhcpOption::Other(c, _) => *c,
        }
    }

    /// The option's value bytes.
    pub fn encode(&self) -> Result<Vec<u8>, DhcpError> {
        let mut out = Vec::new();
        match self {
            DhcpOption::SubnetMask(a)
            | DhcpOption::BroadcastAddress(a)
            | DhcpOption::RequestedIp(a)
            | DhcpOption::ServerId(a) => out.extend_from_slice(&a.octets()),
            DhcpOption::Router(a)
            | DhcpOption::DnsServers(a)
            | DhcpOption::NtpServers(a)
            | DhcpOption::NetBiosNameServers(a)
            | DhcpOption::CapwapAc(a)
            | DhcpOption::TftpServers(a) => put_addrs(&mut out, a),
            DhcpOption::HostName(s)
            | DhcpOption::DomainName(s)
            | DhcpOption::Message(s)
            | DhcpOption::TftpServerName(s)
            | DhcpOption::BootfileName(s) => out.extend_from_slice(s.as_bytes()),
            DhcpOption::VendorSpecific(b)
            | DhcpOption::VendorClass(b)
            | DhcpOption::ClientId(b)
            | DhcpOption::ParameterRequestList(b)
            | DhcpOption::Other(_, b) => out.extend_from_slice(b),
            DhcpOption::LeaseTime(v)
            | DhcpOption::RenewalTime(v)
            | DhcpOption::RebindingTime(v) => out.extend_from_slice(&v.to_be_bytes()),
            DhcpOption::Overload(v) => out.push(*v),
            DhcpOption::MessageType(t) => out.push(t.to_u8()),
            DhcpOption::MaxMessageSize(v) => out.extend_from_slice(&v.to_be_bytes()),
            DhcpOption::ClientFqdn(f) => out = write_fqdn(f),
            DhcpOption::DomainSearch(n) => out = write_names(n)?,
            DhcpOption::ClasslessStaticRoutes(r) => {
                for route in r {
                    if route.prefix > 32 {
                        return Err(DhcpError::Option("route prefix over 32".into()));
                    }
                    out.push(route.prefix);
                    let n = route.prefix.div_ceil(8) as usize;
                    out.extend_from_slice(&route.destination.octets()[..n]);
                    out.extend_from_slice(&route.router.octets());
                }
            }
        }
        Ok(out)
    }

    /// Reads option `code` from its (concatenated) value.
    pub fn decode(code: u8, d: &[u8]) -> Result<DhcpOption, DhcpError> {
        use code::*;
        Ok(match code {
            SUBNET_MASK => DhcpOption::SubnetMask(addr(d)?),
            ROUTER => DhcpOption::Router(addrs(d)?),
            DNS_SERVERS => DhcpOption::DnsServers(addrs(d)?),
            HOST_NAME => DhcpOption::HostName(text(d)),
            DOMAIN_NAME => DhcpOption::DomainName(text(d)),
            BROADCAST_ADDRESS => DhcpOption::BroadcastAddress(addr(d)?),
            NTP_SERVERS => DhcpOption::NtpServers(addrs(d)?),
            VENDOR_SPECIFIC => DhcpOption::VendorSpecific(d.to_vec()),
            NETBIOS_NAME_SERVERS => DhcpOption::NetBiosNameServers(addrs(d)?),
            REQUESTED_IP => DhcpOption::RequestedIp(addr(d)?),
            LEASE_TIME => DhcpOption::LeaseTime(u32_of(d)?),
            OVERLOAD => match d {
                [v] => DhcpOption::Overload(*v),
                _ => return Err(DhcpError::Option("overload needs 1 byte".into())),
            },
            MESSAGE_TYPE => match d {
                [v] => DhcpOption::MessageType(
                    MessageType::from_u8(*v)
                        .ok_or_else(|| DhcpError::Option(format!("unknown message type {v}")))?,
                ),
                _ => return Err(DhcpError::Option("message type needs 1 byte".into())),
            },
            SERVER_ID => DhcpOption::ServerId(addr(d)?),
            PARAMETER_REQUEST_LIST => DhcpOption::ParameterRequestList(d.to_vec()),
            MESSAGE => DhcpOption::Message(text(d)),
            MAX_MESSAGE_SIZE => match d {
                [a, b] => DhcpOption::MaxMessageSize(u16::from_be_bytes([*a, *b])),
                _ => {
                    return Err(DhcpError::Option(
                        "maximum message size needs 2 bytes".into(),
                    ));
                }
            },
            RENEWAL_TIME => DhcpOption::RenewalTime(u32_of(d)?),
            REBINDING_TIME => DhcpOption::RebindingTime(u32_of(d)?),
            VENDOR_CLASS => DhcpOption::VendorClass(d.to_vec()),
            CLIENT_ID => {
                if d.len() < 2 {
                    return Err(DhcpError::Option("client identifier under 2 bytes".into()));
                }
                DhcpOption::ClientId(d.to_vec())
            }
            TFTP_SERVER_NAME => DhcpOption::TftpServerName(text(d)),
            BOOTFILE_NAME => DhcpOption::BootfileName(text(d)),
            CLIENT_FQDN => DhcpOption::ClientFqdn(read_fqdn(d)?),
            DOMAIN_SEARCH => DhcpOption::DomainSearch(read_names(d)?),
            CLASSLESS_STATIC_ROUTE => DhcpOption::ClasslessStaticRoutes(read_routes(d)?),
            CAPWAP_AC => DhcpOption::CapwapAc(addrs(d)?),
            TFTP_SERVERS => DhcpOption::TftpServers(addrs(d)?),
            c => DhcpOption::Other(c, d.to_vec()),
        })
    }
}

/// Raw options by code, in the order first seen; each code once (RFC 3396 concatenation).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options(Vec<(u8, Vec<u8>)>);

impl Options {
    pub fn new() -> Options {
        Options(Vec::new())
    }

    /// The raw value of `code`.
    pub fn raw(&self, code: u8) -> Option<&[u8]> {
        self.0
            .iter()
            .find(|(c, _)| *c == code)
            .map(|(_, v)| v.as_slice())
    }

    /// The typed value of `code`, if present and well formed.
    pub fn get(&self, code: u8) -> Option<DhcpOption> {
        DhcpOption::decode(code, self.raw(code)?).ok()
    }

    /// Adds or replaces an option.
    pub fn set(&mut self, o: DhcpOption) -> Result<(), DhcpError> {
        let v = o.encode()?;
        self.set_raw(o.code(), v);
        Ok(())
    }

    pub fn set_raw(&mut self, code: u8, v: Vec<u8>) {
        match self.0.iter_mut().find(|(c, _)| *c == code) {
            Some((_, old)) => *old = v,
            None => self.0.push((code, v)),
        }
    }

    /// Appends `v` to `code` (another instance of a long option).
    pub(crate) fn append_raw(&mut self, code: u8, v: &[u8]) {
        match self.0.iter_mut().find(|(c, _)| *c == code) {
            Some((_, old)) => old.extend_from_slice(v),
            None => self.0.push((code, v.to_vec())),
        }
    }

    pub fn remove(&mut self, code: u8) {
        self.0.retain(|(c, _)| *c != code);
    }

    pub fn iter(&self) -> impl Iterator<Item = (u8, &[u8])> {
        self.0.iter().map(|(c, v)| (*c, v.as_slice()))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Reads options from a field into `self`; stops at End. `Err` for truncated options.
    pub(crate) fn parse_field(&mut self, d: &[u8]) -> Result<(), DhcpError> {
        let mut pos = 0;
        while pos < d.len() {
            let c = d[pos];
            match c {
                code::PAD => pos += 1,
                code::END => return Ok(()),
                _ => {
                    let len = *d
                        .get(pos + 1)
                        .ok_or_else(|| DhcpError::Truncated("option length".into()))?
                        as usize;
                    let v = d
                        .get(pos + 2..pos + 2 + len)
                        .ok_or_else(|| DhcpError::Truncated(format!("option {c}")))?;
                    self.append_raw(c, v);
                    pos += 2 + len;
                }
            }
        }
        Ok(())
    }

    /// Each option's encoded instances (long values split, RFC 3396), in order.
    pub(crate) fn encoded(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for (c, v) in &self.0 {
            if v.is_empty() {
                out.push(vec![*c, 0]);
                continue;
            }
            for chunk in v.chunks(255) {
                let mut o = Vec::with_capacity(chunk.len() + 2);
                o.push(*c);
                o.push(chunk.len() as u8);
                o.extend_from_slice(chunk);
                out.push(o);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(o: DhcpOption) {
        let v = o.encode().unwrap();
        assert_eq!(DhcpOption::decode(o.code(), &v).unwrap(), o, "{v:?}");
    }

    #[test]
    fn typed_round_trips() {
        let a = Ipv4Addr::new(192, 0, 2, 1);
        let b = Ipv4Addr::new(192, 0, 2, 2);
        for o in [
            DhcpOption::SubnetMask(Ipv4Addr::new(255, 255, 255, 0)),
            DhcpOption::Router(vec![a]),
            DhcpOption::DnsServers(vec![a, b]),
            DhcpOption::HostName("laptop".into()),
            DhcpOption::DomainName("home.arpa".into()),
            DhcpOption::LeaseTime(86400),
            DhcpOption::MessageType(MessageType::Inform),
            DhcpOption::ServerId(a),
            DhcpOption::ParameterRequestList(vec![1, 3, 6, 15, 119, 121]),
            DhcpOption::MaxMessageSize(1500),
            DhcpOption::ClientId(vec![1, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
            DhcpOption::DomainSearch(vec![
                "eng.example.com".into(),
                "example.com".into(),
                "lab".into(),
            ]),
            DhcpOption::ClasslessStaticRoutes(vec![
                Route {
                    destination: Ipv4Addr::new(0, 0, 0, 0),
                    prefix: 0,
                    router: a,
                },
                Route {
                    destination: Ipv4Addr::new(10, 0, 0, 0),
                    prefix: 8,
                    router: b,
                },
                Route {
                    destination: Ipv4Addr::new(10, 17, 0, 0),
                    prefix: 16,
                    router: b,
                },
                Route {
                    destination: Ipv4Addr::new(10, 27, 129, 0),
                    prefix: 24,
                    router: b,
                },
                Route {
                    destination: Ipv4Addr::new(10, 229, 0, 128),
                    prefix: 25,
                    router: b,
                },
            ]),
            DhcpOption::TftpServers(vec![a]),
            DhcpOption::CapwapAc(vec![b]),
            DhcpOption::ClientFqdn(ClientFqdn {
                flags: fqdn_flags::S | fqdn_flags::E,
                name: Some("laptop.home.arpa".into()),
                complete: true,
            }),
            DhcpOption::ClientFqdn(ClientFqdn {
                flags: 0,
                name: Some("laptop".into()),
                complete: false,
            }),
            DhcpOption::Other(224, vec![1, 2, 3]),
        ] {
            roundtrip(o);
        }
    }

    #[test]
    fn rfc_examples() {
        // RFC 3397 section 2 example: compression within the option.
        let v =
            DhcpOption::DomainSearch(vec!["eng.apple.com".into(), "marketing.apple.com".into()])
                .encode()
                .unwrap();
        assert_eq!(
            v,
            [
                3, b'e', b'n', b'g', 5, b'a', b'p', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 9,
                b'm', b'a', b'r', b'k', b'e', b't', b'i', b'n', b'g', 0xc0, 0x04
            ]
        );
        // RFC 3442 section 2 encodings.
        let r = |d: [u8; 4], p| Route {
            destination: Ipv4Addr::from(d),
            prefix: p,
            router: Ipv4Addr::new(1, 2, 3, 4),
        };
        let v =
            DhcpOption::ClasslessStaticRoutes(vec![r([10, 229, 0, 128], 25), r([0, 0, 0, 0], 0)])
                .encode()
                .unwrap();
        assert_eq!(v, [25, 10, 229, 0, 128, 1, 2, 3, 4, 0, 1, 2, 3, 4]);
    }

    #[test]
    fn bad_values() {
        assert!(DhcpOption::decode(code::SUBNET_MASK, &[255, 255]).is_err());
        assert!(DhcpOption::decode(code::ROUTER, &[]).is_err());
        assert!(DhcpOption::decode(code::MESSAGE_TYPE, &[9]).is_err());
        assert!(DhcpOption::decode(code::DOMAIN_SEARCH, &[0xc0, 0x00]).is_err());
        assert!(DhcpOption::decode(code::CLASSLESS_STATIC_ROUTE, &[33, 1, 2, 3, 4, 5]).is_err());
        assert!(DhcpOption::decode(code::CLASSLESS_STATIC_ROUTE, &[24, 10, 0]).is_err());
        assert!(DhcpOption::decode(code::CLIENT_ID, &[1]).is_err());
        assert!(
            DhcpOption::DomainSearch(vec!["a..b".into()])
                .encode()
                .is_err()
        );
        // A client FQDN with E set but ASCII data (buggy clients) still gives the name.
        let f = DhcpOption::decode(code::CLIENT_FQDN, b"\x05\x00\x00printer.lan").unwrap();
        assert_eq!(
            f,
            DhcpOption::ClientFqdn(ClientFqdn {
                flags: 5,
                name: Some("printer.lan".into()),
                complete: false
            })
        );
        // Names with odd characters are dropped.
        let f = DhcpOption::decode(code::CLIENT_FQDN, b"\x00\x00\x00bad name").unwrap();
        assert!(matches!(
            f,
            DhcpOption::ClientFqdn(ClientFqdn { name: None, .. })
        ));
    }

    #[test]
    fn long_options_split_and_join() {
        let mut o = Options::new();
        o.set(DhcpOption::VendorSpecific(vec![7; 600])).unwrap();
        let enc = o.encoded();
        assert_eq!(enc.len(), 3);
        assert_eq!((enc[0][1], enc[1][1], enc[2][1]), (255, 255, 90));
        let mut back = Options::new();
        back.parse_field(&enc.concat()).unwrap();
        assert_eq!(back.raw(code::VENDOR_SPECIFIC).unwrap().len(), 600);
    }
}
