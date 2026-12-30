//! .NET `BinaryReader` and the TechnitiumLibrary helpers built on it (`ReadShortString`,
//! `IPAddressExtensions.ReadFrom`, `EndPointExtensions.ReadFrom`, `NetworkAddress`,
//! `NetworkAccessControl`, `NameServerAddress(BinaryReader)`, `ReadDateTime`).
//!
//! Derived from TechnitiumLibrary `TechnitiumLibrary.IO/BinaryReaderExtensions.cs`,
//! `TechnitiumLibrary.Net/Dns/NameServerAddress.cs`, `TechnitiumLibrary.Net/NetworkAddress.cs` and
//! `TechnitiumLibrary.Net/NetworkAccessControl.cs` (GPL-3.0), translated to Rust and modified.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("{what} at byte {offset}: {message}")]
pub struct ReadError {
    pub what: String,
    pub offset: usize,
    pub message: String,
}

pub type ReadResult<T> = Result<T, ReadError>;

/// A network with a prefix length (`NetworkAddress`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    pub address: IpAddr,
    pub prefix: u8,
}

impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let full = if self.address.is_ipv4() { 32 } else { 128 };
        if self.prefix == full {
            write!(f, "{}", self.address)
        } else {
            write!(f, "{}/{}", self.address, self.prefix)
        }
    }
}

/// An ACL entry (`NetworkAccessControl`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AclEntry {
    pub deny: bool,
    pub network: Network,
}

impl std::fmt::Display for AclEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.deny {
            write!(f, "!{}", self.network)
        } else {
            write!(f, "{}", self.network)
        }
    }
}

/// An end point (`EndPointExtensions.ReadFrom`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndPoint {
    Ip(SocketAddr),
    Domain(String, u16),
    /// An address on a named interface.
    Interface(SocketAddr, String),
}

/// `DnsTransportProtocol`.
pub fn protocol_name(p: u8) -> &'static str {
    match p {
        0 => "udp",
        1 => "tcp",
        2 => "tls",
        3 | 4 => "https",
        5 => "quic",
        253 => "udp-proxy",
        254 => "tcp-proxy",
        _ => "unknown",
    }
}

/// A name server address (`NameServerAddress(BinaryReader)`): its text form and, when stored,
/// its protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameServer {
    pub address: String,
    pub protocol: Option<u8>,
}

pub struct Reader<'a> {
    what: &'a str,
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(what: &'a str, data: &'a [u8]) -> Self {
        Reader { what, data, pos: 0 }
    }

    pub fn err<T>(&self, message: impl Into<String>) -> ReadResult<T> {
        Err(ReadError {
            what: self.what.to_string(),
            offset: self.pos,
            message: message.into(),
        })
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    pub fn at_end(&self) -> bool {
        self.pos >= self.data.len()
    }

    pub fn bytes(&mut self, n: usize) -> ReadResult<&'a [u8]> {
        if self.remaining() < n {
            return self.err(format!("{n} bytes needed, {} left", self.remaining()));
        }
        let b = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(b)
    }

    fn array<const N: usize>(&mut self) -> ReadResult<[u8; N]> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.bytes(N)?);
        Ok(a)
    }

    /// The two-letter format mark files start with.
    pub fn magic(&mut self, expected: &str) -> ReadResult<()> {
        let got = self.bytes(expected.len())?;
        if got != expected.as_bytes() {
            return self.err(format!(
                "not a {expected} file (starts with {:?})",
                String::from_utf8_lossy(got)
            ));
        }
        Ok(())
    }

    pub fn u8(&mut self) -> ReadResult<u8> {
        Ok(self.bytes(1)?[0])
    }

    pub fn bool(&mut self) -> ReadResult<bool> {
        Ok(self.u8()? != 0)
    }

    pub fn u16(&mut self) -> ReadResult<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    pub fn i32(&mut self) -> ReadResult<i32> {
        Ok(i32::from_le_bytes(self.array()?))
    }

    pub fn u32(&mut self) -> ReadResult<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    pub fn i64(&mut self) -> ReadResult<i64> {
        Ok(i64::from_le_bytes(self.array()?))
    }

    pub fn u64(&mut self) -> ReadResult<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    /// `ReadShortString`: a one-byte length and UTF-8.
    pub fn short_string(&mut self) -> ReadResult<String> {
        let n = self.u8()? as usize;
        let b = self.bytes(n)?;
        Ok(String::from_utf8_lossy(b).into_owned())
    }

    /// `BinaryReader.ReadString`: a 7-bit encoded length and UTF-8.
    pub fn string(&mut self) -> ReadResult<String> {
        let mut len: usize = 0;
        let mut shift = 0;
        loop {
            let b = self.u8()?;
            len |= ((b & 0x7f) as usize) << shift;
            if b & 0x80 == 0 {
                break;
            }
            shift += 7;
            if shift > 28 {
                return self.err("string length too long");
            }
        }
        let b = self.bytes(len)?;
        Ok(String::from_utf8_lossy(b).into_owned())
    }

    /// `BinaryReaderExtensions.ReadBuffer`: a length (one byte below 128, else `0x80 | n`
    /// followed by n big-endian bytes) and the bytes.
    pub fn buffer(&mut self) -> ReadResult<Vec<u8>> {
        let first = self.u8()?;
        let len = if first < 0x80 {
            first as usize
        } else {
            let n = (first & 0x7f) as usize;
            if n > 4 {
                return self.err(format!("buffer length of {n} bytes"));
            }
            self.bytes(n)?
                .iter()
                .fold(0usize, |acc, b| (acc << 8) | *b as usize)
        };
        Ok(self.bytes(len)?.to_vec())
    }

    /// `DnsResourceRecord(Stream)`: a record in wire format (names uncompressed).
    pub fn record(&mut self) -> ReadResult<netronym_proto::ResourceRecord> {
        let rest = &self.data[self.pos..];
        let mut r = netronym_proto::wire::Reader::new(rest);
        match netronym_proto::ResourceRecord::read(&mut r) {
            Ok(rr) => {
                self.pos += r.position();
                Ok(rr)
            }
            Err(e) => self.err(format!("record: {e}")),
        }
    }

    /// `ReadDateTime`: milliseconds since the Unix epoch (UTC), as an `i64`.
    pub fn date_time_ms(&mut self) -> ReadResult<i64> {
        self.i64()
    }

    /// `IPAddressExtensions.ReadFrom`.
    pub fn ip(&mut self) -> ReadResult<IpAddr> {
        match self.u8()? {
            1 => Ok(IpAddr::V4(Ipv4Addr::from(self.array::<4>()?))),
            2 => Ok(IpAddr::V6(Ipv6Addr::from(self.array::<16>()?))),
            f => self.err(format!("address family {f}")),
        }
    }

    /// `EndPointExtensions.ReadFrom`.
    pub fn end_point(&mut self) -> ReadResult<EndPoint> {
        match self.u8()? {
            1 => {
                let a = Ipv4Addr::from(self.array::<4>()?);
                Ok(EndPoint::Ip(SocketAddr::new(a.into(), self.u16()?)))
            }
            2 => {
                let a = Ipv6Addr::from(self.array::<16>()?);
                Ok(EndPoint::Ip(SocketAddr::new(a.into(), self.u16()?)))
            }
            3 => {
                let d = self.short_string()?;
                Ok(EndPoint::Domain(d, self.u16()?))
            }
            4 => {
                let a = Ipv4Addr::from(self.array::<4>()?);
                let port = self.u16()?;
                Ok(EndPoint::Interface(
                    SocketAddr::new(a.into(), port),
                    self.short_string()?,
                ))
            }
            5 => {
                let a = Ipv6Addr::from(self.array::<16>()?);
                let port = self.u16()?;
                Ok(EndPoint::Interface(
                    SocketAddr::new(a.into(), port),
                    self.short_string()?,
                ))
            }
            f => self.err(format!("end point type {f}")),
        }
    }

    /// `NetworkAddress.ReadFrom`.
    pub fn network(&mut self) -> ReadResult<Network> {
        let address = self.ip()?;
        let prefix = self.u8()?;
        Ok(Network { address, prefix })
    }

    /// `AuthZoneInfo.ReadNetworkAddressesFrom`: a count byte and networks.
    pub fn networks(&mut self) -> ReadResult<Vec<Network>> {
        let n = self.u8()?;
        (0..n).map(|_| self.network()).collect()
    }

    /// `NetworkAccessControl.ReadFrom`.
    pub fn acl_entry(&mut self) -> ReadResult<AclEntry> {
        let deny = self.u8()? != 0;
        Ok(AclEntry {
            deny,
            network: self.network()?,
        })
    }

    /// `AuthZoneInfo.ReadNetworkACLFrom`: a count byte and entries.
    pub fn acl(&mut self) -> ReadResult<Vec<AclEntry>> {
        let n = self.u8()?;
        (0..n).map(|_| self.acl_entry()).collect()
    }

    /// `NameServerAddress(BinaryReader)`.
    pub fn name_server(&mut self) -> ReadResult<NameServer> {
        match self.u8()? {
            1 => {
                let doh = if self.bool()? {
                    Some(self.short_string()?)
                } else {
                    None
                };
                let domain = if self.bool()? {
                    Some(self.end_point()?)
                } else {
                    None
                };
                let ip = if self.bool()? {
                    Some(self.end_point()?)
                } else {
                    None
                };
                let address = match (doh, ip, domain) {
                    (Some(u), _, _) => u,
                    (None, Some(EndPoint::Ip(a)), _) => a.to_string(),
                    (None, _, Some(EndPoint::Domain(d, p))) => format!("{d}:{p}"),
                    _ => return self.err("empty name server address"),
                };
                Ok(NameServer {
                    address,
                    protocol: None,
                })
            }
            2 => Ok(NameServer {
                address: self.short_string()?,
                protocol: None,
            }),
            3 => {
                let protocol = self.u8()?;
                Ok(NameServer {
                    address: self.short_string()?,
                    protocol: Some(protocol),
                })
            }
            v => self.err(format!("name server address version {v}")),
        }
    }
}

/// Writes what [`Reader`] reads, for tests.
#[cfg(test)]
#[derive(Default)]
pub struct Writer(pub Vec<u8>);

#[cfg(test)]
impl Writer {
    pub fn raw(&mut self, b: &[u8]) -> &mut Self {
        self.0.extend_from_slice(b);
        self
    }
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }
    pub fn bool(&mut self, v: bool) -> &mut Self {
        self.u8(v as u8)
    }
    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.raw(&v.to_le_bytes())
    }
    pub fn i32(&mut self, v: i32) -> &mut Self {
        self.raw(&v.to_le_bytes())
    }
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.raw(&v.to_le_bytes())
    }
    pub fn i64(&mut self, v: i64) -> &mut Self {
        self.raw(&v.to_le_bytes())
    }
    pub fn short_string(&mut self, s: &str) -> &mut Self {
        self.u8(s.len() as u8).raw(s.as_bytes())
    }
    pub fn ip(&mut self, a: IpAddr) -> &mut Self {
        match a {
            IpAddr::V4(a) => self.u8(1).raw(&a.octets()),
            IpAddr::V6(a) => self.u8(2).raw(&a.octets()),
        }
    }
    pub fn network(&mut self, a: &str, prefix: u8) -> &mut Self {
        self.ip(a.parse().unwrap()).u8(prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primitives_round_trip() {
        let mut w = Writer::default();
        w.raw(b"DC")
            .u8(7)
            .short_string("héllo")
            .u16(513)
            .i32(-2)
            .u32(7)
            .i64(1 << 40)
            .network("192.0.2.0", 24)
            .u8(1)
            .u8(1)
            .network("2001:db8::", 32)
            .u8(1)
            .raw(&[192, 0, 2, 1])
            .u16(53)
            .u8(3)
            .short_string("ns.example")
            .u16(853)
            .u8(3)
            .u8(2)
            .short_string("dns.quad9.net")
            .raw(b"\x05hello");
        let data = w.0;
        let mut r = Reader::new("test", &data);
        r.magic("DC").unwrap();
        assert_eq!(r.u8().unwrap(), 7);
        assert_eq!(r.short_string().unwrap(), "héllo");
        assert_eq!(r.u16().unwrap(), 513);
        assert_eq!(r.i32().unwrap(), -2);
        assert_eq!(r.u32().unwrap(), 7);
        assert_eq!(r.i64().unwrap(), 1 << 40);
        assert_eq!(r.network().unwrap().to_string(), "192.0.2.0/24");
        let acl = r.acl().unwrap();
        assert_eq!(acl.len(), 1);
        assert_eq!(acl[0].to_string(), "!2001:db8::/32");
        // An end point inside a v1 name server would differ; plain end points here.
        assert_eq!(
            r.end_point().unwrap(),
            EndPoint::Ip("192.0.2.1:53".parse().unwrap())
        );
        assert_eq!(
            r.end_point().unwrap(),
            EndPoint::Domain("ns.example".into(), 853)
        );
        assert_eq!(
            r.name_server().unwrap(),
            NameServer {
                address: "dns.quad9.net".into(),
                protocol: Some(2)
            }
        );
        assert_eq!(r.string().unwrap(), "hello");
        assert!(r.at_end());
        let e = r.u8().unwrap_err();
        assert!(e.to_string().contains("1 bytes needed"), "{e}");
        let mut r = Reader::new("x", b"ZZ");
        assert!(r.magic("DC").is_err());
    }
}
