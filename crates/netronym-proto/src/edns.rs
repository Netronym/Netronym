//! EDNS(0) (RFC 6891) and its options.
//!
//! Derived from TechnitiumLibrary `Dns/DnsDatagramEdns.cs`, `Dns/ResourceRecords/DnsOPTRecordData.cs`
//! and `Dns/EDnsOptions/*`.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::text::encode_hex;
use crate::wire::{Reader, WireError, Writer};

pub const OPTION_NSID: u16 = 3;
pub const OPTION_CLIENT_SUBNET: u16 = 8;
pub const OPTION_EXPIRE: u16 = 9;
pub const OPTION_COOKIE: u16 = 10;
pub const OPTION_TCP_KEEPALIVE: u16 = 11;
pub const OPTION_PADDING: u16 = 12;
pub const OPTION_EXTENDED_ERROR: u16 = 15;

/// Default EDNS UDP payload size (DNS Flag Day 2020).
pub const DEFAULT_UDP_PAYLOAD_SIZE: u16 = 1232;
pub const MAX_UDP_PAYLOAD_SIZE: u16 = 4096;

/// EDNS Client Subnet (RFC 7871).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ClientSubnet {
    pub source_prefix: u8,
    pub scope_prefix: u8,
    /// Address with bits beyond `source_prefix` cleared.
    pub address: IpAddr,
}

impl ClientSubnet {
    pub fn new(address: IpAddr, source_prefix: u8, scope_prefix: u8) -> Self {
        ClientSubnet {
            source_prefix,
            scope_prefix,
            address: mask(address, source_prefix),
        }
    }

    pub fn family(&self) -> u16 {
        match self.address {
            IpAddr::V4(_) => 1,
            IpAddr::V6(_) => 2,
        }
    }
}

/// Clears the bits of `addr` past `prefix`.
pub fn mask(addr: IpAddr, prefix: u8) -> IpAddr {
    match addr {
        IpAddr::V4(a) => {
            let bits = u32::from(a);
            let m = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix.min(32) as u32)
            };
            IpAddr::V4(Ipv4Addr::from(bits & m))
        }
        IpAddr::V6(a) => {
            let bits = u128::from(a);
            let m = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix.min(128) as u32)
            };
            IpAddr::V6(Ipv6Addr::from(bits & m))
        }
    }
}

/// An EDNS option.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EdnsOption {
    ClientSubnet(ClientSubnet),
    /// RFC 7314: empty in queries, the SOA expire timer in responses.
    Expire(Option<u32>),
    /// RFC 7830: the number of zero octets.
    Padding(u16),
    /// RFC 8914.
    ExtendedError {
        info_code: u16,
        extra_text: String,
    },
    /// RFC 7873: an 8-byte client cookie and, in responses and later queries, the server
    /// cookie (8 to 32 bytes).
    Cookie {
        client: [u8; 8],
        server: Vec<u8>,
    },
    Unknown {
        code: u16,
        data: Vec<u8>,
    },
}

impl EdnsOption {
    pub fn code(&self) -> u16 {
        match self {
            EdnsOption::ClientSubnet(_) => OPTION_CLIENT_SUBNET,
            EdnsOption::Expire(_) => OPTION_EXPIRE,
            EdnsOption::Padding(_) => OPTION_PADDING,
            EdnsOption::ExtendedError { .. } => OPTION_EXTENDED_ERROR,
            EdnsOption::Cookie { .. } => OPTION_COOKIE,
            EdnsOption::Unknown { code, .. } => *code,
        }
    }

    fn read(code: u16, r: &mut Reader<'_>) -> Result<Self, WireError> {
        let opt = match code {
            OPTION_CLIENT_SUBNET => {
                let family = r.u16()?;
                let source_prefix = r.u8()?;
                let scope_prefix = r.u8()?;
                let addr = r.rest();
                let max = match family {
                    1 => 32,
                    2 => 128,
                    _ => return Err(WireError::Invalid("ECS family")),
                };
                if source_prefix > max || scope_prefix > max {
                    return Err(WireError::Invalid("ECS prefix"));
                }
                if addr.len() != (source_prefix as usize).div_ceil(8) {
                    return Err(WireError::Invalid("ECS address length"));
                }
                let address = if family == 1 {
                    let mut o = [0u8; 4];
                    o[..addr.len()].copy_from_slice(addr);
                    IpAddr::V4(Ipv4Addr::from(o))
                } else {
                    let mut o = [0u8; 16];
                    o[..addr.len()].copy_from_slice(addr);
                    IpAddr::V6(Ipv6Addr::from(o))
                };
                // RFC 7871 section 6: bits past SOURCE PREFIX-LENGTH must be zero.
                if mask(address, source_prefix) != address {
                    return Err(WireError::Invalid("ECS address bits"));
                }
                EdnsOption::ClientSubnet(ClientSubnet {
                    source_prefix,
                    scope_prefix,
                    address,
                })
            }
            OPTION_EXPIRE => match r.remaining() {
                0 => EdnsOption::Expire(None),
                4 => EdnsOption::Expire(Some(r.u32()?)),
                _ => return Err(WireError::RdataLength("EDNS EXPIRE")),
            },
            OPTION_PADDING => {
                let n = r.rest().len();
                EdnsOption::Padding(n as u16)
            }
            OPTION_EXTENDED_ERROR => {
                let info_code = r.u16()?;
                let extra_text = String::from_utf8_lossy(r.rest()).into_owned();
                if extra_text.len() > u16::MAX as usize - 2 {
                    return Err(WireError::RdataLength("EDNS EDE"));
                }
                EdnsOption::ExtendedError {
                    info_code,
                    extra_text,
                }
            }
            OPTION_COOKIE => {
                // RFC 7873 section 5.2.2: any other length is FORMERR.
                let data = r.rest();
                if !(data.len() == 8 || (16..=40).contains(&data.len())) {
                    return Err(WireError::RdataLength("EDNS COOKIE"));
                }
                let mut client = [0u8; 8];
                client.copy_from_slice(&data[..8]);
                EdnsOption::Cookie {
                    client,
                    server: data[8..].to_vec(),
                }
            }
            code => EdnsOption::Unknown {
                code,
                data: r.rest().to_vec(),
            },
        };
        Ok(opt)
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.u16(self.code());
        let pos = w.begin_length();
        match self {
            EdnsOption::ClientSubnet(ecs) => {
                w.u16(ecs.family());
                w.u8(ecs.source_prefix);
                w.u8(ecs.scope_prefix);
                let n = (ecs.source_prefix as usize).div_ceil(8);
                match ecs.address {
                    IpAddr::V4(a) => w.bytes(&a.octets()[..n.min(4)]),
                    IpAddr::V6(a) => w.bytes(&a.octets()[..n.min(16)]),
                }
            }
            EdnsOption::Expire(v) => {
                if let Some(v) = v {
                    w.u32(*v);
                }
            }
            EdnsOption::Padding(n) => w.bytes(&vec![0; *n as usize]),
            EdnsOption::ExtendedError {
                info_code,
                extra_text,
            } => {
                w.u16(*info_code);
                w.bytes(extra_text.as_bytes());
            }
            EdnsOption::Cookie { client, server } => {
                w.bytes(client);
                w.bytes(server);
            }
            EdnsOption::Unknown { data, .. } => w.bytes(data),
        }
        w.end_length(pos)
    }

    /// Encoded size including the 4-byte option header.
    pub fn wire_len(&self) -> usize {
        let mut w = Writer::new();
        let _ = self.write(&mut w);
        w.len()
    }
}

impl fmt::Display for EdnsOption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EdnsOption::ClientSubnet(e) => {
                write!(
                    f,
                    "ECS {}/{}/{}",
                    e.address, e.source_prefix, e.scope_prefix
                )
            }
            EdnsOption::Expire(Some(v)) => write!(f, "EXPIRE {v}"),
            EdnsOption::Expire(None) => f.write_str("EXPIRE"),
            EdnsOption::Padding(n) => write!(f, "PADDING {n}"),
            EdnsOption::ExtendedError {
                info_code,
                extra_text,
            } => write!(f, "EDE {info_code} {extra_text:?}"),
            EdnsOption::Cookie { client, server } => {
                write!(f, "COOKIE {}{}", encode_hex(client), encode_hex(server))
            }
            EdnsOption::Unknown { code, data } => write!(f, "OPT{code} {}", encode_hex(data)),
        }
    }
}

/// Reads OPT RDATA (a sequence of options).
pub fn read_options(r: &mut Reader<'_>) -> Result<Vec<EdnsOption>, WireError> {
    let mut options = Vec::new();
    while !r.is_empty() {
        let code = r.u16()?;
        let len = r.u16()? as usize;
        let mut sub = r.sub(len)?;
        let opt = EdnsOption::read(code, &mut sub)?;
        if !sub.is_empty() {
            return Err(WireError::RdataLength("EDNS option"));
        }
        options.push(opt);
    }
    Ok(options)
}

pub fn write_options(options: &[EdnsOption], w: &mut Writer) -> Result<(), WireError> {
    for o in options {
        o.write(w)?;
    }
    Ok(())
}

/// The OPT pseudo-record of a message, decoded.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Edns {
    pub udp_payload_size: u16,
    pub version: u8,
    pub dnssec_ok: bool,
    /// Remaining (currently undefined) flag bits.
    pub z: u16,
    pub options: Vec<EdnsOption>,
}

impl Default for Edns {
    fn default() -> Self {
        Edns {
            udp_payload_size: DEFAULT_UDP_PAYLOAD_SIZE,
            version: 0,
            dnssec_ok: false,
            z: 0,
            options: Vec::new(),
        }
    }
}

impl Edns {
    pub fn option(&self, code: u16) -> Option<&EdnsOption> {
        self.options.iter().find(|o| o.code() == code)
    }

    pub fn client_subnet(&self) -> Option<&ClientSubnet> {
        self.options.iter().find_map(|o| match o {
            EdnsOption::ClientSubnet(e) => Some(e),
            _ => None,
        })
    }

    /// The OPT TTL field for the given upper 8 bits of the extended RCODE.
    pub(crate) fn ttl(&self, ext_rcode: u8) -> u32 {
        ((ext_rcode as u32) << 24)
            | ((self.version as u32) << 16)
            | if self.dnssec_ok { 0x8000 } else { 0 }
            | (self.z as u32 & 0x7FFF)
    }

    /// Size of the encoded OPT record.
    pub fn wire_len(&self) -> usize {
        11 + self.options.iter().map(EdnsOption::wire_len).sum::<usize>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(o: EdnsOption) {
        let mut w = Writer::new();
        write_options(std::slice::from_ref(&o), &mut w).unwrap();
        let back = read_options(&mut Reader::new(w.as_slice())).unwrap();
        assert_eq!(back, vec![o]);
    }

    #[test]
    fn options_round_trip() {
        round_trip(EdnsOption::ClientSubnet(ClientSubnet::new(
            "192.0.2.77".parse().unwrap(),
            24,
            0,
        )));
        round_trip(EdnsOption::ClientSubnet(ClientSubnet::new(
            "2001:db8::1".parse().unwrap(),
            56,
            48,
        )));
        round_trip(EdnsOption::Expire(None));
        round_trip(EdnsOption::Expire(Some(86400)));
        round_trip(EdnsOption::Padding(17));
        round_trip(EdnsOption::ExtendedError {
            info_code: 18,
            extra_text: "prohibited".into(),
        });
        round_trip(EdnsOption::Cookie {
            client: [1; 8],
            server: Vec::new(),
        });
        round_trip(EdnsOption::Cookie {
            client: [1; 8],
            server: vec![2; 16],
        });
        round_trip(EdnsOption::Unknown {
            code: 65001,
            data: vec![1; 8],
        });
    }

    #[test]
    fn cookie_lengths() {
        // RFC 7873 section 5.2.2: 8, or 16 to 40 bytes.
        for (len, ok) in [
            (8, true),
            (16, true),
            (40, true),
            (7, false),
            (12, false),
            (41, false),
        ] {
            let mut wire = vec![0, 10, 0, len as u8];
            wire.extend(std::iter::repeat_n(7u8, len));
            assert_eq!(read_options(&mut Reader::new(&wire)).is_ok(), ok, "{len}");
        }
    }

    #[test]
    fn ecs_rejects_dirty_bits() {
        // family 1, /24, address 192.0.2 plus a stray 4th byte
        let wire = [0, 8, 0, 8, 0, 1, 24, 0, 192, 0, 2, 1];
        assert!(read_options(&mut Reader::new(&wire)).is_err());
        // family 1, /23 with the 24th bit set
        let wire = [0, 8, 0, 7, 0, 1, 23, 0, 192, 0, 3];
        assert!(read_options(&mut Reader::new(&wire)).is_err());
    }
}
