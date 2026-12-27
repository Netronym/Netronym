//! Non-DNSSEC RDATA types.
//!
//! Derived from TechnitiumLibrary `Dns/ResourceRecords/Dns{SOA,MX,TXT,HINFO,RP,SRV,NAPTR,CAA,URI,
//! SSHFP,TLSA,APL}RecordData.cs` plus RFC 1183 AFSDB.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use super::RdataType;
use crate::name::Name;
use crate::text::{CharStr, ParseError, Tokens, decode_hex, encode_hex};
use crate::wire::{Canonical, Compression, Reader, WireError, Writer};

/// SOA (RFC 1035 section 3.3.13).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Soa {
    pub mname: Name,
    pub rname: Name,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
}

impl RdataType for Soa {
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Soa {
            mname: r.name()?,
            rname: r.name()?,
            serial: r.u32()?,
            refresh: r.u32()?,
            retry: r.u32()?,
            expire: r.u32()?,
            minimum: r.u32()?,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.name(&self.mname, Compression::Allowed, Canonical::Lowercase);
        w.name(&self.rname, Compression::Allowed, Canonical::Lowercase);
        w.u32(self.serial);
        w.u32(self.refresh);
        w.u32(self.retry);
        w.u32(self.expire);
        w.u32(self.minimum);
        Ok(())
    }

    fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError> {
        Ok(Soa {
            mname: t.name("SOA MNAME")?,
            rname: t.name("SOA RNAME")?,
            serial: t.num("SOA serial")?,
            refresh: parse_ttl(t.str("SOA refresh")?)?,
            retry: parse_ttl(t.str("SOA retry")?)?,
            expire: parse_ttl(t.str("SOA expire")?)?,
            minimum: parse_ttl(t.str("SOA minimum")?)?,
        })
    }
}

impl fmt::Display for Soa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} {} {} {} {}",
            self.mname,
            self.rname,
            self.serial,
            self.refresh,
            self.retry,
            self.expire,
            self.minimum
        )
    }
}

/// Parses a TTL in seconds or BIND unit form (`1h30m`, `2d`, `1w`).
pub fn parse_ttl(s: &str) -> Result<u32, ParseError> {
    if let Ok(v) = s.parse::<u32>() {
        return Ok(v);
    }
    let err = || ParseError::invalid("TTL", s);
    let mut total: u64 = 0;
    let mut cur: u64 = 0;
    let mut have_digit = false;
    for c in s.chars() {
        if let Some(d) = c.to_digit(10) {
            cur = cur * 10 + d as u64;
            have_digit = true;
            if cur > u32::MAX as u64 {
                return Err(err());
            }
            continue;
        }
        let mul = match c.to_ascii_lowercase() {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86400,
            'w' => 604800,
            _ => return Err(err()),
        };
        if !have_digit {
            return Err(err());
        }
        total += cur * mul;
        cur = 0;
        have_digit = false;
    }
    if have_digit || s.is_empty() {
        return Err(err());
    }
    u32::try_from(total).map_err(|_| err())
}

/// MX (RFC 1035 section 3.3.9).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Mx {
    pub preference: u16,
    pub exchange: Name,
}

impl RdataType for Mx {
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Mx {
            preference: r.u16()?,
            exchange: r.name()?,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.u16(self.preference);
        w.name(&self.exchange, Compression::Allowed, Canonical::Lowercase);
        Ok(())
    }

    fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError> {
        Ok(Mx {
            preference: t.num("MX preference")?,
            exchange: t.name("MX exchange")?,
        })
    }
}

impl fmt::Display for Mx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.preference, self.exchange)
    }
}

/// TXT (RFC 1035 section 3.3.14); also used for SPF.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Txt {
    pub strings: Vec<Vec<u8>>,
}

impl Txt {
    /// Builds TXT data from text, splitting into 255-octet character-strings.
    pub fn from_text(s: &str) -> Txt {
        let b = s.as_bytes();
        let strings = if b.is_empty() {
            vec![Vec::new()]
        } else {
            b.chunks(255).map(<[u8]>::to_vec).collect()
        };
        Txt { strings }
    }

    /// The concatenated text (lossy UTF-8).
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.strings.concat()).into_owned()
    }
}

impl RdataType for Txt {
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let mut strings = Vec::new();
        while !r.is_empty() {
            strings.push(r.char_string()?.to_vec());
        }
        Ok(Txt { strings })
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        for s in &self.strings {
            w.char_string(s)?;
        }
        Ok(())
    }

    fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError> {
        let mut strings = Vec::new();
        while !t.is_empty() {
            strings.push(t.char_string("TXT string")?);
        }
        if strings.is_empty() {
            return Err(ParseError::Missing("TXT string"));
        }
        Ok(Txt { strings })
    }
}

impl fmt::Display for Txt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, s) in self.strings.iter().enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            write!(f, "{}", CharStr(s))?;
        }
        Ok(())
    }
}

/// HINFO (RFC 1035 section 3.3.2).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Hinfo {
    pub cpu: Vec<u8>,
    pub os: Vec<u8>,
}

impl RdataType for Hinfo {
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Hinfo {
            cpu: r.char_string()?.to_vec(),
            os: r.char_string()?.to_vec(),
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.char_string(&self.cpu)?;
        w.char_string(&self.os)
    }

    fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError> {
        Ok(Hinfo {
            cpu: t.char_string("HINFO CPU")?,
            os: t.char_string("HINFO OS")?,
        })
    }
}

impl fmt::Display for Hinfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", CharStr(&self.cpu), CharStr(&self.os))
    }
}

/// RP (RFC 1183 section 2.2).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Rp {
    pub mbox: Name,
    pub txt: Name,
}

impl RdataType for Rp {
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Rp {
            mbox: r.name()?,
            txt: r.name()?,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.name(&self.mbox, Compression::Never, Canonical::Lowercase);
        w.name(&self.txt, Compression::Never, Canonical::Lowercase);
        Ok(())
    }

    fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError> {
        Ok(Rp {
            mbox: t.name("RP mbox")?,
            txt: t.name("RP txt")?,
        })
    }
}

impl fmt::Display for Rp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.mbox, self.txt)
    }
}

/// AFSDB (RFC 1183 section 1). The hostname is not compressed (RFC 3597 section 4).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Afsdb {
    pub subtype: u16,
    pub hostname: Name,
}

impl RdataType for Afsdb {
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Afsdb {
            subtype: r.u16()?,
            hostname: r.name()?,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.u16(self.subtype);
        w.name(&self.hostname, Compression::Never, Canonical::Lowercase);
        Ok(())
    }

    fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError> {
        Ok(Afsdb {
            subtype: t.num("AFSDB subtype")?,
            hostname: t.name("AFSDB hostname")?,
        })
    }
}

impl fmt::Display for Afsdb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.subtype, self.hostname)
    }
}

/// SRV (RFC 2782). The target is never compressed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Srv {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    pub target: Name,
}

impl RdataType for Srv {
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Srv {
            priority: r.u16()?,
            weight: r.u16()?,
            port: r.u16()?,
            target: r.name()?,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.u16(self.priority);
        w.u16(self.weight);
        w.u16(self.port);
        w.name(&self.target, Compression::Never, Canonical::Lowercase);
        Ok(())
    }

    fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError> {
        Ok(Srv {
            priority: t.num("SRV priority")?,
            weight: t.num("SRV weight")?,
            port: t.num("SRV port")?,
            target: t.name("SRV target")?,
        })
    }
}

impl fmt::Display for Srv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} {}",
            self.priority, self.weight, self.port, self.target
        )
    }
}

/// NAPTR (RFC 3403).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Naptr {
    pub order: u16,
    pub preference: u16,
    pub flags: Vec<u8>,
    pub services: Vec<u8>,
    pub regexp: Vec<u8>,
    pub replacement: Name,
}

impl RdataType for Naptr {
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Naptr {
            order: r.u16()?,
            preference: r.u16()?,
            flags: r.char_string()?.to_vec(),
            services: r.char_string()?.to_vec(),
            regexp: r.char_string()?.to_vec(),
            replacement: r.name()?,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.u16(self.order);
        w.u16(self.preference);
        w.char_string(&self.flags)?;
        w.char_string(&self.services)?;
        w.char_string(&self.regexp)?;
        w.name(&self.replacement, Compression::Never, Canonical::Lowercase);
        Ok(())
    }

    fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError> {
        Ok(Naptr {
            order: t.num("NAPTR order")?,
            preference: t.num("NAPTR preference")?,
            flags: t.char_string("NAPTR flags")?,
            services: t.char_string("NAPTR services")?,
            regexp: t.char_string("NAPTR regexp")?,
            replacement: t.name("NAPTR replacement")?,
        })
    }
}

impl fmt::Display for Naptr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} {} {} {}",
            self.order,
            self.preference,
            CharStr(&self.flags),
            CharStr(&self.services),
            CharStr(&self.regexp),
            self.replacement
        )
    }
}

/// CAA (RFC 8659).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Caa {
    pub flags: u8,
    pub tag: Vec<u8>,
    pub value: Vec<u8>,
}

impl RdataType for Caa {
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let flags = r.u8()?;
        let tag = r.char_string()?.to_vec();
        if tag.is_empty() || !tag.iter().all(u8::is_ascii_alphanumeric) {
            return Err(WireError::Invalid("CAA tag"));
        }
        Ok(Caa {
            flags,
            tag,
            value: r.rest().to_vec(),
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.u8(self.flags);
        w.char_string(&self.tag)?;
        w.bytes(&self.value);
        Ok(())
    }

    fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError> {
        let flags = t.num("CAA flags")?;
        let tag = t.str("CAA tag")?;
        if tag.is_empty() || !tag.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(ParseError::invalid("CAA tag", tag));
        }
        let value = t.next("CAA value")?.unescape()?;
        Ok(Caa {
            flags,
            tag: tag.as_bytes().to_vec(),
            value,
        })
    }
}

impl fmt::Display for Caa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {}",
            self.flags,
            String::from_utf8_lossy(&self.tag),
            CharStr(&self.value)
        )
    }
}

/// URI (RFC 7553).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Uri {
    pub priority: u16,
    pub weight: u16,
    pub target: Vec<u8>,
}

impl RdataType for Uri {
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Uri {
            priority: r.u16()?,
            weight: r.u16()?,
            target: r.rest().to_vec(),
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.u16(self.priority);
        w.u16(self.weight);
        w.bytes(&self.target);
        Ok(())
    }

    fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError> {
        Ok(Uri {
            priority: t.num("URI priority")?,
            weight: t.num("URI weight")?,
            target: t.next("URI target")?.unescape()?,
        })
    }
}

impl fmt::Display for Uri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {}",
            self.priority,
            self.weight,
            CharStr(&self.target)
        )
    }
}

/// SSHFP (RFC 4255).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Sshfp {
    pub algorithm: u8,
    pub fp_type: u8,
    pub fingerprint: Vec<u8>,
}

impl RdataType for Sshfp {
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Sshfp {
            algorithm: r.u8()?,
            fp_type: r.u8()?,
            fingerprint: r.rest().to_vec(),
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.u8(self.algorithm);
        w.u8(self.fp_type);
        w.bytes(&self.fingerprint);
        Ok(())
    }

    fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError> {
        Ok(Sshfp {
            algorithm: t.num("SSHFP algorithm")?,
            fp_type: t.num("SSHFP type")?,
            fingerprint: t.hex_rest("SSHFP fingerprint")?,
        })
    }
}

impl fmt::Display for Sshfp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {}",
            self.algorithm,
            self.fp_type,
            encode_hex(&self.fingerprint)
        )
    }
}

/// TLSA (RFC 6698); SMIMEA (RFC 8162) shares the format.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tlsa {
    pub usage: u8,
    pub selector: u8,
    pub matching_type: u8,
    pub data: Vec<u8>,
}

impl RdataType for Tlsa {
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Tlsa {
            usage: r.u8()?,
            selector: r.u8()?,
            matching_type: r.u8()?,
            data: r.rest().to_vec(),
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.u8(self.usage);
        w.u8(self.selector);
        w.u8(self.matching_type);
        w.bytes(&self.data);
        Ok(())
    }

    fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError> {
        Ok(Tlsa {
            usage: t.num("TLSA usage")?,
            selector: t.num("TLSA selector")?,
            matching_type: t.num("TLSA matching type")?,
            data: t.hex_rest("TLSA data")?,
        })
    }
}

impl fmt::Display for Tlsa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} {}",
            self.usage,
            self.selector,
            self.matching_type,
            encode_hex(&self.data)
        )
    }
}

/// One APL address prefix item.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AplItem {
    pub family: u16,
    pub prefix: u8,
    pub negation: bool,
    /// Address bytes with trailing zero octets removed (RFC 3123 section 4).
    pub afd: Vec<u8>,
}

/// APL (RFC 3123).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Apl {
    pub items: Vec<AplItem>,
}

impl RdataType for Apl {
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let mut items = Vec::new();
        while !r.is_empty() {
            let family = r.u16()?;
            let prefix = r.u8()?;
            let b = r.u8()?;
            let afd = r.bytes((b & 0x7F) as usize)?.to_vec();
            let (max_len, max_prefix) = match family {
                1 => (4, 32),
                2 => (16, 128),
                _ => (127, u8::MAX),
            };
            if afd.len() > max_len || prefix > max_prefix {
                return Err(WireError::Invalid("APL address length"));
            }
            if afd.last() == Some(&0) {
                return Err(WireError::Invalid("APL trailing zero"));
            }
            items.push(AplItem {
                family,
                prefix,
                negation: b & 0x80 != 0,
                afd,
            });
        }
        Ok(Apl { items })
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        for i in &self.items {
            w.u16(i.family);
            w.u8(i.prefix);
            let len = u8::try_from(i.afd.len())
                .ok()
                .filter(|l| *l <= 0x7F)
                .ok_or(WireError::Invalid("APL address length"))?;
            w.u8(if i.negation { 0x80 } else { 0 } | len);
            w.bytes(&i.afd);
        }
        Ok(())
    }

    fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError> {
        let mut items = Vec::new();
        for tok in t.rest() {
            let s = tok.raw.as_str();
            let (negation, s) = match s.strip_prefix('!') {
                Some(rest) => (true, rest),
                None => (false, s),
            };
            let err = || ParseError::invalid("APL item", tok.raw.clone());
            let (family, rest) = s.split_once(':').ok_or_else(err)?;
            let (addr, prefix) = rest.split_once('/').ok_or_else(err)?;
            let family: u16 = family.parse().map_err(|_| err())?;
            let prefix: u8 = prefix.parse().map_err(|_| err())?;
            let mut afd = match family {
                1 => {
                    if prefix > 32 {
                        return Err(err());
                    }
                    addr.parse::<Ipv4Addr>()
                        .map_err(|_| err())?
                        .octets()
                        .to_vec()
                }
                2 => {
                    if prefix > 128 {
                        return Err(err());
                    }
                    addr.parse::<Ipv6Addr>()
                        .map_err(|_| err())?
                        .octets()
                        .to_vec()
                }
                _ => {
                    let bytes = decode_hex(addr).ok_or_else(err)?;
                    if bytes.len() > 127 {
                        return Err(err());
                    }
                    bytes
                }
            };
            while afd.last() == Some(&0) {
                afd.pop();
            }
            items.push(AplItem {
                family,
                prefix,
                negation,
                afd,
            });
        }
        Ok(Apl { items })
    }
}

impl fmt::Display for Apl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (n, i) in self.items.iter().enumerate() {
            if n > 0 {
                f.write_str(" ")?;
            }
            if i.negation {
                f.write_str("!")?;
            }
            match i.family {
                1 => {
                    let mut o = [0u8; 4];
                    let l = i.afd.len().min(4);
                    o[..l].copy_from_slice(&i.afd[..l]);
                    write!(f, "1:{}/{}", Ipv4Addr::from(o), i.prefix)?;
                }
                2 => {
                    let mut o = [0u8; 16];
                    let l = i.afd.len().min(16);
                    o[..l].copy_from_slice(&i.afd[..l]);
                    write!(f, "2:{}/{}", Ipv6Addr::from(o), i.prefix)?;
                }
                fam => write!(f, "{fam}:{}/{}", encode_hex(&i.afd), i.prefix)?,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_units() {
        assert_eq!(parse_ttl("3600").unwrap(), 3600);
        assert_eq!(parse_ttl("1h30m").unwrap(), 5400);
        assert_eq!(parse_ttl("1W2d").unwrap(), 604800 + 172800);
        assert!(parse_ttl("h").is_err());
        assert!(parse_ttl("1x").is_err());
        assert!(parse_ttl("1h5").is_err());
        assert!(parse_ttl("").is_err());
    }
}
