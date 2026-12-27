//! SVCB and HTTPS (RFC 9460), plus the `dohpath` (RFC 9461) and `ohttp` (RFC 9540) keys.
//!
//! Derived from TechnitiumLibrary `Dns/ResourceRecords/DnsSVCBRecordData.cs`.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use super::RdataType;
use crate::name::Name;
use crate::text::{ParseError, Tokens, decode_base64, encode_base64, unescape};
use crate::wire::{Canonical, Compression, Reader, WireError, Writer};

pub const KEY_MANDATORY: u16 = 0;
pub const KEY_ALPN: u16 = 1;
pub const KEY_NO_DEFAULT_ALPN: u16 = 2;
pub const KEY_PORT: u16 = 3;
pub const KEY_IPV4HINT: u16 = 4;
pub const KEY_ECH: u16 = 5;
pub const KEY_IPV6HINT: u16 = 6;
pub const KEY_DOHPATH: u16 = 7;
pub const KEY_OHTTP: u16 = 8;

fn key_name(key: u16) -> Option<&'static str> {
    Some(match key {
        KEY_MANDATORY => "mandatory",
        KEY_ALPN => "alpn",
        KEY_NO_DEFAULT_ALPN => "no-default-alpn",
        KEY_PORT => "port",
        KEY_IPV4HINT => "ipv4hint",
        KEY_ECH => "ech",
        KEY_IPV6HINT => "ipv6hint",
        KEY_DOHPATH => "dohpath",
        KEY_OHTTP => "ohttp",
        _ => return None,
    })
}

fn parse_key(s: &str) -> Result<u16, ParseError> {
    for k in 0..=KEY_OHTTP {
        if key_name(k) == Some(s) {
            return Ok(k);
        }
    }
    s.strip_prefix("key")
        .and_then(|n| n.parse::<u16>().ok())
        .filter(|k| *k != 65535)
        .ok_or_else(|| ParseError::invalid("SvcParamKey", s))
}

struct KeyDisplay(u16);

impl fmt::Display for KeyDisplay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match key_name(self.0) {
            Some(n) => f.write_str(n),
            None => write!(f, "key{}", self.0),
        }
    }
}

/// A single SvcParam value.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SvcParamValue {
    Mandatory(Vec<u16>),
    Alpn(Vec<Vec<u8>>),
    NoDefaultAlpn,
    Port(u16),
    Ipv4Hint(Vec<Ipv4Addr>),
    Ech(Vec<u8>),
    Ipv6Hint(Vec<Ipv6Addr>),
    DohPath(Vec<u8>),
    Ohttp,
    Unknown(Vec<u8>),
}

impl SvcParamValue {
    fn read(key: u16, r: &mut Reader<'_>) -> Result<Self, WireError> {
        let v = match key {
            KEY_MANDATORY => {
                let mut keys = Vec::new();
                while !r.is_empty() {
                    keys.push(r.u16()?);
                }
                if keys.is_empty()
                    || !keys.windows(2).all(|w| w[0] < w[1])
                    || keys.contains(&KEY_MANDATORY)
                    || keys.contains(&65535)
                {
                    return Err(WireError::Invalid("SVCB mandatory"));
                }
                SvcParamValue::Mandatory(keys)
            }
            KEY_ALPN => {
                let mut ids = Vec::new();
                while !r.is_empty() {
                    let id = r.char_string()?;
                    if id.is_empty() {
                        return Err(WireError::Invalid("SVCB alpn"));
                    }
                    ids.push(id.to_vec());
                }
                if ids.is_empty() {
                    return Err(WireError::Invalid("SVCB alpn"));
                }
                SvcParamValue::Alpn(ids)
            }
            KEY_NO_DEFAULT_ALPN => SvcParamValue::NoDefaultAlpn,
            KEY_PORT => SvcParamValue::Port(r.u16()?),
            KEY_IPV4HINT => {
                let mut v = Vec::new();
                while !r.is_empty() {
                    let b = r.bytes(4)?;
                    v.push(Ipv4Addr::new(b[0], b[1], b[2], b[3]));
                }
                if v.is_empty() {
                    return Err(WireError::Invalid("SVCB ipv4hint"));
                }
                SvcParamValue::Ipv4Hint(v)
            }
            KEY_ECH => SvcParamValue::Ech(r.rest().to_vec()),
            KEY_IPV6HINT => {
                let mut v = Vec::new();
                while !r.is_empty() {
                    let mut o = [0u8; 16];
                    o.copy_from_slice(r.bytes(16)?);
                    v.push(Ipv6Addr::from(o));
                }
                if v.is_empty() {
                    return Err(WireError::Invalid("SVCB ipv6hint"));
                }
                SvcParamValue::Ipv6Hint(v)
            }
            KEY_DOHPATH => SvcParamValue::DohPath(r.rest().to_vec()),
            KEY_OHTTP => SvcParamValue::Ohttp,
            _ => SvcParamValue::Unknown(r.rest().to_vec()),
        };
        if !r.is_empty() {
            return Err(WireError::RdataLength("SvcParam"));
        }
        Ok(v)
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        match self {
            SvcParamValue::Mandatory(keys) => keys.iter().for_each(|k| w.u16(*k)),
            SvcParamValue::Alpn(ids) => {
                for id in ids {
                    w.char_string(id)?;
                }
            }
            SvcParamValue::NoDefaultAlpn | SvcParamValue::Ohttp => {}
            SvcParamValue::Port(p) => w.u16(*p),
            SvcParamValue::Ipv4Hint(v) => v.iter().for_each(|a| w.bytes(&a.octets())),
            SvcParamValue::Ipv6Hint(v) => v.iter().for_each(|a| w.bytes(&a.octets())),
            SvcParamValue::Ech(b) | SvcParamValue::DohPath(b) | SvcParamValue::Unknown(b) => {
                w.bytes(b)
            }
        }
        Ok(())
    }

    fn parse(key: u16, value: Option<&str>) -> Result<Self, ParseError> {
        fn need(v: Option<&str>) -> Result<&str, ParseError> {
            v.ok_or(ParseError::Missing("SvcParam value"))
        }
        let list = |v: &str| -> Result<Vec<Vec<u8>>, ParseError> {
            // Value-list escaping sits on top of character-string escaping (RFC 9460 Appendix A.1).
            let bytes = unescape(v)?;
            let mut items = Vec::new();
            let mut cur = Vec::new();
            let mut it = bytes.into_iter();
            while let Some(c) = it.next() {
                match c {
                    b'\\' => cur.extend(it.next()),
                    b',' => items.push(std::mem::take(&mut cur)),
                    c => cur.push(c),
                }
            }
            items.push(cur);
            Ok(items)
        };
        Ok(match key {
            KEY_MANDATORY => {
                // Keys may appear in any order in presentation form but are sorted on the wire.
                let mut keys = list(need(value)?)?
                    .iter()
                    .map(|k| parse_key(&String::from_utf8_lossy(k)))
                    .collect::<Result<Vec<_>, _>>()?;
                keys.sort_unstable();
                if keys.windows(2).any(|w| w[0] == w[1]) || keys.contains(&KEY_MANDATORY) {
                    return Err(ParseError::invalid("mandatory", need(value)?));
                }
                SvcParamValue::Mandatory(keys)
            }
            KEY_ALPN => {
                let ids = list(need(value)?)?;
                if ids.is_empty() || ids.iter().any(|id| id.is_empty() || id.len() > 255) {
                    return Err(ParseError::invalid("alpn", need(value)?));
                }
                SvcParamValue::Alpn(ids)
            }
            KEY_NO_DEFAULT_ALPN => {
                if let Some(v) = value {
                    return Err(ParseError::invalid("no-default-alpn", v));
                }
                SvcParamValue::NoDefaultAlpn
            }
            KEY_PORT => {
                let v = need(value)?;
                SvcParamValue::Port(v.parse().map_err(|_| ParseError::invalid("port", v))?)
            }
            KEY_IPV4HINT => SvcParamValue::Ipv4Hint(
                need(value)?
                    .split(',')
                    .map(|a| a.parse().map_err(|_| ParseError::invalid("ipv4hint", a)))
                    .collect::<Result<_, _>>()?,
            ),
            KEY_IPV6HINT => SvcParamValue::Ipv6Hint(
                need(value)?
                    .split(',')
                    .map(|a| a.parse().map_err(|_| ParseError::invalid("ipv6hint", a)))
                    .collect::<Result<_, _>>()?,
            ),
            KEY_ECH => {
                let v = need(value)?;
                SvcParamValue::Ech(decode_base64(v).ok_or_else(|| ParseError::invalid("ech", v))?)
            }
            KEY_DOHPATH => SvcParamValue::DohPath(unescape(need(value)?)?),
            KEY_OHTTP => {
                if let Some(v) = value {
                    return Err(ParseError::invalid("ohttp", v));
                }
                SvcParamValue::Ohttp
            }
            _ => SvcParamValue::Unknown(match value {
                Some(v) => unescape(v)?,
                None => Vec::new(),
            }),
        })
    }
}

fn fmt_escaped(b: &[u8], extra: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    for &c in b {
        if c == b'\\' || c == b'"' || extra.contains(&c) {
            write!(f, "\\{}", c as char)?;
        } else if (0x21..=0x7E).contains(&c) {
            write!(f, "{}", c as char)?;
        } else {
            write!(f, "\\{c:03}")?;
        }
    }
    Ok(())
}

/// SVCB/HTTPS RDATA. `params` are kept sorted by key with no duplicates.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Svcb {
    pub priority: u16,
    pub target: Name,
    pub params: Vec<(u16, SvcParamValue)>,
}

impl Svcb {
    pub fn get(&self, key: u16) -> Option<&SvcParamValue> {
        self.params.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
    }

    pub fn is_alias(&self) -> bool {
        self.priority == 0
    }
}

impl RdataType for Svcb {
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let priority = r.u16()?;
        let target = r.name()?;
        let mut params: Vec<(u16, SvcParamValue)> = Vec::new();
        while !r.is_empty() {
            let key = r.u16()?;
            if key == 65535 || params.last().is_some_and(|(k, _)| *k >= key) {
                return Err(WireError::Invalid("SvcParamKey order"));
            }
            let len = r.u16()? as usize;
            let mut sub = r.sub(len)?;
            params.push((key, SvcParamValue::read(key, &mut sub)?));
        }
        Ok(Svcb {
            priority,
            target,
            params,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.u16(self.priority);
        w.name(&self.target, Compression::Never, Canonical::Preserve);
        for (key, value) in &self.params {
            w.u16(*key);
            let pos = w.begin_length();
            value.write(w)?;
            w.end_length(pos)?;
        }
        Ok(())
    }

    fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError> {
        let priority = t.num("SVCB priority")?;
        let target = t.name("SVCB target")?;
        let mut params: Vec<(u16, SvcParamValue)> = Vec::new();
        while let Some(tok) = t.peek() {
            t.next("SvcParam")?;
            let (key, value) = match tok.raw.split_once('=') {
                Some((k, "")) => {
                    // `key="quoted value"` tokenizes as `key=` followed by a quoted token.
                    let v = t.next("SvcParam value")?;
                    (k, Some(v.raw.as_str()))
                }
                Some((k, v)) => (k, Some(v)),
                None => (tok.raw.as_str(), None),
            };
            let key = parse_key(key)?;
            if params.iter().any(|(k, _)| *k == key) {
                return Err(ParseError::invalid("SvcParamKey", "duplicate key"));
            }
            params.push((key, SvcParamValue::parse(key, value)?));
        }
        params.sort_by_key(|(k, _)| *k);
        Ok(Svcb {
            priority,
            target,
            params,
        })
    }
}

impl fmt::Display for Svcb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.priority, self.target)?;
        for (key, value) in &self.params {
            write!(f, " {}", KeyDisplay(*key))?;
            match value {
                SvcParamValue::NoDefaultAlpn | SvcParamValue::Ohttp => {}
                SvcParamValue::Mandatory(keys) => {
                    f.write_str("=")?;
                    for (i, k) in keys.iter().enumerate() {
                        if i > 0 {
                            f.write_str(",")?;
                        }
                        write!(f, "{}", KeyDisplay(*k))?;
                    }
                }
                SvcParamValue::Alpn(ids) => {
                    f.write_str("=\"")?;
                    for (i, id) in ids.iter().enumerate() {
                        if i > 0 {
                            f.write_str(",")?;
                        }
                        let mut v = Vec::with_capacity(id.len());
                        for &c in id {
                            if c == b',' || c == b'\\' {
                                v.push(b'\\');
                            }
                            v.push(c);
                        }
                        fmt_escaped(&v, b"", f)?;
                    }
                    f.write_str("\"")?;
                }
                SvcParamValue::Port(p) => write!(f, "={p}")?,
                SvcParamValue::Ipv4Hint(v) => {
                    let s: Vec<String> = v.iter().map(ToString::to_string).collect();
                    write!(f, "={}", s.join(","))?;
                }
                SvcParamValue::Ipv6Hint(v) => {
                    let s: Vec<String> = v.iter().map(ToString::to_string).collect();
                    write!(f, "={}", s.join(","))?;
                }
                SvcParamValue::Ech(b) => {
                    if b.is_empty() {
                        f.write_str("=\"\"")?;
                    } else {
                        write!(f, "={}", encode_base64(b))?;
                    }
                }
                SvcParamValue::DohPath(b) | SvcParamValue::Unknown(b) => {
                    f.write_str("=\"")?;
                    fmt_escaped(b, b"", f)?;
                    f.write_str("\"")?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::tokenize;

    fn parse(s: &str) -> Svcb {
        let toks = tokenize(s).unwrap();
        let origin = Name::parse("example.com").unwrap();
        Svcb::parse(&mut Tokens::new(&toks, &origin)).unwrap()
    }

    #[test]
    fn rfc9460_d2_vectors() {
        // RFC 9460 Appendix D.2, "multiple key/value pairs, unsorted".
        let s = parse(
            r#"16 foo.example.org. (alpn=h2,h3-19 mandatory=ipv4hint,alpn ipv4hint=192.0.2.1)"#,
        );
        let mut w = Writer::new();
        s.write(&mut w).unwrap();
        let expected: &[u8] = &[
            0x00, 0x10, 0x03, b'f', b'o', b'o', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e',
            0x03, b'o', b'r', b'g', 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01, 0x00, 0x04, 0x00,
            0x01, 0x00, 0x09, 0x02, b'h', b'2', 0x05, b'h', b'3', b'-', b'1', b'9', 0x00, 0x04,
            0x00, 0x04, 0xc0, 0x00, 0x02, 0x01,
        ];
        assert_eq!(w.as_slice(), expected);
        let back = Svcb::read(&mut Reader::new(expected)).unwrap();
        assert_eq!(back, s);

        // Escaped comma inside an ALPN value.
        let s = parse(r#"16 foo.example.org. alpn="f\\\\oo\\,bar,h2""#);
        assert_eq!(
            s.get(KEY_ALPN),
            Some(&SvcParamValue::Alpn(vec![
                b"f\\oo,bar".to_vec(),
                b"h2".to_vec()
            ]))
        );
        let shown = s.to_string();
        assert_eq!(parse(&shown), s, "{shown}");
    }

    #[test]
    fn rejects_unsorted_wire_keys() {
        let wire = [0, 1, 0, 0, 3, 0, 2, 0, 53, 0, 1, 0, 3, 2, b'h', b'2'];
        assert!(Svcb::read(&mut Reader::new(&wire)).is_err());
    }
}
