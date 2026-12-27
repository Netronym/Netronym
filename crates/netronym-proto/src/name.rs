//! Domain names.
//!
//! Derived from the name handling in TechnitiumLibrary `Dns/DnsDatagram.cs`
//! (`SerializeDomainName`, `DeserializeDomainName`, `ToLowerInvariantAscii`) and
//! `Dns/DnsClient.cs` (`IsDomainNameValid`).
//!
//! Names are kept in uncompressed wire form, so labels may hold any octet (including `.`),
//! comparisons are ASCII case-insensitive (RFC 4343), and ordering is RFC 4034 section 6.1
//! canonical order. [`Name::to_api_string`] gives the string form used by the HTTP API.

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use crate::wire::{Reader, WireError};

pub const MAX_LABEL_LEN: usize = 63;
pub const MAX_NAME_LEN: usize = 255;

/// Errors produced when parsing a name from presentation format.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NameError {
    #[error("empty label")]
    EmptyLabel,
    #[error("label exceeds 63 octets")]
    LabelTooLong,
    #[error("domain name exceeds 255 octets")]
    NameTooLong,
    #[error("invalid escape sequence")]
    BadEscape,
    #[error("invalid internationalized domain name")]
    Idna,
}

/// An absolute domain name stored in uncompressed wire format (including the root label).
#[derive(Clone)]
pub struct Name {
    wire: Vec<u8>,
}

impl Name {
    /// The root name (`.`).
    pub fn root() -> Self {
        Name { wire: vec![0] }
    }

    pub fn is_root(&self) -> bool {
        self.wire.len() == 1
    }

    /// Builds a name from raw labels (most specific first).
    pub fn from_labels<I, L>(labels: I) -> Result<Self, NameError>
    where
        I: IntoIterator<Item = L>,
        L: AsRef<[u8]>,
    {
        let mut wire = Vec::new();
        for label in labels {
            let label = label.as_ref();
            if label.is_empty() {
                return Err(NameError::EmptyLabel);
            }
            if label.len() > MAX_LABEL_LEN {
                return Err(NameError::LabelTooLong);
            }
            wire.push(label.len() as u8);
            wire.extend_from_slice(label);
        }
        wire.push(0);
        if wire.len() > MAX_NAME_LEN {
            return Err(NameError::NameTooLong);
        }
        Ok(Name { wire })
    }

    /// Parses presentation format. A trailing dot is optional: the name is always absolute.
    pub fn parse(s: &str) -> Result<Self, NameError> {
        Self::parse_inner(s).map(|(n, _)| n)
    }

    /// Parses presentation format relative to `origin`. `@` means the origin itself; names without a
    /// trailing dot get the origin appended (RFC 1035 section 5.1).
    pub fn parse_relative(s: &str, origin: &Name) -> Result<Self, NameError> {
        if s == "@" {
            return Ok(origin.clone());
        }
        let (name, absolute) = Self::parse_inner(s)?;
        if absolute {
            Ok(name)
        } else {
            name.concat(origin)
        }
    }

    fn parse_inner(s: &str) -> Result<(Self, bool), NameError> {
        if s == "." || s.is_empty() {
            return Ok((Name::root(), true));
        }
        let bytes = s.as_bytes();
        let mut labels: Vec<Vec<u8>> = Vec::new();
        let mut cur = Vec::new();
        let mut i = 0;
        let mut absolute = false;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => {
                    let next = *bytes.get(i + 1).ok_or(NameError::BadEscape)?;
                    if next.is_ascii_digit() {
                        let d = bytes.get(i + 1..i + 4).ok_or(NameError::BadEscape)?;
                        if !d.iter().all(u8::is_ascii_digit) {
                            return Err(NameError::BadEscape);
                        }
                        let v = (d[0] - b'0') as u16 * 100
                            + (d[1] - b'0') as u16 * 10
                            + (d[2] - b'0') as u16;
                        cur.push(u8::try_from(v).map_err(|_| NameError::BadEscape)?);
                        i += 4;
                    } else {
                        cur.push(next);
                        i += 2;
                    }
                }
                b'.' => {
                    if cur.is_empty() {
                        return Err(NameError::EmptyLabel);
                    }
                    labels.push(std::mem::take(&mut cur));
                    i += 1;
                    if i == bytes.len() {
                        absolute = true;
                    }
                }
                c => {
                    cur.push(c);
                    i += 1;
                }
            }
        }
        if !cur.is_empty() {
            labels.push(cur);
        }
        Ok((Name::from_labels(labels)?, absolute))
    }

    /// Reads a possibly compressed name. Pointers must point strictly backwards, which bounds the
    /// loop and rejects pointer cycles.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let msg = r.message();
        let mut pos = r.position();
        let limit = r.end();
        let mut wire = Vec::with_capacity(32);
        let mut resume: Option<usize> = None;
        // Pointers may only target bytes before the earliest position visited so far.
        let mut floor = pos;
        loop {
            let max = if resume.is_none() { limit } else { msg.len() };
            if pos >= max {
                return Err(WireError::UnexpectedEnd);
            }
            let len = msg[pos];
            match len & 0xC0 {
                0x00 => {
                    let len = len as usize;
                    if pos + 1 + len > max {
                        return Err(WireError::UnexpectedEnd);
                    }
                    wire.extend_from_slice(&msg[pos..pos + 1 + len]);
                    if wire.len() > MAX_NAME_LEN {
                        return Err(WireError::NameTooLong);
                    }
                    pos += 1 + len;
                    if len == 0 {
                        break;
                    }
                }
                0xC0 => {
                    if pos + 2 > max {
                        return Err(WireError::UnexpectedEnd);
                    }
                    let target = (u16::from_be_bytes([msg[pos], msg[pos + 1]]) & 0x3FFF) as usize;
                    if target >= floor {
                        return Err(WireError::BadPointer);
                    }
                    if resume.is_none() {
                        resume = Some(pos + 2);
                    }
                    floor = target;
                    pos = target;
                }
                other => return Err(WireError::BadLabelType(other)),
            }
        }
        r.advance_to(resume.unwrap_or(pos));
        Ok(Name { wire })
    }

    /// The uncompressed wire form, including the terminating root label.
    pub fn as_wire(&self) -> &[u8] {
        &self.wire
    }

    pub fn wire_len(&self) -> usize {
        self.wire.len()
    }

    /// Labels from most to least specific, excluding the root label.
    pub fn labels(&self) -> Labels<'_> {
        Labels {
            wire: &self.wire,
            pos: 0,
        }
    }

    pub fn label_count(&self) -> usize {
        self.labels().count()
    }

    pub fn first_label(&self) -> Option<&[u8]> {
        self.labels().next()
    }

    /// The name with its first label removed (`None` for the root).
    pub fn parent(&self) -> Option<Name> {
        if self.is_root() {
            return None;
        }
        let skip = 1 + self.wire[0] as usize;
        Some(Name {
            wire: self.wire[skip..].to_vec(),
        })
    }

    /// Keeps only the last `n` labels.
    pub fn trim_to(&self, n: usize) -> Name {
        let count = self.label_count();
        let mut name = self.clone();
        for _ in n..count {
            name = name.parent().unwrap_or_else(Name::root);
        }
        name
    }

    /// True when `self` equals `other` or is below it.
    pub fn is_subdomain_of(&self, other: &Name) -> bool {
        if other.wire.len() > self.wire.len() {
            return false;
        }
        let offset = self.wire.len() - other.wire.len();
        if !self.wire[offset..].eq_ignore_ascii_case(&other.wire) {
            return false;
        }
        // The match must start on a label boundary.
        let mut pos = 0;
        while pos < offset {
            pos += 1 + self.wire[pos] as usize;
        }
        pos == offset
    }

    pub fn is_wildcard(&self) -> bool {
        self.first_label() == Some(b"*")
    }

    /// Hostname-style validity check: every label is
    /// either exactly `*` or made of `[A-Za-z0-9-_/]`. Requests for other names get FORMERR and
    /// zone files containing them are rejected.
    pub fn is_valid_domain_name(&self) -> bool {
        self.labels().all(|l| {
            l == b"*"
                || l.iter()
                    .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'/'))
        })
    }

    /// Prepends a single label.
    pub fn prepend(&self, label: &[u8]) -> Result<Name, NameError> {
        if label.is_empty() {
            return Err(NameError::EmptyLabel);
        }
        if label.len() > MAX_LABEL_LEN {
            return Err(NameError::LabelTooLong);
        }
        let mut wire = Vec::with_capacity(self.wire.len() + label.len() + 1);
        wire.push(label.len() as u8);
        wire.extend_from_slice(label);
        wire.extend_from_slice(&self.wire);
        if wire.len() > MAX_NAME_LEN {
            return Err(NameError::NameTooLong);
        }
        Ok(Name { wire })
    }

    /// Appends `suffix` to this name (treating `self` as relative).
    pub fn concat(&self, suffix: &Name) -> Result<Name, NameError> {
        let mut wire = self.wire[..self.wire.len() - 1].to_vec();
        wire.extend_from_slice(&suffix.wire);
        if wire.len() > MAX_NAME_LEN {
            return Err(NameError::NameTooLong);
        }
        Ok(Name { wire })
    }

    /// Replaces the `old` suffix with `new` (DNAME substitution, RFC 6672).
    pub fn replace_suffix(&self, old: &Name, new: &Name) -> Result<Name, NameError> {
        if !self.is_subdomain_of(old) {
            return Ok(self.clone());
        }
        let keep = self.wire.len() - old.wire.len();
        let mut wire = self.wire[..keep].to_vec();
        wire.extend_from_slice(&new.wire);
        if wire.len() > MAX_NAME_LEN {
            return Err(NameError::NameTooLong);
        }
        Ok(Name { wire })
    }

    pub fn to_lowercase(&self) -> Name {
        Name {
            wire: self.wire.iter().map(u8::to_ascii_lowercase).collect(),
        }
    }

    /// The HTTP API's string form: labels decoded as Latin-1, joined with `.`, no trailing dot,
    /// root is the empty string.
    pub fn to_api_string(&self) -> String {
        let mut s = String::with_capacity(self.wire.len());
        for (i, label) in self.labels().enumerate() {
            if i > 0 {
                s.push('.');
            }
            s.extend(label.iter().map(|&b| b as char));
        }
        s
    }

    /// Parses the HTTP API's string form (Latin-1, no escapes, optional trailing dot).
    pub fn from_api_str(s: &str) -> Result<Name, NameError> {
        let s = s.strip_suffix('.').unwrap_or(s);
        if s.is_empty() {
            return Ok(Name::root());
        }
        let mut labels = Vec::new();
        for part in s.split('.') {
            let mut label = Vec::with_capacity(part.len());
            for c in part.chars() {
                label.push(u8::try_from(c as u32).map_err(|_| NameError::BadEscape)?);
            }
            labels.push(label);
        }
        Name::from_labels(labels)
    }

    /// Parses a possibly internationalized name, converting it to its ASCII (A-label) form
    /// (UTS #46 / RFC 5891). Plain ASCII input goes through [`Name::parse`] unchanged, so escapes
    /// still work.
    pub fn from_unicode(s: &str) -> Result<Self, NameError> {
        if s.is_ascii() {
            return Name::parse(s);
        }
        let ascii = idna::domain_to_ascii(s).map_err(|_| NameError::Idna)?;
        Name::parse(&ascii)
    }

    /// Presentation form with A-labels converted to Unicode where valid (no trailing dot).
    pub fn to_unicode(&self) -> String {
        self.try_to_unicode()
            .unwrap_or_else(|| self.to_api_string())
    }

    /// Converts A-labels to Unicode when the name contains punycode (`xn--`) and decodes validly.
    pub fn try_to_unicode(&self) -> Option<String> {
        let s = self.to_api_string();
        if !s
            .as_bytes()
            .windows(4)
            .any(|w| w.eq_ignore_ascii_case(b"xn--"))
        {
            return None;
        }
        let (u, result) = idna::domain_to_unicode(&s);
        if result.is_ok() && u != s {
            Some(u)
        } else {
            None
        }
    }

    /// RFC 4034 section 6.1 canonical ordering.
    pub fn canonical_cmp(&self, other: &Name) -> Ordering {
        let a: Vec<&[u8]> = self.labels().collect();
        let b: Vec<&[u8]> = other.labels().collect();
        for (la, lb) in a.iter().rev().zip(b.iter().rev()) {
            let ord = la
                .iter()
                .map(u8::to_ascii_lowercase)
                .cmp(lb.iter().map(u8::to_ascii_lowercase));
            if ord != Ordering::Equal {
                return ord;
            }
        }
        a.len().cmp(&b.len())
    }
}

/// Iterator over the labels of a [`Name`].
pub struct Labels<'a> {
    wire: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for Labels<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let len = *self.wire.get(self.pos)? as usize;
        if len == 0 {
            return None;
        }
        let label = &self.wire[self.pos + 1..self.pos + 1 + len];
        self.pos += 1 + len;
        Some(label)
    }
}

impl PartialEq for Name {
    fn eq(&self, other: &Self) -> bool {
        // Length octets are <= 63, below b'A', so case folding never alters them.
        self.wire.eq_ignore_ascii_case(&other.wire)
    }
}

impl Eq for Name {}

impl Hash for Name {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for b in &self.wire {
            state.write_u8(b.to_ascii_lowercase());
        }
    }
}

impl PartialOrd for Name {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Name {
    fn cmp(&self, other: &Self) -> Ordering {
        self.canonical_cmp(other)
    }
}

/// Writes one label in presentation format with RFC 4343 escaping.
pub(crate) fn fmt_label(label: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    for &b in label {
        match b {
            b'.' | b'\\' | b'"' | b'(' | b')' | b';' | b'@' | b'$' => write!(f, "\\{}", b as char)?,
            0x21..=0x7E => write!(f, "{}", b as char)?,
            _ => write!(f, "\\{b:03}")?,
        }
    }
    Ok(())
}

impl fmt::Display for Name {
    /// Absolute presentation format with a trailing dot.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_root() {
            return f.write_str(".");
        }
        for label in self.labels() {
            fmt_label(label, f)?;
            f.write_str(".")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Name({self})")
    }
}

impl FromStr for Name {
    type Err = NameError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Name::parse(s)
    }
}

impl serde::Serialize for Name {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_api_string())
    }
}

impl<'de> serde::Deserialize<'de> for Name {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Name::from_api_str(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    #[test]
    fn parse_and_display() {
        assert_eq!(n("www.Example.com").to_string(), "www.Example.com.");
        assert_eq!(n("www.example.com.").to_string(), "www.example.com.");
        assert_eq!(n(".").to_string(), ".");
        assert_eq!(n(r"a\.b.c").label_count(), 2);
        assert_eq!(n(r"a\.b.c").to_string(), r"a\.b.c.");
        assert_eq!(n(r"\000x.c").first_label(), Some(&b"\0x"[..]));
        assert_eq!(n(r"\000x.c").to_string(), r"\000x.c.");
        assert!(Name::parse("a..b").is_err());
        assert!(Name::parse(r"a\256").is_err());
        assert!(Name::parse(&"a".repeat(64)).is_err());
        let long = vec!["a".repeat(63); 4].join(".");
        assert!(Name::parse(&long).is_err());
    }

    #[test]
    fn case_insensitive_eq_and_hash() {
        use std::collections::HashSet;
        assert_eq!(n("WWW.example.COM"), n("www.EXAMPLE.com"));
        let mut set = HashSet::new();
        set.insert(n("A.b"));
        assert!(set.contains(&n("a.B")));
    }

    #[test]
    fn relative() {
        let origin = n("example.com");
        assert_eq!(
            Name::parse_relative("www", &origin).unwrap(),
            n("www.example.com")
        );
        assert_eq!(Name::parse_relative("@", &origin).unwrap(), origin);
        assert_eq!(Name::parse_relative("other.", &origin).unwrap(), n("other"));
    }

    #[test]
    fn subdomain() {
        assert!(n("a.b.example.com").is_subdomain_of(&n("example.com")));
        assert!(n("example.com").is_subdomain_of(&n("EXAMPLE.com")));
        assert!(n("x.com").is_subdomain_of(&Name::root()));
        assert!(!n("badexample.com").is_subdomain_of(&n("example.com")));
        assert!(!n("com").is_subdomain_of(&n("example.com")));
    }

    #[test]
    fn canonical_order_rfc4034() {
        // RFC 4034 section 6.1 example, in order.
        let names = [
            "example",
            "a.example",
            "yljkjljk.a.example",
            "Z.a.example",
            "zABC.a.EXAMPLE",
            "z.example",
            r"\001.z.example",
            "*.z.example",
            r"\200.z.example",
        ];
        for w in names.windows(2) {
            assert_eq!(n(w[0]).cmp(&n(w[1])), Ordering::Less, "{} < {}", w[0], w[1]);
        }
    }

    #[test]
    fn decompression() {
        // header-less buffer: "example.com" at 0, then "www" + pointer to 0
        let mut buf = vec![7];
        buf.extend_from_slice(b"example");
        buf.push(3);
        buf.extend_from_slice(b"com");
        buf.push(0);
        let second = buf.len();
        buf.push(3);
        buf.extend_from_slice(b"www");
        buf.extend_from_slice(&[0xC0, 0x00]);
        let mut r = Reader::new(&buf);
        r.advance_to(second);
        assert_eq!(Name::read(&mut r).unwrap(), n("www.example.com"));
        assert!(r.is_empty());
    }

    #[test]
    fn decompression_rejects_loops_and_forward_pointers() {
        let buf = [0xC0, 0x00];
        assert_eq!(
            Name::read(&mut Reader::new(&buf)),
            Err(WireError::BadPointer)
        );
        let buf = [0xC0, 0x02, 0x00];
        assert_eq!(
            Name::read(&mut Reader::new(&buf)),
            Err(WireError::BadPointer)
        );
        let buf = [0x01, b'a', 0xC0, 0x00];
        let mut r = Reader::new(&buf);
        r.advance_to(0);
        assert_eq!(Name::read(&mut r), Err(WireError::BadPointer));
        let buf = [0x40];
        assert_eq!(
            Name::read(&mut Reader::new(&buf)),
            Err(WireError::BadLabelType(0x40))
        );
    }

    #[test]
    fn valid_domain_name() {
        for ok in [".", "a-b.c_d.e/f.", "*.Example.COM.", "123.in-addr.arpa."] {
            assert!(n(ok).is_valid_domain_name(), "{ok}");
        }
        for bad in ["a\\ b.", "a*.example.", "\\.x.", "\\200."] {
            assert!(!n(bad).is_valid_domain_name(), "{bad}");
        }
    }

    #[test]
    fn api_string() {
        assert_eq!(n("www.example.com.").to_api_string(), "www.example.com");
        assert_eq!(Name::root().to_api_string(), "");
        assert_eq!(Name::from_api_str("").unwrap(), Name::root());
        assert_eq!(Name::from_api_str("a.b").unwrap(), n("a.b"));
    }

    #[test]
    fn idna() {
        let n = Name::from_unicode("bücher.example").unwrap();
        assert_eq!(n, Name::parse("xn--bcher-kva.example").unwrap());
        assert_eq!(n.to_unicode(), "bücher.example");
        assert_eq!(n.try_to_unicode().as_deref(), Some("bücher.example"));
        let srv = Name::from_unicode("_sip._tcp.bücher.example").unwrap();
        assert_eq!(srv, Name::parse("_sip._tcp.xn--bcher-kva.example").unwrap());
        let ascii = Name::parse("www.example").unwrap();
        assert_eq!(ascii.to_unicode(), "www.example");
        assert_eq!(ascii.try_to_unicode(), None);
    }

    #[test]
    fn dname_substitution() {
        let r = n("a.b.old.com")
            .replace_suffix(&n("old.com"), &n("new.net"))
            .unwrap();
        assert_eq!(r, n("a.b.new.net"));
    }
}
