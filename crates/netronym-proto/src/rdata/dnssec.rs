//! DNSSEC RDATA types (RFC 4034, 5155, 8976).
//!
//! Derived from TechnitiumLibrary `Dns/ResourceRecords/Dns{DS,DNSKEY,RRSIG,NSEC,NSEC3,NSEC3PARAM,
//! ZONEMD}RecordData.cs`. Cryptographic operations live in `netronym-dnssec`.

use std::fmt;

use super::RdataType;
use crate::name::Name;
use crate::text::{
    ParseError, Tokens, decode_base32hex, decode_hex, encode_base32hex, encode_base64, encode_hex,
};
use crate::types::Rtype;
use crate::wire::{Canonical, Compression, Reader, WireError, Writer};

/// DS (RFC 4034 section 5); also CDS (RFC 7344).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Ds {
    pub key_tag: u16,
    pub algorithm: u8,
    pub digest_type: u8,
    pub digest: Vec<u8>,
}

impl RdataType for Ds {
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Ds {
            key_tag: r.u16()?,
            algorithm: r.u8()?,
            digest_type: r.u8()?,
            digest: r.rest().to_vec(),
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.u16(self.key_tag);
        w.u8(self.algorithm);
        w.u8(self.digest_type);
        w.bytes(&self.digest);
        Ok(())
    }

    fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError> {
        Ok(Ds {
            key_tag: t.num("DS key tag")?,
            algorithm: t.num("DS algorithm")?,
            digest_type: t.num("DS digest type")?,
            digest: t.hex_rest("DS digest")?,
        })
    }
}

impl fmt::Display for Ds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} {}",
            self.key_tag,
            self.algorithm,
            self.digest_type,
            encode_hex(&self.digest)
        )
    }
}

/// DNSKEY (RFC 4034 section 2); also CDNSKEY (RFC 7344).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Dnskey {
    pub flags: u16,
    pub protocol: u8,
    pub algorithm: u8,
    pub public_key: Vec<u8>,
}

impl Dnskey {
    pub const FLAG_ZONE: u16 = 0x0100;
    pub const FLAG_REVOKE: u16 = 0x0080;
    pub const FLAG_SEP: u16 = 0x0001;

    /// Key tag per RFC 4034 Appendix B (including the algorithm 1 special case).
    pub fn key_tag(&self) -> u16 {
        let mut w = Writer::new();
        // Infallible: the writer only fails for oversized character-strings.
        let _ = self.write(&mut w);
        let rdata = w.into_bytes();
        if self.algorithm == 1 {
            let n = rdata.len();
            if n < 4 {
                return 0;
            }
            return u16::from_be_bytes([rdata[n - 3], rdata[n - 2]]);
        }
        let mut ac: u32 = 0;
        for (i, b) in rdata.iter().enumerate() {
            ac += if i & 1 == 1 {
                *b as u32
            } else {
                (*b as u32) << 8
            };
        }
        ac += (ac >> 16) & 0xFFFF;
        (ac & 0xFFFF) as u16
    }
}

impl RdataType for Dnskey {
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Dnskey {
            flags: r.u16()?,
            protocol: r.u8()?,
            algorithm: r.u8()?,
            public_key: r.rest().to_vec(),
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.u16(self.flags);
        w.u8(self.protocol);
        w.u8(self.algorithm);
        w.bytes(&self.public_key);
        Ok(())
    }

    fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError> {
        Ok(Dnskey {
            flags: t.num("DNSKEY flags")?,
            protocol: t.num("DNSKEY protocol")?,
            algorithm: t.num("DNSKEY algorithm")?,
            public_key: t.base64_rest("DNSKEY public key")?,
        })
    }
}

impl fmt::Display for Dnskey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} {}",
            self.flags,
            self.protocol,
            self.algorithm,
            encode_base64(&self.public_key)
        )
    }
}

/// RRSIG (RFC 4034 section 3).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Rrsig {
    pub type_covered: Rtype,
    pub algorithm: u8,
    pub labels: u8,
    pub original_ttl: u32,
    pub expiration: u32,
    pub inception: u32,
    pub key_tag: u16,
    pub signer_name: Name,
    pub signature: Vec<u8>,
}

impl Rrsig {
    /// Writes the RDATA without the signature (RFC 4034 section 3.1.8.1 signing input prefix).
    pub fn write_without_signature(&self, w: &mut Writer) {
        w.u16(self.type_covered.0);
        w.u8(self.algorithm);
        w.u8(self.labels);
        w.u32(self.original_ttl);
        w.u32(self.expiration);
        w.u32(self.inception);
        w.u16(self.key_tag);
        w.name(&self.signer_name, Compression::Never, Canonical::Lowercase);
    }
}

impl RdataType for Rrsig {
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Rrsig {
            type_covered: Rtype(r.u16()?),
            algorithm: r.u8()?,
            labels: r.u8()?,
            original_ttl: r.u32()?,
            expiration: r.u32()?,
            inception: r.u32()?,
            key_tag: r.u16()?,
            signer_name: r.name()?,
            signature: r.rest().to_vec(),
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        self.write_without_signature(w);
        w.bytes(&self.signature);
        Ok(())
    }

    fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError> {
        let tc = t.str("RRSIG type covered")?;
        Ok(Rrsig {
            type_covered: parse_rtype(tc)?,
            algorithm: t.num("RRSIG algorithm")?,
            labels: t.num("RRSIG labels")?,
            original_ttl: t.num("RRSIG original TTL")?,
            expiration: parse_sig_time(t.str("RRSIG expiration")?)?,
            inception: parse_sig_time(t.str("RRSIG inception")?)?,
            key_tag: t.num("RRSIG key tag")?,
            signer_name: t.name("RRSIG signer")?,
            signature: t.base64_rest("RRSIG signature")?,
        })
    }
}

impl fmt::Display for Rrsig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} {} {} {} {} {} {}",
            self.type_covered,
            self.algorithm,
            self.labels,
            self.original_ttl,
            SigTime(self.expiration),
            SigTime(self.inception),
            self.key_tag,
            self.signer_name,
            encode_base64(&self.signature)
        )
    }
}

fn parse_rtype(s: &str) -> Result<Rtype, ParseError> {
    s.parse::<Rtype>()
        .ok()
        .or_else(|| s.parse::<u16>().ok().map(Rtype))
        .ok_or_else(|| ParseError::invalid("type", s))
}

/// Displays an RRSIG timestamp as `YYYYMMDDHHmmSS` (UTC).
pub struct SigTime(pub u32);

impl fmt::Display for SigTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secs = self.0 as i64;
        let days = secs.div_euclid(86400);
        let rem = secs.rem_euclid(86400);
        let (y, m, d) = civil_from_days(days);
        write!(
            f,
            "{y:04}{m:02}{d:02}{:02}{:02}{:02}",
            rem / 3600,
            rem % 3600 / 60,
            rem % 60
        )
    }
}

/// Parses `YYYYMMDDHHmmSS` or a decimal count of seconds (RFC 4034 section 3.2).
pub fn parse_sig_time(s: &str) -> Result<u32, ParseError> {
    let err = || ParseError::invalid("signature time", s);
    if s.len() == 14 && s.bytes().all(|b| b.is_ascii_digit()) {
        let n = |a: usize, b: usize| s[a..b].parse::<i64>().map_err(|_| err());
        let (y, mo, d, h, mi, se) = (
            n(0, 4)?,
            n(4, 6)?,
            n(6, 8)?,
            n(8, 10)?,
            n(10, 12)?,
            n(12, 14)?,
        );
        if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
            return Err(err());
        }
        let secs = days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + se;
        return u32::try_from(secs).map_err(|_| err());
    }
    s.parse::<u32>().map_err(|_| err())
}

// Howard Hinnant's civil date algorithms.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub(crate) fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// NSEC/NSEC3/CSYNC type bitmap (RFC 4034 section 4.1.2). Kept sorted and deduplicated.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct TypeBitmap {
    types: Vec<Rtype>,
}

impl TypeBitmap {
    pub fn new(mut types: Vec<Rtype>) -> Self {
        types.sort();
        types.dedup();
        TypeBitmap { types }
    }

    pub fn types(&self) -> &[Rtype] {
        &self.types
    }

    pub fn contains(&self, t: Rtype) -> bool {
        self.types.binary_search(&t).is_ok()
    }

    pub fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let mut types = Vec::new();
        let mut last_window: Option<u8> = None;
        while !r.is_empty() {
            let window = r.u8()?;
            let len = r.u8()? as usize;
            if len == 0 || len > 32 || last_window.is_some_and(|w| window <= w) {
                return Err(WireError::Invalid("type bitmap"));
            }
            last_window = Some(window);
            for (i, b) in r.bytes(len)?.iter().enumerate() {
                for bit in 0..8 {
                    if b & (0x80 >> bit) != 0 {
                        types.push(Rtype(((window as u16) << 8) | (i as u16 * 8 + bit)));
                    }
                }
            }
        }
        Ok(TypeBitmap { types })
    }

    pub fn write(&self, w: &mut Writer) {
        let mut i = 0;
        while i < self.types.len() {
            let window = (self.types[i].0 >> 8) as u8;
            let mut bits = [0u8; 32];
            let mut max = 0;
            while i < self.types.len() && (self.types[i].0 >> 8) as u8 == window {
                let low = (self.types[i].0 & 0xFF) as usize;
                bits[low / 8] |= 0x80 >> (low % 8);
                max = low / 8;
                i += 1;
            }
            w.u8(window);
            w.u8(max as u8 + 1);
            w.bytes(&bits[..=max]);
        }
    }

    pub fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError> {
        let mut types = Vec::new();
        for tok in t.rest() {
            types.push(parse_rtype(&tok.raw)?);
        }
        Ok(TypeBitmap::new(types))
    }
}

impl fmt::Display for TypeBitmap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, t) in self.types.iter().enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            write!(f, "{t}")?;
        }
        Ok(())
    }
}

/// NSEC (RFC 4034 section 4). The next domain name keeps its case in canonical form (RFC 6840).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Nsec {
    pub next_domain: Name,
    pub types: TypeBitmap,
}

impl RdataType for Nsec {
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Nsec {
            next_domain: r.name()?,
            types: TypeBitmap::read(r)?,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.name(&self.next_domain, Compression::Never, Canonical::Preserve);
        self.types.write(w);
        Ok(())
    }

    fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError> {
        Ok(Nsec {
            next_domain: t.name("NSEC next domain")?,
            types: TypeBitmap::parse(t)?,
        })
    }
}

impl fmt::Display for Nsec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.next_domain)?;
        if !self.types.types.is_empty() {
            write!(f, " {}", self.types)?;
        }
        Ok(())
    }
}

fn read_salt(r: &mut Reader<'_>) -> Result<Vec<u8>, WireError> {
    Ok(r.char_string()?.to_vec())
}

fn parse_salt(s: &str) -> Result<Vec<u8>, ParseError> {
    if s == "-" {
        return Ok(Vec::new());
    }
    if s.is_empty() {
        return Err(ParseError::invalid("NSEC3 salt", s));
    }
    let salt = decode_hex(s).ok_or_else(|| ParseError::invalid("NSEC3 salt", s))?;
    if salt.len() > 255 {
        return Err(ParseError::invalid("NSEC3 salt", "longer than 255 octets"));
    }
    Ok(salt)
}

fn fmt_salt(salt: &[u8]) -> String {
    if salt.is_empty() {
        "-".into()
    } else {
        encode_hex(salt)
    }
}

/// NSEC3 (RFC 5155 section 3).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Nsec3 {
    pub hash_algorithm: u8,
    pub flags: u8,
    pub iterations: u16,
    pub salt: Vec<u8>,
    pub next_hashed_owner: Vec<u8>,
    pub types: TypeBitmap,
}

impl Nsec3 {
    pub const FLAG_OPT_OUT: u8 = 0x01;
}

impl RdataType for Nsec3 {
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let hash_algorithm = r.u8()?;
        let flags = r.u8()?;
        let iterations = r.u16()?;
        let salt = read_salt(r)?;
        let next_hashed_owner = r.char_string()?.to_vec();
        if next_hashed_owner.is_empty() {
            return Err(WireError::Invalid("NSEC3 hash length"));
        }
        Ok(Nsec3 {
            hash_algorithm,
            flags,
            iterations,
            salt,
            next_hashed_owner,
            types: TypeBitmap::read(r)?,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.u8(self.hash_algorithm);
        w.u8(self.flags);
        w.u16(self.iterations);
        w.char_string(&self.salt)?;
        w.char_string(&self.next_hashed_owner)?;
        self.types.write(w);
        Ok(())
    }

    fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError> {
        let hash_algorithm = t.num("NSEC3 algorithm")?;
        let flags = t.num("NSEC3 flags")?;
        let iterations = t.num("NSEC3 iterations")?;
        let salt = parse_salt(t.str("NSEC3 salt")?)?;
        let h = t.str("NSEC3 next hashed owner")?;
        let next_hashed_owner =
            decode_base32hex(h).ok_or_else(|| ParseError::invalid("NSEC3 next hashed owner", h))?;
        if next_hashed_owner.is_empty() || next_hashed_owner.len() > 255 {
            return Err(ParseError::invalid("NSEC3 next hashed owner", h));
        }
        Ok(Nsec3 {
            hash_algorithm,
            flags,
            iterations,
            salt,
            next_hashed_owner,
            types: TypeBitmap::parse(t)?,
        })
    }
}

impl fmt::Display for Nsec3 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} {} {}",
            self.hash_algorithm,
            self.flags,
            self.iterations,
            fmt_salt(&self.salt),
            encode_base32hex(&self.next_hashed_owner)
        )?;
        if !self.types.types.is_empty() {
            write!(f, " {}", self.types)?;
        }
        Ok(())
    }
}

/// NSEC3PARAM (RFC 5155 section 4).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Nsec3Param {
    pub hash_algorithm: u8,
    pub flags: u8,
    pub iterations: u16,
    pub salt: Vec<u8>,
}

impl RdataType for Nsec3Param {
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Nsec3Param {
            hash_algorithm: r.u8()?,
            flags: r.u8()?,
            iterations: r.u16()?,
            salt: read_salt(r)?,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.u8(self.hash_algorithm);
        w.u8(self.flags);
        w.u16(self.iterations);
        w.char_string(&self.salt)
    }

    fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError> {
        Ok(Nsec3Param {
            hash_algorithm: t.num("NSEC3PARAM algorithm")?,
            flags: t.num("NSEC3PARAM flags")?,
            iterations: t.num("NSEC3PARAM iterations")?,
            salt: parse_salt(t.str("NSEC3PARAM salt")?)?,
        })
    }
}

impl fmt::Display for Nsec3Param {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} {}",
            self.hash_algorithm,
            self.flags,
            self.iterations,
            fmt_salt(&self.salt)
        )
    }
}

/// ZONEMD (RFC 8976).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Zonemd {
    pub serial: u32,
    pub scheme: u8,
    pub hash_algorithm: u8,
    pub digest: Vec<u8>,
}

impl RdataType for Zonemd {
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Zonemd {
            serial: r.u32()?,
            scheme: r.u8()?,
            hash_algorithm: r.u8()?,
            digest: r.rest().to_vec(),
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.u32(self.serial);
        w.u8(self.scheme);
        w.u8(self.hash_algorithm);
        w.bytes(&self.digest);
        Ok(())
    }

    fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError> {
        Ok(Zonemd {
            serial: t.num("ZONEMD serial")?,
            scheme: t.num("ZONEMD scheme")?,
            hash_algorithm: t.num("ZONEMD hash algorithm")?,
            digest: t.hex_rest("ZONEMD digest")?,
        })
    }
}

impl fmt::Display for Zonemd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} {}",
            self.serial,
            self.scheme,
            self.hash_algorithm,
            encode_hex(&self.digest)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::{decode_base64, tokenize};

    #[test]
    fn sig_time_round_trip() {
        let t = parse_sig_time("20240229123456").unwrap();
        assert_eq!(SigTime(t).to_string(), "20240229123456");
        assert_eq!(parse_sig_time("0").unwrap(), 0);
        assert_eq!(SigTime(0).to_string(), "19700101000000");
        assert!(parse_sig_time("20241301000000").is_err());
    }

    #[test]
    fn type_bitmap_rfc4034_example() {
        // RFC 4034 section 4.3: A MX RRSIG NSEC TYPE1234
        let bm = TypeBitmap::new(vec![
            Rtype::A,
            Rtype::MX,
            Rtype::RRSIG,
            Rtype::NSEC,
            Rtype(1234),
        ]);
        let mut w = Writer::new();
        bm.write(&mut w);
        let expected: [u8; 13] = [
            0x00, 0x06, 0x40, 0x01, 0x00, 0x00, 0x00, 0x03, 0x04, 0x1b, 0x00, 0x00, 0x00,
        ];
        assert_eq!(&w.as_slice()[..13], &expected);
        let mut r = Reader::new(w.as_slice());
        assert_eq!(TypeBitmap::read(&mut r).unwrap(), bm);
    }

    #[test]
    fn key_tag_rfc4034_appendix() {
        // DNSKEY from RFC 4034 section 2.3 has key tag 60485 (per section 5.4 DS example).
        let key = "AQOeiiR0GOMYkDshWoSKz9Xz fwJr1AYtsmx3TGkJaNXVbfi/ 2pHm822aJ5iI9BMzNXxeYCmZ \
                   DRD99WYwYqUSdjMmmAphXdvx egXd/M5+X7OrzKBaMbCVdFLU Uh6DhweJBjEVv5f2wwjM9Xzc \
                   nOf+EPbtG9DMBmADjFDc2w/r ljwvFw==";
        let origin = Name::root();
        let toks = tokenize(&format!("256 3 5 {key}")).unwrap();
        let k = Dnskey::parse(&mut Tokens::new(&toks, &origin)).unwrap();
        assert_eq!(k.key_tag(), 60485);
        assert!(decode_base64("AQ==").is_some());
    }

    #[test]
    fn nsec3_rejects_empty_quoted_hash_and_salt() {
        let origin = Name::root();
        let toks = tokenize(r#"1 1 0 A2 """#).unwrap();
        assert!(Nsec3::parse(&mut Tokens::new(&toks, &origin)).is_err());
        let toks = tokenize(r#"1 1 0 "" 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR"#).unwrap();
        assert!(Nsec3::parse(&mut Tokens::new(&toks, &origin)).is_err());
    }
}
