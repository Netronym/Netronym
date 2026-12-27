//! TSIG (RFC 8945).
//!
//! Derived from TechnitiumLibrary `Dns/ResourceRecords/DnsTSIGRecordData.cs`. Signing and
//! verification live with the key store (`netronym-server`'s TSIG module).

use std::fmt;

use super::RdataType;
use crate::name::Name;
use crate::text::{ParseError, Tokens, decode_base64, encode_base64};
use crate::types::Rcode;
use crate::wire::{Canonical, Compression, Reader, WireError, Writer};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tsig {
    pub algorithm: Name,
    /// Seconds since the epoch (48 bits on the wire).
    pub time_signed: u64,
    pub fudge: u16,
    pub mac: Vec<u8>,
    pub original_id: u16,
    pub error: Rcode,
    pub other: Vec<u8>,
}

impl RdataType for Tsig {
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let algorithm = r.name()?;
        let time_signed = r.u48()?;
        let fudge = r.u16()?;
        let mac_len = r.u16()? as usize;
        let mac = r.bytes(mac_len)?.to_vec();
        let original_id = r.u16()?;
        let error = Rcode(r.u16()?);
        let other_len = r.u16()? as usize;
        let other = r.bytes(other_len)?.to_vec();
        Ok(Tsig {
            algorithm,
            time_signed,
            fudge,
            mac,
            original_id,
            error,
            other,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.name(&self.algorithm, Compression::Never, Canonical::Lowercase);
        w.u48(self.time_signed);
        w.u16(self.fudge);
        let mac_len = u16::try_from(self.mac.len()).map_err(|_| WireError::Invalid("TSIG MAC"))?;
        w.u16(mac_len);
        w.bytes(&self.mac);
        w.u16(self.original_id);
        w.u16(self.error.0);
        let other_len =
            u16::try_from(self.other.len()).map_err(|_| WireError::Invalid("TSIG other data"))?;
        w.u16(other_len);
        w.bytes(&self.other);
        Ok(())
    }

    /// TSIG has no standard presentation format; this mirrors the field order with base64 blobs
    /// (`-` represents an empty MAC).
    fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError> {
        let b64 = |s: &str, what| {
            if s == "-" {
                return Ok(Vec::new());
            }
            decode_base64(s).ok_or_else(|| ParseError::invalid(what, s))
        };
        let algorithm = t.name("TSIG algorithm")?;
        let time_signed: u64 = t.num("TSIG time signed")?;
        if time_signed > 0xFFFF_FFFF_FFFF {
            return Err(ParseError::invalid(
                "TSIG time signed",
                time_signed.to_string(),
            ));
        }
        let fudge = t.num("TSIG fudge")?;
        let mac = b64(t.str("TSIG MAC")?, "TSIG MAC")?;
        let original_id = t.num("TSIG original ID")?;
        let e = t.str("TSIG error")?;
        let error = e
            .parse::<Rcode>()
            .ok()
            .or_else(|| e.parse::<u16>().ok().map(Rcode))
            .ok_or_else(|| ParseError::invalid("TSIG error", e))?;
        let other = match t.peek() {
            Some(_) => b64(t.str("TSIG other")?, "TSIG other")?,
            None => Vec::new(),
        };
        Ok(Tsig {
            algorithm,
            time_signed,
            fudge,
            mac,
            original_id,
            error,
            other,
        })
    }
}

impl fmt::Display for Tsig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mac = if self.mac.is_empty() {
            "-".into()
        } else {
            encode_base64(&self.mac)
        };
        write!(
            f,
            "{} {} {} {} {} {}",
            self.algorithm, self.time_signed, self.fudge, mac, self.original_id, self.error
        )?;
        if !self.other.is_empty() {
            write!(f, " {}", encode_base64(&self.other))?;
        }
        Ok(())
    }
}
