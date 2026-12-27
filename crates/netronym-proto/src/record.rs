//! Questions and resource records.
//!
//! Derived from TechnitiumLibrary `Dns/DnsQuestionRecord.cs` and
//! `Dns/ResourceRecords/DnsResourceRecord.cs` (wire parts; cache metadata lives in the resolver).

use std::fmt;

use crate::json::DnssecStatus;
use crate::name::Name;
use crate::rdata::{Rdata, parse_ttl};
use crate::text::{ParseError, tokenize};
use crate::types::{Rclass, Rtype};
use crate::wire::{Canonical, Compression, Reader, WireError, Writer};

/// A question section entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct Question {
    pub name: Name,
    #[serde(rename = "type")]
    pub qtype: Rtype,
    #[serde(rename = "class", default = "default_rclass_in")]
    pub qclass: Rclass,
}

fn default_rclass_in() -> Rclass {
    Rclass::IN
}

impl Question {
    pub fn new(name: Name, qtype: Rtype) -> Self {
        Question {
            name,
            qtype,
            qclass: Rclass::IN,
        }
    }

    pub fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Question {
            name: r.name()?,
            qtype: Rtype(r.u16()?),
            qclass: Rclass(r.u16()?),
        })
    }

    pub fn write(&self, w: &mut Writer) {
        w.name(&self.name, Compression::Allowed, Canonical::Lowercase);
        w.u16(self.qtype.0);
        w.u16(self.qclass.0);
    }
}

impl fmt::Display for Question {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.name, self.qclass, self.qtype)
    }
}

/// A resource record.
///
/// `dnssec` is the validation status the resolver attached; it is not part of the record's
/// identity, so equality and hashing ignore it.
#[derive(Debug, Clone)]
pub struct ResourceRecord {
    pub name: Name,
    pub rtype: Rtype,
    pub class: Rclass,
    pub ttl: u32,
    pub rdata: Rdata,
    pub dnssec: DnssecStatus,
}

impl PartialEq for ResourceRecord {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.rtype == other.rtype
            && self.class == other.class
            && self.ttl == other.ttl
            && self.rdata == other.rdata
    }
}

impl Eq for ResourceRecord {}

impl std::hash::Hash for ResourceRecord {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.name.hash(state);
        self.rtype.hash(state);
        self.class.hash(state);
        self.ttl.hash(state);
        self.rdata.hash(state);
    }
}

impl ResourceRecord {
    /// Sets the status unless one is already set (or `force`).
    pub fn set_dnssec_status(&mut self, status: DnssecStatus, force: bool) {
        if self.dnssec == DnssecStatus::Unknown || force {
            self.dnssec = status;
        }
    }

    /// Creates an IN-class record whose type is implied by `rdata`. For [`Rdata::Unknown`] use
    /// [`ResourceRecord::with_type`].
    pub fn new(name: Name, ttl: u32, rdata: Rdata) -> Self {
        let rtype = rdata.rtype().unwrap_or(Rtype(0));
        debug_assert!(rtype != Rtype(0), "ResourceRecord::new needs a typed Rdata");
        ResourceRecord {
            name,
            rtype,
            class: Rclass::IN,
            ttl,
            rdata,
            dnssec: DnssecStatus::Unknown,
        }
    }

    pub fn with_type(name: Name, rtype: Rtype, class: Rclass, ttl: u32, rdata: Rdata) -> Self {
        ResourceRecord {
            name,
            rtype,
            class,
            ttl,
            rdata,
            dnssec: DnssecStatus::Unknown,
        }
    }

    pub fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let name = r.name()?;
        let rtype = Rtype(r.u16()?);
        let class = Rclass(r.u16()?);
        let ttl = r.u32()?;
        let len = r.u16()? as usize;
        let mut sub = r.sub(len)?;
        let rdata = Rdata::read(rtype, &mut sub)?;
        Ok(ResourceRecord {
            name,
            rtype,
            class,
            ttl,
            rdata,
            dnssec: DnssecStatus::Unknown,
        })
    }

    pub fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.name(&self.name, Compression::Allowed, Canonical::Lowercase);
        w.u16(self.rtype.0);
        w.u16(self.class.0);
        w.u32(self.ttl);
        let pos = w.begin_length();
        self.rdata.write(w)?;
        w.end_length(pos)
    }

    /// Parses a single presentation-format record: `owner [ttl] [class] type rdata...` (TTL and
    /// class may appear in either order). Relative names are completed with `origin`.
    pub fn parse(s: &str, origin: &Name, default_ttl: u32) -> Result<Self, ParseError> {
        let toks = tokenize(s)?;
        let owner = toks.first().ok_or(ParseError::Missing("owner name"))?;
        let name = Name::parse_relative(&owner.raw, origin)?;
        let mut i = 1;
        let mut ttl = None;
        let mut class = None;
        let rtype = loop {
            let tok = toks.get(i).ok_or(ParseError::Missing("record type"))?;
            i += 1;
            if ttl.is_none() && tok.raw.starts_with(|c: char| c.is_ascii_digit()) {
                ttl = Some(parse_ttl(&tok.raw)?);
            } else if class.is_none()
                && let Some(c) = Rclass::from_mnemonic(&tok.raw)
            {
                class = Some(c);
            } else {
                break Rtype::from_mnemonic(&tok.raw)
                    .ok_or_else(|| ParseError::invalid("record type", tok.raw.clone()))?;
            }
        };
        let rdata = Rdata::parse(rtype, &toks[i..], origin)?;
        Ok(ResourceRecord {
            name,
            rtype,
            class: class.unwrap_or(Rclass::IN),
            ttl: ttl.unwrap_or(default_ttl),
            rdata,
            dnssec: DnssecStatus::Unknown,
        })
    }
}

impl fmt::Display for ResourceRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} {} {}",
            self.name, self.ttl, self.class, self.rtype, self.rdata
        )
    }
}
