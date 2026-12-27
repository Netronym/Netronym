//! Resource record data.
//!
//! Derived from TechnitiumLibrary `Dns/ResourceRecords/DnsResourceRecord.cs` (`ReadRecordDataFrom`)
//! and the per-type `Dns*RecordData.cs` classes. Unknown types use the RFC 3597 `\#` form.

mod basic;
mod dnssec;
pub mod svcb;
mod technitium;
mod tsig;

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

pub use basic::{
    Afsdb, Apl, AplItem, Caa, Hinfo, Mx, Naptr, Rp, Soa, Srv, Sshfp, Tlsa, Txt, Uri, parse_ttl,
};
pub(crate) use dnssec::civil_from_days;
pub use dnssec::{
    Dnskey, Ds, Nsec, Nsec3, Nsec3Param, Rrsig, SigTime, TypeBitmap, Zonemd, parse_sig_time,
};
pub use svcb::{SvcParamValue, Svcb};
pub use technitium::{Alias, App, ForwarderProxy, ForwarderProxyType, Fwd, TransportProtocol};
pub use tsig::Tsig;

use crate::edns::{self, EdnsOption};
use crate::name::Name;
use crate::text::{ParseError, Token, Tokens, decode_hex, encode_hex};
use crate::types::Rtype;
use crate::wire::{Canonical, Compression, Reader, WireError, Writer};

/// Common codec interface implemented by every structured RDATA type.
pub(crate) trait RdataType: Sized + fmt::Display {
    /// Reads from a reader bounded to exactly RDLENGTH octets.
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError>;
    fn write(&self, w: &mut Writer) -> Result<(), WireError>;
    fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError>;
}

/// RDATA of a resource record.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Rdata {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ns(Name),
    Cname(Name),
    Dname(Name),
    Ptr(Name),
    Soa(Soa),
    Mx(Mx),
    Txt(Txt),
    Spf(Txt),
    Hinfo(Hinfo),
    Rp(Rp),
    Afsdb(Afsdb),
    Srv(Srv),
    Naptr(Naptr),
    Caa(Caa),
    Uri(Uri),
    Sshfp(Sshfp),
    Tlsa(Tlsa),
    Smimea(Tlsa),
    Apl(Apl),
    Ds(Ds),
    Cds(Ds),
    Dnskey(Dnskey),
    Cdnskey(Dnskey),
    Rrsig(Rrsig),
    Nsec(Nsec),
    Nsec3(Nsec3),
    Nsec3Param(Nsec3Param),
    Zonemd(Zonemd),
    Svcb(Svcb),
    Https(Svcb),
    Tsig(Tsig),
    Opt(Vec<EdnsOption>),
    Aname(Name),
    Fwd(Fwd),
    App(App),
    Alias(Alias),
    /// Any other type, or zero-length RDATA of a known type (used by UPDATE, RFC 2136 section 2.5).
    Unknown(Vec<u8>),
}

macro_rules! dispatch {
    ($self:expr, $v:ident => $body:expr, name $n:ident => $nbody:expr, addr4 $a:ident => $abody:expr, addr6 $b:ident => $bbody:expr, opt $o:ident => $obody:expr, unknown $u:ident => $ubody:expr) => {
        match $self {
            Rdata::A($a) => $abody,
            Rdata::Aaaa($b) => $bbody,
            Rdata::Ns($n)
            | Rdata::Cname($n)
            | Rdata::Dname($n)
            | Rdata::Ptr($n)
            | Rdata::Aname($n) => $nbody,
            Rdata::Soa($v) => $body,
            Rdata::Mx($v) => $body,
            Rdata::Txt($v) | Rdata::Spf($v) => $body,
            Rdata::Hinfo($v) => $body,
            Rdata::Rp($v) => $body,
            Rdata::Afsdb($v) => $body,
            Rdata::Srv($v) => $body,
            Rdata::Naptr($v) => $body,
            Rdata::Caa($v) => $body,
            Rdata::Uri($v) => $body,
            Rdata::Sshfp($v) => $body,
            Rdata::Tlsa($v) | Rdata::Smimea($v) => $body,
            Rdata::Apl($v) => $body,
            Rdata::Ds($v) | Rdata::Cds($v) => $body,
            Rdata::Dnskey($v) | Rdata::Cdnskey($v) => $body,
            Rdata::Rrsig($v) => $body,
            Rdata::Nsec($v) => $body,
            Rdata::Nsec3($v) => $body,
            Rdata::Nsec3Param($v) => $body,
            Rdata::Zonemd($v) => $body,
            Rdata::Svcb($v) | Rdata::Https($v) => $body,
            Rdata::Tsig($v) => $body,
            Rdata::Fwd($v) => $body,
            Rdata::App($v) => $body,
            Rdata::Alias($v) => $body,
            Rdata::Opt($o) => $obody,
            Rdata::Unknown($u) => $ubody,
        }
    };
}

impl Rdata {
    /// The record type implied by this RDATA (`None` for [`Rdata::Unknown`]).
    pub fn rtype(&self) -> Option<Rtype> {
        Some(match self {
            Rdata::A(_) => Rtype::A,
            Rdata::Aaaa(_) => Rtype::AAAA,
            Rdata::Ns(_) => Rtype::NS,
            Rdata::Cname(_) => Rtype::CNAME,
            Rdata::Dname(_) => Rtype::DNAME,
            Rdata::Ptr(_) => Rtype::PTR,
            Rdata::Soa(_) => Rtype::SOA,
            Rdata::Mx(_) => Rtype::MX,
            Rdata::Txt(_) => Rtype::TXT,
            Rdata::Spf(_) => Rtype::SPF,
            Rdata::Hinfo(_) => Rtype::HINFO,
            Rdata::Rp(_) => Rtype::RP,
            Rdata::Afsdb(_) => Rtype::AFSDB,
            Rdata::Srv(_) => Rtype::SRV,
            Rdata::Naptr(_) => Rtype::NAPTR,
            Rdata::Caa(_) => Rtype::CAA,
            Rdata::Uri(_) => Rtype::URI,
            Rdata::Sshfp(_) => Rtype::SSHFP,
            Rdata::Tlsa(_) => Rtype::TLSA,
            Rdata::Smimea(_) => Rtype::SMIMEA,
            Rdata::Apl(_) => Rtype::APL,
            Rdata::Ds(_) => Rtype::DS,
            Rdata::Cds(_) => Rtype::CDS,
            Rdata::Dnskey(_) => Rtype::DNSKEY,
            Rdata::Cdnskey(_) => Rtype::CDNSKEY,
            Rdata::Rrsig(_) => Rtype::RRSIG,
            Rdata::Nsec(_) => Rtype::NSEC,
            Rdata::Nsec3(_) => Rtype::NSEC3,
            Rdata::Nsec3Param(_) => Rtype::NSEC3PARAM,
            Rdata::Zonemd(_) => Rtype::ZONEMD,
            Rdata::Svcb(_) => Rtype::SVCB,
            Rdata::Https(_) => Rtype::HTTPS,
            Rdata::Tsig(_) => Rtype::TSIG,
            Rdata::Opt(_) => Rtype::OPT,
            Rdata::Aname(_) => Rtype::ANAME,
            Rdata::Fwd(_) => Rtype::FWD,
            Rdata::App(_) => Rtype::APP,
            Rdata::Alias(_) => Rtype::ALIAS,
            Rdata::Unknown(_) => return None,
        })
    }

    /// Decodes RDATA of type `rtype` from a reader bounded to RDLENGTH.
    pub fn read(rtype: Rtype, r: &mut Reader<'_>) -> Result<Rdata, WireError> {
        if r.is_empty() && rtype != Rtype::OPT {
            return Ok(Rdata::Unknown(Vec::new()));
        }
        let rd = match rtype {
            Rtype::A => {
                let b = r.bytes(4)?;
                Rdata::A(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
            }
            Rtype::AAAA => {
                let mut o = [0u8; 16];
                o.copy_from_slice(r.bytes(16)?);
                Rdata::Aaaa(Ipv6Addr::from(o))
            }
            Rtype::NS => Rdata::Ns(r.name()?),
            Rtype::CNAME => Rdata::Cname(r.name()?),
            Rtype::DNAME => Rdata::Dname(r.name()?),
            Rtype::PTR => Rdata::Ptr(r.name()?),
            Rtype::ANAME => Rdata::Aname(r.name()?),
            Rtype::SOA => Rdata::Soa(Soa::read(r)?),
            Rtype::MX => Rdata::Mx(Mx::read(r)?),
            Rtype::TXT => Rdata::Txt(Txt::read(r)?),
            Rtype::SPF => Rdata::Spf(Txt::read(r)?),
            Rtype::HINFO => Rdata::Hinfo(Hinfo::read(r)?),
            Rtype::RP => Rdata::Rp(Rp::read(r)?),
            Rtype::AFSDB => Rdata::Afsdb(Afsdb::read(r)?),
            Rtype::SRV => Rdata::Srv(Srv::read(r)?),
            Rtype::NAPTR => Rdata::Naptr(Naptr::read(r)?),
            Rtype::CAA => Rdata::Caa(Caa::read(r)?),
            Rtype::URI => Rdata::Uri(Uri::read(r)?),
            Rtype::SSHFP => Rdata::Sshfp(Sshfp::read(r)?),
            Rtype::TLSA => Rdata::Tlsa(Tlsa::read(r)?),
            Rtype::SMIMEA => Rdata::Smimea(Tlsa::read(r)?),
            Rtype::APL => Rdata::Apl(Apl::read(r)?),
            Rtype::DS => Rdata::Ds(Ds::read(r)?),
            Rtype::CDS => Rdata::Cds(Ds::read(r)?),
            Rtype::DNSKEY => Rdata::Dnskey(Dnskey::read(r)?),
            Rtype::CDNSKEY => Rdata::Cdnskey(Dnskey::read(r)?),
            Rtype::RRSIG => Rdata::Rrsig(Rrsig::read(r)?),
            Rtype::NSEC => Rdata::Nsec(Nsec::read(r)?),
            Rtype::NSEC3 => Rdata::Nsec3(Nsec3::read(r)?),
            Rtype::NSEC3PARAM => Rdata::Nsec3Param(Nsec3Param::read(r)?),
            Rtype::ZONEMD => Rdata::Zonemd(Zonemd::read(r)?),
            Rtype::SVCB => Rdata::Svcb(Svcb::read(r)?),
            Rtype::HTTPS => Rdata::Https(Svcb::read(r)?),
            Rtype::TSIG => Rdata::Tsig(Tsig::read(r)?),
            Rtype::OPT => Rdata::Opt(edns::read_options(r)?),
            Rtype::FWD => Rdata::Fwd(Fwd::read(r)?),
            Rtype::APP => Rdata::App(App::read(r)?),
            Rtype::ALIAS => Rdata::Alias(Alias::read(r)?),
            _ => Rdata::Unknown(r.rest().to_vec()),
        };
        if !r.is_empty() {
            return Err(WireError::RdataLength("RDATA"));
        }
        Ok(rd)
    }

    /// Encodes the RDATA (without the RDLENGTH prefix).
    pub fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        dispatch!(self,
            v => v.write(w),
            name n => {
                // RFC 3597 section 4: only RFC 1035 types may be compressed.
                let c = match self {
                    Rdata::Ns(_) | Rdata::Cname(_) | Rdata::Ptr(_) => Compression::Allowed,
                    _ => Compression::Never,
                };
                w.name(n, c, Canonical::Lowercase);
                Ok(())
            },
            addr4 a => { w.bytes(&a.octets()); Ok(()) },
            addr6 a => { w.bytes(&a.octets()); Ok(()) },
            opt o => edns::write_options(o, w),
            unknown u => { w.bytes(u); Ok(()) }
        )
    }

    /// Encodes the RDATA uncompressed into a new buffer.
    pub fn to_wire(&self) -> Result<Vec<u8>, WireError> {
        let mut w = Writer::new();
        self.write(&mut w)?;
        Ok(w.into_bytes())
    }

    /// Encodes the RDATA in RFC 4034 canonical form.
    pub fn to_canonical_wire(&self) -> Result<Vec<u8>, WireError> {
        let mut w = Writer::canonical();
        self.write(&mut w)?;
        Ok(w.into_bytes())
    }

    /// Parses presentation format for `rtype`. Accepts the RFC 3597 generic form for any type
    /// other than the OPT pseudo-record.
    pub fn parse(rtype: Rtype, tokens: &[Token], origin: &Name) -> Result<Rdata, ParseError> {
        if rtype == Rtype::OPT {
            return Err(ParseError::Unsupported(rtype.to_string()));
        }
        let mut t = Tokens::new(tokens, origin);
        if t.peek().is_some_and(|tok| !tok.quoted && tok.raw == r"\#") {
            t.next(r"\#")?;
            let len: usize = t.num("RDATA length")?;
            let hex = t.rest_joined();
            let data = if len == 0 && hex.is_empty() {
                Vec::new()
            } else {
                decode_hex(&hex).ok_or_else(|| ParseError::invalid("RDATA hex", hex.clone()))?
            };
            if data.len() != len {
                return Err(ParseError::invalid("RDATA length", len.to_string()));
            }
            // Decode into the structured form when the type is known.
            let mut r = Reader::new(&data);
            return Rdata::read(rtype, &mut r)
                .map_err(|e| ParseError::invalid("RDATA", e.to_string()));
        }
        let rd = match rtype {
            Rtype::A => {
                let s = t.str("IPv4 address")?;
                Rdata::A(
                    s.parse()
                        .map_err(|_| ParseError::invalid("IPv4 address", s))?,
                )
            }
            Rtype::AAAA => {
                let s = t.str("IPv6 address")?;
                Rdata::Aaaa(
                    s.parse()
                        .map_err(|_| ParseError::invalid("IPv6 address", s))?,
                )
            }
            Rtype::NS => Rdata::Ns(t.name("NS name")?),
            Rtype::CNAME => Rdata::Cname(t.name("CNAME target")?),
            Rtype::DNAME => Rdata::Dname(t.name("DNAME target")?),
            Rtype::PTR => Rdata::Ptr(t.name("PTR target")?),
            Rtype::ANAME => Rdata::Aname(t.name("ANAME target")?),
            Rtype::SOA => Rdata::Soa(Soa::parse(&mut t)?),
            Rtype::MX => Rdata::Mx(Mx::parse(&mut t)?),
            Rtype::TXT => Rdata::Txt(Txt::parse(&mut t)?),
            Rtype::SPF => Rdata::Spf(Txt::parse(&mut t)?),
            Rtype::HINFO => Rdata::Hinfo(Hinfo::parse(&mut t)?),
            Rtype::RP => Rdata::Rp(Rp::parse(&mut t)?),
            Rtype::AFSDB => Rdata::Afsdb(Afsdb::parse(&mut t)?),
            Rtype::SRV => Rdata::Srv(Srv::parse(&mut t)?),
            Rtype::NAPTR => Rdata::Naptr(Naptr::parse(&mut t)?),
            Rtype::CAA => Rdata::Caa(Caa::parse(&mut t)?),
            Rtype::URI => Rdata::Uri(Uri::parse(&mut t)?),
            Rtype::SSHFP => Rdata::Sshfp(Sshfp::parse(&mut t)?),
            Rtype::TLSA => Rdata::Tlsa(Tlsa::parse(&mut t)?),
            Rtype::SMIMEA => Rdata::Smimea(Tlsa::parse(&mut t)?),
            Rtype::APL => Rdata::Apl(Apl::parse(&mut t)?),
            Rtype::DS => Rdata::Ds(Ds::parse(&mut t)?),
            Rtype::CDS => Rdata::Cds(Ds::parse(&mut t)?),
            Rtype::DNSKEY => Rdata::Dnskey(Dnskey::parse(&mut t)?),
            Rtype::CDNSKEY => Rdata::Cdnskey(Dnskey::parse(&mut t)?),
            Rtype::RRSIG => Rdata::Rrsig(Rrsig::parse(&mut t)?),
            Rtype::NSEC => Rdata::Nsec(Nsec::parse(&mut t)?),
            Rtype::NSEC3 => Rdata::Nsec3(Nsec3::parse(&mut t)?),
            Rtype::NSEC3PARAM => Rdata::Nsec3Param(Nsec3Param::parse(&mut t)?),
            Rtype::ZONEMD => Rdata::Zonemd(Zonemd::parse(&mut t)?),
            Rtype::SVCB => Rdata::Svcb(Svcb::parse(&mut t)?),
            Rtype::HTTPS => Rdata::Https(Svcb::parse(&mut t)?),
            Rtype::TSIG => Rdata::Tsig(Tsig::parse(&mut t)?),
            Rtype::FWD => Rdata::Fwd(Fwd::parse(&mut t)?),
            Rtype::APP => Rdata::App(App::parse(&mut t)?),
            Rtype::ALIAS => Rdata::Alias(Alias::parse(&mut t)?),
            other => return Err(ParseError::Unsupported(other.to_string())),
        };
        t.finish()?;
        Ok(rd)
    }
}

impl fmt::Display for Rdata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        dispatch!(self,
            v => fmt::Display::fmt(v, f),
            name n => fmt::Display::fmt(n, f),
            addr4 a => fmt::Display::fmt(a, f),
            addr6 a => fmt::Display::fmt(a, f),
            opt o => {
                for (i, opt) in o.iter().enumerate() {
                    if i > 0 {
                        f.write_str("; ")?;
                    }
                    write!(f, "{opt}")?;
                }
                Ok(())
            },
            unknown u => {
                write!(f, r"\# {}", u.len())?;
                if !u.is_empty() {
                    write!(f, " {}", encode_hex(u))?;
                }
                Ok(())
            }
        )
    }
}
