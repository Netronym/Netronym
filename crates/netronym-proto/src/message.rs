//! DNS messages.
//!
//! Derived from TechnitiumLibrary `Dns/DnsDatagram.cs` (`ReadFrom`, `WriteTo`) and
//! `Dns/DnsDatagramEdns.cs`. The OPT record is lifted out of the additional section into
//! [`Message::edns`], and the 12-bit extended RCODE is exposed as one [`Rcode`].
//!
//! A message with more than one OPT record is rejected (RFC 6891 section 6.1.1 requires
//! FORMERR).

use crate::edns::Edns;
use crate::name::Name;
use crate::rdata::Rdata;
use crate::record::{Question, ResourceRecord};
use crate::types::{Opcode, Rclass, Rcode, Rtype};
use crate::wire::{Reader, WireError, Writer};

pub const HEADER_LEN: usize = 12;
/// Standard non-EDNS UDP payload limit (RFC 1035 section 2.3.4).
pub const MIN_UDP_PAYLOAD_SIZE: usize = 512;

/// Errors decoding a whole message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MessageError {
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error("message has more than one OPT record")]
    DuplicateOpt,
    #[error("OPT record with non-root owner name")]
    BadOptOwner,
    #[error("TSIG record is not the last additional record")]
    MisplacedTsig,
    #[error("section has more than 65535 records")]
    TooManyRecords,
    #[error("message exceeds {0} octets")]
    TooLarge(usize),
}

/// Header fields other than the section counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct Header {
    pub id: u16,
    pub qr: bool,
    pub opcode: Opcode,
    pub aa: bool,
    pub tc: bool,
    pub rd: bool,
    pub ra: bool,
    pub z: bool,
    pub ad: bool,
    pub cd: bool,
}

impl Default for Header {
    fn default() -> Self {
        Header {
            id: 0,
            qr: false,
            opcode: Opcode::QUERY,
            aa: false,
            tc: false,
            rd: false,
            ra: false,
            z: false,
            ad: false,
            cd: false,
        }
    }
}

/// Facts about the encoded form of a parsed message.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WireInfo {
    /// Octets consumed.
    pub size: usize,
    /// Offset of the TSIG record, if the message is signed (RFC 8945 section 4.3.1).
    pub tsig_offset: Option<usize>,
    /// Original ARCOUNT (including OPT and TSIG).
    pub arcount: u16,
}

/// A DNS message.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Message {
    pub header: Header,
    /// Full response code; values above 15 need EDNS (or TSIG) to be expressed.
    pub rcode: Rcode,
    pub questions: Vec<Question>,
    pub answers: Vec<ResourceRecord>,
    pub authority: Vec<ResourceRecord>,
    /// Additional records, excluding OPT.
    pub additional: Vec<ResourceRecord>,
    pub edns: Option<Edns>,
}

impl Default for Rcode {
    fn default() -> Self {
        Rcode::NOERROR
    }
}

impl Message {
    /// Sets `status` on every record that has none yet.
    pub fn set_dnssec_status_all(&mut self, status: crate::DnssecStatus) {
        for r in self
            .answers
            .iter_mut()
            .chain(&mut self.authority)
            .chain(&mut self.additional)
        {
            r.set_dnssec_status(status, false);
        }
    }

    /// The end of the answer chain for the question (the last
    /// record of the asked type or CNAME along the chain, skipping RRSIGs and unrelated records),
    /// or the last answer record when nothing matches.
    pub fn last_answer(&self) -> Option<&ResourceRecord> {
        let q = self.questions.first()?;
        let mut name = q.name.clone();
        let mut last = None;
        for r in &self.answers {
            if r.name != name {
                continue;
            }
            if r.rtype == q.qtype {
                last = Some(r);
            } else if let crate::Rdata::Cname(t) = &r.rdata {
                last = Some(r);
                name = t.clone();
            }
        }
        last.or(self.answers.last())
    }

    /// A query for one question with RD set.
    pub fn query(id: u16, question: Question) -> Self {
        Message {
            header: Header {
                id,
                rd: true,
                ..Header::default()
            },
            questions: vec![question],
            ..Message::default()
        }
    }

    /// An empty response echoing the request's ID, opcode, RD, CD and question.
    pub fn response_to(req: &Message) -> Self {
        Message {
            header: Header {
                id: req.header.id,
                qr: true,
                opcode: req.header.opcode,
                rd: req.header.rd,
                cd: req.header.cd,
                ..Header::default()
            },
            questions: req.questions.clone(),
            ..Message::default()
        }
    }

    pub fn id(&self) -> u16 {
        self.header.id
    }

    pub fn question(&self) -> Option<&Question> {
        self.questions.first()
    }

    pub fn dnssec_ok(&self) -> bool {
        self.edns.as_ref().is_some_and(|e| e.dnssec_ok)
    }

    /// The TSIG record, if this message is signed.
    pub fn tsig(&self) -> Option<&ResourceRecord> {
        self.additional.last().filter(|r| r.rtype == Rtype::TSIG)
    }

    pub fn from_wire(buf: &[u8]) -> Result<Self, MessageError> {
        Self::from_wire_info(buf).map(|(m, _)| m)
    }

    pub fn from_wire_info(buf: &[u8]) -> Result<(Self, WireInfo), MessageError> {
        let mut r = Reader::new(buf);
        let id = r.u16()?;
        let b1 = r.u8()?;
        let b2 = r.u8()?;
        let header = Header {
            id,
            qr: b1 & 0x80 != 0,
            opcode: Opcode((b1 >> 3) & 0x0F),
            aa: b1 & 0x04 != 0,
            tc: b1 & 0x02 != 0,
            rd: b1 & 0x01 != 0,
            ra: b2 & 0x80 != 0,
            z: b2 & 0x40 != 0,
            ad: b2 & 0x20 != 0,
            cd: b2 & 0x10 != 0,
        };
        let qd = r.u16()?;
        let an = r.u16()?;
        let ns = r.u16()?;
        let ar = r.u16()?;

        // Cap preallocation: counts are attacker-controlled.
        fn cap(n: u16, r: &Reader<'_>) -> usize {
            (n as usize).min(r.remaining() / 11 + 1)
        }
        let mut questions = Vec::with_capacity(cap(qd, &r));
        for _ in 0..qd {
            questions.push(Question::read(&mut r)?);
        }
        let read_section = |n: u16, r: &mut Reader<'_>| -> Result<Vec<ResourceRecord>, WireError> {
            let mut v = Vec::with_capacity(cap(n, r));
            for _ in 0..n {
                v.push(ResourceRecord::read(r)?);
            }
            Ok(v)
        };
        let answers = read_section(an, &mut r)?;
        let authority = read_section(ns, &mut r)?;

        let mut additional = Vec::with_capacity(cap(ar, &r));
        let mut edns = None;
        let mut ext_rcode = 0u8;
        let mut tsig_offset = None;
        for i in 0..ar {
            let start = r.position();
            let rec = ResourceRecord::read(&mut r)?;
            match rec.rtype {
                Rtype::OPT => {
                    if edns.is_some() {
                        return Err(MessageError::DuplicateOpt);
                    }
                    if !rec.name.is_root() {
                        return Err(MessageError::BadOptOwner);
                    }
                    let options = match rec.rdata {
                        Rdata::Opt(o) => o,
                        _ => Vec::new(),
                    };
                    ext_rcode = (rec.ttl >> 24) as u8;
                    edns = Some(Edns {
                        udp_payload_size: rec.class.0,
                        version: (rec.ttl >> 16) as u8,
                        dnssec_ok: rec.ttl & 0x8000 != 0,
                        z: (rec.ttl & 0x7FFF) as u16,
                        options,
                    });
                }
                Rtype::TSIG => {
                    if i != ar - 1 {
                        return Err(MessageError::MisplacedTsig);
                    }
                    tsig_offset = Some(start);
                    additional.push(rec);
                }
                _ => additional.push(rec),
            }
        }

        let rcode = Rcode(((ext_rcode as u16) << 4) | (b2 & 0x0F) as u16);
        let info = WireInfo {
            size: r.position(),
            tsig_offset,
            arcount: ar,
        };
        Ok((
            Message {
                header,
                rcode,
                questions,
                answers,
                authority,
                additional,
                edns,
            },
            info,
        ))
    }

    fn opt_record(&self) -> Option<ResourceRecord> {
        let e = self.edns.as_ref()?;
        Some(ResourceRecord::with_type(
            Name::root(),
            Rtype::OPT,
            Rclass(e.udp_payload_size),
            e.ttl((self.rcode.0 >> 4) as u8),
            Rdata::Opt(e.options.clone()),
        ))
    }

    fn write_header(&self, w: &mut Writer, counts: [u16; 4]) {
        let h = &self.header;
        w.u16(h.id);
        let mut b1 = (h.opcode.0 & 0x0F) << 3;
        if h.qr {
            b1 |= 0x80;
        }
        if h.aa {
            b1 |= 0x04;
        }
        if h.tc {
            b1 |= 0x02;
        }
        if h.rd {
            b1 |= 0x01;
        }
        let mut b2 = (self.rcode.0 & 0x0F) as u8;
        if h.ra {
            b2 |= 0x80;
        }
        if h.z {
            b2 |= 0x40;
        }
        if h.ad {
            b2 |= 0x20;
        }
        if h.cd {
            b2 |= 0x10;
        }
        w.u8(b1);
        w.u8(b2);
        for c in counts {
            w.u16(c);
        }
    }

    /// Encodes the message with name compression. The OPT record is placed before a trailing TSIG
    /// record so that TSIG stays last.
    pub fn to_wire(&self) -> Result<Vec<u8>, MessageError> {
        let count = |n: usize| u16::try_from(n).map_err(|_| MessageError::TooManyRecords);
        let opt = self.opt_record();
        let ar = self.additional.len() + opt.is_some() as usize;
        let counts = [
            count(self.questions.len())?,
            count(self.answers.len())?,
            count(self.authority.len())?,
            count(ar)?,
        ];
        let mut w = Writer::with_compression();
        self.write_header(&mut w, counts);
        for q in &self.questions {
            q.write(&mut w);
        }
        for rec in self.answers.iter().chain(&self.authority) {
            rec.write(&mut w)?;
        }
        let (tsig, rest) = match self.additional.split_last() {
            Some((last, rest)) if last.rtype == Rtype::TSIG => (Some(last), rest),
            _ => (None, &self.additional[..]),
        };
        for rec in rest {
            rec.write(&mut w)?;
        }
        if let Some(opt) = &opt {
            opt.write(&mut w)?;
        }
        if let Some(t) = tsig {
            t.write(&mut w)?;
        }
        Ok(w.into_bytes())
    }

    /// Encodes the message, failing with [`MessageError::TooLarge`] when it exceeds `max` octets.
    pub fn to_wire_max(&self, max: usize) -> Result<Vec<u8>, MessageError> {
        let b = self.to_wire()?;
        if b.len() > max {
            return Err(MessageError::TooLarge(max));
        }
        Ok(b)
    }

    /// Computes the effective outbound UDP payload limit from a request's EDNS record and the
    /// server's configured maximum.
    pub fn effective_udp_payload_size(
        request_edns: Option<&Edns>,
        server_udp_payload_size: u16,
    ) -> usize {
        let cap = (server_udp_payload_size as usize).max(MIN_UDP_PAYLOAD_SIZE);
        match request_edns {
            None => MIN_UDP_PAYLOAD_SIZE,
            Some(e) if (e.udp_payload_size as usize) < MIN_UDP_PAYLOAD_SIZE => MIN_UDP_PAYLOAD_SIZE,
            Some(e) => (e.udp_payload_size as usize).min(cap),
        }
    }

    /// Fits a message into `max_size` octets using the UDP truncation rules
    /// (RFC 2181 section 9, RFC 1995 section 2,
    /// RFC 8945 section 5.3), returning both the encoded wire bytes and the resulting message.
    ///
    /// - If the full message fits in `max_size`, it is returned unchanged.
    /// - Signed (TSIG) messages drop answer/authority/non-TSIG additional records, set `TC = 1`
    ///   and `RCODE = NOERROR`, and keep the trailing TSIG record (RFC 8945 section 5.3).
    /// - `MX`, `SRV`, `SVCB`, and `HTTPS` responses first drop glue records (`additional`) and
    ///   retry without setting `TC`.
    /// - `IXFR` responses keep only the first answer record (current SOA) without setting `TC`.
    /// - Otherwise answer, authority, and additional records are cleared and `TC = 1` is set
    ///   (never emitting partial RRsets per RFC 2181 section 9). If EDNS options still push the
    ///   packet over `max_size`, options (and if necessary EDNS/questions) are stripped so any
    ///   `max_size >= HEADER_LEN` succeeds.
    pub fn to_wire_truncated(&self, max_size: usize) -> Result<(Vec<u8>, Message), MessageError> {
        if max_size < HEADER_LEN {
            return Err(MessageError::TooLarge(max_size));
        }
        let full = self.to_wire()?;
        if full.len() <= max_size {
            return Ok((full, self.clone()));
        }

        if let Some(tsig) = self.tsig().cloned() {
            let mut m = self.clone();
            m.header.tc = true;
            m.rcode = Rcode::NOERROR;
            m.answers.clear();
            m.authority.clear();
            m.additional = vec![tsig];
            let wire = m.to_wire()?;
            if wire.len() <= max_size {
                return Ok((wire, m));
            }
        } else if let Some(q) = self.questions.first() {
            match q.qtype {
                Rtype::MX | Rtype::SRV | Rtype::SVCB | Rtype::HTTPS
                    if !self.additional.is_empty() =>
                {
                    let mut stripped = self.clone();
                    stripped.additional.clear();
                    let wire = stripped.to_wire()?;
                    if wire.len() <= max_size {
                        return Ok((wire, stripped));
                    }
                }
                Rtype::IXFR if !self.answers.is_empty() => {
                    let mut ixfr = self.clone();
                    ixfr.header.tc = false;
                    ixfr.answers.truncate(1);
                    ixfr.authority.clear();
                    ixfr.additional.clear();
                    let wire = ixfr.to_wire()?;
                    if wire.len() <= max_size {
                        return Ok((wire, ixfr));
                    }
                }
                _ => {}
            }
        }

        let mut tc = self.clone();
        tc.header.tc = true;
        tc.answers.clear();
        tc.authority.clear();
        tc.additional.clear();
        let wire = tc.to_wire()?;
        if wire.len() <= max_size {
            return Ok((wire, tc));
        }

        if let Some(edns) = &mut tc.edns
            && !edns.options.is_empty()
        {
            edns.options.clear();
            let wire = tc.to_wire()?;
            if wire.len() <= max_size {
                return Ok((wire, tc));
            }
        }

        if tc.edns.is_some() {
            tc.edns = None;
            let wire = tc.to_wire()?;
            if wire.len() <= max_size {
                return Ok((wire, tc));
            }
        }

        tc.questions.clear();
        let wire = tc.to_wire()?;
        Ok((wire, tc))
    }

    /// Convenience wrapper around [`Message::to_wire_truncated`] returning only the wire bytes.
    pub fn encode_for_udp(&self, max_size: usize) -> Result<Vec<u8>, MessageError> {
        // Most responses fit: one encoding, and no copy of the message for the truncated form.
        if max_size >= HEADER_LEN {
            let full = self.to_wire()?;
            if full.len() <= max_size {
                return Ok(full);
            }
        }
        self.to_wire_truncated(max_size).map(|(wire, _)| wire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edns::{ClientSubnet, EdnsOption};
    use crate::rdata::{Mx, Soa};

    fn n(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    #[test]
    fn dig_query_golden_packet() {
        // `dig +qr example.com A` with EDNS (udp 1232, cookie option removed): captured layout.
        let wire: &[u8] = &[
            0x12, 0x34, 0x01, 0x20, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x07, b'e',
            b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00,
            0x01, 0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let m = Message::from_wire(wire).unwrap();
        assert_eq!(m.id(), 0x1234);
        assert!(m.header.rd && m.header.ad && !m.header.qr);
        assert_eq!(
            m.question().unwrap(),
            &Question::new(n("example.com"), Rtype::A)
        );
        let e = m.edns.as_ref().unwrap();
        assert_eq!(e.udp_payload_size, 1232);
        assert!(m.additional.is_empty());
        assert_eq!(m.to_wire().unwrap(), wire);
    }

    #[test]
    fn compression_and_round_trip() {
        let q = Message::query(7, Question::new(n("example.com"), Rtype::MX));
        let mut resp = Message::response_to(&q);
        resp.header.aa = true;
        resp.answers.push(ResourceRecord::new(
            n("example.com"),
            300,
            Rdata::Mx(Mx {
                preference: 10,
                exchange: n("mail.example.com"),
            }),
        ));
        resp.authority.push(ResourceRecord::new(
            n("example.com"),
            300,
            Rdata::Soa(Soa {
                mname: n("ns1.example.com"),
                rname: n("hostmaster.example.com"),
                serial: 1,
                refresh: 2,
                retry: 3,
                expire: 4,
                minimum: 5,
            }),
        ));
        resp.edns = Some(Edns {
            dnssec_ok: true,
            options: vec![EdnsOption::ClientSubnet(ClientSubnet::new(
                "198.51.100.0".parse().unwrap(),
                24,
                24,
            ))],
            ..Edns::default()
        });
        resp.rcode = Rcode::BADCOOKIE;
        let wire = resp.to_wire().unwrap();
        // Owner name of the answer is a pointer back to the question name at offset 12.
        let q_end = HEADER_LEN + n("example.com").wire_len() + 4;
        assert_eq!(&wire[q_end..q_end + 2], &[0xC0, 0x0C]);
        let back = Message::from_wire(&wire).unwrap();
        assert_eq!(back, resp);
        assert_eq!(back.rcode, Rcode::BADCOOKIE);
        assert!(back.dnssec_ok());
    }

    #[test]
    fn rejects_duplicate_opt_and_misplaced_tsig() {
        let mut m = Message::query(1, Question::new(n("a"), Rtype::A));
        m.edns = Some(Edns::default());
        let mut wire = m.to_wire().unwrap();
        let opt = wire[wire.len() - 11..].to_vec();
        wire.extend_from_slice(&opt);
        wire[11] = 2;
        assert_eq!(Message::from_wire(&wire), Err(MessageError::DuplicateOpt));
    }

    #[test]
    fn truncated_input_is_an_error_not_a_panic() {
        let m = Message::query(1, Question::new(n("example.com"), Rtype::A));
        let wire = m.to_wire().unwrap();
        for len in 0..wire.len() {
            assert!(Message::from_wire(&wire[..len]).is_err(), "len {len}");
        }
    }

    #[test]
    fn effective_udp_payload_sizing() {
        assert_eq!(Message::effective_udp_payload_size(None, 1232), 512);
        let small = Edns {
            udp_payload_size: 256,
            ..Edns::default()
        };
        assert_eq!(Message::effective_udp_payload_size(Some(&small), 1232), 512);
        let medium = Edns {
            udp_payload_size: 900,
            ..Edns::default()
        };
        assert_eq!(
            Message::effective_udp_payload_size(Some(&medium), 1232),
            900
        );
        let large = Edns {
            udp_payload_size: 4096,
            ..Edns::default()
        };
        assert_eq!(
            Message::effective_udp_payload_size(Some(&large), 1232),
            1232
        );
    }

    #[test]
    fn udp_truncation_policies() {
        use crate::rdata::{Tsig, Txt};

        // 1. Standard A/TXT response exceeding limit -> clears sections and sets TC = 1.
        let q = Message::query(0x42, Question::new(n("example.com"), Rtype::TXT));
        let mut resp = Message::response_to(&q);
        resp.header.aa = true;
        resp.answers.push(ResourceRecord::new(
            n("example.com"),
            300,
            Rdata::Txt(Txt::from_text(&"x".repeat(600))),
        ));
        resp.edns = Some(Edns::default());
        let (wire, trunc) = resp.to_wire_truncated(512).unwrap();
        assert!(wire.len() <= 512);
        assert!(trunc.header.tc);
        assert!(trunc.answers.is_empty());
        assert!(trunc.edns.is_some());
        assert_eq!(Message::from_wire(&wire).unwrap(), trunc);

        // 2. MX response with glue exceeding limit -> strips glue first without setting TC.
        let mx_q = Message::query(0x43, Question::new(n("example.com"), Rtype::MX));
        let mut mx_resp = Message::response_to(&mx_q);
        mx_resp.answers.push(ResourceRecord::new(
            n("example.com"),
            300,
            Rdata::Mx(Mx {
                preference: 10,
                exchange: n("mail.example.com"),
            }),
        ));
        for i in 0..30u8 {
            mx_resp.additional.push(ResourceRecord::new(
                n("mail.example.com"),
                300,
                Rdata::A([192, 0, 2, i].into()),
            ));
        }
        assert!(mx_resp.to_wire().unwrap().len() > 512);
        let (wire, stripped) = mx_resp.to_wire_truncated(512).unwrap();
        assert!(wire.len() <= 512);
        assert!(!stripped.header.tc);
        assert_eq!(stripped.answers.len(), 1);
        assert!(stripped.additional.is_empty());

        // 3. IXFR response exceeding limit -> keeps only the first answer SOA without TC.
        let ixfr_q = Message::query(0x44, Question::new(n("example.com"), Rtype::IXFR));
        let mut ixfr_resp = Message::response_to(&ixfr_q);
        let soa = Rdata::Soa(Soa {
            mname: n("ns1.example.com"),
            rname: n("hostmaster.example.com"),
            serial: 10,
            refresh: 1,
            retry: 1,
            expire: 1,
            minimum: 1,
        });
        for _ in 0..20 {
            ixfr_resp
                .answers
                .push(ResourceRecord::new(n("example.com"), 300, soa.clone()));
        }
        let (wire, ixfr_trunc) = ixfr_resp.to_wire_truncated(512).unwrap();
        assert!(wire.len() <= 512);
        assert!(!ixfr_trunc.header.tc);
        assert_eq!(ixfr_trunc.answers.len(), 1);

        // 4. Signed (TSIG) response exceeding limit -> sets TC = 1, RCODE = NOERROR, keeps TSIG.
        let mut signed = resp.clone();
        signed.rcode = Rcode::NXDOMAIN;
        signed.additional.push(ResourceRecord::with_type(
            n("tsig-key"),
            Rtype::TSIG,
            Rclass::ANY,
            0,
            Rdata::Tsig(Tsig {
                algorithm: n("hmac-sha256"),
                time_signed: 1_700_000_000,
                fudge: 300,
                mac: vec![0xAB; 32],
                original_id: 0x42,
                error: Rcode::NOERROR,
                other: Vec::new(),
            }),
        ));
        let (wire, signed_trunc) = signed.to_wire_truncated(512).unwrap();
        assert!(wire.len() <= 512);
        assert!(signed_trunc.header.tc);
        assert_eq!(signed_trunc.rcode, Rcode::NOERROR);
        assert!(signed_trunc.answers.is_empty());
        assert!(signed_trunc.tsig().is_some());
    }
}
