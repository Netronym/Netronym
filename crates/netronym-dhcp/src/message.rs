//! The DHCP message (RFC 2131 section 2): the BOOTP header, the magic cookie and options, with
//! option overload into the `file` and `sname` fields (RFC 2132 9.3).
//!
//! Derived from Technitium DNS Server `DnsServerCore/Dhcp/DhcpMessage.cs` (GPL-3.0), translated to
//! Rust and modified.

use std::net::Ipv4Addr;

use crate::DhcpError;
use crate::options::{DhcpOption, MessageType, Options, code};

pub const BOOTREQUEST: u8 = 1;
pub const BOOTREPLY: u8 = 2;
/// The broadcast bit of `flags`.
pub const BROADCAST: u16 = 0x8000;
const MAGIC: [u8; 4] = [99, 130, 83, 99];
const HEADER: usize = 236;
/// BOOTP clients may drop smaller messages (RFC 1542 2.1).
const MIN_SIZE: usize = 300;
/// The default and smallest maximum DHCP message size: 576 octets for IP, less 28 for IP and
/// UDP headers (RFC 2131 2, RFC 2132 9.10).
pub const DEFAULT_MAX_SIZE: usize = 548;

/// A DHCP message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub op: u8,
    pub htype: u8,
    pub hops: u8,
    pub xid: u32,
    pub secs: u16,
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub siaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    /// `hlen` bytes of the client hardware address (at most 16).
    pub chaddr: Vec<u8>,
    /// The server host name field, when not used for options.
    pub sname: String,
    /// The boot file name field, when not used for options.
    pub file: String,
    pub options: Options,
}

impl Default for Message {
    fn default() -> Message {
        Message {
            op: BOOTREQUEST,
            htype: 1,
            hops: 0,
            xid: 0,
            secs: 0,
            flags: 0,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::UNSPECIFIED,
            siaddr: Ipv4Addr::UNSPECIFIED,
            giaddr: Ipv4Addr::UNSPECIFIED,
            chaddr: Vec::new(),
            sname: String::new(),
            file: String::new(),
            options: Options::new(),
        }
    }
}

fn ip(b: &[u8]) -> Ipv4Addr {
    Ipv4Addr::new(b[0], b[1], b[2], b[3])
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

impl Message {
    /// Parses a message. A BOOTP message (no magic cookie) parses with no options.
    pub fn parse(d: &[u8]) -> Result<Message, DhcpError> {
        if d.len() < HEADER {
            return Err(DhcpError::Truncated("header".into()));
        }
        let hlen = d[2] as usize;
        if hlen > 16 {
            return Err(DhcpError::Invalid(format!(
                "hardware address length {hlen}"
            )));
        }
        let mut m = Message {
            op: d[0],
            htype: d[1],
            hops: d[3],
            xid: u32::from_be_bytes([d[4], d[5], d[6], d[7]]),
            secs: u16::from_be_bytes([d[8], d[9]]),
            flags: u16::from_be_bytes([d[10], d[11]]),
            ciaddr: ip(&d[12..16]),
            yiaddr: ip(&d[16..20]),
            siaddr: ip(&d[20..24]),
            giaddr: ip(&d[24..28]),
            chaddr: d[28..28 + hlen].to_vec(),
            sname: String::new(),
            file: String::new(),
            options: Options::new(),
        };
        let sname = &d[44..108];
        let file = &d[108..236];
        if d.len() >= HEADER + 4 && d[HEADER..HEADER + 4] == MAGIC {
            m.options.parse_field(&d[HEADER + 4..])?;
        }
        let overload = match m.options.get(code::OVERLOAD) {
            Some(DhcpOption::Overload(v)) => v,
            _ => 0,
        };
        // RFC 3396 order: options, then file, then sname.
        if overload & 1 != 0 {
            m.options.parse_field(file)?;
        } else {
            m.file = cstr(file);
        }
        if overload & 2 != 0 {
            m.options.parse_field(sname)?;
        } else {
            m.sname = cstr(sname);
        }
        m.options.remove(code::OVERLOAD);
        Ok(m)
    }

    /// Encodes the message in at most `max_size` bytes (no less than 548), moving options into
    /// `file` and `sname` when they do not fit; options that still do not fit are left out.
    pub fn encode(&self, max_size: usize) -> Result<Vec<u8>, DhcpError> {
        let max_size = max_size.max(DEFAULT_MAX_SIZE);
        if self.chaddr.len() > 16 {
            return Err(DhcpError::Invalid("hardware address over 16 bytes".into()));
        }
        let mut out = Vec::with_capacity(max_size);
        out.extend_from_slice(&[self.op, self.htype, self.chaddr.len() as u8, self.hops]);
        out.extend_from_slice(&self.xid.to_be_bytes());
        out.extend_from_slice(&self.secs.to_be_bytes());
        out.extend_from_slice(&self.flags.to_be_bytes());
        for a in [self.ciaddr, self.yiaddr, self.siaddr, self.giaddr] {
            out.extend_from_slice(&a.octets());
        }
        let mut chaddr = [0u8; 16];
        chaddr[..self.chaddr.len()].copy_from_slice(&self.chaddr);
        out.extend_from_slice(&chaddr);

        // Message type first, as many clients expect; the rest in order.
        let mut opts = self.options.encoded();
        opts.sort_by_key(|o| o[0] != code::MESSAGE_TYPE);
        let room = max_size - HEADER - 4;
        let total: usize = opts.iter().map(Vec::len).sum::<usize>() + 1;
        let mut main = Vec::new();
        let mut file_field = Vec::new();
        let mut sname_field = Vec::new();
        let mut overload = 0u8;
        if total <= room {
            main = opts.concat();
        } else {
            // Room in the main field for the overload option (3) and End (1).
            let mut rest = opts.into_iter().peekable();
            while let Some(o) = rest.peek() {
                if main.len() + o.len() + 4 > room {
                    break;
                }
                main.extend_from_slice(o);
                rest.next();
            }
            for (field, cap, bit) in [(&mut file_field, 128usize, 1u8), (&mut sname_field, 64, 2)] {
                while let Some(o) = rest.peek() {
                    if field.len() + o.len() + 1 > cap {
                        break;
                    }
                    field.extend_from_slice(o);
                    rest.next();
                    overload |= bit;
                }
            }
            let dropped: Vec<u8> = rest.map(|o| o[0]).collect();
            if !dropped.is_empty() {
                return Err(DhcpError::Invalid(format!(
                    "options {dropped:?} do not fit in {max_size} bytes"
                )));
            }
            main.extend_from_slice(&[code::OVERLOAD, 1, overload]);
        }
        let field =
            |text: &str, opts: &[u8], len: usize, used: bool| -> Result<Vec<u8>, DhcpError> {
                let mut f = vec![0u8; len];
                if used {
                    f[..opts.len()].copy_from_slice(opts);
                    f[opts.len()] = code::END;
                } else {
                    let b = text.as_bytes();
                    if b.len() >= len {
                        return Err(DhcpError::Invalid(format!(
                            "{text:?} is over {} bytes",
                            len - 1
                        )));
                    }
                    f[..b.len()].copy_from_slice(b);
                }
                Ok(f)
            };
        out.extend(field(&self.sname, &sname_field, 64, overload & 2 != 0)?);
        out.extend(field(&self.file, &file_field, 128, overload & 1 != 0)?);
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&main);
        out.push(code::END);
        if out.len() < MIN_SIZE {
            out.resize(MIN_SIZE, 0);
        }
        Ok(out)
    }

    pub fn message_type(&self) -> Option<MessageType> {
        match self.options.get(code::MESSAGE_TYPE)? {
            DhcpOption::MessageType(t) => Some(t),
            _ => None,
        }
    }

    pub fn requested_ip(&self) -> Option<Ipv4Addr> {
        match self.options.get(code::REQUESTED_IP)? {
            DhcpOption::RequestedIp(a) => Some(a),
            _ => None,
        }
    }

    pub fn server_id(&self) -> Option<Ipv4Addr> {
        match self.options.get(code::SERVER_ID)? {
            DhcpOption::ServerId(a) => Some(a),
            _ => None,
        }
    }

    pub fn host_name(&self) -> Option<String> {
        match self.options.get(code::HOST_NAME)? {
            DhcpOption::HostName(h) if !h.trim().is_empty() => Some(h.trim().to_string()),
            _ => None,
        }
    }

    pub fn client_fqdn(&self) -> Option<crate::options::ClientFqdn> {
        match self.options.get(code::CLIENT_FQDN)? {
            DhcpOption::ClientFqdn(f) => Some(f),
            _ => None,
        }
    }

    pub fn parameter_request_list(&self) -> Vec<u8> {
        self.options
            .raw(code::PARAMETER_REQUEST_LIST)
            .map(<[u8]>::to_vec)
            .unwrap_or_default()
    }

    /// The largest reply the client takes (RFC 2132 9.10), at least the default.
    pub fn max_message_size(&self) -> usize {
        match self.options.get(code::MAX_MESSAGE_SIZE) {
            Some(DhcpOption::MaxMessageSize(v)) => {
                (v as usize).saturating_sub(28).max(DEFAULT_MAX_SIZE)
            }
            _ => DEFAULT_MAX_SIZE,
        }
    }

    /// The client identifier: option 61, else the hardware type and address (RFC 2131 4.2).
    pub fn client_id(&self, ignore_option: bool) -> Vec<u8> {
        if !ignore_option
            && let Some(id) = self.options.raw(code::CLIENT_ID).filter(|i| i.len() >= 2)
        {
            return id.to_vec();
        }
        let mut id = vec![self.htype];
        id.extend_from_slice(&self.chaddr);
        id
    }

    /// The hardware address as `aa-bb-cc-dd-ee-ff`.
    pub fn hardware_address(&self) -> String {
        hex_dashed(&self.chaddr)
    }

    pub fn is_broadcast(&self) -> bool {
        self.flags & BROADCAST != 0
    }

    /// A reply to `self`: same transaction, hardware address, flags and relay agent.
    pub fn reply(&self, kind: MessageType) -> Message {
        let mut options = Options::new();
        let _ = options.set(DhcpOption::MessageType(kind));
        Message {
            op: BOOTREPLY,
            htype: self.htype,
            hops: 0,
            xid: self.xid,
            secs: 0,
            flags: self.flags,
            ciaddr: if kind == MessageType::Nak {
                Ipv4Addr::UNSPECIFIED
            } else {
                self.ciaddr
            },
            yiaddr: Ipv4Addr::UNSPECIFIED,
            siaddr: Ipv4Addr::UNSPECIFIED,
            giaddr: self.giaddr,
            chaddr: self.chaddr.clone(),
            sname: String::new(),
            file: String::new(),
            options,
        }
    }
}

/// `aa-bb-cc`.
pub fn hex_dashed(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02X}"))
        .collect::<Vec<_>>()
        .join("-")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A DHCPDISCOVER as sent by a Linux client (built by hand, fields per RFC 2131).
    fn discover() -> Vec<u8> {
        let mut d = vec![0u8; 236];
        d[0] = 1;
        d[1] = 1;
        d[2] = 6;
        d[4..8].copy_from_slice(&0x3903_f326u32.to_be_bytes());
        d[10] = 0x80;
        d[28..34].copy_from_slice(&[0x00, 0x0c, 0x29, 0x12, 0x34, 0x56]);
        d.extend_from_slice(&MAGIC);
        d.extend_from_slice(&[53, 1, 1]);
        d.extend_from_slice(&[61, 7, 1, 0x00, 0x0c, 0x29, 0x12, 0x34, 0x56]);
        d.extend_from_slice(&[50, 4, 192, 168, 1, 100]);
        d.extend_from_slice(&[12, 6]);
        d.extend_from_slice(b"laptop");
        d.extend_from_slice(&[55, 4, 1, 3, 6, 15]);
        d.extend_from_slice(&[57, 2, 0x05, 0xdc]);
        d.push(255);
        d
    }

    #[test]
    fn parses_a_discover() {
        let m = Message::parse(&discover()).unwrap();
        assert_eq!(m.op, BOOTREQUEST);
        assert_eq!(m.xid, 0x3903_f326);
        assert!(m.is_broadcast());
        assert_eq!(m.message_type(), Some(MessageType::Discover));
        assert_eq!(m.requested_ip(), Some(Ipv4Addr::new(192, 168, 1, 100)));
        assert_eq!(m.host_name().as_deref(), Some("laptop"));
        assert_eq!(m.parameter_request_list(), [1, 3, 6, 15]);
        assert_eq!(m.max_message_size(), 1472);
        assert_eq!(m.hardware_address(), "00-0C-29-12-34-56");
        assert_eq!(m.client_id(false), [1, 0x00, 0x0c, 0x29, 0x12, 0x34, 0x56]);
        assert_eq!(m.client_id(true), m.client_id(false));
        // Re-encoded, it parses back the same.
        assert_eq!(Message::parse(&m.encode(1500).unwrap()).unwrap(), m);
    }

    #[test]
    fn replies_and_padding() {
        let req = Message::parse(&discover()).unwrap();
        let mut offer = req.reply(MessageType::Offer);
        offer.yiaddr = Ipv4Addr::new(192, 168, 1, 100);
        offer
            .options
            .set(DhcpOption::ServerId(Ipv4Addr::new(192, 168, 1, 1)))
            .unwrap();
        offer.options.set(DhcpOption::LeaseTime(3600)).unwrap();
        let wire = offer.encode(DEFAULT_MAX_SIZE).unwrap();
        assert_eq!(wire.len(), MIN_SIZE);
        assert_eq!(wire[240..243], [53, 1, 2], "message type first");
        let back = Message::parse(&wire).unwrap();
        assert_eq!(
            (back.op, back.xid, back.yiaddr),
            (BOOTREPLY, req.xid, offer.yiaddr)
        );
        assert_eq!(back.message_type(), Some(MessageType::Offer));
        assert_eq!(req.reply(MessageType::Nak).ciaddr, Ipv4Addr::UNSPECIFIED);
    }

    #[test]
    fn overload_when_options_do_not_fit() {
        let mut m = Message {
            chaddr: vec![1, 2, 3, 4, 5, 6],
            ..Message::default()
        };
        m.options
            .set(DhcpOption::MessageType(MessageType::Ack))
            .unwrap();
        // 375 bytes of options: more than the 308 left in a 548-byte message.
        for c in 224..230u8 {
            m.options.set(DhcpOption::Other(c, vec![c; 60])).unwrap();
        }
        let wire = m.encode(DEFAULT_MAX_SIZE).unwrap();
        assert!(wire.len() <= DEFAULT_MAX_SIZE, "{}", wire.len());
        let back = Message::parse(&wire).unwrap();
        for c in 224..230u8 {
            assert_eq!(
                back.options.raw(c).unwrap(),
                vec![c; 60].as_slice(),
                "option {c}"
            );
        }
        assert!(back.options.raw(code::OVERLOAD).is_none());
        // With a larger limit nothing is overloaded.
        let big = m.encode(1500).unwrap();
        assert!(big[44..236].iter().all(|&b| b == 0));
        // Far too many options for the limit: an error, not a silent cut.
        for c in 230..240u8 {
            m.options.set(DhcpOption::Other(c, vec![c; 100])).unwrap();
        }
        assert!(m.encode(DEFAULT_MAX_SIZE).is_err());
    }

    #[test]
    fn bootp_and_garbage() {
        let mut bootp = discover();
        bootp.truncate(236);
        let m = Message::parse(&bootp).unwrap();
        assert!(m.options.is_empty() && m.message_type().is_none());
        assert!(Message::parse(&[0u8; 100]).is_err());
        let mut bad = discover();
        bad[2] = 17;
        assert!(Message::parse(&bad).is_err());
        let mut trunc = discover();
        trunc.truncate(trunc.len() - 3);
        assert!(Message::parse(&trunc).is_err());
    }
}
