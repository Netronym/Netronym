//! Technitium private-use RDATA types: FWD (conditional forwarder), APP (DNS application) and
//! ALIAS (SimpleDNS-style flattening). ANAME is a plain name and lives in the parent module.
//!
//! Derived from TechnitiumLibrary `Dns/ResourceRecords/Dns{Forwarder,Application,ALIAS}RecordData.cs`.
//! The wire formats must stay byte-compatible: they are what Technitium stores in zone files and
//! sends over zone transfers between Technitium servers.

use std::fmt;

use super::RdataType;
use crate::name::Name;
use crate::text::{CharStr, ParseError, Tokens, decode_base64, encode_base64};
use crate::types::Rtype;
use crate::wire::{Canonical, Compression, Reader, WireError, Writer};

/// Transport protocol numbers of the FWD record, as Technitium DNS Server defines them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TransportProtocol(pub u8);

impl TransportProtocol {
    pub const UDP: Self = Self(0);
    pub const TCP: Self = Self(1);
    pub const TLS: Self = Self(2);
    pub const HTTPS: Self = Self(3);
    /// Obsolete; read as HTTPS.
    pub const HTTPS_JSON: Self = Self(4);
    pub const QUIC: Self = Self(5);
    pub const UDP_PROXY: Self = Self(253);
    pub const TCP_PROXY: Self = Self(254);

    pub fn name(self) -> Option<&'static str> {
        Some(match self.0 {
            0 => "Udp",
            1 => "Tcp",
            2 => "Tls",
            3 => "Https",
            4 => "HttpsJson",
            5 => "Quic",
            253 => "UdpProxy",
            254 => "TcpProxy",
            _ => return None,
        })
    }

    pub fn from_name(s: &str) -> Option<Self> {
        [0u8, 1, 2, 3, 4, 5, 253, 254]
            .into_iter()
            .map(Self)
            .find(|p| p.name().is_some_and(|n| n.eq_ignore_ascii_case(s)))
            .or_else(|| s.parse().ok().map(Self))
    }
}

impl fmt::Display for TransportProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(n) => f.write_str(n),
            None => write!(f, "{}", self.0),
        }
    }
}

/// `DnsForwarderRecordProxyType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ForwarderProxyType(pub u8);

impl ForwarderProxyType {
    /// Use the server's default proxy.
    pub const DEFAULT_PROXY: Self = Self(0);
    pub const HTTP: Self = Self(1);
    pub const SOCKS5: Self = Self(2);
    pub const NO_PROXY: Self = Self(254);

    pub fn name(self) -> Option<&'static str> {
        Some(match self.0 {
            0 => "DefaultProxy",
            1 => "Http",
            2 => "Socks5",
            254 => "NoProxy",
            _ => return None,
        })
    }

    pub fn from_name(s: &str) -> Option<Self> {
        if s.eq_ignore_ascii_case("None") {
            return Some(Self::DEFAULT_PROXY);
        }
        [0u8, 1, 2, 254]
            .into_iter()
            .map(Self)
            .find(|p| p.name().is_some_and(|n| n.eq_ignore_ascii_case(s)))
            .or_else(|| s.parse().ok().map(Self))
    }

    fn has_details(self) -> bool {
        self == Self::HTTP || self == Self::SOCKS5
    }
}

impl fmt::Display for ForwarderProxyType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(n) => f.write_str(n),
            None => write!(f, "{}", self.0),
        }
    }
}

/// Proxy settings carried by a FWD record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct ForwarderProxy {
    pub address: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

/// FWD (type 65281): a conditional forwarder entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Fwd {
    pub protocol: TransportProtocol,
    /// Name server address string (see APIDOCS "Name Server Address Format"), or `this-server`.
    pub forwarder: String,
    pub dnssec_validation: bool,
    pub proxy_type: ForwarderProxyType,
    pub proxy: Option<ForwarderProxy>,
    pub priority: u8,
}

fn read_utf8_char_str(r: &mut Reader<'_>, what: &'static str) -> Result<String, WireError> {
    std::str::from_utf8(r.char_string()?)
        .map(str::to_owned)
        .map_err(|_| WireError::Invalid(what))
}

fn parse_utf8_char_str(t: &mut Tokens<'_>, what: &'static str) -> Result<String, ParseError> {
    let b = t.char_string(what)?;
    String::from_utf8(b).map_err(|_| ParseError::invalid(what, "invalid UTF-8"))
}

fn parse_opt_utf8_char_str(t: &mut Tokens<'_>, what: &'static str) -> Result<String, ParseError> {
    if t.peek().is_some_and(|tok| !tok.quoted && tok.raw == "-") {
        t.next(what)?;
        return Ok(String::new());
    }
    parse_utf8_char_str(t, what)
}

fn write_short(w: &mut Writer, s: &str) -> Result<(), WireError> {
    w.char_string(s.as_bytes())
}

impl RdataType for Fwd {
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let mut protocol = TransportProtocol(r.u8()?);
        let forwarder = read_utf8_char_str(r, "FWD forwarder")?;
        let mut dnssec_validation = false;
        let mut proxy_type = ForwarderProxyType::DEFAULT_PROXY;
        let mut proxy = None;
        if !r.is_empty() {
            dnssec_validation = r.u8()? == 1;
            proxy_type = ForwarderProxyType(r.u8()?);
            if proxy_type.has_details() {
                proxy = Some(ForwarderProxy {
                    address: read_utf8_char_str(r, "FWD proxy address")?,
                    port: r.u16()?,
                    username: read_utf8_char_str(r, "FWD proxy username")?,
                    password: read_utf8_char_str(r, "FWD proxy password")?,
                });
            }
        }
        let priority = if r.is_empty() { 0 } else { r.u8()? };
        // Extra bytes are ignored for forward compatibility.
        r.rest();
        if protocol == TransportProtocol::HTTPS_JSON {
            protocol = TransportProtocol::HTTPS;
        }
        Ok(Fwd {
            protocol,
            forwarder,
            dnssec_validation,
            proxy_type,
            proxy,
            priority,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.u8(self.protocol.0);
        write_short(w, &self.forwarder)?;
        w.u8(self.dnssec_validation as u8);
        w.u8(self.proxy_type.0);
        if self.proxy_type.has_details() {
            let p = self.proxy.clone().unwrap_or_default();
            write_short(w, &p.address)?;
            w.u16(p.port);
            write_short(w, &p.username)?;
            write_short(w, &p.password)?;
        }
        w.u8(self.priority);
        Ok(())
    }

    fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError> {
        let p = t.str("FWD protocol")?;
        let protocol = TransportProtocol::from_name(p)
            .ok_or_else(|| ParseError::invalid("FWD protocol", p))?;
        let forwarder = parse_utf8_char_str(t, "FWD forwarder")?;
        let mut f = Fwd {
            protocol,
            forwarder,
            dnssec_validation: false,
            proxy_type: ForwarderProxyType::DEFAULT_PROXY,
            proxy: None,
            priority: 0,
        };
        if t.is_empty() {
            return Ok(f);
        }
        let d = t.str("FWD dnssec validation")?;
        f.dnssec_validation = parse_bool(d).ok_or_else(|| ParseError::invalid("FWD dnssec", d))?;
        let pt = t.str("FWD proxy type")?;
        f.proxy_type = ForwarderProxyType::from_name(pt)
            .ok_or_else(|| ParseError::invalid("FWD proxy", pt))?;
        if f.proxy_type.has_details() {
            let address = parse_utf8_char_str(t, "FWD proxy address")?;
            let port_s = parse_utf8_char_str(t, "FWD proxy port")?;
            let port = port_s
                .parse()
                .map_err(|_| ParseError::invalid("FWD proxy port", port_s))?;
            let username = parse_opt_utf8_char_str(t, "FWD proxy username")?;
            let password = parse_opt_utf8_char_str(t, "FWD proxy password")?;
            f.proxy = Some(ForwarderProxy {
                address,
                port,
                username,
                password,
            });
        }
        if !t.is_empty() {
            f.priority = t.num("FWD priority")?;
        }
        Ok(f)
    }
}

fn parse_bool(s: &str) -> Option<bool> {
    if s.eq_ignore_ascii_case("true") {
        Some(true)
    } else if s.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

fn dotnet_bool(b: bool) -> &'static str {
    if b { "True" } else { "False" }
}

impl fmt::Display for Fwd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} {}",
            self.protocol,
            CharStr(self.forwarder.as_bytes()),
            dotnet_bool(self.dnssec_validation),
            self.proxy_type
        )?;
        if self.proxy_type.has_details() {
            let p = self.proxy.clone().unwrap_or_default();
            write!(f, " {} {}", CharStr(p.address.as_bytes()), p.port)?;
            for v in [&p.username, &p.password] {
                if v.is_empty() {
                    f.write_str(" -")?;
                } else {
                    write!(f, " {}", CharStr(v.as_bytes()))?;
                }
            }
        }
        write!(f, " {}", self.priority)
    }
}

/// APP (type 65282): routes queries for a name to a DNS app.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct App {
    pub app_name: String,
    pub class_path: String,
    /// App-specific record data (usually JSON).
    pub data: String,
}

/// .NET `BinaryReader.ReadString` length prefix (7-bit encoded).
fn read_7bit_len(r: &mut Reader<'_>) -> Result<usize, WireError> {
    let mut len: usize = 0;
    for shift in (0..35).step_by(7) {
        let b = r.u8()?;
        len |= ((b & 0x7F) as usize) << shift;
        if b & 0x80 == 0 {
            return Ok(len);
        }
    }
    Err(WireError::Invalid("APP data length"))
}

fn write_7bit_len(w: &mut Writer, mut len: usize) {
    while len >= 0x80 {
        w.u8((len as u8) | 0x80);
        len >>= 7;
    }
    w.u8(len as u8);
}

impl RdataType for App {
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        if r.u8()? != 1 {
            return Err(WireError::Invalid("APP record version"));
        }
        let app_name = read_utf8_char_str(r, "APP name")?;
        let class_path = read_utf8_char_str(r, "APP class path")?;
        let len = read_7bit_len(r)?;
        let data = std::str::from_utf8(r.bytes(len)?)
            .map(str::to_owned)
            .map_err(|_| WireError::Invalid("APP data"))?;
        Ok(App {
            app_name,
            class_path,
            data,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.u8(1);
        write_short(w, &self.app_name)?;
        write_short(w, &self.class_path)?;
        write_7bit_len(w, self.data.len());
        w.bytes(self.data.as_bytes());
        Ok(())
    }

    fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError> {
        let app_name = parse_utf8_char_str(t, "APP name")?;
        let class_path = parse_utf8_char_str(t, "APP class path")?;
        let d = t.str("APP data")?;
        let data = if d == "-" {
            String::new()
        } else {
            let b = decode_base64(d).ok_or_else(|| ParseError::invalid("APP data", d))?;
            String::from_utf8(b).map_err(|_| ParseError::invalid("APP data", d))?
        };
        Ok(App {
            app_name,
            class_path,
            data,
        })
    }
}

impl fmt::Display for App {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} ",
            CharStr(self.app_name.as_bytes()),
            CharStr(self.class_path.as_bytes())
        )?;
        if self.data.is_empty() {
            f.write_str("-")
        } else {
            f.write_str(&encode_base64(self.data.as_bytes()))
        }
    }
}

/// ALIAS (type 65357): like ANAME but restricted to one target type.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Alias {
    pub target_type: Rtype,
    pub target: Name,
}

impl RdataType for Alias {
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Alias {
            target_type: Rtype(r.u16()?),
            target: r.name()?,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.u16(self.target_type.0);
        w.name(&self.target, Compression::Never, Canonical::Lowercase);
        Ok(())
    }

    fn parse(t: &mut Tokens<'_>) -> Result<Self, ParseError> {
        let ty = t.str("ALIAS type")?;
        let target_type = ty
            .parse::<u16>()
            .map(Rtype)
            .or_else(|_| ty.parse::<Rtype>())
            .map_err(|_| ParseError::invalid("ALIAS type", ty))?;
        Ok(Alias {
            target_type,
            target: t.name("ALIAS target")?,
        })
    }
}

impl fmt::Display for Alias {
    /// The type is written as a number (the format Technitium DNS Server uses).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.target_type.0, self.target)
    }
}
