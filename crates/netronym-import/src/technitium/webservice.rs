//! `webservice.config` (`DnsWebService.ReadConfigFrom`, format "WC", versions 1–4).
//!
//! Derived from Technitium DNS Server `DnsServerCore/DnsWebService.cs` (`ReadConfigFrom`)
//! (GPL-3.0), translated to Rust and modified.

use std::net::IpAddr;

use super::binary::{AclEntry, ReadResult, Reader};

#[derive(Debug, Clone, Default, PartialEq)]
pub struct WebServiceConfig {
    pub version: u8,
    pub http_port: i32,
    pub tls_port: i32,
    /// Empty: every address.
    pub local_addresses: Vec<IpAddr>,
    pub http_unix_socket: Option<String>,
    pub tls_unix_socket: Option<String>,
    pub tls: bool,
    pub http3: bool,
    pub http_to_tls_redirect: bool,
    pub self_signed_certificate: bool,
    pub reverse_proxy_acl: Option<Vec<AclEntry>>,
    pub tls_certificate_path: String,
    pub tls_certificate_password: String,
    pub real_ip_header: String,
}

pub fn parse(data: &[u8]) -> ReadResult<WebServiceConfig> {
    let mut r = Reader::new("webservice.config", data);
    r.magic("WC")?;
    let version = r.u8()?;
    if !(1..=4).contains(&version) {
        return r.err(format!("version {version} is not supported (1 to 4 are)"));
    }
    let mut c = WebServiceConfig {
        version,
        http_port: r.i32()?,
        tls_port: r.i32()?,
        ..WebServiceConfig::default()
    };
    let n = r.u8()?;
    for _ in 0..n {
        c.local_addresses.push(r.ip()?);
    }
    let socket = |r: &mut Reader| -> ReadResult<Option<String>> {
        let enabled = r.bool()?;
        let path = r.short_string()?;
        Ok((enabled && !path.is_empty()).then_some(path))
    };
    if version >= 3 {
        c.http_unix_socket = socket(&mut r)?;
    }
    if version >= 4 {
        c.tls_unix_socket = socket(&mut r)?;
    }
    c.tls = r.bool()?;
    c.http3 = r.bool()?;
    c.http_to_tls_redirect = r.bool()?;
    c.self_signed_certificate = r.bool()?;
    if version >= 2 {
        c.reverse_proxy_acl = Some(r.acl()?);
    }
    c.tls_certificate_path = r.short_string()?;
    c.tls_certificate_password = r.short_string()?;
    c.real_ip_header = r.short_string()?;
    Ok(c)
}
