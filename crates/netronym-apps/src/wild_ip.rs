//! Wild IP: names under the APP record answer with
//! the address written in them: `192-0-2-1.example.com`, `a.192.0.2.1.example.com`,
//! `2001-db8--1.example.com`, a 32-digit IPv6 label or an 8-digit hex IPv4 label. Other types
//! and family mismatches get NODATA. `allowedNetworks` limits the addresses answered.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, RwLock};

use netronym_proto::net::Subnet;
use netronym_proto::{Message, Name, Rdata, ResourceRecord, Rtype};
use netronym_server::apps::{AppClass, AppDescriptor};
use netronym_server::pipeline::{
    AppHost, AppRecord, AppRecordHandler, ClassHooks, HookFuture, RequestContext,
};

use crate::util;

pub const DESCRIPTOR: AppDescriptor = AppDescriptor {
    name: "Wild IP",
    version: "6.1",
    description: "Allows creating APP records in primary and forwarder zones that can return the IP address embedded in the subdomain name for A and AAAA queries, including compact hexadecimal IPv4 labels. It works similar to sslip.io.",
    default_config: None,
    retired: false,
    classes: || vec![Arc::new(App::default())],
};

#[derive(Default)]
pub struct App {
    host: RwLock<Option<AppHost>>,
}

/// The labels of `qname` in front of `record` (lowercase text, dots kept).
fn subdomain(qname: &Name, record: &Name) -> Option<String> {
    let q = qname.to_string().to_ascii_lowercase();
    let r = record.to_string().to_ascii_lowercase();
    q.strip_suffix(&r)?.strip_suffix('.').map(str::to_string)
}

/// Parsing order: IPv6 (dashes or 32 hex digits), dotted/dashed decimal IPv4, 8 hex
/// digits IPv4.
fn embedded_address(sub: &str) -> Option<IpAddr> {
    for part in sub.split('.').filter(|p| !p.is_empty()) {
        if part.contains('-')
            && let Ok(a) = part.replace('-', ":").parse::<Ipv6Addr>()
        {
            return Some(IpAddr::V6(a));
        }
        if part.len() == 32 && part.bytes().all(|b| b.is_ascii_hexdigit()) {
            let groups: Vec<&str> = (0..32).step_by(4).map(|i| &part[i..i + 4]).collect();
            if let Ok(a) = groups.join(":").parse::<Ipv6Addr>() {
                return Some(IpAddr::V6(a));
            }
        }
    }
    let octets: Vec<u8> = sub
        .split(['.', '-'])
        .filter(|p| !p.is_empty())
        .filter_map(|p| p.parse::<u8>().ok())
        .take(4)
        .collect();
    if let [a, b, c, d] = octets[..] {
        return Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d)));
    }
    sub.split('.')
        .find(|p| p.len() == 8)
        .and_then(|p| u32::from_str_radix(p, 16).ok())
        .map(|v| IpAddr::V4(Ipv4Addr::from(v)))
}

impl AppClass for App {
    fn class_path(&self) -> &'static str {
        "WildIp.App"
    }

    fn init<'a>(
        &'a self,
        host: &'a AppHost,
        _config: Option<&'a str>,
    ) -> HookFuture<'a, Result<(), String>> {
        Box::pin(async move {
            *self.host.write().unwrap_or_else(|e| e.into_inner()) = Some(host.clone());
            Ok(())
        })
    }

    fn hooks(self: Arc<Self>) -> ClassHooks {
        ClassHooks {
            record: Some(self),
            ..ClassHooks::default()
        }
    }
}

impl AppRecordHandler for App {
    fn handle<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        request: &'a Message,
        ra: bool,
        record: AppRecord<'a>,
    ) -> HookFuture<'a, Option<Message>> {
        Box::pin(async move {
            let q = request.question()?;
            if q.name == *record.name {
                return None;
            }
            let mut rdata = None;
            if matches!(q.qtype, Rtype::A | Rtype::AAAA) {
                let ip = embedded_address(&subdomain(&q.name, record.name)?)?;
                if !record.data.trim().is_empty() {
                    let data = util::parse_json(record.data).ok()?;
                    if let Some(list) = data.get("allowedNetworks").and_then(|v| v.as_array()) {
                        let allowed = list
                            .iter()
                            .filter_map(|v| v.as_str()?.parse::<Subnet>().ok())
                            .any(|n| n.contains(ip));
                        if !allowed {
                            return None;
                        }
                    }
                }
                rdata = match (q.qtype, ip) {
                    (Rtype::A, IpAddr::V4(a)) => Some(Rdata::A(a)),
                    (Rtype::AAAA, IpAddr::V6(a)) => Some(Rdata::Aaaa(a)),
                    _ => None,
                };
            }
            match rdata {
                Some(rd) => Some(util::answer(
                    request,
                    ra,
                    vec![ResourceRecord::new(q.name.clone(), record.ttl, rd)],
                )),
                None => util::nodata(&self.host, request, ra, record.zone).await,
            }
        })
    }

    fn record_data_template(&self) -> Option<&str> {
        Some(
            r#"{
  "allowedNetworks": [
    "0.0.0.0/0",
    "::/0"
  ]
}"#,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_in_names() {
        let e = |s: &str| embedded_address(s).map(|a| a.to_string());
        assert_eq!(e("192-0-2-1").as_deref(), Some("192.0.2.1"));
        assert_eq!(e("www.10.0.0.1").as_deref(), Some("10.0.0.1"));
        assert_eq!(e("app.10-0-0-1").as_deref(), Some("10.0.0.1"));
        assert_eq!(e("2001-db8--1").as_deref(), Some("2001:db8::1"));
        assert_eq!(
            e("20010db8000000000000000000000001").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(e("c0000201").as_deref(), Some("192.0.2.1"));
        assert_eq!(e("www").as_deref(), None);
        let n = |s: &str| Name::parse(s).unwrap_or_else(|_| Name::root());
        assert_eq!(
            subdomain(&n("a.1-2-3-4.ip.example."), &n("ip.example.")).as_deref(),
            Some("a.1-2-3-4")
        );
    }
}
