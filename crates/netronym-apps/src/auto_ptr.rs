//! Auto PTR: an APP record in a reverse zone answers PTR queries
//! for names under it with a name built from the address (`prefix` + parts joined with
//! `ipSeparator` + `suffix`); other types get NODATA.

use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use netronym_proto::{Message, Rdata, ResourceRecord, Rtype};
use netronym_server::apps::{AppClass, AppDescriptor};
use netronym_server::pipeline::{
    AppHost, AppRecord, AppRecordHandler, ClassHooks, HookFuture, RequestContext,
};
use serde_json::Value;

use crate::util;

pub const DESCRIPTOR: AppDescriptor = AppDescriptor {
    name: "Auto PTR",
    version: "5.0",
    description: "Allows creating APP records in primary and forwarder zones that can return automatically generated response for a PTR request for both IPv4 and IPv6.",
    default_config: None,
    retired: true,
    classes: || vec![Arc::new(App::default())],
};

#[derive(Default)]
pub struct App {
    host: RwLock<Option<AppHost>>,
}

/// The PTR name for `ip`.
fn ptr_name(ip: IpAddr, data: &Value) -> Option<netronym_proto::Name> {
    let text = |k: &str| {
        data.get(k)
            .filter(|v| !v.is_null())
            .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_string))
    };
    let sep = text("ipSeparator").unwrap_or_default();
    let parts: Vec<String> = match ip {
        IpAddr::V4(a) => a.octets().iter().map(u8::to_string).collect(),
        IpAddr::V6(a) => a
            .octets()
            .chunks(2)
            .map(|c| format!("{:02x}{:02x}", c[0], c[1]))
            .collect(),
    };
    let name = format!(
        "{}{}{}",
        text("prefix").unwrap_or_default(),
        parts.join(&sep),
        text("suffix").unwrap_or_default()
    );
    util::domain(&name)
}

impl AppClass for App {
    fn class_path(&self) -> &'static str {
        "AutoPtr.App"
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
            if q.qtype != Rtype::PTR {
                return util::nodata(&self.host, request, ra, record.zone).await;
            }
            let ip = util::parse_reverse_name(&q.name)?;
            let data = util::parse_json(record.data).ok()?;
            let target = ptr_name(ip, &data)?;
            Some(util::answer(
                request,
                ra,
                vec![ResourceRecord::new(
                    q.name.clone(),
                    record.ttl,
                    Rdata::Ptr(target),
                )],
            ))
        })
    }

    fn record_data_template(&self) -> Option<&str> {
        Some(
            r#"{
  "prefix": "",
  "suffix": ".example.com",
  "ipSeparator": "-"
}"#,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        let d =
            serde_json::json!({"prefix": "host-", "suffix": ".example.com", "ipSeparator": "-"});
        let ip = |s: &str| {
            s.parse::<IpAddr>()
                .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
        };
        assert_eq!(
            ptr_name(ip("192.0.2.7"), &d)
                .map(|n| n.to_string())
                .as_deref(),
            Some("host-192-0-2-7.example.com.")
        );
        assert_eq!(
            ptr_name(ip("2001:db8::1"), &d)
                .map(|n| n.to_string())
                .as_deref(),
            Some("host-2001-0db8-0000-0000-0000-0000-0000-0001.example.com.")
        );
    }
}
