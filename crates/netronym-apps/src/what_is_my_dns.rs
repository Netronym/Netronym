//! What Is My Dns: APP records answer with the client's address
//! (A for IPv4 clients, AAAA for IPv6 clients, TXT for both); other types get NODATA.

use std::net::IpAddr;
use std::sync::Arc;

use netronym_proto::rdata::Txt;
use netronym_proto::{Message, Rdata, ResourceRecord, Rtype};
use netronym_server::apps::{AppClass, AppDescriptor};
use netronym_server::pipeline::{
    AppHost, AppRecord, AppRecordHandler, ClassHooks, HookFuture, RequestContext,
};

pub const DESCRIPTOR: AppDescriptor = AppDescriptor {
    name: "What Is My Dns",
    version: "1.0",
    description: "Allows creating APP records in primary and forwarder zones that can return the IP address of the DNS server that queried them (the client's resolver): A for IPv4, AAAA for IPv6 and TXT for both.",
    default_config: None,
    retired: false,
    classes: || vec![Arc::new(App)],
};

pub struct App;

impl AppClass for App {
    fn class_path(&self) -> &'static str {
        "WhatIsMyDns.App"
    }

    fn init<'a>(
        &'a self,
        _host: &'a AppHost,
        _config: Option<&'a str>,
    ) -> HookFuture<'a, Result<(), String>> {
        Box::pin(async { Ok(()) })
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
        ctx: &'a RequestContext,
        request: &'a Message,
        ra: bool,
        record: AppRecord<'a>,
    ) -> HookFuture<'a, Option<Message>> {
        Box::pin(async move {
            let q = request.question()?;
            if q.name != *record.name && !record.name.is_wildcard() {
                return None;
            }
            let ip = netronym_proto::net::canonical_ip(ctx.remote.ip());
            let rdata = match (q.qtype, ip) {
                (Rtype::A, IpAddr::V4(a)) => Rdata::A(a),
                (Rtype::AAAA, IpAddr::V6(a)) => Rdata::Aaaa(a),
                (Rtype::TXT, ip) => Rdata::Txt(Txt::from_text(&ip.to_string())),
                _ => return None,
            };
            let rr = ResourceRecord::new(q.name.clone(), record.ttl, rdata);
            Some(crate::answer(request, ra, vec![rr]))
        })
    }
}
