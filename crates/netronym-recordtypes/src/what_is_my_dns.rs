//! What Is My Dns: APP records answer with the client's address
//! (A for IPv4 clients, AAAA for IPv6 clients, TXT for both); other types get NODATA.
//!
//! Derived from Technitium DNS Server `Apps/WhatIsMyDnsApp/*` (GPL-3.0), translated to Rust and
//! modified.

use std::net::IpAddr;
use std::sync::Arc;

use netronym_proto::rdata::Txt;
use netronym_proto::{Message, Rdata, ResourceRecord, Rtype};
use netronym_server::pipeline::{
    AppRecord, AppRecordHandler, ClassHooks, FeatureHost, HookFuture, RequestContext,
};
use netronym_server::recordtypes::{Feature, FeatureClass, FeatureSettings};

pub const DESCRIPTOR: Feature = Feature {
    technitium_app: "What Is My Dns",
    section: None,
    classes: || vec![Arc::new(App)],
};

pub struct App;

impl FeatureClass for App {
    fn class_path(&self) -> &'static str {
        "WhatIsMyDns.App"
    }

    fn init<'a>(
        &'a self,
        _host: &'a FeatureHost,
        _settings: &'a FeatureSettings,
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
