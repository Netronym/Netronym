//! NO DATA: APP records answer NODATA for the listed query types,
//! typically in conditional forwarder zones, so those types are not forwarded.

use std::sync::Arc;

use netronym_proto::{Message, Rtype};
use netronym_server::apps::{AppClass, AppDescriptor};
use netronym_server::pipeline::{
    AppHost, AppRecord, AppRecordHandler, ClassHooks, HookFuture, RequestContext,
};

use crate::util::{self, name_matches};
use crate::weighted_round_robin::no_config_class;

pub const DESCRIPTOR: AppDescriptor = AppDescriptor {
    name: "NO DATA",
    version: "6.0",
    description: "Allows creating APP records in Conditional Forwarder zones to return NO DATA response for requests that query for the blocked resource record types.",
    default_config: None,
    retired: false,
    classes: || vec![Arc::new(App)],
};

pub struct App;
no_config_class!(App, "NoData.App");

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
            if !name_matches(&q.name, &record) {
                return None;
            }
            let data = util::parse_json(record.data).ok()?;
            let blocked = data.get("blockedTypes")?.as_array()?.iter().any(|t| {
                t.as_str()
                    .and_then(|s| s.trim().to_ascii_uppercase().parse::<Rtype>().ok())
                    .is_some_and(|t| t == q.qtype || t == Rtype::ANY)
            });
            if !blocked {
                return None;
            }
            let mut r = util::answer(request, ra, Vec::new());
            r.header.aa = false;
            Some(r)
        })
    }

    fn record_data_template(&self) -> Option<&str> {
        Some(
            r#"{
  "blockedTypes": [
    "A",
    "AAAA",
    "ANY"
  ]
}"#,
        )
    }
}
