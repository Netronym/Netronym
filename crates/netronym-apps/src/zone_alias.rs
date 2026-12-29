//! Zone Alias: names under an alias domain are answered with the
//! records of the aliased zone (hosted or not), renamed into the alias. Without a configuration
//! the app aliases nothing.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use netronym_proto::{Message, Name, Question, Rcode, ResourceRecord};
use netronym_server::apps::{AppClass, AppDescriptor};
use netronym_server::pipeline::{
    AppHost, AuthoritativeHandler, ClassHooks, HookFuture, RequestContext,
};
use serde_json::Value;

use crate::util;

const DEFAULT_CONFIG: &str = r#"{
  "appPreference": 10,
  "enableAliasing": true,
  "zoneAliases": {}
}
"#;

pub const DESCRIPTOR: AppDescriptor = AppDescriptor {
    name: "Zone Alias",
    version: "5.0",
    description: "Allows configuring aliases for any zone (internal or external) such that they all return the same set of records.",
    default_config: Some(DEFAULT_CONFIG),
    retired: false,
    classes: || vec![Arc::new(App::default())],
};

#[derive(Default)]
struct Config {
    enabled: bool,
    /// Alias → zone.
    aliases: HashMap<Name, Name>,
}

pub struct App {
    host: RwLock<Option<AppHost>>,
    preference: std::sync::atomic::AtomicU8,
    config: RwLock<Config>,
}

impl Default for App {
    fn default() -> Self {
        App {
            host: RwLock::new(None),
            preference: std::sync::atomic::AtomicU8::new(10),
            config: RwLock::new(Config::default()),
        }
    }
}

/// `name` with `from` (a suffix of it) replaced by `to`.
fn rename(name: &Name, from: &Name, to: &Name) -> Option<Name> {
    if name == from {
        return Some(to.clone());
    }
    name.replace_suffix(from, to).ok()
}

fn convert(records: &[ResourceRecord], zone: &Name, alias: &Name) -> Vec<ResourceRecord> {
    records
        .iter()
        .map(|r| {
            let mut r = r.clone();
            if (r.name == *zone || r.name.is_subdomain_of(zone))
                && let Some(n) = rename(&r.name, zone, alias)
            {
                r.name = n;
            }
            r
        })
        .collect()
}

impl AppClass for App {
    fn class_path(&self) -> &'static str {
        "ZoneAlias.App"
    }

    fn preference(&self) -> u8 {
        self.preference.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn init<'a>(
        &'a self,
        host: &'a AppHost,
        config: Option<&'a str>,
    ) -> HookFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let v = util::parse_json(util::config_or_default(config, DEFAULT_CONFIG))?;
            let pref = v
                .get("appPreference")
                .and_then(Value::as_u64)
                .map_or(Ok(10), u8::try_from)
                .map_err(|_| "appPreference is 0 to 255")?;
            let mut c = Config {
                enabled: v
                    .get("enableAliasing")
                    .and_then(Value::as_bool)
                    .unwrap_or(true),
                aliases: HashMap::new(),
            };
            if let Some(m) = v.get("zoneAliases").and_then(Value::as_object) {
                for (zone, aliases) in m {
                    let zone = util::domain(zone).ok_or_else(|| format!("invalid zone: {zone}"))?;
                    for a in aliases.as_array().into_iter().flatten() {
                        let s = a.as_str().unwrap_or_default();
                        let alias = util::domain(s).ok_or_else(|| format!("invalid alias: {s}"))?;
                        if c.aliases
                            .insert(alias.to_lowercase(), zone.to_lowercase())
                            .is_some()
                        {
                            return Err(format!("the alias {s} is listed twice"));
                        }
                    }
                }
            }
            self.preference
                .store(pref, std::sync::atomic::Ordering::Relaxed);
            *self.config.write().unwrap_or_else(|e| e.into_inner()) = c;
            *self.host.write().unwrap_or_else(|e| e.into_inner()) = Some(host.clone());
            Ok(())
        })
    }

    fn hooks(self: Arc<Self>) -> ClassHooks {
        ClassHooks {
            authoritative: Some(self),
            ..ClassHooks::default()
        }
    }
}

impl AuthoritativeHandler for App {
    fn handle<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        request: &'a Message,
        ra: bool,
    ) -> HookFuture<'a, Option<Message>> {
        Box::pin(async move {
            let q = request.question()?;
            let (alias, zone) = {
                let c = self.config.read().unwrap_or_else(|e| e.into_inner());
                if !c.enabled {
                    return None;
                }
                // The closest alias enclosing the name.
                let mut n = Some(q.name.to_lowercase());
                let mut found = None;
                while let Some(cur) = n {
                    if let Some(z) = c.aliases.get(&cur) {
                        found = Some((cur.clone(), z.clone()));
                        break;
                    }
                    n = cur.parent();
                }
                found?
            };
            let new_name = rename(&q.name, &alias, &zone)?;
            let host = self
                .host
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone()?;
            let question = Question {
                name: new_name,
                ..q.clone()
            };
            let mut r = Message::response_to(request);
            r.header.ra = ra;
            r.header.cd = false;
            match host.direct_query(question, Duration::from_secs(4)).await {
                Some(resp) => {
                    r.header.aa = resp.header.aa;
                    r.header.tc = resp.header.tc;
                    r.rcode = resp.rcode;
                    r.answers = convert(&resp.answers, &zone, &alias);
                    r.authority = convert(&resp.authority, &zone, &alias);
                    r.additional = convert(&resp.additional, &zone, &alias);
                }
                None => r.rcode = Rcode::SERVFAIL,
            }
            Some(r)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Weak;

    use netronym_proto::edns::Edns;
    use netronym_proto::{Message, Name, Question, Rtype};
    use netronym_server::Protocol;

    use super::*;

    #[tokio::test]
    async fn an_unconfigured_app_aliases_nothing() {
        let app = App::default();
        let host = AppHost::new(Weak::new(), "Zone Alias", PathBuf::new(), Name::root());
        // No `dnsApp.config`: the app runs with its default.
        app.init(&host, None).await.unwrap();
        let ctx = RequestContext {
            remote: "192.0.2.1:5353".parse().unwrap(),
            local: "127.0.0.1:53".parse().unwrap(),
            protocol: Protocol::Udp,
            client_id: None,
        };
        for name in ["www.example.net.", "www.example.org.", "www.example.com."] {
            let mut q = Message::query(1, Question::new(Name::parse(name).unwrap(), Rtype::A));
            q.edns = Some(Edns::default());
            assert!(app.handle(&ctx, &q, true).await.is_none(), "{name}");
        }
    }
}
