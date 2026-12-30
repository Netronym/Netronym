//! Zone Alias: names under an alias domain are answered with the records of the aliased zone
//! (hosted or not), renamed into the alias. The aliases are `[zone_aliases]` in `netronym.toml`;
//! without any the feature aliases nothing. The preference is fixed at 10.
//!
//! Derived from Technitium DNS Server `Apps/ZoneAliasApp/*` (GPL-3.0), translated to Rust and
//! modified.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use netronym_proto::{Message, Name, Question, Rcode, ResourceRecord};
use netronym_server::pipeline::{
    AuthoritativeHandler, ClassHooks, FeatureHost, HookFuture, RequestContext,
};
use netronym_server::recordtypes::{Feature, FeatureClass, FeatureSettings, SettingsSection};

use crate::util;

pub const DESCRIPTOR: Feature = Feature {
    technitium_app: "Zone Alias",
    section: Some(SettingsSection::ZoneAliases),
    classes: || vec![Arc::new(App::default())],
};

#[derive(Default)]
pub struct App {
    host: RwLock<Option<FeatureHost>>,
    /// Alias → zone.
    aliases: RwLock<HashMap<Name, Name>>,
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

impl FeatureClass for App {
    fn class_path(&self) -> &'static str {
        "ZoneAlias.App"
    }

    fn preference(&self) -> u8 {
        10
    }

    fn init<'a>(
        &'a self,
        host: &'a FeatureHost,
        settings: &'a FeatureSettings,
    ) -> HookFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let mut aliases = HashMap::new();
            for a in settings.zone_aliases.alias.iter().filter(|a| a.enabled) {
                let alias =
                    util::domain(&a.name).ok_or_else(|| format!("invalid alias: {}", a.name))?;
                let zone =
                    util::domain(&a.zone).ok_or_else(|| format!("invalid zone: {}", a.zone))?;
                if aliases
                    .insert(alias.to_lowercase(), zone.to_lowercase())
                    .is_some()
                {
                    return Err(format!("the alias {} is listed twice", a.name));
                }
            }
            *self.aliases.write().unwrap_or_else(|e| e.into_inner()) = aliases;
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
                let aliases = self.aliases.read().unwrap_or_else(|e| e.into_inner());
                // The closest alias enclosing the name.
                let mut n = Some(q.name.to_lowercase());
                let mut found = None;
                while let Some(cur) = n {
                    if let Some(z) = aliases.get(&cur) {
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
    async fn without_aliases_nothing_is_aliased() {
        let app = App::default();
        let host = FeatureHost::new(
            Weak::new(),
            "Zone Alias",
            PathBuf::new(),
            Name::root(),
            Default::default(),
        );
        app.init(&host, &FeatureSettings::default()).await.unwrap();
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

    #[tokio::test]
    async fn only_enabled_aliases_count_and_duplicates_are_refused() {
        use netronym_server::recordtypes::{ZoneAlias, ZoneAliasesConfig};
        let alias = |name: &str, enabled| ZoneAlias {
            name: name.into(),
            zone: "example.com".into(),
            enabled,
        };
        let host = FeatureHost::new(
            Weak::new(),
            "Zone Alias",
            PathBuf::new(),
            Name::root(),
            Default::default(),
        );
        let settings = |alias: Vec<ZoneAlias>| FeatureSettings {
            zone_aliases: ZoneAliasesConfig { alias },
            ..FeatureSettings::default()
        };
        let app = App::default();
        app.init(
            &host,
            &settings(vec![alias("a.test", true), alias("b.test", false)]),
        )
        .await
        .unwrap();
        assert_eq!(app.aliases.read().unwrap().len(), 1);
        let e = app
            .init(
                &host,
                &settings(vec![alias("a.test", true), alias("A.test.", true)]),
            )
            .await
            .unwrap_err();
        assert!(e.contains("listed twice"), "{e}");
    }
}
