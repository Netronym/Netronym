//! Blocked services (AdGuard Home `internal/filtering/{blocked,servicelist}.go`).
//!
//! Derived from AdGuard Home `internal/filtering/blocked.go` and
//! `internal/filtering/servicelist.go` (GPL-3.0), translated to Rust and modified.
//!
//! A service is a named bundle of rules (`youtube`, `tiktok`, ...). The list ships with
//! Netronym (`data/services.json`, from AdGuard's HostlistsRegistry); AdGuard Home compiles the
//! same data into its binary. Each service's rules form their own little engine, so a request
//! is checked only against the services its client blocks.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::Deserialize;

use crate::engine::{Engine, Request};

/// A blocked service.
#[derive(Debug)]
pub struct Service {
    /// The identifier used in settings (`youtube`).
    pub id: String,
    /// The display name (`YouTube`).
    pub name: String,
    /// The group (`video`, `social_network`, ...).
    pub group: String,
    /// The icon, an SVG document.
    pub icon_svg: String,
    /// The rules as written.
    pub rules: Vec<String>,
    engine: Engine,
}

impl Service {
    /// The first of the service's rules that blocks `req`, if any.
    pub fn matching_rule(&self, req: &Request<'_>) -> Option<&str> {
        let m = self.engine.matches(req);
        // A service's $dnsrewrite rules (Apple Private Relay: NXDOMAIN) block too.
        let rewrite = m.dns_rewrites().into_iter().next();
        match (m.basic, rewrite) {
            (Some(b), _) if !b.allow => Some(&*b.text),
            (None, Some(r)) => Some(&*r.text),
            _ => None,
        }
    }
}

#[derive(Deserialize)]
struct Data {
    blocked_services: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    id: String,
    name: String,
    group: String,
    #[serde(default)]
    icon_svg: String,
    rules: Vec<String>,
}

/// The shipped services, by id.
pub fn catalog() -> &'static BTreeMap<String, Service> {
    static CATALOG: OnceLock<BTreeMap<String, Service>> = OnceLock::new();
    CATALOG.get_or_init(|| {
        let data: Data =
            serde_json::from_str(include_str!("../data/services.json")).unwrap_or(Data {
                blocked_services: Vec::new(),
            });
        data.blocked_services
            .into_iter()
            .map(|e| {
                let text = e.rules.join("\n");
                let engine = Engine::new([(crate::check::SERVICES_LIST, text.as_str())]);
                let service = Service {
                    id: e.id.clone(),
                    name: e.name,
                    group: e.group,
                    icon_svg: e.icon_svg,
                    rules: e.rules,
                    engine,
                };
                (e.id, service)
            })
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use netronym_proto::Rtype;

    use super::*;

    #[test]
    fn shipped_services() {
        let c = catalog();
        assert!(c.len() > 100);
        let mut broken = Vec::new();
        for s in c.values() {
            let stats = &s.engine.stats().lists[&crate::check::SERVICES_LIST];
            if stats.invalid > 0 || stats.ignored > 0 || stats.rules != s.rules.len() {
                broken.push((s.id.clone(), stats.clone()));
            }
        }
        assert!(broken.is_empty(), "{broken:?}");
        let yt = &c["youtube"];
        assert_eq!(yt.name, "YouTube");
        assert!(
            yt.matching_rule(&Request::new("www.youtube.com", Rtype::A))
                .is_some()
        );
        assert!(
            yt.matching_rule(&Request::new("example.com", Rtype::A))
                .is_none()
        );
        let relay = c
            .values()
            .find(|s| s.rules.iter().any(|r| r.contains("mask.icloud.com")))
            .unwrap();
        assert!(
            relay
                .matching_rule(&Request::new("mask.icloud.com", Rtype::A))
                .is_some()
        );
        let qq = &c["qq"];
        assert!(
            qq.matching_rule(&Request::new("im.qq.com", Rtype::A))
                .is_some()
        );
        assert!(
            qq.matching_rule(&Request::new("wx.qq.com", Rtype::A))
                .is_none()
        );
    }
}
