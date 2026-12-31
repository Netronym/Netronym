//! Blocked services (AdGuard Home `internal/filtering/{blocked,servicelist}.go`).
//!
//! Derived from AdGuard Home `internal/filtering/blocked.go` and
//! `internal/filtering/servicelist.go` (GPL-3.0), translated to Rust and modified.
//!
//! A service is a named bundle of rules (`youtube`, `tiktok`, ...). The catalog comes from
//! Netronym/Catalog (a mirror of AdGuard's HostlistsRegistry plus Netronym's own services); a
//! copy is compiled in (`data/catalog/services.json`) and `netronym-server` refreshes it at run
//! time ([`install`]). Each service's rules form their own little engine, so a request is
//! checked only against the services its client blocks.

use std::collections::BTreeMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::ops::Deref;
use std::sync::{Arc, RwLock};

use crate::catalog::{Bundle, CatalogKind, ServiceEntry, built_in, clean_services};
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
    /// The icon, an SVG document (empty when the entry had none or an unsafe one).
    pub icon_svg: String,
    /// The rules as written.
    pub rules: Vec<String>,
    /// The catalog source the service comes from (`adguard`).
    pub source: String,
    /// No longer in the catalog's upstream.
    pub deprecated: bool,
    engine: Engine,
}

impl Service {
    /// Builds the service of a catalog entry.
    pub fn new(entry: ServiceEntry, source: &str) -> Service {
        let text = entry.rules.join("\n");
        let engine = Engine::new([(crate::check::SERVICES_LIST, text.as_str())]);
        Service {
            id: entry.id,
            name: entry.name,
            group: entry.group,
            icon_svg: entry.icon_svg,
            rules: entry.rules,
            source: source.to_owned(),
            deprecated: entry.deprecated,
            engine,
        }
    }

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

/// The services in use, by id.
#[derive(Debug, Default)]
pub struct ServiceCatalog {
    services: BTreeMap<String, Arc<Service>>,
    fingerprint: u64,
}

impl Deref for ServiceCatalog {
    type Target = BTreeMap<String, Arc<Service>>;

    fn deref(&self) -> &Self::Target {
        &self.services
    }
}

impl ServiceCatalog {
    /// A hash of every service's id and rules, to tell whether the blocking changed.
    pub fn fingerprint(&self) -> u64 {
        self.fingerprint
    }
}

/// Merges the services of `layers` (a later layer, and a later source, wins by id; the `bool`
/// is unused for services) and returns how many entries were skipped as invalid.
pub fn merge_services(layers: &[(&Bundle, bool)]) -> Result<(ServiceCatalog, usize), String> {
    let mut entries: BTreeMap<String, (ServiceEntry, &str)> = BTreeMap::new();
    let mut skipped = 0;
    for (bundle, _) in layers {
        for s in &bundle.index.sources {
            let Some(doc) = bundle.sources.get(&s.id) else {
                continue;
            };
            let (list, n) = clean_services(doc).map_err(|e| format!("source {}: {e}", s.id))?;
            skipped += n;
            for e in list {
                entries.insert(e.id.clone(), (e, s.id.as_str()));
            }
        }
    }
    let mut hasher = DefaultHasher::new();
    for (id, (e, _)) in &entries {
        id.hash(&mut hasher);
        e.rules.hash(&mut hasher);
    }
    let services = entries
        .into_iter()
        .map(|(id, (e, source))| (id, Arc::new(Service::new(e, source))))
        .collect();
    let catalog = ServiceCatalog {
        services,
        fingerprint: hasher.finish(),
    };
    Ok((catalog, skipped))
}

static CURRENT: RwLock<Option<Arc<ServiceCatalog>>> = RwLock::new(None);

/// The services in use: the built-in catalog until [`install`] replaces it.
pub fn catalog() -> Arc<ServiceCatalog> {
    if let Ok(guard) = CURRENT.read()
        && let Some(c) = guard.as_ref()
    {
        return Arc::clone(c);
    }
    let built = merge_services(&[(built_in(CatalogKind::Services), false)])
        .map(|(c, _)| Arc::new(c))
        .unwrap_or_default();
    let Ok(mut guard) = CURRENT.write() else {
        return built;
    };
    Arc::clone(guard.get_or_insert(built))
}

/// Makes `c` the catalog in use. Returns whether the blocking changed (some service's rules).
pub fn install(c: ServiceCatalog) -> bool {
    let before = catalog().fingerprint;
    let changed = before != c.fingerprint;
    if let Ok(mut guard) = CURRENT.write() {
        *guard = Some(Arc::new(c));
    }
    changed
}

#[cfg(test)]
mod tests {
    use netronym_proto::Rtype;

    use super::*;

    #[test]
    fn shipped_services() {
        let (c, skipped) = merge_services(&[(built_in(CatalogKind::Services), false)]).unwrap();
        assert_eq!(skipped, 0);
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

    fn bundle(source: &str, services: serde_json::Value) -> Bundle {
        let text = serde_json::json!({
            "format": 1,
            "kind": "services",
            "fetched_at": 1,
            "index_url": "x",
            "index": {"version": 1, "sources": [{"id": source, "name": "S", "url": "s.json"}]},
            "sources": {source: {"blocked_services": services, "groups": []}},
        });
        serde_json::from_value(text).unwrap()
    }

    #[test]
    fn later_layers_override_and_the_fingerprint_follows_the_rules() {
        let built = built_in(CatalogKind::Services);
        let (base, _) = merge_services(&[(built, false)]).unwrap();
        let svc = |rules: serde_json::Value| {
            bundle(
                "own",
                serde_json::json!([{"id": "youtube", "name": "My YouTube", "group": "video", "rules": rules}]),
            )
        };
        let a = svc(serde_json::json!(["||example.org^"]));
        let (over, _) = merge_services(&[(built, false), (&a, false)]).unwrap();
        assert_eq!(over.len(), base.len());
        let yt = &over["youtube"];
        assert_eq!(
            (yt.name.as_str(), yt.source.as_str()),
            ("My YouTube", "own")
        );
        assert_eq!(base["youtube"].source, "adguard");
        assert!(
            yt.matching_rule(&Request::new("example.org", Rtype::A))
                .is_some()
        );
        assert_ne!(over.fingerprint(), base.fingerprint());
        let b = svc(serde_json::json!(["||example.org^"]));
        let (same, _) = merge_services(&[(built, false), (&b, false)]).unwrap();
        assert_eq!(same.fingerprint(), over.fingerprint());
        let c = svc(serde_json::json!(["||example.org^", "||example.net^"]));
        let (more, _) = merge_services(&[(built, false), (&c, false)]).unwrap();
        assert_ne!(more.fingerprint(), over.fingerprint());
        let mut renamed = b.clone();
        renamed.sources.insert(
            "own".into(),
            serde_json::json!({"blocked_services": [{"id": "youtube", "name": "Renamed", "group": "video", "rules": ["||example.org^"]}], "groups": []}),
        );
        let (named, _) = merge_services(&[(built, false), (&renamed, false)]).unwrap();
        assert_eq!(named.fingerprint(), over.fingerprint());
    }
}
