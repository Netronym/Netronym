//! Blocked services (AdGuard Home `internal/filtering/{blocked,servicelist}.go`).
//!
//! Derived from AdGuard Home `internal/filtering/blocked.go` and
//! `internal/filtering/servicelist.go` (GPL-3.0), translated to Rust and modified.
//!
//! Adapted from TelltaleDNS `crates/telltale-config/src/services.rs` (Apache-2.0 OR MIT, used
//! under MIT, see NOTICE): blocked services of your own, adding to or replacing a built-in service
//! by id, the rule form allowed and the limits.
//!
//! A service is a named bundle of rules (`youtube`, `tiktok`, ...). The catalog comes from
//! Netronym/Catalog (a mirror of AdGuard's HostlistsRegistry plus Netronym's own services); a
//! copy is compiled in (`data/catalog/services.json`) and `netronym-server` refreshes it at run
//! time ([`install`]). Each service's rules form their own little engine, so a request is
//! checked only against the services its client blocks.

use std::collections::{BTreeMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::ops::Deref;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

use crate::catalog::{Bundle, CatalogKind, ServiceEntry, built_in, clean_services, valid_ident};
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
    /// Set when `[[filtering.service]]` defines or changes the service.
    pub custom: Option<CustomKind>,
    engine: Engine,
}

/// What a `[[filtering.service]]` does to its id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustomKind {
    /// A service of your own (the id is not in the catalog).
    Own,
    /// Domains added to the catalog's service.
    Extends,
    /// The catalog's domains replaced (`replace = true`).
    Replaces,
}

impl CustomKind {
    pub fn as_str(self) -> &'static str {
        match self {
            CustomKind::Own => "own",
            CustomKind::Extends => "extends",
            CustomKind::Replaces => "replaces",
        }
    }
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
            custom: None,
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

/// The most `[[filtering.service]]` definitions a configuration may hold.
pub const MAX_DEFINITIONS: usize = 256;
/// The most rules one definition may hold.
pub const MAX_RULES: usize = 1_000;
/// The most rules over all definitions.
pub const MAX_RULES_TOTAL: usize = 10_000;
/// Characters of a service's display name.
pub const MAX_NAME: usize = 64;
/// The group of a service of your own that names none.
pub const DEFAULT_GROUP: &str = "other";

/// A blocked service of your own (`[[filtering.service]]`): a new id, extra domains for a catalog
/// service, or (`replace`) its replacement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct CustomService {
    /// Lowercase letters, digits and `_` (1 to 64). The id of a catalog service adds to it, or
    /// with `replace` replaces it.
    pub id: String,
    /// The display name (up to 64 characters); by default the catalog's, else the id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The group (`video`, `social_network`, ...); by default the catalog's, else `other`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// The domains to block, with everything under them: `example.com` or `||example.com^`.
    pub rules: Vec<String>,
    /// For a catalog id: block only these domains instead of adding to the catalog's.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub replace: bool,
}

/// The rule `||domain^` that a custom service's rule stands for: `example.com` or
/// `||example.com^`, at least two ASCII labels. Exceptions, `$` options, wildcards, regular
/// expressions, hosts lines and addresses are refused, so that a definition can only block the
/// names it spells out.
///
/// # Errors
/// What is wrong with the rule.
pub fn custom_rule(rule: &str) -> Result<String, &'static str> {
    const FORM: &str = "write a domain (`example.com` or `||example.com^`); exceptions, `$` \
                        options, wildcards, regular expressions and hosts lines belong in a \
                        filter list";
    let rule = rule.trim();
    let d = match rule.strip_prefix("||") {
        Some(rest) => rest.strip_suffix('^').ok_or(FORM)?,
        None => rule,
    };
    let d = d.strip_suffix('.').unwrap_or(d);
    if !d.is_ascii() {
        return Err("write an internationalized name in its `xn--` (punycode) form");
    }
    if d.is_empty()
        || !d
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
    {
        return Err(FORM);
    }
    if d.len() > 253 {
        return Err("a domain has at most 253 characters");
    }
    let mut labels = 0;
    let mut numeric = true;
    for label in d.split('.') {
        labels += 1;
        if label.is_empty() || label.len() > 63 {
            return Err("each part between the dots has 1 to 63 characters");
        }
        numeric &= label.bytes().all(|c| c.is_ascii_digit());
    }
    if labels < 2 {
        return Err("a domain needs a dot: a whole top-level domain can't be blocked here");
    }
    if numeric && labels == 4 {
        return Err("an IP address is not a domain");
    }
    Ok(format!("||{}^", d.to_ascii_lowercase()))
}

impl CustomService {
    /// The definition's rules as `||domain^`, each once, in order.
    ///
    /// # Errors
    /// The first rule that is not a domain.
    pub fn block_rules(&self) -> Result<Vec<String>, String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for r in &self.rules {
            let rule = custom_rule(r).map_err(|e| format!("rule {r:?}: {e}"))?;
            if seen.insert(rule.clone()) {
                out.push(rule);
            }
        }
        Ok(out)
    }

    /// Checks the definition alone (id, name, group, rules).
    ///
    /// # Errors
    /// What is wrong, naming the service.
    pub fn validate(&self) -> Result<(), String> {
        let fail = |why: String| Err(format!("service {:?}: {why}", self.id));
        if !valid_ident(&self.id) {
            return fail("the id is 1 to 64 lowercase letters, digits and `_`".into());
        }
        if let Some(n) = &self.name
            && (n.trim().is_empty()
                || n.chars().count() > MAX_NAME
                || n.chars().any(char::is_control))
        {
            return fail(format!(
                "the name is 1 to {MAX_NAME} characters without control characters"
            ));
        }
        if let Some(g) = &self.group
            && !valid_ident(g)
        {
            return fail("the group is 1 to 64 lowercase letters, digits and `_`".into());
        }
        if self.rules.is_empty() {
            return fail("it needs at least one rule".into());
        }
        if self.rules.len() > MAX_RULES {
            return fail(format!("it has more than {MAX_RULES} rules"));
        }
        self.block_rules().map(|_| ()).or_else(fail)
    }
}

/// Checks every definition and the limits over all of them.
///
/// # Errors
/// What is wrong.
pub fn validate_custom(custom: &[CustomService]) -> Result<(), String> {
    if custom.len() > MAX_DEFINITIONS {
        return Err(format!(
            "at most {MAX_DEFINITIONS} services of your own are allowed"
        ));
    }
    let mut ids = HashSet::new();
    for c in custom {
        c.validate()?;
        if !ids.insert(c.id.as_str()) {
            return Err(format!("service {:?} is defined twice", c.id));
        }
    }
    let total: usize = custom.iter().map(|c| c.rules.len()).sum();
    if total > MAX_RULES_TOTAL {
        return Err(format!(
            "the services of your own have {total} rules, at most {MAX_RULES_TOTAL} are allowed"
        ));
    }
    Ok(())
}

/// `base` with the services of your own: a new id is a service of its own, a catalog id gets the
/// extra domains (or, with `replace`, only yours). Builds new services; `base` is not changed.
///
/// # Errors
/// A definition that is not valid (see [`validate_custom`]).
pub fn with_custom(
    base: &ServiceCatalog,
    custom: &[CustomService],
) -> Result<ServiceCatalog, String> {
    validate_custom(custom)?;
    if custom.is_empty() {
        return Ok(ServiceCatalog {
            services: base.services.clone(),
            fingerprint: base.fingerprint,
        });
    }
    let mut services = base.services.clone();
    let mut hasher = DefaultHasher::new();
    base.fingerprint.hash(&mut hasher);
    for c in custom {
        let own = c.block_rules()?;
        let old = base.services.get(&c.id);
        let (kind, rules) = match old {
            None => (CustomKind::Own, own),
            Some(_) if c.replace => (CustomKind::Replaces, own),
            Some(b) => {
                let mut rules = b.rules.clone();
                let have: HashSet<String> = rules.iter().cloned().collect();
                rules.extend(own.into_iter().filter(|r| !have.contains(r)));
                (CustomKind::Extends, rules)
            }
        };
        c.id.hash(&mut hasher);
        rules.hash(&mut hasher);
        let entry = ServiceEntry {
            id: c.id.clone(),
            name: c
                .name
                .clone()
                .map(|n| n.trim().to_owned())
                .or_else(|| old.map(|b| b.name.clone()))
                .unwrap_or_else(|| c.id.clone()),
            group: c
                .group
                .clone()
                .or_else(|| old.map(|b| b.group.clone()))
                .unwrap_or_else(|| DEFAULT_GROUP.to_owned()),
            icon_svg: old.map(|b| b.icon_svg.clone()).unwrap_or_default(),
            rules,
            deprecated: old.is_some_and(|b| b.deprecated),
        };
        let source = old.map_or("custom", |b| b.source.as_str());
        let mut service = Service::new(entry, source);
        service.custom = Some(kind);
        services.insert(c.id.clone(), Arc::new(service));
    }
    Ok(ServiceCatalog {
        services,
        fingerprint: hasher.finish(),
    })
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

    fn own(id: &str, rules: &[&str], replace: bool) -> CustomService {
        CustomService {
            id: id.into(),
            name: None,
            group: None,
            rules: rules.iter().map(|r| (*r).to_owned()).collect(),
            replace,
        }
    }

    fn base() -> ServiceCatalog {
        merge_services(&[(built_in(CatalogKind::Services), false)])
            .unwrap()
            .0
    }

    fn blocks(c: &ServiceCatalog, id: &str, name: &str) -> bool {
        c[id].matching_rule(&Request::new(name, Rtype::A)).is_some()
    }

    #[test]
    fn a_service_of_your_own_blocks_its_domain_and_subdomains() {
        let base = base();
        let mut mine = own("my_site", &["Example.ORG", "||a.example.net^"], false);
        mine.name = Some("My site".into());
        mine.group = Some("social_network".into());
        let c = with_custom(&base, &[mine]).unwrap();
        assert!(blocks(&c, "my_site", "example.org"));
        assert!(blocks(&c, "my_site", "www.example.org"));
        assert!(blocks(&c, "my_site", "x.a.example.net"));
        assert!(!blocks(&c, "my_site", "example.net"));
        let s = &c["my_site"];
        assert_eq!(s.custom, Some(CustomKind::Own));
        assert_eq!(
            (s.name.as_str(), s.group.as_str(), s.source.as_str()),
            ("My site", "social_network", "custom")
        );
        assert_eq!(s.rules, ["||example.org^", "||a.example.net^"]);
        assert_eq!(c.len(), base.len() + 1);
        assert!(base.get("my_site").is_none(), "the base is untouched");
        let plain = with_custom(&base, &[own("x", &["x.test"], false)]).unwrap();
        assert_eq!(
            (plain["x"].name.as_str(), plain["x"].group.as_str()),
            ("x", "other")
        );
    }

    #[test]
    fn extending_keeps_the_catalog_domains_and_replacing_drops_them() {
        let base = base();
        let rules = ["extra.example"];
        let ext = with_custom(&base, &[own("youtube", &rules, false)]).unwrap();
        assert!(blocks(&ext, "youtube", "www.youtube.com"));
        assert!(blocks(&ext, "youtube", "extra.example"));
        assert_eq!(ext["youtube"].custom, Some(CustomKind::Extends));
        assert_eq!(ext["youtube"].name, "YouTube");
        assert_eq!(ext["youtube"].source, "adguard");
        assert_eq!(ext["youtube"].icon_svg, base["youtube"].icon_svg);
        let rep = with_custom(&base, &[own("youtube", &rules, true)]).unwrap();
        assert!(!blocks(&rep, "youtube", "www.youtube.com"));
        assert!(blocks(&rep, "youtube", "extra.example"));
        assert_eq!(rep["youtube"].custom, Some(CustomKind::Replaces));
        assert_eq!(base["youtube"].custom, None);
        assert!(blocks(&base, "youtube", "www.youtube.com"));
    }

    #[test]
    fn the_fingerprint_follows_the_definitions() {
        let base = base();
        let a = with_custom(&base, &[own("mine", &["a.test"], false)]).unwrap();
        let again = with_custom(&base, &[own("mine", &["a.test"], false)]).unwrap();
        let more = with_custom(&base, &[own("mine", &["a.test", "b.test"], false)]).unwrap();
        assert_eq!(a.fingerprint(), again.fingerprint());
        assert_ne!(a.fingerprint(), more.fingerprint());
        assert_ne!(a.fingerprint(), base.fingerprint());
        assert_eq!(
            with_custom(&base, &[]).unwrap().fingerprint(),
            base.fingerprint()
        );
    }

    #[test]
    fn rules_that_are_not_plain_domains_are_refused() {
        for bad in [
            "@@x.com",
            "x.com$important",
            "*.x.com",
            "1.2.3.4",
            "com",
            "0.0.0.0 x.com",
            "/x\\.com/",
            "||x.com",
            "||x.com^$all",
            "bücher.de",
            "",
        ] {
            let e = with_custom(&base(), &[own("mine", &[bad], false)]).unwrap_err();
            assert!(e.contains("mine"), "{bad:?}: {e}");
        }
        assert_eq!(custom_rule(" X.com. ").as_deref(), Ok("||x.com^"));
        assert_eq!(
            custom_rule("xn--bcher-kva.de").as_deref(),
            Ok("||xn--bcher-kva.de^")
        );
    }

    #[test]
    fn ids_duplicates_and_limits_are_checked() {
        let base = base();
        for bad in ["YouTube", "", "a-b", "x y"] {
            assert!(
                with_custom(&base, &[own(bad, &["x.test"], false)]).is_err(),
                "{bad:?}"
            );
        }
        let twice = [own("a", &["x.test"], false), own("a", &["y.test"], false)];
        assert!(with_custom(&base, &twice).unwrap_err().contains("twice"));
        assert!(with_custom(&base, &[own("a", &[], false)]).is_err());
        let mut named = own("a", &["x.test"], false);
        named.name = Some("n".repeat(MAX_NAME + 1));
        assert!(with_custom(&base, &[named]).is_err());
        let mut grouped = own("a", &["x.test"], false);
        grouped.group = Some("Bad Group".into());
        assert!(with_custom(&base, &[grouped]).is_err());
        let many: Vec<String> = (0..=MAX_RULES).map(|i| format!("d{i}.test")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(with_custom(&base, &[own("a", &many, false)]).is_err());
        let defs: Vec<CustomService> = (0..=MAX_DEFINITIONS)
            .map(|i| own(&format!("s{i}"), &["x.test"], false))
            .collect();
        assert!(with_custom(&base, &defs).is_err());
        let per = MAX_RULES;
        let big: Vec<CustomService> = (0..=MAX_RULES_TOTAL / per)
            .map(|i| {
                let rules: Vec<String> = (0..per).map(|j| format!("d{j}.s{i}.test")).collect();
                CustomService {
                    rules,
                    ..own(&format!("s{i}"), &["x.test"], false)
                }
            })
            .collect();
        assert!(with_custom(&base, &big).unwrap_err().contains("at most"));
    }
}
