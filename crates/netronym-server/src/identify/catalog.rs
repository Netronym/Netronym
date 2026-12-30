//! Device signatures: the shipped catalog (`data/devices.toml`) plus an optional local file
//! (`[runtime_clients] identify_signatures`) in the same shape, where a signature with a shipped
//! `id` replaces it and `enabled = false` removes it.
//!
//! Adapted from TelltaleDNS `crates/telltale/src/identify/catalog.rs` and `presets/devices.toml`
//! (Apache-2.0 OR MIT; used here under the MIT license, see NOTICE): the signature format and the
//! device catalog.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

use netronym_filter::clients::DeviceClass;
use serde::Deserialize;

static SHIPPED: &str = include_str!("../../data/devices.toml");
/// Most domains one signature may list (signatures are meant to be short).
const MAX_DOMAINS: usize = 16;
/// The largest local signatures file read.
const MAX_FILE: u64 = 1 << 20;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    device: Vec<SignatureIn>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignatureIn {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default = "other_class")]
    class: DeviceClass,
    #[serde(default)]
    vendors: Vec<String>,
    #[serde(default)]
    vendor_required: bool,
    #[serde(default)]
    hostname_patterns: Vec<String>,
    #[serde(default)]
    domains: Vec<DomainIn>,
    #[serde(default = "yes")]
    enabled: bool,
}

const fn yes() -> bool {
    true
}

const fn other_class() -> DeviceClass {
    DeviceClass::Other
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DomainIn {
    name: String,
    weight: f32,
}

/// One signature, normalized: lowercase matching keys, domains sorted by name.
#[derive(Debug, Clone, PartialEq)]
pub struct Signature {
    pub id: String,
    pub name: String,
    pub class: DeviceClass,
    pub vendors: Vec<String>,
    pub vendor_required: bool,
    pub hostname_patterns: Vec<String>,
    /// The same, as characters (matched without allocating).
    pub(super) hostname_globs: Vec<Vec<char>>,
    pub domains: Vec<(String, f32)>,
    pub total_weight: f32,
}

fn valid_id(id: &str) -> bool {
    let mut chars = id.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn normalize(s: SignatureIn, origin: &str) -> Result<Option<Signature>, String> {
    let id = s.id.trim().to_owned();
    if !valid_id(&id) {
        return Err(format!(
            "{origin}: signature id {id:?} must match [a-z0-9][a-z0-9-]*"
        ));
    }
    if !s.enabled {
        return Ok(None);
    }
    if s.name.trim().is_empty() {
        return Err(format!("{origin}: signature `{id}` has no `name`"));
    }
    if s.class == DeviceClass::Unknown {
        return Err(format!(
            "{origin}: signature `{id}` has class `unknown`, which is only valid as a client's kind"
        ));
    }
    if s.domains.len() > MAX_DOMAINS {
        return Err(format!(
            "{origin}: signature `{id}` lists more than {MAX_DOMAINS} domains"
        ));
    }
    let mut domains: Vec<(String, f32)> = Vec::with_capacity(s.domains.len());
    for d in s.domains {
        if !(d.weight.is_finite() && d.weight > 0.0) {
            return Err(format!(
                "{origin}: signature `{id}`: domain `{}` needs a positive weight",
                d.name
            ));
        }
        let name = d.name.trim().trim_end_matches('.').to_ascii_lowercase();
        if name.is_empty() || name.split('.').any(str::is_empty) {
            return Err(format!(
                "{origin}: signature `{id}`: `{}` is not a domain name",
                d.name
            ));
        }
        if !name.contains('.') {
            return Err(format!(
                "{origin}: signature `{id}`: domain `{name}` needs at least two labels"
            ));
        }
        if domains.iter().any(|(n, _)| *n == name) {
            return Err(format!(
                "{origin}: signature `{id}`: domain `{name}` is repeated"
            ));
        }
        domains.push((name, d.weight));
    }
    domains.sort_by(|a, b| a.0.cmp(&b.0));
    // Fixed order, so the sum is the same everywhere.
    let total_weight = domains.iter().map(|d| d.1).sum();
    let words = |v: Vec<String>, what: &str| -> Result<Vec<String>, String> {
        v.into_iter()
            .map(|x| {
                let x = x.trim().to_lowercase();
                if x.is_empty() {
                    Err(format!("{origin}: signature `{id}` has an empty {what}"))
                } else {
                    Ok(x)
                }
            })
            .collect()
    };
    let vendors = words(s.vendors, "vendor")?;
    let hostname_patterns = words(s.hostname_patterns, "hostname pattern")?;
    if vendors.is_empty() && hostname_patterns.is_empty() && domains.is_empty() {
        return Err(format!(
            "{origin}: signature `{id}` has no vendors, hostname patterns or domains"
        ));
    }
    let hostname_globs = hostname_patterns
        .iter()
        .map(|p| p.chars().collect())
        .collect();
    Ok(Some(Signature {
        id,
        name: s.name.trim().to_owned(),
        class: s.class,
        vendors,
        vendor_required: s.vendor_required,
        hostname_patterns,
        hostname_globs,
        domains,
        total_weight,
    }))
}

/// Parses a signatures file: `(id, Some(signature))`, or `(id, None)` for a removal.
pub(super) fn parse(text: &str, origin: &str) -> Result<Vec<(String, Option<Signature>)>, String> {
    let f: File = toml::from_str(text).map_err(|e| format!("{origin}: {e}"))?;
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(f.device.len());
    for s in f.device {
        let id = s.id.trim().to_owned();
        if !seen.insert(id.clone()) {
            return Err(format!("{origin}: signature `{id}` appears twice"));
        }
        out.push((id, normalize(s, origin)?));
    }
    Ok(out)
}

/// The signatures in effect, and the set of their domains.
#[derive(Debug, Clone, Default)]
pub struct Catalog {
    /// Sorted by `id`.
    sigs: Vec<Signature>,
    domains: HashSet<String>,
}

impl Catalog {
    /// The shipped catalog with `local` (a signatures file) merged in.
    pub fn load(local: Option<&Path>) -> Result<Catalog, String> {
        let Some(path) = local else {
            return Ok(Catalog::shipped().clone());
        };
        let origin = path.display().to_string();
        let len = std::fs::metadata(path)
            .map_err(|e| format!("{origin}: {e}"))?
            .len();
        if len > MAX_FILE {
            return Err(format!("{origin}: larger than {MAX_FILE} bytes"));
        }
        let text = std::fs::read_to_string(path).map_err(|e| format!("{origin}: {e}"))?;
        Catalog::with_local_text(&text, &origin)
    }

    /// The shipped catalog with the signatures in `text` (from `origin`) merged in.
    pub fn with_local_text(text: &str, origin: &str) -> Result<Catalog, String> {
        let mut by_id: BTreeMap<String, Signature> = Catalog::shipped()
            .sigs
            .iter()
            .map(|s| (s.id.clone(), s.clone()))
            .collect();
        for (id, s) in parse(text, origin)? {
            match s {
                Some(s) => {
                    by_id.insert(id, s);
                }
                None => {
                    by_id.remove(&id);
                }
            }
        }
        Ok(Catalog::from_sigs(by_id.into_values().collect()))
    }

    fn from_sigs(sigs: Vec<Signature>) -> Catalog {
        let domains = sigs
            .iter()
            .flat_map(|s| s.domains.iter().map(|d| d.0.clone()))
            .collect();
        Catalog { sigs, domains }
    }

    /// The shipped catalog (empty only if the embedded file were broken: a test keeps that from
    /// shipping).
    pub fn shipped() -> &'static Catalog {
        static S: OnceLock<Catalog> = OnceLock::new();
        S.get_or_init(|| {
            let sigs = parse(SHIPPED, "data/devices.toml")
                .map(|v| {
                    let mut v: Vec<Signature> = v.into_iter().filter_map(|(_, s)| s).collect();
                    v.sort_by(|a, b| a.id.cmp(&b.id));
                    v
                })
                .unwrap_or_default();
            Catalog::from_sigs(sigs)
        })
    }

    /// The shipped file's text parses.
    pub fn check_shipped() -> Result<usize, String> {
        parse(SHIPPED, "data/devices.toml").map(|v| v.len())
    }

    pub fn signatures(&self) -> &[Signature] {
        &self.sigs
    }

    /// Every catalog domain `qname` is, or is under (`a.b.roku.com` → `roku.com`): each suffix of
    /// at least two labels that is a catalog domain, the longest first. Signatures may list
    /// nested domains (`apple.com` and `push.apple.com`); a query counts for each of them.
    pub fn domains_of(&self, qname: &str) -> Vec<&str> {
        let name = qname.trim_end_matches('.').to_ascii_lowercase();
        let mut out = Vec::new();
        let mut rest = name.as_str();
        loop {
            if let Some(d) = self.domains.get(rest) {
                out.push(d.as_str());
            }
            match rest.split_once('.') {
                Some((_, tail)) => rest = tail,
                None => return out,
            }
        }
    }
}
