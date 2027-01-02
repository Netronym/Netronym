//! The list and service catalogs: parsing, validation and merging.
//!
//! A catalog is an index (which sources there are) plus the source documents, in AdGuard's
//! HostlistsRegistry formats (`filters.json`, `services.json`); see
//! <https://github.com/Netronym/Catalog>. Netronym keeps an index with its documents in one
//! [`Bundle`]: compiled in ([`built_in`]) and downloaded by `netronym-server`. Everything read
//! from outside is validated here; an invalid entry is skipped and counted, never fatal.
//!
//! No I/O happens in this module.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The most bytes an index may have.
pub const MAX_INDEX_BYTES: usize = 64 << 10;
/// The most bytes a source document may have.
pub const MAX_SOURCE_BYTES: usize = 4 << 20;
/// The most sources an index may name.
pub const MAX_SOURCES: usize = 16;
/// The most mirror families an index may have.
pub const MAX_MIRROR_FAMILIES: usize = 16;
/// The most prefixes of one mirror family.
pub const MAX_MIRROR_PREFIXES: usize = 32;
/// The most entries of one source.
pub const MAX_ENTRIES: usize = 10_000;
/// The most rules of one service.
pub const MAX_RULES_PER_SERVICE: usize = 5_000;
/// The largest icon.
pub const MAX_ICON_BYTES: usize = 32 << 10;

const MAX_URL: usize = 2048;

/// Which catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogKind {
    /// Block lists.
    Lists,
    /// Blockable services.
    Services,
}

impl CatalogKind {
    /// The name used in file names and messages.
    pub fn name(self) -> &'static str {
        match self {
            CatalogKind::Lists => "lists",
            CatalogKind::Services => "services",
        }
    }
}

/// The index of a catalog (`lists.json`, `services.json` of the Catalog repository).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Index {
    /// Always 1.
    pub version: u32,
    /// The sources; later ones override earlier ones.
    pub sources: Vec<IndexSource>,
    /// Addresses that publish the same lists; see [`MirrorFamily`]. An invalid family is
    /// dropped when the index is read.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "lenient_families"
    )]
    pub mirrors: Vec<MirrorFamily>,
}

/// The addresses one author publishes the same lists at: a list whose download address starts
/// with one prefix can also be fetched from the others (the same path after the prefix).
/// Adapted from TelltaleDNS's `primary` and `mirrors` split: a list on a primary spelling falls
/// back to the mirrors only; a list on a mirror also falls back to the first primary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MirrorFamily {
    /// `^[a-z0-9][a-z0-9_-]{0,31}$`, unique in the index.
    pub name: String,
    /// The author's own address and its other spellings; the first is the one fetched as a
    /// fallback.
    pub primary: Vec<String>,
    /// The author's mirrors, in the order they are tried.
    pub mirrors: Vec<String>,
}

impl MirrorFamily {
    /// Every prefix of the family: the primary ones, then the mirrors.
    pub fn prefixes(&self) -> impl Iterator<Item = &String> {
        self.primary.iter().chain(&self.mirrors)
    }
}

/// Whether `p` can be the prefix of a mirror family: an `https://` address with a host and a
/// path that ends in `/`, no credentials, query or fragment.
pub fn valid_mirror_prefix(p: &str) -> bool {
    let Some(rest) = p.strip_prefix("https://") else {
        return false;
    };
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    p.len() <= MAX_URL
        && p.ends_with('/')
        && !authority.is_empty()
        && !authority.contains('@')
        && !p.contains(['?', '#'])
        && !p.chars().any(|c| c.is_whitespace() || c.is_control())
        && !path.trim_end_matches('/').contains("//")
}

/// Reads the `mirrors` of an index, keeping the valid families: at most
/// [`MAX_MIRROR_FAMILIES`], each with a valid unique name, at least one primary prefix and one
/// mirror, at most [`MAX_MIRROR_PREFIXES`] valid prefixes in all, none of them repeated or in an
/// earlier family. Anything else is dropped, not fatal.
fn lenient_families<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<MirrorFamily>, D::Error> {
    let Value::Array(items) = Value::deserialize(d)? else {
        return Ok(Vec::new());
    };
    let mut out: Vec<MirrorFamily> = Vec::new();
    let mut used: BTreeSet<String> = BTreeSet::new();
    for item in items {
        let Ok(fam) = serde_json::from_value::<MirrorFamily>(item) else {
            continue;
        };
        let fresh: BTreeSet<&String> = fam.prefixes().collect();
        let total = fam.primary.len() + fam.mirrors.len();
        if out.len() >= MAX_MIRROR_FAMILIES
            || !valid_source_id(&fam.name)
            || out.iter().any(|o| o.name == fam.name)
            || fam.primary.is_empty()
            || fam.mirrors.is_empty()
            || total > MAX_MIRROR_PREFIXES
            || fresh.len() != total
            || !fam.prefixes().all(|p| valid_mirror_prefix(p))
            || fam.prefixes().any(|p| used.contains(p))
        {
            continue;
        }
        used.extend(fam.prefixes().cloned());
        out.push(fam);
    }
    Ok(out)
}

/// One source of an index.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IndexSource {
    /// `^[a-z0-9][a-z0-9_-]{0,31}$`, unique in the index.
    pub id: String,
    /// The display name.
    pub name: String,
    /// The source document, relative to the index or absolute.
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
}

impl Index {
    /// Parses and validates an index.
    pub fn parse(bytes: &[u8]) -> Result<Index, String> {
        if bytes.len() > MAX_INDEX_BYTES {
            return Err(format!("the index is larger than {MAX_INDEX_BYTES} bytes"));
        }
        let index: Index =
            serde_json::from_slice(bytes).map_err(|e| format!("the index is invalid: {e}"))?;
        index.validate()?;
        Ok(index)
    }

    fn validate(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!("unsupported index version {}", self.version));
        }
        if self.sources.is_empty() || self.sources.len() > MAX_SOURCES {
            return Err(format!("an index needs 1 to {MAX_SOURCES} sources"));
        }
        let mut seen = BTreeSet::new();
        for s in &self.sources {
            if !valid_source_id(&s.id) {
                return Err(format!("bad source id {:?}", s.id));
            }
            if !seen.insert(s.id.as_str()) {
                return Err(format!("duplicate source id {:?}", s.id));
            }
            if s.name.trim().is_empty() || s.url.trim().is_empty() {
                return Err(format!("source {:?} needs a name and a url", s.id));
            }
        }
        Ok(())
    }
}

fn valid_source_id(id: &str) -> bool {
    let mut chars = id.chars();
    id.len() <= 32
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

/// An index with its source documents, as stored and compiled in.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Bundle {
    /// Always 1.
    pub format: u32,
    pub kind: CatalogKind,
    /// Unix time the bundle was built or downloaded.
    pub fetched_at: u64,
    /// The index it was built from.
    pub index_url: String,
    /// The Catalog commit, when known.
    #[serde(default)]
    pub commit: Option<String>,
    pub index: Index,
    /// The documents, verbatim, by source id.
    pub sources: BTreeMap<String, Value>,
}

impl Bundle {
    /// Parses a stored bundle of `kind` and checks that it is usable. `local` names the
    /// sources whose lists may be local paths (see [`Bundle::validate_with`]).
    pub fn parse(
        bytes: &[u8],
        kind: CatalogKind,
        local: impl Fn(&Bundle) -> BTreeSet<String>,
    ) -> Result<Bundle, String> {
        let bundle: Bundle =
            serde_json::from_slice(bytes).map_err(|e| format!("the bundle is invalid: {e}"))?;
        if bundle.kind != kind {
            return Err(format!("the bundle is for {:?}, not {kind:?}", bundle.kind));
        }
        bundle.validate_with(&local(&bundle))?;
        Ok(bundle)
    }

    /// Checks the format, the index, that the documents match it and that there is at least
    /// one entry, with no local paths in lists. Returns the number of valid entries.
    pub fn validate(&self) -> Result<usize, String> {
        self.validate_with(&BTreeSet::new())
    }

    /// Like [`Bundle::validate`]; the lists of the sources in `local` (ids) may be local paths.
    pub fn validate_with(&self, local: &BTreeSet<String>) -> Result<usize, String> {
        if self.format != 1 {
            return Err(format!("unsupported bundle format {}", self.format));
        }
        self.index.validate()?;
        let ids: BTreeSet<&str> = self.index.sources.iter().map(|s| s.id.as_str()).collect();
        let keys: BTreeSet<&str> = self.sources.keys().map(String::as_str).collect();
        if ids != keys {
            return Err("the documents do not match the index".into());
        }
        let mut entries = 0;
        for s in &self.index.sources {
            entries += validate_source(self.kind, &self.sources[&s.id], local.contains(&s.id))
                .map_err(|e| format!("source {}: {e}", s.id))?
                .0;
        }
        if entries == 0 {
            return Err("the catalog has no entries".into());
        }
        Ok(entries)
    }
}

/// Validates one source document; returns the valid entries and the skipped ones.
/// `allow_paths`: list entries may be local paths (a local catalog).
pub fn validate_source(
    kind: CatalogKind,
    doc: &Value,
    allow_paths: bool,
) -> Result<(usize, usize), String> {
    match kind {
        CatalogKind::Lists => {
            let (lists, skipped) = clean_filters("x", doc, allow_paths)?;
            Ok((lists.len(), skipped))
        }
        CatalogKind::Services => {
            let (services, skipped) = clean_services(doc)?;
            Ok((services.len(), skipped))
        }
    }
}

/// A block list of the catalog.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CatalogList {
    /// `<source id>:<filterKey>`.
    pub key: String,
    /// The source id.
    pub source: String,
    pub name: String,
    pub description: String,
    /// The group's name (`General`), empty when none.
    pub group: String,
    #[serde(skip)]
    pub group_order: i64,
    #[serde(skip)]
    pub display: i64,
    /// Tags without the language ones (`purpose:general`, `problematic`).
    pub tags: Vec<String>,
    /// Language codes (`de`), sorted.
    pub languages: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    /// Where the list is downloaded from.
    pub url: String,
    /// The list's own location, when it differs from `url` (a mirror).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    /// No longer in the registry.
    pub deprecated: bool,
    /// When the registry last changed the list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated: Option<String>,
}

/// The lists of a catalog.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ListCatalog {
    pub lists: Vec<CatalogList>,
    /// Entries that were invalid.
    pub skipped: usize,
    /// The mirror families of the indexes (a later layer's family replaces one of the same
    /// name; a prefix that an earlier family has is not used twice).
    pub mirrors: Vec<MirrorFamily>,
}

/// A blockable service of the catalog.
#[derive(Debug, Clone, PartialEq)]
pub struct ServiceEntry {
    pub id: String,
    pub name: String,
    pub group: String,
    /// An SVG document that passed [`safe_svg`], or empty.
    pub icon_svg: String,
    pub rules: Vec<String>,
    pub deprecated: bool,
}

fn string(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).map(str::to_owned)
}

fn truncate(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

fn http_url(s: &str) -> bool {
    (s.starts_with("https://") || s.starts_with("http://"))
        && s.len() <= MAX_URL
        && !s.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn path_url(s: &str) -> bool {
    (s.starts_with('/') || s.starts_with("file://"))
        && s.len() <= MAX_URL
        && !s.chars().any(char::is_control)
}

fn valid_filter_key(k: &str) -> bool {
    // Upstream keys include capitals and "+" (`hagezi_pro++`, `CHN_anti_ad`).
    (1..=64).contains(&k.len())
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '+' | '-'))
}

pub(crate) fn valid_ident(k: &str) -> bool {
    (1..=64).contains(&k.len())
        && k.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn array<'a>(doc: &'a Value, key: &str, required: bool) -> Result<&'a [Value], String> {
    match doc.get(key) {
        Some(Value::Array(a)) if a.len() <= MAX_ENTRIES => Ok(a),
        Some(Value::Array(_)) => Err(format!("`{key}` has more than {MAX_ENTRIES} entries")),
        None if !required => Ok(&[]),
        _ => Err(format!("`{key}` is missing or not an array")),
    }
}

/// The lists of one `filters.json` document (`source` is the source id).
fn clean_filters(
    source: &str,
    doc: &Value,
    allow_paths: bool,
) -> Result<(Vec<CatalogList>, usize), String> {
    if !doc.is_object() {
        return Err("the document is not an object".into());
    }
    let filters = array(doc, "filters", true)?;
    let mut groups: BTreeMap<i64, (String, i64)> = BTreeMap::new();
    for g in array(doc, "groups", false)? {
        if let (Some(id), Some(name)) = (
            g.get("groupId").and_then(Value::as_i64),
            string(g, "groupName"),
        ) {
            let order = g
                .get("displayNumber")
                .and_then(Value::as_i64)
                .unwrap_or(i64::MAX);
            groups.insert(id, (name, order));
        }
    }
    let mut tag_names: BTreeMap<i64, String> = BTreeMap::new();
    for t in array(doc, "tags", false)? {
        if let (Some(id), Some(k)) = (t.get("tagId").and_then(Value::as_i64), string(t, "keyword"))
        {
            tag_names.insert(id, k);
        }
    }
    let mut out = Vec::new();
    let mut skipped = 0;
    for f in filters {
        match clean_filter(source, f, &groups, &tag_names, allow_paths) {
            Some(l) => out.push(l),
            None => skipped += 1,
        }
    }
    Ok((out, skipped))
}

fn clean_filter(
    source: &str,
    f: &Value,
    groups: &BTreeMap<i64, (String, i64)>,
    tag_names: &BTreeMap<i64, String>,
    allow_paths: bool,
) -> Option<CatalogList> {
    let key = string(f, "filterKey").filter(|k| valid_filter_key(k))?;
    let name = string(f, "name")?.trim().to_owned();
    if name.is_empty() || name.chars().count() > 200 {
        return None;
    }
    let url = string(f, "downloadUrl")?;
    if !(http_url(&url) || (allow_paths && path_url(&url))) {
        return None;
    }
    let link = |k: &str| string(f, k).filter(|u| http_url(u));
    let (group, group_order) = f
        .get("groupId")
        .and_then(Value::as_i64)
        .and_then(|id| groups.get(&id).cloned())
        .unwrap_or((String::new(), i64::MAX));
    let mut tags = Vec::new();
    let mut languages = BTreeSet::new();
    if let Some(Value::Array(ids)) = f.get("tags") {
        for k in ids
            .iter()
            .filter_map(Value::as_i64)
            .filter_map(|id| tag_names.get(&id))
        {
            match k.strip_prefix("lang:") {
                Some(code) => {
                    languages.insert(code.to_ascii_lowercase());
                }
                None => tags.push(k.clone()),
            }
        }
    }
    if let Some(Value::Array(own)) = f.get("languages") {
        languages.extend(
            own.iter()
                .filter_map(Value::as_str)
                .filter(|l| !l.is_empty() && l.len() <= 8)
                .map(str::to_ascii_lowercase),
        );
    }
    tags.sort();
    tags.dedup();
    Some(CatalogList {
        key: format!("{source}:{key}"),
        source: source.to_owned(),
        name,
        description: truncate(string(f, "description").as_deref().unwrap_or(""), 2000),
        group,
        group_order,
        display: f
            .get("displayNumber")
            .and_then(Value::as_i64)
            .unwrap_or(i64::MAX),
        tags,
        languages: languages.into_iter().take(16).collect(),
        homepage: link("homepage"),
        url,
        source_url: link("subscriptionUrl"),
        deprecated: f
            .get("deprecated")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        updated: string(f, "timeUpdated").map(|t| truncate(&t, 40)),
    })
}

/// Merges the lists of `layers` (the last wins per key), each layer's sources in index order.
/// The set holds the ids of the layer's sources whose lists may be local paths.
pub fn merge_lists(layers: &[(&Bundle, &BTreeSet<String>)]) -> Result<ListCatalog, String> {
    let mut by_key: BTreeMap<String, CatalogList> = BTreeMap::new();
    let mut skipped = 0;
    let mut families: BTreeMap<String, MirrorFamily> = BTreeMap::new();
    for (bundle, local) in layers {
        families.extend(
            bundle
                .index
                .mirrors
                .iter()
                .map(|f| (f.name.clone(), f.clone())),
        );
        for s in &bundle.index.sources {
            let Some(doc) = bundle.sources.get(&s.id) else {
                continue;
            };
            let (lists, n) = clean_filters(&s.id, doc, local.contains(&s.id))
                .map_err(|e| format!("source {}: {e}", s.id))?;
            skipped += n;
            by_key.extend(lists.into_iter().map(|l| (l.key.clone(), l)));
        }
    }
    let mut lists: Vec<CatalogList> = by_key.into_values().collect();
    lists.sort_by(|a, b| {
        (
            a.deprecated,
            a.group_order,
            &a.group,
            a.display,
            &a.name,
            &a.key,
        )
            .cmp(&(
                b.deprecated,
                b.group_order,
                &b.group,
                b.display,
                &b.name,
                &b.key,
            ))
    });
    let mut used: BTreeSet<&str> = BTreeSet::new();
    let mut mirrors = Vec::new();
    for f in families.values() {
        if f.prefixes().all(|p| !used.contains(p.as_str())) {
            used.extend(f.prefixes().map(String::as_str));
            mirrors.push(f.clone());
        }
    }
    Ok(ListCatalog {
        lists,
        skipped,
        mirrors,
    })
}

/// The services of one `services.json` document.
pub fn clean_services(doc: &Value) -> Result<(Vec<ServiceEntry>, usize), String> {
    if !doc.is_object() {
        return Err("the document is not an object".into());
    }
    let mut out = Vec::new();
    let mut skipped = 0;
    for s in array(doc, "blocked_services", true)? {
        match clean_service(s) {
            Some(e) => out.push(e),
            None => skipped += 1,
        }
    }
    Ok((out, skipped))
}

fn clean_service(s: &Value) -> Option<ServiceEntry> {
    let id = string(s, "id").filter(|i| valid_ident(i))?;
    let name = string(s, "name")?.trim().to_owned();
    if name.is_empty() || name.chars().count() > 128 {
        return None;
    }
    let group = string(s, "group")
        .filter(|g| valid_ident(g))
        .unwrap_or_else(|| "other".into());
    let rules: Vec<String> = s
        .get("rules")?
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .filter(|r| !r.is_empty() && r.len() <= 1024)
        .map(str::to_owned)
        .collect();
    if rules.is_empty() || rules.len() > MAX_RULES_PER_SERVICE {
        return None;
    }
    let icon = string(s, "icon_svg")
        .filter(|i| i.len() <= MAX_ICON_BYTES && safe_svg(i))
        .unwrap_or_default();
    Some(ServiceEntry {
        id,
        name,
        group,
        icon_svg: icon,
        rules,
        deprecated: s
            .get("deprecated")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    })
}

/// Whether `s` is an SVG document that is safe to show inline: no scripts, links, styles,
/// embedded content or event handlers, and `url()` only to fragments.
pub fn safe_svg(s: &str) -> bool {
    const DENY: [&str; 13] = [
        "<script",
        "javascript:",
        "<foreignobject",
        "<!entity",
        "<!doctype",
        "<iframe",
        "<image",
        "<use",
        "<style",
        "href",
        "<a ",
        "<a>",
        "data:",
    ];
    let low = s.trim().to_ascii_lowercase();
    if !low.starts_with("<svg") || DENY.iter().any(|d| low.contains(d)) {
        return false;
    }
    let bytes = low.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (b == b'o') && bytes.get(i + 1) == Some(&b'n') {
            let prev = bytes[i - 1];
            if prev.is_ascii_whitespace() || matches!(prev, b'"' | b'\'' | b'/') {
                let mut j = i + 2;
                while bytes.get(j).is_some_and(u8::is_ascii_lowercase) {
                    j += 1;
                }
                while bytes.get(j).is_some_and(u8::is_ascii_whitespace) {
                    j += 1;
                }
                if j > i + 2 && bytes.get(j) == Some(&b'=') {
                    return false;
                }
            }
        }
    }
    let mut rest = low.as_str();
    while let Some(at) = rest.find("url(") {
        rest = &rest[at + 4..];
        if !rest.trim_start_matches([' ', '\'', '"']).starts_with('#') {
            return false;
        }
    }
    true
}

fn empty_bundle(kind: CatalogKind) -> Bundle {
    Bundle {
        format: 1,
        kind,
        fetched_at: 0,
        index_url: String::new(),
        commit: None,
        index: Index {
            version: 1,
            sources: Vec::new(),
            mirrors: Vec::new(),
        },
        sources: BTreeMap::new(),
    }
}

/// The catalog compiled into the binary (`data/catalog/*.json`, built by
/// `scripts/update-catalog.sh`). An unreadable file gives an empty bundle; the tests catch that.
pub fn built_in(kind: CatalogKind) -> &'static Bundle {
    static LISTS: OnceLock<Bundle> = OnceLock::new();
    static SERVICES: OnceLock<Bundle> = OnceLock::new();
    let (cell, text) = match kind {
        CatalogKind::Lists => (&LISTS, include_str!("../data/catalog/lists.json")),
        CatalogKind::Services => (&SERVICES, include_str!("../data/catalog/services.json")),
    };
    cell.get_or_init(|| {
        Bundle::parse(text.as_bytes(), kind, |_| BTreeSet::new())
            .unwrap_or_else(|_| empty_bundle(kind))
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn bundle(kind: CatalogKind, sources: &[(&str, Value)]) -> Bundle {
        Bundle {
            format: 1,
            kind,
            fetched_at: 1,
            index_url: "https://example.org/x.json".into(),
            commit: None,
            index: Index {
                version: 1,
                mirrors: Vec::new(),
                sources: sources
                    .iter()
                    .map(|(id, _)| IndexSource {
                        id: (*id).into(),
                        name: (*id).into(),
                        url: format!("{id}.json"),
                        homepage: None,
                        license: None,
                    })
                    .collect(),
            },
            sources: sources
                .iter()
                .map(|(id, doc)| ((*id).to_owned(), doc.clone()))
                .collect(),
        }
    }

    fn filters_doc(filters: Value) -> Value {
        json!({
            "filters": filters,
            "groups": [{"groupId": 1, "groupName": "General", "displayNumber": 1},
                       {"groupId": 2, "groupName": "Regional", "displayNumber": 2}],
            "tags": [{"tagId": 1, "keyword": "purpose:general"}, {"tagId": 2, "keyword": "lang:DE"},
                     {"tagId": 3, "keyword": "problematic"}],
        })
    }

    fn filter(key: &str) -> Value {
        json!({"filterKey": key, "filterId": 1, "name": key, "groupId": 1, "tags": [1],
               "downloadUrl": format!("https://example.org/{key}.txt")})
    }

    fn lists(doc: &Value, paths: bool) -> (Vec<CatalogList>, usize) {
        clean_filters("s", doc, paths).unwrap()
    }

    #[test]
    fn index_rules() {
        let ok = br#"{"version":1,"sources":[{"id":"a","name":"A","url":"a.json"}]}"#;
        assert!(Index::parse(ok).is_ok());
        let bad = |text: &str| Index::parse(text.as_bytes()).unwrap_err();
        assert!(
            bad(r#"{"version":2,"sources":[{"id":"a","name":"A","url":"a.json"}]}"#)
                .contains("version")
        );
        assert!(bad(r#"{"version":1,"sources":[]}"#).contains("sources"));
        assert!(
            bad(r#"{"version":1,"sources":[{"id":"a","name":"A","url":"a"},{"id":"a","name":"B","url":"b"}]}"#)
                .contains("duplicate")
        );
        for id in ["A", "-a", "a b", "", &"a".repeat(33)] {
            let text =
                json!({"version": 1, "sources": [{"id": id, "name": "A", "url": "a"}]}).to_string();
            assert!(bad(&text).contains("bad source id"), "{id:?}");
        }
        let many: Vec<Value> = (0..17)
            .map(|i| json!({"id": format!("s{i}"), "name": "S", "url": "s"}))
            .collect();
        assert!(bad(&json!({"version": 1, "sources": many}).to_string()).contains("1 to 16"));
        assert!(
            Index::parse(&vec![b' '; MAX_INDEX_BYTES + 1])
                .unwrap_err()
                .contains("larger")
        );
    }

    fn families(value: Value) -> Vec<MirrorFamily> {
        let text = json!({"version": 1, "sources": [{"id": "a", "name": "A", "url": "a"}], "mirrors": value});
        Index::parse(text.to_string().as_bytes()).unwrap().mirrors
    }

    fn family(name: &str, primary: &[&str], mirrors: &[&str]) -> Value {
        json!({"name": name, "primary": primary, "mirrors": mirrors})
    }

    #[test]
    fn mirror_families_keep_the_valid_ones() {
        let good = family("hg", &["https://a.test/x/"], &["https://b.test/y/"]);
        assert_eq!(
            families(json!([good.clone()])),
            [MirrorFamily {
                name: "hg".into(),
                primary: vec!["https://a.test/x/".into()],
                mirrors: vec!["https://b.test/y/".into()],
            }]
        );
        let ok = "https://b.test/";
        for (label, fam) in [
            ("http", family("bad", &["http://a.test/"], &[ok])),
            ("no slash", family("bad", &["https://a.test/x"], &[ok])),
            ("query", family("bad", &["https://a.test/x/?q"], &[ok])),
            ("fragment", family("bad", &["https://a.test/x/#f"], &[ok])),
            ("userinfo", family("bad", &["https://u:p@a.test/x/"], &[ok])),
            ("del", family("bad", &["https://a.test/\u{7f}/"], &[ok])),
            ("c1", family("bad", &["https://a.test/\u{85}/"], &[ok])),
            ("no mirror", family("bad", &["https://a.test/"], &[])),
            ("no primary", family("bad", &[], &[ok])),
            (
                "repeated",
                family("bad", &["https://a.test/"], &["https://a.test/"]),
            ),
            (
                "taken",
                family("bad", &["https://a.test/x/"], &["https://c.test/"]),
            ),
            (
                "no name",
                json!({"primary": ["https://a.test/"], "mirrors": [ok]}),
            ),
            ("bad name", family("Bad Name", &["https://a.test/"], &[ok])),
            (
                "old schema",
                json!({"name": "old", "prefixes": ["https://a.test/", ok]}),
            ),
            (
                "unknown key",
                json!({"name": "x", "primary": ["https://a.test/"], "mirrors": [ok], "more": 1}),
            ),
            ("not an object", json!("hagezi")),
        ] {
            let got = families(json!([good.clone(), fam]));
            assert_eq!(
                got.len(),
                1,
                "{label}: an invalid family is dropped, not fatal"
            );
            assert_eq!(got[0].name, "hg");
        }
        let twice = families(json!([
            good.clone(),
            family("hg", &["https://c.test/"], &["https://d.test/"])
        ]));
        assert_eq!(twice.len(), 1);
        assert!(families(json!("nope")).is_empty());
        let many: Vec<Value> = (0..17)
            .map(|i| {
                family(
                    &format!("f{i}"),
                    &[&format!("https://a{i}.test/")],
                    &[&format!("https://b{i}.test/")],
                )
            })
            .collect();
        assert_eq!(families(json!(many)).len(), MAX_MIRROR_FAMILIES);
        let long: Vec<String> = (0..33).map(|i| format!("https://h{i}.test/")).collect();
        assert!(
            families(json!([{"name": "long", "primary": &long[..1], "mirrors": &long[1..]}]))
                .is_empty()
        );
        let fits: Vec<String> = (0..32).map(|i| format!("https://h{i}.test/")).collect();
        assert_eq!(
            families(json!([{"name": "fits", "primary": &fits[..1], "mirrors": &fits[1..]}])).len(),
            1
        );
    }

    #[test]
    fn the_built_in_catalog_has_the_hagezi_mirror_family() {
        let merged = merge_lists(&[(built_in(CatalogKind::Lists), &BTreeSet::new())]).unwrap();
        let hagezi = merged.mirrors.iter().find(|f| f.name == "hagezi").unwrap();
        assert_eq!(hagezi.primary.len(), 13);
        assert_eq!(hagezi.mirrors.len(), 2);
        assert!(
            hagezi
                .mirrors
                .iter()
                .any(|p| p.starts_with("https://gitlab.com/hagezi/"))
        );
        assert!(
            hagezi
                .mirrors
                .iter()
                .any(|p| p.starts_with("https://codeberg.org/hagezi/"))
        );
    }

    #[test]
    fn a_later_layer_replaces_a_family_and_prefixes_are_not_shared() {
        let fam = |name: &str, a: &str, b: &str| MirrorFamily {
            name: name.into(),
            primary: vec![a.into()],
            mirrors: vec![b.into()],
        };
        let doc = filters_doc(json!([filter("one")]));
        let mut first = bundle(CatalogKind::Lists, &[("s", doc.clone())]);
        first.index.mirrors = vec![fam("x", "https://a.test/", "https://b.test/")];
        let mut second = bundle(CatalogKind::Lists, &[("s", doc)]);
        second.index.mirrors = vec![
            fam("x", "https://c.test/", "https://d.test/"),
            fam("y", "https://b.test/", "https://e.test/"),
            fam("z", "https://f.test/", "https://g.test/"),
        ];
        let none = BTreeSet::new();
        let merged = merge_lists(&[(&first, &none), (&second, &none)]).unwrap();
        let names: Vec<&str> = merged.mirrors.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(
            names,
            ["x", "y", "z"],
            "x is replaced; y's b.test is free once x moved"
        );
        assert_eq!(merged.mirrors[0].primary[0], "https://c.test/");
    }

    #[test]
    fn filters_are_cleaned_and_bad_entries_skipped() {
        let mut long = filter("long");
        long["description"] = json!("x".repeat(5000));
        long["homepage"] = json!("javascript:alert(1)");
        long["subscriptionUrl"] = json!("https://example.org/own.txt");
        let mut path = filter("path");
        path["downloadUrl"] = json!("/srv/lists/path.txt");
        let mut ftp = filter("ftp");
        ftp["downloadUrl"] = json!("ftp://example.org/x.txt");
        let mut no_url = filter("nourl");
        no_url.as_object_mut().unwrap().remove("downloadUrl");
        let bad_key = filter("bad key");
        let doc = filters_doc(json!([filter("ok"), long, path, ftp, no_url, bad_key]));

        let (out, skipped) = lists(&doc, false);
        assert_eq!(skipped, 4);
        let keys: Vec<&str> = out.iter().map(|l| l.key.as_str()).collect();
        assert_eq!(keys, ["s:ok", "s:long"]);
        let long = &out[1];
        assert_eq!(long.description.chars().count(), 2000);
        assert_eq!(long.homepage, None);
        assert_eq!(
            long.source_url.as_deref(),
            Some("https://example.org/own.txt")
        );

        let (out, skipped) = lists(&doc, true);
        assert_eq!(skipped, 3);
        assert!(
            out.iter()
                .any(|l| l.key == "s:path" && l.url == "/srv/lists/path.txt")
        );
        assert_eq!(skipped, 3);
        assert!(clean_filters("s", &json!({"groups": []}), false).is_err());
        assert!(clean_filters("s", &json!([]), false).is_err());
    }

    #[test]
    fn groups_tags_and_languages() {
        let mut de = filter("de");
        de["groupId"] = json!(2);
        de["tags"] = json!([1, 2, 3, 99]);
        de["languages"] = json!(["fr", "de"]);
        let (out, _) = lists(&filters_doc(json!([de])), false);
        let l = &out[0];
        assert_eq!(l.group, "Regional");
        assert_eq!(l.tags, ["problematic", "purpose:general"]);
        assert_eq!(l.languages, ["de", "fr"]);
        let mut none = filter("none");
        none["groupId"] = json!(77);
        let (out, _) = lists(&filters_doc(json!([none])), false);
        assert_eq!(out[0].group, "");
    }

    #[test]
    fn upstream_filter_keys_with_capitals_and_plus_are_accepted() {
        let doc = filters_doc(json!([filter("hagezi_pro++"), filter("CHN_anti_ad")]));
        assert_eq!(lists(&doc, false).1, 0);
    }

    #[test]
    fn lists_sort_deprecated_last_and_layers_override_by_key() {
        let mut old = filter("old");
        old["deprecated"] = json!(true);
        let mut a = filter("a");
        a["displayNumber"] = json!(2);
        let mut b = filter("b");
        b["displayNumber"] = json!(1);
        let mut regional = filter("c");
        regional["groupId"] = json!(2);
        let base = bundle(
            CatalogKind::Lists,
            &[("s", filters_doc(json!([old, a, regional, b])))],
        );
        let merged = merge_lists(&[(&base, &BTreeSet::new())]).unwrap();
        let keys: Vec<&str> = merged.lists.iter().map(|l| l.key.as_str()).collect();
        assert_eq!(keys, ["s:b", "s:a", "s:c", "s:old"]);

        let mut renamed = filter("a");
        renamed["name"] = json!("Renamed");
        let top = bundle(
            CatalogKind::Lists,
            &[
                ("s", filters_doc(json!([renamed]))),
                ("t", filters_doc(json!([filter("a")]))),
            ],
        );
        let merged = merge_lists(&[(&base, &BTreeSet::new()), (&top, &BTreeSet::new())]).unwrap();
        assert_eq!(merged.lists.len(), 5);
        let a = merged.lists.iter().find(|l| l.key == "s:a").unwrap();
        assert_eq!(a.name, "Renamed");
        assert!(merged.lists.iter().any(|l| l.key == "t:a"));
    }

    #[test]
    fn local_paths_are_allowed_per_source_in_validation_and_merging() {
        let path_filter = |key: &str| {
            let mut f = filter(key);
            f["downloadUrl"] = json!(format!("/srv/{key}.txt"));
            f
        };
        let doc = |key: &str| filters_doc(json!([filter("web"), path_filter(key)]));
        let b = bundle(CatalogKind::Lists, &[("s", doc("a")), ("t", doc("b"))]);
        let local: BTreeSet<String> = ["s".to_owned()].into();
        assert_eq!(b.validate_with(&local).unwrap(), 3);
        assert_eq!(b.validate().unwrap(), 2);
        let merged = merge_lists(&[(&b, &local)]).unwrap();
        let keys: BTreeSet<&str> = merged.lists.iter().map(|l| l.key.as_str()).collect();
        assert_eq!(keys, ["s:a", "s:web", "t:web"].into());
        assert_eq!(merged.skipped, 1);
        let bytes = serde_json::to_vec(&b).unwrap();
        let parsed = Bundle::parse(&bytes, CatalogKind::Lists, |_| local.clone());
        assert!(parsed.is_ok());
    }

    #[test]
    fn services_are_cleaned() {
        let icon = r#"<svg viewBox="0 0 1 1"><path d="M0 0h1v1z"/></svg>"#;
        let doc = json!({"blocked_services": [
            {"id": "ok", "name": "Ok", "group": "video", "rules": ["||ok.example^"], "icon_svg": icon},
            {"id": "Bad Id", "name": "Bad", "group": "x", "rules": ["||x^"]},
            {"id": "norules", "name": "No", "group": "x", "rules": ["", 5]},
            {"id": "evil", "name": "Evil", "group": "Bad Group", "rules": ["||evil.example^"],
             "icon_svg": "<svg onload=\"alert(1)\"></svg>"},
            {"id": "old", "name": "Old", "group": "x", "rules": ["||old.example^"], "deprecated": true},
        ], "groups": []});
        let (out, skipped) = clean_services(&doc).unwrap();
        assert_eq!(skipped, 2);
        let ids: Vec<&str> = out.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, ["ok", "evil", "old"]);
        assert_eq!(out[0].icon_svg, icon);
        assert_eq!(out[1].icon_svg, "");
        assert_eq!(out[1].group, "other");
        assert!(out[2].deprecated && !out[0].deprecated);
        assert!(clean_services(&json!({"filters": []})).is_err());
    }

    #[test]
    fn svg_safety() {
        let ok = [
            r#"<svg viewBox="0 0 1 1"><path d="M0 0h1v1z"/></svg>"#,
            r##"<svg><defs><clipPath id="a"><path d="M0 0"/></clipPath></defs><g clip-path="url(#a)"><path d="M0 0"/></g></svg>"##,
            r##"<svg><g mask="url('#m')"/></svg>"##,
        ];
        for s in ok {
            assert!(safe_svg(s), "{s}");
        }
        let bad = [
            "<div></div>",
            "<svg><script>alert(1)</script></svg>",
            r#"<svg onload="x()"></svg>"#,
            r#"<svg><path d="M0 0" onclick = "x()"/></svg>"#,
            r#"<svg><a href="https://example.org"><path d="M0 0"/></a></svg>"#,
            r##"<svg><use xlink:href="#a"/></svg>"##,
            r#"<svg><style>*{fill:red}</style></svg>"#,
            r#"<svg><image width="1"/></svg>"#,
            r#"<svg><foreignObject/></svg>"#,
            r#"<svg><path style="fill:url(https://example.org/x)"/></svg>"#,
            r#"<svg><path fill="javascript:x"/></svg>"#,
            r#"<svg><path fill="data:text/plain,x"/></svg>"#,
            "<!DOCTYPE svg><svg/>",
        ];
        for s in bad {
            assert!(!safe_svg(s), "{s}");
        }
    }

    #[test]
    fn bundle_rules() {
        let good = bundle(
            CatalogKind::Lists,
            &[("s", filters_doc(json!([filter("a")])))],
        );
        let bytes = serde_json::to_vec(&good).unwrap();
        assert_eq!(
            Bundle::parse(&bytes, CatalogKind::Lists, |_| BTreeSet::new()).unwrap(),
            good
        );
        assert!(
            Bundle::parse(&bytes, CatalogKind::Services, |_| BTreeSet::new())
                .unwrap_err()
                .contains("not")
        );
        let mut empty = good.clone();
        empty.sources.insert("s".into(), filters_doc(json!([])));
        assert!(empty.validate().unwrap_err().contains("no entries"));
        let mut mismatch = good.clone();
        mismatch.sources.insert("extra".into(), json!({}));
        assert!(mismatch.validate().unwrap_err().contains("do not match"));
        let mut v2 = good;
        v2.format = 2;
        assert!(v2.validate().is_err());
    }

    #[test]
    fn built_in_bundles() {
        let lists = built_in(CatalogKind::Lists);
        let merged = merge_lists(&[(lists, &BTreeSet::new())]).unwrap();
        assert!(merged.lists.len() >= 50, "{}", merged.lists.len());
        assert_eq!(merged.skipped, 0);
        assert!(
            merged
                .lists
                .iter()
                .any(|l| l.key == "adguard:adguard_dns_filter")
        );
        assert!(merged.lists.iter().any(|l| !l.languages.is_empty()));
        let services = built_in(CatalogKind::Services);
        let mut count = 0;
        for s in &services.index.sources {
            let (entries, skipped) = clean_services(&services.sources[&s.id]).unwrap();
            assert_eq!(skipped, 0);
            for e in &entries {
                assert!(!e.icon_svg.is_empty(), "{} has no usable icon", e.id);
            }
            count += entries.len();
        }
        assert!(count >= 140, "{count}");
    }
}
