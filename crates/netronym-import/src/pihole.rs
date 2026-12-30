//! Pi-hole import: v6 (`pihole.toml` and `gravity.db`), v5 (`setupVars.conf`,
//! `pihole-FTL.conf`, `custom.list`, `/etc/dnsmasq.d` and `gravity.db`), or either version's
//! Teleporter archive (v6: a zip of those files; v5: a tar.gz with the gravity tables as JSON).
//!
//! Pi-hole's groups are sets: a client belongs to any number of them and sees the lists and
//! domains of all of them (and those in no group). Netronym gives a client one group, whose
//! custom rules add to the global ones and whose list choice replaces the global one. So the
//! global settings hold what the Default group sees (the lists) and what everyone sees (the
//! rules); each distinct set of groups clients are in becomes a Netronym group with its lists
//! and the rest of its rules; and when the Default group has rules some clients must not see,
//! a "Default" group covering every address holds them.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use serde_json::{Map, Value as Json};
use toml::{Table, Value};

use crate::output::{Imported, Zone};
use crate::report::Report;
use crate::technitium::settings::{push_array, set};

type Row = Map<String, Json>;

/// Pi-hole's files, by name relative to `/etc/pihole` (`dnsmasq.d/...` for `/etc/dnsmasq.d`).
pub struct Source {
    files: BTreeMap<String, Vec<u8>>,
}

/// An archive member's or file's name as a [`Source`] key; `None` for folders and files the
/// import does not read.
fn source_name(name: &str) -> Option<String> {
    let n = name.trim_start_matches("./").trim_start_matches('/');
    if n.is_empty() || n.ends_with('/') || n == "etc/hosts" {
        return None;
    }
    let n = n
        .strip_prefix("etc/pihole/")
        .or_else(|| n.strip_prefix("etc/"))
        .unwrap_or(n);
    let wanted = matches!(
        n,
        "pihole.toml"
            | "gravity.db"
            | "setupVars.conf"
            | "pihole-FTL.conf"
            | "custom.list"
            | "adlist.json"
            | "group.json"
            | "client.json"
            | "adlist_by_group.json"
            | "domainlist_by_group.json"
            | "client_by_group.json"
            | "whitelist.exact.json"
            | "whitelist.regex.json"
            | "blacklist.exact.json"
            | "blacklist.regex.json"
    ) || (n.starts_with("dnsmasq.d/") && n.matches('/').count() == 1);
    wanted.then(|| n.to_string())
}

impl Source {
    /// A Teleporter archive (`.zip` from v6, `.tar.gz` from v5), Pi-hole's configuration
    /// folder (`/etc/pihole`, with `/etc/dnsmasq.d` beside it), or a folder holding `etc/`.
    pub fn open(path: &Path) -> Result<Source, String> {
        let mut files = BTreeMap::new();
        if path.is_dir() {
            let (base, dnsmasq) = if path.join("etc/pihole").is_dir() {
                (path.join("etc/pihole"), path.join("etc/dnsmasq.d"))
            } else if path.join("dnsmasq.d").is_dir() {
                (path.to_path_buf(), path.join("dnsmasq.d"))
            } else {
                (path.to_path_buf(), path.join("../dnsmasq.d"))
            };
            for name in [
                "pihole.toml",
                "gravity.db",
                "setupVars.conf",
                "pihole-FTL.conf",
                "custom.list",
            ] {
                if let Ok(data) = std::fs::read(base.join(name)) {
                    files.insert(name.to_string(), data);
                }
            }
            if let Ok(dir) = std::fs::read_dir(&dnsmasq) {
                for e in dir.flatten() {
                    let name = e.file_name().to_string_lossy().into_owned();
                    if e.path().is_file()
                        && let Ok(data) = std::fs::read(e.path())
                    {
                        files.insert(format!("dnsmasq.d/{name}"), data);
                    }
                }
            }
            if !files.contains_key("pihole.toml") && !files.contains_key("setupVars.conf") {
                return Err(format!(
                    "{}: no pihole.toml or setupVars.conf (give Pi-hole's /etc/pihole or a Teleporter archive)",
                    path.display()
                ));
            }
            return Ok(Source { files });
        }
        let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Source::from_archive(&data).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// A Teleporter archive's bytes.
    pub fn from_archive(data: &[u8]) -> Result<Source, String> {
        let mut files = BTreeMap::new();
        if data.starts_with(b"PK") {
            let mut zip = zip::ZipArchive::new(std::io::Cursor::new(data))
                .map_err(|e| format!("not a Teleporter archive: {e}"))?;
            for i in 0..zip.len() {
                let mut f = zip.by_index(i).map_err(|e| e.to_string())?;
                let name = f.name().map_err(|e| e.to_string())?.replace('\\', "/");
                if let Some(name) = source_name(&name) {
                    let mut buf = Vec::new();
                    f.read_to_end(&mut buf).map_err(|e| e.to_string())?;
                    files.insert(name, buf);
                }
            }
        } else if data.starts_with(&[0x1f, 0x8b]) {
            let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(data));
            for e in tar.entries().map_err(|e| e.to_string())? {
                let mut e = e.map_err(|e| format!("not a Teleporter archive: {e}"))?;
                let name = e.path().map_err(|e| e.to_string())?;
                if let Some(name) = source_name(&name.to_string_lossy()) {
                    let mut buf = Vec::new();
                    e.read_to_end(&mut buf).map_err(|e| e.to_string())?;
                    files.insert(name, buf);
                }
            }
        } else {
            return Err(
                "not a Teleporter archive (a .zip from Pi-hole v6 or a .tar.gz from v5)".into(),
            );
        }
        if !files.contains_key("pihole.toml") && !files.contains_key("setupVars.conf") {
            return Err("the archive has no pihole.toml or setupVars.conf".into());
        }
        Ok(Source { files })
    }

    fn text(&self, name: &str) -> Option<String> {
        self.files
            .get(name)
            .map(|d| String::from_utf8_lossy(d).into_owned())
    }

    /// The `dnsmasq.d` files, by name.
    fn dnsmasq_files(&self) -> impl Iterator<Item = (&str, String)> {
        self.files.iter().filter_map(|(k, v)| {
            k.strip_prefix("dnsmasq.d/")
                .map(|n| (n, String::from_utf8_lossy(v).into_owned()))
        })
    }
}

// ---------------------------------------------------------------------------------------------
// The gravity database: groups, clients, lists and domains.

struct List {
    id: i64,
    url: String,
    enabled: bool,
    allow: bool,
    comment: Option<String>,
}

struct DomainEntry {
    id: i64,
    /// 0 exact allow, 1 exact deny, 2 regex allow, 3 regex deny.
    kind: i64,
    domain: String,
    enabled: bool,
}

struct Client {
    id: i64,
    ip: String,
    comment: Option<String>,
}

#[derive(Default)]
struct Gravity {
    /// id → (enabled, name).
    groups: BTreeMap<i64, (bool, String)>,
    lists: Vec<List>,
    domains: Vec<DomainEntry>,
    clients: Vec<Client>,
    list_groups: BTreeMap<i64, BTreeSet<i64>>,
    domain_groups: BTreeMap<i64, BTreeSet<i64>>,
    client_groups: BTreeMap<i64, BTreeSet<i64>>,
}

fn int(row: &Row, key: &str) -> Option<i64> {
    match row.get(key)? {
        Json::Number(n) => n.as_i64(),
        Json::String(s) => s.parse().ok(),
        Json::Bool(b) => Some(i64::from(*b)),
        _ => None,
    }
}

fn text(row: &Row, key: &str) -> Option<String> {
    match row.get(key)? {
        Json::String(s) if !s.is_empty() => Some(s.clone()),
        _ => None,
    }
}

impl Gravity {
    fn from_tables(t: &BTreeMap<&str, Vec<Row>>) -> Gravity {
        let rows = |name: &str| t.get(name).map(Vec::as_slice).unwrap_or_default();
        let mut g = Gravity::default();
        for r in rows("group") {
            if let (Some(id), Some(name)) = (int(r, "id"), text(r, "name")) {
                g.groups
                    .insert(id, (int(r, "enabled").unwrap_or(1) != 0, name));
            }
        }
        g.groups
            .entry(0)
            .or_insert_with(|| (true, "Default".to_string()));
        for r in rows("adlist") {
            if let (Some(id), Some(url)) = (int(r, "id"), text(r, "address")) {
                g.lists.push(List {
                    id,
                    url,
                    enabled: int(r, "enabled").unwrap_or(1) != 0,
                    allow: int(r, "type").unwrap_or(0) == 1,
                    comment: text(r, "comment"),
                });
            }
        }
        for r in rows("domainlist") {
            if let (Some(id), Some(kind), Some(domain)) =
                (int(r, "id"), int(r, "type"), text(r, "domain"))
            {
                g.domains.push(DomainEntry {
                    id,
                    kind,
                    domain,
                    enabled: int(r, "enabled").unwrap_or(1) != 0,
                });
            }
        }
        g.domains.sort_by_key(|d| d.id);
        for r in rows("client") {
            if let (Some(id), Some(ip)) = (int(r, "id"), text(r, "ip")) {
                g.clients.push(Client {
                    id,
                    ip,
                    comment: text(r, "comment"),
                });
            }
        }
        for (table, key, map) in [
            ("adlist_by_group", "adlist_id", &mut g.list_groups),
            ("domainlist_by_group", "domainlist_id", &mut g.domain_groups),
            ("client_by_group", "client_id", &mut g.client_groups),
        ] {
            for r in rows(table) {
                if let (Some(id), Some(group)) = (int(r, key), int(r, "group_id")) {
                    map.entry(id).or_default().insert(group);
                }
            }
        }
        g
    }

    /// v6's `gravity.db` (or v5's).
    fn from_sqlite(data: &[u8]) -> Result<Gravity, String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let path = dir.path().join("gravity.db");
        std::fs::write(&path, data).map_err(|e| e.to_string())?;
        let db = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .map_err(|e| format!("gravity.db: {e}"))?;
        let mut tables = BTreeMap::new();
        for name in [
            "group",
            "adlist",
            "domainlist",
            "client",
            "adlist_by_group",
            "domainlist_by_group",
            "client_by_group",
        ] {
            let Ok(mut stmt) = db.prepare(&format!("SELECT * FROM \"{name}\"")) else {
                continue;
            };
            let cols: Vec<String> = stmt.column_names().map(str::to_string).collect();
            let rows = stmt
                .query_map([], |row| {
                    let mut m = Row::new();
                    for (i, c) in cols.iter().enumerate() {
                        use rusqlite::types::ValueRef;
                        let v = match row.get_ref(i)? {
                            ValueRef::Integer(n) => Json::from(n),
                            ValueRef::Real(f) => Json::from(f),
                            ValueRef::Text(t) => Json::from(String::from_utf8_lossy(t)),
                            _ => Json::Null,
                        };
                        m.insert(c.clone(), v);
                    }
                    Ok(m)
                })
                .map_err(|e| format!("gravity.db: {e}"))?
                .collect::<Result<Vec<Row>, _>>()
                .map_err(|e| format!("gravity.db: {e}"))?;
            tables.insert(name, rows);
        }
        if !tables.contains_key("domainlist") {
            return Err("gravity.db: not a Pi-hole gravity database".into());
        }
        Ok(Gravity::from_tables(&tables))
    }

    /// v5's Teleporter: the tables as JSON files.
    fn from_json(src: &Source, r: &mut Report) -> Gravity {
        let mut tables: BTreeMap<&str, Vec<Row>> = BTreeMap::new();
        let mut read = |file: &str| -> Vec<Row> {
            let Some(t) = src.text(file) else {
                return Vec::new();
            };
            match serde_json::from_str::<Vec<Row>>(&t) {
                Ok(rows) => rows,
                Err(e) => {
                    r.skipped(file, format!("not understood: {e}"));
                    Vec::new()
                }
            }
        };
        for (table, file) in [
            ("group", "group.json"),
            ("adlist", "adlist.json"),
            ("client", "client.json"),
            ("adlist_by_group", "adlist_by_group.json"),
            ("domainlist_by_group", "domainlist_by_group.json"),
            ("client_by_group", "client_by_group.json"),
        ] {
            tables.insert(table, read(file));
        }
        let mut domains = Vec::new();
        for file in [
            "whitelist.exact.json",
            "blacklist.exact.json",
            "whitelist.regex.json",
            "blacklist.regex.json",
        ] {
            domains.extend(read(file));
        }
        tables.insert("domainlist", domains);
        Gravity::from_tables(&tables)
    }

    fn enabled(&self, group: i64) -> bool {
        self.groups.get(&group).is_some_and(|g| g.0)
    }

    fn name(&self, group: i64) -> String {
        self.groups
            .get(&group)
            .map(|g| g.1.clone())
            .unwrap_or_else(|| format!("group {group}"))
    }

    /// Whether something assigned to `groups` applies to a client in `set` (things in no
    /// group apply to everyone, as Pi-hole's views have it).
    fn applies(&self, groups: Option<&BTreeSet<i64>>, set: &BTreeSet<i64>) -> bool {
        match groups {
            None => true,
            Some(g) if g.is_empty() => true,
            Some(g) => g.iter().any(|id| set.contains(id)),
        }
    }

    fn lists_for(&self, set: &BTreeSet<i64>) -> Vec<i64> {
        self.lists
            .iter()
            .filter(|l| self.applies(self.list_groups.get(&l.id), set))
            .map(|l| l.id)
            .collect()
    }
}

/// An exact Pi-hole domain as a rule matching only that name.
fn exact_rule(domain: &str) -> String {
    if domain.starts_with("||") || domain.contains('^') {
        domain.to_string()
    } else {
        format!("|{}^", domain.to_ascii_lowercase())
    }
}

/// A Pi-hole regex (POSIX ERE with `;querytype=`, `;reply=` and `;invert` options) as a
/// `/regex/` rule.
fn regex_rule(entry: &str, allow: bool, r: &mut Report) -> Option<String> {
    const AREA: &str = "domains";
    let mut parts = entry.split(';');
    let re = parts.next().unwrap_or_default();
    let mut mods = Vec::new();
    for opt in parts {
        match opt.split_once('=') {
            Some(("querytype", v)) => {
                let (neg, v) = match v.strip_prefix('!') {
                    Some(rest) => ("~", rest),
                    None => ("", v),
                };
                let types: Vec<String> = v
                    .split(',')
                    .filter(|t| !t.is_empty())
                    .map(|t| format!("{neg}{}", t.to_ascii_uppercase()))
                    .collect();
                mods.push(format!("dnstype={}", types.join("|")));
            }
            Some(("reply", v)) => r.approximated(
                AREA,
                format!("regex {re:?}: reply={v}: answered as the blocking mode says"),
            ),
            _ if opt == "invert" => {
                r.skipped(
                    AREA,
                    format!("regex {entry:?}: ;invert (matching what the regex does not)"),
                );
                return None;
            }
            _ => {
                r.skipped(AREA, format!("regex {entry:?}: option {opt:?}"));
                return None;
            }
        }
    }
    if let Err(e) = regex::Regex::new(re) {
        r.skipped(AREA, format!("regex {re:?}: {e}"));
        return None;
    }
    let rule = format!(
        "{}/{}/{}",
        if allow { "@@" } else { "" },
        re.replace('/', r"\/"),
        if mods.is_empty() {
            String::new()
        } else {
            format!("${}", mods.join(","))
        }
    );
    valid_rule(&rule, AREA, r).then_some(rule)
}

fn valid_rule(rule: &str, area: &str, r: &mut Report) -> bool {
    match netronym_filter::Rule::parse(rule, 1) {
        Ok(Some(_)) => true,
        Ok(None) => {
            r.skipped(area, format!("{rule:?}: not a rule"));
            false
        }
        Err(e) => {
            r.skipped(area, format!("{rule:?}: {e}"));
            false
        }
    }
}

fn domain_rule(d: &DomainEntry, r: &mut Report) -> Option<String> {
    match d.kind {
        0 => Some(format!("@@{}", exact_rule(&d.domain))),
        1 => Some(exact_rule(&d.domain)),
        2 => regex_rule(&d.domain, true, r),
        3 => regex_rule(&d.domain, false, r),
        k => {
            r.skipped("domains", format!("{}: unknown type {k}", d.domain));
            None
        }
    }
    .filter(|rule| d.kind >= 2 || valid_rule(rule, "domains", r))
}

/// A client's identifier as a Netronym client id: addresses, networks and MAC addresses.
fn client_id(ip: &str) -> Option<String> {
    let ip = ip.trim();
    if ip.parse::<IpAddr>().is_ok() {
        return Some(ip.to_string());
    }
    if let Some((a, l)) = ip.split_once('/')
        && let (Ok(a), Ok(l)) = (a.parse::<IpAddr>(), l.parse::<u8>())
        && l <= if a.is_ipv4() { 32 } else { 128 }
    {
        return Some(format!("{a}/{l}"));
    }
    netronym_filter::clients::parse_mac(ip).map(|_| ip.to_ascii_lowercase())
}

/// Groups, clients, lists and domains. `extra` are rules everyone gets.
fn filtering_groups(g: &Gravity, extra: &[String], t: &mut Table, r: &mut Report) {
    const AREA: &str = "groups";
    for l in &g.lists {
        let mut e = Table::new();
        e.insert("id".into(), Value::Integer(l.id));
        if let Some(c) = &l.comment {
            e.insert("name".into(), Value::String(c.clone()));
        }
        e.insert("url".into(), Value::String(l.url.clone()));
        if l.allow {
            e.insert("kind".into(), Value::String("allow".into()));
        }
        if !l.enabled {
            e.insert("enabled".into(), Value::Boolean(false));
        }
        if l.url.starts_with("file://") {
            r.approximated(
                "lists",
                format!("{}: the file must exist on this machine", l.url),
            );
        }
        push_array(t, "filtering", "filter_list", e);
    }
    if !g.lists.is_empty() {
        r.mapped(
            "lists",
            format!(
                "{} lists ({} allow lists)",
                g.lists.len(),
                g.lists.iter().filter(|l| l.allow).count()
            ),
        );
    }
    // Rules per domain entry, with the groups they belong to.
    let mut rules: Vec<(i64, String)> = Vec::new();
    let mut disabled = Vec::new();
    for d in &g.domains {
        if !d.enabled {
            disabled.push(d.domain.clone());
            continue;
        }
        if let Some(rule) = domain_rule(d, r) {
            rules.push((d.id, rule));
        }
    }
    if !disabled.is_empty() {
        r.skipped(
            "domains",
            format!("disabled domains: {}", disabled.join(", ")),
        );
    }
    let enabled_only = |set: &BTreeSet<i64>| -> BTreeSet<i64> {
        set.iter().copied().filter(|id| g.enabled(*id)).collect()
    };
    let rules_for = |set: &BTreeSet<i64>| -> Vec<String> {
        rules
            .iter()
            .filter(|(id, _)| g.applies(g.domain_groups.get(id), set))
            .map(|(_, rule)| rule.clone())
            .collect()
    };
    // Unconfigured clients are in the Default group; configured ones in theirs.
    let base: BTreeSet<i64> = enabled_only(&BTreeSet::from([0]));
    let mut clients: Vec<(&Client, BTreeSet<i64>)> = Vec::new();
    for c in &g.clients {
        let set = enabled_only(&g.client_groups.get(&c.id).cloned().unwrap_or_default());
        clients.push((c, set));
    }
    let base_rules = rules_for(&base);
    let common: Vec<String> = base_rules
        .iter()
        .filter(|rule| clients.iter().all(|(_, set)| rules_for(set).contains(rule)))
        .cloned()
        .collect();
    let mut global_rules = common.clone();
    global_rules.extend(extra.iter().cloned());
    if !global_rules.is_empty() {
        set(t, "filtering.rules", strs(&global_rules));
    }
    let all_lists: Vec<i64> = g.lists.iter().map(|l| l.id).collect();
    let base_lists = g.lists_for(&base);
    if base_lists != all_lists {
        set(
            t,
            "filtering.lists",
            Value::Array(base_lists.iter().map(|i| Value::Integer(*i)).collect()),
        );
    }
    let mut groups: BTreeMap<BTreeSet<i64>, String> = BTreeMap::new();
    let mut add_group = |set: &BTreeSet<i64>, networks: &[&str], t: &mut Table| -> String {
        if let Some(name) = groups.get(set) {
            return name.clone();
        }
        let name = if set.is_empty() {
            "No groups".to_string()
        } else {
            set.iter()
                .map(|id| g.name(*id))
                .collect::<Vec<_>>()
                .join(" + ")
        };
        let mut e = Table::new();
        e.insert("name".into(), Value::String(name.clone()));
        if !networks.is_empty() {
            e.insert(
                "networks".into(),
                strs(&networks.iter().map(|n| n.to_string()).collect::<Vec<_>>()),
            );
        }
        let lists = g.lists_for(set);
        if lists != base_lists {
            e.insert(
                "lists".into(),
                Value::Array(lists.iter().map(|i| Value::Integer(*i)).collect()),
            );
        }
        let own: Vec<String> = rules_for(set)
            .into_iter()
            .filter(|rule| !common.contains(rule))
            .collect();
        if !own.is_empty() {
            e.insert("rules".into(), strs(&own));
        }
        push_array(t, "filtering", "group", e);
        groups.insert(set.clone(), name.clone());
        name
    };
    let default_group = (base_rules != common).then(|| add_group(&base, &["0.0.0.0/0", "::/0"], t));
    if default_group.is_some() {
        r.approximated(
            AREA,
            "the Default group's domains, which some clients' groups don't have, are a group covering every address",
        );
    }
    let mut names = BTreeSet::new();
    let mut mapped_clients = 0;
    for (c, set) in &clients {
        let Some(id) = client_id(&c.ip) else {
            r.skipped(
                "clients",
                format!(
                    "client {}: by {} (Netronym knows clients by address, network, MAC address or ClientID)",
                    c.ip,
                    if c.ip.starts_with(':') {
                        "interface"
                    } else {
                        "host name"
                    }
                ),
            );
            continue;
        };
        let group = if *set == base {
            default_group.clone()
        } else {
            Some(add_group(set, &[], t))
        };
        let mut name = c.comment.clone().unwrap_or_else(|| c.ip.clone());
        if !names.insert(name.clone()) {
            name = format!("{name} ({})", c.ip);
            names.insert(name.clone());
        }
        let mut e = Table::new();
        e.insert("name".into(), Value::String(name));
        e.insert("ids".into(), strs(&[id]));
        if let Some(group) = group {
            e.insert("group".into(), Value::String(group));
        }
        push_array(t, "filtering", "client", e);
        mapped_clients += 1;
    }
    let disabled_groups: Vec<String> = g
        .groups
        .values()
        .filter(|(on, _)| !on)
        .map(|(_, n)| n.clone())
        .collect();
    if !disabled_groups.is_empty() {
        r.approximated(
            AREA,
            format!(
                "disabled groups left out (their lists and domains apply to no one): {}",
                disabled_groups.join(", ")
            ),
        );
    }
    r.mapped(
        AREA,
        format!(
            "{} domains as custom rules, {} clients, {} groups",
            rules.len(),
            mapped_clients,
            groups.len()
        ),
    );
}

// ---------------------------------------------------------------------------------------------
// Settings, from either version.

#[derive(Default)]
struct Dhcp {
    active: bool,
    start: Option<String>,
    end: Option<String>,
    router: Option<String>,
    netmask: Option<String>,
    /// Seconds; `Some(0)` for infinite.
    lease_secs: Option<i64>,
    ipv6: bool,
    rapid_commit: bool,
    /// `mac,ip,name` / `mac,ip` / `mac,name`.
    hosts: Vec<String>,
}

#[derive(Default)]
struct Settings {
    version: u8,
    upstreams: Vec<String>,
    port: Option<i64>,
    listening: Option<String>,
    interface: Option<String>,
    dnssec: bool,
    /// `ip name...`.
    hosts: Vec<String>,
    /// `alias[,alias...],target[,ttl]`.
    cnames: Vec<String>,
    /// `enabled,cidr,server[,domain]`.
    rev_servers: Vec<String>,
    /// `/domain/.../server`, from `server=` lines.
    domain_servers: Vec<(Vec<String>, String)>,
    /// `address=/domain/ip` lines: (domain, address).
    addresses: Vec<(String, String)>,
    blocking: bool,
    mode: String,
    block4: Option<String>,
    block6: Option<String>,
    block_ttl: Option<i64>,
    /// (count, interval seconds).
    rate: Option<(i64, i64)>,
    cache: Option<i64>,
    domain: Option<String>,
    expand_hosts: bool,
    bogus_priv: bool,
    domain_needed: bool,
    query_logging: bool,
    max_db_days: Option<i64>,
    dhcp: Dhcp,
    pwhash: Option<String>,
    totp: Option<String>,
    app_password: bool,
    web_port: Option<String>,
    canary: bool,
    icloud: bool,
    /// dnsmasq lines the import does not understand, with their file.
    extra: Vec<(String, String)>,
}

fn tget<'a>(t: &'a Table, path: &str) -> Option<&'a Value> {
    let mut cur: Option<&Value> = None;
    for (i, part) in path.split('.').enumerate() {
        cur = if i == 0 {
            t.get(part)
        } else {
            cur?.as_table()?.get(part)
        };
    }
    cur
}

fn tstr(t: &Table, path: &str) -> Option<String> {
    tget(t, path)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn tbool(t: &Table, path: &str) -> Option<bool> {
    tget(t, path).and_then(|v| v.as_bool())
}

fn tint(t: &Table, path: &str) -> Option<i64> {
    tget(t, path).and_then(|v| v.as_integer())
}

fn tlist(t: &Table, path: &str) -> Vec<String> {
    tget(t, path)
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// dnsmasq's lease time: `12h`, `30m`, `2d`, `1w`, `3600`, `infinite`.
fn lease_secs(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.eq_ignore_ascii_case("infinite") {
        return Some(0);
    }
    let (num, unit) = match s.char_indices().last()? {
        (i, c) if c.is_ascii_alphabetic() => (&s[..i], c.to_ascii_lowercase()),
        _ => (s, 's'),
    };
    let n: i64 = num.parse().ok()?;
    Some(
        n * match unit {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86_400,
            'w' => 604_800,
            _ => return None,
        },
    )
}

/// Pi-hole v6's `pihole.toml`.
fn v6(text: &str, r: &mut Report) -> Result<Settings, String> {
    let t: Table = toml::from_str(text).map_err(|e| format!("pihole.toml: {e}"))?;
    r.mapped("pihole.toml", "Pi-hole v6 settings");
    let mut s = Settings {
        version: 6,
        upstreams: tlist(&t, "dns.upstreams"),
        port: tint(&t, "dns.port"),
        listening: tstr(&t, "dns.listeningMode"),
        interface: tstr(&t, "dns.interface"),
        dnssec: tbool(&t, "dns.dnssec").unwrap_or(false),
        hosts: tlist(&t, "dns.hosts"),
        cnames: tlist(&t, "dns.cnameRecords"),
        rev_servers: tlist(&t, "dns.revServers"),
        blocking: tbool(&t, "dns.blocking.active").unwrap_or(true),
        mode: tstr(&t, "dns.blocking.mode").unwrap_or_else(|| "NULL".into()),
        block_ttl: tint(&t, "dns.blockTTL"),
        cache: tint(&t, "dns.cache.size"),
        domain: tstr(&t, "dns.domain.name"),
        expand_hosts: tbool(&t, "dns.expandHosts").unwrap_or(false),
        bogus_priv: tbool(&t, "dns.bogusPriv").unwrap_or(true),
        domain_needed: tbool(&t, "dns.domainNeeded").unwrap_or(false),
        query_logging: tbool(&t, "dns.queryLogging").unwrap_or(true),
        max_db_days: tint(&t, "database.maxDBdays"),
        pwhash: tstr(&t, "webserver.api.pwhash"),
        totp: tstr(&t, "webserver.api.totp_secret"),
        app_password: tstr(&t, "webserver.api.app_pwhash").is_some(),
        web_port: tstr(&t, "webserver.port"),
        canary: tbool(&t, "dns.specialDomains.mozillaCanary").unwrap_or(true),
        icloud: tbool(&t, "dns.specialDomains.iCloudPrivateRelay").unwrap_or(true),
        ..Settings::default()
    };
    if tbool(&t, "dns.reply.blocking.force4") == Some(true) {
        s.block4 = tstr(&t, "dns.reply.blocking.IPv4");
    }
    if tbool(&t, "dns.reply.blocking.force6") == Some(true) {
        s.block6 = tstr(&t, "dns.reply.blocking.IPv6");
    }
    if let (Some(c), Some(i)) = (
        tint(&t, "dns.rateLimit.count"),
        tint(&t, "dns.rateLimit.interval"),
    ) {
        s.rate = Some((c, i));
    }
    s.dhcp = Dhcp {
        active: tbool(&t, "dhcp.active").unwrap_or(false),
        start: tstr(&t, "dhcp.start"),
        end: tstr(&t, "dhcp.end"),
        router: tstr(&t, "dhcp.router"),
        netmask: tstr(&t, "dhcp.netmask"),
        lease_secs: tstr(&t, "dhcp.leaseTime").and_then(|l| lease_secs(&l)),
        ipv6: tbool(&t, "dhcp.ipv6").unwrap_or(false),
        rapid_commit: tbool(&t, "dhcp.rapidCommit").unwrap_or(false),
        hosts: tlist(&t, "dhcp.hosts"),
    };
    for line in tlist(&t, "misc.dnsmasq_lines") {
        dnsmasq_line(&line, "misc.dnsmasq_lines", &mut s);
    }
    if let Some(h) = tstr(&t, "dns.hostRecord") {
        s.extra
            .push(("dns.hostRecord".into(), format!("host-record={h}")));
    }
    Ok(s)
}

fn key_values(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

/// Pi-hole v5's `setupVars.conf`, `pihole-FTL.conf` and `custom.list`.
fn v5(src: &Source, r: &mut Report) -> Settings {
    let sv = key_values(&src.text("setupVars.conf").unwrap_or_default());
    let ftl = key_values(&src.text("pihole-FTL.conf").unwrap_or_default());
    r.mapped("setupVars.conf", "Pi-hole v5 settings");
    let get = |k: &str| sv.get(k).filter(|v| !v.is_empty()).cloned();
    let yes = |k: &str, default: bool| get(k).map(|v| v == "true").unwrap_or(default);
    let fget = |k: &str| ftl.get(k).filter(|v| !v.is_empty()).cloned();
    let mut upstreams: Vec<(u32, String)> = sv
        .iter()
        .filter_map(|(k, v)| Some((k.strip_prefix("PIHOLE_DNS_")?.parse().ok()?, v.clone())))
        .filter(|(_, v)| !v.is_empty())
        .collect();
    upstreams.sort();
    let mut s = Settings {
        version: 5,
        upstreams: upstreams.into_iter().map(|(_, v)| v).collect(),
        listening: get("DNSMASQ_LISTENING"),
        interface: get("PIHOLE_INTERFACE"),
        dnssec: yes("DNSSEC", false),
        blocking: yes("BLOCKING_ENABLED", true),
        mode: fget("BLOCKINGMODE").unwrap_or_else(|| "NULL".into()),
        block4: fget("BLOCK_IPV4"),
        block6: fget("BLOCK_IPV6"),
        block_ttl: fget("BLOCK_TTL").and_then(|v| v.parse().ok()),
        cache: get("CACHE_SIZE").and_then(|v| v.parse().ok()),
        domain: get("PIHOLE_DOMAIN"),
        // v5 always writes expand-hosts into 01-pihole.conf.
        expand_hosts: true,
        bogus_priv: yes("DNS_BOGUS_PRIV", true),
        domain_needed: yes("DNS_FQDN_REQUIRED", false),
        query_logging: yes("QUERY_LOGGING", true),
        max_db_days: fget("MAXDBDAYS").and_then(|v| v.parse().ok()),
        pwhash: get("WEBPASSWORD"),
        canary: fget("MOZILLA_CANARY").map(|v| v != "false").unwrap_or(true),
        icloud: fget("BLOCK_ICLOUD_PR")
            .map(|v| v != "false")
            .unwrap_or(true),
        ..Settings::default()
    };
    if let Some((c, i)) = fget("RATE_LIMIT").and_then(|v| {
        let (c, i) = v.split_once('/')?;
        Some((c.parse().ok()?, i.parse().ok()?))
    }) {
        s.rate = Some((c, i));
    }
    if yes("REV_SERVER", false) {
        if let (Some(cidr), Some(target)) = (get("REV_SERVER_CIDR"), get("REV_SERVER_TARGET")) {
            let domain = get("REV_SERVER_DOMAIN").unwrap_or_default();
            s.rev_servers.push(format!("true,{cidr},{target},{domain}"));
        }
    } else if yes("CONDITIONAL_FORWARDING", false)
        && let Some(target) = get("CONDITIONAL_FORWARDING_IP")
    {
        // Before v5.3: a /24 given as its reverse zone.
        let cidr = get("CONDITIONAL_FORWARDING_REVERSE")
            .and_then(|z| {
                let z = z.trim_end_matches(".in-addr.arpa");
                let mut o: Vec<&str> = z.split('.').collect();
                o.reverse();
                (o.len() == 3).then(|| format!("{}.0/24", o.join(".")))
            })
            .unwrap_or_default();
        let domain = get("CONDITIONAL_FORWARDING_DOMAIN").unwrap_or_default();
        s.rev_servers.push(format!("true,{cidr},{target},{domain}"));
    }
    s.dhcp = Dhcp {
        active: yes("DHCP_ACTIVE", false),
        start: get("DHCP_START"),
        end: get("DHCP_END"),
        router: get("DHCP_ROUTER"),
        netmask: None,
        lease_secs: get("DHCP_LEASETIME")
            .and_then(|h| h.parse::<i64>().ok())
            .map(|h| h * 3600),
        ipv6: yes("DHCP_IPv6", false),
        rapid_commit: yes("DHCP_rapid_commit", false),
        hosts: Vec::new(),
    };
    for line in src.text("custom.list").unwrap_or_default().lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if !line.is_empty() {
            s.hosts.push(line.to_string());
        }
    }
    if get("WEBPASSWORD").is_none() {
        s.pwhash = None;
    }
    s
}

/// Files Pi-hole writes into `/etc/dnsmasq.d` from its own settings (read elsewhere).
const GENERATED: [&str; 4] = [
    "01-pihole.conf",
    "02-pihole-dhcp.conf",
    "06-rfc6761.conf",
    "99-edns.conf",
];

/// A dnsmasq line from `/etc/dnsmasq.d` or v6's `misc.dnsmasq_lines`.
fn dnsmasq_line(line: &str, file: &str, s: &mut Settings) {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return;
    }
    let (key, value) = line.split_once('=').unwrap_or((line, ""));
    match key.trim() {
        "cname" => s.cnames.push(value.to_string()),
        "dhcp-host" => s.dhcp.hosts.push(value.to_string()),
        "rev-server" => {
            if let Some((cidr, server)) = value.split_once(',') {
                s.rev_servers.push(format!("true,{cidr},{server}"));
            }
        }
        "server" | "local" if value.starts_with('/') => {
            let mut parts: Vec<&str> = value.trim_start_matches('/').split('/').collect();
            let server = parts.pop().unwrap_or_default().to_string();
            let domains: Vec<String> = parts
                .iter()
                .filter(|d| !d.is_empty())
                .map(|d| d.to_string())
                .collect();
            if server.is_empty() || key == "local" {
                s.extra.push((file.to_string(), line.to_string()));
            } else {
                s.domain_servers.push((domains, server));
            }
        }
        "address" if value.starts_with('/') => {
            let mut parts: Vec<&str> = value.trim_start_matches('/').split('/').collect();
            let ip = parts.pop().unwrap_or_default();
            if ip.parse::<IpAddr>().is_err() {
                s.extra.push((file.to_string(), line.to_string()));
                return;
            }
            for d in parts.iter().filter(|d| !d.is_empty()) {
                s.addresses.push((d.to_string(), ip.to_string()));
            }
        }
        _ => s.extra.push((file.to_string(), line.to_string())),
    }
}

// ---------------------------------------------------------------------------------------------
// Settings into Netronym's configuration.

fn strs(items: &[String]) -> Value {
    Value::Array(items.iter().map(|s| Value::String(s.clone())).collect())
}

/// Pi-hole's `ip#port` notation as Netronym's.
fn server(s: &str) -> Option<String> {
    let s = s.trim();
    let (host, port) = match s.rsplit_once('#') {
        Some((h, p)) => (h, p.parse::<u16>().ok()?),
        None => (s, 53),
    };
    let ip: IpAddr = host.trim_matches(['[', ']']).parse().ok()?;
    Some(if port == 53 {
        ip.to_string()
    } else {
        SocketAddr::new(ip, port).to_string()
    })
}

/// The reverse zones covering a network, at most 256 of them.
fn reverse_zones(cidr: &str) -> Option<Vec<String>> {
    let (ip, len) = cidr.split_once('/')?;
    let ip: IpAddr = ip.parse().ok()?;
    let len: u32 = len.parse().ok()?;
    let (digits, bits, suffix): (Vec<u8>, u32, &str) = match ip {
        IpAddr::V4(a) => (a.octets().to_vec(), 8, "in-addr.arpa"),
        IpAddr::V6(a) => (
            a.octets().iter().flat_map(|b| [b >> 4, b & 15]).collect(),
            4,
            "ip6.arpa",
        ),
    };
    if len == 0 || len > bits * digits.len() as u32 {
        return None;
    }
    let labels = len.div_ceil(bits) as usize;
    let spare = labels as u32 * bits - len;
    let mut zones = Vec::new();
    let last = digits[labels - 1] as u32 & !((1 << spare) - 1);
    for v in last..last + (1 << spare) {
        let mut parts: Vec<String> = digits[..labels - 1]
            .iter()
            .map(|d| {
                if bits == 8 {
                    d.to_string()
                } else {
                    format!("{d:x}")
                }
            })
            .collect();
        parts.push(if bits == 8 {
            v.to_string()
        } else {
            format!("{v:x}")
        });
        parts.reverse();
        zones.push(format!("{}.{suffix}", parts.join(".")));
    }
    Some(zones)
}

fn add_forwarder(
    domain: &str,
    server_text: &str,
    enabled: bool,
    zones: &mut Vec<Zone>,
    r: &mut Report,
    area: &str,
) -> bool {
    let Some(srv) = server(server_text) else {
        r.skipped(
            area,
            format!("{domain}: server {server_text:?} not understood"),
        );
        return false;
    };
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    if zones.iter().any(|z| {
        z.name
            .to_string()
            .trim_end_matches('.')
            .eq_ignore_ascii_case(&domain)
    }) {
        return true;
    }
    match crate::adguard::forwarder_zone(&domain, &[srv], r, area) {
        Some(mut z) => {
            z.disabled = !enabled;
            zones.push(z);
            true
        }
        None => false,
    }
}

fn dns(s: &Settings, t: &mut Table, zones: &mut Vec<Zone>, r: &mut Report) {
    const AREA: &str = "dns";
    let port = s.port.unwrap_or(53);
    set(
        t,
        "listen",
        strs(&[format!("0.0.0.0:{port}"), format!("[::]:{port}")]),
    );
    match s
        .listening
        .as_deref()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("all") => {
            set(t, "recursion.mode", "allow");
            r.mapped(AREA, "listening on all interfaces, answering everyone");
        }
        Some("single") | Some("bind") => r.approximated(
            AREA,
            format!(
                "listening only on {}: Netronym listens on every address; set listen",
                s.interface.as_deref().unwrap_or("one interface")
            ),
        ),
        Some("none") => r.approximated(
            AREA,
            "dnsmasq listening set by hand: Netronym answers local networks only",
        ),
        _ => r.mapped(
            AREA,
            "answering local networks only (recursion for private networks)",
        ),
    }
    let ups: Vec<String> = s
        .upstreams
        .iter()
        .filter_map(|u| {
            let srv = server(u);
            if srv.is_none() {
                r.skipped(AREA, format!("upstream {u:?} not understood"));
            }
            srv
        })
        .collect();
    if !ups.is_empty() {
        r.mapped(AREA, format!("upstream servers {}", ups.join(", ")));
        set(t, "forwarding.forwarders", strs(&ups));
    }
    if !s.dnssec {
        r.approximated(
            AREA,
            "DNSSEC was off in Pi-hole; Netronym validates answers (dnssec_validation)",
        );
    }
    let mut forwarded = Vec::new();
    for rs in &s.rev_servers {
        let f: Vec<&str> = rs.split(',').map(str::trim).collect();
        let (Some(on), Some(cidr), Some(srv)) = (f.first(), f.get(1), f.get(2)) else {
            r.skipped(
                AREA,
                format!("conditional forwarding {rs:?} not understood"),
            );
            continue;
        };
        let enabled = *on == "true";
        let mut names = Vec::new();
        if let Some(d) = f.get(3).filter(|d| !d.is_empty()) {
            names.push(d.to_string());
        }
        match reverse_zones(cidr) {
            Some(z) => names.extend(z),
            None if !cidr.is_empty() => {
                r.skipped(AREA, format!("conditional forwarding network {cidr:?}"))
            }
            None => {}
        }
        for n in names {
            if add_forwarder(&n, srv, enabled, zones, r, AREA) {
                forwarded.push(if enabled {
                    n
                } else {
                    format!("{n} (disabled)")
                });
            }
        }
    }
    for (domains, srv) in &s.domain_servers {
        for d in domains {
            if add_forwarder(d, srv, true, zones, r, AREA) {
                forwarded.push(d.clone());
            }
        }
    }
    if !forwarded.is_empty() {
        r.mapped(
            AREA,
            format!(
                "conditional forwarding as forwarder zones: {}",
                forwarded.join(", ")
            ),
        );
    }
    match s.rate {
        Some((count, interval)) if count > 0 && interval > 0 => {
            let per_minute = (count * 60 + interval - 1) / interval;
            let limit = |prefix: i64| {
                let mut e = Table::new();
                e.insert("prefix".into(), Value::Integer(prefix));
                e.insert("udp".into(), Value::Integer(per_minute));
                e.insert("tcp".into(), Value::Integer(per_minute));
                Value::Array(vec![Value::Table(e)])
            };
            set(t, "rate_limit.ipv4", limit(32));
            set(t, "rate_limit.ipv6", limit(128));
            r.mapped(
                AREA,
                format!("rate limit {count} queries per {interval} s per client"),
            );
        }
        _ => {
            set(t, "rate_limit.ipv4", Value::Array(Vec::new()));
            set(t, "rate_limit.ipv6", Value::Array(Vec::new()));
        }
    }
    if let Some(c) = s.cache {
        set(t, "cache.maximum_entries", c.max(0));
    }
    if !s.bogus_priv {
        set(t, "locally_served_zones", false);
        r.approximated(
            AREA,
            "bogus-priv off: private reverse zones (and localhost, home.arpa, ...) are not answered locally",
        );
    }
    if s.domain_needed {
        r.approximated(AREA, "domain-needed: names without dots are forwarded");
    }
    for (file, line) in &s.extra {
        r.skipped(file, format!("dnsmasq line {line:?}"));
    }
}

fn filtering(s: &Settings, t: &mut Table, r: &mut Report) -> Vec<String> {
    const AREA: &str = "blocking";
    set(t, "filtering.protection", s.blocking);
    if !s.blocking {
        r.mapped(AREA, "blocking was off");
    }
    let mut mode = Table::new();
    let custom = |mode: &mut Table, v6: bool| {
        mode.insert("mode".into(), Value::String("custom_ip".into()));
        if let Some(a) = &s.block4 {
            mode.insert("ipv4".into(), Value::String(a.clone()));
        }
        if v6 && let Some(a) = &s.block6 {
            mode.insert("ipv6".into(), Value::String(a.clone()));
        }
    };
    match s.mode.to_ascii_uppercase().as_str() {
        "NX" | "NXDOMAIN" => {
            mode.insert("mode".into(), Value::String("nxdomain".into()));
        }
        "IP" | "IP-NODATA-AAAA" | "IP-AAAA-NODATA" if s.block4.is_some() || s.block6.is_some() => {
            custom(&mut mode, s.mode.eq_ignore_ascii_case("IP"));
        }
        "IP" | "IP-NODATA-AAAA" | "IP-AAAA-NODATA" => {
            mode.insert("mode".into(), Value::String("null_ip".into()));
            r.approximated(
                AREA,
                format!(
                    "{} mode answered with Pi-hole's own address: blocked names get 0.0.0.0 and ::; set [filtering.blocking_mode] ipv4/ipv6 to this server's address for the block page",
                    s.mode
                ),
            );
        }
        "NODATA" => {
            // Custom addresses with none given: every type gets an empty answer.
            mode.insert("mode".into(), Value::String("custom_ip".into()));
        }
        _ => {
            mode.insert("mode".into(), Value::String("null_ip".into()));
        }
    }
    r.mapped(AREA, format!("blocking mode {}", s.mode));
    set(t, "filtering.blocking_mode", Value::Table(mode));
    if let Some(ttl) = s.block_ttl {
        set(t, "filtering.blocked_response_ttl", ttl);
    }
    // Local DNS records and CNAMEs as rewrites.
    let mut rewrites = Vec::new();
    let mut rewrite = |domain: &str, answer: &str| {
        let mut e = Table::new();
        e.insert(
            "domain".into(),
            Value::String(domain.trim_end_matches('.').to_ascii_lowercase()),
        );
        e.insert("answer".into(), Value::String(answer.to_string()));
        rewrites.push(Value::Table(e));
    };
    let mut records = 0;
    for h in &s.hosts {
        let mut parts = h.split_whitespace();
        let Some(ip) = parts.next().filter(|ip| ip.parse::<IpAddr>().is_ok()) else {
            r.skipped("local DNS records", format!("{h:?} not understood"));
            continue;
        };
        for name in parts {
            rewrite(name, ip);
            if s.expand_hosts
                && !name.contains('.')
                && let Some(d) = &s.domain
            {
                rewrite(&format!("{name}.{d}"), ip);
            }
            records += 1;
        }
    }
    let mut cnames = 0;
    for c in &s.cnames {
        let mut f: Vec<&str> = c.split(',').map(str::trim).collect();
        if f.last().is_some_and(|l| l.parse::<u32>().is_ok()) {
            f.pop();
            r.approximated(
                "local CNAME records",
                format!("{c}: the TTL is the rewrite's default"),
            );
        }
        let Some(target) = f.pop().filter(|_| !f.is_empty()) else {
            r.skipped("local CNAME records", format!("{c:?} not understood"));
            continue;
        };
        for alias in f {
            rewrite(alias, target);
            cnames += 1;
        }
    }
    for (domain, ip) in &s.addresses {
        rewrite(domain, ip);
        rewrite(&format!("*.{domain}"), ip);
        records += 1;
    }
    if !rewrites.is_empty() {
        set(t, "filtering.rewrites", Value::Array(rewrites));
        r.mapped(
            "local DNS records",
            format!("{records} local records and {cnames} CNAMEs as DNS rewrites"),
        );
    }
    // What Pi-hole answers itself for everyone.
    let mut extra = Vec::new();
    if s.canary {
        extra.push("|use-application-dns.net^$dnsrewrite=NXDOMAIN".to_string());
    }
    if s.icloud {
        extra.push("|mask.icloud.com^$dnsrewrite=NXDOMAIN".to_string());
        extra.push("|mask-h2.icloud.com^$dnsrewrite=NXDOMAIN".to_string());
    }
    if !extra.is_empty() {
        r.mapped(
            AREA,
            "Mozilla's DoH canary and iCloud Private Relay answered NXDOMAIN (custom rules)",
        );
    }
    r.skipped(
        AREA,
        "pi.hole and the Pi-hole's host name: Netronym does not answer them for itself",
    );
    extra
}

fn dhcp(s: &Settings, t: &mut Table, r: &mut Report) {
    const AREA: &str = "dhcp";
    let d = &s.dhcp;
    let (Some(start), Some(end)) = (&d.start, &d.end) else {
        return;
    };
    let mut e = Table::new();
    e.insert("name".into(), Value::String("pihole".into()));
    if !d.active {
        e.insert("enabled".into(), Value::Boolean(false));
    }
    e.insert(
        "range".into(),
        Value::Array(vec![
            Value::String(start.clone()),
            Value::String(end.clone()),
        ]),
    );
    let mask = d.netmask.clone().unwrap_or_else(|| {
        r.approximated(
            AREA,
            "subnet mask 255.255.255.0 (Pi-hole took it from the interface)",
        );
        "255.255.255.0".into()
    });
    e.insert("subnet_mask".into(), Value::String(mask));
    if let Some(gw) = &d.router {
        e.insert("router".into(), Value::String(gw.clone()));
    }
    match d.lease_secs {
        Some(0) => {
            e.insert("lease_hours".into(), Value::Integer(87_600));
            r.approximated(AREA, "infinite leases: ten years");
        }
        Some(secs) => {
            e.insert("lease_hours".into(), Value::Integer(secs / 3600));
            if secs % 3600 >= 60 {
                e.insert("lease_minutes".into(), Value::Integer((secs % 3600) / 60));
            }
        }
        None => {}
    }
    if let Some(dom) = &s.domain {
        e.insert("domain_name".into(), Value::String(dom.clone()));
    }
    let mut reservations = Vec::new();
    for h in &d.hosts {
        let f: Vec<&str> = h.split(',').map(str::trim).collect();
        let mac = f.first().copied().unwrap_or_default();
        let ip = f
            .iter()
            .skip(1)
            .find(|x| x.parse::<std::net::Ipv4Addr>().is_ok());
        let name = f
            .iter()
            .skip(1)
            .find(|x| x.parse::<IpAddr>().is_err() && !x.is_empty() && !x.starts_with("set:"));
        let (Some(ip), true) = (ip, netronym_filter::clients::parse_mac(mac).is_some()) else {
            r.skipped(
                AREA,
                format!("static lease {h:?}: Netronym reserves addresses for MAC addresses"),
            );
            continue;
        };
        let mut rt = Table::new();
        rt.insert("mac".into(), Value::String(mac.to_ascii_lowercase()));
        rt.insert("address".into(), Value::String(ip.to_string()));
        if let Some(n) = name {
            rt.insert("host_name".into(), Value::String(n.to_string()));
        }
        reservations.push(Value::Table(rt));
    }
    let n = reservations.len();
    if !reservations.is_empty() {
        e.insert("reservations".into(), Value::Array(reservations));
    }
    if d.rapid_commit {
        e.insert("rapid_commit".into(), Value::Boolean(true));
    }
    push_array(t, "dhcp", "scope", e);
    if d.active {
        set(t, "dhcp.enabled", true);
    }
    r.mapped(
        AREA,
        format!(
            "{} scope {start}–{end} with {n} static leases",
            if d.active { "enabled" } else { "disabled" }
        ),
    );
    if d.ipv6 {
        r.skipped(
            AREA,
            "DHCPv6 and router advertisements (Netronym serves DHCPv4)",
        );
    }
}

fn logs(s: &Settings, t: &mut Table, r: &mut Report) {
    set(t, "query_log.enabled", s.query_logging);
    if let Some(days) = s.max_db_days.filter(|d| *d > 0) {
        set(t, "query_log.retention_days", days);
        set(t, "statistics.retention_days", days);
        r.mapped(
            "database",
            format!("query log and statistics kept {days} days"),
        );
    }
}

fn http(s: &Settings, t: &mut Table, r: &mut Report) {
    let Some(ports) = &s.web_port else { return };
    let mut plain = Vec::new();
    let mut tls = Vec::new();
    for p in ports.split(',') {
        let p = p.trim();
        let flags_at = p
            .rfind(|c: char| c.is_ascii_digit())
            .map(|i| i + 1)
            .unwrap_or(0);
        let (addr, flags) = p.split_at(flags_at);
        let sock = match addr.parse::<u16>() {
            Ok(port) => Some(SocketAddr::new(IpAddr::from([0, 0, 0, 0]), port)),
            Err(_) => addr.parse::<SocketAddr>().ok(),
        };
        let Some(sock) = sock else {
            r.skipped("webserver", format!("port {p:?}"));
            continue;
        };
        if flags.contains('r') {
            continue;
        }
        if flags.contains('s') {
            tls.push(sock.to_string());
        } else {
            plain.push(sock.to_string());
        }
    }
    if !plain.is_empty() {
        set(t, "http.listen", strs(&plain));
    }
    if !tls.is_empty() {
        set(t, "http.https_listen", strs(&tls));
        r.approximated(
            "webserver",
            "HTTPS with a self-signed certificate until [http] certificate and private_key are set (Pi-hole's tls.pem holds both)",
        );
    }
    r.mapped("webserver", format!("web interface on {ports}"));
}

fn users(s: &Settings, r: &mut Report) -> Option<netronym_api::auth::store::ImportedAuth> {
    use netronym_api::auth::password::PasswordHashValue;
    use netronym_api::auth::permissions::ADMINISTRATORS;
    use netronym_api::auth::store::{DEFAULT_SESSION_TIMEOUT, ImportedAuth, TotpState, User};
    let Some(hash) = &s.pwhash else {
        r.approximated(
            "password",
            "Pi-hole had no password: Netronym asks for an administrator at first start",
        );
        return None;
    };
    let totp = s.totp.as_ref().map(|secret| TotpState {
        secret: secret.to_ascii_uppercase(),
        pending: false,
        last_step: None,
        recovery: Vec::new(),
    });
    if s.app_password {
        r.skipped(
            "password",
            "the app password: create an API token in Netronym instead",
        );
    }
    r.mapped(
        "password",
        format!(
            "the web password, for the user admin{}",
            if totp.is_some() {
                ", with its two-factor secret"
            } else {
                ""
            }
        ),
    );
    Some(ImportedAuth {
        users: vec![User {
            username: "admin".into(),
            display_name: "admin".into(),
            password: PasswordHashValue::Pihole(hash.clone()),
            disabled: false,
            session_timeout_secs: DEFAULT_SESSION_TIMEOUT,
            groups: vec![ADMINISTRATORS.to_string()],
            created: jiff::Timestamp::now(),
            last_login: None,
            totp,
            source: netronym_api::auth::store::UserSource::Local,
        }],
        ..ImportedAuth::default()
    })
}

/// Imports `src` into a configuration for `config_path`.
pub fn import(
    src: &Source,
    config_path: &Path,
    data_dir: Option<&Path>,
) -> Result<Imported, String> {
    let mut r = Report::default();
    let mut t = Table::new();
    if let Some(d) = data_dir {
        set(&mut t, "data_dir", d.to_string_lossy().into_owned());
    }
    let mut settings = if let Some(text) = src.text("pihole.toml") {
        v6(&text, &mut r)?
    } else {
        v5(src, &mut r)
    };
    for (name, text) in src.dnsmasq_files() {
        if GENERATED.contains(&name) {
            continue;
        }
        for line in text.lines() {
            dnsmasq_line(line, &format!("dnsmasq.d/{name}"), &mut settings);
        }
    }
    let gravity = if let Some(db) = src.files.get("gravity.db") {
        Gravity::from_sqlite(db)?
    } else if src.files.contains_key("group.json") {
        Gravity::from_json(src, &mut r)
    } else {
        r.skipped(
            "gravity.db",
            "missing: groups, clients, lists and domains not imported",
        );
        Gravity::default()
    };
    let mut zones = Vec::new();
    dns(&settings, &mut t, &mut zones, &mut r);
    let extra = filtering(&settings, &mut t, &mut r);
    filtering_groups(&gravity, &extra, &mut t, &mut r);
    dhcp(&settings, &mut t, &mut r);
    logs(&settings, &mut t, &mut r);
    http(&settings, &mut t, &mut r);
    let auth = users(&settings, &mut r);
    let from = format!("Pi-hole v{}", settings.version);
    let config = crate::output::render(&t, &from, "import-pihole")?;
    crate::output::check(&config, config_path)?;
    Ok(Imported {
        config,
        report: r,
        zones,
        auth,
        files: Vec::new(),
    })
}

pub const USAGE: &str = "netronymd [-c FILE] import-pihole SOURCE [--data-dir DIR] [--force]
    Imports Pi-hole: SOURCE is a Teleporter archive (the .zip of v6 or the .tar.gz of v5) or
    Pi-hole's configuration folder (/etc/pihole, with /etc/dnsmasq.d beside it). Settings go
    into FILE (default /etc/netronym/netronym.toml), the web password and conditional
    forwarder zones into the data folder (DIR, default /var/lib/netronym), and
    import-report.txt beside FILE. Existing files are kept unless --force is given.";

pub fn run(
    args: &[String],
    config_path: &Path,
    out: &mut dyn std::io::Write,
) -> Result<(), String> {
    crate::output::run_command(args, config_path, out, USAGE, |source, data_dir| {
        let src = Source::open(source)?;
        import(&src, config_path, data_dir)
    })
}

#[cfg(test)]
mod tests;
