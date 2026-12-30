//! DNS apps (`apps/<name>/dnsApp.config`).
//!
//! The filtering apps become Netronym filtering: Advanced Blocking groups become groups (their
//! lists filter lists, their domains and patterns custom rules), and Blocked Services and Safe
//! Search set those groups' services and safe search. A network belongs to the group Advanced
//! Blocking gives it, else the group the other app gives it. Drop Requests becomes `[access]`,
//! the query log apps the built-in query log's retention. DHCP Lease Notification becomes an
//! e-mail notification channel and the scopes' `notify`. The apps Netronym has built in
//! (Failover, Geo, DNSBL, Zone Alias) become its settings sections, notification channels and
//! data files (see `netronym_server::recordtypes::convert`); Split Horizon and Auto PTR are not supported.

use std::collections::BTreeMap;

use serde_json::Value as Json;
use toml::{Table, Value};

use netronym_server::notifications::NotificationsConfig;
use netronym_server::recordtypes::convert::{AppFolderInput, NoteLevel, convert};

use super::settings::{push_array, set};
use crate::report::Report;

/// An app folder's files.
pub struct AppFolder {
    pub name: String,
    pub config: Option<String>,
    /// Data files (not the app's own binaries), by file name.
    pub files: Vec<(String, Vec<u8>)>,
}

pub use crate::output::ImportedFile;

fn parse(text: &str) -> Result<Json, String> {
    netronym_server::recordtypes::convert::parse_jsonc(text)
}

fn strings(v: Option<&Json>) -> Vec<String> {
    v.and_then(|a| a.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// List URLs: strings, or objects with a `url` (and per-list blocking settings, reported).
fn urls(v: Option<&Json>, group: &str, area: &str, r: &mut Report) -> Vec<String> {
    let mut out = Vec::new();
    for x in v.and_then(|a| a.as_array()).cloned().unwrap_or_default() {
        if let Some(u) = x.as_str() {
            out.push(u.trim().to_string());
        } else if let Some(u) = x.get("url").and_then(|u| u.as_str()) {
            out.push(u.trim().to_string());
            if x.get("blockAsNxDomain").is_some() || x.get("blockingAddresses").is_some() {
                r.approximated(
                    area,
                    format!(
                        "group {group}: list {u} has its own blocking answer; it uses the group's"
                    ),
                );
            }
        }
    }
    out.retain(|u| !u.is_empty());
    out
}

fn boolean(v: &Json, key: &str, default: bool) -> bool {
    v.get(key).and_then(|b| b.as_bool()).unwrap_or(default)
}

/// `[::]/0` → `::/0`; a single address gets its full prefix (`/32`, `/128`), as group
/// networks are written as networks.
fn network(s: &str) -> String {
    let s = s.trim();
    match s.split_once('/') {
        Some((a, p)) => format!("{}/{p}", a.trim_start_matches('[').trim_end_matches(']')),
        None => {
            let a = s.trim_start_matches('[').trim_end_matches(']');
            match a.parse::<std::net::IpAddr>() {
                Ok(std::net::IpAddr::V4(_)) => format!("{a}/32"),
                Ok(std::net::IpAddr::V6(_)) => format!("{a}/128"),
                Err(_) => a.to_string(),
            }
        }
    }
}

fn str_list(items: &[String]) -> Value {
    Value::Array(items.iter().map(|s| Value::String(s.clone())).collect())
}

/// The groups being built, and which network belongs to which.
#[derive(Default)]
struct Groups {
    groups: BTreeMap<String, Table>,
    network_group: BTreeMap<String, String>,
    /// Settings already given to a group, by the app group that gave them (for conflicts).
    given: BTreeMap<(String, &'static str), String>,
    /// Clients by ClientID, with their group.
    clients: Vec<(String, String)>,
}

impl Groups {
    fn group(&mut self, name: &str) -> &mut Table {
        self.groups.entry(name.to_string()).or_insert_with(|| {
            let mut t = Table::new();
            t.insert("name".into(), Value::String(name.to_string()));
            t
        })
    }

    fn add_network(&mut self, net: &str, group: &str) {
        self.network_group
            .entry(net.to_string())
            .or_insert_with(|| group.to_string());
    }

    /// The Netronym groups that an app's group `app_group` (of `map`) reaches.
    fn targets(&mut self, map: &[(String, String)], app_group: &str) -> Vec<String> {
        let mut out = Vec::new();
        for (net, g) in map {
            if g != app_group {
                continue;
            }
            let target = match self.network_group.get(net) {
                Some(t) => t.clone(),
                None => {
                    self.add_network(net, app_group);
                    app_group.to_string()
                }
            };
            if !out.contains(&target) {
                out.push(target);
            }
        }
        out
    }
}

/// Every list URL gets one filter list id.
#[derive(Default)]
struct Lists {
    by_url: BTreeMap<(String, &'static str), i64>,
    next: i64,
    entries: Vec<Table>,
}

impl Lists {
    fn id(&mut self, url: &str, kind: &'static str) -> i64 {
        if let Some(id) = self.by_url.get(&(url.to_string(), kind)) {
            return *id;
        }
        self.next += 1;
        let id = self.next;
        let mut e = Table::new();
        e.insert("id".into(), Value::Integer(id));
        e.insert("url".into(), Value::String(url.to_string()));
        if kind == "allow" {
            e.insert("kind".into(), Value::String("allow".into()));
        }
        self.entries.push(e);
        self.by_url.insert((url.to_string(), kind), id);
        id
    }
}

/// A `networkGroupMap` with the networks normalized.
fn map_of(v: &Json, key: &str) -> Vec<(String, String)> {
    raw_map(v, key)
        .into_iter()
        .map(|(k, g)| (network(&k), g))
        .collect()
}

fn raw_map(v: &Json, key: &str) -> Vec<(String, String)> {
    v.get(key)
        .and_then(|m| m.as_object())
        .map(|m| {
            m.iter()
                .filter_map(|(k, g)| g.as_str().map(|g| (k.trim().to_string(), g.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

fn app_groups(v: &Json) -> Vec<Json> {
    v.get("groups")
        .and_then(|g| g.as_array())
        .cloned()
        .unwrap_or_default()
}

fn blocking_mode(g: &Json) -> Value {
    let mut mode = Table::new();
    if boolean(g, "blockAsNxDomain", false) {
        mode.insert("mode".into(), Value::String("nxdomain".into()));
        return Value::Table(mode);
    }
    let addrs = strings(g.get("blockingAddresses"));
    let v4 = addrs
        .iter()
        .find(|a| a.parse::<std::net::Ipv4Addr>().is_ok());
    let v6 = addrs
        .iter()
        .find(|a| a.parse::<std::net::Ipv6Addr>().is_ok());
    let null = |a: Option<&String>| a.is_none_or(|a| a == "0.0.0.0" || a == "::");
    if null(v4) && null(v6) {
        mode.insert("mode".into(), Value::String("null_ip".into()));
    } else {
        mode.insert("mode".into(), Value::String("custom_ip".into()));
        if let Some(a) = v4 {
            mode.insert("ipv4".into(), Value::String(a.clone()));
        }
        if let Some(a) = v6 {
            mode.insert("ipv6".into(), Value::String(a.clone()));
        }
    }
    Value::Table(mode)
}

/// `localEndPointGroupMap`: DoT/DoH host names become clients identified by their ClientID
/// (the name's first label); listener addresses have no Netronym equivalent.
fn local_end_points(v: &Json, app: &str, gs: &mut Groups, r: &mut Report) {
    let area = format!("apps/{app}");
    let mut by_address = Vec::new();
    for (key, group) in raw_map(v, "localEndPointGroupMap") {
        let host = match key.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !h.contains(':') => h,
            _ => key.as_str(),
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if host.parse::<std::net::IpAddr>().is_ok() {
            by_address.push(format!("{key} → {group}"));
            continue;
        }
        let Some(id) = host.split('.').next().filter(|l| !l.is_empty()) else {
            continue;
        };
        if gs.clients.iter().any(|(c, _)| c == id) {
            continue;
        }
        gs.group(&group);
        gs.clients.push((id.to_string(), group.clone()));
        r.approximated(
            &area,
            format!("{key} → {group}: a client with ClientID {id} in group {group}"),
        );
    }
    if !by_address.is_empty() {
        r.skipped(
            &area,
            format!(
                "groups by the address queries arrive on ({}): Netronym picks groups by client; give those clients their group",
                by_address.join(", ")
            ),
        );
    }
}

fn advanced_blocking(v: &Json, gs: &mut Groups, lists: &mut Lists, r: &mut Report) {
    const AREA: &str = "apps/Advanced Blocking";
    if !boolean(v, "enableBlocking", true) {
        r.skipped(
            AREA,
            "blocking is off in the app, so its groups are not imported",
        );
        return;
    }
    local_end_points(v, "Advanced Blocking", gs, r);
    let ttl = v.get("blockingAnswerTtl").and_then(|t| t.as_i64());
    let map = map_of(v, "networkGroupMap");
    for (net, g) in &map {
        gs.add_network(net, g);
    }
    for g in app_groups(v) {
        let Some(name) = g.get("name").and_then(|n| n.as_str()) else {
            continue;
        };
        gs.group(name);
        if !boolean(&g, "enableBlocking", true) {
            continue;
        }
        let mut rules: Vec<String> = Vec::new();
        for d in strings(g.get("allowed")) {
            rules.push(format!("@@||{}^", d.trim_end_matches('.')));
        }
        for d in strings(g.get("blocked")) {
            rules.push(format!("||{}^", d.trim_end_matches('.')));
        }
        for p in strings(g.get("allowedRegex")) {
            rules.push(format!("@@/{p}/"));
        }
        for p in strings(g.get("blockedRegex")) {
            rules.push(format!("/{p}/"));
        }
        let mut ids = Vec::new();
        for u in urls(g.get("blockListUrls"), name, AREA, r) {
            ids.push(lists.id(&u, "block"));
        }
        for u in urls(g.get("adblockListUrls"), name, AREA, r) {
            ids.push(lists.id(&u, "block"));
        }
        for u in urls(g.get("allowListUrls"), name, AREA, r) {
            ids.push(lists.id(&u, "allow"));
        }
        let regex_lists: Vec<String> = urls(g.get("regexBlockListUrls"), name, AREA, r)
            .into_iter()
            .chain(urls(g.get("regexAllowListUrls"), name, AREA, r))
            .collect();
        let t = gs.group(name);
        if !rules.is_empty() {
            t.insert("rules".into(), str_list(&rules));
        }
        t.insert(
            "lists".into(),
            Value::Array(ids.iter().map(|i| Value::Integer(*i)).collect()),
        );
        t.insert("blocking_mode".into(), blocking_mode(&g));
        if let Some(ttl) = ttl {
            t.insert("blocked_response_ttl".into(), Value::Integer(ttl));
        }
        t.insert(
            "blocking_report".into(),
            Value::Boolean(boolean(&g, "allowTxtBlockingReport", true)),
        );
        r.mapped(
            AREA,
            format!(
                "group {name}: {} lists, {} custom rules",
                ids.len(),
                rules.len()
            ),
        );
        if !regex_lists.is_empty() {
            r.skipped(
                AREA,
                format!(
                    "group {name}: regex list URLs {} (Netronym lists use adblock syntax; add the patterns as /regex/ rules)",
                    regex_lists.join(", ")
                ),
            );
        }
    }
}

fn blocked_services(v: &Json, gs: &mut Groups, r: &mut Report) {
    const AREA: &str = "apps/Blocked Services";
    if !boolean(v, "enableBlocking", true) {
        r.skipped(AREA, "blocking is off in the app");
        return;
    }
    local_end_points(v, "Blocked Services", gs, r);
    let catalog = netronym_filter::services::catalog();
    let map = map_of(v, "networkGroupMap");
    for g in app_groups(v) {
        let Some(name) = g.get("name").and_then(|n| n.as_str()) else {
            continue;
        };
        if !boolean(&g, "enableBlocking", true) {
            continue;
        }
        let (known, unknown): (Vec<String>, Vec<String>) = strings(g.get("enabledServices"))
            .into_iter()
            .map(|s| s.to_lowercase())
            .partition(|s| catalog.contains_key(s));
        if !unknown.is_empty() {
            r.skipped(
                AREA,
                format!(
                    "group {name}: services Netronym does not know: {}",
                    unknown.join(", ")
                ),
            );
        }
        if known.is_empty() {
            continue;
        }
        for target in gs.targets(&map, name) {
            if let Some(prev) = gs.given.get(&(target.clone(), "services"))
                && prev != name
            {
                r.approximated(
                    AREA,
                    format!("group {target} gets the services of {prev}, not also those of {name}"),
                );
                continue;
            }
            gs.given
                .insert((target.clone(), "services"), name.to_string());
            let mut bs = Table::new();
            bs.insert("ids".into(), str_list(&known));
            gs.group(&target)
                .insert("blocked_services".into(), Value::Table(bs));
            r.mapped(
                AREA,
                format!("group {target}: blocked services {}", known.join(", ")),
            );
        }
    }
}

fn safe_search(v: &Json, gs: &mut Groups, r: &mut Report) {
    const AREA: &str = "apps/Safe Search";
    if !boolean(v, "enableSafeSearch", true) {
        r.skipped(AREA, "safe search is off in the app");
        return;
    }
    local_end_points(v, "Safe Search", gs, r);
    let map = map_of(v, "networkGroupMap");
    for g in app_groups(v) {
        let Some(name) = g.get("name").and_then(|n| n.as_str()) else {
            continue;
        };
        if !boolean(&g, "enableSafeSearch", true) {
            continue;
        }
        let mut ss = Table::new();
        ss.insert("enabled".into(), Value::Boolean(true));
        for engine in [
            "google",
            "bing",
            "youtube",
            "yandex",
            "duckduckgo",
            "ecosia",
            "pixabay",
        ] {
            ss.insert(engine.into(), Value::Boolean(boolean(&g, engine, false)));
        }
        for target in gs.targets(&map, name) {
            if let Some(prev) = gs.given.get(&(target.clone(), "safe_search"))
                && prev != name
            {
                r.approximated(
                    AREA,
                    format!("group {target} gets the safe search of {prev}, not that of {name}"),
                );
                continue;
            }
            gs.given
                .insert((target.clone(), "safe_search"), name.to_string());
            gs.group(&target)
                .insert("safe_search".into(), Value::Table(ss.clone()));
            r.mapped(AREA, format!("group {target}: safe search"));
        }
    }
}

fn drop_requests(v: &Json, t: &mut Table, r: &mut Report) {
    const AREA: &str = "apps/Drop Requests";
    if !boolean(v, "enableBlocking", true) {
        r.skipped(AREA, "the app is off");
        return;
    }
    let allowed: Vec<String> = strings(v.get("allowedNetworks"))
        .iter()
        .map(|n| network(n))
        .collect();
    let blocked: Vec<String> = strings(v.get("blockedNetworks"))
        .iter()
        .map(|n| network(n))
        .collect();
    if !allowed.is_empty() {
        set(t, "access.exempt_clients", str_list(&allowed));
    }
    if !blocked.is_empty() {
        set(t, "access.disallowed_clients", str_list(&blocked));
    }
    set(
        t,
        "access.drop_malformed",
        boolean(v, "dropMalformedRequests", false),
    );
    let mut questions = Vec::new();
    for q in v
        .get("blockedQuestions")
        .and_then(|q| q.as_array())
        .cloned()
        .unwrap_or_default()
    {
        let mut e = Table::new();
        if let Some(n) = q.get("name").and_then(|n| n.as_str()) {
            e.insert("name".into(), Value::String(n.to_string()));
        }
        if boolean(&q, "blockZone", false) {
            e.insert("subdomains".into(), Value::Boolean(true));
        }
        if let Some(ty) = q.get("type").and_then(|n| n.as_str()) {
            e.insert("type".into(), Value::String(ty.to_string()));
        }
        questions.push(Value::Table(e));
    }
    let n = questions.len();
    if n > 0 {
        set(t, "access.blocked_questions", Value::Array(questions));
    }
    if !strings(v.get("allowedLocalEndPoints")).is_empty() {
        r.skipped(AREA, "allowed local end points");
    }
    r.mapped(
        AREA,
        format!(
            "[access]: {} exempt networks, {} dropped networks, {n} dropped questions",
            allowed.len(),
            blocked.len()
        ),
    );
}

fn query_logs(app: &str, v: &Json, t: &mut Table, r: &mut Report) {
    let area = format!("apps/{app}");
    if let Some(days) = v
        .get("maxLogDays")
        .and_then(|d| d.as_i64())
        .filter(|d| *d > 0)
    {
        set(t, "query_log.retention_days", Value::Integer(days));
    }
    if let Some(n) = v
        .get("maxLogRecords")
        .and_then(|d| d.as_i64())
        .filter(|d| *d > 0)
    {
        set(t, "query_log.max_entries", Value::Integer(n));
    }
    set(t, "query_log.enabled", boolean(v, "enableLogging", true));
    r.approximated(
        &area,
        "the query log is built in (SQLite in the data folder): its retention is carried over; earlier entries are not",
    );
}

const LEASE_NOTIFICATION: &str = "DHCP Lease Notification";
/// The channel DHCP Lease Notification's e-mail settings become.
pub const IMPORTED_EMAIL: &str = "Email (imported)";

/// DHCP Lease Notification's e-mail settings → a `smtp` notification channel and the
/// templates. The scopes follow in [`lease_notification_scopes`], once they are imported.
fn lease_notification(v: &Json, t: &mut Table, r: &mut Report) {
    let area = format!("apps/{LEASE_NOTIFICATION}");
    let Some(smtp) = v.get("smtp") else {
        r.skipped(&area, "no e-mail settings: nothing to notify through");
        return;
    };
    let text = |key: &str| {
        smtp.get(key)
            .and_then(|x| x.as_str())
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(str::to_string)
    };
    let to = strings(smtp.get("alertTo"));
    let (Some(server), Some(from)) = (text("smtpServer"), text("mailFrom")) else {
        r.skipped(
            &area,
            "the e-mail settings have no server or sender address",
        );
        return;
    };
    if to.is_empty() {
        r.skipped(&area, "the e-mail settings have no recipients");
        return;
    }
    let mut ch = Table::new();
    ch.insert("name".into(), IMPORTED_EMAIL.into());
    ch.insert("type".into(), "smtp".into());
    if !(boolean(v, "enabled", false) && boolean(smtp, "enabled", false)) {
        ch.insert("enabled".into(), false.into());
    }
    ch.insert("server".into(), server.into());
    let (security, default_port) = if boolean(smtp, "smtpOverTls", false) {
        ("tls", 465)
    } else if boolean(smtp, "startTls", false) {
        ("starttls", 587)
    } else {
        ("none", 25)
    };
    if let Some(p) = smtp
        .get("smtpPort")
        .and_then(|p| p.as_i64())
        .filter(|p| *p != default_port)
    {
        ch.insert("port".into(), Value::Integer(p));
    }
    if security != "starttls" {
        ch.insert("security".into(), security.into());
    }
    if let Some(u) = text("username") {
        ch.insert("username".into(), u.into());
        if let Some(p) = text("password") {
            ch.insert("password".into(), p.into());
        }
    }
    ch.insert("from".into(), from.into());
    if let Some(n) = text("mailFromName") {
        ch.insert("from_name".into(), n.into());
    }
    ch.insert("to".into(), str_list(&to));
    push_array(t, "notifications", "channel", ch);
    if let Some(s) = text("subjectTemplate") {
        set(t, "notifications.templates.dhcp_title", s);
    }
    if let Some(b) = smtp
        .get("bodyTemplate")
        .and_then(|b| b.as_str())
        .filter(|b| !b.trim().is_empty())
    {
        set(
            t,
            "notifications.templates.dhcp_body",
            b.replace("\r\n", "\n"),
        );
    }
    r.mapped(
        &area,
        format!("e-mail settings and templates → notification channel \"{IMPORTED_EMAIL}\""),
    );
    r.approximated(
        &area,
        "apiUrl, apiToken and pollIntervalSeconds are not needed: the DHCP server sends the notifications itself",
    );
}

/// DHCP Lease Notification's `scopeConfigs` → the imported scopes' `notify` (run after the
/// scopes are imported).
pub fn lease_notification_scopes(folders: &[AppFolder], t: &mut Table, r: &mut Report) {
    let Some(v) = folders
        .iter()
        .find(|f| f.name == LEASE_NOTIFICATION)
        .and_then(|f| f.config.as_deref())
        .and_then(|c| parse(c).ok())
    else {
        return;
    };
    let area = format!("apps/{LEASE_NOTIFICATION}");
    let have_channel = t
        .get("notifications")
        .and_then(|n| n.get("channel"))
        .and_then(|c| c.as_array())
        .is_some_and(|a| {
            a.iter()
                .any(|c| c.get("name").and_then(|n| n.as_str()) == Some(IMPORTED_EMAIL))
        });
    let configs = v
        .get("scopeConfigs")
        .and_then(|s| s.as_object())
        .cloned()
        .unwrap_or_default();
    for (name, c) in configs {
        if !boolean(&c, "enabled", false) {
            continue;
        }
        let scope = t
            .get_mut("dhcp")
            .and_then(|d| d.get_mut("scope"))
            .and_then(|s| s.as_array_mut())
            .and_then(|a| {
                a.iter_mut()
                    .find(|s| s.get("name").and_then(|n| n.as_str()) == Some(name.as_str()))
            })
            .and_then(|s| s.as_table_mut());
        let Some(scope) = scope else {
            r.skipped(
                &area,
                format!("scope {name}: no such DHCP scope was imported"),
            );
            continue;
        };
        if !have_channel {
            r.skipped(
                &area,
                format!("scope {name}: no e-mail channel to notify through"),
            );
            continue;
        }
        let smtp_off = strings(c.get("disabledProviders"))
            .iter()
            .any(|p| p.eq_ignore_ascii_case("smtp"));
        if smtp_off {
            r.approximated(
                &area,
                format!("scope {name}: e-mail is its only provider and it is disabled for it, so it does not notify"),
            );
            continue;
        }
        scope.insert("notify".into(), "new_lease".into());
        scope.insert(
            "notify_channels".into(),
            str_list(&[IMPORTED_EMAIL.to_string()]),
        );
        r.mapped(
            &area,
            format!("scope {name}: notifies about new leases through \"{IMPORTED_EMAIL}\""),
        );
    }
}

/// The Technitium apps whose settings Netronym's built-in record types read (and the two it no
/// longer supports, which are reported).
fn is_record_type_app(name: &str) -> bool {
    netronym_recordtypes::FEATURES
        .iter()
        .any(|d| d.technitium_app.eq_ignore_ascii_case(name))
        || ["Split Horizon", "Auto PTR"]
            .iter()
            .any(|n| n.eq_ignore_ascii_case(name))
}

/// The notification settings `t` has so far.
fn existing_notifications(t: &Table) -> NotificationsConfig {
    t.get("notifications")
        .cloned()
        .and_then(|v| v.try_into().ok())
        .unwrap_or_default()
}

/// Maps the apps; returns the files the record types keep (relative to the data folder).
pub fn map(folders: &[AppFolder], t: &mut Table, r: &mut Report) -> Vec<ImportedFile> {
    let mut gs = Groups::default();
    // The global block lists (blocklist.config) are written first; an app's list with the same
    // URL and kind uses the same entry.
    let mut lists = Lists {
        next: existing_list_ids(t),
        by_url: existing_lists(t),
        ..Lists::default()
    };
    let mut configs: BTreeMap<String, Json> = BTreeMap::new();
    for f in folders.iter().filter(|f| !is_record_type_app(&f.name)) {
        let area = format!("apps/{}", f.name);
        let Some(text) = &f.config else {
            r.skipped(&area, "no configuration");
            continue;
        };
        match parse(text) {
            Ok(v) => {
                configs.insert(f.name.clone(), v);
            }
            Err(e) => r.skipped(&area, format!("configuration is not JSON: {e}")),
        }
    }
    // Advanced Blocking decides the groups; the other apps follow.
    if let Some(v) = configs.remove("Advanced Blocking") {
        advanced_blocking(&v, &mut gs, &mut lists, r);
    }
    if let Some(v) = configs.remove("Blocked Services") {
        blocked_services(&v, &mut gs, r);
    }
    if let Some(v) = configs.remove("Safe Search") {
        safe_search(&v, &mut gs, r);
    }
    if let Some(v) = configs.remove("Drop Requests") {
        drop_requests(&v, t, r);
    }
    if let Some(v) = configs.remove(LEASE_NOTIFICATION) {
        lease_notification(&v, t, r);
    }
    for (name, v) in std::mem::take(&mut configs) {
        if name.starts_with("Query Logs") {
            query_logs(&name, &v, t, r);
        } else {
            let msg = match built_in(&name) {
                Some(setting) => format!(
                    "Netronym has this built in: set {setting} (the app's configuration is not carried over)"
                ),
                None => "Netronym has no such app; its configuration is not carried over".into(),
            };
            r.skipped(&format!("apps/{name}"), msg);
        }
    }
    finish(gs, lists, t, r);
    record_types(folders, t, r)
}

/// The built-in record types' apps, through `recordtypes::convert`.
fn record_types(folders: &[AppFolder], t: &mut Table, r: &mut Report) -> Vec<ImportedFile> {
    let names: Vec<Vec<String>> = folders
        .iter()
        .map(|f| f.files.iter().map(|(n, _)| n.clone()).collect())
        .collect();
    let inputs: Vec<AppFolderInput> = folders
        .iter()
        .zip(&names)
        .filter(|(f, _)| is_record_type_app(&f.name))
        .map(|(f, files)| AppFolderInput {
            name: &f.name,
            config: f.config.as_deref(),
            files,
        })
        .collect();
    if inputs.is_empty() {
        return Vec::new();
    }
    let c = convert(&inputs, &existing_notifications(t));
    for (key, value) in [
        ("health_checks", toml::Value::try_from(&c.health_checks)),
        ("geoip", toml::Value::try_from(&c.geoip)),
        ("dnsbl", toml::Value::try_from(&c.dnsbl)),
        ("zone_aliases", toml::Value::try_from(&c.zone_aliases)),
    ] {
        if let Ok(v) = value
            && !t.contains_key(key)
        {
            t.insert(key.to_string(), v);
        }
    }
    for ch in &c.channels {
        if let Ok(toml::Value::Table(entry)) = toml::Value::try_from(ch) {
            push_array(t, "notifications", "channel", entry);
        }
    }
    for (code, event) in &c.events {
        let path = format!("notifications.events.{code}");
        if t.get("notifications")
            .and_then(|n| n.get("events"))
            .and_then(|e| e.get(code))
            .is_none()
            && let Ok(v) = toml::Value::try_from(event)
        {
            set(t, &path, v);
        }
    }
    for n in &c.notes {
        let message = n.message.clone();
        match n.level {
            NoteLevel::Mapped => r.mapped(&n.area, message),
            NoteLevel::Approximated => r.approximated(&n.area, message),
            NoteLevel::Skipped => r.skipped(&n.area, message),
        }
    }
    let mut out = Vec::new();
    for copy in &c.files {
        let area = format!("apps/{}", copy.folder);
        let data = folders
            .iter()
            .find(|f| f.name == copy.folder)
            .and_then(|f| f.files.iter().find(|(n, _)| *n == copy.source))
            .map(|(_, d)| d.clone());
        match data {
            Some(data) => out.push(ImportedFile {
                path: copy.dest.clone(),
                data,
            }),
            None => r.skipped(
                &area,
                format!("file {:?} is outside the backup; not imported", copy.source),
            ),
        }
    }
    out
}

/// Technitium apps that are built-in settings in Netronym.
fn built_in(app: &str) -> Option<&'static str> {
    Some(match app {
        "Block Page" => "[block_page]",
        "Default Records" => "[[default_records]]",
        "DNS64" => "dns64 in [filtering] or a group",
        "DNS Rebinding Protection" => "rebinding_protection in [filtering] or a group",
        "Filter AAAA" => "filter_aaaa in [filtering] or a group",
        "NX Domain" => "custom rules in [filtering] or a group",
        "NX Domain Override" => "nxdomain_override in [filtering] or a group",
        "Log Exporter" => "[log_export]",
        "Advanced Forwarding" => "conditional forwarder zones, or upstreams in a group",
        _ => return None,
    })
}

/// The filter lists already in `t`, by URL and kind.
fn existing_lists(t: &Table) -> BTreeMap<(String, &'static str), i64> {
    t.get("filtering")
        .and_then(|f| f.get("filter_list"))
        .and_then(|l| l.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|e| {
                    let id = e.get("id")?.as_integer()?;
                    let url = e.get("url")?.as_str()?.to_string();
                    let kind = match e.get("kind").and_then(|k| k.as_str()) {
                        Some("allow") => "allow",
                        _ => "block",
                    };
                    Some(((url, kind), id))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn existing_list_ids(t: &Table) -> i64 {
    t.get("filtering")
        .and_then(|f| f.get("filter_list"))
        .and_then(|l| l.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|e| e.get("id").and_then(|i| i.as_integer()))
                .max()
                .unwrap_or(0)
        })
        .unwrap_or(0)
}

/// Writes the groups and lists. Groups that set lists also keep the global lists, which in
/// Technitium apply to everyone besides the app's; the global policy names the global lists
/// so the groups' lists stay theirs.
fn finish(mut gs: Groups, lists: Lists, t: &mut Table, r: &mut Report) {
    if gs.groups.is_empty() {
        return;
    }
    for (id, group) in std::mem::take(&mut gs.clients) {
        let mut c = Table::new();
        c.insert("name".into(), Value::String(format!("{id} (imported)")));
        c.insert("ids".into(), Value::Array(vec![Value::String(id)]));
        c.insert("group".into(), Value::String(group));
        push_array(t, "filtering", "client", c);
    }
    let global: Vec<i64> = (1..=existing_list_ids(t)).collect();
    for e in lists.entries {
        push_array(t, "filtering", "filter_list", e);
    }
    let any_lists = gs.groups.values().any(|g| g.contains_key("lists"));
    if any_lists {
        set(
            t,
            "filtering.lists",
            Value::Array(global.iter().map(|i| Value::Integer(*i)).collect()),
        );
    }
    for (net, g) in std::mem::take(&mut gs.network_group) {
        let grp = gs.group(&g);
        let nets = grp
            .entry("networks".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Value::Array(a) = nets {
            a.push(Value::String(net));
        }
    }
    let n = gs.groups.len();
    for (_, mut g) in gs.groups {
        if let Some(Value::Array(own)) = g.get_mut("lists") {
            let mut ids: Vec<i64> = global.clone();
            for id in own.iter().filter_map(Value::as_integer) {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
            *own = ids.into_iter().map(Value::Integer).collect();
        }
        if !g.contains_key("networks") {
            let name = g.get("name").and_then(|n| n.as_str()).unwrap_or_default();
            r.approximated(
                "apps",
                format!("group {name} has no networks: give clients this group to use it"),
            );
        }
        push_array(t, "filtering", "group", g);
    }
    r.mapped(
        "apps",
        format!("{n} filtering groups (each also gets the global block lists, as in Technitium)"),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comments_are_dropped_outside_strings() {
        let v = parse("// a\n{\"a\": \"http://x//y\", // b\n\"b\": 1}").unwrap();
        assert_eq!(v["a"], "http://x//y");
        assert_eq!(v["b"], 1);
    }

    #[test]
    fn networks_are_normalized() {
        assert_eq!(network("[::]/0"), "::/0");
        assert_eq!(network(" 10.0.0.0/8 "), "10.0.0.0/8");
        assert_eq!(network("[2001:db8::1]"), "2001:db8::1/128");
        assert_eq!(network("192.168.10.20"), "192.168.10.20/32");
    }
}
