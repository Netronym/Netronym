//! Turns Technitium app folders (`apps/<name>/dnsApp.config` and the files beside it) into
//! Netronym's settings sections, notification channels and data files.
//!
//! The Technitium importer uses it for a backup's `apps/` folders. The input structs keep "App"
//! in their names on purpose: they describe Technitium's apps.
//!
//! No note contains a secret: no passwords, tokens, URLs or file contents. Entries are named.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use netronym_proto::net::Subnet;
use serde::Deserialize;
use serde_json::Value;

use super::settings::{
    DnsblConfig, DnsblList, DnsblType, GEOIP_FILES, GeoGroup, GeoIpConfig, HealthCheckConfig,
    HealthCheckType, HealthChecksConfig, MaintenanceConfig, ZoneAlias, ZoneAliasesConfig,
    valid_file_name,
};
use crate::notifications::{
    ChannelConfig, ChannelType, EventConfig, NotificationsConfig, SmtpSecurity,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoteLevel {
    Mapped,
    Approximated,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub level: NoteLevel,
    /// `apps/<folder>`.
    pub area: String,
    pub message: String,
}

/// One folder under `apps/`.
pub struct AppFolderInput<'a> {
    pub name: &'a str,
    /// The text of `dnsApp.config`, when there is one.
    pub config: Option<&'a str>,
    /// The names of the other regular files in the folder.
    pub files: &'a [String],
}

/// A file to copy into the data folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileCopy {
    /// The app folder it comes from.
    pub folder: String,
    /// A name in that folder, or an absolute path.
    pub source: String,
    /// Relative to the data folder.
    pub dest: PathBuf,
}

#[derive(Debug, Default)]
pub struct Converted {
    pub health_checks: Option<HealthChecksConfig>,
    pub geoip: Option<GeoIpConfig>,
    pub dnsbl: Option<DnsblConfig>,
    pub zone_aliases: Option<ZoneAliasesConfig>,
    /// New notification channels (not the existing ones that are reused).
    pub channels: Vec<ChannelConfig>,
    /// Events to enable, by code.
    pub events: BTreeMap<String, EventConfig>,
    pub files: Vec<FileCopy>,
    pub notes: Vec<Note>,
}

/// Technitium's JSON allows a byte order mark and `//` comments.
pub fn parse_jsonc(text: &str) -> Result<Value, String> {
    serde_json::from_str(&strip_comments(text)).map_err(|e| e.to_string())
}

fn strip_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_string = false;
    let mut escaped = false;
    let mut chars = text.trim_start_matches('\u{feff}').chars().peekable();
    while let Some(c) = chars.next() {
        if in_string {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        if c == '"' {
            in_string = true;
            out.push(c);
        } else if c == '/' && chars.peek() == Some(&'/') {
            for n in chars.by_ref() {
                if n == '\n' {
                    out.push('\n');
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// A JSON object's members in document order.
struct Ordered(Vec<(String, Value)>);

impl<'de> Deserialize<'de> for Ordered {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Ordered;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut m: A,
            ) -> Result<Ordered, A::Error> {
                let mut v = Vec::new();
                while let Some((k, val)) = m.next_entry::<String, Value>()? {
                    v.push((k, val));
                }
                Ok(Ordered(v))
            }
        }
        d.deserialize_map(V)
    }
}

#[derive(Deserialize)]
struct GroupsDoc {
    groups: Option<Ordered>,
}

#[derive(Deserialize)]
struct AliasesDoc {
    #[serde(rename = "zoneAliases")]
    zone_aliases: Option<Ordered>,
}

/// The members of the object at the top-level `key`, in document order.
fn ordered(text: &str, key: &str) -> Result<Vec<(String, Value)>, String> {
    let text = strip_comments(text);
    let members = match key {
        "groups" => serde_json::from_str::<GroupsDoc>(&text).map(|d| d.groups),
        _ => serde_json::from_str::<AliasesDoc>(&text).map(|d| d.zone_aliases),
    };
    members
        .map(|m| m.map(|o| o.0).unwrap_or_default())
        .map_err(|e| e.to_string())
}

fn text(v: &Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn flag(v: &Value, key: &str, default: bool) -> bool {
    v.get(key).and_then(Value::as_bool).unwrap_or(default)
}

fn texts(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// What an old `apps` folder holds that the new version does not read and that has to be
/// entered again. Only looked at, never converted.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct OldAppSettings {
    /// The names of the health checks in Failover's configuration.
    pub health_checks: Vec<String>,
    /// The MaxMind databases in the Geo apps' folders.
    pub geoip_files: Vec<String>,
    /// DNSBL lists are configured, or the DNSBL folder holds files.
    pub dnsbl: bool,
    /// Zone aliases are configured.
    pub zone_aliases: bool,
    /// The Split Horizon app was installed; it is gone.
    pub split_horizon: bool,
    /// The Auto PTR app was installed; it is gone.
    pub auto_ptr: bool,
}

/// Reads what is worth re-entering from the old `<data_dir>/apps` folder `apps`.
pub fn read_old_app_settings(apps: &std::path::Path) -> OldAppSettings {
    let mut out = OldAppSettings::default();
    let Ok(entries) = std::fs::read_dir(apps) else {
        return out;
    };
    for entry in entries.flatten() {
        let folder = entry.path();
        if !folder.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_lowercase();
        let config = std::fs::read_to_string(folder.join("dnsApp.config")).ok();
        let config = meaningful(config.as_deref());
        let json = config.and_then(|c| parse_jsonc(c).ok());
        match name.as_str() {
            "failover" => {
                let checks = json
                    .as_ref()
                    .and_then(|v| v.get("healthChecks"))
                    .and_then(Value::as_array);
                out.health_checks
                    .extend(checks.into_iter().flatten().filter_map(|h| text(h, "name")));
            }
            "geo country" | "geo continent" | "geo distance" => {
                let files = std::fs::read_dir(&folder).into_iter().flatten().flatten();
                out.geoip_files.extend(
                    files
                        .map(|f| f.file_name().to_string_lossy().into_owned())
                        .filter(|f| GEOIP_FILES.contains(&f.as_str())),
                );
            }
            "dns block list (dnsbl)" => {
                let lists = json
                    .as_ref()
                    .and_then(|v| v.get("dnsBlockLists"))
                    .and_then(Value::as_array);
                let files = std::fs::read_dir(&folder).into_iter().flatten().flatten();
                let has_files = files
                    .filter(|f| !f.file_name().eq_ignore_ascii_case("dnsApp.config"))
                    .any(|f| f.path().is_file());
                out.dnsbl |= lists.is_some_and(|l| !l.is_empty()) || has_files;
            }
            "zone alias" => {
                let zones = json
                    .as_ref()
                    .and_then(|v| v.get("zoneAliases"))
                    .and_then(Value::as_object);
                out.zone_aliases |= zones.is_some_and(|z| {
                    z.values()
                        .any(|l| l.as_array().is_some_and(|l| !l.is_empty()))
                });
            }
            "split horizon" => out.split_horizon = true,
            "auto ptr" => out.auto_ptr = true,
            _ => {}
        }
    }
    out.health_checks.sort();
    out.health_checks.dedup();
    out.geoip_files.sort();
    out.geoip_files.dedup();
    out
}

/// A configuration that says something: not empty and not the `#...` placeholder text apps
/// without settings ship.
fn meaningful(config: Option<&str>) -> Option<&str> {
    config.filter(|c| !c.trim().is_empty() && !c.trim_start().starts_with('#'))
}

struct Ctx<'a> {
    out: Converted,
    area: String,
    existing: &'a NotificationsConfig,
}

impl Ctx<'_> {
    fn note(&mut self, level: NoteLevel, message: impl Into<String>) {
        self.out.notes.push(Note {
            level,
            area: self.area.clone(),
            message: message.into(),
        });
    }

    fn mapped(&mut self, message: impl Into<String>) {
        self.note(NoteLevel::Mapped, message);
    }

    fn approximated(&mut self, message: impl Into<String>) {
        self.note(NoteLevel::Approximated, message);
    }

    fn skipped(&mut self, message: impl Into<String>) {
        self.note(NoteLevel::Skipped, message);
    }

    /// Every channel there is: the existing ones and the ones made so far.
    fn channels(&self) -> impl Iterator<Item = &ChannelConfig> {
        self.existing
            .channels
            .iter()
            .chain(self.out.channels.iter())
    }

    /// `base`, or `base 2`, `base 3` ... when the name is taken.
    fn unique_channel_name(&self, base: &str) -> String {
        let taken: BTreeSet<String> = self.channels().map(|c| c.name.to_lowercase()).collect();
        if !taken.contains(&base.to_lowercase()) {
            return base.to_string();
        }
        (2..)
            .map(|n| format!("{base} {n}"))
            .find(|n| !taken.contains(&n.to_lowercase()))
            .unwrap_or_else(|| base.to_string())
    }
}

/// Converts the app folders. Folders are matched by name case-insensitively and processed in
/// sorted order; `existing` are the channels already configured (they are reused when they
/// fit).
pub fn convert(folders: &[AppFolderInput], existing: &NotificationsConfig) -> Converted {
    let mut sorted: Vec<&AppFolderInput> = folders.iter().collect();
    sorted.sort_by(|a, b| a.name.cmp(b.name));
    let mut cx = Ctx {
        out: Converted::default(),
        area: String::new(),
        existing,
    };
    let mut geoip = GeoIpConfig::default();
    let mut geo_seen = false;
    for f in &sorted {
        cx.area = format!("apps/{}", f.name);
        let config = f.config;
        match f.name.to_lowercase().as_str() {
            "failover" => failover(&mut cx, f),
            "geo country" | "geo continent" => {
                let country = f.name.eq_ignore_ascii_case("geo country");
                geo_groups(&mut cx, f, country, &mut geoip, &mut geo_seen);
            }
            "geo distance" => {
                geo_seen = true;
                if meaningful(config).is_some() {
                    cx.skipped("has no settings; its configuration is not carried over");
                } else if f.files.is_empty() {
                    cx.skipped("no configuration or files");
                }
            }
            "dns block list (dnsbl)" => dnsbl(&mut cx, f),
            "zone alias" => zone_alias(&mut cx, f),
            "split horizon" | "auto ptr" => cx.skipped(
                "no longer supported (use group or client rewrites and automatic PTR records); it is not imported",
            ),
            "weighted round robin" | "wild ip" | "what is my dns" | "no data" => {
                if meaningful(config).is_some() || !f.files.is_empty() {
                    cx.skipped("has no settings; its configuration and files are not carried over");
                } else {
                    cx.skipped("has no settings");
                }
            }
            _ => cx.skipped("not a Netronym record type"),
        }
    }
    if geo_seen {
        if !geoip.country_group.is_empty() || !geoip.continent_group.is_empty() {
            cx.out.geoip = Some(geoip);
        }
        geo_files(&mut cx, &sorted);
    }
    cx.out
}

/// What a health check says about its alerts, resolved.
struct AlertNames {
    email: Option<String>,
    hook: Option<String>,
}

struct EmailAlert {
    enabled: bool,
    to: Vec<String>,
    server: Option<String>,
    port: u16,
    security: SmtpSecurity,
    username: Option<String>,
    password: Option<String>,
    from: Option<String>,
    from_name: Option<String>,
}

fn default_port(s: SmtpSecurity) -> u16 {
    match s {
        SmtpSecurity::Tls => 465,
        SmtpSecurity::None => 25,
        SmtpSecurity::Starttls => 587,
    }
}

fn same_set(a: &[String], b: &[String]) -> bool {
    let set = |v: &[String]| -> BTreeSet<String> { v.iter().map(|s| s.to_lowercase()).collect() };
    set(a) == set(b)
}

fn failover(cx: &mut Ctx, f: &AppFolderInput) {
    let Some(config) = meaningful(f.config) else {
        cx.skipped("no configuration: the built-in health checks apply");
        return;
    };
    let v = match parse_jsonc(config) {
        Ok(v) => v,
        Err(e) => {
            cx.skipped(format!("the configuration is not JSON: {e}"));
            return;
        }
    };
    let mut emails: BTreeMap<String, EmailAlert> = BTreeMap::new();
    for e in v
        .get("emailAlerts")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let name = text(e, "name").unwrap_or_else(|| "default".into());
        let security = if flag(e, "smtpOverTls", false) {
            SmtpSecurity::Tls
        } else if flag(e, "startTls", false) {
            SmtpSecurity::Starttls
        } else {
            SmtpSecurity::None
        };
        emails.insert(
            name,
            EmailAlert {
                enabled: flag(e, "enabled", false),
                to: texts(e.get("alertTo")),
                server: text(e, "smtpServer"),
                port: e
                    .get("smtpPort")
                    .and_then(Value::as_u64)
                    .and_then(|p| u16::try_from(p).ok())
                    .unwrap_or(25),
                security,
                username: text(e, "username"),
                password: text(e, "password"),
                from: text(e, "mailFrom"),
                from_name: text(e, "mailFromName"),
            },
        );
    }
    let mut hooks: BTreeMap<String, (bool, Vec<String>)> = BTreeMap::new();
    for h in v
        .get("webHooks")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let name = text(h, "name").unwrap_or_else(|| "default".into());
        hooks.insert(name, (flag(h, "enabled", false), texts(h.get("urls"))));
    }
    for (name, e) in &emails {
        if !e.enabled {
            cx.skipped(format!(
                "e-mail alert '{name}' is disabled; not carried over"
            ));
        }
    }
    for (name, (enabled, _)) in &hooks {
        if !enabled {
            cx.skipped(format!("web hook '{name}' is disabled; not carried over"));
        }
    }

    // Health checks.
    let mut checks: Vec<HealthCheckConfig> = Vec::new();
    let mut alert_names: Vec<AlertNames> = Vec::new();
    let present = v.get("healthChecks").and_then(Value::as_array);
    for h in present.into_iter().flatten() {
        let name = text(h, "name").unwrap_or_else(|| "default".into());
        let kind = match text(h, "type")
            .unwrap_or_else(|| "tcp".into())
            .to_ascii_lowercase()
            .as_str()
        {
            "ping" => HealthCheckType::Ping,
            "tcp" => HealthCheckType::Tcp,
            "http" => HealthCheckType::Http,
            "https" => HealthCheckType::Https,
            other => {
                cx.skipped(format!(
                    "health check '{name}': the type {other:?} is not supported; the check is left out"
                ));
                continue;
            }
        };
        if checks.iter().any(|c| c.name.eq_ignore_ascii_case(&name)) {
            cx.skipped(format!(
                "health check '{name}' is listed twice; the first one is used"
            ));
            continue;
        }
        let mut number = |key: &str, default: u64| -> u64 {
            match h.get(key).and_then(Value::as_u64) {
                Some(0) => {
                    cx.approximated(format!("health check '{name}': {key} 0 became 1"));
                    1
                }
                Some(n) => n,
                None => default,
            }
        };
        let interval = number("interval", 60);
        let retries = u32::try_from(number("retries", 3)).unwrap_or(3);
        let timeout = number("timeout", 10);
        let port = match h.get("port").and_then(Value::as_u64) {
            Some(p) => match u16::try_from(p) {
                Ok(p) => Some(p),
                Err(_) => {
                    cx.skipped(format!(
                        "health check '{name}': the port is not a port number; the check is left out"
                    ));
                    continue;
                }
            },
            None => None,
        };
        let mut url = text(h, "url");
        if url.is_some() && !matches!(kind, HealthCheckType::Http | HealthCheckType::Https) {
            cx.approximated(format!(
                "health check '{name}': a url only goes with http and https checks; it is dropped"
            ));
            url = None;
        }
        if let Some(u) = &url {
            let lower = u.to_ascii_lowercase();
            if !(lower.starts_with("http://") || lower.starts_with("https://"))
                || super::urls::redact_url(u).is_none()
            {
                cx.skipped(format!(
                    "health check '{name}': the url is not an http(s) URL; the check is left out"
                ));
                continue;
            }
        }
        let email = text(h, "emailAlert").filter(|n| emails.get(n).is_some_and(|e| e.enabled));
        let hook = text(h, "webHook").filter(|n| hooks.get(n).is_some_and(|h| h.0));
        checks.push(HealthCheckConfig {
            name,
            kind,
            interval,
            retries,
            timeout,
            port,
            url,
            alerts: email.is_some() || hook.is_some(),
        });
        alert_names.push(AlertNames { email, hook });
    }

    // Maintenance networks.
    let mut maintenance: Vec<MaintenanceConfig> = Vec::new();
    let mut subnets: Vec<Subnet> = Vec::new();
    for m in v
        .get("underMaintenance")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let net = m
            .get("network")
            .map(|x| x.as_str().map_or_else(|| x.to_string(), str::to_string))
            .unwrap_or_default()
            .trim()
            .to_string();
        let enabled = m
            .get("enabled")
            .or_else(|| m.get("enable"))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let Ok(subnet) = net.parse::<Subnet>() else {
            cx.skipped(format!(
                "maintenance network {net:?} is not a network; it is left out"
            ));
            continue;
        };
        if subnets.contains(&subnet) {
            cx.skipped(format!(
                "maintenance network {net:?} is listed twice; the first one is used"
            ));
            continue;
        }
        subnets.push(subnet);
        maintenance.push(MaintenanceConfig {
            network: net,
            enabled,
        });
    }

    // Alerts → notification channels.
    let several_emails = alert_names
        .iter()
        .filter_map(|a| a.email.as_ref())
        .collect::<BTreeSet<_>>()
        .len()
        > 1;
    let mut email_channel: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut hook_channels: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut event_channels: Vec<String> = Vec::new();
    for a in &alert_names {
        let mut used: Vec<String> = Vec::new();
        if let Some(name) = &a.email {
            let ch = email_channel
                .entry(name.clone())
                .or_insert_with(|| email_to_channel(cx, name, &emails[name], several_emails))
                .clone();
            used.extend(ch);
        }
        if let Some(name) = &a.hook {
            if !hook_channels.contains_key(name) {
                let made = hook_to_channels(cx, name, &hooks[name].1);
                hook_channels.insert(name.clone(), made);
            }
            used.extend(hook_channels[name].clone());
        }
        for c in used {
            if !event_channels.contains(&c) {
                event_channels.push(c);
            }
        }
    }
    if event_channels.is_empty() {
        if !checks.is_empty() {
            cx.approximated(
                "no health check has an enabled e-mail alert or web hook, so the notification events are not enabled",
            );
        }
    } else {
        for code in ["health_check_down", "health_check_up"] {
            cx.out.events.insert(
                code.into(),
                EventConfig {
                    enabled: true,
                    channels: event_channels.clone(),
                },
            );
        }
        cx.mapped(format!(
            "alerts → the notification events health_check_down and health_check_up through {}",
            event_channels
                .iter()
                .map(|c| format!("\"{c}\""))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    cx.mapped(format!(
        "{} health checks and {} maintenance networks → [health_checks]",
        checks.len(),
        maintenance.len()
    ));
    cx.out.health_checks = Some(HealthChecksConfig {
        checks: present.map(|_| checks),
        maintenance,
    });
}

/// The channel that sends alert `name`'s e-mail: an existing one that fits, else a new one.
/// `None` when the alert cannot become a channel.
fn email_to_channel(cx: &mut Ctx, name: &str, e: &EmailAlert, several: bool) -> Option<String> {
    let (Some(server), Some(from)) = (e.server.clone(), e.from.clone()) else {
        cx.skipped(format!(
            "e-mail alert '{name}' has no server or sender address; not carried over"
        ));
        return None;
    };
    if e.to.is_empty() {
        cx.skipped(format!(
            "e-mail alert '{name}' has no recipients; not carried over"
        ));
        return None;
    }
    let fits = cx.channels().find(|c| {
        c.kind == ChannelType::Smtp
            && c.enabled
            && c.server
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case(&server))
            && c.port
                .unwrap_or(default_port(c.security.unwrap_or_default()))
                == e.port
            && c.security.unwrap_or_default() == e.security
            && same_set(&c.to, &e.to)
            && c.username == e.username
    });
    if let Some(c) = fits {
        let channel = c.name.clone();
        cx.approximated(format!(
            "e-mail alert '{name}' → existing channel '{channel}' (its sender is used)"
        ));
        return Some(channel);
    }
    let base = if several {
        format!("Health checks (e-mail: {name})")
    } else {
        "Health checks (e-mail)".to_string()
    };
    let channel_name = cx.unique_channel_name(&base);
    let mut ch = ChannelConfig::new(&channel_name, ChannelType::Smtp);
    ch.server = Some(server);
    if e.port != default_port(e.security) {
        ch.port = Some(e.port);
    }
    if e.security != SmtpSecurity::Starttls {
        ch.security = Some(e.security);
    }
    if let Some(u) = &e.username {
        ch.username = Some(u.clone());
        ch.password = e.password.clone();
    }
    ch.from = Some(from);
    ch.from_name = e.from_name.clone();
    ch.to = e.to.clone();
    cx.out.channels.push(ch);
    cx.mapped(format!(
        "e-mail alert '{name}' → notification channel \"{channel_name}\""
    ));
    Some(channel_name)
}

/// One webhook channel per URL of the web hook `name`.
fn hook_to_channels(cx: &mut Ctx, name: &str, urls: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for (i, url) in urls.iter().enumerate() {
        let lower = url.to_ascii_lowercase();
        if !(lower.starts_with("http://") || lower.starts_with("https://"))
            || super::urls::redact_url(url).is_none()
        {
            cx.skipped(format!(
                "web hook '{name}': URL {} is not an http(s) URL; not carried over",
                i + 1
            ));
            continue;
        }
        let fits = cx.channels().find(|c| {
            c.kind == ChannelType::Webhook
                && c.enabled
                && c.url.as_deref() == Some(url.as_str())
                && c.method
                    .as_deref()
                    .is_none_or(|m| m.eq_ignore_ascii_case("POST"))
                && c.headers.is_empty()
        });
        if let Some(c) = fits {
            let channel = c.name.clone();
            cx.mapped(format!(
                "web hook '{name}' URL {} → existing channel '{channel}'",
                i + 1
            ));
            out.push(channel);
            continue;
        }
        let channel_name = cx.unique_channel_name("Health checks (webhook)");
        let mut ch = ChannelConfig::new(&channel_name, ChannelType::Webhook);
        ch.url = Some(url.clone());
        ch.method = Some("POST".into());
        cx.out.channels.push(ch);
        cx.mapped(format!(
            "web hook '{name}' URL {} → notification channel \"{channel_name}\"",
            i + 1
        ));
        cx.approximated(format!(
            "web hook '{name}': the payload is Netronym's notification JSON, not Technitium's"
        ));
        out.push(channel_name);
    }
    out
}

fn geo_groups(
    cx: &mut Ctx,
    f: &AppFolderInput,
    country: bool,
    geoip: &mut GeoIpConfig,
    seen: &mut bool,
) {
    *seen = true;
    let Some(config) = meaningful(f.config) else {
        if f.files.is_empty() {
            cx.skipped("no configuration or files");
        }
        return;
    };
    let groups = match ordered(config, "groups") {
        Ok(g) => g,
        Err(e) => {
            cx.skipped(format!("the configuration is not JSON: {e}"));
            return;
        }
    };
    let mut n = 0;
    for (name, members) in groups {
        let mut list = Vec::new();
        for m in members.as_array().into_iter().flatten() {
            match m.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                Some(s) => list.push(s.to_string()),
                None => cx.approximated(format!(
                    "group '{name}': a member that is not text was dropped"
                )),
            }
        }
        if list.is_empty() {
            cx.skipped(format!("group '{name}' has no members; it is left out"));
            continue;
        }
        let g = GeoGroup {
            name: name.clone(),
            members: list,
        };
        if country {
            geoip.country_group.push(g);
        } else {
            geoip.continent_group.push(g);
        }
        n += 1;
    }
    cx.mapped(format!(
        "{n} groups → [[geoip.{}]] (in the same order)",
        if country {
            "country_group"
        } else {
            "continent_group"
        }
    ));
}

/// MaxMind databases of the three Geo apps → `geoip/`; the first folder with a name wins.
fn geo_files(cx: &mut Ctx, sorted: &[&AppFolderInput]) {
    let mut taken: BTreeMap<String, String> = BTreeMap::new();
    for app in ["Geo Country", "Geo Continent", "Geo Distance"] {
        let Some(f) = sorted.iter().find(|f| f.name.eq_ignore_ascii_case(app)) else {
            continue;
        };
        cx.area = format!("apps/{}", f.name);
        let mut files: Vec<&String> = f.files.iter().collect();
        files.sort();
        for file in files {
            if !GEOIP_FILES.contains(&file.as_str()) {
                cx.skipped(format!(
                    "file '{file}' is not one of the databases Netronym reads; not copied"
                ));
                continue;
            }
            if let Some(first) = taken.get(file) {
                cx.skipped(format!(
                    "file '{file}' is also in the folder '{first}', whose copy is used"
                ));
                continue;
            }
            taken.insert(file.clone(), f.name.to_string());
            cx.out.files.push(FileCopy {
                folder: f.name.to_string(),
                source: file.clone(),
                dest: PathBuf::from("geoip").join(file),
            });
            cx.mapped(format!("database '{file}' → geoip/{file}"));
        }
    }
}

/// `name` for use as a file name in `dnsbl/`: other characters become `-`. The flag says
/// whether anything changed.
fn plain_file_name(name: &str) -> (String, bool) {
    let mut out: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    if out.starts_with('.') {
        out.replace_range(..1, "-");
    }
    out.truncate(128);
    let changed = out != name;
    (out, changed)
}

fn dnsbl(cx: &mut Ctx, f: &AppFolderInput) {
    let mut lists: Vec<DnsblList> = Vec::new();
    let mut copies: Vec<FileCopy> = Vec::new();
    if let Some(config) = meaningful(f.config) {
        match parse_jsonc(config) {
            Err(e) => cx.skipped(format!("the configuration is not JSON: {e}")),
            Ok(v) => {
                for item in v
                    .get("dnsBlockLists")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    if let Some((list, copy)) = dnsbl_list(cx, f, item, &lists) {
                        lists.push(list);
                        copies.extend(copy);
                    }
                }
            }
        }
    }
    let mut others: Vec<&String> = f.files.iter().collect();
    others.sort();
    for file in others {
        if file.eq_ignore_ascii_case("dnsApp.config") {
            continue;
        }
        if !valid_file_name(file) {
            cx.skipped(format!(
                "file '{file}' has a name Netronym does not take; not copied"
            ));
        } else if !copies.iter().any(|c| c.source == *file) {
            copies.push(FileCopy {
                folder: f.name.to_string(),
                source: file.clone(),
                dest: PathBuf::from("dnsbl").join(file),
            });
        }
    }
    for c in copies {
        if !cx.out.files.iter().any(|o| o.dest == c.dest) {
            cx.out.files.push(c);
        }
    }
    if !lists.is_empty() {
        cx.mapped(format!("{} lists → [[dnsbl.list]]", lists.len()));
        cx.out.dnsbl = Some(DnsblConfig { list: lists });
    }
}

/// One `dnsBlockLists` entry: the list and the file to copy for it.
fn dnsbl_list(
    cx: &mut Ctx,
    f: &AppFolderInput,
    item: &Value,
    done: &[DnsblList],
) -> Option<(DnsblList, Option<FileCopy>)> {
    let Some(name) = text(item, "name") else {
        cx.skipped("a list without a name is left out");
        return None;
    };
    if done.iter().any(|l| l.name.eq_ignore_ascii_case(&name)) {
        cx.skipped(format!(
            "list '{name}' is listed twice; the first one is used"
        ));
        return None;
    }
    let kind = match text(item, "type")
        .unwrap_or_else(|| "ip".into())
        .to_ascii_lowercase()
        .as_str()
    {
        "ip" => DnsblType::Ip,
        "domain" => DnsblType::Domain,
        other => {
            cx.skipped(format!(
                "list '{name}': the type {other:?} is not supported; the list is left out"
            ));
            return None;
        }
    };
    let response_a = match text(item, "responseA") {
        Some(a) => match a.parse() {
            Ok(a) => Some(a),
            Err(_) => {
                cx.skipped(format!(
                    "list '{name}': responseA is not an IPv4 address; the list is left out"
                ));
                return None;
            }
        },
        None => None,
    };
    let response_txt = text(item, "responseTXT");
    if response_txt.as_ref().is_some_and(|t| t.len() > 255) {
        cx.skipped(format!(
            "list '{name}': responseTXT is longer than 255 bytes; the list is left out"
        ));
        return None;
    }
    let Some(path) = text(item, "blockListFile") else {
        cx.skipped(format!(
            "list '{name}' has no blockListFile; it is left out"
        ));
        return None;
    };
    let absolute =
        path.starts_with('/') || path.starts_with('\\') || path.chars().nth(1) == Some(':');
    let (source, base) = if absolute {
        let base = path
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default()
            .to_string();
        (path.clone(), base)
    } else {
        let parts: Vec<&str> = path.split(['/', '\\']).filter(|p| !p.is_empty()).collect();
        if parts.is_empty() || parts.contains(&"..") {
            cx.skipped(format!(
                "list '{name}': blockListFile points outside the app folder; the list is left out"
            ));
            return None;
        }
        (parts.join("/"), parts[parts.len() - 1].to_string())
    };
    let (file, renamed) = plain_file_name(&base);
    if file.is_empty() || !valid_file_name(&file) {
        cx.skipped(format!(
            "list '{name}': the file name is not usable; the list is left out"
        ));
        return None;
    }
    if renamed {
        cx.approximated(format!(
            "list '{name}': the file is named '{file}' in dnsbl/ (characters Netronym does not take became '-')"
        ));
    }
    let dest = PathBuf::from("dnsbl").join(&file);
    let existing = cx.out.files.iter().find(|c| c.dest == dest);
    let copy = match existing {
        Some(c) if c.source == source && c.folder == f.name => None,
        Some(_) => {
            cx.approximated(format!(
                "list '{name}': another file is already copied to dnsbl/{file}; check this list's file"
            ));
            None
        }
        None => Some(FileCopy {
            folder: f.name.to_string(),
            source,
            dest,
        }),
    };
    Some((
        DnsblList {
            name,
            kind,
            enabled: flag(item, "enabled", true),
            response_a,
            response_txt,
            file,
        },
        copy,
    ))
}

fn zone_alias(cx: &mut Ctx, f: &AppFolderInput) {
    let Some(config) = meaningful(f.config) else {
        cx.skipped("no configuration");
        return;
    };
    let v = match parse_jsonc(config) {
        Ok(v) => v,
        Err(e) => {
            cx.skipped(format!("the configuration is not JSON: {e}"));
            return;
        }
    };
    let members = match ordered(config, "zoneAliases") {
        Ok(m) => m,
        Err(e) => {
            cx.skipped(format!("the configuration is not JSON: {e}"));
            return;
        }
    };
    let enabled = flag(&v, "enableAliasing", true);
    if v.get("appPreference")
        .and_then(Value::as_u64)
        .is_some_and(|p| p != 10)
    {
        cx.approximated("appPreference is fixed at 10 in Netronym");
    }
    let mut aliases = Vec::new();
    for (zone, list) in members {
        for a in list.as_array().into_iter().flatten() {
            if let Some(alias) = a.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                aliases.push(ZoneAlias {
                    name: alias.to_string(),
                    zone: zone.clone(),
                    enabled,
                });
            }
        }
    }
    if aliases.is_empty() {
        cx.skipped("no aliases");
        return;
    }
    cx.mapped(format!(
        "{} aliases → [[zone_aliases.alias]]",
        aliases.len()
    ));
    cx.out.zone_aliases = Some(ZoneAliasesConfig { alias: aliases });
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAILOVER: &str = r#"{
      "healthChecks": [
        {"name": "ping", "type": "ping", "emailAlert": "default", "webHook": "default"},
        {"name": "tcp443", "type": "tcp", "port": 443, "emailAlert": "default", "webHook": "default"},
        {"name": "tcp8006", "type": "tcp", "interval": 30, "port": 8006, "emailAlert": "default", "webHook": "default"},
        {"name": "https", "type": "https", "url": null, "emailAlert": "default", "webHook": "default"},
        {"name": "site", "type": "https", "url": "https://www.example.com", "emailAlert": "default", "webHook": "default"}
      ],
      "emailAlerts": [{"name": "default", "enabled": true, "alertTo": ["admin@home.example"],
        "smtpServer": "mail.home.example", "smtpPort": 25, "startTls": false, "smtpOverTls": false,
        "username": null, "password": null, "mailFrom": "technitium@home.example",
        "mailFromName": "DNS Server Alert"}],
      "webHooks": [{"name": "default", "enabled": false, "urls": ["https://webhooks.example.com/default"]}],
      "underMaintenance": [{"network": "192.168.10.2/32", "enabled": false}, {"network": "10.1.1.0/24", "enabled": false}]
    }"#;

    const DNSBL: &str = r#"{"dnsBlockLists": [
      {"name": "ipblocklist1", "type": "ip", "enabled": true, "responseA": "127.0.0.2",
       "responseTXT": "https://example.com/dnsbl?ip={ip}", "blockListFile": "ip-blocklist.txt"},
      {"name": "domainblocklist1", "type": "domain", "enabled": true, "responseA": "127.0.0.2",
       "responseTXT": "https://example.com/dnsbl?domain={domain}", "blockListFile": "domain-blocklist.txt"}]}"#;

    /// Notifications with an SMTP channel the Failover e-mail alert above can reuse.
    fn existing() -> NotificationsConfig {
        let mut smtp = ChannelConfig::new("Mail", ChannelType::Smtp);
        smtp.server = Some("MAIL.home.example".into());
        smtp.security = Some(SmtpSecurity::None);
        smtp.from = Some("netronym@home.example".into());
        smtp.to = vec!["Admin@home.example".into()];
        NotificationsConfig {
            channels: vec![smtp],
            ..NotificationsConfig::default()
        }
    }

    fn input<'a>(
        name: &'a str,
        config: Option<&'a str>,
        files: &'a [String],
    ) -> AppFolderInput<'a> {
        AppFolderInput {
            name,
            config,
            files,
        }
    }

    fn run(folders: &[AppFolderInput]) -> Converted {
        convert(folders, &NotificationsConfig::default())
    }

    fn all_notes(c: &Converted) -> String {
        c.notes
            .iter()
            .map(|n| n.message.clone())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn a_typical_install_converts_as_planned() {
        let (failover, dnsbl, split) = (FAILOVER, DNSBL, "{\"appPreference\": 40}");
        let dnsbl_files = vec![
            "domain-blocklist.txt".to_string(),
            "ip-blocklist.txt".to_string(),
        ];
        let c = convert(
            &[
                input("Failover", Some(failover), &[]),
                input("DNS Block List (DNSBL)", Some(dnsbl), &dnsbl_files),
                input("Split Horizon", Some(split), &[]),
            ],
            &existing(),
        );
        let h = c.health_checks.as_ref().unwrap();
        let checks = h.effective_checks();
        type Summary = (String, HealthCheckType, Option<u16>, Option<String>, bool);
        let summary: Vec<Summary> = checks
            .iter()
            .map(|c| (c.name.clone(), c.kind, c.port, c.url.clone(), c.alerts))
            .collect();
        let t = |n: &str, k, p, u: Option<&str>| (n.to_string(), k, p, u.map(str::to_string), true);
        assert_eq!(
            summary,
            vec![
                t("ping", HealthCheckType::Ping, None, None),
                t("tcp443", HealthCheckType::Tcp, Some(443), None),
                t("tcp8006", HealthCheckType::Tcp, Some(8006), None),
                t("https", HealthCheckType::Https, None, None),
                t(
                    "site",
                    HealthCheckType::Https,
                    None,
                    Some("https://www.example.com")
                ),
            ]
        );
        assert_eq!(
            checks.iter().map(|c| c.interval).collect::<Vec<_>>(),
            [60, 60, 30, 60, 60]
        );
        assert!(checks.iter().all(|c| (c.retries, c.timeout) == (3, 10)));
        assert_eq!(
            h.maintenance,
            vec![
                MaintenanceConfig {
                    network: "192.168.10.2/32".into(),
                    enabled: false
                },
                MaintenanceConfig {
                    network: "10.1.1.0/24".into(),
                    enabled: false
                },
            ]
        );
        assert!(
            c.channels.is_empty(),
            "the e-mail alert reuses the Mail channel"
        );
        assert_eq!(
            c.events.keys().collect::<Vec<_>>(),
            ["health_check_down", "health_check_up"]
        );
        for e in c.events.values() {
            assert_eq!(
                e,
                &EventConfig {
                    enabled: true,
                    channels: vec!["Mail".into()]
                }
            );
        }
        let d = c.dnsbl.as_ref().unwrap();
        assert_eq!(d.list.len(), 2);
        assert_eq!(d.list[0].file, "ip-blocklist.txt");
        assert_eq!(d.list[1].kind, DnsblType::Domain);
        assert_eq!(
            c.files.iter().map(|f| f.dest.clone()).collect::<Vec<_>>(),
            [
                PathBuf::from("dnsbl/ip-blocklist.txt"),
                PathBuf::from("dnsbl/domain-blocklist.txt")
            ]
        );
        assert!(c.geoip.is_none() && c.zone_aliases.is_none());
        let skipped = |needle: &str| {
            c.notes
                .iter()
                .any(|n| n.level == NoteLevel::Skipped && n.message.contains(needle))
        };
        assert!(skipped("no longer supported"));
        assert!(skipped("web hook 'default' is disabled"));
        let text = all_notes(&c);
        assert!(
            text.contains("existing channel 'Mail' (its sender is used)"),
            "{text}"
        );
        assert!(
            !text.to_lowercase().contains("password") && !text.contains('?'),
            "{text}"
        );
    }

    #[test]
    fn without_channels_an_email_channel_is_made() {
        let c = run(&[input("failover", Some(FAILOVER), &[])]);
        assert_eq!(c.channels.len(), 1);
        let ch = &c.channels[0];
        assert_eq!(ch.name, "Health checks (e-mail)");
        assert_eq!(ch.kind, ChannelType::Smtp);
        assert_eq!(ch.security, Some(SmtpSecurity::None));
        assert_eq!(ch.port, None);
        assert_eq!(ch.username, None);
        assert_eq!(ch.from.as_deref(), Some("technitium@home.example"));
        assert_eq!(ch.from_name.as_deref(), Some("DNS Server Alert"));
        assert_eq!(ch.to, ["admin@home.example"]);
        assert_eq!(
            c.events["health_check_up"].channels,
            ["Health checks (e-mail)"]
        );
        let n = NotificationsConfig {
            channels: c.channels.clone(),
            events: c.events.clone(),
            ..NotificationsConfig::default()
        };
        n.validate(&[]).unwrap();
    }

    #[test]
    fn a_web_hook_url_becomes_a_channel_without_leaking_its_query() {
        let config = r#"{"healthChecks":[{"name":"p","type":"ping","webHook":"h"}],
            "emailAlerts":[],"webHooks":[{"name":"h","enabled":true,"urls":["https://hooks.example/x?token=x"]}]}"#;
        let c = run(&[input("Failover", Some(config), &[])]);
        assert_eq!(c.channels.len(), 1);
        assert_eq!(c.channels[0].kind, ChannelType::Webhook);
        assert_eq!(
            c.channels[0].url.as_deref(),
            Some("https://hooks.example/x?token=x")
        );
        assert_eq!(c.channels[0].name, "Health checks (webhook)");
        let text = all_notes(&c);
        assert!(
            !text.contains("token=x") && text.contains("not Technitium's"),
            "{text}"
        );
    }

    #[test]
    fn alerts_that_are_off_enable_no_events() {
        let config = r#"{"healthChecks":[{"name":"p","type":"ping","emailAlert":"a"}],
            "emailAlerts":[{"name":"a","enabled":false,"smtpServer":"s","mailFrom":"a@b.example","alertTo":["c@d.example"]}],"webHooks":[]}"#;
        let c = run(&[input("Failover", Some(config), &[])]);
        assert!(c.events.is_empty() && c.channels.is_empty());
        assert!(!c.health_checks.unwrap().effective_checks()[0].alerts);
    }

    #[test]
    fn geo_groups_keep_their_document_order() {
        let country = r#"{"groups": {"zeta": ["PL"], "alpha": ["SG", "AS1234"], "mid": []}}"#;
        let continent = r#"// c
            {"groups": {"b": ["NA"], "a": ["EU", 5]}}"#;
        let files = vec!["GeoLite2-Country.mmdb".to_string(), "other.bin".to_string()];
        let dup = vec!["GeoLite2-Country.mmdb".to_string()];
        let c = run(&[
            input("Geo Country", Some(country), &files),
            input("Geo Continent", Some(continent), &dup),
        ]);
        let g = c.geoip.clone().unwrap();
        assert_eq!(
            g.country_group
                .iter()
                .map(|g| g.name.as_str())
                .collect::<Vec<_>>(),
            ["zeta", "alpha"]
        );
        assert_eq!(g.country_group[1].members, ["SG", "AS1234"]);
        assert_eq!(
            g.continent_group
                .iter()
                .map(|g| g.name.as_str())
                .collect::<Vec<_>>(),
            ["b", "a"]
        );
        assert_eq!(g.continent_group[1].members, ["EU"]);
        assert_eq!(c.files.len(), 1, "the first folder's database wins");
        assert_eq!(c.files[0].folder, "Geo Country");
        let text = all_notes(&c);
        assert!(
            text.contains("other.bin") && text.contains("also in the folder"),
            "{text}"
        );
    }

    #[test]
    fn dnsbl_files_are_found_by_absolute_path_and_renamed_when_needed() {
        let config = r#"{"dnsBlockLists":[
            {"name":"a","type":"ip","blockListFile":"/srv/lists/my list.txt"},
            {"name":"b","type":"domain","responseA":"127.0.0.9","blockListFile":"sub/dom.txt"},
            {"name":"bad","responseA":"nope","blockListFile":"x.txt"},
            {"name":"out","blockListFile":"../x.txt"}]}"#;
        let files = vec!["extra.txt".to_string(), "bad name.txt".to_string()];
        let c = run(&[input("DNS Block List (DNSBL)", Some(config), &files)]);
        let d = c.dnsbl.clone().unwrap();
        assert_eq!(d.list.len(), 2);
        assert_eq!(d.list[0].file, "my-list.txt");
        assert_eq!(d.list[1].response_a, Some("127.0.0.9".parse().unwrap()));
        let copies: Vec<(String, String)> = c
            .files
            .iter()
            .map(|f| (f.source.clone(), f.dest.display().to_string()))
            .collect();
        assert_eq!(
            copies,
            [
                (
                    "/srv/lists/my list.txt".to_string(),
                    "dnsbl/my-list.txt".to_string()
                ),
                ("sub/dom.txt".to_string(), "dnsbl/dom.txt".to_string()),
                ("extra.txt".to_string(), "dnsbl/extra.txt".to_string()),
            ]
        );
        let text = all_notes(&c);
        assert!(
            text.contains("'bad'") && text.contains("'out'") && text.contains("bad name.txt"),
            "{text}"
        );
    }

    #[test]
    fn disabled_aliasing_gives_disabled_aliases() {
        let config = r#"{"appPreference": 40, "enableAliasing": false,
            "zoneAliases": {"example.com": ["a.test", "b.test"], "other.example": ["c.test"]}}"#;
        let c = run(&[input("Zone Alias", Some(config), &[])]);
        let a = c.zone_aliases.clone().unwrap().alias;
        assert_eq!(a.len(), 3);
        assert!(a.iter().all(|a| !a.enabled));
        assert_eq!(
            (a[0].name.as_str(), a[0].zone.as_str()),
            ("a.test", "example.com")
        );
        assert!(all_notes(&c).contains("fixed at 10"));
    }

    #[test]
    fn unsupported_and_settingless_apps_are_skipped() {
        let c = run(&[
            input("Auto PTR", Some("{}"), &[]),
            input("Mystery App", Some("{}"), &[]),
            input("Wild IP", Some("{\"x\": 1}"), &[]),
            input("What Is My Dns", Some("#This app requires no config."), &[]),
        ]);
        assert!(c.health_checks.is_none() && c.channels.is_empty() && c.files.is_empty());
        assert_eq!(c.notes.len(), 4);
        assert!(c.notes.iter().all(|n| n.level == NoteLevel::Skipped));
        let text = all_notes(&c);
        assert!(
            text.contains("no longer supported") && text.contains("not a Netronym record type")
        );
        assert!(text.contains("has no settings"));
    }

    #[test]
    fn comments_and_a_byte_order_mark_are_accepted() {
        let v = parse_jsonc("\u{feff}// a\n{\"a\": \"http://x//y\", // b\n\"b\": 1}").unwrap();
        assert_eq!(v["a"], "http://x//y");
        assert_eq!(v["b"], 1);
        assert!(parse_jsonc("{").is_err());
    }
}
