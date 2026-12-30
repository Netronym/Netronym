//! Device names from routers, DHCP servers and lease files (`[[runtime_clients.source]]`): when
//! another device hands out the addresses, its client list names them, and its MAC addresses let
//! `[[filtering.client]]` identifiers that are MAC addresses match.
//!
//! ```toml
//! [[runtime_clients.source]]
//! name = "home"                       # unique; shown with the names it gives
//! type = "unifi"                      # technitium, unifi, opnsense, mikrotik, fritzbox, lease_file
//! url = "https://192.168.1.1"
//! api_key = "..."                     # secrets: api_key, api_secret, password, token
//! networks = ["192.168.1.0/24"]       # only these addresses are used (default: all)
//! refresh_seconds = 300               # at least 30
//! tls_verify = true                   # false: any certificate (self-signed routers)
//! tls_ca = "/etc/netronym/udm.pem"    # or trust this CA, or exactly this certificate
//! ```
//!
//! Each enabled source is read on its own interval in the background (a lease file also when it
//! changes); a read that fails keeps the last good list and is tried again within a minute.
//! Sources are read by each node for itself (they are not shared in a cluster).
//!
//! Adapted from TelltaleDNS `crates/telltale/src/routers.rs` and
//! `crates/telltale/src/routers/fritzbox.rs` (Apache-2.0 OR MIT; used here under the MIT license, see NOTICE): the FRITZ!Box Digest sign-in
//! (`fritzbox.rs`) and the choice of UniFi and OPNsense fields.

mod fritzbox;
mod lease_file;
mod mikrotik;
mod opnsense;
mod technitium;
mod unifi;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use netronym_client::http::{HttpSettings, Response};
use netronym_proto::net::Subnet;
use serde::{Deserialize, Serialize};

use super::Mac;

const REDACTED: &str = crate::reload::REDACTED;

/// The keys of [`SourceConfig`] holding secrets.
pub const SECRET_FIELDS: &[&str] = &["api_key", "api_secret", "password", "token"];
/// The default time between two reads.
pub const DEFAULT_REFRESH: u64 = 300;
/// The shortest allowed time between two reads.
pub const MIN_REFRESH: u64 = 30;
/// How soon a read that failed is tried again (at most the refresh interval).
pub const RETRY: Duration = Duration::from_secs(60);
/// Failed reads in a row before a server message says so.
pub const FAILURES_REPORTED: u32 = 3;
/// How often lease files are checked for changes.
const FILE_CHECK: Duration = Duration::from_secs(5);
/// The time one read may take.
const TIMEOUT: Duration = Duration::from_secs(30);
/// The largest answer or lease file read.
const MAX_ANSWER: usize = 16 << 20;
/// The most entries one source gives.
const MAX_ENTRIES: usize = 16384;
/// The longest name kept.
const MAX_NAME: usize = 253;

fn yes() -> bool {
    true
}

fn is_true(b: &bool) -> bool {
    *b
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum SourceType {
    /// Technitium DNS Server's DHCP leases (HTTP API).
    Technitium,
    /// A UniFi OS console or UniFi Network application's clients.
    Unifi,
    /// OPNsense DHCP leases (Kea, ISC or Dnsmasq).
    Opnsense,
    /// MikroTik RouterOS 7 DHCP leases (REST API).
    Mikrotik,
    /// AVM FRITZ!Box hosts (TR-064).
    Fritzbox,
    /// A local lease file (dnsmasq, ISC dhcpd, Kea).
    LeaseFile,
}

impl SourceType {
    pub fn name(self) -> &'static str {
        match self {
            SourceType::Technitium => "technitium",
            SourceType::Unifi => "unifi",
            SourceType::Opnsense => "opnsense",
            SourceType::Mikrotik => "mikrotik",
            SourceType::Fritzbox => "fritzbox",
            SourceType::LeaseFile => "lease_file",
        }
    }

    /// The type-specific fields it takes.
    fn fields(self) -> &'static [&'static str] {
        const TLS: [&str; 2] = ["tls_verify", "tls_ca"];
        match self {
            SourceType::Technitium => &["url", "token", TLS[0], TLS[1]],
            SourceType::Unifi => &[
                "url", "api_key", "username", "password", "site", TLS[0], TLS[1],
            ],
            SourceType::Opnsense => &["url", "api_key", "api_secret", "dhcp", TLS[0], TLS[1]],
            SourceType::Mikrotik | SourceType::Fritzbox => {
                &["url", "username", "password", TLS[0], TLS[1]]
            }
            SourceType::LeaseFile => &["path", "format"],
        }
    }
}

/// Which DHCP server an OPNsense box runs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum OpnsenseDhcp {
    /// Whichever has leases.
    #[default]
    Auto,
    Kea,
    Isc,
    Dnsmasq,
}

/// The format of a lease file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum LeaseFormat {
    /// Told from the contents.
    #[default]
    Auto,
    /// dnsmasq (`/var/lib/misc/dnsmasq.leases`, OpenWrt `/tmp/dhcp.leases`).
    Dnsmasq,
    /// ISC dhcpd (`dhcpd.leases`).
    Isc,
    /// Kea's memfile (CSV).
    Kea,
}

/// A `[[runtime_clients.source]]`. Which fields apply depends on `type`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct SourceConfig {
    /// Unique; names the source in the client list and its status.
    pub name: String,
    #[serde(rename = "type")]
    pub kind: SourceType,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// The router or server (`https://192.168.1.1`); not lease_file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// unifi: an API key (`X-API-KEY`); opnsense: the API key (secret).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    /// opnsense: the API secret (secret).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_secret: Option<String>,
    /// unifi (without an API key), mikrotik, fritzbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// With `username` (secret).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// technitium: an API token (secret).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// unifi: the site (default `default`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    /// opnsense: the DHCP server (default `auto`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcp: Option<OpnsenseDhcp>,
    /// lease_file: the file (relative: to the configuration file's folder).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// lease_file: its format (default `auto`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<LeaseFormat>,
    /// Only addresses in these networks are used (default: all).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
    /// Seconds between reads (default 300, at least 30).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_seconds: Option<u64>,
    /// Check the certificate (default true); false accepts any, for self-signed routers.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub tls_verify: bool,
    /// A PEM file: its CA certificates are trusted, and a router certificate that is an exact
    /// copy of one in it is accepted whatever its names and dates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca: Option<String>,
}

/// Where a source's URL points: scheme, host (lower case) and port (the scheme's default when
/// the URL has none). None without a URL or when it isn't one.
fn url_endpoint(url: Option<&str>) -> Option<(String, String, u16)> {
    let u = url::Url::parse(url?.trim()).ok()?;
    Some((
        u.scheme().to_ascii_lowercase(),
        u.host_str()?.to_ascii_lowercase(),
        u.port_or_known_default()?,
    ))
}

/// How a source reaches its router: its URL, whether it checks the certificate, and `tls_ca`.
pub type Destination<'a> = (Option<&'a str>, bool, Option<&'a str>);

/// Whether secrets saved for a source reaching `old` may go to one reaching `new`: the same
/// scheme, host and port, and the same certificate checking (a secret does not follow a source
/// to plain http or a weaker TLS setting).
pub fn same_destination(old: Destination, new: Destination) -> bool {
    url_endpoint(old.0) == url_endpoint(new.0) && old.1 == new.1 && old.2 == new.2
}

fn need<'a>(v: &'a Option<String>, field: &str) -> Result<&'a str, String> {
    v.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("{field} is missing"))
}

impl SourceConfig {
    /// An enabled source of `kind` without settings.
    pub fn new(name: &str, kind: SourceType) -> SourceConfig {
        SourceConfig {
            name: name.into(),
            kind,
            enabled: true,
            url: None,
            api_key: None,
            api_secret: None,
            username: None,
            password: None,
            token: None,
            site: None,
            dhcp: None,
            path: None,
            format: None,
            networks: Vec::new(),
            refresh_seconds: None,
            tls_verify: true,
            tls_ca: None,
        }
    }

    fn present_fields(&self) -> Vec<&'static str> {
        [
            ("url", self.url.is_some()),
            ("api_key", self.api_key.is_some()),
            ("api_secret", self.api_secret.is_some()),
            ("username", self.username.is_some()),
            ("password", self.password.is_some()),
            ("token", self.token.is_some()),
            ("site", self.site.is_some()),
            ("dhcp", self.dhcp.is_some()),
            ("path", self.path.is_some()),
            ("format", self.format.is_some()),
            ("tls_verify", !self.tls_verify),
            ("tls_ca", self.tls_ca.is_some()),
        ]
        .into_iter()
        .filter(|(_, present)| *present)
        .map(|(f, _)| f)
        .collect()
    }

    /// Checks the fields `type` needs and refuses the ones it doesn't take.
    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() || self.name.trim() != self.name || self.name.len() > 64 {
            return Err(
                "a device name source needs a name (at most 64 characters, without spaces around it)"
                    .into(),
            );
        }
        let err = |m: String| format!("device name source {:?}: {m}", self.name);
        let allowed = self.kind.fields();
        if let Some(f) = self
            .present_fields()
            .into_iter()
            .find(|f| !allowed.contains(f))
        {
            return Err(err(format!(
                "{f} does not apply to type {}",
                self.kind.name()
            )));
        }
        self.check().map_err(err)
    }

    fn check(&self) -> Result<(), String> {
        for n in &self.networks {
            n.parse::<Subnet>()
                .map_err(|_| format!("networks: {n:?} is not a network"))?;
        }
        if let Some(r) = self.refresh_seconds
            && !(MIN_REFRESH..=86400).contains(&r)
        {
            return Err(format!(
                "refresh_seconds must be {MIN_REFRESH}-86400 (not {r})"
            ));
        }
        if self.kind == SourceType::LeaseFile {
            need(&self.path, "path")?;
            return Ok(());
        }
        let url = need(&self.url, "url")?;
        let parsed = match url::Url::parse(url) {
            Ok(u) if matches!(u.scheme(), "http" | "https") && u.host_str().is_some() => u,
            _ => return Err("url is not an http(s) URL".into()),
        };
        if parsed.query().is_some() || parsed.fragment().is_some() || !parsed.username().is_empty()
        {
            return Err("url takes no query, fragment or credentials".into());
        }
        if parsed.scheme() == "http" && (!self.tls_verify || self.tls_ca.is_some()) {
            return Err("tls_verify and tls_ca apply to https:// URLs".into());
        }
        if !self.tls_verify && self.tls_ca.is_some() {
            return Err("use tls_ca or tls_verify = false, not both".into());
        }
        if self.username.is_some() != self.password.is_some() {
            return Err("username and password go together".into());
        }
        match self.kind {
            SourceType::Technitium => {
                need(&self.token, "token")?;
            }
            SourceType::Unifi => {
                if self.api_key.is_some() == self.username.is_some() {
                    return Err("give api_key, or username and password".into());
                }
                if self.site.as_deref().is_some_and(|s| s.trim().is_empty()) {
                    return Err("site is empty".into());
                }
            }
            SourceType::Opnsense => {
                need(&self.api_key, "api_key")?;
                need(&self.api_secret, "api_secret")?;
            }
            SourceType::Mikrotik => {
                need(&self.username, "username")?;
                if self.username.as_deref().is_some_and(|u| u.contains(':')) {
                    return Err("username must not contain ':'".into());
                }
            }
            SourceType::Fritzbox | SourceType::LeaseFile => {}
        }
        Ok(())
    }

    fn destination(&self) -> Destination<'_> {
        (self.url.as_deref(), self.tls_verify, self.tls_ca.as_deref())
    }

    /// Where `self` still says [`REDACTED`] (as the settings API shows secrets), takes the
    /// secret from `old`, or drops it when `old` has none or `self` is a different type, reaches
    /// another scheme, host or port, or checks the certificate differently (a secret does not
    /// follow a source to a new place or a weaker connection).
    pub fn restore_secrets(&mut self, old: Option<&SourceConfig>) {
        fn keep(new: &mut Option<String>, old: Option<&Option<String>>) {
            if new.as_deref() == Some(REDACTED) {
                *new = old.cloned().flatten();
            }
        }
        let old = old.filter(|o| {
            o.kind == self.kind && same_destination(o.destination(), self.destination())
        });
        keep(&mut self.api_key, old.map(|o| &o.api_key));
        keep(&mut self.api_secret, old.map(|o| &o.api_secret));
        keep(&mut self.password, old.map(|o| &o.password));
        keep(&mut self.token, old.map(|o| &o.token));
    }

    /// `msg` without this source's secrets or the query strings of URLs (a FRITZ!Box's host
    /// list is fetched with a session ID in the query).
    fn scrub(&self, msg: &str) -> String {
        let mut secrets: Vec<&str> = [&self.api_key, &self.api_secret, &self.password, &self.token]
            .into_iter()
            .flatten()
            .map(String::as_str)
            .filter(|s| s.len() >= 3)
            .collect();
        secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
        let mut out = strip_queries(msg);
        for s in secrets {
            out = out.replace(s, REDACTED);
            let encoded: String = url::form_urlencoded::byte_serialize(s.as_bytes()).collect();
            out = out.replace(&encoded, REDACTED);
        }
        out
    }

    /// The time between reads.
    pub fn refresh(&self) -> Duration {
        Duration::from_secs(
            self.refresh_seconds
                .unwrap_or(DEFAULT_REFRESH)
                .max(MIN_REFRESH),
        )
    }

    /// Resolves a relative `path` and `tls_ca` against `base`.
    pub fn resolve(&mut self, base: &std::path::Path) {
        for p in [&mut self.path, &mut self.tls_ca].into_iter().flatten() {
            if std::path::Path::new(p.as_str()).is_relative() {
                *p = base.join(&*p).to_string_lossy().into_owned();
            }
        }
    }
}

/// Checks every source, and that their names are unique.
pub fn validate(sources: &[SourceConfig]) -> Result<(), String> {
    for (i, s) in sources.iter().enumerate() {
        s.validate()?;
        if sources[..i]
            .iter()
            .any(|o| o.name.eq_ignore_ascii_case(&s.name))
        {
            return Err(format!("device name source {:?} is defined twice", s.name));
        }
    }
    Ok(())
}

/// What a source says about one address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub ip: IpAddr,
    pub mac: Option<Mac>,
    pub name: Option<String>,
}

/// A name as kept: trimmed, without control characters, not empty or `*`, at most 253 bytes.
fn clean_name(s: &str) -> Option<String> {
    let s: String = s.chars().filter(|c| !c.is_control()).collect();
    let s = s.trim().trim_end_matches('.').trim();
    (!s.is_empty() && s != "*" && s.len() <= MAX_NAME).then(|| s.to_string())
}

/// `aa:bb:cc:dd:ee:ff`, `AA-BB-...`, `aabb.ccdd.eeff` or `aabbccddeeff`.
fn parse_mac(s: &str) -> Option<Mac> {
    let s = s.trim();
    if let Some(b) = netronym_filter::parse_mac(s) {
        return Mac::new(&b);
    }
    let hex: String = s.chars().filter(|c| *c != '.').collect();
    if hex.len() != 12 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..6)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok())
        .collect();
    Mac::new(&bytes?)
}

fn entry(ip: &str, mac: Option<&str>, name: Option<&str>) -> Option<Entry> {
    let ip: IpAddr = ip.trim().parse().ok()?;
    let ip = netronym_proto::net::canonical_ip(ip);
    if ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() {
        return None;
    }
    let mac = mac.and_then(parse_mac);
    let name = name.and_then(clean_name);
    (mac.is_some() || name.is_some()).then_some(Entry { ip, mac, name })
}

/// The HTTP side of a source: its base URL and client settings (with its TLS settings).
struct Http {
    base: String,
    settings: HttpSettings,
}

/// HTTP Basic credentials.
fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        data_encoding::BASE64.encode(format!("{user}:{password}").as_bytes())
    )
}

/// The client settings for routers: the system resolver (routers often have local names) and no
/// proxy.
pub fn http_settings() -> HttpSettings {
    HttpSettings {
        tls: netronym_client::TlsSettings::system(),
        resolver: Arc::new(netronym_client::SystemResolver),
        ipv6_mode: netronym_client::Ipv6Mode::Disabled,
        proxy: None,
        timeout: TIMEOUT,
        max_size: MAX_ANSWER,
        user_agent: format!("Netronym/{}", env!("CARGO_PKG_VERSION")),
    }
}

impl Http {
    fn new(c: &SourceConfig) -> Result<Http, String> {
        let mut settings = http_settings();
        if !c.tls_verify {
            settings.tls = Arc::new(netronym_client::TlsSettings::insecure());
        } else if let Some(ca) = &c.tls_ca {
            let pem = std::fs::read(ca).map_err(|e| format!("tls_ca {ca}: {e}"))?;
            settings.tls = Arc::new(
                netronym_client::TlsSettings::system_and_pinned_pem(&pem)
                    .map_err(|e| format!("tls_ca {ca}: {e}"))?,
            );
        }
        Ok(Http {
            base: need(&c.url, "url")?.trim_end_matches('/').to_string(),
            settings,
        })
    }

    /// One request to `path` (under the base URL).
    async fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<(&str, Vec<u8>)>,
        headers: &[(&str, String)],
    ) -> Result<Response, String> {
        let url = format!("{}{path}", self.base);
        let headers: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| ((*k).to_string(), v.clone()))
            .collect();
        netronym_client::http::exchange(method, &url, body, &headers, &self.settings)
            .await
            .map_err(|e| format!("{}: {e}", path_only(path)))
    }

    /// `GET path` as JSON; fails unless the answer is a success.
    async fn get_json(
        &self,
        path: &str,
        headers: &[(&str, String)],
    ) -> Result<serde_json::Value, String> {
        let mut h = vec![("accept", "application/json".to_string())];
        h.extend_from_slice(headers);
        let r = self.send("GET", path, None, &h).await?;
        json(path, &r)
    }
}

/// `path` without its query (which may hold a token).
fn path_only(path: &str) -> &str {
    path.split('?').next().unwrap_or(path)
}

/// The answer's body as JSON, or why not.
fn json(path: &str, r: &Response) -> Result<serde_json::Value, String> {
    let path = path_only(path);
    if !(200..300).contains(&r.status) {
        let hint = match r.status {
            401 | 403 => " (check the credentials and their permissions)",
            404 => " (not found: check the URL and the router's version)",
            _ => "",
        };
        return Err(format!("{path}: HTTP {}{hint}", r.status));
    }
    serde_json::from_slice(&r.body).map_err(|_| format!("{path}: the answer is not JSON"))
}

/// Reads `c` once: its entries (at most one per address, only in its `networks`), or why not.
/// Error messages never hold its secrets.
pub async fn read(c: &SourceConfig) -> Result<Vec<Entry>, String> {
    c.validate()?;
    let result = tokio::time::timeout(TIMEOUT * 2, read_inner(c))
        .await
        .unwrap_or_else(|_| Err("timed out".into()));
    let entries = result.map_err(|e| c.scrub(&e))?;
    let networks: Vec<Subnet> = c.networks.iter().filter_map(|n| n.parse().ok()).collect();
    let mut seen = std::collections::HashSet::new();
    let mut out: Vec<Entry> = entries
        .into_iter()
        .filter(|e| networks.is_empty() || networks.iter().any(|n| n.contains(e.ip)))
        .filter(|e| seen.insert(e.ip))
        .collect();
    out.truncate(MAX_ENTRIES);
    Ok(out)
}

async fn read_inner(c: &SourceConfig) -> Result<Vec<Entry>, String> {
    if c.kind == SourceType::LeaseFile {
        let path = need(&c.path, "path")?;
        return lease_file::read(path, c.format.unwrap_or_default()).await;
    }
    let http = Http::new(c)?;
    match c.kind {
        SourceType::Technitium => technitium::read(&http, need(&c.token, "token")?).await,
        SourceType::Unifi => unifi::read(&http, c).await,
        SourceType::Opnsense => opnsense::read(&http, c).await,
        SourceType::Mikrotik => mikrotik::read(&http, c).await,
        SourceType::Fritzbox => fritzbox::read(&http, c).await,
        SourceType::LeaseFile => Err("not an HTTP source".into()),
    }
}

/// `msg` without the `?query` parts of the URLs in it.
fn strip_queries(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    let mut rest = msg;
    while let Some(i) = rest.find('?') {
        out.push_str(&rest[..i]);
        let query = &rest[i..];
        let end = query
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | '>' | ','))
            .unwrap_or(query.len());
        // "<url>?sid=x: why" keeps the colon after the URL.
        let end = if query[..end].ends_with(':') {
            end - 1
        } else {
            end
        };
        rest = &query[end..];
    }
    out.push_str(rest);
    out
}

/// How a source is doing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SourceStatus {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: SourceType,
    pub enabled: bool,
    /// The last good read (Unix milliseconds).
    pub last_success_ms: Option<u64>,
    /// The last read, good or not (Unix milliseconds).
    pub last_attempt_ms: Option<u64>,
    /// Addresses in the last good read.
    pub entries: usize,
    /// Why the last read failed (none when it worked).
    pub error: Option<String>,
    /// Failed reads in a row.
    pub failures: u32,
}

/// How mDNS listening is doing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct MdnsStatus {
    pub enabled: bool,
    /// Joined the mDNS group.
    pub listening: bool,
    /// Addresses named by what devices announced.
    pub names: usize,
    /// Why it isn't listening.
    pub error: Option<String>,
}

/// Every source's status, in configuration order, and mDNS's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SourcesStatus {
    pub mdns: MdnsStatus,
    pub sources: Vec<SourceStatus>,
}

/// One source's last good read and schedule.
struct State {
    config: SourceConfig,
    entries: Arc<Vec<Entry>>,
    status: SourceStatus,
    next: Instant,
    running: bool,
    /// lease_file: the file's modification time at the last read.
    mtime: Option<SystemTime>,
}

fn file_mtime(path: &str) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// The sources' states, kept in step with the configuration.
#[derive(Default)]
pub(super) struct Poller {
    states: Vec<State>,
}

impl Poller {
    /// Takes the configured sources (keeping the state of those that did not change); returns
    /// whether a source with entries went away or changed.
    pub(super) fn sync(&mut self, sources: &[SourceConfig], now: Instant) -> bool {
        let mut old = std::mem::take(&mut self.states);
        let mut dropped = false;
        for c in sources {
            match old.iter().position(|s| s.config == *c) {
                Some(i) => self.states.push(old.remove(i)),
                None => self.states.push(State {
                    config: c.clone(),
                    entries: Arc::default(),
                    status: SourceStatus {
                        name: c.name.clone(),
                        kind: c.kind,
                        enabled: c.enabled,
                        last_success_ms: None,
                        last_attempt_ms: None,
                        entries: 0,
                        error: None,
                        failures: 0,
                    },
                    next: now,
                    running: false,
                    mtime: None,
                }),
            }
        }
        for s in old {
            dropped |= !s.entries.is_empty();
        }
        dropped
    }

    /// The sources to read now (marked running), with the lease file's modification time.
    pub(super) fn take_due(&mut self, now: Instant) -> Vec<(SourceConfig, Option<SystemTime>)> {
        let mut out = Vec::new();
        for s in &mut self.states {
            if !s.config.enabled || s.running {
                continue;
            }
            let mtime = match (&s.config.kind, &s.config.path) {
                (SourceType::LeaseFile, Some(p)) => file_mtime(p),
                _ => None,
            };
            let changed = s.config.kind == SourceType::LeaseFile && mtime != s.mtime;
            if s.next <= now || changed {
                s.running = true;
                out.push((s.config.clone(), mtime));
            }
        }
        out
    }

    /// When the next read is due.
    pub(super) fn next_wake(&self, now: Instant) -> Instant {
        let mut wake = now + Duration::from_secs(3600);
        for s in self
            .states
            .iter()
            .filter(|s| s.config.enabled && !s.running)
        {
            wake = wake.min(s.next);
            if s.config.kind == SourceType::LeaseFile {
                wake = wake.min(now + FILE_CHECK);
            }
        }
        wake.max(now)
    }

    /// Records a read of `c`; returns whether the entries changed.
    pub(super) fn finish(
        &mut self,
        c: &SourceConfig,
        mtime: Option<SystemTime>,
        result: Result<Vec<Entry>, String>,
    ) -> bool {
        let Some(s) = self.states.iter_mut().find(|s| s.config == *c) else {
            return false;
        };
        let now = Instant::now();
        let at = Some(super::unix_ms());
        s.running = false;
        s.status.last_attempt_ms = at;
        match result {
            Ok(entries) => {
                if s.status.failures > 0 {
                    tracing::info!(source = %c.name, entries = entries.len(), "device name source read again");
                }
                s.status.last_success_ms = at;
                s.status.entries = entries.len();
                s.status.error = None;
                s.status.failures = 0;
                s.next = now + c.refresh();
                s.mtime = mtime;
                let changed = *s.entries != entries;
                s.entries = Arc::new(entries);
                changed
            }
            Err(e) => {
                if s.status.error.as_deref() != Some(e.as_str()) {
                    tracing::warn!(source = %c.name, error = %e, "device name source not read; its last list stays");
                }
                s.status.error = Some(e);
                s.status.failures = s.status.failures.saturating_add(1);
                s.next = now + RETRY.min(c.refresh());
                // So that only a change of the file retries before the backoff is over.
                s.mtime = mtime;
                false
            }
        }
    }

    /// Reads every enabled source at the next chance.
    pub(super) fn all_due(&mut self) {
        let now = Instant::now();
        for s in &mut self.states {
            s.next = now;
        }
    }

    pub(super) fn status(&self) -> Vec<SourceStatus> {
        self.states.iter().map(|s| s.status.clone()).collect()
    }

    /// Names (with the source's name and type) and MAC addresses by address: the first enabled
    /// source in configuration order wins.
    pub(super) fn merged(&self) -> super::SourceTables {
        let mut names = HashMap::new();
        let mut macs = HashMap::new();
        for s in self.states.iter().filter(|s| s.config.enabled) {
            let source: Arc<str> = Arc::from(s.config.name.as_str());
            for e in s.entries.iter() {
                if let Some(n) = &e.name {
                    names
                        .entry(e.ip)
                        .or_insert_with(|| (n.clone(), source.clone(), s.config.kind));
                }
                if let Some(m) = e.mac {
                    macs.entry(e.ip).or_insert(m);
                }
            }
        }
        super::SourceTables { names, macs }
    }
}

#[cfg(test)]
mod tests;
