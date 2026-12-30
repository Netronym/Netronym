//! The settings of the built-in record types, as sections of `netronym.toml`.
//!
//! ```toml
//! [health_checks]                        # Failover address/CNAME records use these
//! [[health_checks.check]]
//! name = "tcp443"                        # unique (case-insensitive); records name it
//! type = "tcp"                           # ping | tcp | http | https
//! interval = 60                          # seconds, >= 1 (default 60)
//! retries = 3                            # >= 1 (default 3)
//! timeout = 10                           # seconds, >= 1 (default 10)
//! port = 443                             # optional; tcp (default 80)
//! url = "https://www.example.com/health" # optional; http/https; credentials and query are secrets
//! alerts = true                          # default true: health_check_down / health_check_up
//! [[health_checks.maintenance]]          # first network holding an address decides
//! network = "10.1.1.0/24"                # CIDR or address
//! enabled = true                         # default true
//!
//! [geoip]                                # Geo records; databases in <data_dir>/geoip/
//! [[geoip.country_group]]                # first matching group wins
//! name = "europe-east"
//! members = ["PL", "CZ", "AS1234"]
//! [[geoip.continent_group]]
//! name = "americas"
//! members = ["NA", "SA"]
//!
//! [dnsbl]                                # DNSBL records; files in <data_dir>/dnsbl/
//! [[dnsbl.list]]
//! name = "ipblocklist1"                  # unique; records name it
//! type = "ip"                            # ip | domain
//! enabled = true                         # default true
//! response_a = "127.0.0.2"               # optional IPv4 (default 127.0.0.2)
//! response_txt = "https://example.com/dnsbl?ip={ip}"   # optional; {ip} {domain}
//! file = "ip-blocklist.txt"              # letters, digits, '.', '_', '-'
//!
//! [zone_aliases]
//! [[zone_aliases.alias]]
//! name = "example.net"                   # the alias (unique)
//! zone = "example.com"                   # answered with this zone's records (hosted or not)
//! enabled = true                         # default true
//! ```
//!
//! Without a `check` key the built-in checks (ping, tcp80, tcp443, http, https) apply. Messages
//! about invalid entries name the entry and never contain a URL (URLs carry credentials).

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use netronym_proto::Name;
use netronym_proto::net::Subnet;
use serde::{Deserialize, Serialize};

use super::urls::redact_url;
use crate::Config;

fn yes() -> bool {
    true
}

fn is_true(b: &bool) -> bool {
    *b
}

fn sixty() -> u64 {
    60
}

fn three() -> u32 {
    3
}

fn ten() -> u64 {
    10
}

/// `[health_checks]`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct HealthChecksConfig {
    /// The checks; without this key [`default_checks`] apply.
    #[serde(default, rename = "check", skip_serializing_if = "Option::is_none")]
    pub checks: Option<Vec<HealthCheckConfig>>,
    /// Networks whose addresses report `Maintenance`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub maintenance: Vec<MaintenanceConfig>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "lowercase")]
pub enum HealthCheckType {
    Ping,
    Tcp,
    Http,
    Https,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct HealthCheckConfig {
    /// Unique (case-insensitive); Failover records name it.
    pub name: String,
    #[serde(rename = "type")]
    pub kind: HealthCheckType,
    /// Seconds between checks (default 60).
    #[serde(default = "sixty")]
    pub interval: u64,
    /// Failed attempts before the status becomes Failed (default 3).
    #[serde(default = "three")]
    pub retries: u32,
    /// Seconds one attempt may take (default 10).
    #[serde(default = "ten")]
    pub timeout: u64,
    /// tcp: the port (default 80).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// http, https: the URL asked for; its credentials and query are secrets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Send `health_check_down` and `health_check_up` notifications (default true).
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub alerts: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct MaintenanceConfig {
    /// A network (CIDR) or an address.
    pub network: String,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
}

impl HealthCheckConfig {
    fn built_in(name: &str, kind: HealthCheckType, port: Option<u16>) -> HealthCheckConfig {
        HealthCheckConfig {
            name: name.into(),
            kind,
            interval: 60,
            retries: 3,
            timeout: 10,
            port,
            url: None,
            alerts: true,
        }
    }
}

/// The checks used while `[health_checks]` has no `check` key.
pub fn default_checks() -> Vec<HealthCheckConfig> {
    vec![
        HealthCheckConfig::built_in("ping", HealthCheckType::Ping, None),
        HealthCheckConfig::built_in("tcp80", HealthCheckType::Tcp, Some(80)),
        HealthCheckConfig::built_in("tcp443", HealthCheckType::Tcp, Some(443)),
        HealthCheckConfig::built_in("http", HealthCheckType::Http, None),
        HealthCheckConfig::built_in("https", HealthCheckType::Https, None),
    ]
}

impl HealthChecksConfig {
    /// The checks in use: the configured ones, or the defaults without a `check` key.
    pub fn effective_checks(&self) -> Vec<HealthCheckConfig> {
        self.checks.clone().unwrap_or_else(default_checks)
    }

    pub fn validate(&self) -> Result<(), String> {
        let mut seen = BTreeSet::new();
        for c in self.checks.iter().flatten() {
            let name = c.name.trim();
            if name.is_empty() {
                return Err("[health_checks] a check needs a name".into());
            }
            if !seen.insert(name.to_lowercase()) {
                return Err(format!("[health_checks] check {name:?} is listed twice"));
            }
            if c.interval == 0 || c.retries == 0 || c.timeout == 0 {
                return Err(format!(
                    "[health_checks] check {name:?}: interval, retries and timeout must be at least 1"
                ));
            }
            if let Some(u) = &c.url {
                if !matches!(c.kind, HealthCheckType::Http | HealthCheckType::Https) {
                    return Err(format!(
                        "[health_checks] check {name:?}: a url only goes with the types http and https"
                    ));
                }
                let lower = u.to_ascii_lowercase();
                if !(lower.starts_with("http://") || lower.starts_with("https://"))
                    || redact_url(u).is_none()
                {
                    return Err(format!(
                        "[health_checks] check {name:?}: the url is not an http(s) URL"
                    ));
                }
            }
        }
        for m in &self.maintenance {
            let n = m.network.trim();
            if n.parse::<Subnet>().is_err() && n.parse::<IpAddr>().is_err() {
                return Err(format!(
                    "[health_checks] maintenance network {n:?} is not a network or an address"
                ));
            }
        }
        Ok(())
    }
}

/// `[geoip]`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct GeoIpConfig {
    /// Groups of country codes and AS numbers; the first group holding the client's wins.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub country_group: Vec<GeoGroup>,
    /// Groups of continent codes; the first group holding the client's wins.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub continent_group: Vec<GeoGroup>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct GeoGroup {
    pub name: String,
    pub members: Vec<String>,
}

/// The only database files `<data_dir>/geoip/` takes (MaxMind's names).
pub const GEOIP_FILES: [&str; 6] = [
    "GeoIP2-Country.mmdb",
    "GeoLite2-Country.mmdb",
    "GeoIP2-City.mmdb",
    "GeoLite2-City.mmdb",
    "GeoIP2-ISP.mmdb",
    "GeoLite2-ASN.mmdb",
];

impl GeoIpConfig {
    pub fn validate(&self) -> Result<(), String> {
        for (what, groups) in [
            ("country_group", &self.country_group),
            ("continent_group", &self.continent_group),
        ] {
            let mut seen = BTreeSet::new();
            for g in groups {
                let name = g.name.trim();
                if name.is_empty() {
                    return Err(format!("[geoip] a {what} needs a name"));
                }
                if !seen.insert(name.to_lowercase()) {
                    return Err(format!("[geoip] {what} {name:?} is listed twice"));
                }
                if g.members.is_empty() || g.members.iter().any(|m| m.trim().is_empty()) {
                    return Err(format!("[geoip] {what} {name:?} needs members"));
                }
            }
        }
        Ok(())
    }
}

/// `[dnsbl]`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct DnsblConfig {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub list: Vec<DnsblList>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "lowercase")]
pub enum DnsblType {
    Ip,
    Domain,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct DnsblList {
    /// Unique; DNSBL records name it.
    pub name: String,
    #[serde(rename = "type")]
    pub kind: DnsblType,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// The A answer for a listed entry (default 127.0.0.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub response_a: Option<Ipv4Addr>,
    /// The TXT answer; `{ip}` and `{domain}` stand for the queried entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_txt: Option<String>,
    /// A file in `<data_dir>/dnsbl/`.
    pub file: String,
}

/// File names the data folders take: letters, digits, `.`, `_`, `-`; not hidden.
pub fn valid_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl DnsblConfig {
    pub fn validate(&self) -> Result<(), String> {
        let mut seen = BTreeSet::new();
        for l in &self.list {
            let name = l.name.trim();
            if name.is_empty() {
                return Err("[dnsbl] a list needs a name".into());
            }
            if !seen.insert(name.to_lowercase()) {
                return Err(format!("[dnsbl] list {name:?} is listed twice"));
            }
            if !valid_file_name(&l.file) {
                return Err(format!(
                    "[dnsbl] list {name:?}: the file must be a plain name (letters, digits, '.', '_', '-')"
                ));
            }
            if l.response_txt.as_ref().is_some_and(|t| t.len() > 255) {
                return Err(format!(
                    "[dnsbl] list {name:?}: response_txt is longer than 255 bytes"
                ));
            }
        }
        Ok(())
    }
}

/// `[zone_aliases]`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct ZoneAliasesConfig {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alias: Vec<ZoneAlias>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct ZoneAlias {
    /// The alias domain.
    pub name: String,
    /// The zone whose records the alias answers with (hosted here or not).
    pub zone: String,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
}

fn domain(s: &str) -> Option<Name> {
    let s = s.trim().trim_end_matches('.');
    if s.is_empty() {
        return None;
    }
    Name::parse(&format!("{s}.")).ok()
}

impl ZoneAliasesConfig {
    pub fn validate(&self) -> Result<(), String> {
        let mut seen = BTreeSet::new();
        for a in &self.alias {
            let alias = domain(&a.name)
                .ok_or_else(|| format!("[zone_aliases] {:?} is not a domain name", a.name))?;
            let zone = domain(&a.zone)
                .ok_or_else(|| format!("[zone_aliases] {:?} is not a domain name", a.zone))?;
            if alias.to_lowercase() == zone.to_lowercase() {
                return Err(format!(
                    "[zone_aliases] {:?} cannot be an alias of itself",
                    a.name
                ));
            }
            if !seen.insert(alias.to_lowercase().to_string()) {
                return Err(format!("[zone_aliases] {:?} is listed twice", a.name));
            }
        }
        Ok(())
    }
}

/// The four sections together, as the record types read them.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FeatureSettings {
    pub health_checks: HealthChecksConfig,
    pub geoip: GeoIpConfig,
    pub dnsbl: DnsblConfig,
    pub zone_aliases: ZoneAliasesConfig,
}

impl FeatureSettings {
    pub fn from_config(c: &Config) -> FeatureSettings {
        FeatureSettings {
            health_checks: c.health_checks.clone(),
            geoip: c.geoip.clone(),
            dnsbl: c.dnsbl.clone(),
            zone_aliases: c.zone_aliases.clone(),
        }
    }
}

/// One of the settings sections (what a feature restarts for).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsSection {
    HealthChecks,
    GeoIp,
    Dnsbl,
    ZoneAliases,
}

impl SettingsSection {
    /// The key in `netronym.toml`.
    pub fn key(self) -> &'static str {
        match self {
            SettingsSection::HealthChecks => "health_checks",
            SettingsSection::GeoIp => "geoip",
            SettingsSection::Dnsbl => "dnsbl",
            SettingsSection::ZoneAliases => "zone_aliases",
        }
    }

    /// The folder under the data folder holding the section's files.
    pub fn files_dir(self) -> Option<&'static str> {
        match self {
            SettingsSection::GeoIp => Some("geoip"),
            SettingsSection::Dnsbl => Some("dnsbl"),
            _ => None,
        }
    }

    /// The section's value, for telling whether it changed.
    pub fn value(self, s: &FeatureSettings) -> serde_json::Value {
        let v = match self {
            SettingsSection::HealthChecks => serde_json::to_value(&s.health_checks),
            SettingsSection::GeoIp => serde_json::to_value(&s.geoip),
            SettingsSection::Dnsbl => serde_json::to_value(&s.dnsbl),
            SettingsSection::ZoneAliases => serde_json::to_value(&s.zone_aliases),
        };
        v.unwrap_or(serde_json::Value::Null)
    }
}

/// The settings arrays written as `[[section.key]]` tables.
pub const TABLE_ARRAYS: &[&str] = &[
    "health_checks.check",
    "health_checks.maintenance",
    "geoip.country_group",
    "geoip.continent_group",
    "dnsbl.list",
    "zone_aliases.alias",
];

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    const SAMPLE: &str = r#"
listen = ["127.0.0.1:5300"]
[health_checks]
[[health_checks.check]]
name = "tcp443"
type = "tcp"
interval = 30
retries = 2
timeout = 5
port = 443
[[health_checks.check]]
name = "web"
type = "https"
url = "https://user:pw@www.example.com/health?token=abc"
alerts = false
[[health_checks.maintenance]]
network = "10.1.1.0/24"
[[health_checks.maintenance]]
network = "192.0.2.7"
enabled = false

[geoip]
[[geoip.country_group]]
name = "europe-east"
members = ["PL", "CZ", "AS1234"]
[[geoip.continent_group]]
name = "americas"
members = ["NA", "SA"]

[dnsbl]
[[dnsbl.list]]
name = "ipblocklist1"
type = "ip"
response_a = "127.0.0.3"
response_txt = "https://example.com/dnsbl?ip={ip}"
file = "ip-blocklist.txt"
[[dnsbl.list]]
name = "domains"
type = "domain"
enabled = false
file = "domain-blocklist.txt"

[zone_aliases]
[[zone_aliases.alias]]
name = "example.net"
zone = "example.com"
[[zone_aliases.alias]]
name = "off.example"
zone = "example.com"
enabled = false
"#;

    fn parse(text: &str) -> Result<Config, crate::config::ConfigError> {
        Config::from_toml(text, Path::new("/etc/netronym/netronym.toml"))
    }

    #[test]
    fn the_sample_parses_and_round_trips() {
        let c = parse(SAMPLE).unwrap();
        assert_eq!(c.health_checks.effective_checks().len(), 2);
        assert_eq!(c.health_checks.maintenance.len(), 2);
        assert_eq!(c.geoip.country_group[0].members, ["PL", "CZ", "AS1234"]);
        assert_eq!(
            c.dnsbl.list[0].response_a,
            Some(Ipv4Addr::new(127, 0, 0, 3))
        );
        assert!(!c.zone_aliases.alias[1].enabled);

        #[derive(Serialize)]
        struct Sections<'a> {
            health_checks: &'a HealthChecksConfig,
            geoip: &'a GeoIpConfig,
            dnsbl: &'a DnsblConfig,
            zone_aliases: &'a ZoneAliasesConfig,
        }
        let text = toml::to_string(&Sections {
            health_checks: &c.health_checks,
            geoip: &c.geoip,
            dnsbl: &c.dnsbl,
            zone_aliases: &c.zone_aliases,
        })
        .unwrap();
        let again = parse(&format!("listen = [\"127.0.0.1:5300\"]\n{text}")).unwrap();
        assert_eq!(
            FeatureSettings::from_config(&c),
            FeatureSettings::from_config(&again)
        );
    }

    #[test]
    fn invalid_settings_are_refused_without_showing_the_url() {
        let url = "https://user:secretpw@host.example/p?token=tok123";
        for (body, wanted) in [
            (
                "[health_checks]\n[[health_checks.check]]\nname = \"a\"\ntype = \"ping\"\n[[health_checks.check]]\nname = \"A\"\ntype = \"ping\"\n",
                "listed twice",
            ),
            (
                &format!(
                    "[health_checks]\n[[health_checks.check]]\nname = \"a\"\ntype = \"tcp\"\nurl = \"{url}\"\n"
                ),
                "only goes with",
            ),
            (
                "[health_checks]\n[[health_checks.check]]\nname = \"a\"\ntype = \"http\"\nurl = \"ftp://user:secretpw@host.example/?token=tok123\"\n",
                "not an http(s) URL",
            ),
            (
                "[health_checks]\n[[health_checks.check]]\nname = \"a\"\ntype = \"ping\"\ninterval = 0\n",
                "at least 1",
            ),
            (
                "[health_checks]\n[[health_checks.maintenance]]\nnetwork = \"not-a-network\"\n",
                "not a network",
            ),
            (
                "[dnsbl]\n[[dnsbl.list]]\nname = \"l\"\ntype = \"ip\"\nfile = \"a.txt\"\n[[dnsbl.list]]\nname = \"L\"\ntype = \"ip\"\nfile = \"b.txt\"\n",
                "listed twice",
            ),
            (
                "[dnsbl]\n[[dnsbl.list]]\nname = \"l\"\ntype = \"ip\"\nfile = \"../x\"\n",
                "plain name",
            ),
            (
                "[zone_aliases]\n[[zone_aliases.alias]]\nname = \"a.test\"\nzone = \"A.test.\"\n",
                "itself",
            ),
            (
                "[geoip]\n[[geoip.country_group]]\nname = \"g\"\nmembers = []\n",
                "needs members",
            ),
        ] {
            let e = parse(&format!("listen = [\"127.0.0.1:5300\"]\n{body}"))
                .unwrap_err()
                .to_string();
            assert!(e.contains(wanted), "{wanted}: {e}");
            for secret in ["secretpw", "tok123", "host.example"] {
                assert!(!e.contains(secret), "{e}");
            }
        }
    }

    #[test]
    fn the_default_checks_apply_until_a_check_is_given() {
        let c = parse("listen = [\"127.0.0.1:5300\"]\n").unwrap();
        let names: Vec<String> = c
            .health_checks
            .effective_checks()
            .into_iter()
            .map(|c| c.name)
            .collect();
        assert_eq!(names, ["ping", "tcp80", "tcp443", "http", "https"]);
        let c = parse("listen = [\"127.0.0.1:5300\"]\n[health_checks]\ncheck = []\n").unwrap();
        assert!(c.health_checks.effective_checks().is_empty());
    }

    #[test]
    fn file_names_are_plain() {
        for ok in ["a.txt", "ip-blocklist_2.txt", "GeoLite2-City.mmdb"] {
            assert!(valid_file_name(ok), "{ok}");
        }
        for bad in [
            "",
            ".hidden",
            "../x",
            "a/b",
            "a b",
            "ü.txt",
            &"x".repeat(129),
        ] {
            assert!(!valid_file_name(bad), "{bad}");
        }
    }
}
