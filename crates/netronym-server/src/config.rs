//! Native TOML configuration. Every setting is optional.
//!
//! ```toml
//! listen = ["0.0.0.0:53", "[::]:53"]   # UDP and TCP on each address
//! udp_payload_size = 1232
//! dnssec_validation = true              # validate recursive answers (RFC 4035)
//! root_trust_anchors = "root-anchors.xml"  # IANA format; default: the built-in root KSKs
//! root_trust_anchor_updates = true          # follow root KSK rollovers (RFC 5011)
//! cookies = "on"                       # DNS Cookies (RFC 7873): on | off | required
//! cookie_secret = "0123456789abcdef0123456789abcdef"   # default: random per start
//! data_dir = "/var/lib/netronym"       # zone store in <data_dir>/zones; relative to this file
//! listen_backlog = 100                 # pending TCP connections per listener
//! udp_receive_buffer_kb = 2048     # listener socket buffers; 0: the OS's
//! udp_send_buffer_kb = 2048
//! server_domain = "dns1.example.com"   # default: the host name
//!
//! [recursion]
//! mode = "allow-only-for-private-networks"  # deny | allow | use-specified-network-acl
//! acl = ["192.168.0.0/16", "!192.168.1.1"]  # for use-specified-network-acl; "!" denies
//! qname_minimization = true
//! ipv6 = "disabled"                         # disabled | enabled | preferred
//! local_root = false                        # resolve the root zone from a local copy (RFC 8806)
//! local_root_sources = []                   # where to transfer it from; default: ICANN + root servers
//! max_concurrent_resolutions_per_core = 100 # resolutions running at once, per CPU core
//!
//! [forwarding]
//! forwarders = ["1.1.1.1", "tls://dns.quad9.net", "https://cloudflare-dns.com/dns-query"]
//! strategy = "parallel"                     # sequential | parallel | fastest | weighted | round_robin
//!
//! [upstream_check]                          # off by default: re-ask sampled forwarded answers
//! enabled = false
//! sample_every = 100                        # check one question in N
//! reference = ""                            # empty: another forwarder
//!
//! [cache]
//! maximum_entries = 10000
//! sizing_advice = true                      # estimate whether a larger or smaller cache would help
//! serve_stale = true
//! prefetch = true
//! aggressive_nsec = true                    # answer NXDOMAIN/NODATA from validated NSEC/NSEC3 (RFC 8198)
//! save = true                               # keep the cache across restarts in <data_dir>/cache.bin
//!
//! [ecs]
//! enabled = false
//!
//! [authoritative]
//! zone_transfer_allowed_networks = []      # may transfer any zone, bypassing zone settings
//! notify_allowed_networks = []             # NOTIFY accepted for any secondary zone
//! min_soa_refresh = 300                     # minimum secondary/stub refresh interval (seconds)
//! min_soa_retry = 300                       # minimum refresh and NOTIFY retry interval
//! xfr_tls_ca = "ca.pem"                     # extra CAs for XFR-over-TLS primaries
//! dnssec_timer_interval = 900               # seconds between DNSSEC key/signature passes
//! default_record_ttl = 3600                 # records added without a TTL
//! default_ns_record_ttl = 14400             # new primary zones' NS
//! default_soa_record_ttl = 900              # new primary zones' SOA
//! responsible_person = "hostmaster@example.com"  # new SOA RNAME; default hostadmin.<zone>
//! soa_serial_date_scheme = false            # YYYYMMDDnn serials for new primary zones
//!
//! locally_served_zones = true          # localhost, private reverse zones, home.arpa, .test, ...
//! trusted_proxies = ["10.0.0.5"]       # an ECS option with a /32 or /128 from them names the client
//!
//! dot_listen = ["0.0.0.0:853"]          # DNS-over-TLS (RFC 7858)
//! doh_listen = ["0.0.0.0:443"]          # DNS-over-HTTPS (RFC 8484), /dns-query
//! proxy_listen = ["0.0.0.0:538"]        # UDP+TCP behind a load balancer sending PROXY protocol
//! doq_listen = ["0.0.0.0:853"]          # DNS-over-QUIC (RFC 9250), UDP
//! doh3_listen = ["0.0.0.0:443"]         # DoH over HTTP/3, UDP (advertised with Alt-Svc)
//! quic_idle_timeout_ms = 60000
//! quic_max_inbound_streams = 100        # concurrent queries per QUIC connection
//! doh_plain_listen = ["127.0.0.1:8054"] # DoH over plain HTTP for a reverse proxy in trusted_proxies
//! http_real_ip_header = "X-Real-IP"     # how that proxy names the client
//!
//! [tls]                                 # certificate for DoT/DoH; reloaded when the files change
//! certificate = "tls/fullchain.pem"
//! private_key = "tls/privkey.pem"
//! server_name = "dns.example.com"       # ClientIDs: <id>.dns.example.com; default: server_domain
//!
//! [http]                               # the web UI and /api/v1
//! listen = ["0.0.0.0:8053", "[::]:8053"] # [] turns it off
//! https_listen = ["0.0.0.0:8453"]     # certificate/private_key, else [tls], else self-signed
//! redirect_to_https = true             # plain HTTP redirects to HTTPS
//! trusted_proxies = ["127.0.0.1"]      # reverse proxies naming the client in real_ip_header
//! real_ip_header = "X-Forwarded-For"
//!
//! [rate_limit]                         # queries per minute per client subnet; see ratelimit.rs
//! [access]                             # requests dropped by client or question; see features.rs
//! [[default_records]]                  # default records for hosted zones; see features.rs
//! [block_page]                         # the block page web server; see features.rs
//! [query_log]                          # retention_days, max_entries, ignored; see netronym-stats
//! [statistics]                         # retention_days
//! [anomalies]                          # unusual activity per device; see anomalies.rs
//! [audit]                              # the change history; see audit.rs
//! [log_export]                         # queries to a file, HTTP or syslog; see logexport.rs
//! [dnstap]                             # client/upstream DNS messages to a dnstap reader; see dnstap.rs
//! [otlp]                               # OpenTelemetry metrics (and query logs) over OTLP/HTTP; see otlp.rs
//! [dhcp]                               # enabled, [[dhcp.scope]]; see dhcp/mod.rs and netronym-dhcp
//! [runtime_clients]                    # MAC addresses and names of clients, mdns, [[runtime_clients.source]]
//!                                      #   (routers, DHCP servers, lease files), identify (device
//!                                      #   types); see clients.rs and identify.rs
//! [update_check]                       # enabled = true, url: daily check for a newer release
//! [catalog]                            # enabled, lists_url, services_url, update_interval_hours: list and service catalogs; see catalog.rs
//! [watchdog]                           # restarts a stuck server (restart needed); see watchdog.rs
//! [probes]                             # the server asks its own listeners now and then; see probes.rs
//! [notifications]                      # [[notifications.channel]] (smtp, gotify, ntfy, webhook,
//!                                      #   discord, slack, mattermost, telegram), events (server
//!                                      #   messages), templates (DHCP leases); see notifications.rs
//! [health_checks]                      # [[health_checks.check]], [[health_checks.maintenance]]: Failover
//!                                      #   records use these; see recordtypes/settings.rs
//! [geoip]                              # [[geoip.country_group]], [[geoip.continent_group]]: Geo
//!                                      #   records; the databases are in <data_dir>/geoip
//! [dnsbl]                              # [[dnsbl.list]]: DNSBL records; the files are in <data_dir>/dnsbl
//! [zone_aliases]                       # [[zone_aliases.alias]]: names answered with another zone's records
//! [log]                                # the server log: dir = "/var/log/netronym" (daily files
//!                                      #   netronym.YYYY-MM-DD.log), max_files = 30, level = "info"
//! ipv4 = [{ prefix = 32, udp = 600, tcp = 600 }, { prefix = 24, udp = 6000, tcp = 6000 }]
//!
//! # Filtering (AdGuard-style allow/block lists, clients and groups): see `filterlists.rs`.
//! [filtering]
//! update_interval_hours = 24
//! [[filtering.filter_list]]
//! id = 1
//! url = "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt"
//!
//! # TSIG keys (RFC 8945) for zone transfers, NOTIFY and dynamic updates; generate one with
//! # `netronymd tsig generate NAME [ALGORITHM]`.
//! [[tsig_key]]
//! name = "xfr.example.com"
//! algorithm = "hmac-sha256"                 # hmac-md5, hmac-sha1, hmac-sha224, hmac-sha256,
//! secret = "base64..."                      # hmac-sha256-128, hmac-sha384(-192), hmac-sha512(-256)
//!
//! # Loaded from the file on every start and never written back; zones managed at runtime live
//! # in the zone store instead (`netronymd zone import` moves a zone file there).
//! [[zone]]
//! name = "example.com"
//! file = "zones/example.com.zone"      # relative to this file's directory
//! # Optional zone options:
//! zone_transfer = "use-specified-network-acl"   # deny | allow | allow-only-zone-name-servers |
//! zone_transfer_acl = ["192.0.2.0/24"]          #   use-specified-network-acl |
//! zone_transfer_tsig_key_names = ["xfr.example.com"]  # allow-zone-name-servers-and-use-specified-network-acl
//! notify = "specified-name-servers"             # none | zone-name-servers | specified-name-servers |
//! notify_name_servers = ["192.0.2.2"]           #   both-zone-and-specified-name-servers
//! query_access = "allow"                        # deny | allow | allow-only-private-networks | ...
//! update = "use-specified-network-acl"          # dynamic updates (RFC 2136), as zone_transfer;
//! update_acl = ["192.0.2.0/24"]                 #   secondary zones forward them to the primary
//! update_policies = { "ddns.example.com" = { "*.dyn.example.com" = ["A", "AAAA"] } }
//! validate_zone = true                          # secondary zones: check ZONEMD (RFC 8976)
//! publish_zonemd = true                         # primary zones: publish ZONEMD (RFC 8976)
//! catalog = "catalog.example"                   # member of this catalog zone (RFC 9432);
//! override_catalog_query_access = true          #   members use the catalog's query access,
//!                                               #   zone transfer and notify unless overridden
//! ```

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use netronym_client::{
    Ipv6Mode, NameServerAddress, Protocol, Strategy, UpstreamOptions, parse_entry,
};
use netronym_proto::Name;
use netronym_proto::net::{AccessControl, Subnet};
use netronym_proto::tsig::{TsigAlgorithm, TsigKey, TsigKeys};
use netronym_resolver::{CacheSettings, RecursiveSettings};
use netronym_zone::auth::{AuthZones, ZoneError};
use netronym_zone::options::{NotifyMode, QueryAccess, TransferAccess, ZoneOptions};
use netronym_zone::store::{StoreError, ZoneStore};
use netronym_zone::zone_file::{ParseOptions, ZoneFileError, parse_file};
use serde::Deserialize;

use crate::recursion::{EcsSettings, RecursionMode, RecursionSettings};

/// `[log]`: the server's log. It always goes to standard error (the journal under systemd);
/// with `dir`, also to a file per day there, the oldest removed beyond `max_files`. `level` is
/// a `tracing` filter (`info`, `debug`, `netronym_server=debug,info`); `NETRONYM_LOG` wins.
/// Changes need a restart.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LogConfig {
    pub dir: Option<PathBuf>,
    pub max_files: usize,
    pub level: Option<String>,
}

impl Default for LogConfig {
    fn default() -> LogConfig {
        LogConfig {
            dir: None,
            max_files: 30,
            level: None,
        }
    }
}

/// Checks a `tracing` filter: comma-separated `level` or `target=level`.
fn tracing_subscriber_level_check(s: &str) -> Result<(), ConfigError> {
    const LEVELS: [&str; 6] = ["off", "error", "warn", "info", "debug", "trace"];
    for d in s.split(',').map(str::trim).filter(|d| !d.is_empty()) {
        let level = d.rsplit('=').next().unwrap_or(d).to_ascii_lowercase();
        if !LEVELS.contains(&level.as_str()) {
            return Err(ConfigError::Invalid(format!(
                "[log] level: bad directive {d:?}"
            )));
        }
    }
    Ok(())
}

/// `[http]`: the web UI and HTTP API.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpConfig {
    /// Plain HTTP listeners.
    #[serde(deserialize_with = "crate::listenaddr::deserialize")]
    pub listen: Vec<SocketAddr>,
    /// HTTPS listeners (usually port 8453).
    #[serde(deserialize_with = "crate::listenaddr::deserialize")]
    pub https_listen: Vec<SocketAddr>,
    /// PEM certificate chain for HTTPS; with `private_key`. Without both, the `[tls]`
    /// certificate is used, else a self-signed one is generated in `<data_dir>/web-tls/`.
    pub certificate: Option<PathBuf>,
    pub private_key: Option<PathBuf>,
    /// Plain HTTP answers with a redirect to the first HTTPS listener; requests from trusted
    /// proxies are served.
    pub redirect_to_https: bool,
    /// Reverse proxies (addresses or networks) whose `real_ip_header` names the client and
    /// whose `X-Forwarded-Proto: https` marks the request as secure.
    pub trusted_proxies: Vec<String>,
    /// `X-Forwarded-For` (the rightmost address that is not a trusted proxy) or a header with
    /// one address, such as `X-Real-IP`.
    pub real_ip_header: String,
    /// Networks that may read `/api/v1/metrics` without logging in (a Prometheus server);
    /// others need a session or an API token with Dashboard access. `!` denies.
    pub metrics_networks: Vec<String>,
    /// Networks that may reach the web UI and API at all; empty: everyone. `!` denies.
    pub acl: Vec<String>,
    /// Refuse changes through the API (settings, filtering, zones...); logins still work.
    pub read_only: bool,
    /// Pages allowed to embed the web UI in a frame (CSP `frame-ancestors`, e.g.
    /// `https://homeassistant.lan:8123`); empty: none.
    pub frame_ancestors: Vec<String>,
    /// Extra response headers.
    pub headers: std::collections::BTreeMap<String, String>,
    /// Failed logins from an address (IPv6: its /64) before it is blocked.
    pub login_attempts: u32,
    /// How long a blocked address waits, seconds.
    pub login_block_secs: u64,
    /// The path the web UI and API are served under behind a reverse proxy (`/netronym`);
    /// empty: the root.
    pub base_path: String,
    /// Single sign-on with an OpenID Connect provider.
    pub oidc: Option<OidcConfig>,
    /// Logins checked against an LDAP directory.
    pub ldap: Option<LdapConfig>,
    /// Advertise the web service over mDNS (`_netronym._tcp`) so Home Assistant and other tools
    /// find it. Linux only; needs a restart.
    pub mdns_advertise: bool,
}

/// `[http.oidc]`.
#[derive(Debug, Clone, PartialEq, Deserialize, serde::Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct OidcConfig {
    pub enabled: bool,
    /// The provider's issuer URL (`https://id.example.com/realms/lab`).
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    /// A file holding the client secret instead (first line).
    pub client_secret_file: Option<PathBuf>,
    /// The discovery document, when not `<issuer>/.well-known/openid-configuration`.
    pub metadata_url: Option<String>,
    pub scopes: Vec<String>,
    /// The ID token claim naming the user.
    pub username_claim: String,
    /// The ID token claim listing the user's groups.
    pub groups_claim: String,
    /// Create users on their first login.
    pub allow_signup: bool,
    /// Only users in a mapped group may sign up.
    pub signup_only_mapped: bool,
    /// Provider group → role. Mapped roles are set again at every login.
    pub group_map: std::collections::BTreeMap<String, String>,
    /// The address this server's web UI is reached at (`https://dns.example.com`), for the
    /// redirect URI; empty: taken from each login request.
    pub public_url: String,
    /// CA certificates (PEM) trusted besides the system's, for a provider with a private CA.
    pub ca_file: Option<PathBuf>,
}

impl Default for OidcConfig {
    fn default() -> Self {
        OidcConfig {
            enabled: false,
            issuer: String::new(),
            client_id: String::new(),
            client_secret: String::new(),
            client_secret_file: None,
            metadata_url: None,
            scopes: vec!["openid".into(), "profile".into(), "email".into()],
            username_claim: "preferred_username".into(),
            groups_claim: "groups".into(),
            allow_signup: false,
            signup_only_mapped: true,
            group_map: std::collections::BTreeMap::new(),
            public_url: String::new(),
            ca_file: None,
        }
    }
}

/// How an LDAP connection is secured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LdapTls {
    /// Plain LDAP (only on a trusted network).
    None,
    /// LDAP over TLS (`ldaps://`, port 636).
    #[default]
    Ldaps,
    /// StartTLS on the plain port.
    Starttls,
}

/// `[http.ldap]`.
#[derive(Debug, Clone, PartialEq, Deserialize, serde::Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct LdapConfig {
    pub enabled: bool,
    pub server: String,
    /// Default 636 with `ldaps`, else 389.
    pub port: Option<u16>,
    pub tls: LdapTls,
    /// Accept any server certificate (testing only).
    pub ignore_tls_errors: bool,
    /// CA certificates (PEM) trusted besides the system's.
    pub ca_file: Option<PathBuf>,
    /// The account that searches for users; empty: an anonymous search.
    pub bind_dn: String,
    pub bind_password: String,
    pub bind_password_file: Option<PathBuf>,
    pub search_base: String,
    /// `{username}` is replaced by the (escaped) login name.
    pub user_filter: String,
    /// The attribute listing a user's groups.
    pub group_attribute: String,
    /// The attribute with the user's display name.
    pub display_name_attribute: String,
    pub allow_signup: bool,
    pub signup_only_mapped: bool,
    /// Group (its DN or its CN) → role. Mapped roles are set again at every login.
    pub group_map: std::collections::BTreeMap<String, String>,
}

impl Default for LdapConfig {
    fn default() -> Self {
        LdapConfig {
            enabled: false,
            server: String::new(),
            port: None,
            tls: LdapTls::Ldaps,
            ignore_tls_errors: false,
            ca_file: None,
            bind_dn: String::new(),
            bind_password: String::new(),
            bind_password_file: None,
            search_base: String::new(),
            user_filter: "(&(objectClass=person)(|(uid={username})(sAMAccountName={username})))"
                .into(),
            group_attribute: "memberOf".into(),
            display_name_attribute: "displayName".into(),
            allow_signup: false,
            signup_only_mapped: true,
            group_map: std::collections::BTreeMap::new(),
        }
    }
}

impl LdapConfig {
    pub fn port(&self) -> u16 {
        self.port
            .unwrap_or(if self.tls == LdapTls::Ldaps { 636 } else { 389 })
    }

    pub fn bind_password(&self) -> Result<String, ConfigError> {
        secret_from(
            &self.bind_password,
            self.bind_password_file.as_deref(),
            "[http.ldap] bind_password_file",
        )
    }
}

impl OidcConfig {
    pub fn client_secret(&self) -> Result<String, ConfigError> {
        secret_from(
            &self.client_secret,
            self.client_secret_file.as_deref(),
            "[http.oidc] client_secret_file",
        )
    }
}

/// A secret given in the file, or else read from the first line of `file`.
fn secret_from(value: &str, file: Option<&Path>, what: &str) -> Result<String, ConfigError> {
    match file {
        Some(f) if value.is_empty() => std::fs::read_to_string(f)
            .map(|s| s.lines().next().unwrap_or_default().trim().to_string())
            .map_err(|e| ConfigError::Invalid(format!("{what} {}: {e}", f.display()))),
        _ => Ok(value.to_string()),
    }
}

impl Default for HttpConfig {
    fn default() -> Self {
        HttpConfig {
            listen: vec![
                SocketAddr::from(([0, 0, 0, 0], 8053)),
                SocketAddr::from(([0u16; 8], 8053)),
            ],
            https_listen: Vec::new(),
            certificate: None,
            private_key: None,
            redirect_to_https: false,
            trusted_proxies: Vec::new(),
            real_ip_header: "X-Forwarded-For".into(),
            metrics_networks: Vec::new(),
            acl: Vec::new(),
            read_only: false,
            frame_ancestors: Vec::new(),
            headers: std::collections::BTreeMap::new(),
            login_attempts: 5,
            login_block_secs: 300,
            base_path: String::new(),
            oidc: None,
            ldap: None,
            mdns_advertise: true,
        }
    }
}

/// A header name of letters, digits and `-`, and a value of visible ASCII.
fn axum_header_ok(name: &str, value: &str) -> Result<(), ()> {
    let name_ok = !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let value_ok = value
        .bytes()
        .all(|b| (0x20..0x7f).contains(&b) || b == b'\t');
    if name_ok && value_ok { Ok(()) } else { Err(()) }
}

impl HttpConfig {
    /// The networks that may reach the web service.
    pub fn acl(&self) -> Result<Vec<AccessControl>, ConfigError> {
        self.acl
            .iter()
            .map(|a| {
                a.parse()
                    .map_err(|e| ConfigError::Invalid(format!("[http] acl entry {a:?}: {e}")))
            })
            .collect()
    }

    /// The networks that may read the metrics without logging in.
    pub fn metrics_networks(&self) -> Result<Vec<AccessControl>, ConfigError> {
        self.metrics_networks
            .iter()
            .map(|a| {
                a.parse().map_err(|e| {
                    ConfigError::Invalid(format!("[http] metrics_networks entry {a:?}: {e}"))
                })
            })
            .collect()
    }

    /// The trusted reverse proxies.
    pub fn trusted_proxies(&self) -> Result<Vec<AccessControl>, ConfigError> {
        self.trusted_proxies
            .iter()
            .map(|a| {
                a.parse().map_err(|e| {
                    ConfigError::Invalid(format!("[http] trusted_proxies entry {a:?}: {e}"))
                })
            })
            .collect()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Addresses to serve DNS on (UDP and TCP).
    #[serde(
        default = "default_listen",
        deserialize_with = "crate::listenaddr::deserialize"
    )]
    pub listen: Vec<SocketAddr>,
    /// Default: 1232.
    #[serde(default = "default_udp_payload_size")]
    pub udp_payload_size: u16,
    /// Idle time allowed between requests on a TCP connection.
    #[serde(default = "default_tcp_timeout")]
    pub tcp_receive_timeout_ms: u64,
    #[serde(default = "default_tcp_timeout")]
    pub tcp_send_timeout_ms: u64,
    /// Requests processed concurrently across all listeners; UDP requests over the limit are
    /// dropped and TCP connections wait.
    #[serde(default = "default_max_concurrent_requests")]
    pub max_concurrent_requests: usize,
    #[serde(default = "default_max_tcp_connections")]
    pub max_tcp_connections: usize,
    /// Pipelined requests in flight per TCP connection (RFC 7766 section 6.2.1.1).
    #[serde(default = "default_tcp_pipeline_depth")]
    pub tcp_pipeline_depth: usize,
    /// Pending connections per TCP listener.
    #[serde(default = "default_listen_backlog")]
    pub listen_backlog: u32,
    /// Receive buffer of the UDP listener sockets, KiB (default 2048, so bursts of queries aren't
    /// dropped by the kernel); 0 keeps the OS default.
    /// Linux caps it at `net.core.rmem_max`.
    #[serde(default = "default_udp_buffer_kb")]
    pub udp_receive_buffer_kb: u32,
    /// Send buffer of the UDP listener sockets, KiB; 0 keeps the OS
    /// default. Linux caps it at `net.core.wmem_max`.
    #[serde(default = "default_udp_buffer_kb")]
    pub udp_send_buffer_kb: u32,
    /// Validate DNSSEC in recursive resolution.
    #[serde(default = "default_true")]
    pub dnssec_validation: bool,
    /// A `root-anchors.xml` file (IANA's format) replacing the built-in root trust anchors.
    #[serde(default)]
    pub root_trust_anchors: Option<PathBuf>,
    /// DNS Cookies (RFC 7873): "on" (default), "off", or "required" (UDP needs a valid server
    /// cookie; see `cookies.rs`).
    #[serde(default)]
    pub cookies: crate::cookies::CookieMode,
    /// The server secret for cookies, 32 hex digits (servers behind one anycast address share
    /// it); random per start when unset. `cookie_previous_secret` is still accepted during a
    /// rollover (RFC 9018 section 5).
    #[serde(default)]
    pub cookie_secret: Option<String>,
    #[serde(default)]
    pub cookie_previous_secret: Option<String>,
    /// Follow root KSK rollovers automatically (RFC 5011), keeping the learned keys in
    /// `<data_dir>/root-anchors.json`.
    #[serde(default = "default_true")]
    pub root_trust_anchor_updates: bool,
    /// The server's own domain name: SOA MNAME of zones it creates.
    /// Defaults to the host name, or `dns-server-1` when that is not a valid domain name.
    #[serde(default)]
    pub server_domain: Option<String>,
    /// Server state (the zone store is `<data_dir>/zones`).
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    #[serde(default)]
    pub recursion: RecursionConfig,
    #[serde(default)]
    pub forwarding: ForwardingConfig,
    #[serde(default)]
    pub upstream_check: UpstreamCheckConfig,
    /// The outgoing proxy (none by default).
    #[serde(default)]
    pub proxy: Option<ProxyConfig>,
    #[serde(default)]
    pub cache: CacheConfig,
    #[serde(default)]
    pub ecs: EcsConfig,
    #[serde(default)]
    pub authoritative: AuthoritativeConfig,
    #[serde(default)]
    pub filtering: crate::filterlists::FilteringSection,
    /// Answer special-use names locally.
    #[serde(default = "default_true")]
    pub locally_served_zones: bool,
    /// Proxies and load balancers whose client address information is trusted: an EDNS Client
    /// Subnet option with a full-length prefix from them names the client. `!` denies.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    #[serde(default)]
    pub rate_limit: crate::ratelimit::RateLimitConfig,
    /// Requests dropped by client or question (see `features.rs`).
    #[serde(default)]
    pub access: crate::features::AccessConfig,
    /// Records hosted zones answer when they have none of their own (see `features.rs`).
    #[serde(default)]
    pub default_records: Vec<crate::features::DefaultRecordSet>,
    /// The query log (see `netronym-stats`).
    #[serde(default)]
    pub query_log: netronym_stats::QueryLogConfig,
    /// The statistics (see `netronym-stats`).
    #[serde(default)]
    pub statistics: netronym_stats::StatisticsConfig,
    /// Unusual activity per device (see `anomalies.rs`).
    #[serde(default)]
    pub anomalies: crate::anomalies::AnomaliesConfig,
    /// The change history (see `audit.rs`).
    #[serde(default)]
    pub audit: crate::audit::AuditConfig,
    /// The DHCP server (see `dhcp/mod.rs`).
    #[serde(default)]
    pub dhcp: crate::dhcp::DhcpSection,
    /// What is learned about clients at run time (see `clients.rs`).
    #[serde(default)]
    pub runtime_clients: crate::clients::RuntimeClientsConfig,
    /// The server's own log file.
    #[serde(default)]
    pub log: LogConfig,
    /// Query log export (see `logexport.rs`).
    #[serde(default)]
    pub log_export: crate::logexport::LogExportConfig,
    /// dnstap output (see `dnstap.rs`).
    #[serde(default)]
    pub dnstap: crate::dnstap::DnstapConfig,
    /// OpenTelemetry export (see `otlp.rs`).
    #[serde(default)]
    pub otlp: crate::otlp::OtlpConfig,
    /// The block page web server (see `features.rs`).
    #[serde(default)]
    pub block_page: crate::features::BlockPageConfig,
    /// The web UI and HTTP API.
    #[serde(default)]
    pub http: HttpConfig,
    /// Daily check for a newer release (nothing is installed).
    #[serde(default)]
    pub update_check: crate::updatecheck::UpdateCheckConfig,
    /// The list and service catalogs (downloaded daily).
    #[serde(default)]
    pub catalog: crate::catalog::CatalogConfig,
    /// A stuck server writes a dump and restarts (see `watchdog.rs`).
    #[serde(default)]
    pub watchdog: crate::watchdog::WatchdogConfig,
    /// The server asks each of its listeners a question now and then (see `probes.rs`).
    #[serde(default)]
    pub probes: crate::probes::ProbesConfig,
    /// Notification channels, and the server messages that use them (see `notifications.rs`).
    #[serde(default)]
    pub notifications: crate::notifications::NotificationsConfig,
    /// Health checks of Failover records and the networks under maintenance.
    #[serde(default)]
    pub health_checks: crate::recordtypes::HealthChecksConfig,
    /// Groups of Geo records (the databases are in `<data_dir>/geoip`).
    #[serde(default)]
    pub geoip: crate::recordtypes::GeoIpConfig,
    /// DNSBL record lists (the files are in `<data_dir>/dnsbl`).
    #[serde(default)]
    pub dnsbl: crate::recordtypes::DnsblConfig,
    /// Names answered with another zone's records.
    #[serde(default)]
    pub zone_aliases: crate::recordtypes::ZoneAliasesConfig,
    /// DNS-over-TLS listeners.
    #[serde(default, deserialize_with = "crate::listenaddr::deserialize")]
    pub dot_listen: Vec<SocketAddr>,
    /// DNS-over-HTTPS listeners.
    #[serde(default, deserialize_with = "crate::listenaddr::deserialize")]
    pub doh_listen: Vec<SocketAddr>,
    /// Plain-HTTP DoH listeners for a TLS-terminating reverse proxy in `trusted_proxies`.
    #[serde(default, deserialize_with = "crate::listenaddr::deserialize")]
    pub doh_plain_listen: Vec<SocketAddr>,
    /// UDP and TCP listeners for a load balancer sending PROXY protocol v1/v2 headers (port 538);
    /// serves only `trusted_proxies`.
    #[serde(default, deserialize_with = "crate::listenaddr::deserialize")]
    pub proxy_listen: Vec<SocketAddr>,
    /// DNS-over-QUIC listeners.
    #[serde(default, deserialize_with = "crate::listenaddr::deserialize")]
    pub doq_listen: Vec<SocketAddr>,
    /// DNS-over-HTTPS over HTTP/3 listeners.
    #[serde(default, deserialize_with = "crate::listenaddr::deserialize")]
    pub doh3_listen: Vec<SocketAddr>,
    /// QUIC idle timeout, milliseconds.
    #[serde(default = "default_quic_idle_timeout")]
    pub quic_idle_timeout_ms: u64,
    #[serde(default = "default_quic_max_streams")]
    pub quic_max_inbound_streams: u32,
    /// The header a trusted reverse proxy names the client in; "" for none.
    #[serde(default = "default_real_ip_header")]
    pub http_real_ip_header: String,
    #[serde(default)]
    pub tls: Option<crate::tls::TlsConfig>,
    #[serde(default, rename = "tsig_key")]
    pub tsig_keys: Vec<TsigKeyConfig>,
    #[serde(default, rename = "zone")]
    pub zones: Vec<ZoneConfig>,
}

/// A TSIG key.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TsigKeyConfig {
    pub name: String,
    pub algorithm: String,
    /// Base64; anything that is not valid base64 is used as UTF-8 text.
    pub secret: String,
}

/// Iterative resolver settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RecursionConfig {
    pub mode: RecursionMode,
    pub acl: Vec<String>,
    pub qname_minimization: bool,
    pub randomize_name: bool,
    pub ipv6: Ipv6Choice,
    pub retries: u32,
    pub timeout_ms: u64,
    pub concurrency: usize,
    pub max_stack_count: usize,
    /// How long a client waits for a resolution before getting SERVFAIL.
    pub client_timeout_ms: u64,
    /// Replaces the built-in root hints ("ip" or "ip:port").
    pub root_servers: Vec<String>,
    /// Keep a verified local copy of the root zone and resolve from it (RFC 8806).
    pub local_root: bool,
    /// Transfer sources for the local root ("ip" or "ip:port"); ICANN's root zone transfer
    /// service and the root servers that allow AXFR when empty.
    pub local_root_sources: Vec<String>,
    /// Resolutions running at once, per CPU core (default 100); 50 times as many may wait.
    pub max_concurrent_resolutions_per_core: usize,
    /// Local IPv4 address queries to name servers and forwarders are sent from.
    pub source_ipv4: Option<std::net::Ipv4Addr>,
    /// Local IPv6 address queries to name servers and forwarders are sent from.
    pub source_ipv6: Option<std::net::Ipv6Addr>,
}

impl Default for RecursionConfig {
    fn default() -> Self {
        let r = RecursiveSettings::default();
        RecursionConfig {
            mode: RecursionMode::default(),
            acl: Vec::new(),
            qname_minimization: r.qname_minimization,
            randomize_name: r.randomize_name,
            ipv6: Ipv6Choice::Disabled,
            retries: r.retries,
            timeout_ms: r.timeout.as_millis() as u64,
            concurrency: r.concurrency,
            max_stack_count: r.max_stack_count,
            client_timeout_ms: 2000,
            root_servers: Vec::new(),
            local_root: false,
            local_root_sources: Vec::new(),
            max_concurrent_resolutions_per_core: 100,
            source_ipv4: None,
            source_ipv6: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Ipv6Choice {
    Disabled,
    Enabled,
    Preferred,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrategyChoice {
    Sequential,
    #[default]
    Parallel,
    Fastest,
    Weighted,
    RoundRobin,
}

impl StrategyChoice {
    fn strategy(self) -> Strategy {
        match self {
            StrategyChoice::Sequential => Strategy::Sequential,
            StrategyChoice::Parallel => Strategy::Parallel,
            StrategyChoice::Fastest => Strategy::Fastest,
            StrategyChoice::Weighted => Strategy::Weighted,
            StrategyChoice::RoundRobin => Strategy::RoundRobin,
        }
    }
}

/// Forwarders. With forwarders set,
/// every name not hosted here is resolved through them instead of from the root.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ForwardingConfig {
    /// Name server addresses in any form `NameServerAddress` accepts: "1.1.1.1", "[2606::]:53",
    /// "dns.example (192.0.2.1)", "tcp://...", "tls://...", "https://...", "quic://...".
    /// Each entry may end in `;weight=N` (1 to 100) and `;backup`: "9.9.9.9;weight=3",
    /// "1.1.1.1;backup".
    pub forwarders: Vec<String>,
    /// How queries are spread over the forwarders.
    pub strategy: StrategyChoice,
    /// The removed `concurrent` key, kept only to refuse it with a hint.
    #[serde(rename = "concurrent")]
    removed_concurrent: Option<toml::Value>,
    pub retries: u32,
    pub timeout_ms: u64,
    /// Forwarders raced at once by the `parallel` strategy.
    pub concurrency: usize,
    /// Asked when the forwarders (or iterative resolution) fail to answer.
    pub fallback: Vec<String>,
    /// Reverse lookups of private addresses go here (the router, usually).
    pub private_ptr_upstreams: Vec<String>,
    /// Forward names without a dot; `false` answers them NXDOMAIN.
    pub forward_single_label: bool,
    /// Answers holding one of these addresses or networks become NXDOMAIN.
    pub bogus_nxdomain: Vec<String>,
    /// Domains never forwarded: names under them not answered here get NXDOMAIN.
    pub local_domains: Vec<String>,
}

impl Default for ForwardingConfig {
    fn default() -> Self {
        ForwardingConfig {
            forwarders: Vec::new(),
            strategy: StrategyChoice::default(),
            removed_concurrent: None,
            retries: 3,
            timeout_ms: 2000,
            concurrency: 2,
            fallback: Vec::new(),
            private_ptr_upstreams: Vec::new(),
            forward_single_label: true,
            bogus_nxdomain: Vec::new(),
            local_domains: Vec::new(),
        }
    }
}

/// `[proxy]`: the outgoing proxy for resolution, forwarders and downloads (upstream
/// `ProxyType`, `ProxyAddress`, `ProxyPort`, `ProxyUsername`, `ProxyPassword`, `ProxyBypass`).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    /// `socks5` (carries UDP when the proxy supports UDP ASSOCIATE) or `http` (TCP only; UDP
    /// queries go over TCP).
    #[serde(rename = "type")]
    pub kind: ProxyKindChoice,
    /// Host name or address, with the port: `127.0.0.1:9050`, `proxy.example:3128`.
    pub address: String,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    /// Destinations reached directly: addresses, networks and domains (with subdomains).
    /// Default: loopback, link-local and `localhost`.
    #[serde(default)]
    pub bypass: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyKindChoice {
    Socks5,
    Http,
}

impl ProxyConfig {
    /// The proxy for outgoing connections.
    pub fn build(&self) -> Result<netronym_client::Proxy, ConfigError> {
        let bad = |e: &dyn std::fmt::Display| ConfigError::Invalid(format!("[proxy]: {e}"));
        let (host, port) = match self.address.parse::<SocketAddr>() {
            Ok(a) => (a.ip().to_string(), a.port()),
            Err(_) => {
                let (h, p) = self
                    .address
                    .rsplit_once(':')
                    .ok_or_else(|| bad(&format!("address {:?} needs a port", self.address)))?;
                (h.to_string(), p.parse::<u16>().map_err(|e| bad(&e))?)
            }
        };
        let endpoint = match host.parse::<IpAddr>() {
            Ok(ip) => netronym_client::Endpoint::Ip(SocketAddr::new(ip, port)),
            Err(_) if !host.is_empty() => {
                netronym_client::Endpoint::Domain(netronym_client::DomainEndpoint { host, port })
            }
            Err(_) => return Err(bad(&"empty address")),
        };
        let credentials = match (&self.username, &self.password) {
            (Some(u), p) if !u.is_empty() => Some((u.clone(), p.clone().unwrap_or_default())),
            _ => None,
        };
        let kind = match self.kind {
            ProxyKindChoice::Socks5 => netronym_client::ProxyKind::Socks5,
            ProxyKindChoice::Http => netronym_client::ProxyKind::Http,
        };
        let mut proxy = netronym_client::Proxy::new(kind, endpoint, credentials);
        if let Some(list) = &self.bypass {
            let items = list
                .iter()
                .map(|b| netronym_client::BypassItem::parse(b).map_err(|e| bad(&e)))
                .collect::<Result<Vec<_>, _>>()?;
            proxy = proxy.with_bypass_list(items);
        }
        Ok(proxy)
    }
}

/// Second opinions on forwarded answers: a sample of the questions the global forwarders
/// answered is asked again of another upstream and the answers are compared.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct UpstreamCheckConfig {
    pub enabled: bool,
    /// Check one forwarded question in this many (1 to 1 000 000).
    pub sample_every: u32,
    /// The upstream to compare against, in any form a forwarder takes. Empty: another member of
    /// `[forwarding] forwarders`.
    pub reference: String,
}

impl Default for UpstreamCheckConfig {
    fn default() -> Self {
        UpstreamCheckConfig {
            enabled: false,
            sample_every: 100,
            reference: String::new(),
        }
    }
}

/// Resolver cache.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CacheConfig {
    pub maximum_entries: u64,
    /// Estimate whether a larger or smaller cache would help (the Cache page and
    /// `GET /api/v1/cache`).
    pub sizing_advice: bool,
    pub minimum_ttl: u32,
    pub maximum_ttl: u32,
    pub negative_ttl: u32,
    pub failure_ttl: u32,
    pub serve_stale: bool,
    /// How long expired records are kept for serve-stale (seconds).
    pub serve_stale_ttl: u32,
    pub serve_stale_answer_ttl: u32,
    pub serve_stale_reset_ttl: u32,
    pub serve_stale_max_wait_ms: u64,
    pub prefetch: bool,
    pub prefetch_eligibility: u32,
    pub prefetch_trigger: u32,
    /// With DNSSEC validation on: answer NXDOMAIN/NODATA from validated NSEC/NSEC3 records
    /// already in the cache (RFC 8198).
    pub aggressive_nsec: bool,
    /// Save the cache to `<data_dir>/cache.bin` on shutdown and load it at start.
    pub save: bool,
}

impl Default for CacheConfig {
    fn default() -> Self {
        let c = CacheSettings::default();
        CacheConfig {
            maximum_entries: c.maximum_entries,
            sizing_advice: c.sizing_advice,
            minimum_ttl: c.minimum_ttl,
            maximum_ttl: c.maximum_ttl,
            negative_ttl: c.negative_ttl,
            failure_ttl: c.failure_ttl,
            serve_stale: c.serve_stale,
            serve_stale_ttl: c.serve_stale_ttl,
            serve_stale_answer_ttl: c.serve_stale_answer_ttl,
            serve_stale_reset_ttl: c.serve_stale_reset_ttl,
            serve_stale_max_wait_ms: 1800,
            prefetch: true,
            prefetch_eligibility: 2,
            prefetch_trigger: 9,
            aggressive_nsec: c.aggressive_nsec,
            save: true,
        }
    }
}

/// EDNS Client Subnet.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct EcsConfig {
    pub enabled: bool,
    pub ipv4_prefix: u8,
    pub ipv6_prefix: u8,
    pub ipv4_override: Option<String>,
    pub ipv6_override: Option<String>,
}

impl Default for EcsConfig {
    fn default() -> Self {
        let e = EcsSettings::default();
        EcsConfig {
            enabled: e.enabled,
            ipv4_prefix: e.ipv4_prefix,
            ipv6_prefix: e.ipv6_prefix,
            ipv4_override: None,
            ipv6_override: None,
        }
    }
}

/// A zone loaded from a zone file, with optional zone options.
#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "toml::Table")]
pub struct ZoneConfig {
    pub name: String,
    pub file: PathBuf,
    pub options: ZoneOptionsConfig,
}

impl TryFrom<toml::Table> for ZoneConfig {
    type Error = String;

    fn try_from(mut t: toml::Table) -> Result<Self, String> {
        let mut take_str = |key: &str| match t.remove(key) {
            Some(toml::Value::String(s)) => Ok(s),
            Some(_) => Err(format!("zone {key} must be a string")),
            None => Err(format!("zone is missing {key}")),
        };
        let name = take_str("name")?;
        let file = PathBuf::from(take_str("file")?);
        let options = ZoneOptionsConfig::deserialize(t).map_err(|e| format!("zone {name}: {e}"))?;
        Ok(ZoneConfig {
            name,
            file,
            options,
        })
    }
}

/// Zone options that can be set in `[[zone]]` and with `netronymd zone set` (names as in
/// the zone store, values as strings).
#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct ZoneOptionsConfig {
    pub query_access: Option<String>,
    pub query_access_acl: Option<Vec<String>>,
    pub zone_transfer: Option<String>,
    pub zone_transfer_acl: Option<Vec<String>>,
    pub zone_transfer_tsig_key_names: Option<Vec<String>>,
    pub notify: Option<String>,
    #[cfg_attr(feature = "openapi", schema(value_type = Option<Vec<String>>))]
    pub notify_name_servers: Option<Vec<IpAddr>>,
    /// Secondary and stub zones: primary addresses ("192.0.2.1", "ns1.example.com",
    /// "192.0.2.1:5353").
    pub primary_name_servers: Option<Vec<String>>,
    /// Secondary zones: "tcp" (default) or "tls" (RFC 9103).
    pub primary_zone_transfer_protocol: Option<String>,
    pub primary_zone_transfer_tsig_key_name: Option<String>,
    /// Secondary zones: verify the zone's ZONEMD digest (RFC 8976) after each transfer.
    pub validate_zone: Option<bool>,
    /// Primary zones: publish a ZONEMD digest (RFC 8976), updated with every change.
    pub publish_zonemd: Option<bool>,
    /// Catalog zone (RFC 9432) this zone is a member of ("" to leave it).
    pub catalog: Option<String>,
    /// Members keep their own query access, zone transfer or NOTIFY settings instead of the
    /// catalog's.
    pub override_catalog_query_access: Option<bool>,
    pub override_catalog_zone_transfer: Option<bool>,
    pub override_catalog_notify: Option<bool>,
    /// Catalog zones with notify = "separate-name-servers-for-catalog-and-member-zones": where
    /// the catalog itself is announced.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<Vec<String>>))]
    pub notify_secondary_catalog_name_servers: Option<Vec<IpAddr>>,
    /// Dynamic updates (RFC 2136): same values as `zone_transfer`.
    pub update: Option<String>,
    pub update_acl: Option<Vec<String>>,
    /// TSIG key name → domain (`host.example.com` or `*.example.com`) → allowed types ("ANY"
    /// for all). With any policy set, updates must be signed by one of these keys.
    pub update_policies:
        Option<std::collections::BTreeMap<String, std::collections::BTreeMap<String, Vec<String>>>>,
}

impl Config {
    /// Values for new primary zones' SOA and NS.
    pub fn primary_zone_defaults(&self) -> netronym_zone::auth::PrimaryZoneDefaults {
        let a = &self.authoritative;
        netronym_zone::auth::PrimaryZoneDefaults {
            server_domain: self.server_domain(),
            responsible_person: a.responsible_person.as_deref().and_then(responsible_person),
            soa_ttl: a.default_soa_record_ttl,
            ns_ttl: a.default_ns_record_ttl,
            serial_date_scheme: a.soa_serial_date_scheme,
        }
    }

    /// The server's domain name: the configured name, else the host name in lower case,
    /// else `dns-server-1`.
    pub fn server_domain(&self) -> Name {
        let host = || {
            std::env::var("HOSTNAME")
                .ok()
                .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
                .map(|h| h.trim().to_ascii_lowercase())
        };
        self.server_domain
            .clone()
            .or_else(host)
            .filter(|h| !h.is_empty() && h.parse::<IpAddr>().is_err())
            .and_then(|h| Name::from_api_str(h.trim_end_matches('.')).ok())
            .filter(|n| !n.is_root() && n.is_valid_domain_name())
            .unwrap_or_else(|| Name::parse("dns-server-1.").unwrap_or_else(|_| Name::root()))
    }
}

impl Config {
    /// The server's name without the trailing dot: dnstap's identity and the OpenTelemetry host.
    pub fn host_label(&self) -> String {
        self.server_domain()
            .to_string()
            .trim_end_matches('.')
            .to_owned()
    }
}

impl ZoneOptionsConfig {
    /// Applies the options that are set to `o`.
    pub fn apply(&self, o: &mut ZoneOptions) -> Result<(), String> {
        fn named<T>(field: &str, v: &str, f: fn(&str) -> Option<T>) -> Result<T, String> {
            f(v).ok_or_else(|| format!("invalid {field} {v:?}"))
        }
        fn acl(field: &str, v: &[String]) -> Result<Vec<AccessControl>, String> {
            v.iter()
                .map(|a| {
                    a.parse()
                        .map_err(|e| format!("invalid {field} entry {a:?}: {e}"))
                })
                .collect()
        }
        if let Some(v) = &self.query_access {
            o.query_access = named("query_access", v, QueryAccess::from_name)?;
        }
        if let Some(v) = &self.query_access_acl {
            o.query_access_acl = acl("query_access_acl", v)?;
        }
        if let Some(v) = &self.zone_transfer {
            o.zone_transfer = named("zone_transfer", v, TransferAccess::from_name)?;
        }
        if let Some(v) = &self.zone_transfer_acl {
            o.zone_transfer_acl = acl("zone_transfer_acl", v)?;
        }
        if let Some(v) = &self.zone_transfer_tsig_key_names {
            o.zone_transfer_tsig_key_names = v
                .iter()
                .map(|k| k.trim_end_matches('.').to_ascii_lowercase())
                .collect();
        }
        if let Some(v) = &self.notify {
            o.notify = named("notify", v, NotifyMode::from_name)?;
        }
        if let Some(v) = &self.notify_name_servers {
            o.notify_name_servers = v.clone();
        }
        if let Some(v) = &self.primary_name_servers {
            for p in v {
                netronym_client::NameServerAddress::parse(p)
                    .map_err(|e| format!("invalid primary_name_servers entry {p:?}: {e}"))?;
            }
            o.primary_name_servers = v.clone();
        }
        if let Some(v) = &self.primary_zone_transfer_protocol {
            let v = v.to_ascii_lowercase();
            if v != "tcp" && v != "tls" {
                return Err(format!(
                    "invalid primary_zone_transfer_protocol {v:?} (tcp or tls)"
                ));
            }
            o.primary_zone_transfer_protocol = v;
        }
        if let Some(v) = &self.primary_zone_transfer_tsig_key_name {
            o.primary_zone_transfer_tsig_key_name =
                (!v.is_empty()).then(|| v.trim_end_matches('.').to_ascii_lowercase());
        }
        if let Some(v) = self.validate_zone {
            o.validate_zone = v;
        }
        if let Some(v) = self.publish_zonemd {
            o.publish_zonemd = v;
        }
        if let Some(v) = &self.catalog {
            o.catalog = if v.is_empty() {
                None
            } else {
                Some(
                    Name::from_api_str(v.trim_end_matches('.'))
                        .map_err(|e| format!("invalid catalog {v:?}: {e}"))?,
                )
            };
        }
        if let Some(v) = self.override_catalog_query_access {
            o.override_catalog_query_access = v;
        }
        if let Some(v) = self.override_catalog_zone_transfer {
            o.override_catalog_zone_transfer = v;
        }
        if let Some(v) = self.override_catalog_notify {
            o.override_catalog_notify = v;
        }
        if let Some(v) = &self.notify_secondary_catalog_name_servers {
            o.notify_secondary_catalog_name_servers = v.clone();
        }
        if let Some(v) = &self.update {
            o.update = named("update", v, TransferAccess::from_name)?;
        }
        if let Some(v) = &self.update_acl {
            o.update_acl = acl("update_acl", v)?;
        }
        if let Some(v) = &self.update_policies {
            let normalize = |s: &str| s.trim_end_matches('.').to_ascii_lowercase();
            let mut policies = netronym_zone::options::UpdatePolicies::new();
            for (key, domains) in v {
                let mut map = std::collections::BTreeMap::new();
                for (domain, types) in domains {
                    let domain = normalize(domain);
                    let bare = domain.strip_prefix("*.").unwrap_or(&domain);
                    if Name::from_api_str(bare).is_err() {
                        return Err(format!("invalid update_policies domain {domain:?}"));
                    }
                    let types = types
                        .iter()
                        .map(|t| {
                            t.parse::<netronym_proto::Rtype>()
                                .map_err(|_| format!("invalid update_policies type {t:?}"))
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                    map.insert(domain, types);
                }
                policies.insert(normalize(key), map);
            }
            o.update_policies = policies;
        }
        Ok(())
    }
}

/// Authoritative server settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuthoritativeConfig {
    /// Networks allowed to transfer every zone regardless of zone settings.
    pub zone_transfer_allowed_networks: Vec<String>,
    /// Networks whose NOTIFY is accepted for any secondary zone.
    pub notify_allowed_networks: Vec<String>,
    /// Minimum seconds between refreshes of secondary and stub zones.
    pub min_soa_refresh: u32,
    /// Minimum seconds between retries (zone refresh and NOTIFY).
    pub min_soa_retry: u32,
    /// PEM file with CA certificates trusted for XFR-over-TLS primaries, in addition to the
    /// system roots (relative to this file).
    pub xfr_tls_ca: Option<PathBuf>,
    /// Seconds between passes of the DNSSEC timer (key state changes, signature refresh);
    /// 15 minutes by default.
    pub dnssec_timer_interval: u64,
    /// TTL of records added without one.
    pub default_record_ttl: u32,
    /// TTL of a new primary zone's NS record.
    pub default_ns_record_ttl: u32,
    /// TTL and minimum of a new primary zone's SOA.
    pub default_soa_record_ttl: u32,
    /// A new primary zone's SOA RNAME, as a mailbox or domain (`hostmaster@example.com`);
    /// default `hostadmin.<zone>`.
    pub responsible_person: Option<String>,
    /// New primary zones number their SOA serials YYYYMMDDnn.
    pub soa_serial_date_scheme: bool,
}

impl Default for AuthoritativeConfig {
    fn default() -> Self {
        AuthoritativeConfig {
            zone_transfer_allowed_networks: Vec::new(),
            notify_allowed_networks: Vec::new(),
            min_soa_refresh: 300,
            min_soa_retry: 300,
            xfr_tls_ca: None,
            dnssec_timer_interval: 900,
            default_record_ttl: 3600,
            default_ns_record_ttl: 14_400,
            default_soa_record_ttl: 900,
            responsible_person: None,
            soa_serial_date_scheme: false,
        }
    }
}

/// `hostmaster@example.com` or `hostmaster.example.com` as an SOA RNAME (RFC 1035 section 8:
/// the mailbox's local part becomes the first label).
fn responsible_person(s: &str) -> Option<Name> {
    let s = s.trim().trim_end_matches('.');
    let text = match s.split_once('@') {
        Some((local, domain)) => format!("{}.{domain}.", local.replace('.', "\\.")),
        None => format!("{s}."),
    };
    Name::parse(&text).ok().filter(|n| !n.is_root())
}

fn default_listen() -> Vec<SocketAddr> {
    vec![
        SocketAddr::from(([0, 0, 0, 0], 53)),
        SocketAddr::from(([0u16; 8], 53)),
    ]
}
fn default_udp_payload_size() -> u16 {
    netronym_proto::edns::DEFAULT_UDP_PAYLOAD_SIZE
}
fn default_tcp_timeout() -> u64 {
    10_000
}
fn default_max_concurrent_requests() -> usize {
    4096
}
fn default_max_tcp_connections() -> usize {
    1024
}
fn default_tcp_pipeline_depth() -> usize {
    32
}
fn cores() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get())
}
fn default_udp_buffer_kb() -> u32 {
    2048
}
fn default_listen_backlog() -> u32 {
    100
}
fn default_true() -> bool {
    true
}
fn default_quic_idle_timeout() -> u64 {
    60_000
}

fn default_quic_max_streams() -> u32 {
    100
}

fn default_real_ip_header() -> String {
    "X-Real-IP".into()
}

fn default_data_dir() -> PathBuf {
    PathBuf::from("/var/lib/netronym")
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {0}: {1}")]
    Read(PathBuf, std::io::Error),
    #[error("invalid configuration {0}: {1}")]
    Toml(PathBuf, toml::de::Error),
    #[error("invalid zone name {0:?}")]
    ZoneName(String),
    #[error("zone {0}: {1}")]
    ZoneFile(String, ZoneFileError),
    #[error("zone {0}: {1}")]
    Zone(String, ZoneError),
    #[error("{0}")]
    Invalid(String),
    #[error("zone store: {0}")]
    Store(#[from] StoreError),
    #[error("zone {0} is both in the zone store and a configured zone file")]
    Duplicate(String),
}

impl Config {
    /// The query log and statistics settings.
    pub fn stats_settings(&self) -> netronym_stats::Settings {
        netronym_stats::Settings {
            query_log: self.query_log.clone(),
            statistics: self.statistics.clone(),
        }
    }

    pub fn from_toml(text: &str, path: &Path) -> Result<Self, ConfigError> {
        let mut cfg: Config =
            toml::from_str(text).map_err(|e| ConfigError::Toml(path.to_path_buf(), e))?;
        let base = path.parent().unwrap_or(Path::new("."));
        if cfg.data_dir.is_relative() {
            cfg.data_dir = base.join(&cfg.data_dir);
        }
        cfg.filtering.resolve_paths(base);
        if let Some(tls) = &mut cfg.tls {
            for p in [&mut tls.certificate, &mut tls.private_key] {
                if p.is_relative() {
                    *p = base.join(&*p);
                }
            }
        }
        for p in [&mut cfg.http.certificate, &mut cfg.http.private_key]
            .into_iter()
            .flatten()
        {
            if p.is_relative() {
                *p = base.join(&*p);
            }
        }
        if let Some(o) = &mut cfg.http.oidc {
            for p in [&mut o.client_secret_file, &mut o.ca_file]
                .into_iter()
                .flatten()
            {
                if p.is_relative() {
                    *p = base.join(&*p);
                }
            }
        }
        if let Some(l) = &mut cfg.http.ldap {
            for p in [&mut l.ca_file, &mut l.bind_password_file]
                .into_iter()
                .flatten()
            {
                if p.is_relative() {
                    *p = base.join(&*p);
                }
            }
        }
        for p in [
            &mut cfg.block_page.certificate,
            &mut cfg.block_page.private_key,
            &mut cfg.block_page.page,
        ]
        .into_iter()
        .flatten()
        {
            if p.is_relative() {
                *p = base.join(&*p);
            }
        }
        cfg.log_export.resolve(base).map_err(ConfigError::Invalid)?;
        cfg.dnstap.resolve(base).map_err(ConfigError::Invalid)?;
        cfg.otlp.resolve(base).map_err(ConfigError::Invalid)?;
        cfg.dhcp.check().map_err(ConfigError::Invalid)?;
        cfg.runtime_clients
            .resolve(base)
            .map_err(ConfigError::Invalid)?;
        cfg.update_check.validate().map_err(ConfigError::Invalid)?;
        cfg.catalog.validate().map_err(ConfigError::Invalid)?;
        cfg.watchdog.validate().map_err(ConfigError::Invalid)?;
        cfg.probes.validate().map_err(ConfigError::Invalid)?;
        cfg.anomalies.validate().map_err(ConfigError::Invalid)?;
        cfg.audit.validate().map_err(ConfigError::Invalid)?;
        cfg.notifications
            .validate(&cfg.dhcp.scopes)
            .map_err(ConfigError::Invalid)?;
        cfg.health_checks.validate().map_err(ConfigError::Invalid)?;
        cfg.geoip.validate().map_err(ConfigError::Invalid)?;
        cfg.dnsbl.validate().map_err(ConfigError::Invalid)?;
        cfg.zone_aliases.validate().map_err(ConfigError::Invalid)?;
        if let Some(d) = &mut cfg.log.dir
            && d.is_relative()
        {
            *d = base.join(&*d);
        }
        if let Some(l) = &cfg.log.level {
            tracing_subscriber_level_check(l)?;
        }
        if cfg.block_page.certificate.is_some() != cfg.block_page.private_key.is_some() {
            return Err(ConfigError::Invalid(
                "[block_page] certificate and private_key go together".into(),
            ));
        }
        if cfg.http.certificate.is_some() != cfg.http.private_key.is_some() {
            return Err(ConfigError::Invalid(
                "[http] certificate and private_key go together".into(),
            ));
        }
        if cfg.http.redirect_to_https && cfg.http.https_listen.is_empty() {
            return Err(ConfigError::Invalid(
                "[http] redirect_to_https needs https_listen".into(),
            ));
        }
        cfg.http.trusted_proxies()?;
        cfg.http.metrics_networks()?;
        cfg.http.acl()?;
        for (k, v) in &cfg.http.headers {
            if axum_header_ok(k, v).is_err() {
                return Err(ConfigError::Invalid(format!(
                    "[http] headers: invalid header {k:?}"
                )));
            }
        }
        let base_path = &cfg.http.base_path;
        if !base_path.is_empty()
            && (!base_path.starts_with('/')
                || base_path.ends_with('/')
                || base_path.contains("//")
                || !base_path
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/-_.~".contains(&b)))
        {
            return Err(ConfigError::Invalid(format!(
                "[http] base_path {base_path:?}: expected a path such as /netronym (no trailing slash)"
            )));
        }
        if let Some(o) = cfg.http.oidc.as_ref().filter(|o| o.enabled) {
            let url = |what: &str, u: &str| {
                url::Url::parse(u)
                    .ok()
                    .filter(|u| {
                        u.scheme() == "https"
                            || u.host_str().is_some_and(|h| {
                                h == "localhost"
                                    || h.parse::<std::net::IpAddr>()
                                        .is_ok_and(|ip| ip.is_loopback())
                            })
                    })
                    .map(|_| ())
                    .ok_or_else(|| {
                        ConfigError::Invalid(format!(
                            "[http.oidc] {what} {u:?}: expected an https:// URL"
                        ))
                    })
            };
            url("issuer", &o.issuer)?;
            if let Some(m) = &o.metadata_url {
                url("metadata_url", m)?;
            }
            if !o.public_url.is_empty() {
                url::Url::parse(&o.public_url)
                    .map_err(|e| ConfigError::Invalid(format!("[http.oidc] public_url: {e}")))?;
            }
            if o.client_id.is_empty() {
                return Err(ConfigError::Invalid("[http.oidc] needs a client_id".into()));
            }
            if !o.scopes.iter().any(|s| s == "openid") {
                return Err(ConfigError::Invalid(
                    "[http.oidc] scopes must include openid".into(),
                ));
            }
        }
        if let Some(l) = cfg.http.ldap.as_ref().filter(|l| l.enabled) {
            if l.server.trim().is_empty() || l.search_base.trim().is_empty() {
                return Err(ConfigError::Invalid(
                    "[http.ldap] needs a server and a search_base".into(),
                ));
            }
            if !l.user_filter.contains("{username}") {
                return Err(ConfigError::Invalid(
                    "[http.ldap] user_filter must contain {username}".into(),
                ));
            }
        }
        for f in &cfg.http.frame_ancestors {
            if f.is_empty() || f.contains([';', ',', ' ', '\'', '"']) {
                return Err(ConfigError::Invalid(format!(
                    "[http] frame_ancestors: invalid source {f:?}"
                )));
            }
        }
        if !cfg.proxy_listen.is_empty() && cfg.trusted_proxies.is_empty() {
            return Err(ConfigError::Invalid(
                "proxy_listen needs trusted_proxies (the load balancers)".into(),
            ));
        }
        let encrypted = [
            &cfg.dot_listen,
            &cfg.doh_listen,
            &cfg.doq_listen,
            &cfg.doh3_listen,
        ];
        if cfg.tls.is_none() && encrypted.iter().any(|l| !l.is_empty()) {
            return Err(ConfigError::Invalid(
                "dot_listen, doh_listen, doq_listen and doh3_listen need a [tls] section".into(),
            ));
        }
        if let Some(ca) = &mut cfg.authoritative.xfr_tls_ca
            && ca.is_relative()
        {
            *ca = base.join(&*ca);
        }
        if let Some(a) = &mut cfg.root_trust_anchors
            && a.is_relative()
        {
            *a = base.join(&*a);
        }
        for z in &mut cfg.zones {
            if z.file.is_relative() {
                z.file = base.join(&z.file);
            }
        }
        // Plain DNS may be off (AdGuard Home `serve_plain_dns = false`) when an encrypted
        // listener serves instead.
        if cfg.listen.is_empty()
            && cfg.dot_listen.is_empty()
            && cfg.doh_listen.is_empty()
            && cfg.doh_plain_listen.is_empty()
            && cfg.doq_listen.is_empty()
            && cfg.doh3_listen.is_empty()
            && cfg.proxy_listen.is_empty()
        {
            return Err(ConfigError::Invalid(
                "no DNS listener: set listen or one of the encrypted listeners".into(),
            ));
        }
        if cfg.udp_payload_size < 512 {
            return Err(ConfigError::Invalid(
                "udp_payload_size must be at least 512".into(),
            ));
        }
        if cfg.max_concurrent_requests == 0
            || cfg.max_tcp_connections == 0
            || cfg.tcp_pipeline_depth == 0
            || cfg.listen_backlog == 0
            || cfg.recursion.max_concurrent_resolutions_per_core == 0
        {
            return Err(ConfigError::Invalid(
                "concurrency limits must be at least 1".into(),
            ));
        }
        if [cfg.udp_receive_buffer_kb, cfg.udp_send_buffer_kb]
            .iter()
            .any(|&k| k != 0 && !(8..=65536).contains(&k))
        {
            return Err(ConfigError::Invalid(
                "UDP buffer sizes must be 0 (the OS default) or 8 to 65536 KiB".into(),
            ));
        }
        cfg.recursion_settings()?;
        cfg.root_trust_anchors()?;
        cfg.tsig_keys()?;
        cfg.zone_transfer_allowed_networks()?;
        if let Some(p) = &cfg.authoritative.responsible_person
            && responsible_person(p).is_none()
        {
            return Err(ConfigError::Invalid(format!(
                "authoritative.responsible_person: not a mailbox or domain: {p:?}"
            )));
        }
        cfg.notify_allowed_networks()?;
        for z in &cfg.zones {
            let mut o = ZoneOptions::defaults_for(netronym_zone::options::ZoneKind::Primary);
            z.options
                .apply(&mut o)
                .map_err(|e| ConfigError::Invalid(format!("zone {}: {e}", z.name)))?;
        }
        Ok(cfg)
    }

    pub fn zone_transfer_allowed_networks(&self) -> Result<Vec<Subnet>, ConfigError> {
        Self::subnets(
            "zone_transfer_allowed_networks",
            &self.authoritative.zone_transfer_allowed_networks,
        )
    }

    /// Trust anchors for XFR-over-TLS (system roots plus `xfr_tls_ca`).
    pub fn xfr_tls(&self) -> Result<std::sync::Arc<netronym_client::TlsSettings>, ConfigError> {
        let Some(path) = &self.authoritative.xfr_tls_ca else {
            return Ok(netronym_client::TlsSettings::system());
        };
        let pem = std::fs::read(path).map_err(|e| ConfigError::Read(path.clone(), e))?;
        netronym_client::TlsSettings::system_with_pem(&pem)
            .map(std::sync::Arc::new)
            .map_err(|e| {
                ConfigError::Invalid(format!("authoritative.xfr_tls_ca {}: {e}", path.display()))
            })
    }

    pub fn notify_allowed_networks(&self) -> Result<Vec<Subnet>, ConfigError> {
        Self::subnets(
            "notify_allowed_networks",
            &self.authoritative.notify_allowed_networks,
        )
    }

    fn subnets(field: &str, list: &[String]) -> Result<Vec<Subnet>, ConfigError> {
        list.iter()
            .map(|n| {
                n.parse::<Subnet>()
                    .map_err(|e| ConfigError::Invalid(format!("authoritative.{field} {n:?}: {e}")))
            })
            .collect()
    }

    /// The configured TSIG keys, validated.
    pub fn tsig_keys(&self) -> Result<TsigKeys, ConfigError> {
        let mut keys = TsigKeys::new();
        for k in &self.tsig_keys {
            let name = Self::zone_name(&k.name)
                .map_err(|_| ConfigError::Invalid(format!("invalid TSIG key name {:?}", k.name)))?;
            let algorithm = TsigAlgorithm::from_name(&k.algorithm).ok_or_else(|| {
                ConfigError::Invalid(format!(
                    "TSIG key {}: unsupported algorithm {:?}",
                    k.name, k.algorithm
                ))
            })?;
            if k.secret.is_empty() {
                return Err(ConfigError::Invalid(format!(
                    "TSIG key {}: empty secret",
                    k.name
                )));
            }
            if keys
                .insert(TsigKey::from_secret_str(name, algorithm, &k.secret))
                .is_some()
            {
                return Err(ConfigError::Invalid(format!(
                    "duplicate TSIG key {}",
                    k.name
                )));
            }
        }
        Ok(keys)
    }

    /// Builds the recursion settings, validating addresses and networks.
    /// The configured root trust anchors (DS records valid now), or `None` for the built-in ones.
    pub fn root_trust_anchors(
        &self,
    ) -> Result<Option<Vec<netronym_proto::ResourceRecord>>, ConfigError> {
        let Some(path) = &self.root_trust_anchors else {
            return Ok(None);
        };
        let xml = std::fs::read_to_string(path).map_err(|e| ConfigError::Read(path.clone(), e))?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let anchors = netronym_resolver::anchors::parse_root_anchors(&xml, now);
        if anchors.is_empty() {
            return Err(ConfigError::Invalid(format!(
                "root_trust_anchors {}: no key digest valid now",
                path.display()
            )));
        }
        Ok(Some(anchors))
    }

    pub fn recursion_settings(&self) -> Result<RecursionSettings, ConfigError> {
        fn invalid(what: &str, v: &str, e: &dyn std::fmt::Display) -> ConfigError {
            ConfigError::Invalid(format!("{what} {v:?}: {e}"))
        }
        fn subnet(
            field: &str,
            v: Option<&String>,
            v4: bool,
        ) -> Result<Option<Subnet>, ConfigError> {
            let Some(v) = v else { return Ok(None) };
            let s = v.parse::<Subnet>().map_err(|e| invalid(field, v, &e))?;
            if s.address().is_ipv4() != v4 {
                return Err(ConfigError::Invalid(format!(
                    "{field} {v:?}: wrong address family"
                )));
            }
            Ok(Some(s))
        }
        let r = &self.recursion;
        let acl = r
            .acl
            .iter()
            .map(|a| {
                a.parse::<AccessControl>()
                    .map_err(|e| invalid("recursion.acl", a, &e))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let root_servers = r
            .root_servers
            .iter()
            .map(|a| {
                NameServerAddress::parse_with_protocol(a, Protocol::Udp)
                    .map_err(|e| invalid("recursion.root_servers", a, &e))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(old) = &self.forwarding.removed_concurrent {
            let hint = match old.as_bool() {
                Some(true) => "replace `concurrent = true` with `strategy = \"parallel\"`",
                Some(false) => "replace `concurrent = false` with `strategy = \"sequential\"`",
                None => "use `strategy = \"parallel\"` (was true) or `\"sequential\"` (was false)",
            };
            return Err(ConfigError::Invalid(format!(
                "forwarding.concurrent was replaced by forwarding.strategy: {hint}"
            )));
        }
        let servers = |field: &str, list: &[String], backup_allowed: bool| {
            list.iter()
                .map(|a| {
                    let (address, options) = parse_entry(a).map_err(|e| invalid(field, a, &e))?;
                    if options.backup && !backup_allowed {
                        return Err(invalid(
                            field,
                            a,
                            &"backup is only for forwarders and group upstreams",
                        ));
                    }
                    Ok((address, options))
                })
                .collect::<Result<Vec<(NameServerAddress, UpstreamOptions)>, _>>()
        };
        let forwarders = servers("forwarding.forwarders", &self.forwarding.forwarders, true)?;
        if !forwarders.is_empty() && forwarders.iter().all(|(_, o)| o.backup) {
            return Err(ConfigError::Invalid(
                "forwarding.forwarders: every entry is a backup".into(),
            ));
        }
        let fallback = servers("forwarding.fallback", &self.forwarding.fallback, false)?;
        let sources = [
            (
                "source_ipv4",
                self.recursion.source_ipv4.map(std::net::IpAddr::V4),
            ),
            (
                "source_ipv6",
                self.recursion.source_ipv6.map(std::net::IpAddr::V6),
            ),
        ];
        for (key, ip) in sources {
            if let Some(ip) = ip
                && let Err(e) = std::net::UdpSocket::bind((ip, 0))
            {
                return Err(ConfigError::Invalid(format!(
                    "[recursion] {key} {ip}: not usable as a source address on this host ({e})"
                )));
            }
        }
        let private_ptr_upstreams = servers(
            "forwarding.private_ptr_upstreams",
            &self.forwarding.private_ptr_upstreams,
            false,
        )?;
        let bogus_nxdomain = self
            .forwarding
            .bogus_nxdomain
            .iter()
            .map(|a| {
                a.parse::<Subnet>()
                    .map_err(|e| invalid("forwarding.bogus_nxdomain", a, &e))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let local_domains = self
            .forwarding
            .local_domains
            .iter()
            .map(|d| {
                let text = if d.ends_with('.') {
                    d.clone()
                } else {
                    format!("{d}.")
                };
                text.parse::<Name>()
                    .map(|n| n.to_lowercase())
                    .map_err(|e| invalid("forwarding.local_domains", d, &e))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let e = &self.ecs;
        if e.ipv4_prefix > 32 || e.ipv6_prefix > 128 {
            return Err(ConfigError::Invalid(
                "ecs prefix lengths out of range".into(),
            ));
        }
        if r.concurrency == 0 || self.forwarding.concurrency == 0 || r.max_stack_count == 0 {
            return Err(ConfigError::Invalid(
                "resolver concurrency and stack count must be at least 1".into(),
            ));
        }
        let uc = &self.upstream_check;
        if !(1..=1_000_000).contains(&uc.sample_every) {
            return Err(ConfigError::Invalid(format!(
                "upstream_check.sample_every {} is out of range (1 to 1000000)",
                uc.sample_every
            )));
        }
        let reference = match uc.reference.trim() {
            "" => None,
            text => {
                let (address, options) =
                    parse_entry(text).map_err(|e| invalid("upstream_check.reference", text, &e))?;
                if options.backup {
                    return Err(invalid(
                        "upstream_check.reference",
                        text,
                        &"backup is only for forwarders and group upstreams",
                    ));
                }
                Some(address)
            }
        };
        let upstream_check = uc
            .enabled
            .then(|| crate::upstreamcheck::UpstreamCheckSettings {
                sample_every: uc.sample_every,
                reference,
                query_log: self.query_log.clone(),
            });
        let c = &self.cache;
        Ok(RecursionSettings {
            mode: r.mode,
            acl,
            forwarders,
            forwarder_strategy: self.forwarding.strategy.strategy(),
            forwarder_retries: self.forwarding.retries,
            forwarder_timeout: Duration::from_millis(self.forwarding.timeout_ms),
            forwarder_concurrency: self.forwarding.concurrency,
            fallback,
            private_ptr_upstreams,
            forward_single_label: self.forwarding.forward_single_label,
            bogus_nxdomain,
            local_domains,
            upstream_check,
            resolver: RecursiveSettings {
                ipv6_mode: match r.ipv6 {
                    Ipv6Choice::Disabled => Ipv6Mode::Disabled,
                    Ipv6Choice::Enabled => Ipv6Mode::Enabled,
                    Ipv6Choice::Preferred => Ipv6Mode::Preferred,
                },
                udp_payload_size: self.udp_payload_size,
                randomize_name: r.randomize_name,
                qname_minimization: r.qname_minimization,
                retries: r.retries,
                timeout: Duration::from_millis(r.timeout_ms),
                concurrency: r.concurrency,
                max_stack_count: r.max_stack_count,
                root_servers,
                source: netronym_client::SourceAddresses {
                    ipv4: r.source_ipv4,
                    ipv6: r.source_ipv6,
                },
                proxy: self
                    .proxy
                    .as_ref()
                    .map(|p| p.build().map(Arc::new))
                    .transpose()?,
                ..RecursiveSettings::default()
            },
            cache: CacheSettings {
                failure_ttl: c.failure_ttl,
                negative_ttl: c.negative_ttl,
                minimum_ttl: c.minimum_ttl,
                maximum_ttl: c.maximum_ttl,
                serve_stale: c.serve_stale,
                serve_stale_ttl: c.serve_stale_ttl,
                serve_stale_answer_ttl: c.serve_stale_answer_ttl,
                serve_stale_reset_ttl: c.serve_stale_reset_ttl,
                maximum_entries: c.maximum_entries,
                aggressive_nsec: c.aggressive_nsec,
                sizing_advice: c.sizing_advice,
                ..CacheSettings::default()
            },
            client_timeout: Duration::from_millis(r.client_timeout_ms),
            serve_stale_max_wait: Duration::from_millis(c.serve_stale_max_wait_ms),
            prefetch: c.prefetch,
            prefetch_eligibility: c.prefetch_eligibility,
            prefetch_trigger: c.prefetch_trigger,
            ecs: EcsSettings {
                enabled: e.enabled,
                ipv4_prefix: e.ipv4_prefix,
                ipv6_prefix: e.ipv6_prefix,
                ipv4_override: subnet("ecs.ipv4_override", e.ipv4_override.as_ref(), true)?,
                ipv6_override: subnet("ecs.ipv6_override", e.ipv6_override.as_ref(), false)?,
            },
            max_concurrent_resolutions: cores() * r.max_concurrent_resolutions_per_core,
            resolver_queue_size: cores() * r.max_concurrent_resolutions_per_core * 50,
        })
    }

    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let text =
            std::fs::read_to_string(path).map_err(|e| ConfigError::Read(path.to_path_buf(), e))?;
        Self::from_toml(&text, path)
    }

    /// Parses and loads every configured zone file as a primary zone.
    /// DNS Cookie settings.
    pub fn cookie_settings(&self) -> Result<crate::cookies::CookieSettings, ConfigError> {
        let parse = |key: &str, v: &str| -> Result<[u8; 16], ConfigError> {
            netronym_proto::text::decode_hex(v)
                .and_then(|b| <[u8; 16]>::try_from(b).ok())
                .ok_or_else(|| ConfigError::Invalid(format!("{key}: expected 32 hex digits")))
        };
        let mut secrets = vec![match &self.cookie_secret {
            Some(s) => parse("cookie_secret", s)?,
            None => crate::cookies::random_secret(),
        }];
        if let Some(s) = &self.cookie_previous_secret {
            secrets.push(parse("cookie_previous_secret", s)?);
        }
        Ok(crate::cookies::CookieSettings {
            mode: self.cookies,
            secrets,
        })
    }

    /// The trusted proxies' access control list.
    pub fn trusted_proxies(&self) -> Result<Vec<AccessControl>, ConfigError> {
        self.trusted_proxies
            .iter()
            .map(|a| {
                a.parse()
                    .map_err(|e| ConfigError::Invalid(format!("trusted_proxies entry {a:?}: {e}")))
            })
            .collect()
    }

    /// Directory of the zone store.
    pub fn zones_dir(&self) -> PathBuf {
        self.data_dir.join("zones")
    }

    /// Loads the zone store (if `store` is given) and then every configured zone file. A store
    /// zone that fails to load is logged and skipped; a broken zone file is an
    /// error. Returns the zones and the names that came from zone files.
    pub fn load_all_zones(
        &self,
        store: Option<&ZoneStore>,
    ) -> Result<(AuthZones, BTreeSet<Name>), ConfigError> {
        let mut zones = AuthZones::new();
        zones.udp_payload_size = self.udp_payload_size;
        if let Some(store) = store {
            for (path, result) in store.load_all(&mut zones)? {
                match result {
                    Ok(name) => {
                        tracing::info!(zone = %name, path = %path.display(), "zone loaded")
                    }
                    Err(e) => tracing::error!("skipping zone: {e}"),
                }
            }
        }
        let mut file_zones = BTreeSet::new();
        for z in &self.zones {
            let name = Self::zone_name(&z.name)?;
            if zones.apex(&name).is_some() {
                return Err(ConfigError::Duplicate(name.to_string()));
            }
            self.load_zone_file(&mut zones, z)?;
            tracing::info!(zone = %name, file = %z.file.display(), "zone loaded");
            file_zones.insert(name);
        }
        Ok((zones, file_zones))
    }

    pub fn zone_name(s: &str) -> Result<Name, ConfigError> {
        Name::from_api_str(s.trim_end_matches('.'))
            .map_err(|_| ConfigError::ZoneName(s.to_string()))
    }

    /// Parses `z.file` and adds it as a primary zone with the configured options.
    pub fn load_zone_file(&self, zones: &mut AuthZones, z: &ZoneConfig) -> Result<(), ConfigError> {
        let origin = Self::zone_name(&z.name)?;
        let opts = ParseOptions {
            origin: Some(origin.clone()),
            default_ttl: 0,
        };
        let entries =
            parse_file(&z.file, &opts).map_err(|e| ConfigError::ZoneFile(z.name.clone(), e))?;
        zones
            .load_primary(&origin, entries)
            .map_err(|e| ConfigError::Zone(z.name.clone(), e))?;
        let mut options = zones
            .apex(&origin)
            .map(|a| a.options.clone())
            .unwrap_or_else(|| {
                ZoneOptions::defaults_for(netronym_zone::options::ZoneKind::Primary)
            });
        z.options
            .apply(&mut options)
            .map_err(|e| ConfigError::Invalid(format!("zone {}: {e}", z.name)))?;
        zones
            .set_zone_options(&origin, options)
            .map_err(|e| ConfigError::Zone(z.name.clone(), e))
    }

    /// Parses and loads every configured zone file as a primary zone (no zone store).
    pub fn load_zones(&self) -> Result<AuthZones, ConfigError> {
        let mut zones = AuthZones::new();
        zones.udp_payload_size = self.udp_payload_size;
        for z in &self.zones {
            self.load_zone_file(&mut zones, z)?;
        }
        Ok(zones)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_addresses_must_belong_to_the_host() {
        let p = Path::new("x.toml");
        let ok = Config::from_toml("[recursion]\nsource_ipv4 = \"127.0.0.1\"\n", p).unwrap();
        let r = ok.recursion_settings().unwrap();
        assert_eq!(r.resolver.source.ipv4, Some(std::net::Ipv4Addr::LOCALHOST));
        let e = Config::from_toml("[recursion]\nsource_ipv4 = \"192.0.2.123\"\n", p)
            .err()
            .unwrap();
        assert!(e.to_string().contains("source_ipv4 192.0.2.123"), "{e}");
    }

    #[test]
    fn defaults_and_relative_paths() {
        let cfg = Config::from_toml(
            "[[zone]]\nname = \"example.com\"\nfile = \"z/example.zone\"\n",
            Path::new("/etc/netronym/netronym.toml"),
        )
        .unwrap();
        assert_eq!(cfg.listen.len(), 2);
        assert_eq!(cfg.udp_payload_size, 1232);
        assert_eq!(cfg.tcp_receive_timeout_ms, 10_000);
        assert_eq!(cfg.zones[0].file, Path::new("/etc/netronym/z/example.zone"));
    }

    #[test]
    fn rejects_bad_config() {
        let p = Path::new("x.toml");
        assert!(Config::from_toml("bogus = 1\n", p).is_err());
        assert!(
            Config::from_toml("listen = []\n", p).is_err(),
            "no DNS listener at all"
        );
        assert!(
            Config::from_toml("listen = []\ndoh_plain_listen = [\"127.0.0.1:8054\"]\ntrusted_proxies = [\"127.0.0.1\"]\n", p).is_ok(),
            "encrypted only"
        );
        assert!(Config::from_toml("udp_payload_size = 100\n", p).is_err());
        assert!(Config::from_toml("listen = [\"nope\"]\n", p).is_err());
        assert!(Config::from_toml("[recursion]\nmode = \"sometimes\"\n", p).is_err());
        assert!(Config::from_toml("[recursion]\nacl = [\"10.0.0.0/33\"]\n", p).is_err());
        assert!(Config::from_toml("[forwarding]\nforwarders = [\"bogus://x\"]\n", p).is_err());
        assert!(Config::from_toml("[ecs]\nipv4_override = \"2001:db8::/56\"\n", p).is_err());
        assert!(Config::from_toml("[cache]\nbogus = 1\n", p).is_err());
        assert!(Config::from_toml("[http]\ncertificate = \"c.pem\"\n", p).is_err());
        assert!(Config::from_toml("[http]\nredirect_to_https = true\n", p).is_err());
        assert!(Config::from_toml("[http]\ntrusted_proxies = [\"10.0.0.0/33\"]\n", p).is_err());
        let web = Config::from_toml(
            "[http]\nhttps_listen = [\"0.0.0.0:8453\"]\nredirect_to_https = true\ncertificate = \"tls/c.pem\"\nprivate_key = \"/k.pem\"\n",
            Path::new("/etc/netronym/netronym.toml"),
        )
        .unwrap();
        assert_eq!(
            web.http.certificate.as_deref(),
            Some(Path::new("/etc/netronym/tls/c.pem"))
        );
        assert_eq!(web.http.private_key.as_deref(), Some(Path::new("/k.pem")));
        assert_eq!(web.http.real_ip_header, "X-Forwarded-For");
        let zone = |extra: &str| format!("[[zone]]\nname = \"z\"\nfile = \"z.zone\"\n{extra}");
        assert!(Config::from_toml(&zone("zone_transfer = \"sometimes\"\n"), p).is_err());
        assert!(Config::from_toml(&zone("zone_transfer_acl = [\"1.2.3.0/40\"]\n"), p).is_err());
        assert!(Config::from_toml(&zone("bogus = 1\n"), p).is_err());
        assert!(Config::from_toml("[[zone]]\nname = \"z\"\n", p).is_err());
        assert!(
            Config::from_toml(
                &zone("notify = \"zone-name-servers\"\nnotify_name_servers = [\"192.0.2.1\"]\n"),
                p
            )
            .is_ok()
        );
        assert!(
            Config::from_toml(
                "[authoritative]\nzone_transfer_allowed_networks = [\"x\"]\n",
                p
            )
            .is_err()
        );
        let key = |name: &str, alg: &str, secret: &str| {
            format!(
                "[[tsig_key]]\nname = \"{name}\"\nalgorithm = \"{alg}\"\nsecret = \"{secret}\"\n"
            )
        };
        assert!(Config::from_toml(&key("k", "hmac-sha999", "c2VjcmV0"), p).is_err());
        assert!(Config::from_toml(&key("k", "hmac-sha256", ""), p).is_err());
        assert!(Config::from_toml(&key(&"x".repeat(64), "hmac-sha256", "c2VjcmV0"), p).is_err());
        let scope = "[dhcp]\n[[dhcp.scope]]\nname = \"lan\"\nrange = [\"10.0.0.10\", \"10.0.0.20\"]\nsubnet_mask = \"255.255.255.0\"\nnotify = \"new_lease\"\nnotify_channels = [\"Chat\"]\n";
        let chat = "[[notifications.channel]]\nname = \"Chat\"\ntype = \"slack\"\nwebhook_url = \"https://hooks.example/x\"\n";
        let err = Config::from_toml(scope, p).unwrap_err().to_string();
        assert!(err.contains("no notification channel \"Chat\""), "{err}");
        let cfg = Config::from_toml(&format!("{scope}{chat}"), p).unwrap();
        assert_eq!(
            cfg.dhcp.scopes[0].notify,
            netronym_dhcp::config::LeaseNotify::NewLease
        );
        assert!(Config::from_toml(&format!("{chat}{chat}"), p).is_err());
        assert!(
            Config::from_toml("[notifications.events]\nbogus = { enabled = true }\n", p).is_err()
        );
        let dup = key("k", "hmac-sha256", "c2VjcmV0") + &key("K.", "hmac-sha1", "c2VjcmV0");
        assert!(Config::from_toml(&dup, p).is_err());
        let ok =
            key("xfr.example", "hmac-md5", "c2VjcmV0") + &key("upd", "HMAC-SHA512", "plain text");
        let keys = Config::from_toml(&ok, p).unwrap().tsig_keys().unwrap();
        let k = keys.get(&Name::parse("XFR.example.").unwrap()).unwrap();
        assert_eq!(k.algorithm, TsigAlgorithm::HmacMd5);
        assert_eq!(k.secret(), b"secret");
        assert_eq!(
            keys.get(&Name::parse("upd.").unwrap()).unwrap().secret(),
            b"plain text"
        );
    }

    #[test]
    fn recursion_sections() {
        let cfg = Config::from_toml(
            "[recursion]\nmode = \"use-specified-network-acl\"\nacl = [\"10.0.0.0/8\", \"!10.0.0.1\"]\n\
             qname_minimization = false\nipv6 = \"preferred\"\n\
             [forwarding]\nforwarders = [\"1.1.1.1\", \"tls://dns.quad9.net\"]\nstrategy = \"sequential\"\n\
             [cache]\nmaximum_entries = 5\nserve_stale = false\n\
             [ecs]\nenabled = true\nipv4_override = \"203.0.113.0/24\"\n",
            Path::new("x.toml"),
        )
        .unwrap();
        let r = cfg.recursion_settings().unwrap();
        assert_eq!(r.mode, RecursionMode::UseSpecifiedNetworkAcl);
        assert_eq!(r.acl.len(), 2);
        assert!(!r.resolver.qname_minimization);
        assert_eq!(r.resolver.ipv6_mode, Ipv6Mode::Preferred);
        assert_eq!(r.forwarders.len(), 2);
        assert_eq!(r.forwarder_strategy, Strategy::Sequential);
        assert_eq!(r.cache.maximum_entries, 5);
        assert!(!r.cache.serve_stale);
        assert!(r.ecs.enabled);
        assert_eq!(r.ecs.ipv4_override.unwrap().to_string(), "203.0.113.0/24");

        let d = Config::from_toml("", Path::new("x.toml"))
            .unwrap()
            .recursion_settings()
            .unwrap();
        assert_eq!(d.mode, RecursionMode::AllowOnlyForPrivateNetworks);
        assert!(
            d.forwarders.is_empty() && d.forwarder_strategy == Strategy::Parallel && d.prefetch
        );
        assert!(d.resolver.qname_minimization);
        assert_eq!(d.client_timeout, Duration::from_millis(2000));
    }

    #[test]
    fn proxy_and_forwarding_options() {
        let p = Path::new("x.toml");
        let cfg = Config::from_toml(
            "[proxy]\ntype = \"socks5\"\naddress = \"127.0.0.1:9050\"\nusername = \"u\"\npassword = \"p\"\nbypass = [\"10.0.0.0/8\", \"lan\"]\n\
             [forwarding]\nforwarders = [\"9.9.9.9\"]\nfallback = [\"1.1.1.1\"]\nprivate_ptr_upstreams = [\"192.168.1.1\"]\n\
             forward_single_label = false\nbogus_nxdomain = [\"192.0.2.1\", \"198.51.100.0/24\"]\n",
            p,
        )
        .unwrap();
        let r = cfg.recursion_settings().unwrap();
        assert!(r.resolver.proxy.is_some());
        assert_eq!((r.fallback.len(), r.private_ptr_upstreams.len()), (1, 1));
        assert!(!r.forward_single_label);
        assert_eq!(r.bogus_nxdomain.len(), 2);
        let named = Config::from_toml(
            "[proxy]\ntype = \"http\"\naddress = \"proxy.example:3128\"\n",
            p,
        )
        .unwrap();
        assert!(named.recursion_settings().unwrap().resolver.proxy.is_some());
        for bad in [
            "[proxy]\ntype = \"socks4\"\naddress = \"127.0.0.1:1\"\n",
            "[proxy]\ntype = \"http\"\naddress = \"no-port\"\n",
            "[proxy]\ntype = \"http\"\naddress = \"h:1\"\nbypass = [\"a b\"]\n",
            "[forwarding]\nfallback = [\"bogus://x\"]\n",
            "[forwarding]\nbogus_nxdomain = [\"not-an-address\"]\n",
        ] {
            let parsed = Config::from_toml(bad, p);
            assert!(
                parsed.is_err() || parsed.unwrap().recursion_settings().is_err(),
                "{bad}"
            );
        }
        let d = Config::from_toml("", p)
            .unwrap()
            .recursion_settings()
            .unwrap();
        assert!(d.resolver.proxy.is_none() && d.forward_single_label && d.fallback.is_empty());
    }

    fn forwarding(text: &str) -> Result<RecursionSettings, String> {
        Config::from_toml(text, Path::new("x.toml"))
            .and_then(|c| c.recursion_settings())
            .map_err(|e| e.to_string())
    }

    #[test]
    fn upstream_check_section() {
        let d = Config::from_toml("", Path::new("x.toml")).unwrap();
        let u = &d.upstream_check;
        assert!(!u.enabled && u.sample_every == 100 && u.reference.is_empty());
        assert!(d.recursion_settings().unwrap().upstream_check.is_none());

        let on = forwarding(
            "[upstream_check]\nenabled = true\nsample_every = 7\nreference = \"tls://dns.quad9.net\"\n",
        )
        .unwrap()
        .upstream_check
        .unwrap();
        assert_eq!(on.sample_every, 7);
        assert_eq!(on.reference.unwrap().original(), "tls://dns.quad9.net");

        for bad in [
            "[upstream_check]\nsample_every = 0\n",
            "[upstream_check]\nsample_every = 1000001\n",
            "[upstream_check]\nreference = \"bogus://x\"\n",
            "[upstream_check]\nreference = \"9.9.9.9;backup\"\n",
            "[upstream_check]\nbogus = 1\n",
        ] {
            assert!(forwarding(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn cache_sizing_advice_setting() {
        let on = forwarding("").unwrap();
        assert!(on.cache.sizing_advice);
        let off = forwarding("[cache]\nsizing_advice = false\n").unwrap();
        assert!(!off.cache.sizing_advice);
    }

    #[test]
    fn forwarding_strategies() {
        for (name, want) in [
            ("sequential", Strategy::Sequential),
            ("parallel", Strategy::Parallel),
            ("fastest", Strategy::Fastest),
            ("weighted", Strategy::Weighted),
            ("round_robin", Strategy::RoundRobin),
        ] {
            let r = forwarding(&format!("[forwarding]\nstrategy = \"{name}\"\n")).unwrap();
            assert_eq!(r.forwarder_strategy, want, "{name}");
        }
        assert!(forwarding("[forwarding]\nstrategy = \"random\"\n").is_err());
        assert_eq!(
            forwarding("").unwrap().forwarder_strategy,
            Strategy::Parallel
        );
    }

    #[test]
    fn the_removed_concurrent_key_says_how_to_fix_it() {
        let e = forwarding("[forwarding]\nconcurrent = true\nconcurrency = 2\n").unwrap_err();
        assert!(
            e.contains("forwarding.concurrent was replaced by forwarding.strategy")
                && e.contains("replace `concurrent = true` with `strategy = \"parallel\"`"),
            "{e}"
        );
        let e = forwarding("[forwarding]\nconcurrent = false\n").unwrap_err();
        assert!(e.contains("`strategy = \"sequential\"`"), "{e}");
    }

    #[test]
    fn upstream_options_round_trip() {
        let r = forwarding(
            "[forwarding]\nforwarders = [\"9.9.9.9;weight=3;backup\", \"1.1.1.1\", \"8.8.8.8;WEIGHT=7\"]\n",
        )
        .unwrap();
        let shown: Vec<(&str, u32, bool)> = r
            .forwarders
            .iter()
            .map(|(a, o)| (a.original(), o.weight, o.backup))
            .collect();
        assert_eq!(
            shown,
            [
                ("9.9.9.9", 3, true),
                ("1.1.1.1", 1, false),
                ("8.8.8.8", 7, false)
            ]
        );
    }

    #[test]
    fn upstream_options_are_checked() {
        for bad in ["0", "101", "x"] {
            let e = forwarding(&format!(
                "[forwarding]\nforwarders = [\"9.9.9.9;weight={bad}\"]\n"
            ))
            .unwrap_err();
            assert!(e.contains("invalid weight"), "{bad}: {e}");
        }
        let e = forwarding("[forwarding]\nforwarders = [\"9.9.9.9;fast\"]\n").unwrap_err();
        assert!(e.contains("unknown upstream option \"fast\""), "{e}");
        for field in ["fallback", "private_ptr_upstreams"] {
            let e =
                forwarding(&format!("[forwarding]\n{field} = [\"9.9.9.9;backup\"]\n")).unwrap_err();
            assert!(e.contains("backup is only for forwarders"), "{field}: {e}");
        }
        let e = forwarding("[forwarding]\nforwarders = [\"9.9.9.9;backup\"]\n").unwrap_err();
        assert!(e.contains("every entry is a backup"), "{e}");
    }
}
