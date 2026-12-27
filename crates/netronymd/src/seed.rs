//! First start: a missing `netronym.toml` is written from `NETRONYM_*` environment variables,
//! and a missing `auth.json` gets its administrator from `NETRONYM_ADMIN_PASSWORD`. The
//! variables are read only then; afterwards the configuration file and the web UI own the
//! settings.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use netronym_import::technitium::settings::{push_array, set};
use toml::{Table, Value};

/// One environment variable.
struct Var {
    name: &'static str,
}

const fn own(name: &'static str) -> Var {
    Var { name }
}

const DATA_DIR: Var = own("NETRONYM_DATA_DIR");
const SERVER_DOMAIN: Var = own("NETRONYM_SERVER_DOMAIN");
const DNS_LISTEN: Var = own("NETRONYM_DNS_LISTEN");
const PREFER_IPV6: Var = own("NETRONYM_PREFER_IPV6");
const UPDATE_CHECK: Var = own("NETRONYM_UPDATE_CHECK");
const WEB_ADDRESSES: Var = own("NETRONYM_WEB_ADDRESSES");
const WEB_HTTP_PORT: Var = own("NETRONYM_WEB_HTTP_PORT");
const WEB_HTTPS_PORT: Var = own("NETRONYM_WEB_HTTPS_PORT");
const WEB_ENABLE_HTTPS: Var = own("NETRONYM_WEB_ENABLE_HTTPS");
const WEB_REDIRECT: Var = own("NETRONYM_WEB_HTTP_TO_HTTPS_REDIRECT");
const WEB_CERTIFICATE: Var = own("NETRONYM_WEB_TLS_CERTIFICATE");
const WEB_PRIVATE_KEY: Var = own("NETRONYM_WEB_TLS_PRIVATE_KEY");
const WEB_PROXIES: Var = own("NETRONYM_WEB_TRUSTED_PROXIES");
const DOH_PLAIN: Var = own("NETRONYM_DNS_OVER_HTTP");
const RECURSION: Var = own("NETRONYM_RECURSION");
const RECURSION_ACL: Var = own("NETRONYM_RECURSION_ACL");
const BLOCKING: Var = own("NETRONYM_ENABLE_BLOCKING");
const BLOCKING_REPORT: Var = own("NETRONYM_BLOCKING_REPORT");
const BLOCK_LISTS: Var = own("NETRONYM_BLOCK_LIST_URLS");
const FORWARDERS: Var = own("NETRONYM_FORWARDERS");
const FORWARDER_PROTOCOL: Var = own("NETRONYM_FORWARDER_PROTOCOL");
const LOG_DIR: Var = own("NETRONYM_LOG_DIR");
const OIDC_ENABLED: Var = own("NETRONYM_OIDC_ENABLED");
const OIDC_ISSUER: Var = own("NETRONYM_OIDC_ISSUER");
const OIDC_CLIENT_ID: Var = own("NETRONYM_OIDC_CLIENT_ID");
const OIDC_SECRET: Var = own("NETRONYM_OIDC_CLIENT_SECRET");
const OIDC_SECRET_FILE: Var = own("NETRONYM_OIDC_CLIENT_SECRET_FILE");
const OIDC_METADATA: Var = own("NETRONYM_OIDC_METADATA_URL");
const OIDC_SCOPES: Var = own("NETRONYM_OIDC_SCOPES");
const OIDC_SIGNUP: Var = own("NETRONYM_OIDC_ALLOW_SIGNUP");
const OIDC_ONLY_MAPPED: Var = own("NETRONYM_OIDC_SIGNUP_ONLY_MAPPED");
const OIDC_GROUP_MAP: Var = own("NETRONYM_OIDC_GROUP_MAP");
const LDAP_ENABLED: Var = own("NETRONYM_LDAP_ENABLED");
const LDAP_SERVER: Var = own("NETRONYM_LDAP_SERVER");
const LDAP_PORT: Var = own("NETRONYM_LDAP_PORT");
const LDAP_TLS: Var = own("NETRONYM_LDAP_TLS");
const LDAP_IGNORE_TLS: Var = own("NETRONYM_LDAP_IGNORE_TLS_ERRORS");
const LDAP_BIND_DN: Var = own("NETRONYM_LDAP_BIND_DN");
const LDAP_BIND_PASSWORD: Var = own("NETRONYM_LDAP_BIND_PASSWORD");
const LDAP_BIND_PASSWORD_FILE: Var = own("NETRONYM_LDAP_BIND_PASSWORD_FILE");
const LDAP_SEARCH_BASE: Var = own("NETRONYM_LDAP_SEARCH_BASE");
const LDAP_USER_FILTER: Var = own("NETRONYM_LDAP_USER_FILTER");
const LDAP_GROUP_ATTRIBUTE: Var = own("NETRONYM_LDAP_GROUP_ATTRIBUTE");
const LDAP_SIGNUP: Var = own("NETRONYM_LDAP_ALLOW_SIGNUP");
const LDAP_ONLY_MAPPED: Var = own("NETRONYM_LDAP_SIGNUP_ONLY_MAPPED");
const LDAP_GROUP_MAP: Var = own("NETRONYM_LDAP_GROUP_MAP");
const LOG_MAX_FILES: Var = own("NETRONYM_LOG_MAX_FILES");
const QUERY_LOG_DAYS: Var = own("NETRONYM_QUERY_LOG_RETENTION_DAYS");
const STATS_DAYS: Var = own("NETRONYM_STATS_RETENTION_DAYS");
pub const ADMIN_USERNAME: &str = "NETRONYM_ADMIN_USERNAME";
const ADMIN_PASSWORD: Var = own("NETRONYM_ADMIN_PASSWORD");
const ADMIN_PASSWORD_FILE: Var = own("NETRONYM_ADMIN_PASSWORD_FILE");

/// `Admins:Administrators,DNS Admins:DNS Administrators` as a TOML table.
fn group_map(s: &str) -> Value {
    Value::Table(
        s.split(',')
            .filter_map(|e| {
                let (k, v) = e.split_once(':')?;
                let (k, v) = (k.trim(), v.trim());
                (!k.is_empty() && !v.is_empty())
                    .then(|| (k.to_string(), Value::String(v.to_string())))
            })
            .collect(),
    )
}

/// Reads variables through `get` (the process environment, or a map in tests).
pub struct Env<'a> {
    get: &'a dyn Fn(&str) -> Option<String>,
    /// The variables used, for the file's header and the log.
    pub used: Vec<String>,
}

impl<'a> Env<'a> {
    pub fn new(get: &'a dyn Fn(&str) -> Option<String>) -> Env<'a> {
        Env {
            get,
            used: Vec::new(),
        }
    }

    fn get(&mut self, v: &Var) -> Option<String> {
        let value = (self.get)(v.name).filter(|s| !s.trim().is_empty())?;
        self.used.push(v.name.to_string());
        Some(value.trim().to_string())
    }

    fn list(&mut self, v: &Var) -> Vec<String> {
        self.get(v)
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|x| !x.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    }

    fn bool(&mut self, v: &Var) -> Result<Option<bool>, String> {
        let Some(s) = self.get(v) else {
            return Ok(None);
        };
        match s.to_ascii_lowercase().as_str() {
            "true" | "yes" | "1" | "on" => Ok(Some(true)),
            "false" | "no" | "0" | "off" => Ok(Some(false)),
            _ => Err(format!("{}: expected true or false, not {s:?}", v.name)),
        }
    }

    fn number(&mut self, v: &Var) -> Result<Option<i64>, String> {
        self.get(v)
            .map(|s| {
                s.parse::<i64>()
                    .ok()
                    .filter(|n| *n >= 0)
                    .ok_or_else(|| format!("{}: expected a number, not {s:?}", v.name))
            })
            .transpose()
    }

    fn port(&mut self, v: &Var) -> Result<Option<u16>, String> {
        self.number(v)?
            .map(|n| u16::try_from(n).map_err(|_| format!("{}: {n} is not a port", v.name)))
            .transpose()
    }
}

fn strs(items: &[String]) -> Value {
    Value::Array(items.iter().map(|s| Value::String(s.clone())).collect())
}

/// A recursion mode, ignoring case and punctuation (`allow-only-for-private-networks`).
fn recursion_mode(s: &str) -> Option<&'static str> {
    let k: String = s
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase();
    Some(match k.as_str() {
        "deny" => "deny",
        "allow" => "allow",
        "allowonlyforprivatenetworks" => "allow-only-for-private-networks",
        "usespecifiednetworkacl" => "use-specified-network-acl",
        _ => return None,
    })
}

/// The first-start configuration from the variables: the TOML text (checked as netronymd will
/// load it), or what is wrong with a variable.
pub fn config(env: &mut Env<'_>, config_path: &Path) -> Result<String, String> {
    let mut t = Table::new();
    if let Some(d) = env.get(&DATA_DIR) {
        set(&mut t, "data_dir", d);
    }
    if let Some(d) = env.get(&SERVER_DOMAIN) {
        set(&mut t, "server_domain", d);
    }
    let listen = env.list(&DNS_LISTEN);
    if !listen.is_empty() {
        for l in &listen {
            l.parse::<SocketAddr>()
                .map_err(|_| format!("{}: {l:?} is not an address:port", DNS_LISTEN.name))?;
        }
        set(&mut t, "listen", strs(&listen));
    }
    if env.bool(&PREFER_IPV6)? == Some(true) {
        set(&mut t, "recursion.ipv6", "preferred");
    }
    if let Some(on) = env.bool(&UPDATE_CHECK)? {
        set(&mut t, "update_check.enabled", on);
    }

    // The web service.
    let addresses = env.list(&WEB_ADDRESSES);
    let mut ips = Vec::new();
    for a in &addresses {
        ips.push(
            a.trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .map_err(|_| format!("{}: {a:?} is not an address", WEB_ADDRESSES.name))?,
        );
    }
    if ips.is_empty() {
        ips = vec![IpAddr::from([0, 0, 0, 0]), IpAddr::from([0u16; 8])];
    }
    let http_port = env.port(&WEB_HTTP_PORT)?;
    let https_port = env.port(&WEB_HTTPS_PORT)?;
    let https = env.bool(&WEB_ENABLE_HTTPS)?;
    let on = |port: u16| -> Vec<String> {
        ips.iter()
            .map(|ip| SocketAddr::new(*ip, port).to_string())
            .collect()
    };
    if !addresses.is_empty() || http_port.is_some() {
        set(&mut t, "http.listen", strs(&on(http_port.unwrap_or(8053))));
    }
    if https == Some(true) {
        set(
            &mut t,
            "http.https_listen",
            strs(&on(https_port.unwrap_or(8453))),
        );
    }
    if let Some(r) = env.bool(&WEB_REDIRECT)? {
        set(&mut t, "http.redirect_to_https", r);
    }
    match (env.get(&WEB_CERTIFICATE), env.get(&WEB_PRIVATE_KEY)) {
        (Some(c), Some(k)) => {
            set(&mut t, "http.certificate", c);
            set(&mut t, "http.private_key", k);
        }
        (None, None) => {}
        _ => {
            return Err(format!(
                "{} and {} go together",
                WEB_CERTIFICATE.name, WEB_PRIVATE_KEY.name
            ));
        }
    }
    let proxies = env.list(&WEB_PROXIES);
    if !proxies.is_empty() {
        set(&mut t, "http.trusted_proxies", strs(&proxies));
    }
    if env.bool(&DOH_PLAIN)? == Some(true) {
        set(&mut t, "doh_plain_listen", strs(&["0.0.0.0:8054".into()]));
    }

    // Recursion.
    if let Some(m) = env.get(&RECURSION) {
        let mode = recursion_mode(&m).ok_or_else(|| {
            format!(
                "{}: {m:?} is not deny, allow, allow-only-for-private-networks or use-specified-network-acl",
                RECURSION.name
            )
        })?;
        set(&mut t, "recursion.mode", mode);
    }
    let acl = env.list(&RECURSION_ACL);
    if !acl.is_empty() {
        set(&mut t, "recursion.acl", strs(&acl));
    }

    // Blocking.
    if let Some(b) = env.bool(&BLOCKING)? {
        set(&mut t, "filtering.protection", b);
    }
    if let Some(b) = env.bool(&BLOCKING_REPORT)? {
        set(&mut t, "filtering.blocking_report", b);
    }
    for (i, url) in env.list(&BLOCK_LISTS).iter().enumerate() {
        let mut e = Table::new();
        e.insert("id".into(), Value::Integer(i as i64 + 1));
        match url.strip_prefix('!') {
            Some(allow) => {
                e.insert("url".into(), Value::String(allow.trim().into()));
                e.insert("kind".into(), Value::String("allow".into()));
            }
            None => {
                e.insert("url".into(), Value::String(url.clone()));
            }
        }
        push_array(&mut t, "filtering", "filter_list", e);
    }

    // Forwarders, all with the one protocol given.
    let forwarders = env.list(&FORWARDERS);
    if !forwarders.is_empty() {
        let scheme = match env
            .get(&FORWARDER_PROTOCOL)
            .map(|p| p.to_ascii_lowercase())
            .as_deref()
        {
            None | Some("udp") => "",
            Some("tcp") => "tcp://",
            Some("tls") => "tls://",
            Some("https") => "https://",
            Some("quic") => "quic://",
            Some(other) => {
                return Err(format!(
                    "{}: {other:?} is not udp, tcp, tls, https or quic",
                    FORWARDER_PROTOCOL.name
                ));
            }
        };
        let list: Vec<String> = forwarders
            .iter()
            .map(|f| {
                if f.contains("://") {
                    f.clone()
                } else {
                    format!("{scheme}{f}")
                }
            })
            .collect();
        set(&mut t, "forwarding.forwarders", strs(&list));
    }

    // Logs and statistics.
    if let Some(d) = env.get(&LOG_DIR) {
        set(&mut t, "log.dir", d);
    }
    if let Some(n) = env.number(&LOG_MAX_FILES)? {
        set(&mut t, "log.max_files", n);
    }
    if let Some(n) = env.number(&QUERY_LOG_DAYS)? {
        set(&mut t, "query_log.retention_days", n);
    }
    if let Some(n) = env.number(&STATS_DAYS)? {
        set(&mut t, "statistics.retention_days", n);
    }

    // Single sign-on and LDAP.
    if let Some(on) = env.bool(&OIDC_ENABLED)? {
        set(&mut t, "http.oidc.enabled", on);
    }
    if let Some(v) = env.get(&OIDC_ISSUER) {
        set(
            &mut t,
            "http.oidc.issuer",
            v.trim_end_matches('/').to_string(),
        );
    }
    if let Some(v) = env.get(&OIDC_CLIENT_ID) {
        set(&mut t, "http.oidc.client_id", v);
    }
    if let Some(v) = env.get(&OIDC_SECRET) {
        set(&mut t, "http.oidc.client_secret", v);
    } else if let Some(v) = env.get(&OIDC_SECRET_FILE) {
        set(&mut t, "http.oidc.client_secret_file", v);
    }
    if let Some(v) = env.get(&OIDC_METADATA) {
        set(&mut t, "http.oidc.metadata_url", v);
    }
    let mut scopes: Vec<String> = env
        .get(&OIDC_SCOPES)
        .map(|s| {
            s.split([',', ' '])
                .filter(|x| !x.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if !scopes.is_empty() {
        for must in ["openid", "profile"] {
            if !scopes.iter().any(|s| s == must) {
                scopes.insert(0, must.to_string());
            }
        }
        set(&mut t, "http.oidc.scopes", strs(&scopes));
    }
    if let Some(v) = env.bool(&OIDC_SIGNUP)? {
        set(&mut t, "http.oidc.allow_signup", v);
    }
    if let Some(v) = env.bool(&OIDC_ONLY_MAPPED)? {
        set(&mut t, "http.oidc.signup_only_mapped", v);
    }
    if let Some(v) = env.get(&OIDC_GROUP_MAP) {
        set(&mut t, "http.oidc.group_map", group_map(&v));
    }
    if let Some(on) = env.bool(&LDAP_ENABLED)? {
        set(&mut t, "http.ldap.enabled", on);
    }
    if let Some(v) = env.get(&LDAP_SERVER) {
        set(&mut t, "http.ldap.server", v);
    }
    if let Some(p) = env.port(&LDAP_PORT)? {
        set(&mut t, "http.ldap.port", i64::from(p));
    }
    if let Some(v) = env.get(&LDAP_TLS) {
        let tls = match v.to_ascii_lowercase().as_str() {
            "none" => "none",
            "starttls" => "starttls",
            "ldaps" => "ldaps",
            other => {
                return Err(format!(
                    "{}: {other:?} is not ldaps, starttls or none",
                    LDAP_TLS.name
                ));
            }
        };
        set(&mut t, "http.ldap.tls", tls);
    }
    if let Some(v) = env.bool(&LDAP_IGNORE_TLS)? {
        set(&mut t, "http.ldap.ignore_tls_errors", v);
    }
    if let Some(v) = env.get(&LDAP_BIND_DN) {
        set(&mut t, "http.ldap.bind_dn", v);
    }
    if let Some(v) = env.get(&LDAP_BIND_PASSWORD) {
        set(&mut t, "http.ldap.bind_password", v);
    } else if let Some(v) = env.get(&LDAP_BIND_PASSWORD_FILE) {
        set(&mut t, "http.ldap.bind_password_file", v);
    }
    if let Some(v) = env.get(&LDAP_SEARCH_BASE) {
        set(&mut t, "http.ldap.search_base", v);
    }
    if let Some(v) = env.get(&LDAP_USER_FILTER) {
        set(&mut t, "http.ldap.user_filter", v);
    }
    if let Some(v) = env.get(&LDAP_GROUP_ATTRIBUTE) {
        set(&mut t, "http.ldap.group_attribute", v);
    }
    if let Some(v) = env.bool(&LDAP_SIGNUP)? {
        set(&mut t, "http.ldap.allow_signup", v);
    }
    if let Some(v) = env.bool(&LDAP_ONLY_MAPPED)? {
        set(&mut t, "http.ldap.signup_only_mapped", v);
    }
    if let Some(v) = env.get(&LDAP_GROUP_MAP) {
        set(&mut t, "http.ldap.group_map", group_map(&v));
    }

    let mut table = netronym_server::tomledit::to_table(&t)?;
    netronym_server::tomledit::as_array_of_tables(&mut table, &["filtering.filter_list"]);
    let mut doc = toml_edit::DocumentMut::new();
    netronym_server::tomledit::merge_document(&mut doc, table, &[]);
    let header = if env.used.is_empty() {
        "# Written by netronymd on its first start; every setting has its default.\n".to_string()
    } else {
        format!(
            "# Written by netronymd on its first start from {}.\n",
            env.used.join(", ")
        )
    };
    let text = format!(
        "{header}# The web UI and `netronymd` keep this file; see the documentation for every setting.\n\n{doc}"
    );
    netronym_server::Config::from_toml(&text, config_path)
        .map_err(|e| format!("the environment variables give an invalid configuration: {e}"))?;
    Ok(text)
}

/// Writes `config_path` from the variables when it does not exist. `Ok(true)` when written.
pub fn config_file(
    config_path: &Path,
    get: &dyn Fn(&str) -> Option<String>,
) -> Result<bool, String> {
    if config_path.exists() {
        return Ok(false);
    }
    let mut env = Env::new(get);
    let text = config(&mut env, config_path)?;
    if let Some(dir) = config_path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    // Not over a file created meanwhile (another start racing this one).
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(config_path)
        .map_err(|e| format!("{}: {e}", config_path.display()))?;
    std::io::Write::write_all(&mut f, text.as_bytes())
        .map_err(|e| format!("{}: {e}", config_path.display()))?;
    tracing::info!(
        path = %config_path.display(),
        variables = %env.used.join(", "),
        "wrote the configuration file for the first start"
    );
    Ok(true)
}

/// Creates the administrator from `NETRONYM_ADMIN_PASSWORD` (or `_FILE`) when no user exists
/// yet. `Ok(Some(username))` when created.
pub fn admin(
    data_dir: &Path,
    get: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<String>, String> {
    let mut env = Env::new(get);
    let password = match env.get(&ADMIN_PASSWORD) {
        Some(p) => p,
        None => match env.get(&ADMIN_PASSWORD_FILE) {
            Some(file) => std::fs::read_to_string(&file)
                .map_err(|e| format!("{}: {file}: {e}", ADMIN_PASSWORD_FILE.name))?
                .trim_end_matches(['\r', '\n'])
                .to_string(),
            None => return Ok(None),
        },
    };
    let username = get(ADMIN_USERNAME)
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| "admin".into());
    std::fs::create_dir_all(data_dir).map_err(|e| format!("{}: {e}", data_dir.display()))?;
    let store = netronym_api::auth::store::AuthStore::open(&data_dir.join("auth.json"))
        .map_err(|e| e.to_string())?;
    if !store.needs_setup() {
        return Ok(None);
    }
    store
        .create_first_admin(&username, None, &password)
        .map_err(|e| format!("the administrator from {}: {e}", env.used.join(", ")))?;
    tracing::info!(%username, "created the administrator from the environment");
    Ok(Some(username))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// Every variable the server reads is in the example environment file and the docs.
    #[test]
    fn every_variable_is_documented() {
        let template = include_str!("../../../packaging/netronym.env");
        let docs = include_str!("../../../docs/ENVIRONMENT.md");
        let source = include_str!("seed.rs");
        let mut names: Vec<&str> = source
            .split('"')
            .filter(|s| {
                s.len() > 9
                    && s.starts_with("NETRONYM_")
                    && s[9..]
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            })
            .collect();
        names.extend(["NETRONYM_LOG", "NETRONYM_RUN_AS_ROOT"]);
        names.sort_unstable();
        names.dedup();
        assert!(names.len() > 40, "{names:?}");
        for name in names {
            assert!(
                template.contains(&format!("# {name}=")),
                "{name} is missing from packaging/netronym.env"
            );
            assert!(
                docs.contains(&format!("`{name}`")) || docs.contains(&format!("`{name}=")),
                "{name} is missing from docs/ENVIRONMENT.md"
            );
        }
        // Everything is commented out: the file changes nothing until edited.
        assert!(template.lines().all(|l| l.is_empty() || l.starts_with('#')));
    }

    fn with(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
        let m: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| m.get(k).cloned()
    }

    fn load(vars: &[(&str, &str)]) -> Result<(netronym_server::Config, Vec<String>), String> {
        let get = with(vars);
        let mut env = Env::new(&get);
        let p = Path::new("/etc/netronym/netronym.toml");
        let text = config(&mut env, p)?;
        Ok((
            netronym_server::Config::from_toml(&text, p).unwrap(),
            env.used,
        ))
    }

    #[test]
    fn defaults_without_variables() {
        let (cfg, used) = load(&[]).unwrap();
        assert!(used.is_empty());
        let default = netronym_server::Config::from_toml("", Path::new("/x/n.toml")).unwrap();
        assert_eq!(cfg.listen, default.listen);
        assert_eq!(cfg.http.listen, default.http.listen);
    }

    #[test]
    fn variables_become_settings() {
        let (cfg, used) = load(&[
            ("NETRONYM_SERVER_DOMAIN", "dns.example.com"),
            ("NETRONYM_FORWARDERS", "1.1.1.1, 9.9.9.9"),
            ("NETRONYM_FORWARDER_PROTOCOL", "tls"),
            ("NETRONYM_RECURSION", "allow-only-for-private-networks"),
            ("NETRONYM_RECURSION_ACL", "10.0.0.0/8,!10.9.0.0/16"),
            ("DNS_SERVER_FORWARDERS", "8.8.8.8"),
            (
                "NETRONYM_BLOCK_LIST_URLS",
                "https://example.com/a.txt,!https://example.com/allow.txt",
            ),
            ("NETRONYM_ENABLE_BLOCKING", "false"),
            ("NETRONYM_WEB_HTTP_PORT", "8080"),
            ("NETRONYM_WEB_ENABLE_HTTPS", "true"),
            ("NETRONYM_WEB_ADDRESSES", "127.0.0.1,[::1]"),
            ("NETRONYM_PREFER_IPV6", "true"),
            ("NETRONYM_DNS_OVER_HTTP", "true"),
            ("NETRONYM_DNS_LISTEN", "0.0.0.0:5353"),
            ("NETRONYM_UPDATE_CHECK", "false"),
            ("NETRONYM_LOG_MAX_FILES", "7"),
            ("NETRONYM_QUERY_LOG_RETENTION_DAYS", "14"),
        ])
        .unwrap();
        assert_eq!(cfg.server_domain.as_deref(), Some("dns.example.com"));
        assert_eq!(
            cfg.forwarding.forwarders,
            ["tls://1.1.1.1", "tls://9.9.9.9"]
        );
        assert_eq!(
            cfg.recursion.mode,
            netronym_server::recursion::RecursionMode::AllowOnlyForPrivateNetworks
        );
        assert_eq!(cfg.filtering.lists.len(), 2);
        assert_eq!(cfg.filtering.lists[1].url, "https://example.com/allow.txt");
        assert!(!cfg.filtering.config.protection);
        assert_eq!(
            cfg.http.listen,
            [
                "127.0.0.1:8080".parse().unwrap(),
                "[::1]:8080".parse().unwrap()
            ]
        );
        assert_eq!(cfg.http.https_listen[0], "127.0.0.1:8453".parse().unwrap());
        assert_eq!(cfg.listen, ["0.0.0.0:5353".parse().unwrap()]);
        assert_eq!(cfg.query_log.retention_days, 14);
        assert!(!cfg.update_check.enabled);
        assert!(used.contains(&"NETRONYM_FORWARDERS".to_string()));
        assert!(
            !used.iter().any(|u| u.starts_with("DNS_SERVER_")),
            "{used:?}"
        );
        assert_eq!(used.len(), 16);
    }

    #[test]
    fn bad_values_are_errors() {
        for vars in [
            [("NETRONYM_ENABLE_BLOCKING", "maybe")],
            [("NETRONYM_RECURSION", "sometimes")],
            [("NETRONYM_WEB_HTTP_PORT", "70000")],
            [("NETRONYM_FORWARDER_PROTOCOL", "carrier-pigeon")],
            [("NETRONYM_DNS_LISTEN", "everywhere")],
            [("NETRONYM_WEB_TLS_CERTIFICATE", "/x.pem")],
        ] {
            let vars = if vars[0].0 == "NETRONYM_FORWARDER_PROTOCOL" {
                vec![vars[0], ("NETRONYM_FORWARDERS", "1.1.1.1")]
            } else {
                vars.to_vec()
            };
            assert!(load(&vars).is_err(), "{vars:?}");
        }
        assert!(load(&[("NETRONYM_LDAP_TLS", "carrier")]).is_err());
    }

    #[test]
    fn single_sign_on_and_ldap_from_variables() {
        let (cfg, _) = load(&[
            ("NETRONYM_OIDC_ENABLED", "true"),
            ("NETRONYM_OIDC_ISSUER", "https://id.example/realms/lab/"),
            ("NETRONYM_OIDC_CLIENT_ID", "netronym"),
            ("NETRONYM_OIDC_CLIENT_SECRET_FILE", "/run/secrets/oidc"),
            ("NETRONYM_OIDC_SCOPES", "email,groups"),
            ("NETRONYM_OIDC_ALLOW_SIGNUP", "true"),
            (
                "NETRONYM_OIDC_GROUP_MAP",
                "Admins:Administrators, DNS Admins:DNS Administrators",
            ),
            ("NETRONYM_LDAP_ENABLED", "true"),
            ("NETRONYM_LDAP_SERVER", "dc1.corp.example"),
            ("NETRONYM_LDAP_SEARCH_BASE", "DC=corp,DC=example"),
            ("NETRONYM_LDAP_USER_FILTER", "(sAMAccountName={username})"),
            ("NETRONYM_LDAP_GROUP_MAP", "DNS Admins:Administrators"),
        ])
        .unwrap();
        let o = cfg.http.oidc.unwrap();
        assert_eq!(o.issuer, "https://id.example/realms/lab");
        assert_eq!(o.scopes, ["profile", "openid", "email", "groups"]);
        assert_eq!(
            o.client_secret_file.as_deref(),
            Some(Path::new("/run/secrets/oidc"))
        );
        assert_eq!(o.group_map["DNS Admins"], "DNS Administrators");
        let l = cfg.http.ldap.unwrap();
        assert_eq!(
            l.tls,
            netronym_server::config::LdapTls::Ldaps,
            "the default"
        );
        assert_eq!(l.user_filter, "(sAMAccountName={username})");
        assert_eq!(l.group_map["DNS Admins"], "Administrators");
    }

    #[test]
    fn writes_the_file_once_and_the_administrator() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("conf/netronym.toml");
        let data = dir.path().join("data");
        let get = with(&[
            ("NETRONYM_DATA_DIR", data.to_str().unwrap()),
            ("NETRONYM_ADMIN_PASSWORD", "a long admin password"),
        ]);
        assert!(config_file(&path, &get).unwrap());
        assert!(!config_file(&path, &get).unwrap(), "kept on later starts");
        let cfg = netronym_server::Config::from_file(&path).unwrap();
        assert_eq!(cfg.data_dir, data);
        assert_eq!(admin(&data, &get).unwrap().as_deref(), Some("admin"));
        assert_eq!(
            admin(&data, &get).unwrap(),
            None,
            "only while no user exists"
        );
        let store = netronym_api::auth::store::AuthStore::open(&data.join("auth.json")).unwrap();
        assert!(
            store
                .check_password("admin", "a long admin password")
                .is_ok()
        );

        let pwfile = dir.path().join("pw");
        std::fs::write(&pwfile, "from a file password\n").unwrap();
        let data2 = dir.path().join("data2");
        let get = with(&[
            ("NETRONYM_ADMIN_PASSWORD_FILE", pwfile.to_str().unwrap()),
            ("NETRONYM_ADMIN_USERNAME", "root"),
        ]);
        assert_eq!(admin(&data2, &get).unwrap().as_deref(), Some("root"));
        let store = netronym_api::auth::store::AuthStore::open(&data2.join("auth.json")).unwrap();
        assert!(store.check_password("root", "from a file password").is_ok());
        assert!(admin(&dir.path().join("d3"), &with(&[])).unwrap().is_none());
    }
}
