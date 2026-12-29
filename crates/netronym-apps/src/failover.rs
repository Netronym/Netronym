//! Failover: APP records answer with the healthy addresses of a
//! primary set, else of a secondary set, else a "server down" set (`Failover.Address`), or with
//! a CNAME to the first healthy domain (`Failover.CNAME`, an ANAME at the zone apex).
//!
//! Health is checked continuously by monitors started when an address (or domain) is first
//! asked about, using the health checks named in the configuration: `ping`, `tcp` (a port),
//! `http`/`https` (a 2xx answer for a URL, sent to the address with the URL's host name).
//! Addresses not checked yet are answered with a 10 second TTL. A monitor stops after an hour
//! without questions. Status changes are logged and sent to e-mail alerts and web hooks;
//! networks marked under maintenance report `Maintenance`. With `allowTxtStatus`, TXT queries
//! report the status of every address.
//!
//! Monitors belong to the app folder, not to an instance, so they survive configuration
//! changes.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant};

use netronym_proto::net::Subnet;
use netronym_proto::rdata::Txt;
use netronym_proto::{Message, Name, Question, Rdata, ResourceRecord, Rtype};
use netronym_server::apps::{AppClass, AppDescriptor};
use netronym_server::pipeline::{
    AppHost, AppRecord, AppRecordHandler, ClassHooks, HookFuture, RequestContext,
};
use serde_json::{Value, json};

use crate::util::{self, name_matches};

const DEFAULT_CONFIG: &str = r#"{
  "healthChecks": [
    {
      "name": "ping",
      "type": "ping",
      "interval": 60,
      "retries": 3,
      "timeout": 10,
      "emailAlert": "default",
      "webHook": "default"
    },
    {
      "name": "tcp80",
      "type": "tcp",
      "interval": 60,
      "retries": 3,
      "timeout": 10,
      "port": 80,
      "emailAlert": "default",
      "webHook": "default"
    },
    {
      "name": "tcp443",
      "type": "tcp",
      "interval": 60,
      "retries": 3,
      "timeout": 10,
      "port": 443,
      "emailAlert": "default",
      "webHook": "default"
    },
    {
      "name": "http",
      "type": "http",
      "interval": 60,
      "retries": 3,
      "timeout": 10,
      "url": null,
      "emailAlert": "default",
      "webHook": "default"
    },
    {
      "name": "https",
      "type": "https",
      "interval": 60,
      "retries": 3,
      "timeout": 10,
      "url": null,
      "emailAlert": "default",
      "webHook": "default"
    },
    {
      "name": "www.example.com",
      "type": "https",
      "interval": 60,
      "retries": 3,
      "timeout": 10,
      "url": "https://www.example.com",
      "emailAlert": "default",
      "webHook": "default"
    }
  ],
  "emailAlerts": [
    {
      "name": "default",
      "enabled": false,
      "alertTo": [
        "admin@example.com"
      ],
      "smtpServer": "smtp.example.com",
      "smtpPort": 465,
      "startTls": false,
      "smtpOverTls": true,
      "username": "alerts@example.com",
      "password": "password",
      "mailFrom": "alerts@example.com",
      "mailFromName": "DNS Server Alert"
    }
  ],
  "webHooks": [
    {
      "name": "default",
      "enabled": false,
      "urls": [
        "https://webhooks.example.com/default"
      ]
    }
  ],
  "underMaintenance": [
    {
      "network": "192.168.10.2/32",
      "enabled": false
    },
    {
      "network": "10.1.1.0/24",
      "enabled": false
    }
  ]
}
"#;

pub const DESCRIPTOR: AppDescriptor = AppDescriptor {
    name: "Failover",
    version: "10.1",
    description: "Allows creating APP records in primary and forwarder zones that can return A or AAAA records, or CNAME record based on the health status of the servers. The app supports email alerts and web hooks to relay the health status.",
    default_config: Some(DEFAULT_CONFIG),
    retired: false,
    classes: || vec![Arc::new(Address::default()), Arc::new(Cname::default())],
};

const INITIAL_DELAY: Duration = Duration::from_secs(1);
const MONITOR_EXPIRY: Duration = Duration::from_secs(3600);
const USER_AGENT: &str = "DNS Failover App (Netronym)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthStatus {
    Unknown,
    Healthy,
    Failed,
    Maintenance,
}

impl HealthStatus {
    fn name(self) -> &'static str {
        match self {
            HealthStatus::Unknown => "Unknown",
            HealthStatus::Healthy => "Healthy",
            HealthStatus::Failed => "Failed",
            HealthStatus::Maintenance => "Maintenance",
        }
    }
}

#[derive(Debug, Clone)]
pub struct HealthResponse {
    pub status: HealthStatus,
    pub reason: Option<String>,
    pub at: jiff::Timestamp,
}

impl HealthResponse {
    fn new(status: HealthStatus, reason: Option<String>) -> Self {
        HealthResponse {
            status,
            reason,
            at: jiff::Timestamp::now(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckType {
    Ping,
    Tcp,
    Http,
    Https,
}

#[derive(Debug, Clone)]
struct HealthCheck {
    kind: CheckType,
    interval: Duration,
    retries: u32,
    timeout: Duration,
    port: u16,
    url: Option<String>,
    email_alert: Option<String>,
    web_hook: Option<String>,
}

#[derive(Debug, Clone)]
struct EmailAlert {
    enabled: bool,
    alert_to: Vec<String>,
    server: Option<String>,
    port: u16,
    start_tls: bool,
    over_tls: bool,
    username: Option<String>,
    password: Option<String>,
    mail_from: Option<String>,
    mail_from_name: Option<String>,
}

#[derive(Debug, Clone)]
struct WebHook {
    enabled: bool,
    urls: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct Config {
    checks: HashMap<String, HealthCheck>,
    emails: HashMap<String, EmailAlert>,
    hooks: HashMap<String, WebHook>,
    /// In configuration order; the first network holding an address decides.
    maintenance: Vec<(Subnet, bool)>,
}

fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::to_string)
}

fn n(v: &Value, k: &str, default: u64) -> u64 {
    v.get(k).and_then(Value::as_u64).unwrap_or(default)
}

fn b(v: &Value, k: &str, default: bool) -> bool {
    v.get(k).and_then(Value::as_bool).unwrap_or(default)
}

fn parse_config(text: &str) -> Result<Config, String> {
    let v = util::parse_json(text)?;
    let mut c = Config::default();
    let list = |k: &str| -> Result<Vec<Value>, String> {
        v.get(k)
            .and_then(Value::as_array)
            .cloned()
            .ok_or_else(|| format!("the configuration needs \"{k}\""))
    };
    for e in list("emailAlerts")? {
        let name = s(&e, "name").unwrap_or_else(|| "default".into());
        c.emails.insert(
            name,
            EmailAlert {
                enabled: b(&e, "enabled", false),
                alert_to: e
                    .get("alertTo")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default(),
                server: s(&e, "smtpServer"),
                port: u16::try_from(n(&e, "smtpPort", 25))
                    .map_err(|_| "smtpPort is a port number")?,
                start_tls: b(&e, "startTls", false),
                over_tls: b(&e, "smtpOverTls", false),
                username: s(&e, "username"),
                password: s(&e, "password"),
                mail_from: s(&e, "mailFrom"),
                mail_from_name: s(&e, "mailFromName"),
            },
        );
    }
    for h in list("webHooks")? {
        let name = s(&h, "name").unwrap_or_else(|| "default".into());
        let urls: Vec<String> = h
            .get("urls")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        // URLs carry credentials and tokens: the message names the entry, not the URL.
        for (i, u) in urls.iter().enumerate() {
            url_parts(u).ok_or_else(|| {
                format!("web hook {name:?}: urls[{i}] is not a valid http(s) URL")
            })?;
        }
        c.hooks.insert(
            name,
            WebHook {
                enabled: b(&h, "enabled", false),
                urls,
            },
        );
    }
    for h in list("healthChecks")? {
        let name = s(&h, "name").unwrap_or_else(|| "default".into());
        let kind = match s(&h, "type")
            .unwrap_or_else(|| "tcp".into())
            .to_ascii_lowercase()
            .as_str()
        {
            "ping" => CheckType::Ping,
            "tcp" => CheckType::Tcp,
            "http" => CheckType::Http,
            "https" => CheckType::Https,
            other => return Err(format!("unknown health check type: {other}")),
        };
        let url = s(&h, "url");
        if let Some(u) = &url {
            url_parts(u)
                .ok_or_else(|| format!("health check {name:?}: url is not a valid http(s) URL"))?;
        }
        c.checks.insert(
            name,
            HealthCheck {
                kind,
                interval: Duration::from_secs(n(&h, "interval", 60).max(1)),
                retries: u32::try_from(n(&h, "retries", 3).max(1)).unwrap_or(3),
                timeout: Duration::from_secs(n(&h, "timeout", 10).max(1)),
                port: u16::try_from(n(&h, "port", 80)).map_err(|_| "port is a port number")?,
                url,
                email_alert: s(&h, "emailAlert").filter(|x| c.emails.contains_key(x)),
                web_hook: s(&h, "webHook").filter(|x| c.hooks.contains_key(x)),
            },
        );
    }
    if let Some(list) = v.get("underMaintenance").and_then(Value::as_array) {
        for m in list {
            let net = m
                .get("network")
                .map(|x| x.as_str().map_or_else(|| x.to_string(), str::to_string))
                .unwrap_or_default();
            let enabled = m
                .get("enabled")
                .or_else(|| m.get("enable"))
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let subnet = util::parse_subnet(&net)?;
            if !c.maintenance.iter().any(|(s, _)| *s == subnet) {
                c.maintenance.push((subnet, enabled));
            }
        }
    }
    Ok(c)
}

/// Scheme, host, port (explicit or default) and path with query of a URL. Credentials in the
/// authority (`user:pw@host`) are accepted, as Technitium's `Uri` does, and not used: the
/// request is built from the parts returned.
fn url_parts(u: &str) -> Option<(String, String, u16, String)> {
    let (scheme, rest) = u.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default = match scheme.as_str() {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let rest = rest.split('#').next().unwrap_or_default();
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) if rest.as_bytes()[i] == b'/' => (&rest[..i], rest[i..].to_string()),
        Some(i) => (&rest[..i], format!("/{}", &rest[i..])),
        None => (rest, "/".to_string()),
    };
    let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
    let (host, port) = if let Some(h) = authority.strip_prefix('[') {
        let (h, after) = h.split_once(']')?;
        (
            h.to_string(),
            after
                .strip_prefix(':')
                .map_or(Some(default), |p| p.parse().ok())?,
        )
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse().ok()?),
            None => (authority.to_string(), default),
        }
    };
    if host.is_empty() {
        return None;
    }
    Some((scheme, host, port, path))
}

/// What a monitor watches.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    Address(IpAddr),
    Domain(Name, Rtype),
}

struct Monitor {
    target: Target,
    check: String,
    url: Option<String>,
    last: Mutex<Option<HealthResponse>>,
    last_asked: Mutex<Instant>,
}

impl Monitor {
    fn status(&self) -> HealthResponse {
        *self.last_asked.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
        self.last
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_else(|| HealthResponse::new(HealthStatus::Unknown, None))
    }

    fn expired(&self) -> bool {
        self.last_asked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .elapsed()
            > MONITOR_EXPIRY
    }
}

/// The monitors and configuration of one Failover app folder.
pub struct Service {
    config: RwLock<Config>,
    host: RwLock<Option<AppHost>>,
    monitors: Mutex<HashMap<String, Arc<Monitor>>>,
}

fn registry() -> &'static Mutex<HashMap<PathBuf, Weak<Service>>> {
    static R: OnceLock<Mutex<HashMap<PathBuf, Weak<Service>>>> = OnceLock::new();
    R.get_or_init(Default::default)
}

impl Service {
    /// The service of an app folder, shared by its classes and kept across reconfigurations.
    fn shared(dir: &std::path::Path) -> Arc<Service> {
        let mut r = registry().lock().unwrap_or_else(|e| e.into_inner());
        r.retain(|_, w| w.strong_count() > 0);
        if let Some(s) = r.get(dir).and_then(Weak::upgrade) {
            return s;
        }
        let s = Arc::new(Service {
            config: RwLock::new(Config::default()),
            host: RwLock::new(None),
            monitors: Mutex::new(HashMap::new()),
        });
        r.insert(dir.to_path_buf(), Arc::downgrade(&s));
        s
    }

    fn reload(&self, host: &AppHost, config: Config) {
        let monitors: Vec<Arc<Monitor>> = {
            let mut m = self.monitors.lock().unwrap_or_else(|e| e.into_inner());
            // Monitors of removed health checks stop.
            m.retain(|_, mon| config.checks.contains_key(&mon.check));
            m.values().cloned().collect()
        };
        for (net, enabled) in &config.maintenance {
            if !*enabled {
                continue;
            }
            for mon in &monitors {
                if let Target::Address(ip) = mon.target
                    && net.contains(ip)
                {
                    *mon.last.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(HealthResponse::new(HealthStatus::Maintenance, None));
                }
            }
        }
        *self.config.write().unwrap_or_else(|e| e.into_inner()) = config;
        *self.host.write().unwrap_or_else(|e| e.into_inner()) = Some(host.clone());
    }

    fn check(&self, name: &str) -> Option<HealthCheck> {
        self.config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .checks
            .get(name)
            .cloned()
    }

    /// The monitor's last result; a new monitor is started when
    /// `start` (answering a query) and the health check exists.
    fn status(
        self: &Arc<Self>,
        target: Target,
        check: &str,
        url: Option<&str>,
        start: bool,
    ) -> HealthResponse {
        let key = match &target {
            Target::Address(ip) => format!("{check}|{ip}"),
            Target::Domain(d, t) => format!("{check}|{}|{t}", d.to_lowercase()),
        } + &url.map(|u| format!("|{u}")).unwrap_or_default();
        if let Some(m) = self
            .monitors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
        {
            return m.status();
        }
        if self.check(check).is_none() {
            return HealthResponse::new(
                HealthStatus::Failed,
                Some(format!("No such health check: {check}")),
            );
        }
        if start {
            let monitor = Arc::new(Monitor {
                target,
                check: check.to_string(),
                url: url.map(str::to_string),
                last: Mutex::new(None),
                last_asked: Mutex::new(Instant::now()),
            });
            let mut m = self.monitors.lock().unwrap_or_else(|e| e.into_inner());
            if !m.contains_key(&key) {
                m.insert(key.clone(), monitor.clone());
                drop(m);
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    rt.spawn(run_monitor(Arc::downgrade(self), key, monitor));
                }
            }
        }
        HealthResponse::new(HealthStatus::Unknown, None)
    }
}

async fn run_monitor(service: Weak<Service>, key: String, monitor: Arc<Monitor>) {
    tokio::time::sleep(INITIAL_DELAY).await;
    loop {
        let Some(svc) = service.upgrade() else { return };
        let still_listed = svc
            .monitors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .is_some_and(|m| Arc::ptr_eq(m, &monitor));
        if !still_listed {
            return;
        }
        if monitor.expired() {
            svc.monitors
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&key);
            return;
        }
        let Some(check) = svc.check(&monitor.check) else {
            svc.monitors
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&key);
            return;
        };
        let (config, host) = {
            let c = svc.config.read().unwrap_or_else(|e| e.into_inner()).clone();
            let h = svc.host.read().unwrap_or_else(|e| e.into_inner()).clone();
            (c, h)
        };
        if let Some(host) = host {
            let response = match &monitor.target {
                Target::Address(ip) => {
                    check_address(&host, &config, &check, *ip, monitor.url.as_deref()).await
                }
                Target::Domain(d, t) => {
                    check_domain(&host, &config, &check, d, *t, monitor.url.as_deref()).await
                }
            };
            let previous = monitor
                .last
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let (changed, maintenance) = match &previous {
                None => match response.status {
                    HealthStatus::Failed => (true, false),
                    HealthStatus::Maintenance => (true, true),
                    _ => (false, false),
                },
                Some(p) if p.status != response.status => (
                    true,
                    p.status == HealthStatus::Maintenance
                        || response.status == HealthStatus::Maintenance,
                ),
                _ => (false, false),
            };
            if changed {
                alert(
                    &host,
                    &config,
                    &check,
                    &monitor.check,
                    &monitor.target,
                    &response,
                    maintenance,
                );
            }
            *monitor.last.lock().unwrap_or_else(|e| e.into_inner()) = Some(response);
        }
        let interval = check.interval;
        drop(svc);
        tokio::time::sleep(interval).await;
    }
}

fn target_text(t: &Target) -> String {
    match t {
        Target::Address(ip) => format!("Address [{ip}]"),
        Target::Domain(d, ty) => format!(
            "Domain [{}] type [{ty}]",
            d.to_string().trim_end_matches('.')
        ),
    }
}

/// Logs a status change and sends it to the check's e-mail alert (not for maintenance changes)
/// and web hook.
fn alert(
    host: &AppHost,
    config: &Config,
    check: &HealthCheck,
    check_name: &str,
    target: &Target,
    r: &HealthResponse,
    maintenance: bool,
) {
    let status = r.status.name().to_uppercase();
    match &r.reason {
        Some(reason) if r.status == HealthStatus::Failed => host.log_error(&format!(
            "ALERT! {} status is FAILED based on '{check_name}' health check. The failure reason is: {reason}",
            target_text(target)
        )),
        _ => host.log(&format!("ALERT! {} status is {status} based on '{check_name}' health check.", target_text(target))),
    }
    if !maintenance
        && let Some(e) = check
            .email_alert
            .as_ref()
            .and_then(|n| config.emails.get(n))
        && e.enabled
    {
        let (e, host2, target, r, name) = (
            e.clone(),
            host.clone(),
            target.clone(),
            r.clone(),
            check_name.to_string(),
        );
        tokio::spawn(async move { send_email(&host2, &e, &name, &target, &r).await });
    }
    if let Some(h) = check.web_hook.as_ref().and_then(|n| config.hooks.get(n))
        && h.enabled
    {
        let mut body = match target {
            Target::Address(ip) => json!({"address": ip.to_string()}),
            Target::Domain(d, t) => {
                json!({"domain": d.to_string().trim_end_matches('.'), "recordType": t.to_string()})
            }
        };
        body["healthCheck"] = json!(check_name);
        body["status"] = json!(r.status.name());
        if r.status == HealthStatus::Failed {
            body["failureReason"] = json!(r.reason.clone().unwrap_or_default());
        }
        body["dateTime"] = json!(r.at.to_string());
        let (urls, host2) = (h.urls.clone(), host.clone());
        let hook_name = check.web_hook.clone().unwrap_or_default();
        tokio::spawn(async move {
            let Some(settings) = host2.http_settings(Duration::from_secs(30)) else {
                return;
            };
            let body = body.to_string().into_bytes();
            for (i, u) in urls.iter().enumerate() {
                if let Err(e) = netronym_client::http::post_json(u, body.clone(), &settings).await {
                    host2.log_error(&hook_failure(&hook_name, i, u, &e));
                }
            }
        });
    }
}

/// The log line for a failed web hook call. Hook URLs carry tokens (in the path, the query or
/// the credentials) and the client's errors repeat the URL, so the line names the entry and the
/// server only, with the kind of failure.
fn hook_failure(name: &str, index: usize, url: &str, e: &netronym_client::ClientError) -> String {
    use netronym_client::ClientError;
    let server = url_parts(url).map_or_else(String::new, |(scheme, h, port, _)| {
        let h = if h.contains(':') { format!("[{h}]") } else { h };
        format!(" ({scheme}://{h}:{port})")
    });
    let why = match e {
        ClientError::HttpStatus { status, .. } => format!("HTTP status {status}"),
        ClientError::NoResponse(_) => "no response within the timeout".to_string(),
        other => without_urls(&other.to_string()),
    };
    format!("web hook {name:?} urls[{index}]{server} failed: {why}")
}

/// `text` with every URL in it (any word with `://`) replaced by `<url>`: an error's URL may be
/// written differently from the configured one, and its path is as secret as the rest.
fn without_urls(text: &str) -> String {
    let is_sep =
        |c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')' | '<' | '>' | '`');
    text.split_inclusive(is_sep)
        .map(|w| {
            let word = w.trim_end_matches(is_sep);
            if word.contains("://") {
                format!("<url>{}", &w[word.len()..])
            } else {
                w.to_string()
            }
        })
        .collect()
}

async fn send_email(
    host: &AppHost,
    e: &EmailAlert,
    check: &str,
    target: &Target,
    r: &HealthResponse,
) {
    use lettre::message::Mailbox;
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};
    let (Some(server), Some(from)) = (&e.server, &e.mail_from) else {
        return;
    };
    if e.alert_to.is_empty() {
        return;
    }
    let status = r.status.name().to_uppercase();
    let at = r.at.strftime("%a, %d %b %Y %H:%M:%S GMT").to_string();
    let (subject, what) = match target {
        Target::Address(ip) => (
            format!("[Alert] Address [{ip}] Status Is {status}"),
            format!("the address [{ip}]"),
        ),
        Target::Domain(d, _) => {
            let d = d.to_string().trim_end_matches('.').to_string();
            (
                format!("[Alert] Domain [{d}] Status Is {status}"),
                format!("the domain [{d}]"),
            )
        }
    };
    let label = match target {
        Target::Address(ip) => format!("Address: {ip}"),
        Target::Domain(d, t) => format!(
            "Domain: {}\nRecord Type: {t}",
            d.to_string().trim_end_matches('.')
        ),
    };
    let body = match (&r.reason, r.status) {
        (Some(reason), HealthStatus::Failed) => format!(
            "Hi,\n\nThe DNS Failover App was successfully able to perform a health check [{check}] on {what} and found that it failed to respond.\n\n{label}\nHealth Check: {check}\nStatus: {status}\nAlert Time: {at}\nFailure Reason: {reason}\n\nRegards,\nDNS Failover App\n"
        ),
        _ => format!(
            "Hi,\n\nThe DNS Failover App was successfully able to perform a health check [{check}] on {what} and found that its status was {status}.\n\n{label}\nHealth Check: {check}\nStatus: {status}\nAlert Time: {at}\n\nRegards,\nDNS Failover App\n"
        ),
    };
    let from_box = match &e.mail_from_name {
        Some(n) => format!("{n} <{from}>"),
        None => from.clone(),
    };
    let built = (|| -> Result<lettre::Message, String> {
        let mut m = lettre::Message::builder()
            .from(from_box.parse::<Mailbox>().map_err(|x| x.to_string())?)
            .subject(subject);
        for to in &e.alert_to {
            m = m.to(to.parse::<Mailbox>().map_err(|x| x.to_string())?);
        }
        m.body(body).map_err(|x| x.to_string())
    })();
    let message = match built {
        Ok(m) => m,
        Err(err) => {
            host.log_error(&format!("e-mail alert not sent: {err}"));
            return;
        }
    };
    let builder = if e.over_tls {
        AsyncSmtpTransport::<Tokio1Executor>::relay(server)
    } else if e.start_tls {
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(server)
    } else {
        Ok(AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(
            server,
        ))
    };
    let mut builder = match builder {
        Ok(b) => b.port(e.port).timeout(Some(Duration::from_secs(30))),
        Err(err) => {
            host.log_error(&format!("e-mail alert not sent: {err}"));
            return;
        }
    };
    if let (Some(u), Some(p)) = (&e.username, &e.password) {
        builder = builder.credentials(Credentials::new(u.clone(), p.clone()));
    }
    let transport = builder.build();
    let mut last = String::new();
    for _ in 0..3 {
        match transport.send(message.clone()).await {
            Ok(_) => return,
            Err(err) => last = err.to_string(),
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    host.log_error(&format!("e-mail alert not sent: {last}"));
}

async fn check_address(
    host: &AppHost,
    config: &Config,
    check: &HealthCheck,
    ip: IpAddr,
    url: Option<&str>,
) -> HealthResponse {
    if let Some((_, enabled)) = config.maintenance.iter().find(|(n, _)| n.contains(ip))
        && *enabled
    {
        return HealthResponse::new(HealthStatus::Maintenance, None);
    }
    let mut last = String::new();
    for _ in 0..check.retries {
        let result = match check.kind {
            CheckType::Ping => netronym_client::ping::ping(ip, check.timeout).await,
            CheckType::Tcp => tokio::time::timeout(
                check.timeout,
                tokio::net::TcpStream::connect(SocketAddr::new(ip, check.port)),
            )
            .await
            .map_err(|_| "Connection timed out.".to_string())
            .and_then(|r| r.map(|_| ()).map_err(|e| e.to_string())),
            CheckType::Http | CheckType::Https => {
                let Some(u) = check.url.as_deref().or(url) else {
                    return HealthResponse::new(
                        HealthStatus::Failed,
                        Some(
                            "Missing health check URL in APP record as well as in app config."
                                .into(),
                        ),
                    );
                };
                match http_check(host, check, ip, u).await {
                    Err(Some(definite)) => {
                        return HealthResponse::new(HealthStatus::Failed, Some(definite));
                    }
                    Err(None) => Err("Connection timed out.".to_string()),
                    Ok(Err(e)) => Err(e),
                    Ok(Ok(())) => Ok(()),
                }
            }
        };
        match result {
            Ok(()) => return HealthResponse::new(HealthStatus::Healthy, None),
            Err(e) => last = e,
        }
    }
    HealthResponse::new(HealthStatus::Failed, Some(last))
}

/// An HTTP(S) check: `Ok(Ok)` healthy, `Ok(Err)` a retryable failure, `Err(Some)` a definite
/// answer (a non-success status), `Err(None)` a timeout.
async fn http_check(
    host: &AppHost,
    check: &HealthCheck,
    ip: IpAddr,
    url: &str,
) -> Result<Result<(), String>, Option<String>> {
    let Some((orig_scheme, h, orig_port, path)) = url_parts(url) else {
        return Err(Some("invalid health check URL".to_string()));
    };
    // The scheme is rewritten to the check's; a default port follows the scheme.
    let default_of = |sch: &str| if sch == "http" { 80 } else { 443 };
    let scheme = if check.kind == CheckType::Http {
        "http"
    } else {
        "https"
    };
    let port = if orig_port == default_of(&orig_scheme) {
        default_of(scheme)
    } else {
        orig_port
    };
    let host_part = if h.contains(':') {
        format!("[{h}]")
    } else {
        h.clone()
    };
    let url = if port == default_of(scheme) {
        format!("{scheme}://{host_part}{path}")
    } else {
        format!("{scheme}://{host_part}:{port}{path}")
    };
    let Some(mut settings) = host.http_settings(check.timeout) else {
        return Ok(Err("the server is stopping".into()));
    };
    settings.user_agent = USER_AGENT.into();
    match netronym_client::http::probe(&url, SocketAddr::new(ip, port), &settings).await {
        Ok(code) if (200..300).contains(&code) => Ok(Ok(())),
        Ok(code) => Err(Some(format!(
            "Received HTTP status code: {code}; URL: {url}"
        ))),
        Err(netronym_client::ClientError::NoResponse(_)) => Err(None),
        Err(e) => Ok(Err(e.to_string())),
    }
}

/// Resolves the domain and checks each address until
/// one is healthy.
async fn check_domain(
    host: &AppHost,
    config: &Config,
    check: &HealthCheck,
    domain: &Name,
    rtype: Rtype,
    url: Option<&str>,
) -> HealthResponse {
    let fail = || {
        HealthResponse::new(
            HealthStatus::Failed,
            Some("Failed to resolve address.".into()),
        )
    };
    let Some(resp) = host
        .direct_query(Question::new(domain.clone(), rtype), Duration::from_secs(4))
        .await
    else {
        return fail();
    };
    let addresses: Vec<IpAddr> = resp
        .answers
        .iter()
        .filter_map(|r| match (&r.rdata, rtype) {
            (Rdata::A(a), Rtype::A) => Some(IpAddr::V4(*a)),
            (Rdata::Aaaa(a), Rtype::AAAA) => Some(IpAddr::V6(*a)),
            _ => None,
        })
        .collect();
    let mut last = None;
    for ip in addresses {
        let r = check_address(host, config, check, ip, url).await;
        if r.status == HealthStatus::Healthy {
            return r;
        }
        last = Some(r);
    }
    last.unwrap_or_else(fail)
}

/// The health check URL for a record: the check's own, else the record's `healthCheckUrl`,
/// else one made from the queried name (only for http/https checks).
fn record_url(svc: &Service, check: &str, data: &Value, qname: &Name) -> Option<String> {
    let hc = svc.check(check)?;
    if !matches!(hc.kind, CheckType::Http | CheckType::Https) || hc.url.is_some() {
        return None;
    }
    if let Some(u) = data.get("healthCheckUrl").and_then(Value::as_str) {
        return Some(u.to_string());
    }
    let scheme = if hc.kind == CheckType::Https {
        "https"
    } else {
        "http"
    };
    Some(format!(
        "{scheme}://{}/",
        qname.to_string().trim_end_matches('.')
    ))
}

fn status_text(
    kind: &str,
    value: &str,
    extra: &str,
    check: &str,
    url: Option<&str>,
    r: &HealthResponse,
) -> String {
    let mut t = format!(
        "app=failover; {kind}; {value}{extra}; healthCheck={check}{}; healthStatus={};",
        url.map(|u| format!("; healthCheckUrl={u}"))
            .unwrap_or_default(),
        r.status.name()
    );
    if r.status == HealthStatus::Failed {
        t.push_str(&format!(
            " failureReason={};",
            r.reason.clone().unwrap_or_default()
        ));
    }
    t
}

fn txt(name: &Name, text: &str) -> ResourceRecord {
    ResourceRecord::new(name.clone(), 30, Rdata::Txt(Txt::from_text(text)))
}

#[derive(Default)]
pub struct Address {
    service: RwLock<Option<Arc<Service>>>,
}

#[derive(Default)]
pub struct Cname {
    service: RwLock<Option<Arc<Service>>>,
}

fn init_service<'a>(
    slot: &'a RwLock<Option<Arc<Service>>>,
    host: &'a AppHost,
    config: Option<&'a str>,
) -> HookFuture<'a, Result<(), String>> {
    Box::pin(async move {
        let cfg = parse_config(util::config_or_default(config, DEFAULT_CONFIG))?;
        let svc = Service::shared(&host.app_dir);
        svc.reload(host, cfg);
        *slot.write().unwrap_or_else(|e| e.into_inner()) = Some(svc);
        Ok(())
    })
}

impl AppClass for Address {
    fn class_path(&self) -> &'static str {
        "Failover.Address"
    }

    fn init<'a>(
        &'a self,
        host: &'a AppHost,
        config: Option<&'a str>,
    ) -> HookFuture<'a, Result<(), String>> {
        init_service(&self.service, host, config)
    }

    fn hooks(self: Arc<Self>) -> ClassHooks {
        ClassHooks {
            record: Some(self),
            ..ClassHooks::default()
        }
    }
}

impl AppRecordHandler for Address {
    fn handle<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        request: &'a Message,
        ra: bool,
        record: AppRecord<'a>,
    ) -> HookFuture<'a, Option<Message>> {
        Box::pin(async move {
            let q = request.question()?;
            if !name_matches(&q.name, &record) {
                return None;
            }
            let svc = self
                .service
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone()?;
            let data = util::parse_json(record.data).ok()?;
            let list = |k: &str| -> Vec<IpAddr> {
                data.get(k)
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str()?.trim().parse().ok())
                            .collect()
                    })
                    .unwrap_or_default()
            };
            match q.qtype {
                Rtype::A | Rtype::AAAA => {
                    let check = data
                        .get("healthCheck")
                        .and_then(Value::as_str)
                        .filter(|c| !c.is_empty())?;
                    let url = record_url(&svc, check, &data, &q.name);
                    let family = |ip: &IpAddr| (q.qtype == Rtype::A) == ip.is_ipv4();
                    let rr = |ip: IpAddr, ttl| {
                        ResourceRecord::new(
                            q.name.clone(),
                            ttl,
                            match ip {
                                IpAddr::V4(a) => Rdata::A(a),
                                IpAddr::V6(a) => Rdata::Aaaa(a),
                            },
                        )
                    };
                    let healthy = |set: Vec<IpAddr>| -> Vec<ResourceRecord> {
                        set.into_iter()
                            .filter(family)
                            .filter_map(|ip| {
                                match svc
                                    .status(Target::Address(ip), check, url.as_deref(), true)
                                    .status
                                {
                                    HealthStatus::Unknown => Some(rr(ip, 10)),
                                    HealthStatus::Healthy => Some(rr(ip, record.ttl)),
                                    _ => None,
                                }
                            })
                            .collect()
                    };
                    let mut answers = healthy(list("primary"));
                    if answers.is_empty() {
                        answers = healthy(list("secondary"));
                    }
                    if answers.is_empty() {
                        answers = list("serverDown")
                            .into_iter()
                            .filter(family)
                            .map(|ip| rr(ip, 30))
                            .collect();
                    }
                    if answers.is_empty() {
                        return None;
                    }
                    util::shuffle(&mut answers);
                    Some(util::answer(request, ra, answers))
                }
                Rtype::TXT => {
                    if !data
                        .get("allowTxtStatus")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        return None;
                    }
                    let check = data
                        .get("healthCheck")
                        .and_then(Value::as_str)
                        .filter(|c| !c.is_empty())?;
                    let url = record_url(&svc, check, &data, &q.name);
                    let mut answers = Vec::new();
                    for (kind, key) in [("Primary", "primary"), ("Secondary", "secondary")] {
                        for ip in list(key) {
                            let r = svc.status(Target::Address(ip), check, url.as_deref(), false);
                            answers.push(txt(
                                &q.name,
                                &status_text(
                                    &format!("addressType={kind}"),
                                    &format!("address={ip}"),
                                    "",
                                    check,
                                    url.as_deref(),
                                    &r,
                                ),
                            ));
                        }
                    }
                    Some(util::answer(request, ra, answers))
                }
                _ => None,
            }
        })
    }

    fn record_data_template(&self) -> Option<&str> {
        Some(
            r#"{
  "primary": [
    "1.1.1.1",
    "::1"
  ],
  "secondary": [
    "2.2.2.2",
    "::2"
  ],
  "serverDown": [
    "3.3.3.3"
  ],
  "healthCheck": "https",
  "healthCheckUrl": "https://www.example.com/",
  "allowTxtStatus": false
}"#,
        )
    }
}

impl AppClass for Cname {
    fn class_path(&self) -> &'static str {
        "Failover.CNAME"
    }

    fn init<'a>(
        &'a self,
        host: &'a AppHost,
        config: Option<&'a str>,
    ) -> HookFuture<'a, Result<(), String>> {
        init_service(&self.service, host, config)
    }

    fn hooks(self: Arc<Self>) -> ClassHooks {
        ClassHooks {
            record: Some(self),
            ..ClassHooks::default()
        }
    }
}

impl AppRecordHandler for Cname {
    fn handle<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        request: &'a Message,
        ra: bool,
        record: AppRecord<'a>,
    ) -> HookFuture<'a, Option<Message>> {
        Box::pin(async move {
            let q = request.question()?;
            if !name_matches(&q.name, &record) {
                return None;
            }
            let svc = self
                .service
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone()?;
            let data = util::parse_json(record.data).ok()?;
            let check = data
                .get("healthCheck")
                .and_then(Value::as_str)
                .filter(|c| !c.is_empty())?;
            let url = record_url(&svc, check, &data, &q.name);
            let primary = data
                .get("primary")
                .and_then(Value::as_str)
                .and_then(util::domain);
            let secondary: Vec<Name> = data
                .get("secondary")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().and_then(util::domain))
                        .collect()
                })
                .unwrap_or_default();
            let alias = |target: Name, ttl| {
                let rdata = if q.name == *record.zone {
                    Rdata::Aname(target)
                } else {
                    Rdata::Cname(target)
                };
                ResourceRecord::new(q.name.clone(), ttl, rdata)
            };
            if q.qtype == Rtype::TXT {
                if !data
                    .get("allowTxtStatus")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    return None;
                }
                let mut answers = Vec::new();
                let entries = primary
                    .iter()
                    .map(|d| ("Primary", d))
                    .chain(secondary.iter().map(|d| ("Secondary", d)));
                for (kind, d) in entries {
                    for t in [Rtype::A, Rtype::AAAA] {
                        let r =
                            svc.status(Target::Domain(d.clone(), t), check, url.as_deref(), false);
                        let dn = d.to_string().trim_end_matches('.').to_string();
                        answers.push(txt(
                            &q.name,
                            &status_text(
                                &format!("cnameType={kind}"),
                                &format!("domain={dn}"),
                                &format!("; qType: {t}"),
                                check,
                                url.as_deref(),
                                &r,
                            ),
                        ));
                    }
                }
                return Some(util::answer(request, ra, answers));
            }
            let check_type = if q.qtype == Rtype::AAAA {
                Rtype::AAAA
            } else {
                Rtype::A
            };
            let healthy = |d: &Name| match svc
                .status(
                    Target::Domain(d.clone(), check_type),
                    check,
                    url.as_deref(),
                    true,
                )
                .status
            {
                HealthStatus::Unknown => Some(alias(d.clone(), 10)),
                HealthStatus::Healthy => Some(alias(d.clone(), record.ttl)),
                _ => None,
            };
            let answer = primary
                .as_ref()
                .and_then(healthy)
                .or_else(|| secondary.iter().find_map(healthy))
                .or_else(|| {
                    data.get("serverDown")
                        .and_then(Value::as_str)
                        .and_then(util::domain)
                        .map(|d| alias(d, 30))
                })?;
            Some(util::answer(request, ra, vec![answer]))
        })
    }

    fn record_data_template(&self) -> Option<&str> {
        Some(
            r#"{
  "primary": "in.example.org",
  "secondary": [
    "sg.example.org",
    "eu.example.org"
  ],
  "serverDown": "status.example.org",
  "healthCheck": "tcp443",
  "allowTxtStatus": false
}"#,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_and_urls() {
        let c = parse_config(DEFAULT_CONFIG).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c.checks.len(), 6);
        assert_eq!(c.checks["tcp443"].port, 443);
        assert_eq!(c.checks["https"].kind, CheckType::Https);
        assert_eq!(c.checks["ping"].email_alert.as_deref(), Some("default"));
        assert_eq!(c.maintenance.len(), 2);
        assert!(parse_config("{}").is_err());
        assert!(parse_config(r#"{"emailAlerts": [], "webHooks": [], "healthChecks": [{"name": "x", "type": "smtp"}]}"#).is_err());
        assert_eq!(
            url_parts("https://www.example.com"),
            Some(("https".into(), "www.example.com".into(), 443, "/".into()))
        );
        assert_eq!(
            url_parts("http://[2001:db8::1]:8080/x?y"),
            Some(("http".into(), "2001:db8::1".into(), 8080, "/x?y".into()))
        );
        assert_eq!(url_parts("ftp://x/"), None);
    }

    #[test]
    fn urls_with_credentials_parse_and_errors_do_not_echo_them() {
        assert_eq!(
            url_parts("https://u:pw@www.example.com:8443/p?k=1#f"),
            Some((
                "https".into(),
                "www.example.com".into(),
                8443,
                "/p?k=1".into()
            ))
        );
        assert_eq!(
            url_parts("http://u:pw@[2001:db8::1]/x"),
            Some(("http".into(), "2001:db8::1".into(), 80, "/x".into()))
        );
        assert_eq!(
            url_parts("http://a.example?x=1"),
            Some(("http".into(), "a.example".into(), 80, "/?x=1".into()))
        );
        let cfg = |url: &str, hook: &str| {
            format!(
                r#"{{"emailAlerts": [], "webHooks": [{{"name": "w", "urls": ["{hook}"]}}],
                "healthChecks": [{{"name": "c", "type": "http", "url": "{url}"}}]}}"#
            )
        };
        assert!(
            parse_config(&cfg(
                "https://u:pw@a.example/p",
                "https://t:k@b.example/h?t=1"
            ))
            .is_ok()
        );
        let e =
            parse_config(&cfg("ftp://u:pw@a.example/p?s=sec", "https://b.example/")).unwrap_err();
        assert!(
            e.contains("health check \"c\"") && !e.contains("pw") && !e.contains("sec"),
            "{e}"
        );
        let e =
            parse_config(&cfg("https://a.example/", "ftp://t:k@b.example/h?t=tok")).unwrap_err();
        assert!(
            e.contains("web hook \"w\"") && !e.contains("tok") && !e.contains("t:k"),
            "{e}"
        );
    }

    #[test]
    fn failed_hook_log_has_no_url_secrets() {
        use netronym_client::ClientError;
        let url = "https://user:pw@hooks.example/services/PATHTOKEN/x?key=QUERYTOKEN";
        let errors = [
            ClientError::HttpStatus {
                server: url.into(),
                status: 502,
            },
            ClientError::NoResponse(url.into()),
            ClientError::Http(format!(
                "error sending request for url ({url}): refused; also {url}/"
            )),
        ];
        for e in &errors {
            let m = hook_failure("alerts", 1, url, e);
            assert!(
                m.starts_with("web hook \"alerts\" urls[1] (https://hooks.example:443) failed: "),
                "{m}"
            );
            for secret in ["user", "pw", "PATHTOKEN", "QUERYTOKEN", "key="] {
                assert!(!m.contains(secret), "{secret} in {m}");
            }
        }
        assert!(hook_failure("a", 0, url, &errors[0]).ends_with("HTTP status 502"));
    }
}
