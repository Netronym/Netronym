//! Failover: APP records answer with the healthy addresses of a
//! primary set, else of a secondary set, else a "server down" set (`Failover.Address`), or with
//! a CNAME to the first healthy domain (`Failover.CNAME`, an ANAME at the zone apex).
//!
//! Derived from Technitium DNS Server `Apps/FailoverApp/*` (GPL-3.0), translated to Rust and
//! modified.
//!
//! Health is checked continuously by monitors started when an address (or domain) is first
//! asked about, using the checks of `[health_checks]` that the record names: `ping`, `tcp` (a
//! port), `http`/`https` (a 2xx answer for a URL, sent to the address with the URL's host name).
//! Addresses not checked yet are answered with a 10 second TTL. A monitor stops after an hour
//! without questions. Status changes are logged; a check with `alerts` also sends the
//! notification events `health_check_down` and `health_check_up` (not for changes into or out
//! of maintenance). Networks under maintenance report `Maintenance`. With `allowTxtStatus`, TXT
//! queries report the status of every address.
//!
//! Monitors belong to the data folder, not to an instance, so they survive settings changes.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant};

use netronym_proto::net::Subnet;
use netronym_proto::rdata::Txt;
use netronym_proto::{Message, Name, Question, Rdata, ResourceRecord, Rtype};
use netronym_server::pipeline::{
    AppRecord, AppRecordHandler, ClassHooks, FeatureHost, HookFuture, RequestContext,
};
use netronym_server::recordtypes::{
    Feature, FeatureClass, FeatureSettings, HealthCheckType, HealthChecksConfig, SettingsSection,
};
use serde_json::Value;

use crate::util::{self, name_matches};

pub const DESCRIPTOR: Feature = Feature {
    technitium_app: "Failover",
    section: Some(SettingsSection::HealthChecks),
    classes: || vec![Arc::new(Address::default()), Arc::new(Cname::default())],
};

const INITIAL_DELAY: Duration = Duration::from_secs(1);
const MONITOR_EXPIRY: Duration = Duration::from_secs(3600);
const USER_AGENT: &str = "Netronym health check";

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
    /// Send `health_check_down` and `health_check_up` notifications.
    alerts: bool,
}

#[derive(Debug, Clone, Default)]
struct Config {
    checks: HashMap<String, HealthCheck>,
    /// In configuration order; the first network holding an address decides.
    maintenance: Vec<(Subnet, bool)>,
}

/// The monitors' view of `[health_checks]`.
fn config_from(c: &HealthChecksConfig) -> Config {
    let mut out = Config::default();
    for h in c.effective_checks() {
        out.checks.insert(
            h.name.clone(),
            HealthCheck {
                kind: match h.kind {
                    HealthCheckType::Ping => CheckType::Ping,
                    HealthCheckType::Tcp => CheckType::Tcp,
                    HealthCheckType::Http => CheckType::Http,
                    HealthCheckType::Https => CheckType::Https,
                },
                interval: Duration::from_secs(h.interval.max(1)),
                retries: h.retries.max(1),
                timeout: Duration::from_secs(h.timeout.max(1)),
                port: h.port.unwrap_or(80),
                url: h.url.clone(),
                alerts: h.alerts,
            },
        );
    }
    for m in &c.maintenance {
        let net = m.network.parse::<Subnet>().or_else(|_| {
            m.network
                .parse::<IpAddr>()
                .map(Subnet::host)
                .map_err(|_| ())
        });
        if let Ok(net) = net
            && !out.maintenance.iter().any(|(s, _)| *s == net)
        {
            out.maintenance.push((net, m.enabled));
        }
    }
    out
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

/// The monitors and health check settings of one data folder.
pub struct Service {
    config: RwLock<Config>,
    host: RwLock<Option<FeatureHost>>,
    monitors: Mutex<HashMap<String, Arc<Monitor>>>,
}

fn registry() -> &'static Mutex<HashMap<PathBuf, Weak<Service>>> {
    static R: OnceLock<Mutex<HashMap<PathBuf, Weak<Service>>>> = OnceLock::new();
    R.get_or_init(Default::default)
}

impl Service {
    /// The service of a data folder, shared by its classes and kept across reconfigurations.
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

    fn reload(&self, host: &FeatureHost, config: Config) {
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
                // Entering maintenance and leaving it for a working server are silent; leaving
                // it for a failing one is not.
                Some(p) if p.status != response.status => (
                    true,
                    response.status == HealthStatus::Maintenance
                        || (p.status == HealthStatus::Maintenance
                            && response.status != HealthStatus::Failed),
                ),
                _ => (false, false),
            };
            if changed {
                alert(
                    &host,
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

/// Logs a status change and, for a check with `alerts` (not for maintenance changes), sends the
/// notification event.
fn alert(
    host: &FeatureHost,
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
    if !check.alerts || maintenance {
        return;
    }
    match (r.status, &r.reason) {
        (HealthStatus::Failed, reason) => host.notify(
            "health_check_down",
            "warning",
            &format!(
                "{} status is FAILED based on '{check_name}' health check. The failure reason is: {}",
                target_text(target),
                reason.clone().unwrap_or_default()
            ),
        ),
        (HealthStatus::Healthy, _) => host.notify(
            "health_check_up",
            "info",
            &format!(
                "{} status is HEALTHY based on '{check_name}' health check.",
                target_text(target)
            ),
        ),
        _ => {}
    }
}

async fn check_address(
    host: &FeatureHost,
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
                            "Missing health check URL in the APP record as well as in the health check settings."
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
    host: &FeatureHost,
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
    host: &FeatureHost,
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
    host: &'a FeatureHost,
    settings: &'a FeatureSettings,
) -> HookFuture<'a, Result<(), String>> {
    Box::pin(async move {
        let svc = Service::shared(&host.files_dir);
        svc.reload(host, config_from(&settings.health_checks));
        *slot.write().unwrap_or_else(|e| e.into_inner()) = Some(svc);
        Ok(())
    })
}

impl FeatureClass for Address {
    fn class_path(&self) -> &'static str {
        "Failover.Address"
    }

    fn init<'a>(
        &'a self,
        host: &'a FeatureHost,
        settings: &'a FeatureSettings,
    ) -> HookFuture<'a, Result<(), String>> {
        init_service(&self.service, host, settings)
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

impl FeatureClass for Cname {
    fn class_path(&self) -> &'static str {
        "Failover.CNAME"
    }

    fn init<'a>(
        &'a self,
        host: &'a FeatureHost,
        settings: &'a FeatureSettings,
    ) -> HookFuture<'a, Result<(), String>> {
        init_service(&self.service, host, settings)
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
    fn settings_become_checks_and_maintenance() {
        let c = config_from(&HealthChecksConfig::default());
        assert_eq!(c.checks.len(), 5);
        assert_eq!(c.checks["tcp443"].port, 443);
        assert_eq!(c.checks["tcp443"].timeout, Duration::from_secs(10));
        assert_eq!(c.checks["https"].kind, CheckType::Https);
        assert!(c.checks["ping"].alerts);
        let c = config_from(&HealthChecksConfig {
            checks: Some(Vec::new()),
            maintenance: vec![
                netronym_server::recordtypes::MaintenanceConfig {
                    network: "10.1.1.0/24".into(),
                    enabled: true,
                },
                netronym_server::recordtypes::MaintenanceConfig {
                    network: "10.1.1.0/24".into(),
                    enabled: false,
                },
                netronym_server::recordtypes::MaintenanceConfig {
                    network: "192.0.2.7".into(),
                    enabled: false,
                },
            ],
        });
        assert!(c.checks.is_empty());
        assert_eq!(c.maintenance.len(), 2, "the first of a network wins");
        assert!(c.maintenance[0].1 && !c.maintenance[1].1);
    }

    #[test]
    fn urls_are_split() {
        assert_eq!(
            url_parts("https://www.example.com"),
            Some(("https".into(), "www.example.com".into(), 443, "/".into()))
        );
        assert_eq!(
            url_parts("http://[2001:db8::1]:8080/x?y"),
            Some(("http".into(), "2001:db8::1".into(), 8080, "/x?y".into()))
        );
        assert_eq!(url_parts("ftp://x/"), None);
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
    }
}
