//! The server's state at a glance: system information, messages that need attention, and
//! Prometheus metrics.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Query, RawQuery, State};
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Response};
use netronym_server::system::{HostInfo, tree_size};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::auth::{Access, Auth, ClientAddr, Section, request_token};
use crate::clusterview::{self, Target};
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::{ApiState, Server};

/// The `node` parameter of the routes that answer for one node.
#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct NodeQuery {
    /// In a cluster: another node's name (default this node). `cluster` is refused: this is
    /// per node.
    #[serde(default)]
    pub(crate) node: Option<String>,
}

/// The `node` parameter of `GET /messages`.
#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct MessagesQuery {
    /// In a cluster: another node's name (default this node), or `cluster` for every node's
    /// messages, each with its `node`.
    #[serde(default)]
    node: Option<String>,
}

pub fn router() -> OpenApiRouter<Arc<ApiState>> {
    OpenApiRouter::new()
        .routes(routes!(system))
        .routes(routes!(update_status))
        .routes(routes!(diagnose))
        .routes(routes!(update_check))
        .routes(routes!(messages))
        .routes(routes!(metrics))
        .routes(routes!(operations))
        .routes(routes!(probes_run))
        .routes(routes!(support_package))
        .routes(routes!(tls_status))
        .routes(routes!(setup_guide))
        .routes(routes!(mobileconfig))
}

#[derive(Serialize, ToSchema)]
pub struct SetupGuide {
    /// The name encrypted DNS is reached under (the certificate's name).
    server_name: String,
    /// Plain DNS listener addresses (wildcards mean every address of the host).
    dns: Vec<String>,
    /// `tls://name:port` for each DoT listener.
    dot: Vec<String>,
    /// `https://name[:port]/dns-query` for each DoH listener.
    doh: Vec<String>,
    /// `quic://name:port` for each DoQ listener.
    doq: Vec<String>,
    /// Encrypted DNS is configured (`[tls]`).
    encrypted: bool,
    /// The host's addresses, for routers and devices that take an address.
    host_addresses: Vec<String>,
}

fn host_port(name: &str, port: u16, default: u16) -> String {
    if port == default {
        name.to_string()
    } else {
        format!("{name}:{port}")
    }
}

fn guide(server: &Server) -> SetupGuide {
    let c = server.reloader.config();
    let name = c
        .tls
        .as_ref()
        .and_then(|t| t.server_name.clone())
        .unwrap_or_else(|| c.server_domain().to_string())
        .trim_end_matches('.')
        .to_string();
    let uniq = |v: Vec<String>| {
        let mut v = v;
        v.dedup();
        v
    };
    SetupGuide {
        dns: addrs(&c.listen),
        dot: uniq(
            c.dot_listen
                .iter()
                .map(|a| format!("tls://{}", host_port(&name, a.port(), 853)))
                .collect(),
        ),
        doh: uniq(
            c.doh_listen
                .iter()
                .map(|a| format!("https://{}/dns-query", host_port(&name, a.port(), 443)))
                .collect(),
        ),
        doq: uniq(
            c.doq_listen
                .iter()
                .map(|a| format!("quic://{}", host_port(&name, a.port(), 853)))
                .collect(),
        ),
        encrypted: c.tls.is_some(),
        host_addresses: host_addresses(),
        server_name: name,
    }
}

/// The host's own addresses (not loopback), from the interfaces.
fn host_addresses() -> Vec<String> {
    let mut out = Vec::new();
    #[cfg(target_os = "linux")]
    if let Ok(text) = std::fs::read_to_string("/proc/net/fib_trie") {
        // "|-- 192.168.1.5" followed by "/32 host LOCAL": the host's IPv4 addresses.
        let lines: Vec<&str> = text.lines().collect();
        for w in lines.windows(2) {
            if w[1].contains("/32 host LOCAL")
                && let Some(ip) = w[0].trim().strip_prefix("|-- ")
                && let Ok(ip) = ip.parse::<std::net::Ipv4Addr>()
                && !ip.is_loopback()
                && !out.contains(&ip.to_string())
            {
                out.push(ip.to_string());
            }
        }
    }
    #[cfg(target_os = "linux")]
    if let Ok(text) = std::fs::read_to_string("/proc/net/if_inet6") {
        for l in text.lines() {
            let f: Vec<&str> = l.split_whitespace().collect();
            // Global scope only (scope 00).
            if f.len() >= 4 && f[3] == "00" && f[0].len() == 32 {
                let groups: Vec<String> =
                    (0..8).map(|i| f[0][i * 4..i * 4 + 4].to_string()).collect();
                if let Ok(ip) = groups.join(":").parse::<std::net::Ipv6Addr>() {
                    out.push(ip.to_string());
                }
            }
        }
    }
    out
}

/// How to point devices at this server: its addresses and encrypted DNS names.
#[utoipa::path(get, path = "/setup-guide", tag = "system",
    responses((status = 200, body = SetupGuide), (status = 401, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn setup_guide(State(s): State<Arc<ApiState>>, _auth: Auth) -> ApiResult<Json<SetupGuide>> {
    Ok(Json(guide(s.server()?)))
}

#[derive(serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct MobileConfigQuery {
    /// `doh` (default) or `dot`.
    #[serde(default)]
    protocol: Option<String>,
    /// A ClientID for this device (identifies it as a persistent client).
    #[serde(default)]
    client_id: Option<String>,
}

fn uuid() -> String {
    let mut b = [0u8; 16];
    crate::random(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = data_encoding::HEXUPPER.encode(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// An Apple configuration profile (iOS, iPadOS, macOS) that sets this server for encrypted
/// DNS (AdGuard Home `/apple/doh.mobileconfig`, `/apple/dot.mobileconfig`).
#[utoipa::path(get, path = "/setup-guide/mobileconfig", tag = "system", params(MobileConfigQuery),
    responses((status = 200, content_type = "application/x-apple-aspen-config", body = String),
        (status = 400, body = ErrorBody), (status = 401, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn mobileconfig(
    State(s): State<Arc<ApiState>>,
    _auth: Auth,
    axum::extract::Query(q): axum::extract::Query<MobileConfigQuery>,
) -> ApiResult<Response> {
    let g = guide(s.server()?);
    if !g.encrypted {
        return Err(ApiError::bad_request(
            "encrypted DNS is not configured ([tls])",
        ));
    }
    let client_id = match q
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
    {
        Some(c) => {
            netronym_filter::clients::validate_client_id(c).map_err(ApiError::bad_request)?;
            Some(c.to_ascii_lowercase())
        }
        None => None,
    };
    let (proto_key, setting) = match q.protocol.as_deref().unwrap_or("doh") {
        "doh" => {
            let url = g
                .doh
                .first()
                .ok_or_else(|| ApiError::bad_request("no DNS-over-HTTPS listener"))?;
            let url = match &client_id {
                Some(c) => format!("{url}/{c}"),
                None => url.clone(),
            };
            (
                "HTTPS",
                format!(
                    "<key>ServerURL</key>\n\t\t\t\t<string>{}</string>",
                    xml_escape(&url)
                ),
            )
        }
        "dot" => {
            if g.dot.is_empty() {
                return Err(ApiError::bad_request("no DNS-over-TLS listener"));
            }
            let name = match &client_id {
                Some(c) => format!("{c}.{}", g.server_name),
                None => g.server_name.clone(),
            };
            (
                "TLS",
                format!(
                    "<key>ServerName</key>\n\t\t\t\t<string>{}</string>",
                    xml_escape(&name)
                ),
            )
        }
        other => {
            return Err(ApiError::bad_request(format!(
                "protocol must be doh or dot, not {other:?}"
            )));
        }
    };
    let (inner, outer) = (uuid(), uuid());
    let label = xml_escape(&format!("Netronym ({})", g.server_name));
    let body = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>DNSSettings</key>
			<dict>
				<key>DNSProtocol</key>
				<string>{proto_key}</string>
				{setting}
			</dict>
			<key>PayloadDescription</key>
			<string>Configures the device to use {label}</string>
			<key>PayloadDisplayName</key>
			<string>{label}</string>
			<key>PayloadIdentifier</key>
			<string>com.apple.dnsSettings.managed.{inner}</string>
			<key>PayloadType</key>
			<string>com.apple.dnsSettings.managed</string>
			<key>PayloadUUID</key>
			<string>{inner}</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
		</dict>
	</array>
	<key>PayloadDescription</key>
	<string>Encrypted DNS through {label}</string>
	<key>PayloadDisplayName</key>
	<string>{label}</string>
	<key>PayloadIdentifier</key>
	<string>{outer}</string>
	<key>PayloadRemovalDisallowed</key>
	<false/>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>{outer}</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
</dict>
</plist>
"#
    );
    let file = format!(
        "netronym-{}.mobileconfig",
        q.protocol.as_deref().unwrap_or("doh")
    );
    Ok((
        [
            (
                header::CONTENT_TYPE,
                "application/x-apple-aspen-config".to_string(),
            ),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{file}\""),
            ),
        ],
        body,
    )
        .into_response())
}

#[derive(Serialize, ToSchema)]
pub struct CertificateStatus {
    /// What uses it.
    purpose: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    certificate: Option<netronym_server::tls::CertificateInfo>,
    /// Why it could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// The certificates in use: the encrypted DNS one (`[tls]`) and the web service's.
pub fn certificates(server: &Server) -> Vec<CertificateStatus> {
    certificates_of(&server.reloader.config(), &server.data_dir)
}

/// [`certificates`] for a configuration and data directory (the offline support package has no
/// running server).
pub fn certificates_of(
    c: &netronym_server::Config,
    data_dir: &std::path::Path,
) -> Vec<CertificateStatus> {
    let mut files: Vec<(String, std::path::PathBuf)> = Vec::new();
    if let Some(t) = &c.tls {
        files.push((
            "Encrypted DNS (DoT, DoH, DoQ)".into(),
            t.certificate.clone(),
        ));
    }
    if !c.http.https_listen.is_empty() {
        let web = match (&c.http.certificate, &c.tls) {
            (Some(p), _) => Some(p.clone()),
            (None, Some(_)) => None,
            (None, None) => Some(data_dir.join("web-tls").join("cert.pem")),
        };
        if let Some(p) = web {
            files.push(("Web service (HTTPS)".into(), p));
        } else if let Some(t) = &c.tls {
            files.push((
                "Web service (HTTPS, the encrypted DNS certificate)".into(),
                t.certificate.clone(),
            ));
        }
    }
    files
        .into_iter()
        .map(
            |(purpose, path)| match netronym_server::tls::describe(&path) {
                Ok(info) => CertificateStatus {
                    purpose,
                    certificate: Some(info),
                    error: None,
                },
                Err(e) => CertificateStatus {
                    purpose,
                    certificate: None,
                    error: Some(e),
                },
            },
        )
        .collect()
}

/// The certificates in use, with their names and expiry.
#[utoipa::path(get, path = "/settings/tls-status", tag = "system",
    responses((status = 200, body = Vec<CertificateStatus>), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn tls_status(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
) -> ApiResult<Json<Vec<CertificateStatus>>> {
    auth.require(Section::Settings, Access::View)?;
    let server = s.server()?.clone();
    let out = netronym_server::audit::spawn_blocking(move || certificates(&server))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(out))
}

#[derive(Serialize, ToSchema)]
pub struct Listeners {
    dns: Vec<String>,
    dot: Vec<String>,
    doh: Vec<String>,
    doq: Vec<String>,
    doh3: Vec<String>,
    http: Vec<String>,
    https: Vec<String>,
}

#[derive(Serialize, ToSchema)]
pub struct SystemStatus {
    version: String,
    uptime_secs: u64,
    host: HostInfo,
    listeners: Listeners,
    zones: u64,
    cache_entries: u64,
    /// Sizes on disk.
    query_log_bytes: u64,
    zone_store_bytes: u64,
    filter_lists_bytes: u64,
    dhcp_enabled: bool,
    dhcp_leases: Option<u64>,
    /// Queries since `counters_since` (every outcome, whatever the statistics settings): only
    /// grows while the server runs and is back to 0 after a restart. The sum of Prometheus'
    /// `netronym_queries_total`. Per node.
    queries_total: u64,
    /// Blocked queries since `counters_since` (`netronym_queries_total{outcome="blocked"}`).
    blocked_total: u64,
    /// When the counters started (this process's start), RFC 3339.
    #[schema(value_type = String, format = DateTime)]
    counters_since: jiff::Timestamp,
}

fn addrs(v: &[SocketAddr]) -> Vec<String> {
    v.iter().map(SocketAddr::to_string).collect()
}

/// The version, uptime, host resources, listeners and sizes on disk.
#[utoipa::path(get, path = "/system", tag = "system", params(NodeQuery),
    responses((status = 200, body = SystemStatus), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 502, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn system(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<NodeQuery>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Response> {
    auth.require(Section::Dashboard, Access::View)?;
    if let Target::Node(cs, node) = clusterview::single(&s, q.node.as_deref())? {
        let path = clusterview::forward_path("system", raw.as_deref());
        return clusterview::relay(&cs, &node, &path, &auth.0.username).await;
    }
    let server = s.server()?.clone();
    let out = netronym_server::audit::spawn_blocking(move || {
        let c = server.reloader.config();
        let dir = &server.data_dir;
        let zones = server
            .pipeline
            .zones()
            .read()
            .map_or(0, |z| z.zone_names().count()) as u64;
        SystemStatus {
            version: env!("CARGO_PKG_VERSION").into(),
            uptime_secs: netronym_server::system::started().elapsed().as_secs(),
            host: HostInfo::read(dir),
            listeners: Listeners {
                dns: addrs(&c.listen),
                dot: addrs(&c.dot_listen),
                doh: addrs(&c.doh_listen),
                doq: addrs(&c.doq_listen),
                doh3: addrs(&c.doh3_listen),
                http: addrs(&c.http.listen),
                https: addrs(&c.http.https_listen),
            },
            zones,
            cache_entries: server.pipeline.cache_entries(),
            query_log_bytes: ["querylog.db", "querylog.db-wal"]
                .iter()
                .map(|f| tree_size(&dir.join(f)))
                .sum(),
            zone_store_bytes: tree_size(&dir.join("zones")),
            filter_lists_bytes: tree_size(&dir.join("filters")),
            dhcp_enabled: server.dhcp.is_some(),
            dhcp_leases: server.dhcp.as_ref().map(|d| d.leases().len() as u64),
            queries_total: server.pipeline.metrics().queries_total(),
            blocked_total: server.pipeline.metrics().blocked_total(),
            counters_since: server.pipeline.metrics().started_at(),
        }
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(out).into_response())
}

#[derive(serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct DiagnoseQuery {
    /// Add the end of the server log, which can name clients (default yes).
    #[serde(default = "yes")]
    logs: bool,
}

fn yes() -> bool {
    true
}

/// A support report to attach to a bug report (as `netronymd diagnose`): version and system,
/// the configuration with secrets removed, checks, the data folder and the end of the log.
#[utoipa::path(get, path = "/system/diagnose", tag = "system", params(DiagnoseQuery),
    responses((status = 200, content_type = "text/plain", body = String),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 503, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn diagnose(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    axum::extract::Query(q): axum::extract::Query<DiagnoseQuery>,
) -> ApiResult<Response> {
    auth.require(Section::Settings, Access::View)?;
    if q.logs {
        auth.require(Section::Logs, Access::View)?;
    }
    let tools = s.tools.clone().ok_or_else(|| {
        ApiError::new(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "the support report is not available here",
        )
    })?;
    let config = s.server()?.reloader.path().to_path_buf();
    let text = netronym_server::audit::spawn_blocking(move || tools.diagnose(&config, q.logs))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok((
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"netronym-report.txt\"",
            ),
        ],
        text,
    )
        .into_response())
}

/// The update check's state (`[update_check]`).
#[derive(Serialize, ToSchema)]
pub struct UpdateInfo {
    /// This server's version.
    current: String,
    /// Whether the daily check is on.
    enabled: bool,
    /// The latest published release, once checked.
    latest: Option<String>,
    /// Its release page.
    url: Option<String>,
    /// When it was published (RFC 3339).
    published: Option<String>,
    update_available: bool,
    /// Unix time of the last check.
    checked_at: Option<u64>,
    /// Why the last check failed.
    error: Option<String>,
}

fn update_info(enabled: bool, s: netronym_server::updatecheck::UpdateStatus) -> UpdateInfo {
    UpdateInfo {
        current: env!("CARGO_PKG_VERSION").into(),
        enabled,
        latest: s.latest,
        url: s.url,
        published: s.published,
        update_available: s.update_available,
        checked_at: s.checked_at,
        error: s.error,
    }
}

/// Whether a newer release is published (checked once a day; nothing is installed).
#[utoipa::path(get, path = "/system/update", tag = "system", params(NodeQuery),
    responses((status = 200, body = UpdateInfo), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 502, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn update_status(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<NodeQuery>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Response> {
    auth.require(Section::Dashboard, Access::View)?;
    if let Target::Node(cs, node) = clusterview::single(&s, q.node.as_deref())? {
        let path = clusterview::forward_path("system/update", raw.as_deref());
        return clusterview::relay(&cs, &node, &path, &auth.0.username).await;
    }
    let enabled = s.server()?.reloader.config().update_check.enabled;
    Ok(Json(update_info(enabled, netronym_server::updatecheck::status())).into_response())
}

/// Checks for a newer release now (also when the daily check is off).
#[utoipa::path(post, path = "/system/update/check", tag = "system", params(NodeQuery),
    responses((status = 200, body = UpdateInfo), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 502, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn update_check(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<NodeQuery>,
) -> ApiResult<Response> {
    auth.require(Section::Settings, Access::Modify)?;
    if let Target::Node(cs, node) = clusterview::single(&s, q.node.as_deref())? {
        let info: serde_json::Value = clusterview::send_one(
            &cs,
            &node,
            "system/update/check",
            &serde_json::json!({}),
            &auth.0.username,
        )
        .await?;
        return Ok(Json(info).into_response());
    }
    let server = s.server()?.clone();
    let c = server.reloader.config().update_check;
    let http =
        netronym_server::updatecheck::http_settings(server.pipeline.recursor().http_settings(0));
    let status = netronym_server::updatecheck::check_once(&c.url, &http).await;
    Ok(Json(update_info(c.enabled, status)).into_response())
}

/// How much a message matters.
#[derive(Serialize, Deserialize, ToSchema, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Error,
    Warning,
    Info,
}

/// The level as the notification events and the event stream spell it.
pub(crate) fn level_name(l: Level) -> &'static str {
    match l {
        Level::Error => "error",
        Level::Warning => "warning",
        Level::Info => "info",
    }
}

#[derive(Serialize, Deserialize, ToSchema)]
pub struct ServerMessage {
    pub(crate) level: Level,
    /// Stable identifier of the kind of message.
    pub(crate) code: String,
    pub(crate) text: String,
    /// The web UI page about it.
    pub(crate) link: Option<String>,
    /// With `node=cluster`: the node it is about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) node: Option<String>,
}

const LOW_DISK_BYTES: u64 = 512 << 20;

/// The message about listeners failing their probes. Which listener and why change from round to
/// round and are on the System page; this text (a notification's key) holds only the count.
fn probe_failure_text(failing: usize) -> String {
    match failing {
        1 => "1 listener does not answer its own probe; the System page has the details".into(),
        n => {
            format!("{n} listeners do not answer their own probes; the System page has the details")
        }
    }
}

/// What a watchdog check failing means.
fn check_means(check: &str) -> &'static str {
    match check {
        "runtime" => "the runtime did not run a task",
        _ => "the UDP listener did not answer its own probe",
    }
}

/// The UTC date of Unix seconds.
fn day(secs: u64) -> String {
    i64::try_from(secs)
        .ok()
        .and_then(|s| jiff::Timestamp::from_second(s).ok())
        .map_or_else(String::new, |t| t.strftime("%Y-%m-%d").to_string())
}

/// A fixed sentence per set of failing catalogs: the text must not change while the failure
/// lasts, or the notification would be sent again. The catalog status has the details.
fn catalog_failed_text(failing: &[&str]) -> String {
    let which = if failing.len() == 2 {
        "list and service catalogs".to_string()
    } else {
        format!("{} catalog", failing[0])
    };
    format!(
        "The {which} could not be downloaded for more than 14 days; the catalog status has the details"
    )
}

/// Things that need attention, worst first: failed list refreshes, settings waiting for a
/// restart, low disk space or memory, rate-limited clients, queries not logged, device name
/// sources that fail, failed trust anchor refreshes, filter lists whose content has not changed
/// for a long time, blocked services the service catalog lacks, catalogs that could not be
/// downloaded for two weeks.
pub fn collect(server: &Server) -> Vec<ServerMessage> {
    let mut out = Vec::new();
    let mut add = |level, code: &str, text: String, link: Option<&str>| {
        out.push(ServerMessage {
            level,
            code: code.into(),
            text,
            link: link.map(str::to_string),
            node: None,
        });
    };
    let restart = server.reloader.restart_pending();
    if !restart.is_empty() {
        add(
            Level::Warning,
            "restart_needed",
            format!(
                "Changed settings apply after a restart: {}",
                restart.join(", ")
            ),
            Some("/settings"),
        );
    }
    let filtering = server.reloader.config().filtering;
    let failed: Vec<(String, String)> = filtering
        .lists
        .iter()
        .filter(|l| l.enabled)
        .filter_map(|l| {
            let e = server.filters.store().meta(l.id).and_then(|m| m.error)?;
            Some((netronym_server::filterlists::list_label(l), e))
        })
        .collect();
    match failed.as_slice() {
        [] => {}
        [(name, e)] => add(
            Level::Warning,
            "filter_list_failed",
            format!("Filter list {name} could not be refreshed: {e}"),
            Some("/filtering/lists?failed=1"),
        ),
        [(name, e), ..] => add(
            Level::Warning,
            "filter_list_failed",
            format!(
                "{} of {} filter lists could not be refreshed, e.g. {name}: {e}",
                failed.len(),
                filtering.lists.iter().filter(|l| l.enabled).count()
            ),
            Some("/filtering/lists?failed=1"),
        ),
    }
    let on_mirror: Vec<(String, String, u64, String)> = filtering
        .lists
        .iter()
        .filter(|l| l.enabled)
        .filter_map(|l| {
            let m = server.filters.store().meta(l.id)?;
            let from = m.served_from.as_deref()?;
            Some((
                netronym_server::filterlists::list_label(l),
                netronym_server::filterlists::mirrors::host_of(from).to_owned(),
                m.fallback_since,
                m.url_error.unwrap_or_default(),
            ))
        })
        .collect();
    match on_mirror.as_slice() {
        [] => {}
        [(name, host, since, why)] => add(
            Level::Info,
            "filter_list_on_mirror",
            format!(
                "Filter list {name} comes from mirror {host} since {}: {why}",
                day(*since)
            ),
            Some("/filtering/lists"),
        ),
        [(name, host, since, _), ..] => add(
            Level::Info,
            "filter_list_on_mirror",
            format!(
                "{} filter lists come from a mirror because their own address fails, e.g. {name} \
                 (from {host} since {})",
                on_mirror.len(),
                day(*since)
            ),
            Some("/filtering/lists"),
        ),
    }
    let duplicates = netronym_server::filterlists::duplicate_lists(&filtering.lists);
    if !duplicates.is_empty() {
        add(
            Level::Warning,
            "filter_list_duplicates",
            format!(
                "{} filter lists have the same URL as another and are downloaded twice: merge them \
                 on the Filter lists page",
                duplicates.iter().map(|g| g.len() - 1).sum::<usize>()
            ),
            Some("/filtering/lists"),
        );
    }
    let stale = netronym_server::listhealth::stale_lists(&filtering, &server.filters.store());
    match stale.as_slice() {
        [] => {}
        [(name, since)] => add(
            Level::Info,
            "filter_list_stale",
            format!(
                "Filter list {name} has not changed since {}: its source may no longer be \
                 maintained",
                day(*since)
            ),
            Some("/filtering/lists?stale=1"),
        ),
        [(name, since), ..] => add(
            Level::Info,
            "filter_list_stale",
            format!(
                "{} filter lists have not changed in a long time, e.g. {name} (since {}): their \
                 sources may no longer be maintained",
                stale.len(),
                day(*since)
            ),
            Some("/filtering/lists?stale=1"),
        ),
    }
    let missing = server.filters.current().missing_services().to_vec();
    match missing.as_slice() {
        [] => {}
        [id] => add(
            Level::Warning,
            "blocked_service_missing",
            format!("Blocked service {id} is not in the service catalog and blocks nothing"),
            Some("/filtering/services"),
        ),
        _ => {
            let names: Vec<&str> = missing.iter().take(5).map(String::as_str).collect();
            add(
                Level::Warning,
                "blocked_service_missing",
                format!(
                    "{} blocked services are not in the service catalog and block nothing: {}{}",
                    missing.len(),
                    names.join(", "),
                    if missing.len() > names.len() {
                        ", …"
                    } else {
                        ""
                    }
                ),
                Some("/filtering/services"),
            );
        }
    }
    let catalog_cfg = server.reloader.config().catalog;
    if catalog_cfg.enabled {
        let status = server.catalog.status(&catalog_cfg);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let stale = |p: &netronym_server::catalog::PartStatus| {
            p.error.is_some() && now.saturating_sub(p.updated_at) > 14 * 86_400
        };
        let failing: Vec<&str> = [("list", &status.lists), ("service", &status.services)]
            .into_iter()
            .filter(|(_, p)| stale(p))
            .map(|(name, _)| name)
            .collect();
        if !failing.is_empty() {
            add(
                Level::Info,
                "catalog_failed",
                catalog_failed_text(&failing),
                Some("/filtering/lists"),
            );
        }
    }
    let host = HostInfo::read(&server.data_dir);
    if let (Some(free), Some(total)) = (host.disk_free_bytes, host.disk_total_bytes)
        && (free < LOW_DISK_BYTES || free.saturating_mul(20) < total)
    {
        add(
            if free < LOW_DISK_BYTES / 4 {
                Level::Error
            } else {
                Level::Warning
            },
            "low_disk",
            format!(
                "Only {} MiB free where the data directory is ({} MiB in all)",
                free >> 20,
                total >> 20
            ),
            None,
        );
    }
    if let (Some(avail), Some(total)) = (host.memory_available_bytes, host.memory_total_bytes)
        && avail.saturating_mul(20) < total
    {
        add(
            Level::Warning,
            "low_memory",
            format!(
                "Only {} MiB of {} MiB memory available",
                avail >> 20,
                total >> 20
            ),
            None,
        );
    }
    let limited = server.pipeline.rate_limited(20);
    if !limited.is_empty() {
        add(
            Level::Info,
            "rate_limited",
            format!(
                "Rate limiting these client networks now: {}",
                limited.join(", ")
            ),
            Some("/settings"),
        );
    }
    if let Some(n) = server
        .pipeline
        .stats()
        .map(|s| s.dropped())
        .filter(|n| *n > 0)
    {
        add(
            Level::Warning,
            "queries_not_logged",
            format!("{n} queries were not logged: the query log could not keep up"),
            Some("/querylog"),
        );
    }
    let warn_days = i64::from(server.reloader.config().probes.cert_warn_days);
    for c in certificates(server) {
        match (&c.certificate, &c.error) {
            (Some(info), _) if info.days_left < 0 => add(
                Level::Error,
                "certificate_expired",
                format!(
                    "The {} certificate expired on {}",
                    c.purpose, info.not_after
                ),
                Some("/settings"),
            ),
            (Some(info), _) if info.days_left < warn_days && !info.self_signed => add(
                Level::Warning,
                "certificate_expiring",
                format!(
                    "The {} certificate expires in {} days",
                    c.purpose, info.days_left
                ),
                Some("/settings"),
            ),
            (None, Some(e)) => add(
                Level::Warning,
                "certificate_unreadable",
                format!("The {} certificate cannot be read: {e}", c.purpose),
                Some("/settings"),
            ),
            _ => {}
        }
    }
    let update = netronym_server::updatecheck::status();
    if update.update_available
        && server.reloader.config().update_check.enabled
        && let Some(latest) = &update.latest
    {
        add(
            Level::Info,
            "update_available",
            format!(
                "Netronym {latest} is available (this server runs {})",
                env!("CARGO_PKG_VERSION")
            ),
            update.url.as_deref(),
        );
    }
    let failing: Vec<_> = server
        .pipeline
        .clients()
        .sources_status()
        .sources
        .into_iter()
        .filter(|s| s.enabled && s.failures >= netronym_server::clients::sources::FAILURES_REPORTED)
        .collect();
    match failing.as_slice() {
        [] => {}
        [s] => add(
            Level::Warning,
            "client_source_failed",
            format!(
                "Device name source {} could not be read: {}",
                s.name,
                s.error.as_deref().unwrap_or("unknown error")
            ),
            Some("/settings?tab=devices"),
        ),
        [s, ..] => add(
            Level::Warning,
            "client_source_failed",
            format!(
                "{} device name sources could not be read, e.g. {}: {}",
                failing.len(),
                s.name,
                s.error.as_deref().unwrap_or("unknown error")
            ),
            Some("/settings?tab=devices"),
        ),
    }
    let failing = server.probes.failing();
    if !failing.is_empty() {
        add(
            Level::Warning,
            "listener_probe_failed",
            probe_failure_text(failing.len()),
            Some("/system"),
        );
    }
    if let Some((last, count)) = netronym_server::watchdog::recent_restart(
        &server.data_dir,
        std::time::Duration::from_secs(24 * 3600),
    ) {
        add(
            Level::Warning,
            "watchdog_restarted",
            format!(
                "The watchdog restarted Netronym at {} ({count} in the last 24 hours); its dump is \
                 on the System page",
                i64::try_from(last)
                    .ok()
                    .and_then(|s| jiff::Timestamp::from_second(s).ok())
                    .map_or_else(|| last.to_string(), |t| t.to_string())
            ),
            Some("/system"),
        );
    }
    let dog = netronym_server::watchdog::status();
    if dog.stalled
        && let Some(worst) = dog.checks.iter().max_by_key(|c| c.age_secs)
    {
        add(
            Level::Error,
            "watchdog_stalled",
            format!(
                "The server has not answered its own checks for {} s and was not restarted ({})",
                worst.age_secs,
                check_means(&worst.check)
            ),
            Some("/system"),
        );
    }
    // Raised at a quarter of recent checks, cleared below a fifth: the keys now raised are kept.
    static RAISED: std::sync::Mutex<std::collections::BTreeSet<String>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    let mut disagreeing = {
        let mut raised = RAISED.lock().unwrap_or_else(|e| e.into_inner());
        let now: Vec<_> = server
            .pipeline
            .upstream_health()
            .into_iter()
            .filter(|u| {
                if raised.contains(&u.key) {
                    u.quality.still_disagrees()
                } else {
                    u.quality.disagrees()
                }
            })
            .collect();
        *raised = now.iter().map(|u| u.key.clone()).collect();
        now
    };
    if !disagreeing.is_empty() {
        disagreeing.sort_by(|a, b| a.key.cmp(&b.key));
        let list: Vec<String> = disagreeing
            .iter()
            .map(|u| {
                format!(
                    "{} ({} of {})",
                    u.key, u.quality.recent_significant, u.quality.recent_checks
                )
            })
            .collect();
        add(
            Level::Warning,
            "upstream_disagrees",
            format!(
                "Upstreams that often disagree with the others on their recent checked answers \
                 (they filtered names or gave other response codes): {}",
                list.join(", ")
            ),
            Some("/"),
        );
    }
    if let Some(e) = netronym_server::trustanchors::last_failure() {
        add(
            Level::Warning,
            "trust_anchor_refresh_failed",
            format!("The root DNSSEC trust anchor refresh failed: {e}"),
            None,
        );
    }
    out.sort_by_key(|m| m.level);
    out
}

/// Things that need attention.
#[utoipa::path(get, path = "/messages", tag = "system", params(MessagesQuery),
    responses((status = 200, body = Vec<ServerMessage>), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 404, body = ErrorBody),
        (status = 502, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn messages(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<MessagesQuery>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Response> {
    auth.require(Section::Dashboard, Access::View)?;
    let user = &auth.0.username;
    let target = clusterview::target(&s, q.node.as_deref())?;
    if let Target::Node(cs, node) = &target {
        let path = clusterview::forward_path("messages", raw.as_deref());
        return clusterview::relay(cs, node, &path, user).await;
    }
    let server = s.server()?.clone();
    let mut out = netronym_server::audit::spawn_blocking(move || collect(&server))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    if let Target::Cluster(cs) = target {
        let me = cs.self_node().map(|n| n.name.clone()).unwrap_or_default();
        for m in &mut out {
            m.node = Some(me.clone());
        }
        let asks = cs
            .nodes
            .iter()
            .filter(|n| n.id != cs.self_id)
            .map(|n| (n.clone(), "messages".to_string()));
        for (n, answer) in clusterview::get_all::<Vec<ServerMessage>>(&cs, asks, user).await {
            match answer {
                Ok(list) => out.extend(list.into_iter().map(|mut m| {
                    m.node = Some(n.name.clone());
                    m
                })),
                Err(e) => out.push(ServerMessage {
                    level: Level::Warning,
                    code: "node_unreachable".into(),
                    text: format!("Node {} did not answer: {e}", n.name),
                    link: Some("/cluster".into()),
                    node: Some(n.name.clone()),
                }),
            }
        }
        out.sort_by(|a, b| (a.level, &a.node).cmp(&(b.level, &b.node)));
    }
    Ok(Json(out).into_response())
}

/// Prometheus metrics in the text format: open to `[http] metrics_networks`, else for a session
/// or API token with Dashboard access.
#[utoipa::path(get, path = "/metrics", tag = "system",
    responses((status = 200, content_type = "text/plain", body = String),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security((), ("session" = []), ("token" = [])))]
async fn metrics(
    State(s): State<Arc<ApiState>>,
    ClientAddr(ip): ClientAddr,
    headers: HeaderMap,
) -> ApiResult<Response> {
    if !s.metrics_open_to(ip) {
        let token = request_token(&headers)
            .ok_or_else(|| ApiError::unauthorized("log in or send an API token"))?;
        let principal = s
            .cli_principal(token, ip)
            .or_else(|| s.auth.authenticate(token, ip, None))
            .ok_or_else(|| ApiError::unauthorized("the session ended or the token is invalid"))?;
        Auth(principal).require(Section::Dashboard, Access::View)?;
    }
    let server = s.server()?.clone();
    let text = netronym_server::audit::spawn_blocking(move || metrics_text(&server))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok((
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        text,
    )
        .into_response())
}

/// The metrics in the Prometheus text format.
pub fn metrics_text(server: &Server) -> String {
    let f = server.filters.current();
    let gauges = netronym_server::metrics::Gauges {
        cache_entries: server.pipeline.cache_entries(),
        zones: server
            .pipeline
            .zones()
            .read()
            .map_or(0, |z| z.zone_names().count()) as u64,
        block_rules: f.filter().block.rule_count() as u64,
        allow_rules: f.filter().allow.rule_count() as u64,
        dhcp_leases: server.dhcp.as_ref().map(|d| d.leases().len() as u64),
        protection_active: f.protection_at(jiff::Timestamp::now()),
        upstreams: server.pipeline.upstream_health(),
        cache_sizing: server.pipeline.cache_sizing(),
        upstream_checks_skipped: server.pipeline.upstream_checks().map(|c| c.skipped),
    };
    let mut out = server.pipeline.metrics().render(&gauges);
    server.probes.render_metrics(&mut out);
    netronym_server::watchdog::render_metrics(&mut out);
    netronym_server::dnstap::render_metrics(&mut out);
    netronym_server::otlp::render_metrics(&mut out);
    netronym_server::logexport::render_metrics(&mut out);
    render_certificate_expiry(&mut out, &certificates(server));
    out
}

fn render_certificate_expiry(out: &mut String, certs: &[CertificateStatus]) {
    use std::fmt::Write as _;
    let known: Vec<(&str, i64)> = certs
        .iter()
        .filter_map(|c| Some((c.purpose.as_str(), c.certificate.as_ref()?.not_after_unix)))
        .collect();
    if known.is_empty() {
        return;
    }
    let _ = writeln!(
        out,
        "# HELP netronym_certificate_expiry_timestamp_seconds Unix time a certificate in use expires.\n\
         # TYPE netronym_certificate_expiry_timestamp_seconds gauge"
    );
    for (purpose, at) in known {
        let _ = writeln!(
            out,
            "netronym_certificate_expiry_timestamp_seconds{{purpose=\"{}\"}} {at}",
            netronym_server::metrics::escape_label(purpose)
        );
    }
}

/// The listener probes, the certificates and the watchdog.
#[derive(Serialize, ToSchema)]
pub struct OperationsStatus {
    probes: netronym_server::probes::ListenerProbeStatus,
    certificates: Vec<CertificateStatus>,
    /// Certificates closer to expiry than this many days raise a message (`[probes]
    /// cert_warn_days`).
    cert_warn_days: u32,
    watchdog: netronym_server::watchdog::WatchdogStatus,
}

/// What `GET /system/operations` returns.
pub fn operations_of(server: &Server) -> OperationsStatus {
    let config = server.reloader.config();
    server.probes.set_config(&config.probes);
    OperationsStatus {
        probes: server.probes.status(),
        certificates: certificates_of(&config, &server.data_dir),
        cert_warn_days: config.probes.cert_warn_days,
        watchdog: netronym_server::watchdog::status(),
    }
}

/// The probes of this server's own listeners, its certificates and the watchdog (this node
/// only).
#[utoipa::path(get, path = "/system/operations", tag = "system",
    responses((status = 200, body = OperationsStatus), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn operations(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
) -> ApiResult<Json<OperationsStatus>> {
    auth.require(Section::Settings, Access::View)?;
    let server = s.server()?.clone();
    let out = netronym_server::audit::spawn_blocking(move || operations_of(&server))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(out))
}

/// Probes every listener now (also when the regular probes are off) and returns the same body
/// as `GET /system/operations`.
#[utoipa::path(post, path = "/system/probes/run", tag = "system",
    responses((status = 200, body = OperationsStatus), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn probes_run(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
) -> ApiResult<Json<OperationsStatus>> {
    auth.require(Section::Settings, Access::View)?;
    let server = s.server()?.clone();
    server.probes.round(&server.reloader.config().probes).await;
    let out = netronym_server::audit::spawn_blocking(move || operations_of(&server))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(out))
}

#[derive(serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SupportQuery {
    /// Add the end of the server log (default yes; needs Logs access).
    #[serde(default = "yes")]
    logs: bool,
    /// What to do with IP and MAC addresses in log lines, dumps and message texts:
    /// `pseudonymize` (default; replaced by labels such as `lan4-1`) or `keep`.
    #[serde(default)]
    addresses: Option<String>,
}

/// A support package: one `.tar.gz` with the version, the configuration without secrets,
/// checks, the state of the probes, certificates and watchdog, counts and the end of the log,
/// for a bug report. A `MANIFEST.txt` lists what is inside and what was left out; it holds no
/// query log, client statistics, DHCP leases, zone contents, users or tokens. Review it before
/// attaching it anywhere.
#[utoipa::path(post, path = "/system/support-package", tag = "system", params(SupportQuery),
    responses((status = 200, content_type = "application/gzip", body = Vec<u8>),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 503, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn support_package(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    axum::extract::Query(q): axum::extract::Query<SupportQuery>,
) -> ApiResult<Response> {
    auth.require(Section::Settings, Access::View)?;
    if q.logs {
        auth.require(Section::Logs, Access::View)?;
    }
    let keep_addresses = match q.addresses.as_deref() {
        None | Some("pseudonymize") => false,
        Some("keep") => true,
        Some(other) => {
            return Err(ApiError::bad_request(format!(
                "addresses must be pseudonymize or keep, not {other:?}"
            )));
        }
    };
    let server = s.server()?.clone();
    let state = s.clone();
    let opts = crate::support::SupportOptions {
        logs: q.logs,
        keep_addresses,
    };
    let (bytes, name) = netronym_server::audit::spawn_blocking(move || {
        crate::support::build_live(&server, &state, &auth, &opts)
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(ApiError::internal)?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/gzip".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
        ],
        bytes,
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::{catalog_failed_text, probe_failure_text};

    #[test]
    fn the_probe_message_holds_a_count_and_no_details() {
        let one = probe_failure_text(1);
        let three = probe_failure_text(3);
        assert!(one.starts_with("1 listener does not answer"), "{one}");
        assert!(three.starts_with("3 listeners do not answer"), "{three}");
        // Only the count differs, so the notification key is stable while the details change.
        assert_eq!(one.matches(char::is_numeric).count(), 1);
        assert_eq!(three.matches(char::is_numeric).count(), 1);
        assert!(!one.contains(':') && !three.contains(':'));
    }

    #[test]
    fn catalog_failed_text_is_fixed_per_set_of_catalogs() {
        let one = catalog_failed_text(&["list"]);
        assert!(one.starts_with("The list catalog could not be downloaded"));
        assert_eq!(one, catalog_failed_text(&["list"]));
        assert!(catalog_failed_text(&["service"]).contains("service catalog"));
        assert!(catalog_failed_text(&["list", "service"]).contains("list and service catalogs"));
        // No date and no error: the text is the same for the whole episode.
        assert!(!one.contains(':') && one.matches(char::is_numeric).count() == 2);
    }
}
