//! The server's state at a glance: system information, messages that need attention, and
//! Prometheus metrics.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Response};
use netronym_server::system::{HostInfo, tree_size};
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::auth::{Access, Auth, ClientAddr, Section, request_token};
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::{ApiState, Server};

pub fn router() -> OpenApiRouter<Arc<ApiState>> {
    OpenApiRouter::new()
        .routes(routes!(system))
        .routes(routes!(update_status))
        .routes(routes!(diagnose))
        .routes(routes!(update_check))
        .routes(routes!(messages))
        .routes(routes!(metrics))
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
    let c = server.reloader.config();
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
            (None, None) => Some(server.data_dir.join("web-tls").join("cert.pem")),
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
}

fn addrs(v: &[SocketAddr]) -> Vec<String> {
    v.iter().map(SocketAddr::to_string).collect()
}

/// The version, uptime, host resources, listeners and sizes on disk.
#[utoipa::path(get, path = "/system", tag = "system",
    responses((status = 200, body = SystemStatus), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn system(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<Json<SystemStatus>> {
    auth.require(Section::Dashboard, Access::View)?;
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
        }
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(out))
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
#[utoipa::path(get, path = "/system/update", tag = "system",
    responses((status = 200, body = UpdateInfo), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn update_status(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<Json<UpdateInfo>> {
    auth.require(Section::Dashboard, Access::View)?;
    let enabled = s.server()?.reloader.config().update_check.enabled;
    Ok(Json(update_info(
        enabled,
        netronym_server::updatecheck::status(),
    )))
}

/// Checks for a newer release now (also when the daily check is off).
#[utoipa::path(post, path = "/system/update/check", tag = "system",
    responses((status = 200, body = UpdateInfo), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn update_check(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<Json<UpdateInfo>> {
    auth.require(Section::Settings, Access::Modify)?;
    let server = s.server()?.clone();
    let c = server.reloader.config().update_check;
    let http =
        netronym_server::updatecheck::http_settings(server.pipeline.recursor().http_settings(0));
    let status = netronym_server::updatecheck::check_once(&c.url, &http).await;
    Ok(Json(update_info(c.enabled, status)))
}

/// How much a message matters.
#[derive(Serialize, ToSchema, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Error,
    Warning,
    Info,
}

#[derive(Serialize, ToSchema)]
pub struct ServerMessage {
    pub(crate) level: Level,
    /// Stable identifier of the kind of message.
    pub(crate) code: String,
    pub(crate) text: String,
    /// The web UI page about it.
    link: Option<String>,
}

const LOW_DISK_BYTES: u64 = 512 << 20;

/// The UTC date of Unix seconds.
fn day(secs: u64) -> String {
    i64::try_from(secs)
        .ok()
        .and_then(|s| jiff::Timestamp::from_second(s).ok())
        .map_or_else(String::new, |t| t.strftime("%Y-%m-%d").to_string())
}

/// Things that need attention, worst first: failed list refreshes, settings waiting for a
/// restart, low disk space or memory, rate-limited clients, queries not logged, device name
/// sources that fail, failed trust anchor refreshes, filter lists whose content has not changed
/// for a long time.
pub fn collect(server: &Server) -> Vec<ServerMessage> {
    let mut out = Vec::new();
    let mut add = |level, code: &str, text: String, link: Option<&str>| {
        out.push(ServerMessage {
            level,
            code: code.into(),
            text,
            link: link.map(str::to_string),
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
            Some((l.name.clone().unwrap_or_else(|| l.url.clone()), e))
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
            (Some(info), _) if info.days_left < 14 && !info.self_signed => add(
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
#[utoipa::path(get, path = "/messages", tag = "system",
    responses((status = 200, body = Vec<ServerMessage>), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn messages(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
) -> ApiResult<Json<Vec<ServerMessage>>> {
    auth.require(Section::Dashboard, Access::View)?;
    let server = s.server()?.clone();
    let out = netronym_server::audit::spawn_blocking(move || collect(&server))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(out))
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
    let server = s.server()?;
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
    };
    Ok((
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        server.pipeline.metrics().render(&gauges),
    )
        .into_response())
}
