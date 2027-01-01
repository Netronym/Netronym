//! Netronym's HTTP API (`/api/v1`, described by the OpenAPI document at
//! `/api/v1/openapi.json`, checked in as `openapi.json`) and authentication.

pub mod audit;
pub mod auth;
pub mod backup;
pub mod blockpage;
pub mod cluster;
mod clusterproxy;
pub mod clustersync;
mod clusterview;
pub mod error;
mod etag;
mod jsonpatch;
pub mod listen;
mod loopback;
mod mcp;
pub mod notifywatch;
pub mod oui;
pub mod routes;
pub mod streams;
pub mod support;
pub mod tools;
mod web;

use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{FromRequest, Request, State};
pub use axum::http::{HeaderName, HeaderValue};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use utoipa::OpenApi;
use utoipa::openapi::security::{ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa_axum::router::OpenApiRouter;

use auth::store::{AuthError, AuthStore};
use auth::throttle::LoginThrottle;
use error::ApiError;

/// Fills `buf` from the OS's secure random source.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub(crate) fn random(buf: &mut [u8]) {
    if getrandom::fill(buf).is_err() {
        // No secure randomness: refusing to run is the only safe answer.
        panic!("the operating system's random number generator failed");
    }
}

/// The running DNS server, for the endpoints that manage it.
#[derive(Clone)]
pub struct Server {
    pub pipeline: Arc<netronym_server::Pipeline>,
    pub filters: Arc<netronym_server::filterlists::FilterService>,
    /// Applies changes and writes them into the configuration file.
    pub reloader: Arc<netronym_server::reload::Reloader>,
    /// Hosted zones: edits are saved and announced to secondaries.
    pub zones: Arc<netronym_server::zones::ZoneManager>,
    /// SOA and NS values for new primary zones.
    pub zone_defaults: netronym_zone::auth::PrimaryZoneDefaults,
    /// TTL of records added without one.
    pub default_record_ttl: u32,
    /// Server state (zone store, users, filter lists).
    pub data_dir: std::path::PathBuf,
    /// The built-in record types and zone aliases.
    pub record_types: Arc<netronym_server::recordtypes::RecordTypes>,
    /// The server's log files (`[log] dir`), when written.
    pub log_dir: Option<std::path::PathBuf>,
    /// The DHCP server, when running.
    pub dhcp: Option<Arc<netronym_server::dhcp::DhcpService>>,
    /// The probes of the server's own listeners.
    pub probes: Arc<netronym_server::probes::ProbeService>,
    /// The list and service catalogs.
    pub catalog: Arc<netronym_server::catalog::CatalogService>,
}

/// What the handlers share.
pub struct ApiState {
    pub auth: Arc<AuthStore>,
    pub throttle: LoginThrottle,
    /// This node's cluster membership.
    pub cluster: cluster::Cluster,
    /// This installation's id (`<data_dir>/instance-id`).
    pub(crate) instance_id: String,
    /// The first-run setup code, while setup is pending.
    setup_code: Mutex<Option<String>>,
    server: Option<Server>,
    /// Asks netronymd to restart (set by the daemon).
    restart: Option<Arc<tokio::sync::Notify>>,
    /// Reverse proxies whose headers name the client.
    proxies: Vec<netronym_proto::net::AccessControl>,
    /// The header they name it in.
    real_ip_header: Option<axum::http::HeaderName>,
    /// Networks that may read the metrics without logging in.
    metrics_networks: Vec<netronym_proto::net::AccessControl>,
    /// Who may reach the service, read-only mode, embedding and extra headers.
    policy: WebPolicy,
    /// The hash of the command line's token (`<data_dir>/cli.token`), accepted from loopback
    /// addresses only.
    cli_token_hash: Option<String>,
    /// LDAP logins, when enabled.
    pub(crate) ldap: Option<netronym_server::config::LdapConfig>,
    /// Single sign-on, when enabled.
    pub(crate) oidc: Option<Arc<auth::oidc::Oidc>>,
    /// The application itself (without the base path), for the MCP server's API calls.
    pub(crate) router: std::sync::OnceLock<Router>,
    /// Import and the support report (set by netronymd).
    pub(crate) tools: Option<Arc<dyn tools::ServerTools>>,
    /// The change history, once a server is attached.
    audit: Option<Arc<netronym_server::audit::AuditLog>>,
    /// The open live streams.
    pub(crate) streams: Arc<streams::Streams>,
    /// Recent results of the visuals endpoints.
    pub(crate) visuals: Arc<routes::visuals::VisualCache>,
}

/// The header `netronymd` names its operating system user in (accepted from its token only).
pub const CLI_USER_HEADER: &str = "x-netronym-cli-user";

/// The file holding the installation's id.
pub const INSTANCE_ID_FILE: &str = "instance-id";

fn is_uuid(s: &str) -> bool {
    netronym_filter::is_object_id(&s.to_ascii_lowercase())
}

/// This installation's id: a random UUID generated on first start and kept in
/// `<data_dir>/instance-id`. An invalid file is replaced; when the file cannot be written the id
/// holds for this run only.
fn instance_id(data_dir: &Path) -> String {
    use std::io::Write;
    let path = data_dir.join(INSTANCE_ID_FILE);
    match std::fs::read_to_string(&path) {
        Ok(t) if is_uuid(t.trim()) => return t.trim().to_ascii_lowercase(),
        Ok(_) => tracing::warn!(path = %path.display(), "invalid instance id replaced"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(path = %path.display(), error = %e, "instance id not read"),
    }
    let mut b = [0u8; 16];
    random(&mut b);
    let id = netronym_cluster::state::uuid(b, 4);
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let saved = std::fs::File::create(&tmp)
        .and_then(|mut f| {
            f.write_all(format!("{id}\n").as_bytes())?;
            f.sync_all()
        })
        .and_then(|()| std::fs::rename(&tmp, &path));
    if let Err(e) = saved {
        tracing::warn!(path = %path.display(), error = %e, "instance id not saved");
        let _ = std::fs::remove_file(&tmp);
    }
    id
}

/// The file the command line reads its token from.
pub const CLI_TOKEN_FILE: &str = "cli.token";

/// A new token for `netronymd` commands that talk to the running server, written to
/// `<data_dir>/cli.token` (readable by the server's user only); returns its hash.
fn write_cli_token(data_dir: &Path) -> Option<String> {
    let mut b = [0u8; 32];
    random(&mut b);
    let token = format!(
        "nrcli_{}",
        data_encoding::BASE32_NOPAD.encode(&b).to_ascii_lowercase()
    );
    let path = data_dir.join(CLI_TOKEN_FILE);
    let tmp = data_dir.join(format!("{CLI_TOKEN_FILE}.tmp"));
    let written = (|| -> std::io::Result<()> {
        use std::io::Write;
        let _ = std::fs::remove_file(&tmp);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut f = opts.open(&tmp)?;
        f.write_all(token.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, &path)
    })();
    match written {
        Ok(()) => Some(auth::store::hash_token(&token)),
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "command line token not written; netronymd commands cannot reach this server");
            None
        }
    }
}

impl ApiState {
    /// Opens `<data_dir>/auth.json`. While no user exists, a setup code is generated and logged.
    pub fn open(data_dir: &Path) -> Result<ApiState, AuthError> {
        std::fs::create_dir_all(data_dir)
            .map_err(|e| AuthError::Io(format!("{}: {e}", data_dir.display())))?;
        let auth = Arc::new(AuthStore::open(&data_dir.join("auth.json"))?);
        let cluster = cluster::Cluster::open(data_dir).map_err(|e| AuthError::Io(e.to_string()))?;
        let setup_code = auth.needs_setup().then(|| {
            let mut b = [0u8; 8];
            random(&mut b);
            let code = data_encoding::BASE32_NOPAD.encode(&b)[..12].to_string();
            tracing::warn!(
                setup_code = %code,
                "no user exists yet: open the web UI to create the administrator (the setup code is needed unless you connect from this machine)"
            );
            code
        });
        Ok(ApiState {
            auth,
            throttle: LoginThrottle::default(),
            cluster,
            instance_id: instance_id(data_dir),
            setup_code: Mutex::new(setup_code),
            server: None,
            restart: None,
            proxies: Vec::new(),
            real_ip_header: None,
            metrics_networks: Vec::new(),
            policy: WebPolicy::default(),
            ldap: None,
            oidc: None,
            router: std::sync::OnceLock::new(),
            tools: None,
            audit: None,
            streams: Arc::default(),
            visuals: Arc::default(),
            cli_token_hash: write_cli_token(data_dir),
        })
    }

    /// The command line, when `token` is its token and the request comes from this machine.
    pub(crate) fn cli_principal(
        &self,
        token: &str,
        from: std::net::IpAddr,
    ) -> Option<auth::Principal> {
        let hash = self.cli_token_hash.as_deref()?;
        let from = netronym_proto::net::canonical_ip(from);
        if !from.is_loopback()
            || !constant_time_eq(hash.as_bytes(), auth::store::hash_token(token).as_bytes())
        {
            return None;
        }
        Some(auth::Principal {
            username: "netronymd".into(),
            display_name: "netronymd (command line)".into(),
            session_id: String::new(),
            kind: auth::store::SessionKind::Api,
            permissions: auth::permissions::Section::ALL
                .iter()
                .map(|s| {
                    (
                        *s,
                        vec![
                            auth::Access::View,
                            auth::Access::Modify,
                            auth::Access::Delete,
                        ],
                    )
                })
                .collect(),
            groups: vec![auth::permissions::ADMINISTRATORS.into()],
            admin: true,
            token_name: None,
        })
    }

    /// Applies `[http]`'s access list, read-only mode, embedding, headers and login limits.
    pub fn with_web_policy(
        mut self,
        policy: WebPolicy,
        login_attempts: u32,
        login_block: std::time::Duration,
    ) -> Self {
        self.policy = policy;
        self.throttle = LoginThrottle::new(login_attempts, login_block);
        self
    }

    /// Turns on LDAP logins and single sign-on (the enabled ones of `[http.ldap]` and
    /// `[http.oidc]`).
    pub fn with_external_auth(
        mut self,
        oidc: Option<netronym_server::config::OidcConfig>,
        ldap: Option<netronym_server::config::LdapConfig>,
        http: netronym_client::http::HttpSettings,
    ) -> Self {
        self.ldap = ldap.filter(|l| l.enabled);
        self.oidc = oidc
            .filter(|o| o.enabled)
            .map(|o| Arc::new(auth::oidc::Oidc::new(o, http)));
        self
    }

    /// Lets `networks` read the metrics without logging in.
    pub fn with_metrics_networks(
        mut self,
        networks: Vec<netronym_proto::net::AccessControl>,
    ) -> Self {
        self.metrics_networks = networks;
        self
    }

    /// Whether `ip` may read the metrics without logging in.
    pub(crate) fn metrics_open_to(&self, ip: IpAddr) -> bool {
        !self.metrics_networks.is_empty()
            && netronym_proto::net::is_address_allowed(ip, &self.metrics_networks, false)
    }

    /// Trusts `proxies` to name the client in `header` (`X-Forwarded-For` or a one-address
    /// header such as `X-Real-IP`) and to mark secure requests with `X-Forwarded-Proto`.
    pub fn with_trusted_proxies(
        mut self,
        proxies: Vec<netronym_proto::net::AccessControl>,
        header: &str,
    ) -> Self {
        self.proxies = proxies;
        self.real_ip_header = axum::http::HeaderName::try_from(header.trim()).ok();
        self
    }

    pub fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        !self.proxies.is_empty()
            && netronym_proto::net::is_address_allowed(ip, &self.proxies, false)
    }

    /// The client's address: the peer, or for a trusted proxy the address its header names.
    pub fn client_ip(&self, peer: IpAddr, headers: &axum::http::HeaderMap) -> IpAddr {
        let peer = peer.to_canonical();
        if !self.is_trusted_proxy(peer) {
            return peer;
        }
        let Some(h) = &self.real_ip_header else {
            return peer;
        };
        let values: Vec<&str> = headers
            .get_all(h)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .map(str::trim)
            .collect();
        // The rightmost address a trusted proxy did not add is the client; anything left of it
        // came from the client and proves nothing.
        let mut found = None;
        for v in values.iter().rev() {
            let Some(ip) = parse_forwarded_ip(v) else {
                break;
            };
            found = Some(ip);
            if !self.is_trusted_proxy(ip) {
                break;
            }
        }
        found.unwrap_or(peer)
    }

    /// The request reached the server over TLS, directly or through a trusted proxy that
    /// says so.
    pub fn is_secure(&self, parts: &axum::http::request::Parts, peer: Option<IpAddr>) -> bool {
        if parts.extensions.get::<listen::Encrypted>().is_some() {
            return true;
        }
        peer.is_some_and(|p| self.is_trusted_proxy(p.to_canonical()))
            && parts
                .headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| {
                    v.split(',')
                        .next_back()
                        .is_some_and(|p| p.trim().eq_ignore_ascii_case("https"))
                })
    }

    /// Ends every open live stream (`GET /events`, `GET /querylog/stream`) with an `end` frame;
    /// called at shutdown, so clients do not hold the graceful stop back.
    pub fn close_streams(&self) {
        self.streams.close();
    }

    /// Lets `POST /server/restart` restart the daemon through `notify`.
    pub fn with_tools(mut self, tools: Arc<dyn tools::ServerTools>) -> Self {
        self.tools = Some(tools);
        self
    }

    pub fn with_restart(mut self, notify: Arc<tokio::sync::Notify>) -> Self {
        self.restart = Some(notify);
        self
    }

    /// Asks for a restart; false when the daemon did not offer one.
    pub fn request_restart(&self) -> bool {
        match &self.restart {
            Some(n) => {
                n.notify_one();
                true
            }
            None => false,
        }
    }

    /// Attaches the DNS server the API manages.
    pub fn with_server(mut self, server: Server) -> Self {
        server.reloader.notifier().set_vendor_lookup(oui::vendor);
        server.pipeline.identifier().set_vendor_lookup(oui::vendor);
        server
            .pipeline
            .set_cluster_peers(cluster::peers_of(self.cluster.state().as_ref()));
        // The daemon opens the change history; tests that build their own server get one here.
        let audit = server.reloader.audit().cloned().or_else(|| {
            let a = netronym_server::audit::AuditLog::open(
                &server.data_dir,
                &server.reloader.config().audit,
            )
            .ok()?;
            server.reloader.set_audit(a.clone());
            server.zones.set_audit(a.clone());
            server.pipeline.set_audit(a.clone());
            Some(a)
        });
        if let Some(a) = &audit {
            self.auth.set_audit(a.clone());
            a.clear_restored();
        }
        self.audit = audit;
        self.server = Some(server);
        self
    }

    /// The change history, when a server is attached.
    pub fn audit(&self) -> Option<&Arc<netronym_server::audit::AuditLog>> {
        self.audit.as_ref()
    }

    /// The DNS server, or 503 when the API runs without one.
    pub fn server(&self) -> Result<&Server, ApiError> {
        self.server.as_ref().ok_or_else(|| {
            ApiError::new(
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "the DNS server is not running",
            )
        })
    }

    /// The pending setup code (for tests and the CLI).
    pub fn setup_code(&self) -> Option<String> {
        self.setup_code
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn check_setup_code(&self, given: &str) -> bool {
        let Some(code) = self.setup_code() else {
            return false;
        };
        let given = given.trim().to_ascii_uppercase();
        given.len() == code.len()
            && given
                .bytes()
                .zip(code.bytes())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0
    }
}

/// An address as proxies write it: `192.0.2.1`, `192.0.2.1:1234`, `[2001:db8::1]:80`.
fn parse_forwarded_ip(v: &str) -> Option<IpAddr> {
    let v = v.trim().trim_matches('"');
    if let Ok(ip) = v.parse::<IpAddr>() {
        return Some(ip.to_canonical());
    }
    v.parse::<std::net::SocketAddr>()
        .ok()
        .map(|a| a.ip().to_canonical())
}

/// A JSON body whose errors answer with the error envelope.
pub struct Body<T>(pub T);

impl<S, T> FromRequest<S> for Body<T>
where
    axum::Json<T>: FromRequest<S, Rejection = axum::extract::rejection::JsonRejection>,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, ApiError> {
        let axum::Json(v) = axum::Json::<T>::from_request(req, state).await?;
        Ok(Body(v))
    }
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Netronym API",
        description = "Manage a Netronym DNS server. Authenticate with the `netronym_session` cookie set by `POST /session`, or with `Authorization: Bearer <token>` using an API token from `POST /session/tokens`. Errors answer with `{\"error\": {\"code\", \"message\"}}`.",
        license(name = "GPL-3.0-only"),
    ),
    tags(
        (name = "session", description = "Status, first-run setup, login sessions and API tokens"),
        (name = "filtering", description = "Allow and block lists, custom rules, DNS rewrites, groups, clients, blocked services and safe search"),
        (name = "zones", description = "Hosted zones, records, zone files, refresh and DNSSEC; the record kinds, zone aliases and DNSBL lists"),
        (name = "settings", description = "Server settings (netronym.toml), backup and restore, restart"),
        (name = "tools", description = "DNS client and TSIG key generation"),
        (name = "administration", description = "Users, roles and sessions"),
        (name = "dhcp", description = "DHCP scopes and leases"),
        (name = "system", description = "System information, messages that need attention, Prometheus metrics"),
        (name = "cache", description = "The resolver cache: browse, remove a name, flush"),
        (name = "stats", description = "Dashboard statistics, the query log and the server log files"),
        (name = "cluster", description = "Clustering: nodes sharing zones and settings"),
        (name = "anomalies", description = "Unusual activity per device: findings with their evidence, acknowledging, relearning and mutes"),
        (name = "audit", description = "Change history: who changed what and when, with the difference"),
    ),
    components(schemas(
        streams::QueryStreamReady,
        streams::QueryStreamBatch,
        streams::QueryStreamCleared,
        streams::StreamEnd,
        streams::EventsReady,
        streams::EventsResync,
        netronym_server::events::EventKind,
    )),
    modifiers(&SecuritySchemes),
)]
struct ApiDoc;

struct SecuritySchemes;

impl utoipa::Modify for SecuritySchemes {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "token",
            SecurityScheme::Http(HttpBuilder::new().scheme(HttpAuthScheme::Bearer).build()),
        );
        components.add_security_scheme(
            "session",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::new(auth::COOKIE))),
        );
    }
}

fn api_router() -> OpenApiRouter<Arc<ApiState>> {
    OpenApiRouter::with_openapi(ApiDoc::openapi())
        .merge(routes::session::router())
        .merge(routes::admin::router())
        .merge(routes::recordkinds::router())
        .merge(routes::filtering::router())
        .merge(routes::zones::router())
        .merge(routes::settings::router())
        .merge(routes::tools::router())
        .merge(routes::stats::router())
        .merge(routes::visuals::router())
        .merge(routes::cache::router())
        .merge(routes::system::router())
        .merge(routes::logs::router())
        .merge(routes::dhcp::router())
        .merge(routes::cluster::router())
        .merge(routes::anomalies::router())
        .merge(routes::audit::router())
        .merge(streams::router())
}

/// The OpenAPI document.
pub fn openapi() -> utoipa::openapi::OpenApi {
    let (_, mut doc) = api_router().split_for_parts();
    doc.servers = Some(vec![utoipa::openapi::Server::new("/api/v1")]);
    relax_flattened(&mut doc);
    doc
}

/// utoipa turns `#[serde(deny_unknown_fields)]` into `additionalProperties: false`, and
/// `#[serde(flatten)]` into an `allOf` member. Together they say that the flattened struct's
/// fields are the only ones allowed, which rejects the fields of the struct it is flattened into.
/// The `allOf` members therefore lose the `false`; the server still refuses unknown fields in
/// request bodies. A struct that is also used on its own keeps its strict schema: the `allOf`
/// then points at a relaxed copy named `<Name>Flattened`.
fn relax_flattened(doc: &mut utoipa::openapi::OpenApi) {
    use std::collections::BTreeMap;
    use utoipa::openapi::schema::AdditionalProperties;
    use utoipa::openapi::{RefOr, Schema};

    const PREFIX: &str = "#/components/schemas/";
    let text = serde_json::to_string(doc).unwrap_or_default();
    let Some(components) = doc.components.as_mut() else {
        return;
    };
    let mut members: BTreeMap<String, usize> = BTreeMap::new();
    for s in components.schemas.values() {
        if let RefOr::T(Schema::AllOf(all)) = s {
            for m in &all.items {
                if let RefOr::Ref(r) = m
                    && let Some(name) = r.ref_location.strip_prefix(PREFIX)
                {
                    *members.entry(name.to_string()).or_default() += 1;
                }
            }
        }
    }
    let strict = |o: &utoipa::openapi::schema::Object| {
        matches!(
            o.additional_properties.as_deref(),
            Some(AdditionalProperties::FreeForm(false))
        )
    };
    for (name, in_all_of) in members {
        let Some(RefOr::T(Schema::Object(o))) = components.schemas.get_mut(&name) else {
            continue;
        };
        if !strict(o) {
            continue;
        }
        let uses = text.matches(&format!("\"{PREFIX}{name}\"")).count();
        if uses <= in_all_of {
            o.additional_properties = None;
            continue;
        }
        let mut relaxed = o.clone();
        relaxed.additional_properties = None;
        let copy = format!("{name}Flattened");
        components
            .schemas
            .insert(copy.clone(), RefOr::T(Schema::Object(relaxed)));
        for s in components.schemas.values_mut() {
            if let RefOr::T(Schema::AllOf(all)) = s {
                for m in &mut all.items {
                    if let RefOr::Ref(r) = m
                        && r.ref_location.strip_prefix(PREFIX) == Some(name.as_str())
                    {
                        r.ref_location = format!("{PREFIX}{copy}");
                    }
                }
            }
        }
    }
}

async fn not_found() -> ApiError {
    ApiError::not_found("no such endpoint")
}

async fn security_headers(req: Request, next: Next) -> Response {
    let api = req.uri().path().starts_with("/api/");
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if api && !h.contains_key(header::CACHE_CONTROL) {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}

/// `[http]` rules applied to every request.
#[derive(Debug, Default, Clone)]
pub struct WebPolicy {
    /// The path prefix the service is reached under (`/netronym`), or empty.
    pub base_path: String,
    /// Networks that may reach the service; empty: everyone.
    pub acl: Vec<netronym_proto::net::AccessControl>,
    pub read_only: bool,
    /// CSP `frame-ancestors` sources; empty: framing is refused.
    pub frame_ancestors: Vec<String>,
    pub headers: Vec<(HeaderName, HeaderValue)>,
}

/// `csp` with its `frame-ancestors 'none'` replaced by `sources`.
fn with_frame_ancestors(csp: &str, sources: &[String]) -> String {
    csp.replace(
        "frame-ancestors 'none'",
        &format!("frame-ancestors {}", sources.join(" ")),
    )
}

/// Requests a read-only server still takes: logging in and out, and second factors.
fn allowed_when_read_only(method: &axum::http::Method, path: &str) -> bool {
    use axum::http::Method;
    method == Method::GET
        || method == Method::HEAD
        || method == Method::OPTIONS
        || path == "/api/v1/session"
        || path == "/api/v1/setup"
        || path.starts_with("/api/v1/session/totp/verify")
}

async fn web_policy(
    State(state): State<Arc<ApiState>>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    let p = &state.policy;
    if !p.acl.is_empty() {
        let ip = state.client_ip(peer.ip(), req.headers());
        let allowed = netronym_proto::net::is_address_allowed(ip, &p.acl, false);
        if !allowed {
            return (
                StatusCode::FORBIDDEN,
                "access to this web service is not allowed from your address\n",
            )
                .into_response();
        }
    }
    if p.read_only
        && req.uri().path().starts_with("/api/")
        && !allowed_when_read_only(req.method(), req.uri().path())
    {
        return ApiError::forbidden(
            "this server is read-only ([http] read_only); change its configuration file instead",
        )
        .into_response();
    }
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    if !p.frame_ancestors.is_empty() {
        h.remove(header::X_FRAME_OPTIONS);
        if let Some(csp) = h
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok())
        {
            let replaced = with_frame_ancestors(csp, &p.frame_ancestors);
            if let Ok(v) = HeaderValue::from_str(&replaced) {
                h.insert(header::CONTENT_SECURITY_POLICY, v);
            }
        }
    }
    for (k, v) in &p.headers {
        h.insert(k.clone(), v.clone());
    }
    resp
}

/// The whole HTTP application.
pub fn app(state: Arc<ApiState>) -> Router {
    let (api, _) = api_router().split_for_parts();
    let doc = openapi();
    // Before the MCP route is added: the outer MCP request is not a change, the API calls it
    // makes are.
    let api = api
        .route_layer(middleware::from_fn_with_state(state.clone(), audit::layer))
        .route(
            "/openapi.json",
            axum::routing::get(move || {
                let doc = doc.clone();
                async move { axum::Json(doc).into_response() }
            }),
        )
        .route(
            "/mcp",
            axum::routing::post(mcp::post)
                .get(mcp::other)
                .delete(mcp::other),
        )
        .fallback(not_found);
    let base = state.policy.base_path.clone();
    let inner = Router::new()
        .nest("/api/v1", api)
        .route("/api", axum::routing::any(not_found))
        .route("/api/{*rest}", axum::routing::any(not_found))
        .fallback(web::serve)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            clusterproxy::layer,
        ))
        .layer(middleware::from_fn(security_headers))
        .layer(middleware::from_fn_with_state(state.clone(), web_policy))
        .with_state(state.clone());
    let _ = state.router.set(inner.clone());
    if base.is_empty() {
        return inner;
    }
    // Under a base path, requests with the prefix and without it (a proxy that strips it) are
    // both served.
    Router::new()
        .fallback_service(inner)
        .layer(middleware::from_fn(move |req: Request, next: Next| {
            let base = base.clone();
            async move { next.run(strip_base(&base, req)).await }
        }))
}

/// `req` with `base` removed from the front of its path.
fn strip_base(base: &str, mut req: Request) -> Request {
    let path = req.uri().path();
    let rest = match path.strip_prefix(base) {
        Some("") => "/",
        Some(r) if r.starts_with('/') => r,
        _ => return req,
    };
    let pq = match req.uri().query() {
        Some(q) => format!("{rest}?{q}"),
        None => rest.to_string(),
    };
    let mut parts = req.uri().clone().into_parts();
    if let Ok(p) = pq.parse() {
        parts.path_and_query = Some(p);
        if let Ok(u) = axum::http::Uri::from_parts(parts) {
            *req.uri_mut() = u;
        }
    }
    req
}

pub use listen::{Running, WebListeners};

/// Serves the application on the listeners.
pub async fn serve(state: Arc<ApiState>, listeners: &WebListeners) -> std::io::Result<Running> {
    let trusted_state = state.clone();
    let trusted = Arc::new(move |ip| trusted_state.is_trusted_proxy(ip));
    listen::serve(app(state), listeners, trusted).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{Access, Section};

    #[test]
    fn framing_and_read_only_rules() {
        let csp = "default-src 'self'; frame-ancestors 'none'; form-action 'self'";
        assert_eq!(
            with_frame_ancestors(csp, &["https://a.example".into(), "'self'".into()]),
            "default-src 'self'; frame-ancestors https://a.example 'self'; form-action 'self'"
        );
        use axum::http::Method;
        assert!(allowed_when_read_only(&Method::POST, "/api/v1/session"));
        assert!(allowed_when_read_only(&Method::DELETE, "/api/v1/session"));
        assert!(allowed_when_read_only(&Method::GET, "/api/v1/zones"));
        assert!(!allowed_when_read_only(&Method::POST, "/api/v1/zones"));
        assert!(!allowed_when_read_only(&Method::PATCH, "/api/v1/settings"));
    }

    #[test]
    fn the_command_line_token() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let state = ApiState::open(dir.path()).unwrap_or_else(|e| panic!("{e}"));
        let token = std::fs::read_to_string(dir.path().join(CLI_TOKEN_FILE))
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(token.starts_with("nrcli_") && token.len() > 40);
        let lo: IpAddr = "127.0.0.1".parse().unwrap_or(IpAddr::from([0, 0, 0, 0]));
        let p = state
            .cli_principal(&token, lo)
            .expect("accepted from loopback");
        assert!(p.admin && p.allows(Section::Administration, Access::Delete));
        assert!(
            state
                .cli_principal(&token, "::1".parse().unwrap_or(lo))
                .is_some()
        );
        assert!(
            state
                .cli_principal(&token, "192.0.2.1".parse().unwrap_or(lo))
                .is_none()
        );
        assert!(state.cli_principal("nrcli_wrong", lo).is_none());
        assert!(!state.metrics_open_to(lo), "closed by default");
        let state = state.with_metrics_networks(vec![
            "!10.0.0.9".parse().unwrap_or_else(|e| panic!("{e:?}")),
            "10.0.0.0/8".parse().unwrap_or_else(|e| panic!("{e:?}")),
        ]);
        assert!(state.metrics_open_to("10.1.2.3".parse().unwrap_or(lo)));
        assert!(!state.metrics_open_to("10.0.0.9".parse().unwrap_or(lo)));
        assert!(!state.metrics_open_to("192.0.2.1".parse().unwrap_or(lo)));
        // A new start writes a new token.
        let again = ApiState::open(dir.path()).unwrap_or_else(|e| panic!("{e}"));
        assert!(again.cli_principal(&token, lo).is_none());
    }
}
