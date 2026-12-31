//! Server status, first-run setup, login sessions and API tokens.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::auth::permissions::Permissions;
use crate::auth::store::{
    AuthError, ExternalPolicy, SecondFactor, Session, SessionKind, UserSource,
};
use crate::auth::totp;
use crate::auth::{Auth, COOKIE, ClientAddr, Secure};
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::{ApiState, Body};

pub fn router() -> OpenApiRouter<Arc<ApiState>> {
    OpenApiRouter::new()
        .routes(routes!(status))
        .routes(routes!(setup))
        .routes(routes!(login, logout, current, update_profile))
        .routes(routes!(change_password))
        .routes(routes!(totp_begin, totp_disable))
        .routes(routes!(totp_confirm))
        .routes(routes!(list_tokens, create_token))
        .routes(routes!(delete_token))
        .routes(routes!(oidc_login))
        .routes(routes!(oidc_callback))
}

const OIDC_COOKIE: &str = "netronym_oidc";

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct OidcLoginQuery {
    /// The page to show after signing in (a path of the UI).
    #[serde(default)]
    return_to: Option<String>,
}

/// A path of the UI, or `/`.
fn safe_path(p: Option<&str>) -> String {
    match p {
        Some(p) if p.starts_with('/') && !p.starts_with("//") && !p.contains('\\') => p.to_string(),
        _ => "/".to_string(),
    }
}

/// This server's address as the browser sees it (`public_url`, else the request's host: the
/// Host header, or the authority of an HTTP/2 request).
fn origin(
    s: &ApiState,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
    secure: bool,
) -> ApiResult<String> {
    if let Some(o) = s.oidc.as_ref().filter(|o| !o.config.public_url.is_empty()) {
        return Ok(o.config.public_url.trim_end_matches('/').to_string());
    }
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .map(str::to_string)
        .or_else(|| uri.authority().map(|a| a.to_string()))
        .filter(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_graphic()))
        .ok_or_else(|| ApiError::bad_request("no Host header"))?;
    Ok(format!(
        "{}://{host}",
        if secure { "https" } else { "http" }
    ))
}

fn redirect_uri(
    s: &ApiState,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
    secure: bool,
) -> ApiResult<String> {
    Ok(format!(
        "{}{}/api/v1/session/oidc/callback",
        origin(s, uri, headers, secure)?,
        s.policy.base_path
    ))
}

/// Starts single sign-on: sends the browser to the identity provider.
#[utoipa::path(get, path = "/session/oidc/login", tag = "session", params(OidcLoginQuery),
    responses((status = 303, description = "To the identity provider"),
        (status = 404, body = ErrorBody, description = "Single sign-on is off"),
        (status = 502, body = ErrorBody)))]
async fn oidc_login(
    State(s): State<Arc<ApiState>>,
    secure: Secure,
    request_uri: axum::http::Uri,
    headers: HeaderMap,
    Query(q): Query<OidcLoginQuery>,
) -> ApiResult<Response> {
    let oidc = s
        .oidc
        .clone()
        .ok_or_else(|| ApiError::not_found("single sign-on is off"))?;
    let uri = redirect_uri(&s, &request_uri, &headers, secure.0)?;
    let (url, state) = oidc
        .begin(&uri, &safe_path(q.return_to.as_deref()))
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "bad_gateway", e.to_string()))?;
    let mut resp = (StatusCode::SEE_OTHER, [(header::LOCATION, url)]).into_response();
    // Lax: the provider's redirect back is a cross-site top-level GET.
    let cookie = format!(
        "{OIDC_COOKIE}={state}; Path={}/api/v1/session/oidc; HttpOnly; SameSite=Lax; Max-Age=600{}",
        s.policy.base_path,
        if secure.0 { "; Secure" } else { "" }
    );
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    Ok(resp)
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct OidcCallbackQuery {
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

/// A page that sends the browser on to `to` (a same-site navigation, so the new session
/// cookie, which is SameSite=Strict, goes with it).
fn continue_to(to: &str) -> Response {
    let to = to
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;");
    let html = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"0;url={to}\"><title>Netronym</title></head><body><a href=\"{to}\">Continue</a></body></html>"
    );
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        html,
    )
        .into_response()
}

/// Where the identity provider sends the browser back: signs the user in, then on to the UI
/// (or to the login page with `sso_error`).
#[utoipa::path(get, path = "/session/oidc/callback", tag = "session", params(OidcCallbackQuery),
    responses((status = 200, content_type = "text/html", body = String,
        description = "Signed in (or not): the page continues to the UI")))]
async fn oidc_callback(
    State(s): State<Arc<ApiState>>,
    ClientAddr(ip): ClientAddr,
    secure: Secure,
    headers: HeaderMap,
    Query(q): Query<OidcCallbackQuery>,
) -> Response {
    let base = s.policy.base_path.clone();
    let fail = |why: String| {
        let q = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("sso_error", &why)
            .finish();
        continue_to(&format!("{base}/login?{q}"))
    };
    let Some(oidc) = s.oidc.clone() else {
        return fail("single sign-on is off".into());
    };
    if let Some(e) = q.error {
        return fail(format!(
            "the identity provider refused: {}",
            q.error_description.unwrap_or(e)
        ));
    }
    let (Some(state), Some(code)) = (q.state, q.code) else {
        return fail("the identity provider sent no code".into());
    };
    let cookie_state = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| c.trim().strip_prefix(&format!("{OIDC_COOKIE}=")))
        .any(|v| v == state);
    if !cookie_state {
        return fail("the sign-in was not started in this browser; start it again".into());
    }
    let attempt = match s.throttle.begin(ip) {
        Ok(a) => a,
        Err(wait) => {
            return fail(format!(
                "too many failed attempts; try again in {} seconds",
                wait.as_secs().max(1)
            ));
        }
    };
    let signed = match oidc.finish(&state, &code).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(from = %ip, error = %e, "single sign-on failed");
            return fail(e.to_string());
        }
    };
    let user = match s.auth.external_login(&signed.identity, &oidc.policy()) {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!(username = %signed.identity.username, from = %ip, error = %e, "single sign-on refused");
            return fail(e.to_string());
        }
    };
    attempt.succeeded();
    tracing::info!(username = %user.username, from = %ip, "login (single sign-on)");
    let session = match start_session(&s, &user.username, ip, &headers, true, secure) {
        Ok(r) => r,
        Err(e) => return fail(e.message),
    };
    let mut resp = continue_to(&format!("{base}{}", signed.return_to));
    for v in session.headers().get_all(header::SET_COOKIE) {
        resp.headers_mut().append(header::SET_COOKIE, v.clone());
    }
    let clear = format!("{OIDC_COOKIE}=; Path={base}/api/v1/session/oidc; HttpOnly; Max-Age=0");
    if let Ok(v) = HeaderValue::from_str(&clear) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
    resp
}

impl From<AuthError> for ApiError {
    fn from(e: AuthError) -> Self {
        match e {
            AuthError::BadCredentials | AuthError::Disabled => {
                ApiError::unauthorized(e.to_string())
            }
            AuthError::Invalid(m) => ApiError::bad_request(m),
            AuthError::NotFound(m) => ApiError::not_found(format!("{m} not found")),
            AuthError::Conflict(m) => ApiError::conflict(m),
            AuthError::Forbidden(m) => ApiError::forbidden(m),
            AuthError::Io(m) => ApiError::internal(m),
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct Status {
    /// Netronym's version.
    version: &'static str,
    /// No user exists yet: `POST /setup` creates the first administrator.
    setup_required: bool,
    /// Setup needs the code printed in the server log (requests from the server itself don't).
    setup_code_required: bool,
    /// Single sign-on is available (`GET /session/oidc/login`).
    sso: bool,
    /// This installation's id: generated once, kept in `<data_dir>/instance-id`.
    instance_id: String,
    /// The cluster this node belongs to.
    #[serde(skip_serializing_if = "Option::is_none")]
    cluster: Option<StatusCluster>,
}

/// The cluster a node belongs to.
#[derive(Serialize, ToSchema)]
pub struct StatusCluster {
    /// The same on every node of the cluster.
    id: String,
    /// The cluster domain.
    name: String,
    /// This node's role.
    role: crate::routes::cluster::NodeRole,
}

/// Server status; needs no login.
#[utoipa::path(get, path = "/status", tag = "session",
    responses((status = 200, body = Status)))]
async fn status(State(s): State<Arc<ApiState>>, ClientAddr(ip): ClientAddr) -> Json<Status> {
    let setup_required = s.auth.needs_setup();
    let cluster = s.cluster.state().and_then(|c| {
        Some(StatusCluster {
            id: c.id(),
            name: c.domain.clone(),
            role: crate::routes::cluster::role(c.self_node()?.kind),
        })
    });
    Json(Status {
        version: env!("CARGO_PKG_VERSION"),
        setup_required,
        setup_code_required: setup_required && !ip.is_loopback(),
        sso: s.oidc.is_some(),
        instance_id: s.instance_id.clone(),
        cluster,
    })
}

#[derive(Deserialize, ToSchema)]
pub struct SetupRequest {
    /// The code from the server log; not needed from the server itself.
    #[serde(default)]
    setup_code: Option<String>,
    username: String,
    #[serde(default)]
    display_name: Option<String>,
    password: String,
}

/// Creates the first administrator and logs in (first-run setup).
#[utoipa::path(post, path = "/setup", tag = "session", request_body = SetupRequest,
    responses(
        (status = 200, body = SessionInfo, description = "Logged in; the session cookie is set"),
        (status = 400, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 409, body = ErrorBody, description = "Setup is already done"),
    ))]
async fn setup(
    State(s): State<Arc<ApiState>>,
    ClientAddr(ip): ClientAddr,
    secure: Secure,
    headers: HeaderMap,
    Body(req): Body<SetupRequest>,
) -> ApiResult<Response> {
    if !s.auth.needs_setup() {
        return Err(ApiError::conflict("setup is already done"));
    }
    if !ip.is_loopback() {
        let attempt = s.throttle.begin(ip).map_err(too_many)?;
        let ok = req
            .setup_code
            .as_deref()
            .is_some_and(|c| s.check_setup_code(c));
        if !ok {
            return Err(ApiError::forbidden(
                "the setup code (printed in the server log) is missing or wrong",
            ));
        }
        attempt.succeeded();
    }
    s.auth
        .create_first_admin(&req.username, req.display_name.as_deref(), &req.password)?;
    tracing::info!(username = %req.username.to_lowercase(), from = %ip, "first administrator created");
    let user = req.username.trim().to_lowercase();
    if let Some(ctx) = netronym_server::audit::current() {
        use netronym_server::audit::{Actor, ActorKind, Via};
        let mut actor = Actor::new(ActorKind::User, user.clone(), Via::Web);
        actor.address = Some(ip);
        ctx.set_actor(actor);
        ctx.set_target(&user);
    }
    start_session(&s, &user, ip, &headers, true, secure)
}

#[derive(Deserialize, ToSchema)]
pub struct LoginRequest {
    username: String,
    password: String,
    /// The code from the authenticator app, or a recovery code, for users with two-factor
    /// authentication. Without it such logins fail with the code `totp_required`.
    #[serde(default)]
    totp: Option<String>,
    /// `true` (the default): the session is a cookie. `false`: the token is returned in the
    /// answer instead, for scripts.
    #[serde(default = "yes")]
    cookie: bool,
}

fn yes() -> bool {
    true
}

#[derive(Serialize, ToSchema)]
pub struct SessionInfo {
    username: String,
    display_name: String,
    kind: SessionKind,
    /// Session id.
    session_id: String,
    /// Access per section.
    #[schema(value_type = std::collections::BTreeMap<String, Vec<crate::auth::Access>>, example = json!({"zones": ["view", "modify", "delete"]}))]
    permissions: Permissions,
    /// Logins need a one-time code.
    totp_enabled: bool,
    /// How long a login lasts without activity, seconds (0: until logout).
    session_timeout_secs: u32,
    /// Where the user signs in (no password here unless `local`).
    source: UserSource,
    /// Unused recovery codes, with two-factor authentication.
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery_codes_left: Option<usize>,
    /// Only for `cookie: false` logins.
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<String>,
}

fn too_many(wait: std::time::Duration) -> ApiError {
    ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "too_many_attempts",
        format!(
            "too many failed attempts; try again in {} seconds",
            wait.as_secs().max(1)
        ),
    )
}

fn user_agent(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.chars().take(256).collect())
}

fn start_session(
    s: &ApiState,
    username: &str,
    ip: std::net::IpAddr,
    headers: &HeaderMap,
    cookie: bool,
    Secure(secure): Secure,
) -> ApiResult<Response> {
    let (token, session) = s.auth.create_session(
        SessionKind::Login,
        username,
        None,
        None,
        ip,
        user_agent(headers),
    )?;
    let principal = s
        .auth
        .authenticate(&token, ip, None)
        .ok_or_else(|| ApiError::internal("new session not found"))?;
    let info = SessionInfo {
        username: principal.username,
        display_name: principal.display_name,
        kind: session.kind,
        session_id: session.id,
        totp_enabled: s.auth.recovery_codes_left(username).is_some(),
        session_timeout_secs: s.auth.user(username).map_or(0, |u| u.session_timeout_secs),
        source: s.auth.user_source(username).unwrap_or_default(),
        recovery_codes_left: s.auth.recovery_codes_left(username),
        permissions: principal.permissions,
        token: (!cookie).then(|| token.clone()),
    };
    let mut resp = Json(info).into_response();
    if cookie {
        let value = format!(
            "{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict{}",
            if secure { "; Secure" } else { "" }
        );
        if let Ok(v) = HeaderValue::from_str(&value) {
            resp.headers_mut().insert(header::SET_COOKIE, v);
        }
    }
    Ok(resp)
}

/// Logs in. Five failures from an address (IPv6: its /64) block it for five minutes.
#[utoipa::path(post, path = "/session", tag = "session", request_body = LoginRequest,
    responses(
        (status = 200, body = SessionInfo),
        (status = 401, body = ErrorBody), (status = 429, body = ErrorBody),
    ))]
async fn login(
    State(s): State<Arc<ApiState>>,
    ClientAddr(ip): ClientAddr,
    secure: Secure,
    headers: HeaderMap,
    Body(req): Body<LoginRequest>,
) -> ApiResult<Response> {
    let user = verify_login(&s, ip, &req.username, &req.password, req.totp.as_deref()).await?;
    tracing::info!(username = %user.username, from = %ip, "login");
    start_session(&s, &user.username, ip, &headers, req.cookie, secure)
}

/// Checks a username, password and (when enabled) one-time code, with the login throttle and
/// the delay after failures. Returns the user.
pub(crate) async fn verify_login(
    s: &ApiState,
    ip: std::net::IpAddr,
    username: &str,
    password: &str,
    code: Option<&str>,
) -> ApiResult<crate::auth::store::User> {
    // Counted as a failure now, taken back on success: concurrent guesses can't outrun it.
    let attempt = s.throttle.begin(ip).map_err(too_many)?;
    let source = s.auth.user_source(username);
    let ldap = s
        .ldap
        .as_ref()
        .filter(|_| matches!(source, None | Some(UserSource::Ldap)));
    let result = match ldap {
        // Directory users, and unknown users when LDAP is on.
        Some(cfg) => match crate::auth::ldap::authenticate(cfg, username, password).await {
            Ok(id) => {
                let policy = ExternalPolicy {
                    allow_signup: cfg.allow_signup,
                    signup_only_mapped: cfg.signup_only_mapped,
                    group_map: cfg.group_map.clone(),
                };
                s.auth.external_login(&id, &policy)
            }
            Err(crate::auth::ldap::LdapError::BadCredentials) => Err(AuthError::BadCredentials),
            Err(e) => {
                tracing::warn!(username = %username, error = %e, "LDAP login failed");
                return Err(ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "bad_gateway",
                    "the directory could not check the login; try again later",
                ));
            }
        },
        None => {
            let auth = s.auth.clone();
            let (u, p) = (username.to_string(), password.to_string());
            // Argon2 takes tens of milliseconds: off the async workers.
            netronym_server::audit::spawn_blocking(move || auth.check_password(&u, &p))
                .await
                .map_err(|e| ApiError::internal(e.to_string()))?
        }
    };
    match result {
        Ok(user) => {
            if let Some(wait) = s.throttle.second_factor_blocked(&user.username) {
                // The password was right: this attempt is not counted against the address.
                attempt.succeeded();
                tracing::warn!(username = %user.username, from = %ip, "login refused: one-time codes locked");
                return Err(too_many(wait));
            }
            match s.auth.check_second_factor(&user.username, code, now_step()) {
                Ok(()) => {}
                Err(SecondFactor::Missing) => {
                    // The password was right; the login that follows with the code is
                    // counted on its own.
                    attempt.succeeded();
                    return Err(ApiError::new(
                        StatusCode::UNAUTHORIZED,
                        "totp_required",
                        "enter the code from your authenticator app",
                    ));
                }
                Err(SecondFactor::Wrong) => {
                    // Counted against the address (by `attempt`) and against the user.
                    s.throttle.second_factor_failed(&user.username);
                    tracing::warn!(username = %user.username, from = %ip, "login failed: wrong one-time code");
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    return Err(ApiError::new(
                        StatusCode::UNAUTHORIZED,
                        "totp_invalid",
                        "the one-time code is wrong or was used already",
                    ));
                }
            }
            s.throttle.second_factor_succeeded(&user.username);
            attempt.succeeded();
            Ok(user)
        }
        Err(e @ (AuthError::BadCredentials | AuthError::Disabled)) => {
            tracing::warn!(username = %username, from = %ip, reason = %e, "login failed");
            // Waiting a second after a failure slows guessing further.
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            Err(ApiError::unauthorized(
                "invalid username or password, or the account is disabled",
            ))
        }
        Err(e) => Err(e.into()),
    }
}

/// Logs out: ends the current session (for an API token, deletes it).
#[utoipa::path(delete, path = "/session", tag = "session",
    responses((status = 204), (status = 401, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn logout(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<Response> {
    s.auth
        .delete_session(&auth.0.username, &auth.0.session_id)?;
    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static("netronym_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"),
    );
    Ok(resp)
}

/// The logged-in user and their permissions.
#[utoipa::path(get, path = "/session", tag = "session",
    responses((status = 200, body = SessionInfo), (status = 401, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn current(State(s): State<Arc<ApiState>>, auth: Auth) -> Json<SessionInfo> {
    let p = auth.0;
    let left = s.auth.recovery_codes_left(&p.username);
    Json(SessionInfo {
        session_timeout_secs: s
            .auth
            .user(&p.username)
            .map_or(0, |u| u.session_timeout_secs),
        source: s.auth.user_source(&p.username).unwrap_or_default(),
        totp_enabled: left.is_some(),
        recovery_codes_left: left,
        username: p.username,
        display_name: p.display_name,
        kind: p.kind,
        session_id: p.session_id,
        permissions: p.permissions,
        token: None,
    })
}

#[derive(Deserialize, ToSchema)]
pub struct PasswordChange {
    current_password: String,
    new_password: String,
}

/// Changes the user's password. Their other login sessions end; API tokens stay.
#[utoipa::path(put, path = "/session/password", tag = "session", request_body = PasswordChange,
    responses((status = 204), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn change_password(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(req): Body<PasswordChange>,
) -> ApiResult<StatusCode> {
    let store = s.auth.clone();
    let p = auth.0;
    netronym_server::audit::spawn_blocking(move || {
        store.change_password(
            &p.username,
            &req.current_password,
            &req.new_password,
            &p.session_id,
        )
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))??;
    Ok(StatusCode::NO_CONTENT)
}

/// A session or API token, without its secret.
#[derive(Serialize, ToSchema)]
pub struct TokenInfo {
    id: String,
    kind: SessionKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[schema(value_type = String, format = DateTime)]
    created: Timestamp,
    #[schema(value_type = String, format = DateTime)]
    last_seen: Timestamp,
    last_address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>, format = DateTime)]
    expires: Option<Timestamp>,
    /// The session this request uses.
    current: bool,
}

pub(crate) fn token_info(s: Session, current: &str) -> TokenInfo {
    TokenInfo {
        current: s.id == current,
        id: s.id,
        kind: s.kind,
        name: s.name,
        created: s.created,
        last_seen: s.last_seen,
        last_address: s.last_address.to_string(),
        user_agent: s.user_agent,
        expires: s.expires,
    }
}

/// The user's login sessions and API tokens.
#[utoipa::path(get, path = "/session/tokens", tag = "session",
    responses((status = 200, body = Vec<TokenInfo>), (status = 401, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn list_tokens(State(s): State<Arc<ApiState>>, auth: Auth) -> Json<Vec<TokenInfo>> {
    Json(
        s.auth
            .sessions_of(&auth.0.username)
            .into_iter()
            .map(|t| token_info(t, &auth.0.session_id))
            .collect(),
    )
}

#[derive(Deserialize, ToSchema)]
pub struct TokenRequest {
    /// What the token is for.
    name: String,
    /// Days until it stops working; none: until deleted.
    #[serde(default)]
    expires_in_days: Option<u32>,
}

#[derive(Serialize, ToSchema)]
pub struct NewToken {
    /// Send as `Authorization: Bearer <token>`. Shown only now.
    token: String,
    #[serde(flatten)]
    info: TokenInfo,
}

/// Creates an API token with the user's permissions.
#[utoipa::path(post, path = "/session/tokens", tag = "session", request_body = TokenRequest,
    responses((status = 201, body = NewToken), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn create_token(
    State(s): State<Arc<ApiState>>,
    ClientAddr(ip): ClientAddr,
    headers: HeaderMap,
    auth: Auth,
    Body(req): Body<TokenRequest>,
) -> ApiResult<(StatusCode, Json<NewToken>)> {
    let name = req.name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::bad_request(
            "a token name has 1 to 100 characters",
        ));
    }
    let expires = match req.expires_in_days {
        Some(0) => return Err(ApiError::bad_request("expires_in_days must be at least 1")),
        Some(d) => Some(
            Timestamp::now()
                .checked_add(jiff::SignedDuration::from_hours(
                    i64::from(d.min(36_500)) * 24,
                ))
                .map_err(|e| ApiError::bad_request(e.to_string()))?,
        ),
        None => None,
    };
    let (token, session) = s.auth.create_session(
        SessionKind::Api,
        &auth.0.username,
        Some(name.to_string()),
        expires,
        ip,
        user_agent(&headers),
    )?;
    tracing::info!(username = %auth.0.username, token = %name, "API token created");
    Ok((
        StatusCode::CREATED,
        Json(NewToken {
            token,
            info: token_info(session, &auth.0.session_id),
        }),
    ))
}

/// Ends one of the user's sessions or deletes an API token.
#[utoipa::path(delete, path = "/session/tokens/{id}", tag = "session",
    params(("id" = String, Path, description = "Session or token id")),
    responses((status = 204), (status = 401, body = ErrorBody), (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn delete_token(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    s.auth.delete_session(&auth.0.username, &id)?;
    Ok(StatusCode::NO_CONTENT)
}

fn now_step() -> u64 {
    totp::step_at(u64::try_from(Timestamp::now().as_second()).unwrap_or(0))
}

#[derive(Serialize, ToSchema)]
pub struct TotpEnrollment {
    /// Base32, for typing into the app.
    secret: String,
    /// `otpauth://` URI.
    uri: String,
    /// The URI as an SVG QR code.
    qr_svg: String,
}

/// Starts turning on two-factor authentication: a new secret for the authenticator app.
/// Logins need codes once `POST /session/totp/confirm` accepts one.
#[utoipa::path(post, path = "/session/totp", tag = "session",
    responses((status = 200, body = TotpEnrollment), (status = 401, body = ErrorBody),
        (status = 409, body = ErrorBody, description = "Two-factor authentication is on already")),
    security(("session" = []), ("token" = [])))]
async fn totp_begin(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<Json<TotpEnrollment>> {
    let secret = s.auth.totp_begin(&auth.0.username)?;
    let uri = totp::uri("Netronym", &auth.0.username, &secret);
    let qr_svg = totp::qr_svg(&uri).ok_or_else(|| ApiError::internal("QR code failed"))?;
    Ok(Json(TotpEnrollment {
        secret,
        uri,
        qr_svg,
    }))
}

#[derive(Deserialize, ToSchema)]
pub struct TotpCode {
    /// The six-digit code the app shows.
    code: String,
}

#[derive(Serialize, ToSchema)]
pub struct RecoveryCodes {
    /// Each works once in place of a code. Shown only now.
    recovery_codes: Vec<String>,
}

/// Turns two-factor authentication on with a code from the app; the user's other login
/// sessions end.
#[utoipa::path(post, path = "/session/totp/confirm", tag = "session", request_body = TotpCode,
    responses((status = 200, body = RecoveryCodes), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn totp_confirm(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(req): Body<TotpCode>,
) -> ApiResult<Json<RecoveryCodes>> {
    let codes = s
        .auth
        .totp_confirm(&auth.0.username, &req.code, now_step(), &auth.0.session_id)?;
    tracing::info!(username = %auth.0.username, "two-factor authentication turned on");
    Ok(Json(RecoveryCodes {
        recovery_codes: codes,
    }))
}

#[derive(Deserialize, ToSchema)]
pub struct PasswordConfirm {
    password: String,
}

/// Turns two-factor authentication off (or cancels a pending enrollment); needs the password.
#[utoipa::path(delete, path = "/session/totp", tag = "session", request_body = PasswordConfirm,
    responses((status = 204), (status = 401, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn totp_disable(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(req): Body<PasswordConfirm>,
) -> ApiResult<StatusCode> {
    let store = s.auth.clone();
    let user = auth.0.username.clone();
    netronym_server::audit::spawn_blocking(move || store.totp_disable(&user, &req.password))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))??;
    tracing::info!(username = %auth.0.username, "two-factor authentication turned off");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProfileUpdate {
    #[serde(default)]
    display_name: Option<String>,
    /// How long a login lasts without activity, seconds.
    #[serde(default)]
    session_timeout_secs: Option<u32>,
}

/// Changes the logged-in user's display name or session timeout.
#[utoipa::path(patch, path = "/session", tag = "session", request_body = ProfileUpdate,
    responses((status = 200, body = SessionInfo), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn update_profile(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(req): Body<ProfileUpdate>,
) -> ApiResult<Json<SessionInfo>> {
    let store = s.auth.clone();
    let name = auth.0.username.clone();
    netronym_server::audit::spawn_blocking(move || {
        store.update_user(
            &name,
            crate::auth::store::UserChanges {
                display_name: req.display_name,
                session_timeout_secs: req.session_timeout_secs,
                ..Default::default()
            },
        )
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))??;
    let mut p = auth.0.clone();
    if let Some(u) = s.auth.user(&p.username) {
        p.display_name = u.display_name;
    }
    Ok(current(State(s), Auth(p)).await)
}
