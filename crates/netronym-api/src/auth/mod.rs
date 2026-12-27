//! Authentication: users and roles, sessions and API tokens, login limits.
//!
//! A request authenticates with `Authorization: Bearer <token>` (scripts, API tokens) or the
//! `netronym_session` cookie (the web UI; HttpOnly, SameSite=Strict). Tokens are never accepted
//! in the URL, because URLs end up in logs and browser history.

pub mod ldap;
pub mod oidc;
pub mod password;
pub mod permissions;
pub mod store;
pub mod throttle;
pub mod totp;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use axum::http::{HeaderMap, header};

use crate::ApiState;
use crate::error::ApiError;
pub use permissions::{Access, Section};
pub use store::Principal;

pub const COOKIE: &str = "netronym_session";

/// The client's address.
#[derive(Debug, Clone, Copy)]
pub struct ClientAddr(pub IpAddr);

impl FromRequestParts<Arc<ApiState>> for ClientAddr {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<ApiState>,
    ) -> Result<Self, ApiError> {
        let peer = ConnectInfo::<SocketAddr>::from_request_parts(parts, state)
            .await
            .map_err(|_| ApiError::internal("no client address"))?;
        Ok(ClientAddr(state.client_ip(peer.0.ip(), &parts.headers)))
    }
}

/// Whether the request came over HTTPS (directly or via a trusted proxy): session cookies are
/// then `Secure`.
#[derive(Debug, Clone, Copy)]
pub struct Secure(pub bool);

impl FromRequestParts<Arc<ApiState>> for Secure {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<ApiState>,
    ) -> Result<Self, ApiError> {
        let peer = ConnectInfo::<SocketAddr>::from_request_parts(parts, state)
            .await
            .ok()
            .map(|c| c.0.ip());
        Ok(Secure(state.is_secure(parts, peer)))
    }
}

/// The token a request carries, if any.
pub fn request_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(v) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let (scheme, token) = v.split_once(' ')?;
        return scheme.eq_ignore_ascii_case("bearer").then(|| token.trim());
    }
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| c.trim().split_once('='))
        .find(|(k, _)| *k == COOKIE)
        .map(|(_, v)| v)
}

/// An authenticated request; rejects with 401 otherwise.
pub struct Auth(pub Principal);

impl FromRequestParts<Arc<ApiState>> for Auth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<ApiState>,
    ) -> Result<Self, ApiError> {
        let ClientAddr(ip) = ClientAddr::from_request_parts(parts, state).await?;
        if let Some(given) = parts.headers.get(crate::cluster::TOKEN_HEADER) {
            // Another node acting for one of its users, whose session it checked: changes on
            // the primary (forwarded by a secondary), reads anywhere (the cluster dashboard).
            let read = matches!(
                parts.method,
                axum::http::Method::GET | axum::http::Method::HEAD
            );
            let user = parts
                .headers
                .get(crate::cluster::USER_HEADER)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            let ok = state
                .cluster
                .state()
                .filter(|c| read || c.is_primary())
                .is_some_and(|c| c.token_matches(given.to_str().unwrap_or_default()));
            if !ok {
                return Err(ApiError::unauthorized("wrong or missing cluster token"));
            }
            return state
                .auth
                .cluster_principal(user)
                .map(Auth)
                .ok_or_else(|| ApiError::unauthorized(format!("no user {user} on this node")));
        }
        let token = request_token(&parts.headers)
            .ok_or_else(|| ApiError::unauthorized("log in or send an API token"))?;
        if token.starts_with("nrcli_")
            && let Some(p) = state.cli_principal(token, ip)
        {
            return Ok(Auth(p));
        }
        let ua = parts
            .headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok());
        state
            .auth
            .authenticate(token, ip, ua)
            .map(Auth)
            .ok_or_else(|| ApiError::unauthorized("the session ended or the token is invalid"))
    }
}

impl Auth {
    /// Fails with 403 unless the user may do `access` in `section`.
    pub fn require(&self, section: Section, access: Access) -> Result<(), ApiError> {
        if self.0.allows(section, access) {
            Ok(())
        } else {
            Err(ApiError::forbidden(format!(
                "{access:?} access to {section:?} is needed"
            )))
        }
    }

    /// Fails with 403 unless the user may do `access` in `zone` (its access list, or the
    /// Zones section when it has none); 400 when `zone` is not a zone name.
    pub fn require_zone(
        &self,
        store: &store::AuthStore,
        zone: &str,
        access: Access,
    ) -> Result<(), ApiError> {
        // The access list is looked up under the zone's canonical name, the one the handlers
        // then act on, so no other spelling of the name can miss it.
        let key = canonical_zone(zone)?.to_string();
        if store.zone_allows(&self.0, &key, access) {
            Ok(())
        } else {
            Err(ApiError::forbidden(format!(
                "{access:?} access to zone {zone} is needed"
            )))
        }
    }
}

/// A zone name from a request, as the zone API uses it: ASCII only (internationalized names in
/// their `xn--` form) and lower case. Unicode case folding is not
/// applied, so a name cannot reach a zone through characters that fold to ASCII (U+212A KELVIN
/// SIGN to `k`) while its access list is looked up under another spelling.
pub fn canonical_zone(s: &str) -> Result<netronym_proto::Name, ApiError> {
    if !s.is_ascii() {
        return Err(ApiError::bad_request(format!(
            "zone {s:?}: use the ASCII (xn--) form of internationalized names"
        )));
    }
    netronym_server::Config::zone_name(&s.to_ascii_lowercase())
        .map_err(|e| ApiError::bad_request(e.to_string()))
}
