//! Administration: users, roles and every user's sessions.
//! Needs the Administration section.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::auth::permissions::{self, Permissions};
use crate::auth::store::{GroupChanges, LoginRecord, NewUser, User, UserChanges};
use crate::auth::{Access, Auth, Section};
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::routes::session::{TokenInfo, token_info};
use crate::{ApiState, Body};

pub fn router() -> OpenApiRouter<Arc<ApiState>> {
    OpenApiRouter::new()
        .routes(routes!(list_users, create_user))
        .routes(routes!(get_user, update_user, delete_user))
        .routes(routes!(list_roles, create_role))
        .routes(routes!(update_role, delete_role))
        .routes(routes!(list_sessions))
        .routes(routes!(delete_session))
        .routes(routes!(create_user_token))
}

#[derive(Serialize, ToSchema)]
pub struct UserInfo {
    username: String,
    display_name: String,
    disabled: bool,
    /// Idle seconds before a login session ends; 0 never.
    session_timeout_secs: u32,
    /// Roles besides Everyone.
    groups: Vec<String>,
    #[schema(value_type = String, format = DateTime)]
    created: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_login: Option<LoginRecord>,
    /// Logins need a one-time code.
    totp_enabled: bool,
    /// Login sessions and API tokens in use.
    sessions: usize,
    /// Where the user signs in: `local`, `oidc` (single sign-on) or `ldap`.
    source: crate::auth::store::UserSource,
}

fn user_info(s: &ApiState, u: User) -> UserInfo {
    let sessions = s.auth.sessions_of(&u.username).len();
    UserInfo {
        totp_enabled: u.totp_enabled(),
        username: u.username,
        display_name: u.display_name,
        disabled: u.disabled,
        session_timeout_secs: u.session_timeout_secs,
        groups: u.groups,
        created: u.created,
        last_login: u.last_login,
        sessions,
        source: u.source,
    }
}

/// Every user.
#[utoipa::path(get, path = "/admin/users", tag = "administration",
    responses((status = 200, body = Vec<UserInfo>), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn list_users(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<Json<Vec<UserInfo>>> {
    auth.require(Section::Administration, Access::View)?;
    Ok(Json(
        s.auth
            .users()
            .into_iter()
            .map(|u| user_info(&s, u))
            .collect(),
    ))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewUserRequest {
    username: String,
    #[serde(default)]
    display_name: Option<String>,
    password: String,
    /// Roles besides Everyone.
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    disabled: bool,
    /// Default: 1800.
    #[serde(default)]
    session_timeout_secs: Option<u32>,
}

/// Creates a user.
#[utoipa::path(post, path = "/admin/users", tag = "administration", request_body = NewUserRequest,
    responses((status = 201, body = UserInfo), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn create_user(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(req): Body<NewUserRequest>,
) -> ApiResult<(StatusCode, Json<UserInfo>)> {
    auth.require(Section::Administration, Access::Modify)?;
    let store = s.auth.clone();
    let user = netronym_server::audit::spawn_blocking(move || {
        store.create_user(NewUser {
            username: req.username,
            display_name: req.display_name,
            password: req.password,
            groups: req.groups,
            disabled: req.disabled,
            session_timeout_secs: req.session_timeout_secs,
        })
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))??;
    tracing::info!(by = %auth.0.username, username = %user.username, "user created");
    Ok((StatusCode::CREATED, Json(user_info(&s, user))))
}

fn find(s: &ApiState, username: &str) -> ApiResult<User> {
    s.auth
        .user(&username.trim().to_lowercase())
        .ok_or_else(|| ApiError::not_found(format!("user {username} not found")))
}

/// One user.
#[utoipa::path(get, path = "/admin/users/{username}", tag = "administration",
    params(("username" = String, Path)),
    responses((status = 200, body = UserInfo), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn get_user(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(username): Path<String>,
) -> ApiResult<Json<UserInfo>> {
    auth.require(Section::Administration, Access::View)?;
    let u = find(&s, &username)?;
    Ok(Json(user_info(&s, u)))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UserUpdate {
    #[serde(default)]
    display_name: Option<String>,
    /// A new password; the user's login sessions end.
    #[serde(default)]
    password: Option<String>,
    /// Replaces the roles.
    #[serde(default)]
    groups: Option<Vec<String>>,
    /// Disabling ends the user's sessions and deletes their API tokens.
    #[serde(default)]
    disabled: Option<bool>,
    #[serde(default)]
    session_timeout_secs: Option<u32>,
    /// `true` turns the user's two-factor authentication off (a lost authenticator).
    #[serde(default)]
    reset_totp: bool,
    /// A new username; sessions, tokens and zone access entries follow.
    #[serde(default)]
    username: Option<String>,
}

/// Changes a user. At least one enabled administrator always remains, and nobody can disable
/// themselves.
#[utoipa::path(patch, path = "/admin/users/{username}", tag = "administration",
    params(("username" = String, Path)), request_body = UserUpdate,
    responses((status = 200, body = UserInfo), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn update_user(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(username): Path<String>,
    Body(req): Body<UserUpdate>,
) -> ApiResult<Json<UserInfo>> {
    auth.require(Section::Administration, Access::Modify)?;
    let user = find(&s, &username)?;
    if user.username == auth.0.username && req.disabled == Some(true) {
        return Err(ApiError::conflict("you cannot disable yourself"));
    }
    let store = s.auth.clone();
    let mut name = user.username.clone();
    let reset = req.reset_totp;
    let rename = req
        .username
        .clone()
        .filter(|n| !n.trim().is_empty() && n.trim() != name);
    let updated = netronym_server::audit::spawn_blocking(move || {
        if let Some(n) = rename {
            name = store.rename_user(&name, &n)?.username;
        }
        store.update_user(
            &name,
            UserChanges {
                display_name: req.display_name,
                password: req.password,
                groups: req.groups,
                disabled: req.disabled,
                session_timeout_secs: req.session_timeout_secs,
                reset_totp: reset,
            },
        )
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))??;
    tracing::info!(by = %auth.0.username, username = %updated.username, reset_totp = reset, "user changed");
    Ok(Json(user_info(&s, updated)))
}

/// Deletes a user with their sessions and tokens. Nobody can delete themselves.
#[utoipa::path(delete, path = "/admin/users/{username}", tag = "administration",
    params(("username" = String, Path)),
    responses((status = 204), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn delete_user(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(username): Path<String>,
) -> ApiResult<StatusCode> {
    auth.require(Section::Administration, Access::Delete)?;
    let user = find(&s, &username)?;
    if user.username == auth.0.username {
        return Err(ApiError::conflict("you cannot delete yourself"));
    }
    s.auth.delete_user(&user.username)?;
    tracing::info!(by = %auth.0.username, username = %user.username, "user deleted");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, ToSchema)]
pub struct RoleInfo {
    name: String,
    description: String,
    /// Access per section.
    #[schema(value_type = std::collections::BTreeMap<String, Vec<crate::auth::Access>>, example = json!({"zones": ["view", "modify"]}))]
    permissions: Permissions,
    /// Built in: cannot be renamed (Administrators and Everyone cannot be deleted either, and
    /// Administrators cannot change).
    builtin: bool,
    /// Usernames (every user for Everyone).
    members: Vec<String>,
}

fn role_info(s: &ApiState, g: crate::auth::store::Group) -> RoleInfo {
    RoleInfo {
        builtin: permissions::builtin_groups()
            .iter()
            .any(|(n, _, _)| n.eq_ignore_ascii_case(&g.name)),
        members: s.auth.members_of(&g.name),
        name: g.name,
        description: g.description,
        permissions: g.permissions,
    }
}

/// Every role.
#[utoipa::path(get, path = "/admin/roles", tag = "administration",
    responses((status = 200, body = Vec<RoleInfo>), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn list_roles(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<Json<Vec<RoleInfo>>> {
    auth.require(Section::Administration, Access::View)?;
    Ok(Json(
        s.auth
            .groups()
            .into_iter()
            .map(|g| role_info(&s, g))
            .collect(),
    ))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RoleRequest {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    #[schema(value_type = std::collections::BTreeMap<String, Vec<crate::auth::Access>>, example = json!({"zones": ["view", "modify"]}))]
    permissions: Permissions,
}

/// Creates a role.
#[utoipa::path(post, path = "/admin/roles", tag = "administration", request_body = RoleRequest,
    responses((status = 201, body = RoleInfo), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn create_role(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(req): Body<RoleRequest>,
) -> ApiResult<(StatusCode, Json<RoleInfo>)> {
    auth.require(Section::Administration, Access::Modify)?;
    let g = s
        .auth
        .create_group(&req.name, &req.description, req.permissions)?;
    tracing::info!(by = %auth.0.username, role = %g.name, "role created");
    Ok((StatusCode::CREATED, Json(role_info(&s, g))))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RoleUpdate {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    /// Replaces the permissions.
    #[serde(default)]
    #[schema(value_type = Option<std::collections::BTreeMap<String, Vec<crate::auth::Access>>>)]
    permissions: Option<Permissions>,
}

/// Changes a role.
#[utoipa::path(patch, path = "/admin/roles/{name}", tag = "administration",
    params(("name" = String, Path)), request_body = RoleUpdate,
    responses((status = 200, body = RoleInfo), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn update_role(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
    Body(req): Body<RoleUpdate>,
) -> ApiResult<Json<RoleInfo>> {
    auth.require(Section::Administration, Access::Modify)?;
    let g = s.auth.update_group(
        &name,
        GroupChanges {
            name: req.name,
            description: req.description,
            permissions: req.permissions,
        },
    )?;
    tracing::info!(by = %auth.0.username, role = %g.name, "role changed");
    Ok(Json(role_info(&s, g)))
}

/// Deletes a role; its members leave it.
#[utoipa::path(delete, path = "/admin/roles/{name}", tag = "administration",
    params(("name" = String, Path)),
    responses((status = 204), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn delete_role(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
) -> ApiResult<StatusCode> {
    auth.require(Section::Administration, Access::Delete)?;
    s.auth.delete_group(&name)?;
    tracing::info!(by = %auth.0.username, role = %name, "role deleted");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, ToSchema)]
pub struct AdminSession {
    username: String,
    #[serde(flatten)]
    info: TokenInfo,
}

/// Every user's login sessions and API tokens.
#[utoipa::path(get, path = "/admin/sessions", tag = "administration",
    responses((status = 200, body = Vec<AdminSession>), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn list_sessions(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
) -> ApiResult<Json<Vec<AdminSession>>> {
    auth.require(Section::Administration, Access::View)?;
    let mut v: Vec<AdminSession> = s
        .auth
        .all_sessions()
        .into_iter()
        .map(|t| AdminSession {
            username: t.username.clone(),
            info: token_info(t, &auth.0.session_id),
        })
        .collect();
    v.sort_by(|a, b| a.username.cmp(&b.username));
    Ok(Json(v))
}

/// Ends any session or deletes any API token.
#[utoipa::path(delete, path = "/admin/sessions/{id}", tag = "administration",
    params(("id" = String, Path)),
    responses((status = 204), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn delete_session(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    auth.require(Section::Administration, Access::Delete)?;
    s.auth.delete_any_session(&id)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UserTokenRequest {
    name: String,
    /// Days until it expires; none: never.
    #[serde(default)]
    expires_in_days: Option<u32>,
}

#[derive(Serialize, ToSchema)]
pub struct UserToken {
    /// Shown only now.
    token: String,
    id: String,
    name: String,
}

/// Creates an API token for another user (a service account for scripts), with that user's
/// permissions.
#[utoipa::path(post, path = "/admin/users/{username}/tokens", tag = "admin",
    params(("username" = String, Path)), request_body = UserTokenRequest,
    responses((status = 201, body = UserToken), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn create_user_token(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    crate::auth::ClientAddr(ip): crate::auth::ClientAddr,
    Path(username): Path<String>,
    Body(req): Body<UserTokenRequest>,
) -> ApiResult<(StatusCode, Json<UserToken>)> {
    auth.require(Section::Administration, Access::Modify)?;
    let user = find(&s, &username)?;
    let name = req.name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::bad_request(
            "a token name has 1 to 100 characters",
        ));
    }
    let expires = match req.expires_in_days {
        Some(0) => return Err(ApiError::bad_request("expires_in_days must be at least 1")),
        Some(d) => Some(
            jiff::Timestamp::now()
                .checked_add(jiff::SignedDuration::from_hours(
                    i64::from(d.min(36_500)) * 24,
                ))
                .map_err(|e| ApiError::bad_request(e.to_string()))?,
        ),
        None => None,
    };
    let (token, session) = s.auth.create_session(
        crate::auth::store::SessionKind::Api,
        &user.username,
        Some(name.to_string()),
        expires,
        ip,
        None,
    )?;
    tracing::info!(by = %auth.0.username, username = %user.username, token = %name, "API token created for a user");
    Ok((
        StatusCode::CREATED,
        Json(UserToken {
            token,
            id: session.id,
            name: name.to_string(),
        }),
    ))
}
