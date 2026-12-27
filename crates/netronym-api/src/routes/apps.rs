//! DNS apps: the compiled-in catalog, installation and each app's `dnsApp.config` (derived
//! from Technitium's `WebServiceAppsApi.cs`). Apps are part of the binary, so installing means
//! turning one on.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use netronym_server::apps::{AppError, AppFile, AppInfo};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::auth::{Access, Auth, Section};
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::{ApiState, Body};

pub fn router() -> OpenApiRouter<Arc<ApiState>> {
    let uploads = OpenApiRouter::new()
        .routes(routes!(put_file, delete_file))
        .layer(axum::extract::DefaultBodyLimit::max(256 << 20));
    OpenApiRouter::new()
        .routes(routes!(list_apps))
        .routes(routes!(get_app, install_app, uninstall_app))
        .routes(routes!(get_config, set_config))
        .routes(routes!(list_files))
        .merge(uploads)
}

impl From<AppError> for ApiError {
    fn from(e: AppError) -> Self {
        match e {
            AppError::NotInstalled(_) | AppError::NotAvailable(_) | AppError::NotFound(_) => {
                ApiError::not_found(e.to_string())
            }
            AppError::Invalid(m) => ApiError::bad_request(m),
            AppError::Io(m) => ApiError::internal(m),
        }
    }
}

/// Every app of this build, and installed folders this build has no app for.
#[utoipa::path(get, path = "/apps", tag = "apps",
    responses((status = 200, body = Vec<AppInfo>), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn list_apps(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<Json<Vec<AppInfo>>> {
    auth.require(Section::Apps, Access::View)?;
    Ok(Json(s.server()?.apps.list().await))
}

/// One app.
#[utoipa::path(get, path = "/apps/{name}", tag = "apps", params(("name" = String, Path)),
    responses((status = 200, body = AppInfo), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn get_app(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
) -> ApiResult<Json<AppInfo>> {
    auth.require(Section::Apps, Access::View)?;
    Ok(Json(s.server()?.apps.get(&name).await?))
}

/// Installs an app with its default configuration (an existing `dnsApp.config` is kept).
#[utoipa::path(put, path = "/apps/{name}", tag = "apps", params(("name" = String, Path)),
    responses((status = 200, body = AppInfo), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn install_app(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
) -> ApiResult<Json<AppInfo>> {
    auth.require(Section::Apps, Access::Modify)?;
    let info = s.server()?.apps.install(&name).await?;
    tracing::info!(user = %auth.0.username, app = %info.name, "app installed");
    Ok(Json(info))
}

/// Uninstalls an app and deletes its folder and configuration.
#[utoipa::path(delete, path = "/apps/{name}", tag = "apps", params(("name" = String, Path)),
    responses((status = 204), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn uninstall_app(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
) -> ApiResult<StatusCode> {
    auth.require(Section::Apps, Access::Delete)?;
    s.server()?.apps.uninstall(&name).await?;
    tracing::info!(user = %auth.0.username, app = %name, "app uninstalled");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, Deserialize, ToSchema)]
pub struct AppConfig {
    /// The `dnsApp.config` text (usually JSON, in the app's own format); `null` when the
    /// app has none.
    config: Option<String>,
}

/// The app's configuration.
#[utoipa::path(get, path = "/apps/{name}/config", tag = "apps", params(("name" = String, Path)),
    responses((status = 200, body = AppConfig), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn get_config(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
) -> ApiResult<Json<AppConfig>> {
    auth.require(Section::Apps, Access::View)?;
    Ok(Json(AppConfig {
        config: s.server()?.apps.config(&name).await?,
    }))
}

/// Replaces the app's configuration. The app is restarted with it first; if it does not
/// start, nothing changes (400 with the app's error).
#[utoipa::path(put, path = "/apps/{name}/config", tag = "apps", params(("name" = String, Path)),
    request_body = AppConfig,
    responses((status = 200, body = AppInfo), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn set_config(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
    Body(req): Body<AppConfig>,
) -> ApiResult<Json<AppInfo>> {
    auth.require(Section::Apps, Access::Modify)?;
    let info = s
        .server()?
        .apps
        .set_config(&name, req.config.as_deref().unwrap_or(""))
        .await?;
    tracing::info!(user = %auth.0.username, app = %info.name, "app configuration changed");
    Ok(Json(info))
}

/// The files in the app's folder (besides its configuration).
#[utoipa::path(get, path = "/apps/{name}/files", tag = "apps", params(("name" = String, Path)),
    responses((status = 200, body = Vec<AppFile>), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn list_files(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
) -> ApiResult<Json<Vec<AppFile>>> {
    auth.require(Section::Apps, Access::View)?;
    Ok(Json(s.server()?.apps.files(&name).await?))
}

/// Stores a file in the app's folder (the body is the file), such as a MaxMind database for the
/// Geo apps, and restarts the app. Up to 256 MiB.
#[utoipa::path(put, path = "/apps/{name}/files/{file}", tag = "apps",
    params(("name" = String, Path), ("file" = String, Path, description = "Letters, digits, '.', '_', '-'")),
    request_body(content = Vec<u8>, content_type = "application/octet-stream"),
    responses((status = 200, body = AppInfo), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn put_file(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path((name, file)): Path<(String, String)>,
    body: axum::body::Bytes,
) -> ApiResult<Json<AppInfo>> {
    auth.require(Section::Apps, Access::Modify)?;
    let info = s.server()?.apps.put_file(&name, &file, &body).await?;
    tracing::info!(user = %auth.0.username, app = %info.name, file, "app file uploaded");
    Ok(Json(info))
}

/// Deletes a file from the app's folder and restarts the app.
#[utoipa::path(delete, path = "/apps/{name}/files/{file}", tag = "apps",
    params(("name" = String, Path), ("file" = String, Path)),
    responses((status = 200, body = AppInfo), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn delete_file(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path((name, file)): Path<(String, String)>,
) -> ApiResult<Json<AppInfo>> {
    auth.require(Section::Apps, Access::Delete)?;
    Ok(Json(s.server()?.apps.delete_file(&name, &file).await?))
}
