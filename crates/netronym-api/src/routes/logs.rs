//! The server's log files (`[log] dir`): list, read the end of one, download, delete.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path as UrlPath, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::ApiState;
use crate::auth::{Access, Auth, Section};
use crate::error::{ApiError, ApiResult, ErrorBody};

pub fn router() -> OpenApiRouter<Arc<ApiState>> {
    OpenApiRouter::new()
        .routes(routes!(list_logs, delete_all_logs))
        .routes(routes!(read_log, delete_log))
}

/// One log file.
#[derive(Serialize, ToSchema)]
pub struct LogFile {
    name: String,
    size: u64,
    /// RFC 3339.
    modified: Option<String>,
}

/// The log files.
#[derive(Serialize, ToSchema)]
pub struct LogFiles {
    /// Where they are; none when `[log] dir` is not set (the log goes to standard error only).
    dir: Option<String>,
    /// Newest first.
    files: Vec<LogFile>,
}

fn dir(s: &ApiState) -> ApiResult<Option<PathBuf>> {
    Ok(s.server()?.log_dir.clone())
}

fn file_in(dir: &Path, name: &str) -> ApiResult<PathBuf> {
    let ok = name.starts_with("netronym.")
        && name.ends_with(".log")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_');
    if !ok {
        return Err(ApiError::bad_request(format!(
            "{name:?} is not a log file name"
        )));
    }
    let p = dir.join(name);
    if !p.is_file() {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("no log file {name}"),
        ));
    }
    Ok(p)
}

/// The server's log files.
#[utoipa::path(get, path = "/logs", tag = "stats",
    responses((status = 200, body = LogFiles), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn list_logs(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<Json<LogFiles>> {
    auth.require(Section::Logs, Access::View)?;
    let Some(dir) = dir(&s)? else {
        return Ok(Json(LogFiles {
            dir: None,
            files: Vec::new(),
        }));
    };
    let mut files = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if !(name.starts_with("netronym.") && name.ends_with(".log")) {
                continue;
            }
            let meta = e.metadata().ok();
            files.push(LogFile {
                name,
                size: meta.as_ref().map_or(0, |m| m.len()),
                modified: meta
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| jiff::Timestamp::try_from(t).ok())
                    .map(|t| t.to_string()),
            });
        }
    }
    files.sort_by(|a, b| b.name.cmp(&a.name));
    Ok(Json(LogFiles {
        dir: Some(dir.display().to_string()),
        files,
    }))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ReadQuery {
    /// The last this many lines (default 1000, at most 100000).
    #[serde(default)]
    lines: Option<usize>,
    /// The whole file as a download.
    #[serde(default)]
    download: bool,
}

/// A log file: its last lines as text, or the whole file with `download=true`.
#[utoipa::path(get, path = "/logs/{name}", tag = "stats", params(("name" = String, Path), ReadQuery),
    responses((status = 200, content_type = "text/plain", body = String),
        (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn read_log(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    UrlPath(name): UrlPath<String>,
    Query(q): Query<ReadQuery>,
) -> ApiResult<Response> {
    auth.require(Section::Logs, Access::View)?;
    let dir = dir(&s)?.ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "the log is not written to files",
        )
    })?;
    let path = file_in(&dir, &name)?;
    let text = tokio::fs::read(&path)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    if q.download {
        return Ok((
            [
                (
                    header::CONTENT_TYPE,
                    "text/plain; charset=utf-8".to_string(),
                ),
                (
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{name}\""),
                ),
            ],
            text,
        )
            .into_response());
    }
    let lines = q.lines.unwrap_or(1000).clamp(1, 100_000);
    let text = String::from_utf8_lossy(&text);
    let mut tail: Vec<&str> = text.lines().rev().take(lines).collect();
    tail.reverse();
    Ok((
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        tail.join("\n"),
    )
        .into_response())
}

/// Deletes a log file.
#[utoipa::path(delete, path = "/logs/{name}", tag = "stats", params(("name" = String, Path)),
    responses((status = 204), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn delete_log(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    UrlPath(name): UrlPath<String>,
) -> ApiResult<StatusCode> {
    auth.require(Section::Logs, Access::Delete)?;
    let dir = dir(&s)?.ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "the log is not written to files",
        )
    })?;
    let path = file_in(&dir, &name)?;
    std::fs::remove_file(&path).map_err(|e| ApiError::internal(e.to_string()))?;
    tracing::info!(user = %auth.0.username, file = %name, "log file deleted");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(serde::Serialize, utoipa::ToSchema)]
pub struct DeletedLogs {
    /// Files deleted; today's file is emptied instead, as the server is writing it.
    deleted: usize,
}

/// Deletes every log file except today's, which is emptied.
#[utoipa::path(delete, path = "/logs", tag = "stats",
    responses((status = 200, body = DeletedLogs), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn delete_all_logs(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
) -> ApiResult<axum::Json<DeletedLogs>> {
    auth.require(Section::Logs, Access::Delete)?;
    let dir = dir(&s)?.ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "the log is not written to files",
        )
    })?;
    let today = format!("netronym.{}.log", jiff::Zoned::now().strftime("%Y-%m-%d"));
    let mut deleted = 0;
    for entry in std::fs::read_dir(&dir)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .flatten()
    {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !(name.starts_with("netronym.") && name.ends_with(".log")) {
            continue;
        }
        let path = entry.path();
        if name == today {
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&path);
        } else if std::fs::remove_file(&path).is_ok() {
            deleted += 1;
        }
    }
    tracing::info!(user = %auth.0.username, deleted, "log files deleted");
    Ok(axum::Json(DeletedLogs { deleted }))
}
