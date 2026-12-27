//! The web UI, embedded in the binary (`web/dist`, built with `scripts/web.sh build`).
//!
//! Files are served with their type and an ETag; hashed assets (`/assets/...`) are cached for a
//! year, `index.html` is revalidated. Paths that are not files get `index.html`, so the UI's own
//! routes (`/filtering/rules`) work on reload.

use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};

#[derive(rust_embed::Embed)]
#[folder = "$NETRONYM_WEB_DIR"]
struct Assets;

/// The content security policy of the UI: everything from this origin, inline styles (the
/// component library sets them), images from data: URLs (icons).
const CSP: &str = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
                   object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'";

pub async fn serve(
    axum::extract::State(state): axum::extract::State<std::sync::Arc<crate::ApiState>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let path = uri.path().trim_start_matches('/');
    let (file, name) = match Assets::get(path).filter(|_| !path.is_empty()) {
        Some(f) => (f, path),
        None => {
            // A missing asset is a 404; anything else is a UI route.
            if path.starts_with("assets/") {
                return StatusCode::NOT_FOUND.into_response();
            }
            match Assets::get("index.html") {
                Some(f) => (f, "index.html"),
                None => return StatusCode::NOT_FOUND.into_response(),
            }
        }
    };
    let etag = format!(
        "\"{}\"",
        data_encoding::HEXLOWER.encode(&file.metadata.sha256_hash()[..16])
    );
    let cache = if name.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    let mut h = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(file.metadata.mimetype()) {
        h.insert(header::CONTENT_TYPE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&etag) {
        h.insert(header::ETAG, v);
    }
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    if headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|t| t.trim() == etag))
    {
        return (StatusCode::NOT_MODIFIED, h).into_response();
    }
    if name == "index.html" {
        // The UI's assets and API calls are relative to this, so it works under a base path.
        let text = String::from_utf8_lossy(&file.data).replacen(
            "<head>",
            &format!("<head><base href=\"{}/\">", state.policy.base_path),
            1,
        );
        return (h, text).into_response();
    }
    (h, file.data.into_owned()).into_response()
}
