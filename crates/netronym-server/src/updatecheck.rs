//! The update check: once a day, asks GitHub for Netronym's latest release and notes whether
//! it is newer than this build. Nothing is downloaded or installed; the dashboard shows a
//! message with a link to the release.

use std::sync::Mutex;
use std::time::Duration;

use netronym_client::http::{Download, HttpSettings, Validators};
use serde::{Deserialize, Serialize};

/// GitHub's API for the latest published release (drafts and pre-releases are left out).
pub const DEFAULT_URL: &str = "https://api.github.com/repos/Netronym/Netronym/releases/latest";

const INTERVAL: Duration = Duration::from_secs(24 * 3600);
const FIRST_DELAY: Duration = Duration::from_secs(120);
const RETRY: Duration = Duration::from_secs(3600);
const MAX_BODY: usize = 1 << 20;

/// `[update_check]` in `netronym.toml`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UpdateCheckConfig {
    /// Check once a day.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// A GitHub "latest release" API URL, or a server answering the same JSON.
    #[serde(default = "default_url")]
    pub url: String,
}

fn yes() -> bool {
    true
}

fn default_url() -> String {
    DEFAULT_URL.into()
}

impl Default for UpdateCheckConfig {
    fn default() -> Self {
        UpdateCheckConfig {
            enabled: true,
            url: default_url(),
        }
    }
}

impl UpdateCheckConfig {
    pub fn validate(&self) -> Result<(), String> {
        match url::Url::parse(&self.url) {
            Ok(u) if matches!(u.scheme(), "https" | "http") => Ok(()),
            _ => Err(format!(
                "update_check.url: {:?} is not an http(s) URL",
                self.url
            )),
        }
    }
}

/// What the last check found.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct UpdateStatus {
    /// The latest release's version, without a leading `v`.
    pub latest: Option<String>,
    /// Its release page.
    pub url: Option<String>,
    /// When it was published (RFC 3339, as GitHub gives it).
    pub published: Option<String>,
    /// Whether it is newer than this build.
    pub update_available: bool,
    /// Unix time of the last check, successful or not.
    pub checked_at: Option<u64>,
    /// Why the last check failed.
    pub error: Option<String>,
}

static STATUS: Mutex<Option<UpdateStatus>> = Mutex::new(None);

/// The last check's result (default before the first).
pub fn status() -> UpdateStatus {
    STATUS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or_default()
}

fn set_status(s: UpdateStatus) {
    *STATUS.lock().unwrap_or_else(|e| e.into_inner()) = Some(s);
}

/// The release fields the check needs.
#[derive(Debug, PartialEq, Eq)]
pub struct Release {
    pub version: String,
    pub url: Option<String>,
    pub published: Option<String>,
}

/// Reads a GitHub release object.
pub fn parse_release(body: &[u8]) -> Result<Release, String> {
    #[derive(Deserialize)]
    struct Raw {
        tag_name: String,
        #[serde(default)]
        html_url: Option<String>,
        #[serde(default)]
        published_at: Option<String>,
        #[serde(default)]
        draft: bool,
        #[serde(default)]
        prerelease: bool,
    }
    let r: Raw = serde_json::from_slice(body).map_err(|e| format!("not a release: {e}"))?;
    if r.draft || r.prerelease {
        return Err("the latest release is a draft or pre-release".into());
    }
    let version = r.tag_name.trim().trim_start_matches(['v', 'V']).to_string();
    parse_version(&version)
        .ok_or_else(|| format!("release tag {:?} is not a version", r.tag_name))?;
    Ok(Release {
        version,
        url: r.html_url,
        published: r.published_at,
    })
}

/// `MAJOR.MINOR.PATCH` and whether a pre-release part (`-dev.abc`, `-rc.1`) follows.
fn parse_version(v: &str) -> Option<([u64; 3], bool)> {
    let v = v.trim().trim_start_matches(['v', 'V']);
    let (core, pre) = match v.split_once(['-', '+']) {
        Some((c, rest)) => (c, !rest.is_empty() && v.as_bytes()[c.len()] == b'-'),
        None => (v, false),
    };
    let mut parts = core.split('.').map(|p| p.parse::<u64>().ok());
    let out = [parts.next()??, parts.next()??, parts.next()??];
    parts.next().is_none().then_some((out, pre))
}

/// Whether `latest` is a newer release than `current`. A pre-release (such as a development
/// build `0.2.0-dev.abc1234`) is older than the release with the same number.
pub fn is_newer(current: &str, latest: &str) -> bool {
    match (parse_version(current), parse_version(latest)) {
        (Some((c, c_pre)), Some((l, l_pre))) => l > c || (l == c && c_pre && !l_pre),
        _ => false,
    }
}

/// Checks `url` once and records the result.
pub async fn check_once(url: &str, http: &HttpSettings) -> UpdateStatus {
    let mut s = UpdateStatus {
        checked_at: Some(netronym_zone::record::now_secs()),
        ..status()
    };
    let current = env!("CARGO_PKG_VERSION");
    match netronym_client::http::download(url, &Validators::default(), http).await {
        Ok(Download::Body { body, .. }) => match parse_release(&body) {
            Ok(r) => {
                s.update_available = is_newer(current, &r.version);
                if s.update_available && s.latest.as_deref() != Some(&r.version) {
                    tracing::info!(current, latest = %r.version, "a newer Netronym release is available");
                }
                s.latest = Some(r.version);
                s.url = r.url;
                s.published = r.published;
                s.error = None;
            }
            Err(e) => s.error = Some(e),
        },
        Ok(Download::NotModified) => s.error = None,
        Err(e) => s.error = Some(e.to_string()),
    }
    if let Some(e) = &s.error {
        tracing::debug!(error = %e, "update check failed");
    }
    set_status(s.clone());
    s
}

/// Checks two minutes after start and then daily (hourly after a failure), while
/// `config()` says the check is on; `http` gives the download settings (proxy, resolver).
pub fn spawn(
    config: impl Fn() -> UpdateCheckConfig + Send + 'static,
    http: impl Fn() -> HttpSettings + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tokio::time::sleep(FIRST_DELAY).await;
        loop {
            let c = config();
            let wait = if c.enabled {
                if check_once(&c.url, &http()).await.error.is_some() {
                    RETRY
                } else {
                    INTERVAL
                }
            } else {
                RETRY
            };
            tokio::time::sleep(wait).await;
        }
    })
}

/// The download settings for a check: small bodies, a short timeout.
pub fn http_settings(base: HttpSettings) -> HttpSettings {
    HttpSettings {
        timeout: Duration::from_secs(30),
        max_size: MAX_BODY,
        ..base
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn versions_compare() {
        assert!(is_newer("0.1.0", "0.1.1"));
        assert!(is_newer("0.1.9", "0.2.0"));
        assert!(is_newer("0.9.9", "1.0.0"));
        assert!(is_newer("0.2.0-dev.abc1234", "0.2.0"));
        assert!(is_newer("0.2.0-dev.abc1234", "v0.2.1"));
        assert!(!is_newer("0.2.0", "0.2.0"));
        assert!(!is_newer("0.2.0", "0.2.0-rc.1"));
        assert!(!is_newer("0.3.0-dev.1", "0.2.9"));
        assert!(!is_newer("0.2.0", "0.1.10"));
        assert!(!is_newer("0.2.0", "garbage"));
        assert!(!is_newer("0.2.0", "1.2"));
        assert!(!is_newer("0.2.0+build", "0.2.0"));
    }

    #[test]
    fn releases_parse() {
        let r = parse_release(
            br#"{"tag_name":"v0.3.1","html_url":"https://github.com/Netronym/Netronym/releases/tag/v0.3.1",
                "published_at":"2027-01-05T10:00:00Z","draft":false,"prerelease":false,"assets":[]}"#,
        )
        .unwrap();
        assert_eq!(r.version, "0.3.1");
        assert_eq!(r.published.as_deref(), Some("2027-01-05T10:00:00Z"));
        assert!(parse_release(br#"{"tag_name":"v1.0.0","prerelease":true}"#).is_err());
        assert!(parse_release(br#"{"tag_name":"nightly"}"#).is_err());
        assert!(parse_release(b"<html>").is_err());
    }

    #[test]
    fn config_checks_the_url() {
        assert!(UpdateCheckConfig::default().validate().is_ok());
        let bad = UpdateCheckConfig {
            url: "ftp://x".into(),
            ..Default::default()
        };
        assert!(bad.validate().is_err());
    }
}
