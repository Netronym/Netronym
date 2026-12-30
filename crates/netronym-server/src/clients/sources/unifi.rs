//! UniFi clients: UniFi OS consoles (UDM, UCG, Cloud Key; the Network API under
//! `/proxy/network`) and the classic Network application (`https://controller:8443`).
//!
//! Signed in with an API key (`X-API-KEY`, Network 9+: Settings → Control Plane → Integrations)
//! or a local user (`/api/auth/login` on a console, `/api/login` on the classic application: a
//! session cookie, plus a CSRF token on consoles). Reads the connected clients
//! (`api/s/{site}/stat/sta`), then the known clients that are offline now (the client history
//! of Network 7+, and the configured clients `api/s/{site}/rest/user`) for names of addresses
//! no connected client holds. A client is named by its UniFi alias, else its host name.
//!
//! Adapted from TelltaleDNS `crates/telltale/src/routers.rs` (`unifi_client`) (Apache-2.0 OR MIT; used here under the MIT license, see NOTICE): the fields it
//! reads.

use serde_json::Value;

use super::{Entry, Http, SourceConfig, entry, json};

/// Offline clients seen longer ago than this are not used.
const OFFLINE_DAYS: u64 = 30;

/// How requests are authenticated once signed in, and the API's path prefix.
struct Session {
    prefix: &'static str,
    headers: Vec<(&'static str, String)>,
    /// The logout path, after a sign-in with a username.
    logout: Option<&'static str>,
}

fn segment(s: &str) -> String {
    s.bytes().fold(String::new(), |mut out, b| {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
        out
    })
}

/// The `name=value` pairs of every `Set-Cookie`.
fn cookies(r: &netronym_client::http::Response) -> String {
    r.headers_named("set-cookie")
        .filter_map(|c| c.split(';').next())
        .map(str::trim)
        .collect::<Vec<_>>()
        .join("; ")
}

async fn sign_in(http: &Http, c: &SourceConfig, site: &str) -> Result<Session, String> {
    if let Some(key) = &c.api_key {
        // Consoles serve the API under /proxy/network; a Network application doesn't.
        let headers = vec![("x-api-key", key.clone())];
        for prefix in ["/proxy/network", ""] {
            let r = http
                .send(
                    "GET",
                    &format!("{prefix}/api/s/{site}/stat/sta"),
                    None,
                    &[
                        ("x-api-key", key.clone()),
                        ("accept", "application/json".into()),
                    ],
                )
                .await?;
            if r.status != 404 {
                return Ok(Session {
                    prefix,
                    headers,
                    logout: None,
                });
            }
        }
        return Err("api/s/{site}/stat/sta: HTTP 404 (check the URL and the site)".into());
    }
    let user = c.username.as_deref().unwrap_or_default();
    let password = c.password.as_deref().unwrap_or_default();
    let body = serde_json::json!({"username": user, "password": password, "remember": false})
        .to_string()
        .into_bytes();
    for (login, prefix, logout) in [
        ("/api/auth/login", "/proxy/network", "/api/auth/logout"),
        ("/api/login", "", "/api/logout"),
    ] {
        let r = http
            .send(
                "POST",
                login,
                Some(("application/json", body.clone())),
                &[("accept", "application/json".into())],
            )
            .await?;
        if r.status == 404 {
            continue;
        }
        if !(200..300).contains(&r.status) {
            return Err(format!(
                "{login}: HTTP {} (check the username and password)",
                r.status
            ));
        }
        let mut headers = vec![("cookie", cookies(&r))];
        if let Some(t) = r
            .header("x-updated-csrf-token")
            .or_else(|| r.header("x-csrf-token"))
        {
            headers.push(("x-csrf-token", t.to_string()));
        }
        return Ok(Session {
            prefix,
            headers,
            logout: Some(logout),
        });
    }
    Err("neither a UniFi OS console nor a UniFi Network application answered the sign-in".into())
}

pub(super) async fn read(http: &Http, c: &SourceConfig) -> Result<Vec<Entry>, String> {
    let site = segment(c.site.as_deref().unwrap_or("default"));
    let s = sign_in(http, c, &site).await?;
    let result = clients(http, &s, &site).await;
    if let Some(logout) = s.logout {
        let _ = http.send("POST", logout, None, &s.headers).await;
    }
    result
}

async fn clients(http: &Http, s: &Session, site: &str) -> Result<Vec<Entry>, String> {
    let get = |path: String| async move {
        let path = format!("{}{path}", s.prefix);
        let mut h = s.headers.clone();
        h.push(("accept", "application/json".into()));
        let r = http.send("GET", &path, None, &h).await?;
        json(&path, &r)
    };
    let active = connected(&get(format!("/api/s/{site}/stat/sta")).await?);
    let since = super::super::unix_ms() / 1000 - OFFLINE_DAYS * 86400;
    let mut known = Vec::new();
    for path in [
        format!(
            "/v2/api/site/{site}/clients/history?onlyNonBlocked=true&includeUnifiDevices=false&withinHours={}",
            OFFLINE_DAYS * 24
        ),
        format!("/api/s/{site}/rest/user"),
    ] {
        match get(path).await {
            Ok(v) => known.extend(offline(&v, since)),
            Err(e) => tracing::debug!(error = %e, "UniFi known clients not read"),
        }
    }
    Ok(merge(active, known))
}

/// The client objects of an answer: `data` in the classic API, a bare array in v2.
fn rows(v: &Value) -> &[Value] {
    v.get("data")
        .and_then(Value::as_array)
        .or_else(|| v.as_array())
        .map_or(&[], Vec::as_slice)
}

/// One client: its address (current, else last, else its fixed one while that is on), MAC and
/// name (alias, else host name).
fn client(c: &Value) -> Option<Entry> {
    let s = |k: &str| c.get(k).and_then(Value::as_str);
    let fixed = c
        .get("use_fixedip")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let ip = ["ip", "last_ip", "fixed_ip"]
        .into_iter()
        .filter(|k| *k != "fixed_ip" || fixed)
        .filter_map(s)
        .find(|a| a.parse::<std::net::IpAddr>().is_ok())?;
    let name = ["name", "hostname"]
        .into_iter()
        .filter_map(s)
        .find(|n| !n.trim().is_empty());
    entry(ip, s("mac"), name)
}

/// The connected clients of a `stat/sta` answer. A client without a current address
/// (`ip`) is only named at the last or fixed one, which is where it was, not necessarily where
/// it is, so its MAC address isn't tied to that address.
pub(super) fn connected(v: &Value) -> Vec<Entry> {
    rows(v)
        .iter()
        .filter_map(|c| {
            let e = client(c)?;
            let current = c
                .get("ip")
                .and_then(Value::as_str)
                .and_then(|a| a.parse::<std::net::IpAddr>().ok())
                .map(netronym_proto::net::canonical_ip)
                == Some(e.ip);
            if current {
                Some(e)
            } else {
                Some(Entry { mac: None, ..e }).filter(|e| e.name.is_some())
            }
        })
        .collect()
}

/// Known clients with a name, seen since `since` (Unix seconds; one without a date stays).
pub(super) fn offline(v: &Value, since: u64) -> Vec<Entry> {
    rows(v)
        .iter()
        .filter(|c| {
            c.get("last_seen")
                .and_then(Value::as_u64)
                .is_none_or(|t| t >= since)
        })
        .filter_map(client)
        .filter(|e| e.name.is_some())
        .collect()
}

/// The connected clients, then offline ones for addresses no connected client holds; a
/// connected client without a name takes the one its MAC address has offline.
pub(super) fn merge(mut active: Vec<Entry>, known: Vec<Entry>) -> Vec<Entry> {
    for k in known {
        if let Some(a) = active
            .iter_mut()
            .find(|a| a.mac.is_some() && a.mac == k.mac)
        {
            if a.name.is_none() {
                a.name = k.name;
            }
            continue;
        }
        if active.iter().all(|a| a.ip != k.ip) {
            active.push(Entry { mac: None, ..k });
        }
    }
    active
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mac_is_only_tied_to_a_current_address() {
        let sta: Value = serde_json::from_str(
            r#"{"data":[
                {"mac":"aa:bb:cc:00:00:01","ip":"192.168.1.20","name":"current"},
                {"mac":"aa:bb:cc:00:00:02","last_ip":"192.168.1.21","name":"last-address"},
                {"mac":"aa:bb:cc:00:00:03","ip":"","last_ip":"192.168.1.22","name":"empty-ip"},
                {"mac":"aa:bb:cc:00:00:04","fixed_ip":"192.168.1.23","use_fixedip":true,"name":"fixed"},
                {"mac":"aa:bb:cc:00:00:05","last_ip":"192.168.1.24"}
            ]}"#,
        )
        .unwrap();
        let active = connected(&sta);
        let got: Vec<(String, Option<String>, Option<&str>)> = active
            .iter()
            .map(|e| {
                (
                    e.ip.to_string(),
                    e.mac.map(|m| m.to_string()),
                    e.name.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (
                    "192.168.1.20".into(),
                    Some("aa:bb:cc:00:00:01".into()),
                    Some("current")
                ),
                ("192.168.1.21".into(), None, Some("last-address")),
                ("192.168.1.22".into(), None, Some("empty-ip")),
                ("192.168.1.23".into(), None, Some("fixed")),
            ]
        );
    }

    #[test]
    fn clients_aliases_and_offline() {
        let sta: Value = serde_json::from_str(
            r#"{"meta":{"rc":"ok"},"data":[
                {"mac":"AA:BB:CC:00:00:01","ip":"192.168.1.20","hostname":"android-1234","name":"Ana's phone","is_wired":false},
                {"mac":"aa:bb:cc:00:00:02","ip":"192.168.1.21","hostname":"tv"},
                {"mac":"aa:bb:cc:00:00:03","last_ip":"192.168.1.22"},
                {"mac":"aa:bb:cc:00:00:04","fixed_ip":"192.168.1.23","use_fixedip":false}
            ]}"#,
        )
        .unwrap();
        let active = connected(&sta);
        assert_eq!(
            active.len(),
            2,
            "the nameless one at its last address is no use"
        );
        assert_eq!(active[0].name.as_deref(), Some("Ana's phone"));
        assert_eq!(active[0].mac.unwrap().to_string(), "aa:bb:cc:00:00:01");
        assert_eq!(active[1].name.as_deref(), Some("tv"));
        let history: Value = serde_json::from_str(
            r#"[
                {"mac":"aa:bb:cc:00:00:03","last_ip":"192.168.1.22","display_name":"x","name":"Printer","last_seen":1800000000},
                {"mac":"aa:bb:cc:00:00:09","last_ip":"192.168.1.40","hostname":"old-laptop","last_seen":1800000000},
                {"mac":"aa:bb:cc:00:00:0a","last_ip":"192.168.1.21","hostname":"took-tv-address","last_seen":1800000000},
                {"mac":"aa:bb:cc:00:00:0b","last_ip":"192.168.1.41","hostname":"ancient","last_seen":1000},
                {"mac":"aa:bb:cc:00:00:0c","last_ip":"192.168.1.42"}
            ]"#,
        )
        .unwrap();
        let known = offline(&history, 1_700_000_000);
        assert_eq!(known.len(), 3);
        let all = merge(active, known);
        let names: Vec<(String, Option<&str>)> = all
            .iter()
            .map(|e| (e.ip.to_string(), e.name.as_deref()))
            .collect();
        assert_eq!(
            names,
            [
                ("192.168.1.20".into(), Some("Ana's phone")),
                ("192.168.1.21".into(), Some("tv")),
                ("192.168.1.22".into(), Some("Printer")),
                ("192.168.1.40".into(), Some("old-laptop")),
            ]
        );
        // An offline client only names its last address.
        assert_eq!(all[3].mac, None);
        assert_eq!(segment("my site/1"), "my%20site%2F1");
    }
}
