//! MikroTik DHCP leases: RouterOS 7.1+ REST API, `GET /rest/ip/dhcp-server/lease`, HTTP Basic
//! with a read-only user (a group with the `read`, `api` and `rest-api` policies).
//!
//! A bound lease names the address it holds now (`active-address`); a static lease that isn't
//! bound names its address too. A lease is named by its comment (the first line), else the host
//! name the device sent; disabled leases, and dynamic ones that aren't bound, are skipped.
//!
//! Adapted from TelltaleDNS `crates/telltale/src/routers.rs` (`mikrotik_leases`) (Apache-2.0 OR
//! MIT; used here under the MIT license, see NOTICE): the REST endpoint and fields read, which
//! lease is current (`active-address`, `active-mac-address`), and how a lease is named.

use serde_json::Value;

use super::{Entry, Http, SourceConfig, basic, entry};

pub(super) async fn read(http: &Http, c: &SourceConfig) -> Result<Vec<Entry>, String> {
    let auth = basic(
        c.username.as_deref().unwrap_or_default(),
        c.password.as_deref().unwrap_or_default(),
    );
    let v = http
        .get_json("/rest/ip/dhcp-server/lease", &[("authorization", auth)])
        .await?;
    leases(&v)
}

/// The leases of an answer (a JSON array of objects whose values are all strings).
pub(super) fn leases(v: &Value) -> Result<Vec<Entry>, String> {
    let rows = v.as_array().ok_or("the answer is not a lease list")?;
    Ok(rows
        .iter()
        .filter_map(|l| {
            let s = |k: &str| {
                l.get(k)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
            };
            if s("disabled") == Some("true") {
                return None;
            }
            let bound = s("status") == Some("bound");
            if !bound && s("dynamic") == Some("true") {
                return None;
            }
            let (ip, mac) = if bound {
                (
                    s("active-address").or(s("address")),
                    s("active-mac-address").or(s("mac-address")),
                )
            } else {
                (s("address"), s("mac-address"))
            };
            let name = s("comment")
                .and_then(|c| c.lines().next())
                .filter(|c| !c.trim().is_empty())
                .or(s("host-name"));
            entry(ip?, mac, name)
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bound_static_and_skipped_leases() {
        let v: Value = serde_json::from_str(
            r#"[
                {".id":"*1","address":"192.168.88.10","active-address":"192.168.88.10","mac-address":"AA:BB:CC:00:00:01","active-mac-address":"AA:BB:CC:00:00:01","host-name":"phone","comment":"Ana's phone\nsecond line","status":"bound","dynamic":"true","disabled":"false","last-seen":"1m"},
                {".id":"*2","address":"192.168.88.11","mac-address":"AA:BB:CC:00:00:02","host-name":"printer","status":"waiting","dynamic":"false","disabled":"false","last-seen":"never"},
                {".id":"*3","address":"192.168.88.12","mac-address":"AA:BB:CC:00:00:03","host-name":"old","status":"waiting","dynamic":"true","disabled":"false"},
                {".id":"*4","address":"192.168.88.13","mac-address":"AA:BB:CC:00:00:04","host-name":"off","status":"waiting","dynamic":"false","disabled":"true"},
                {".id":"*5","address":"pool1","active-address":"192.168.88.100","active-mac-address":"AA:BB:CC:00:00:05","status":"bound","dynamic":"true","disabled":"false"}
            ]"#,
        )
        .unwrap();
        let l = leases(&v).unwrap();
        let got: Vec<(String, String, Option<&str>)> = l
            .iter()
            .map(|e| {
                (
                    e.ip.to_string(),
                    e.mac.unwrap().to_string(),
                    e.name.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (
                    "192.168.88.10".into(),
                    "aa:bb:cc:00:00:01".into(),
                    Some("Ana's phone")
                ),
                (
                    "192.168.88.11".into(),
                    "aa:bb:cc:00:00:02".into(),
                    Some("printer")
                ),
                ("192.168.88.100".into(), "aa:bb:cc:00:00:05".into(), None),
            ]
        );
        assert!(leases(&serde_json::json!({"error": 401})).is_err());
    }
}
