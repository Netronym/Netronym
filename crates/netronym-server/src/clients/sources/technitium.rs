//! Technitium DNS Server's DHCP leases: `GET /api/dhcp/leases/list?token=...` (a token with
//! the DHCP Server view permission), as `ListDhcpLeases` in `DnsServerCore/WebServiceDhcpApi.cs`
//! writes them.

use serde_json::Value;

use super::{Entry, Http, entry, path_only};

pub(super) async fn read(http: &Http, token: &str) -> Result<Vec<Entry>, String> {
    let token: String = url::form_urlencoded::byte_serialize(token.as_bytes()).collect();
    let path = format!("/api/dhcp/leases/list?token={token}");
    let r = http.send("GET", &path, None, &[]).await?;
    let v: Value = serde_json::from_slice(&r.body).map_err(|_| {
        format!(
            "{}: HTTP {}, not a Technitium API answer",
            path_only(&path),
            r.status
        )
    })?;
    leases(&v)
}

/// The leases of an answer, or the error it reports.
pub(super) fn leases(v: &Value) -> Result<Vec<Entry>, String> {
    match v.get("status").and_then(Value::as_str) {
        Some("ok") => {}
        Some("invalid-token") => return Err("the API token is not valid".into()),
        Some(_) => {
            let msg = v
                .get("errorMessage")
                .and_then(Value::as_str)
                .unwrap_or("error");
            return Err(format!("Technitium: {msg}"));
        }
        None => return Err("not a Technitium API answer".into()),
    }
    let rows = v
        .pointer("/response/leases")
        .and_then(Value::as_array)
        .ok_or("the answer has no leases")?;
    Ok(rows
        .iter()
        .filter_map(|l| {
            let s = |k: &str| l.get(k).and_then(Value::as_str);
            entry(s("address")?, s("hardwareAddress"), s("hostName"))
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leases_and_errors() {
        let v: Value = serde_json::from_str(
            r#"{"response":{"leases":[
                {"scope":"Default","type":"Reserved","hardwareAddress":"00-11-22-33-44-55","clientIdentifier":"1-001122334455","address":"192.168.1.5","hostName":"nas.home","leaseObtained":"12/29/2026 09:00:00","leaseExpires":"12/30/2026 09:00:00"},
                {"scope":"Default","type":"Dynamic","hardwareAddress":"AA-BB-CC-DD-EE-01","clientIdentifier":"1-aabbccddee01","address":"192.168.1.100","hostName":null,"leaseObtained":"12/29/2026 09:00:00","leaseExpires":"12/29/2026 10:00:00"}
            ]},"status":"ok"}"#,
        )
        .unwrap();
        let l = leases(&v).unwrap();
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].ip.to_string(), "192.168.1.5");
        assert_eq!(l[0].mac.unwrap().to_string(), "00:11:22:33:44:55");
        assert_eq!(l[0].name.as_deref(), Some("nas.home"));
        assert_eq!(l[1].name, None);
        assert_eq!(l[1].mac.unwrap().to_string(), "aa:bb:cc:dd:ee:01");
        let bad: Value = serde_json::from_str(r#"{"status":"invalid-token"}"#).unwrap();
        assert!(leases(&bad).unwrap_err().contains("not valid"));
        let bad: Value =
            serde_json::from_str(r#"{"status":"error","errorMessage":"Access was denied."}"#)
                .unwrap();
        assert!(leases(&bad).unwrap_err().contains("Access was denied"));
    }
}
