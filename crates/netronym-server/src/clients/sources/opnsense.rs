//! OPNsense DHCP leases over its API, with an API key and secret (HTTP Basic; System → Access
//! → Users → API keys, for a user with the privileges of the DHCP lease pages): Kea
//! (`/api/kea/leases4/search`), ISC (`/api/dhcpv4/leases/searchLease`) or Dnsmasq
//! (`/api/dnsmasq/leases/search`). With `dhcp = "auto"`, the first that has leases.
//!
//! Adapted from TelltaleDNS `crates/telltale/src/routers.rs` (`opnsense_leases`) (Apache-2.0 OR MIT; used here under the MIT license, see NOTICE): the field
//! names it reads.

use serde_json::Value;

use super::{Entry, Http, OpnsenseDhcp, SourceConfig, basic, entry, json};

fn path(d: OpnsenseDhcp) -> &'static str {
    match d {
        OpnsenseDhcp::Kea | OpnsenseDhcp::Auto => "/api/kea/leases4/search",
        OpnsenseDhcp::Isc => "/api/dhcpv4/leases/searchLease",
        OpnsenseDhcp::Dnsmasq => "/api/dnsmasq/leases/search",
    }
}

pub(super) async fn read(http: &Http, c: &SourceConfig) -> Result<Vec<Entry>, String> {
    let auth = basic(
        c.api_key.as_deref().unwrap_or_default(),
        c.api_secret.as_deref().unwrap_or_default(),
    );
    let headers = [("authorization", auth)];
    let which = c.dhcp.unwrap_or_default();
    if which != OpnsenseDhcp::Auto {
        return Ok(leases(&http.get_json(path(which), &headers).await?));
    }
    let mut errors = Vec::new();
    let mut empty = false;
    for d in [OpnsenseDhcp::Kea, OpnsenseDhcp::Isc, OpnsenseDhcp::Dnsmasq] {
        let p = path(d);
        let r = http.send("GET", p, None, &headers).await?;
        if matches!(r.status, 401 | 403) {
            return json(p, &r).map(|v| leases(&v));
        }
        match json(p, &r) {
            Ok(v) if v.get("rows").is_some() => {
                let l = leases(&v);
                if !l.is_empty() {
                    return Ok(l);
                }
                empty = true;
            }
            Ok(_) => errors.push(format!("{p}: not a lease list")),
            Err(e) => errors.push(e),
        }
    }
    if empty {
        Ok(Vec::new())
    } else {
        Err(format!(
            "no DHCP lease API answered ({})",
            errors.join("; ")
        ))
    }
}

/// The leases of a search answer (Kea, ISC or Dnsmasq field names); ended ISC leases are left
/// out.
pub(super) fn leases(v: &Value) -> Vec<Entry> {
    let Some(rows) = v.get("rows").and_then(Value::as_array) else {
        return Vec::new();
    };
    rows.iter()
        .filter(|r| {
            !matches!(
                r.get("state").and_then(Value::as_str),
                Some("expired" | "free" | "released" | "abandoned")
            )
        })
        .filter_map(|r| {
            let s = |k: &str| r.get(k).and_then(Value::as_str);
            let name = ["hostname", "client_hostname", "descr"]
                .into_iter()
                .filter_map(s)
                .find(|n| !n.trim().is_empty() && n.trim() != "*");
            entry(s("address")?, s("mac").or_else(|| s("hwaddr")), name)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kea_isc_and_dnsmasq_rows() {
        let kea: Value = serde_json::from_str(
            r#"{"total":2,"rowCount":2,"current":1,"rows":[
                {"address":"10.0.0.50","hwaddr":"aa:bb:cc:00:00:01","valid_lifetime":"4000","expire":"1800000000","subnet_id":"1","hostname":"laptop.lan.","state":"0","if":"lan","if_descr":"LAN"},
                {"address":"10.0.0.51","hwaddr":"aa:bb:cc:00:00:02","hostname":"","state":"0"}
            ]}"#,
        )
        .unwrap();
        let l = leases(&kea);
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].name.as_deref(), Some("laptop.lan"));
        assert_eq!(l[1].name, None);
        assert_eq!(l[1].mac.unwrap().to_string(), "aa:bb:cc:00:00:02");
        let isc: Value = serde_json::from_str(
            r#"{"rows":[
                {"address":"10.0.0.60","starts":"","ends":"","mac":"aa:bb:cc:00:00:03","hostname":"","descr":"Kitchen tablet","state":"active","type":"static"},
                {"address":"10.0.0.61","mac":"aa:bb:cc:00:00:04","hostname":"gone","state":"expired"}
            ]}"#,
        )
        .unwrap();
        let l = leases(&isc);
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].name.as_deref(), Some("Kitchen tablet"));
        let dnsmasq: Value = serde_json::from_str(
            r#"{"rows":[{"address":"10.0.0.70","hwaddr":"aa:bb:cc:00:00:05","hostname":"*","expire":1800000000}]}"#,
        )
        .unwrap();
        let l = leases(&dnsmasq);
        assert_eq!(
            (l[0].ip.to_string(), l[0].name.clone()),
            ("10.0.0.70".into(), None)
        );
    }
}
