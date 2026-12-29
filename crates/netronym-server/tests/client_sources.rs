//! Device names from routers and DHCP servers (`[[runtime_clients.source]]`), against mock HTTP
//! servers: what ends up in the client directory, failures, precedence and network filters.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use netronym_filter::{Filtering, FilteringConfig, HostsTable, RuntimeSource};
use netronym_server::clients::sources::{SourceConfig, SourceType};
use netronym_server::clients::{ClientDirectory, Mac, RuntimeClientsConfig};

/// A request the mock got.
#[derive(Debug, Clone)]
struct Req {
    method: String,
    /// With the query.
    path: String,
    headers: HashMap<String, String>,
    body: String,
}

/// An answer: status, headers, body.
type Answer = (u16, Vec<(&'static str, String)>, String);
type Handler = Arc<dyn Fn(&Req) -> Answer + Send + Sync>;

/// A mock HTTP server; returns its base URL and the requests it got.
async fn mock(handler: Handler) -> (String, Arc<Mutex<Vec<Req>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let log: Arc<Mutex<Vec<Req>>> = Arc::default();
    let seen = log.clone();
    tokio::spawn(async move {
        loop {
            let (sock, _) = listener.accept().await.unwrap();
            let (handler, seen) = (handler.clone(), seen.clone());
            tokio::spawn(async move {
                let svc =
                    hyper::service::service_fn(move |r: hyper::Request<hyper::body::Incoming>| {
                        let (handler, seen) = (handler.clone(), seen.clone());
                        async move {
                            let (parts, body) = r.into_parts();
                            let body = body.collect().await.unwrap().to_bytes();
                            let req = Req {
                                method: parts.method.to_string(),
                                path: parts
                                    .uri
                                    .path_and_query()
                                    .map_or("/".into(), |p| p.to_string()),
                                headers: parts
                                    .headers
                                    .iter()
                                    .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_string()))
                                    .collect(),
                                body: String::from_utf8_lossy(&body).into_owned(),
                            };
                            let (status, headers, body) = handler(&req);
                            seen.lock().unwrap().push(req);
                            let mut resp = hyper::Response::builder().status(status);
                            for (k, v) in headers {
                                resp = resp.header(k, v);
                            }
                            Ok::<_, Infallible>(resp.body(Full::new(Bytes::from(body))).unwrap())
                        }
                    });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(sock), svc)
                    .await;
            });
        }
    });
    (format!("http://{addr}"), log)
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn mac(s: &str) -> Mac {
    Mac::new(&netronym_filter::parse_mac(s).unwrap()).unwrap()
}

fn config(sources: Vec<SourceConfig>) -> RuntimeClientsConfig {
    RuntimeClientsConfig {
        neighbours: false,
        rdns: false,
        mdns: false,
        sources,
        ..RuntimeClientsConfig::default()
    }
}

/// A directory reading `sources`, with its task running.
fn directory(sources: Vec<SourceConfig>) -> (Arc<ClientDirectory>, tokio::task::JoinHandle<()>) {
    let dir = Arc::new(ClientDirectory::new(config(sources)));
    let task = dir.spawn_sources();
    (dir, task)
}

/// Waits until `f` holds.
async fn until(what: &str, f: impl Fn() -> bool) {
    for _ in 0..200 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for {what}");
}

fn source(name: &str, kind: SourceType, url: &str) -> SourceConfig {
    let mut s = SourceConfig::new(name, kind);
    s.url = Some(url.to_string());
    s
}

const TECHNITIUM: &str = r#"{"response":{"leases":[
    {"scope":"Default","type":"Reserved","hardwareAddress":"00-11-22-33-44-55","clientIdentifier":"1-001122334455","address":"192.168.1.5","hostName":"nas.home","leaseObtained":"x","leaseExpires":"y"},
    {"scope":"Guests","type":"Dynamic","hardwareAddress":"AA-BB-CC-DD-EE-01","clientIdentifier":"1-aabbccddee01","address":"10.9.0.7","hostName":"guest-phone","leaseObtained":"x","leaseExpires":"y"}
]},"status":"ok"}"#;

#[tokio::test]
async fn technitium_names_and_macs_and_a_failure_keeps_them() {
    let failing = Arc::new(Mutex::new(false));
    let f = failing.clone();
    let (url, log) = mock(Arc::new(move |r: &Req| {
        if *f.lock().unwrap() {
            return (500, vec![], "boom".into());
        }
        assert!(
            r.path.starts_with("/api/dhcp/leases/list?token=t%2Fok"),
            "{}",
            r.path
        );
        (
            200,
            vec![("content-type", "application/json".into())],
            TECHNITIUM.into(),
        )
    }))
    .await;
    let mut s = source("tdns", SourceType::Technitium, &url);
    s.token = Some("t/ok".into());
    let (dir, task) = directory(vec![s]);
    until("the leases", || dir.mac(ip("192.168.1.5")).is_some()).await;
    assert_eq!(dir.mac(ip("192.168.1.5")), Some(mac("00:11:22:33:44:55")));
    assert_eq!(
        dir.name(ip("192.168.1.5"), None),
        Some(("nas.home".into(), RuntimeSource::Router))
    );
    let listed = dir.list(None);
    let nas = listed.iter().find(|c| c.ip == ip("192.168.1.5")).unwrap();
    assert_eq!(nas.source_name.as_deref(), Some("tdns"));
    assert_eq!(nas.source_type, Some(SourceType::Technitium));
    let st = dir.sources_status();
    assert_eq!(
        (st.sources[0].entries, st.sources[0].error.clone()),
        (2, None)
    );

    // The router fails: the names stay, and the status says why (without the token).
    *failing.lock().unwrap() = true;
    dir.read_sources_now();
    until("the failure", || {
        dir.sources_status().sources[0].failures > 0
    })
    .await;
    let st = dir.sources_status().sources[0].clone();
    let err = st.error.unwrap();
    assert!(err.contains("HTTP 500"), "{err}");
    assert!(!err.contains("t/ok") && !err.contains("t%2Fok"), "{err}");
    assert_eq!(st.entries, 2);
    assert_eq!(dir.name(ip("10.9.0.7"), None).unwrap().0, "guest-phone");
    assert!(log.lock().unwrap().len() >= 2);
    task.abort();
}

#[tokio::test]
async fn unifi_with_an_api_key() {
    let (url, log) = mock(Arc::new(|r: &Req| {
        if r.headers.get("x-api-key").map(String::as_str) != Some("key-1") {
            return (401, vec![], String::new());
        }
        match r.path.split('?').next().unwrap() {
            "/proxy/network/api/s/home/stat/sta" => (
                200,
                vec![],
                r#"{"meta":{"rc":"ok"},"data":[{"mac":"aa:bb:cc:00:00:01","ip":"192.168.1.20","hostname":"android-1","name":"Ana's phone"},{"mac":"aa:bb:cc:00:00:02","ip":"192.168.1.21","hostname":"tv"}]}"#.into(),
            ),
            "/proxy/network/v2/api/site/home/clients/history" => (
                200,
                vec![],
                r#"[{"mac":"aa:bb:cc:00:00:09","last_ip":"192.168.1.40","hostname":"laptop"}]"#.into(),
            ),
            _ => (404, vec![], String::new()),
        }
    }))
    .await;
    let mut s = source("udm", SourceType::Unifi, &url);
    s.api_key = Some("key-1".into());
    s.site = Some("home".into());
    let (dir, task) = directory(vec![s]);
    until("the clients", || {
        dir.name(ip("192.168.1.40"), None).is_some()
    })
    .await;
    assert_eq!(dir.name(ip("192.168.1.20"), None).unwrap().0, "Ana's phone");
    assert_eq!(dir.mac(ip("192.168.1.21")), Some(mac("aa:bb:cc:00:00:02")));
    // An offline client names its last address but gives no MAC there.
    assert_eq!(dir.mac(ip("192.168.1.40")), None);
    assert!(
        log.lock()
            .unwrap()
            .iter()
            .any(|r| r.path.ends_with("/api/s/home/rest/user"))
    );
    task.abort();
}

#[tokio::test]
async fn unifi_with_a_login_cookie_and_csrf_token() {
    let (url, log) = mock(Arc::new(|r: &Req| match (r.method.as_str(), r.path.as_str()) {
        ("POST", "/api/auth/login") => {
            let v: serde_json::Value = serde_json::from_str(&r.body).unwrap();
            if v["username"] == "ro" && v["password"] == "pw" {
                (
                    200,
                    vec![
                        ("set-cookie", "TOKEN=abc123; path=/; HttpOnly".into()),
                        ("x-csrf-token", "csrf-1".into()),
                    ],
                    "{}".into(),
                )
            } else {
                (401, vec![], String::new())
            }
        }
        ("GET", "/proxy/network/api/s/default/stat/sta") => {
            if r.headers.get("cookie").map(String::as_str) == Some("TOKEN=abc123")
                && r.headers.get("x-csrf-token").map(String::as_str) == Some("csrf-1")
            {
                (
                    200,
                    vec![],
                    r#"{"data":[{"mac":"aa:bb:cc:00:00:05","ip":"192.168.1.50","hostname":"printer"}]}"#.into(),
                )
            } else {
                (401, vec![], String::new())
            }
        }
        _ => (404, vec![], String::new()),
    }))
    .await;
    let mut s = source("ucg", SourceType::Unifi, &url);
    s.username = Some("ro".into());
    s.password = Some("pw".into());
    let (dir, task) = directory(vec![s]);
    until("the clients", || {
        dir.name(ip("192.168.1.50"), None).is_some()
    })
    .await;
    assert_eq!(dir.mac(ip("192.168.1.50")), Some(mac("aa:bb:cc:00:00:05")));
    until("the logout", || {
        log.lock()
            .unwrap()
            .iter()
            .any(|r| r.path == "/api/auth/logout")
    })
    .await;
    task.abort();
}

#[tokio::test]
async fn opnsense_kea_and_isc() {
    let (url, log) = mock(Arc::new(|r: &Req| {
        if r.headers.get("authorization").map(String::as_str) != Some("Basic a2V5OnNlY3JldA==") {
            return (401, vec![], String::new());
        }
        match r.path.as_str() {
            // Kea is installed but has no leases; ISC hands out the addresses.
            "/api/kea/leases4/search" => (200, vec![], r#"{"rows":[],"total":0}"#.into()),
            "/api/dhcpv4/leases/searchLease" => (
                200,
                vec![],
                r#"{"rows":[{"address":"10.0.0.60","mac":"aa:bb:cc:00:00:03","hostname":"","descr":"Kitchen tablet","state":"active"}]}"#.into(),
            ),
            _ => (404, vec![], String::new()),
        }
    }))
    .await;
    let mut s = source("fw", SourceType::Opnsense, &url);
    s.api_key = Some("key".into());
    s.api_secret = Some("secret".into());
    let (dir, task) = directory(vec![s]);
    until("the leases", || dir.name(ip("10.0.0.60"), None).is_some()).await;
    assert_eq!(dir.name(ip("10.0.0.60"), None).unwrap().0, "Kitchen tablet");
    assert_eq!(dir.mac(ip("10.0.0.60")), Some(mac("aa:bb:cc:00:00:03")));
    let paths: Vec<String> = log.lock().unwrap().iter().map(|r| r.path.clone()).collect();
    assert_eq!(
        paths[..2],
        ["/api/kea/leases4/search", "/api/dhcpv4/leases/searchLease"]
    );
    task.abort();
}

#[tokio::test]
async fn mikrotik_leases_with_basic_auth_and_a_network_filter() {
    let (url, _) = mock(Arc::new(|r: &Req| {
        if r.path != "/rest/ip/dhcp-server/lease" {
            return (404, vec![], String::new());
        }
        if r.headers.get("authorization").map(String::as_str) != Some("Basic cm86cHc=") {
            return (401, vec![], r#"{"error":401,"message":"Unauthorized"}"#.into());
        }
        (
            200,
            vec![],
            r#"[{"address":"192.168.88.10","active-address":"192.168.88.10","mac-address":"AA:BB:CC:00:00:01","active-mac-address":"AA:BB:CC:00:00:01","host-name":"phone","status":"bound","dynamic":"true","disabled":"false"},
                {"address":"10.1.0.10","active-address":"10.1.0.10","active-mac-address":"AA:BB:CC:00:00:02","host-name":"elsewhere","status":"bound","dynamic":"true","disabled":"false"}]"#
                .into(),
        )
    }))
    .await;
    let mut s = source("rb", SourceType::Mikrotik, &url);
    s.username = Some("ro".into());
    s.password = Some("pw".into());
    s.networks = vec!["192.168.88.0/24".into()];
    let mut wrong = source("rb-wrong", SourceType::Mikrotik, &url);
    wrong.username = Some("ro".into());
    wrong.password = Some("bad".into());
    let (dir, task) = directory(vec![s, wrong]);
    until("the leases", || {
        dir.name(ip("192.168.88.10"), None).is_some()
    })
    .await;
    until("the refused read", || {
        dir.sources_status().sources[1].error.is_some()
    })
    .await;
    assert_eq!(dir.mac(ip("192.168.88.10")), Some(mac("aa:bb:cc:00:00:01")));
    assert_eq!(dir.name(ip("10.1.0.10"), None), None, "outside networks");
    let st = dir.sources_status();
    assert_eq!(st.sources[0].entries, 1);
    let err = st.sources[1].error.clone().unwrap();
    assert!(err.contains("HTTP 401"), "{err}");
    assert!(!err.contains("bad"), "{err}");
    task.abort();
}

#[tokio::test]
async fn fritzbox_host_list_with_digest_auth() {
    const HOSTS: &str = "urn:dslforum-org:service:Hosts:1";
    let (url, log) = mock(Arc::new(|r: &Req| match r.path.as_str() {
        "/tr64desc.xml" => (
            200,
            vec![],
            format!("<root><device><serviceList><service><serviceType>{HOSTS}</serviceType><controlURL>/upnp/control/hosts</controlURL></service></serviceList></device></root>"),
        ),
        "/upnp/control/hosts" => {
            let Some(auth) = r.headers.get("authorization") else {
                return (
                    401,
                    vec![("www-authenticate", "Digest realm=\"F!Box SOAP-Auth\", nonce=\"N1\", algorithm=MD5, qop=\"auth\"".into())],
                    String::new(),
                );
            };
            assert!(auth.starts_with("Digest username=\"netronym\""), "{auth}");
            assert!(auth.contains("uri=\"/upnp/control/hosts\""), "{auth}");
            assert_eq!(
                r.headers["soapaction"],
                format!("\"{HOSTS}#X_AVM-DE_GetHostListPath\"")
            );
            (
                200,
                vec![],
                format!("<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><u:X_AVM-DE_GetHostListPathResponse xmlns:u=\"{HOSTS}\"><NewX_AVM-DE_HostListPath>/devicehostlist.lua?sid=1234</NewX_AVM-DE_HostListPath></u:X_AVM-DE_GetHostListPathResponse></s:Body></s:Envelope>"),
            )
        }
        "/devicehostlist.lua?sid=1234" => (
            200,
            vec![],
            "<?xml version=\"1.0\" ?>\n<List>\n<Item><Index>0</Index><IPAddress>192.168.178.20</IPAddress><MACAddress>3C:A6:2F:00:00:01</MACAddress><Active>1</Active><HostName>Ana-Phone</HostName></Item>\n<Item><Index>1</Index><IPAddress>192.168.178.21</IPAddress><MACAddress>3C:A6:2F:00:00:02</MACAddress><Active>0</Active><HostName>away</HostName></Item>\n</List>\n".into(),
        ),
        _ => (404, vec![], String::new()),
    }))
    .await;
    let mut s = source("box", SourceType::Fritzbox, &url);
    s.username = Some("netronym".into());
    s.password = Some("pw".into());
    let (dir, task) = directory(vec![s]);
    until("the hosts", || {
        dir.name(ip("192.168.178.20"), None).is_some()
    })
    .await;
    assert_eq!(
        dir.mac(ip("192.168.178.20")),
        Some(mac("3c:a6:2f:00:00:01"))
    );
    assert_eq!(dir.name(ip("192.168.178.21"), None), None, "inactive");
    assert_eq!(
        log.lock()
            .unwrap()
            .iter()
            .filter(|r| r.path == "/upnp/control/hosts")
            .count(),
        2,
        "challenged, then signed in"
    );
    task.abort();
}

#[tokio::test]
async fn a_fritzbox_host_list_that_fails_does_not_leak_its_session_id() {
    const HOSTS: &str = "urn:dslforum-org:service:Hosts:1";
    let (url, _) = mock(Arc::new(|r: &Req| match r.path.as_str() {
        "/tr64desc.xml" => (
            200,
            vec![],
            format!("<root><service><serviceType>{HOSTS}</serviceType><controlURL>/hosts</controlURL></service></root>"),
        ),
        "/hosts" if r.headers.contains_key("authorization") => (
            200,
            vec![],
            format!("<u:R xmlns:u=\"{HOSTS}\"><NewX_AVM-DE_HostListPath>/devicehostlist.lua?sid=5ec12e7a9b04d3f1</NewX_AVM-DE_HostListPath></u:R>"),
        ),
        "/hosts" => (
            401,
            vec![("www-authenticate", "Digest realm=\"F!Box SOAP-Auth\", nonce=\"N1\", qop=\"auth\"".into())],
            String::new(),
        ),
        // Larger than a router answer may be: the download fails, with the URL in the error.
        p if p.starts_with("/devicehostlist.lua") => (200, vec![], "x".repeat(17 << 20)),
        _ => (404, vec![], String::new()),
    }))
    .await;
    let mut s = source("box", SourceType::Fritzbox, &url);
    s.username = Some("netronym".into());
    s.password = Some("pw".into());
    let (dir, task) = directory(vec![s]);
    until("the failure", || {
        dir.sources_status().sources[0].failures > 0
    })
    .await;
    let err = dir.sources_status().sources[0].error.clone().unwrap();
    assert!(err.contains("devicehostlist.lua"), "{err}");
    assert!(!err.contains("sid") && !err.contains("5ec12e7a"), "{err}");
    task.abort();
}

#[tokio::test]
async fn fritzbox_one_host_at_a_time_without_a_login() {
    const HOSTS: &str = "urn:dslforum-org:service:Hosts:1";
    let (url, _) = mock(Arc::new(|r: &Req| {
        let envelope = |inner: String| {
            format!("<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>{inner}</s:Body></s:Envelope>")
        };
        match r.path.as_str() {
            "/tr64desc.xml" => (200, vec![], format!("<root><serviceList><service><serviceType>{HOSTS}</serviceType><controlURL>/hosts</controlURL></service></serviceList></root>")),
            "/hosts" if r.body.contains("GetHostNumberOfEntries") => (
                200,
                vec![],
                envelope(format!("<u:GetHostNumberOfEntriesResponse xmlns:u=\"{HOSTS}\"><NewHostNumberOfEntries>2</NewHostNumberOfEntries></u:GetHostNumberOfEntriesResponse>")),
            ),
            "/hosts" if r.body.contains("<NewIndex>0</NewIndex>") => (
                200,
                vec![],
                envelope(format!("<u:GetGenericHostEntryResponse xmlns:u=\"{HOSTS}\"><NewIPAddress>192.168.178.30</NewIPAddress><NewMACAddress>3C:A6:2F:00:00:30</NewMACAddress><NewActive>1</NewActive><NewHostName>desk</NewHostName></u:GetGenericHostEntryResponse>")),
            ),
            "/hosts" => (
                500,
                vec![],
                envelope("<s:Fault><detail><UPnPError><errorCode>713</errorCode></UPnPError></detail></s:Fault>".into()),
            ),
            _ => (404, vec![], String::new()),
        }
    }))
    .await;
    let (dir, task) = directory(vec![source("box", SourceType::Fritzbox, &url)]);
    until("the hosts", || {
        dir.name(ip("192.168.178.30"), None).is_some()
    })
    .await;
    assert_eq!(dir.sources_status().sources[0].entries, 1);
    task.abort();
}

#[tokio::test]
async fn hosts_files_and_own_dhcp_beat_routers_and_the_neighbour_mac_wins() {
    let (url, _) = mock(Arc::new(|_: &Req| (200, vec![], TECHNITIUM.into()))).await;
    let mut s = source("tdns", SourceType::Technitium, &url);
    s.token = Some("t".into());
    let (dir, task) = directory(vec![s]);
    until("the leases", || dir.name(ip("10.9.0.7"), None).is_some()).await;
    // This server's own lease names 192.168.1.5; the neighbour table has 10.9.0.7's MAC.
    dir.set_tables(
        vec![(ip("10.9.0.7"), mac("02:00:00:00:00:07"))],
        vec![(
            ip("192.168.1.5"),
            mac("02:00:00:00:00:05"),
            Some("own-lease".into()),
        )],
    );
    assert_eq!(
        dir.name(ip("192.168.1.5"), None),
        Some(("own-lease".into(), RuntimeSource::Dhcp))
    );
    assert_eq!(dir.mac(ip("192.168.1.5")), Some(mac("02:00:00:00:00:05")));
    assert_eq!(dir.mac(ip("10.9.0.7")), Some(mac("02:00:00:00:00:07")));
    assert_eq!(
        dir.name(ip("10.9.0.7"), None),
        Some(("guest-phone".into(), RuntimeSource::Router))
    );
    // A hosts file beats the router's name, and this server's lease as well.
    let mut hosts = HostsTable::default();
    hosts.add("10.9.0.7 from-hosts\n192.168.1.5 hosts-nas");
    let filtering = Filtering::new(&FilteringConfig::default(), &[], hosts).unwrap();
    assert_eq!(
        dir.name(ip("10.9.0.7"), Some(&filtering)),
        Some(("from-hosts".into(), RuntimeSource::HostsFile))
    );
    assert_eq!(
        dir.name(ip("192.168.1.5"), Some(&filtering)),
        Some(("hosts-nas".into(), RuntimeSource::HostsFile))
    );
    assert_eq!(
        dir.host_name(ip("10.9.0.7"), Some(&filtering)).as_deref(),
        Some("from-hosts")
    );
    let listed = dir.list(Some(&filtering));
    let guest = listed.iter().find(|c| c.ip == ip("10.9.0.7")).unwrap();
    assert_eq!(guest.name.as_deref(), Some("from-hosts"));
    assert_eq!(guest.source, Some(RuntimeSource::HostsFile));
    task.abort();
}

#[tokio::test]
async fn sources_come_and_go_with_the_settings() {
    let dir_path = tempfile::tempdir().unwrap();
    let file = dir_path.path().join("dhcp.leases");
    std::fs::write(
        &file,
        "0 aa:bb:cc:00:00:01 192.168.1.20 phone *\n0 aa:bb:cc:00:00:02 192.168.1.21 * *\n",
    )
    .unwrap();
    let mut s = SourceConfig::new("leases", SourceType::LeaseFile);
    s.path = Some(file.to_string_lossy().into_owned());
    let (dir, task) = directory(vec![s.clone()]);
    until("the leases", || {
        dir.name(ip("192.168.1.20"), None).is_some()
    })
    .await;
    // A change to the file is read without waiting for the refresh interval.
    std::fs::write(&file, "0 aa:bb:cc:00:00:01 192.168.1.20 renamed *\n").unwrap();
    let t = std::time::SystemTime::now() + Duration::from_secs(5);
    std::fs::File::options()
        .write(true)
        .open(&file)
        .unwrap()
        .set_modified(t)
        .unwrap();
    until("the new name", || {
        dir.name(ip("192.168.1.20"), None).map(|n| n.0).as_deref() == Some("renamed")
    })
    .await;
    assert_eq!(dir.mac(ip("192.168.1.21")), None);
    // A source taken out of the settings takes its names along.
    assert!(dir.reconfigure(&config(Vec::new())));
    until("the names to go", || {
        dir.name(ip("192.168.1.20"), None).is_none()
    })
    .await;
    task.abort();
}
