//! The APP-record apps answering through the pipeline.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use netronym_proto::edns::Edns;
use netronym_proto::{Message, Name, Question, Rcode, Rtype};
use netronym_server::apps::AppManager;
use netronym_server::recursion::RecursionMode;
use netronym_server::{Pipeline, PipelineSettings, Protocol, RequestContext};
use netronym_zone::auth::AuthZones;
use netronym_zone::zone_file::{ParseOptions, parse_str};

fn b64(s: &str) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let b = s.as_bytes();
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn app(name: &str, app: &str, class: &str, data: &str) -> String {
    format!(
        "{name} 60 APP \"{app}\" \"{class}\" {}\n",
        if data.is_empty() {
            "-".to_string()
        } else {
            b64(data)
        }
    )
}

fn zones() -> AuthZones {
    let mut text = String::from(
        "$TTL 300\n@ SOA ns hostmaster 1 3600 600 86400 60\n@ NS ns\nns A 192.0.2.53\ntarget A 192.0.2.80\nother A 192.0.2.81\n",
    );
    text += &app(
        "@",
        "Split Horizon",
        "SplitHorizon.SimpleCNAME",
        r#"{"public": "target.example.", "private": "other.example."}"#,
    );
    text += &app(
        "www",
        "Split Horizon",
        "SplitHorizon.SimpleAddress",
        r#"{"public": ["198.51.100.1"], "private": ["10.0.0.1", "10.0.0.2", "fd00::1"], "lab": ["172.16.1.9"], "192.0.2.0/24": ["192.0.2.99"]}"#,
    );
    text += &app(
        "alias",
        "Split Horizon",
        "SplitHorizon.SimpleCNAME",
        r#"{"public": "target.example", "private": "other.example."}"#,
    );
    text += &app(
        "wrr",
        "Weighted Round Robin",
        "WeightedRoundRobin.Address",
        r#"{"ipv4Addresses": [{"address": "203.0.113.1", "weight": 1}, {"address": "203.0.113.2", "weight": 0}]}"#,
    );
    text += &app(
        "wrrc",
        "Weighted Round Robin",
        "WeightedRoundRobin.CNAME",
        r#"{"cnames": [{"domain": "target.example", "weight": 1}]}"#,
    );
    text += &app(
        "ip",
        "Wild IP",
        "WildIp.App",
        r#"{"allowedNetworks": ["192.0.2.0/24", "2001:db8::/32"]}"#,
    );
    text += &app(
        "dnsbl",
        "DNS Block List (DNSBL)",
        "DnsBlockList.App",
        r#"{"dnsBlockLists": ["ips", "domains", "off"]}"#,
    );
    text += &app(
        "nodata",
        "NO DATA",
        "NoData.App",
        r#"{"blockedTypes": ["AAAA"]}"#,
    );
    let mut z = AuthZones::new();
    let load = |z: &mut AuthZones, origin: &str, text: &str| {
        let o = Name::parse(origin).unwrap();
        let entries = parse_str(
            text,
            &ParseOptions {
                origin: Some(o.clone()),
                default_ttl: 300,
            },
        )
        .unwrap();
        z.load_primary(&o, entries).unwrap();
    };
    load(&mut z, "example.", &text);
    let mut rev = String::from(
        "$TTL 300\n@ SOA ns.example. hostmaster.example. 1 3600 600 86400 60\n@ NS ns.example.\n",
    );
    rev += &app(
        "@",
        "Auto PTR",
        "AutoPtr.App",
        r#"{"prefix": "h-", "suffix": ".example.com", "ipSeparator": "-"}"#,
    );
    load(&mut z, "2.0.192.in-addr.arpa.", &rev);
    load(
        &mut z,
        "real.test.",
        "$TTL 300\n@ SOA ns hostmaster 1 3600 600 86400 60\n@ NS ns\nns A 192.0.2.1\nwww A 192.0.2.10\n",
    );
    z
}

async fn setup(config: &[(&str, &str)]) -> (Arc<Pipeline>, AppManager, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mut s = PipelineSettings::default();
    s.recursion.mode = RecursionMode::Deny;
    s.dnssec_validation = false;
    let p = Arc::new(Pipeline::new(zones(), s));
    for (app, text) in config {
        let d = dir.path().join("apps").join(app);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("dnsApp.config"), text).unwrap();
    }
    let apps = AppManager::new(
        dir.path(),
        netronym_apps::CATALOG,
        &p,
        Name::parse("ns.example.").unwrap(),
    );
    apps.load_all().await.unwrap();
    for name in [
        "Split Horizon",
        "Weighted Round Robin",
        "Wild IP",
        "NO DATA",
        "Auto PTR",
        "Zone Alias",
        "DNS Block List (DNSBL)",
    ] {
        if apps.get(name).await.is_ok_and(|a| !a.installed) {
            apps.install(name).await.unwrap();
        }
    }
    (p, apps, dir)
}

async fn ask(p: &Pipeline, name: &str, qtype: Rtype, from: &str) -> Message {
    let mut m = Message::query(9, Question::new(Name::parse(name).unwrap(), qtype));
    m.edns = Some(Edns::default());
    m.header.rd = true;
    let ctx = RequestContext {
        remote: format!("{from}:5353")
            .parse()
            .unwrap_or_else(|_| format!("[{from}]:5353").parse().unwrap()),
        local: "127.0.0.1:53".parse().unwrap(),
        protocol: Protocol::Udp,
        client_id: None,
    };
    Message::from_wire(&p.handle(&ctx, &m.to_wire().unwrap()).await.expect("answer")).unwrap()
}

fn data(m: &Message) -> Vec<String> {
    let mut v: Vec<String> = m
        .answers
        .iter()
        .map(|r| format!("{} {}", r.rtype, r.rdata))
        .collect();
    v.sort();
    v
}

const SPLIT: &str = r#"{
    // comments are allowed
    "networks": { "lab": ["172.16.1.0/24"] },
    "enableAddressTranslation": true,
    "domainGroupMap": { "real.test": "dmz" },
    "networkGroupMap": { "10.0.0.0/8": "office" },
    "groups": [
        { "name": "office", "enabled": true, "translateReverseLookups": true,
          "externalToInternalTranslation": { "198.51.100.0/24": "10.10.0.0/24" } },
        { "name": "dmz", "enabled": true, "translateReverseLookups": false,
          "externalToInternalTranslation": { "192.0.2.10": "172.20.0.10" } }
    ]
}"#;

#[tokio::test(flavor = "multi_thread")]
async fn split_horizon() {
    let (p, _apps, _dir) = setup(&[("Split Horizon", SPLIT)]).await;
    assert_eq!(
        data(&ask(&p, "www.example.", Rtype::A, "8.8.8.8").await),
        ["A 198.51.100.1"]
    );
    assert_eq!(
        data(&ask(&p, "www.example.", Rtype::A, "172.16.1.20").await),
        ["A 172.16.1.9"],
        "named network"
    );
    assert_eq!(
        data(&ask(&p, "www.example.", Rtype::A, "192.0.2.7").await),
        ["A 192.0.2.99"],
        "network in the record"
    );
    assert_eq!(
        data(&ask(&p, "www.example.", Rtype::AAAA, "192.168.1.5").await),
        ["AAAA fd00::1"]
    );
    let r = ask(&p, "www.example.", Rtype::A, "192.168.1.5").await;
    assert_eq!(data(&r), ["A 10.0.0.1", "A 10.0.0.2"]);
    assert!(r.header.aa);
    let r = ask(&p, "www.example.", Rtype::MX, "8.8.8.8").await;
    assert_eq!(
        (r.rcode, r.answers.len(), r.authority[0].rtype),
        (Rcode::NOERROR, 0, Rtype::SOA),
        "NODATA"
    );

    // CNAME answers are followed inside the zone; the apex gets an ANAME, resolved too.
    let r = ask(&p, "alias.example.", Rtype::A, "8.8.8.8").await;
    assert_eq!(data(&r), ["A 192.0.2.80", "CNAME target.example."]);
    let r = ask(&p, "example.", Rtype::A, "192.168.0.2").await;
    assert_eq!(
        data(&r),
        ["A 192.0.2.81"],
        "ANAME at the apex, private client"
    );

    // Address translation: office clients see internal addresses (and PTR back); the dmz
    // domain is translated for everyone.
    let r = ask(&p, "www.example.", Rtype::A, "10.1.2.3").await;
    assert_eq!(
        data(&r),
        ["A 10.0.0.1", "A 10.0.0.2"],
        "untranslated: private list, not in the map"
    );
    let r = ask(&p, "www.real.test.", Rtype::A, "8.8.8.8").await;
    assert_eq!(data(&r), ["A 172.20.0.10"], "domain group");
    let r = ask(&p, "7.0.10.10.in-addr.arpa.", Rtype::PTR, "10.1.2.3").await;
    assert_eq!(data(&r), ["CNAME 7.100.51.198.in-addr.arpa."]);
}

#[tokio::test(flavor = "multi_thread")]
async fn weighted_wild_nodata_autoptr() {
    let (p, _apps, _dir) = setup(&[]).await;
    for _ in 0..5 {
        assert_eq!(
            data(&ask(&p, "wrr.example.", Rtype::A, "8.8.8.8").await),
            ["A 203.0.113.1"],
            "weight 0 never answers"
        );
    }
    assert_eq!(
        data(&ask(&p, "wrrc.example.", Rtype::A, "8.8.8.8").await),
        ["A 192.0.2.80", "CNAME target.example."]
    );

    assert_eq!(
        data(&ask(&p, "192-0-2-44.ip.example.", Rtype::A, "8.8.8.8").await),
        ["A 192.0.2.44"]
    );
    assert_eq!(
        data(&ask(&p, "x.2001-db8--5.ip.example.", Rtype::AAAA, "8.8.8.8").await),
        ["AAAA 2001:db8::5"]
    );
    let r = ask(&p, "10-0-0-1.ip.example.", Rtype::A, "8.8.8.8").await;
    assert_eq!(
        (r.rcode, r.answers.len()),
        (Rcode::NXDOMAIN, 0),
        "not an allowed network: no app answer under the record, as upstream"
    );
    let r = ask(&p, "192-0-2-44.ip.example.", Rtype::TXT, "8.8.8.8").await;
    assert_eq!(
        (r.rcode, r.answers.len(), r.authority[0].rtype),
        (Rcode::NOERROR, 0, Rtype::SOA)
    );

    let r = ask(&p, "nodata.example.", Rtype::AAAA, "8.8.8.8").await;
    assert_eq!((r.rcode, r.answers.len()), (Rcode::NOERROR, 0));

    assert_eq!(
        data(&ask(&p, "7.2.0.192.in-addr.arpa.", Rtype::PTR, "8.8.8.8").await),
        ["PTR h-192-0-2-7.example.com."]
    );
    let r = ask(&p, "7.2.0.192.in-addr.arpa.", Rtype::A, "8.8.8.8").await;
    assert_eq!((r.answers.len(), r.authority[0].rtype), (0, Rtype::SOA));
}

#[tokio::test(flavor = "multi_thread")]
async fn zone_alias() {
    let cfg = r#"{"appPreference": 10, "enableAliasing": true, "zoneAliases": {"real.test": ["alias.test", "other.test"]}}"#;
    let (p, apps, _dir) = setup(&[("Zone Alias", cfg)]).await;
    let r = ask(&p, "www.alias.test.", Rtype::A, "8.8.8.8").await;
    assert_eq!((r.rcode, r.header.aa), (Rcode::NOERROR, true));
    assert_eq!(r.answers[0].name.to_string(), "www.alias.test.");
    assert_eq!(data(&r), ["A 192.0.2.10"]);
    let r = ask(&p, "nope.other.test.", Rtype::A, "8.8.8.8").await;
    assert_eq!(r.rcode, Rcode::NXDOMAIN);
    assert_eq!(
        r.authority[0].name.to_string(),
        "other.test.",
        "renamed SOA"
    );
    assert!(
        apps.set_config(
            "Zone Alias",
            r#"{"zoneAliases": {"a.test": ["b.test"], "c.test": ["b.test"]}}"#
        )
        .await
        .is_err(),
        "an alias listed twice"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_block_list() {
    let config = r#"{"dnsBlockLists": [
        {"name": "ips", "type": "ip", "responseTXT": "listed: {ip}", "blockListFile": "ips.txt"},
        {"name": "domains", "type": "domain", "responseA": "127.0.0.9", "blockListFile": "domains.txt"},
        {"name": "off", "type": "ip", "enabled": false, "blockListFile": "off.txt"}
    ]}"#;
    let dir = tempfile::tempdir().unwrap();
    let app_dir = dir.path().join("apps").join("DNS Block List (DNSBL)");
    std::fs::create_dir_all(&app_dir).unwrap();
    std::fs::write(
        app_dir.join("ips.txt"),
        "192.0.2.0/24\n2001:db8::/32 127.0.0.4 v6 {ip}\n",
    )
    .unwrap();
    std::fs::write(app_dir.join("domains.txt"), "spam.example\n").unwrap();
    std::fs::write(app_dir.join("off.txt"), "203.0.113.1\n").unwrap();
    std::fs::write(app_dir.join("dnsApp.config"), config).unwrap();
    let mut s = PipelineSettings::default();
    s.recursion.mode = RecursionMode::Deny;
    s.dnssec_validation = false;
    let p = Arc::new(Pipeline::new(zones(), s));
    let apps = AppManager::new(
        dir.path(),
        netronym_apps::CATALOG,
        &p,
        Name::parse("ns.example.").unwrap(),
    );
    apps.load_all().await.unwrap();
    if apps
        .get("DNS Block List (DNSBL)")
        .await
        .is_ok_and(|a| !a.installed)
    {
        apps.install("DNS Block List (DNSBL)").await.unwrap();
    }
    let from = "192.0.2.200";
    let r = ask(&p, "5.2.0.192.dnsbl.example.", Rtype::A, from).await;
    assert_eq!(data(&r), ["A 127.0.0.2"]);
    let r = ask(&p, "5.2.0.192.dnsbl.example.", Rtype::TXT, from).await;
    assert_eq!(data(&r), ["TXT \"listed: 192.0.2.5\""]);
    let v6 = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.dnsbl.example.";
    assert_eq!(data(&ask(&p, v6, Rtype::A, from).await), ["A 127.0.0.4"]);
    // The RFC 5782 test entry, and NODATA (with the SOA) for other types.
    assert_eq!(
        data(&ask(&p, "2.0.0.127.dnsbl.example.", Rtype::A, from).await),
        ["A 127.0.0.2"]
    );
    let r = ask(&p, "2.0.0.127.dnsbl.example.", Rtype::AAAA, from).await;
    assert_eq!(
        (r.rcode, r.answers.len(), r.authority[0].rtype),
        (Rcode::NOERROR, 0, Rtype::SOA)
    );
    // Domains, with their subdomains.
    assert_eq!(
        data(&ask(&p, "www.spam.example.dnsbl.example.", Rtype::A, from).await),
        ["A 127.0.0.9"]
    );
    assert_eq!(
        ask(&p, "fine.example.dnsbl.example.", Rtype::A, from)
            .await
            .rcode,
        Rcode::NXDOMAIN
    );
    // Unlisted, or only in a disabled list.
    assert_eq!(
        ask(&p, "1.113.0.203.dnsbl.example.", Rtype::A, from)
            .await
            .rcode,
        Rcode::NXDOMAIN
    );
    assert_eq!(
        ask(&p, "1.100.51.198.dnsbl.example.", Rtype::A, from)
            .await
            .rcode,
        Rcode::NXDOMAIN
    );
}
