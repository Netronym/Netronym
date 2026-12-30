//! The built-in record types answering through the pipeline.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use netronym_proto::edns::Edns;
use netronym_proto::{Message, Name, Question, Rcode, Rtype};
use netronym_server::recordtypes::{
    DnsblConfig, DnsblList, DnsblType, FeatureSettings, RecordTypes, ZoneAlias, ZoneAliasesConfig,
};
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
    // Split Horizon is not built in: its records are kept and answer like any record of a
    // record type this build lacks.
    text += &app(
        "legacy",
        "Split Horizon",
        "SplitHorizon.SimpleAddress",
        r#"{"public": ["198.51.100.1"], "private": ["10.0.0.1"]}"#,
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
    load(
        &mut z,
        "real.test.",
        "$TTL 300\n@ SOA ns hostmaster 1 3600 600 86400 60\n@ NS ns\nns A 192.0.2.1\nwww A 192.0.2.10\n",
    );
    z
}

async fn setup(settings: FeatureSettings) -> (Arc<Pipeline>, RecordTypes, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mut s = PipelineSettings::default();
    s.recursion.mode = RecursionMode::Deny;
    s.dnssec_validation = false;
    let p = Arc::new(Pipeline::new(zones(), s));
    let types = RecordTypes::new(
        dir.path(),
        netronym_recordtypes::FEATURES,
        &p,
        Name::parse("ns.example.").unwrap(),
        settings,
    );
    types.load_all().await;
    (p, types, dir)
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

#[tokio::test(flavor = "multi_thread")]
async fn weighted_wild_nodata_and_unknown_records() {
    let (p, _types, _dir) = setup(FeatureSettings::default()).await;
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

    let r = ask(&p, "legacy.example.", Rtype::A, "8.8.8.8").await;
    assert_eq!(
        (r.rcode, r.answers.len(), r.authority[0].rtype),
        (Rcode::SERVFAIL, 0, Rtype::SOA),
        "an APP record of a record type this build does not have"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn zone_alias() {
    let alias = |name: &str, enabled| ZoneAlias {
        name: name.into(),
        zone: "real.test".into(),
        enabled,
    };
    let (p, _types, _dir) = setup(FeatureSettings {
        zone_aliases: ZoneAliasesConfig {
            alias: vec![
                alias("alias.test", true),
                alias("other.test", true),
                alias("off.test", false),
            ],
        },
        ..FeatureSettings::default()
    })
    .await;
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
    let r = ask(&p, "www.off.test.", Rtype::A, "8.8.8.8").await;
    assert_eq!(r.rcode, Rcode::REFUSED, "a disabled alias is not one");
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_block_list() {
    let list = |name: &str, kind, enabled, file: &str| DnsblList {
        name: name.into(),
        kind,
        enabled,
        response_a: None,
        response_txt: None,
        file: file.into(),
    };
    let mut ips = list("ips", DnsblType::Ip, true, "ips.txt");
    ips.response_txt = Some("listed: {ip}".into());
    let mut domains = list("domains", DnsblType::Domain, true, "domains.txt");
    domains.response_a = Some("127.0.0.9".parse().unwrap());
    let dir = tempfile::tempdir().unwrap();
    let files = dir.path().join("dnsbl");
    std::fs::create_dir_all(&files).unwrap();
    std::fs::write(
        files.join("ips.txt"),
        "192.0.2.0/24\n2001:db8::/32 127.0.0.4 v6 {ip}\n",
    )
    .unwrap();
    std::fs::write(files.join("domains.txt"), "spam.example\n").unwrap();
    std::fs::write(files.join("off.txt"), "203.0.113.1\n").unwrap();
    let mut s = PipelineSettings::default();
    s.recursion.mode = RecursionMode::Deny;
    s.dnssec_validation = false;
    let p = Arc::new(Pipeline::new(zones(), s));
    let types = RecordTypes::new(
        dir.path(),
        netronym_recordtypes::FEATURES,
        &p,
        Name::parse("ns.example.").unwrap(),
        FeatureSettings {
            dnsbl: DnsblConfig {
                list: vec![ips, domains, list("off", DnsblType::Ip, false, "off.txt")],
            },
            ..FeatureSettings::default()
        },
    );
    types.load_all().await;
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
