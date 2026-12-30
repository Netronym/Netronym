//! Tests of the device name sources.
//!
//! Adapted from TelltaleDNS `crates/telltale/src/routers/fritzbox_tests.rs`,
//! `crates/telltale/src/routers/lease_file_tests.rs` and
//! `crates/telltale/src/routers/mikrotik_tests.rs` (Apache-2.0 OR MIT; used here under the MIT
//! license, see NOTICE): the test cases.
use super::*;

fn parse(text: &str) -> Result<Vec<SourceConfig>, String> {
    #[derive(Deserialize)]
    struct Wrap {
        #[serde(default)]
        source: Vec<SourceConfig>,
    }
    let w: Wrap = toml::from_str(text).map_err(|e| e.to_string())?;
    validate(&w.source)?;
    Ok(w.source)
}

#[test]
fn validation() {
    let unifi = "[[source]]\nname = \"home\"\ntype = \"unifi\"\nurl = \"https://192.168.1.1\"\napi_key = \"k\"\n";
    let s = parse(unifi).unwrap();
    assert_eq!(s[0].refresh(), Duration::from_secs(DEFAULT_REFRESH));
    parse("[[source]]\nname = \"f\"\ntype = \"lease_file\"\npath = \"/tmp/dhcp.leases\"\nformat = \"dnsmasq\"\nnetworks = [\"192.168.1.0/24\"]\nrefresh_seconds = 30\n").unwrap();
    parse(
        "[[source]]\nname = \"box\"\ntype = \"fritzbox\"\nurl = \"http://192.168.178.1:49000\"\n",
    )
    .unwrap();
    let cases = [
        (format!("{unifi}{unifi}"), "defined twice"),
        ("[[source]]\nname = \"x\"\ntype = \"unifi\"\nurl = \"https://u\"\n".into(), "give api_key, or username and password"),
        ("[[source]]\nname = \"x\"\ntype = \"unifi\"\nurl = \"https://u\"\napi_key = \"k\"\nusername = \"u\"\npassword = \"p\"\n".into(), "give api_key, or username and password"),
        ("[[source]]\nname = \"x\"\ntype = \"technitium\"\nurl = \"http://t:5380\"\n".into(), "token is missing"),
        ("[[source]]\nname = \"x\"\ntype = \"technitium\"\nurl = \"ftp://t\"\ntoken = \"t\"\n".into(), "not an http(s) URL"),
        ("[[source]]\nname = \"x\"\ntype = \"technitium\"\nurl = \"http://t\"\ntoken = \"t\"\nsite = \"s\"\n".into(), "site does not apply to type technitium"),
        ("[[source]]\nname = \"x\"\ntype = \"opnsense\"\nurl = \"https://o\"\napi_key = \"k\"\n".into(), "api_secret is missing"),
        ("[[source]]\nname = \"x\"\ntype = \"mikrotik\"\nurl = \"https://m\"\nusername = \"a:b\"\npassword = \"p\"\n".into(), "must not contain ':'"),
        ("[[source]]\nname = \"x\"\ntype = \"mikrotik\"\nurl = \"https://m\"\nusername = \"a\"\n".into(), "username and password go together"),
        ("[[source]]\nname = \"x\"\ntype = \"lease_file\"\n".into(), "path is missing"),
        ("[[source]]\nname = \"x\"\ntype = \"lease_file\"\npath = \"/x\"\nurl = \"http://x\"\n".into(), "url does not apply"),
        ("[[source]]\nname = \"x\"\ntype = \"lease_file\"\npath = \"/x\"\nrefresh_seconds = 5\n".into(), "refresh_seconds must be"),
        ("[[source]]\nname = \"x\"\ntype = \"lease_file\"\npath = \"/x\"\nnetworks = [\"nope\"]\n".into(), "not a network"),
        ("[[source]]\nname = \"x\"\ntype = \"fritzbox\"\nurl = \"http://f\"\ntls_verify = false\n".into(), "apply to https:// URLs"),
        ("[[source]]\nname = \"x\"\ntype = \"fritzbox\"\nurl = \"https://f\"\ntls_verify = false\ntls_ca = \"/ca.pem\"\n".into(), "not both"),
        ("[[source]]\nname = \"x\"\ntype = \"opnsense\"\nurl = \"https://o\"\napi_key = \"k\"\napi_secret = \"s\"\ndhcp = \"nope\"\n".into(), "unknown variant"),
        ("[[source]]\nname = \"x\"\ntype = \"pfsense\"\n".into(), "unknown variant"),
        ("[[source]]\nname = \"x\"\ntype = \"lease_file\"\npath = \"/x\"\nbogus = 1\n".into(), "unknown field"),
        ("[[source]]\nname = \" x\"\ntype = \"lease_file\"\npath = \"/x\"\n".into(), "needs a name"),
    ];
    for (text, want) in cases {
        let e = parse(&text).unwrap_err();
        assert!(e.contains(want), "{text}: {e}");
    }
}

#[test]
fn secrets_come_back_by_name_and_stay_out_of_errors() {
    let mut old = SourceConfig::new("box", SourceType::Opnsense);
    old.api_key = Some("the-key".into());
    old.api_secret = Some("s3cr3t/+=".into());
    let mut new = old.clone();
    new.api_key = Some(REDACTED.into());
    new.api_secret = Some("typed".into());
    new.restore_secrets(Some(&old));
    assert_eq!(new.api_key.as_deref(), Some("the-key"));
    assert_eq!(new.api_secret.as_deref(), Some("typed"));
    let mut lone = SourceConfig::new("new", SourceType::Technitium);
    lone.token = Some(REDACTED.into());
    lone.restore_secrets(None);
    assert_eq!(lone.token, None);
    // A secret does not follow a source to another host or type (scheme, port and TLS
    // settings: see below).
    let mut at_home = SourceConfig::new("box", SourceType::Opnsense);
    at_home.url = Some("https://192.168.1.1".into());
    at_home.api_key = Some("the-key".into());
    at_home.api_secret = Some("the-secret".into());
    let hidden = |url: &str, kind| {
        let mut c = SourceConfig::new("box", kind);
        c.url = Some(url.into());
        c.api_key = Some(REDACTED.into());
        c.api_secret = Some(REDACTED.into());
        c
    };
    let mut same = hidden("https://192.168.1.1/x", SourceType::Opnsense);
    same.restore_secrets(Some(&at_home));
    assert_eq!(same.api_secret.as_deref(), Some("the-secret"));
    for moved in [
        hidden("https://evil.example", SourceType::Opnsense),
        hidden("https://192.168.1.1", SourceType::Unifi),
    ] {
        let mut moved = moved;
        moved.restore_secrets(Some(&at_home));
        assert_eq!((moved.api_key, moved.api_secret), (None, None));
    }
    let msg = old.scrub("GET /x?token=s3cr3t%2F%2B%3D failed for the-key");
    assert!(!msg.contains("s3cr3t") && !msg.contains("the-key"), "{msg}");
    // Query strings (a FRITZ!Box session ID) go whatever the source's secrets are.
    let msg = old.scrub(
        "/devicehostlist.lua: http://192.168.178.1:49000/devicehostlist.lua?sid=0123456789abcdef: length limit exceeded (and \"http://x/y?z=1\")",
    );
    assert_eq!(
        msg,
        "/devicehostlist.lua: http://192.168.178.1:49000/devicehostlist.lua: length limit exceeded (and \"http://x/y\")"
    );
}

fn mac(s: &str) -> Mac {
    parse_mac(s).unwrap()
}

#[test]
fn macs_and_names() {
    assert_eq!(mac("aabb.ccdd.eeff").to_string(), "aa:bb:cc:dd:ee:ff");
    assert_eq!(mac("AABBCCDDEEFF").to_string(), "aa:bb:cc:dd:ee:ff");
    assert_eq!(mac("AA-BB-CC-DD-EE-FF").to_string(), "aa:bb:cc:dd:ee:ff");
    assert!(parse_mac("00:00:00:00:00:00").is_none());
    assert_eq!(clean_name(" laptop.lan. ").as_deref(), Some("laptop.lan"));
    assert_eq!(clean_name("*"), None);
    assert_eq!(clean_name("a\u{0}b").as_deref(), Some("ab"));
    assert!(entry("127.0.0.1", Some("aa:bb:cc:dd:ee:ff"), None).is_none());
    assert!(entry("192.168.1.1", None, Some("*")).is_none());
}

fn src(name: &str) -> SourceConfig {
    let mut s = SourceConfig::new(name, SourceType::LeaseFile);
    s.path = Some(format!("/nonexistent/{name}"));
    s
}

fn e(ip: &str, m: Option<&str>, name: Option<&str>) -> Entry {
    Entry {
        ip: ip.parse().unwrap(),
        mac: m.map(mac),
        name: name.map(str::to_string),
    }
}

#[test]
fn poller_merges_in_order_and_keeps_the_last_good_read() {
    let mut p = Poller::default();
    let (a, b) = (src("a"), src("b"));
    let now = Instant::now();
    assert!(!p.sync(&[a.clone(), b.clone()], now));
    let due = p.take_due(now);
    assert_eq!(due.len(), 2);
    assert!(p.take_due(now).is_empty(), "running");
    assert!(p.finish(
        &a,
        None,
        Ok(vec![e(
            "10.0.0.1",
            Some("aa:bb:cc:00:00:01"),
            Some("from-a")
        )])
    ));
    assert!(p.finish(
        &b,
        None,
        Ok(vec![
            e("10.0.0.1", Some("aa:bb:cc:00:00:02"), Some("from-b")),
            e("10.0.0.2", None, Some("only-b")),
        ])
    ));
    let m = p.merged();
    assert_eq!(m.names[&"10.0.0.1".parse::<IpAddr>().unwrap()].0, "from-a");
    assert_eq!(&*m.names[&"10.0.0.2".parse::<IpAddr>().unwrap()].1, "b");
    assert_eq!(
        m.macs[&"10.0.0.1".parse::<IpAddr>().unwrap()],
        mac("aa:bb:cc:00:00:01")
    );
    // A failed read keeps the list and says why.
    assert!(!p.finish(&a, None, Err("HTTP 500".into())));
    let st = p.status();
    assert_eq!((st[0].entries, st[0].failures), (1, 1));
    assert_eq!(st[0].error.as_deref(), Some("HTTP 500"));
    assert!(st[0].last_success_ms.is_some());
    assert_eq!(p.merged().names.len(), 2);
    // A source taken out drops its names; one disabled gives none.
    assert!(p.sync(std::slice::from_ref(&b), now));
    let mut off = b.clone();
    off.enabled = false;
    assert!(p.sync(&[off], now));
    assert!(p.merged().names.is_empty());
    assert!(p.take_due(now + Duration::from_secs(3600)).is_empty());
}

#[test]
fn secrets_stay_with_the_same_scheme_port_and_certificate_checks() {
    let mut saved = SourceConfig::new("box", SourceType::Opnsense);
    saved.url = Some("https://192.168.1.1".into());
    saved.api_key = Some("the-key".into());
    saved.api_secret = Some("the-secret".into());
    saved.tls_ca = Some("/ca.pem".into());
    let hidden = |edit: &dyn Fn(&mut SourceConfig)| {
        let mut c = saved.clone();
        c.api_key = Some(REDACTED.into());
        c.api_secret = Some(REDACTED.into());
        edit(&mut c);
        c.restore_secrets(Some(&saved));
        (c.api_key, c.api_secret)
    };
    // The default port spelled out is the same place.
    let kept = (Some("the-key".to_string()), Some("the-secret".to_string()));
    assert_eq!(
        hidden(&|c| c.url = Some("HTTPS://192.168.1.1:443/x".into())),
        kept
    );
    assert_eq!(hidden(&|_| {}), kept);
    let gone = (None, None);
    assert_eq!(hidden(&|c| c.url = Some("http://192.168.1.1".into())), gone);
    assert_eq!(
        hidden(&|c| c.url = Some("https://192.168.1.1:8443".into())),
        gone
    );
    assert_eq!(hidden(&|c| c.tls_verify = false), gone);
    assert_eq!(hidden(&|c| c.tls_ca = Some("/other.pem".into())), gone);
    assert_eq!(hidden(&|c| c.tls_ca = None), gone);
}

#[test]
fn a_lease_file_that_fails_is_retried_when_it_changes_not_every_check() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("leases");
    let file = std::fs::File::create(&path).unwrap();
    let mut a = src("a");
    a.path = Some(path.to_string_lossy().into_owned());
    let mut p = Poller::default();
    let now = Instant::now();
    p.sync(std::slice::from_ref(&a), now);
    let due = p.take_due(now);
    assert_eq!(due.len(), 1);
    p.finish(&a, due[0].1, Err("bad lease file".into()));
    assert!(p.take_due(now).is_empty(), "backing off");
    file.set_modified(SystemTime::now() + Duration::from_secs(10))
        .unwrap();
    assert_eq!(p.take_due(now).len(), 1, "the file changed");
}
