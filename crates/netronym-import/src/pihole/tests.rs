use super::*;
use crate::report::Level;
use netronym_filter::check::Reason;
use netronym_filter::{ClientInfo, Filtering, ListContent, ListMode};
use netronym_proto::Rtype;

fn fixture(path: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/pihole")
        .join(path)
}

struct Written {
    cfg: netronym_server::Config,
    report: Report,
    _dir: tempfile::TempDir,
}

fn import_and_write(src: &Source) -> Written {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("netronym.toml");
    let mut out = import(src, &path, Some(&dir.path().join("data"))).unwrap();
    crate::output::write(&mut out, &path).unwrap();
    Written {
        cfg: netronym_server::Config::from_file(&path).unwrap(),
        report: out.report,
        _dir: dir,
    }
}

/// The filtering state with stand-in contents for the lists: list N blocks `listN.fixture.test`,
/// and list 2 and the allow lists also name `good-list.fixture.test`.
fn filtering(cfg: &netronym_server::Config) -> Filtering {
    let texts: Vec<String> = cfg
        .filtering
        .lists
        .iter()
        .map(|l| {
            if l.id == 2 || format!("{:?}", l.kind) == "Allow" {
                format!("||list{}.fixture.test^\n||good-list.fixture.test^\n", l.id)
            } else {
                format!("||list{}.fixture.test^\n", l.id)
            }
        })
        .collect();
    let lists: Vec<ListContent> = cfg
        .filtering
        .lists
        .iter()
        .zip(&texts)
        .map(|(l, text)| ListContent {
            id: l.id,
            kind: l.kind,
            mode: ListMode::Enforce,
            enabled: l.enabled,
            text,
        })
        .collect();
    Filtering::new(&cfg.filtering.config, &lists, Default::default()).unwrap()
}

fn reason(f: &Filtering, who: &ClientInfo<'_>, host: &str, qtype: Rtype) -> Reason {
    let eff = f.identify(who);
    f.decide(eff, who, host, qtype, jiff::Timestamp::now())
        .reason
}

fn ip(a: &str) -> ClientInfo<'static> {
    ClientInfo {
        ip: Some(a.parse().unwrap()),
        ..ClientInfo::default()
    }
}

fn expect(f: &Filtering, who: &ClientInfo<'_>, cases: &[(&str, Rtype, Reason)]) {
    for (host, qtype, want) in cases {
        assert_eq!(
            reason(f, who, host, *qtype),
            *want,
            "{host} {qtype:?} for {who:?}"
        );
    }
}

fn zones(cfg: &netronym_server::Config) -> netronym_zone::auth::AuthZones {
    let store = netronym_zone::store::ZoneStore::open(cfg.zones_dir()).unwrap();
    let mut z = netronym_zone::auth::AuthZones::new();
    store.load_all(&mut z).unwrap();
    z
}

#[test]
fn imports_a_pihole_v6_teleporter_archive() {
    use Reason::*;
    use netronym_filter::policy::BlockingMode;
    let src = Source::open(&fixture("v6/teleporter.zip")).unwrap();
    let Written {
        cfg,
        report,
        _dir: _keep,
    } = import_and_write(&src);
    let text = report.to_string();

    // DNS.
    assert_eq!(
        cfg.forwarding.forwarders,
        ["9.9.9.9", "1.1.1.1:5335", "2620:fe::fe"]
    );
    assert_eq!(cfg.rate_limit.ipv4[0].prefix, 32);
    assert_eq!(cfg.rate_limit.ipv4[0].udp, 500);
    assert_eq!(cfg.cache.maximum_entries, 20000);
    let z = zones(&cfg);
    for (zone, enabled) in [
        ("corp.lan.", true),
        ("168.192.in-addr.arpa.", true),
        ("off.lan.", false),
        ("10.in-addr.arpa.", false),
    ] {
        let apex = z
            .apex(&netronym_proto::Name::parse(zone).unwrap())
            .unwrap_or_else(|| panic!("{zone} missing: {text}"));
        assert_eq!(apex.kind, netronym_zone::options::ZoneKind::Forwarder);
        assert_eq!(apex.data.disabled(), !enabled, "{zone}");
    }

    // Blocking and local records.
    let g = &cfg.filtering.config.global;
    assert_eq!(
        g.blocking_mode,
        Some(BlockingMode::CustomIp {
            ipv4: Some("192.0.2.250".parse().unwrap()),
            ipv6: Some("2001:db8::250".parse().unwrap()),
        })
    );
    assert_eq!(g.blocked_response_ttl, Some(60));
    let f = filtering(&cfg);
    let anyone = ip("192.0.2.99");
    let eff = f.identify(&anyone);
    let now = jiff::Timestamp::now();
    let nas = f.decide(eff, &anyone, "nas.fixture.lan", Rtype::AAAA, now);
    assert_eq!(nas.addresses, ["2001:db8::10".parse::<IpAddr>().unwrap()]);
    let media = f.decide(eff, &anyone, "media.fixture.lan", Rtype::A, now);
    assert_eq!(media.cname.as_deref(), Some("nas.fixture.lan"));
    assert_eq!(
        reason(&f, &anyone, "use-application-dns.net", Rtype::A),
        RewrittenRule
    );

    // Groups. Everyone else is in Default.
    expect(
        &f,
        &anyone,
        &[
            ("blocked.fixture.test", Rtype::A, BlockList),
            ("sub.blocked.fixture.test", Rtype::A, NotFiltered),
            ("iot-only.fixture.test", Rtype::A, NotFiltered),
            ("off.fixture.test", Rtype::A, NotFiltered),
            ("paused.fixture.test", Rtype::A, NotFiltered),
            ("ads3.fixture.test", Rtype::A, BlockList),
            ("ads7.fixture.test", Rtype::A, AllowList),
            ("games.fixture.test", Rtype::A, NotFiltered),
            ("v6only.fixture.test", Rtype::AAAA, BlockList),
            ("v6only.fixture.test", Rtype::A, NotFiltered),
            ("list2.fixture.test", Rtype::A, BlockList),
            ("list3.fixture.test", Rtype::A, NotFiltered),
            ("good-list.fixture.test", Rtype::A, AllowList),
        ],
    );
    // The kid's laptop is only in kids: none of Default's domains and lists, but kids' own.
    expect(
        &f,
        &ip("10.89.77.50"),
        &[
            ("blocked.fixture.test", Rtype::A, BlockList),
            ("ads3.fixture.test", Rtype::A, BlockList),
            ("ads7.fixture.test", Rtype::A, BlockList),
            ("x.games.fixture.test", Rtype::A, BlockList),
            ("good1.games.fixture.test", Rtype::A, AllowList),
            ("v6only.fixture.test", Rtype::AAAA, NotFiltered),
            ("list3.fixture.test", Rtype::A, BlockList),
            ("good-list.fixture.test", Rtype::A, BlockList),
        ],
    );
    // The IoT subnet is in Default and iot.
    expect(
        &f,
        &ip("10.89.77.5"),
        &[
            ("iot-only.fixture.test", Rtype::A, BlockList),
            ("blocked.fixture.test", Rtype::A, BlockList),
            ("ads7.fixture.test", Rtype::A, AllowList),
            ("games.fixture.test", Rtype::A, NotFiltered),
        ],
    );
    // The tablet, by MAC address, is in kids and iot.
    let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
    expect(
        &f,
        &ClientInfo {
            ip: Some("192.0.2.200".parse().unwrap()),
            mac: Some(&mac),
            ..ClientInfo::default()
        },
        &[
            ("iot-only.fixture.test", Rtype::A, BlockList),
            ("games.fixture.test", Rtype::A, BlockList),
            ("ads7.fixture.test", Rtype::A, BlockList),
        ],
    );
    let groups: Vec<&str> = cfg
        .filtering
        .config
        .groups
        .iter()
        .map(|g| g.name.as_str())
        .collect();
    assert_eq!(groups, ["Default", "kids", "Default + iot", "kids + iot"]);

    // Settings.
    let scope = &cfg.dhcp.scopes[0];
    assert!(!scope.enabled);
    assert_eq!(scope.lease_hours, 12);
    assert_eq!(scope.domain_name.as_deref(), Some("fixture.lan"));
    assert_eq!(scope.reservations.len(), 2);
    assert_eq!(cfg.query_log.retention_days, 30);
    assert_eq!(
        cfg.http.listen,
        ["0.0.0.0:80".parse().unwrap(), "[::]:80".parse().unwrap()]
    );
    let auth = netronym_api::auth::store::AuthStore::open(&cfg.data_dir.join("auth.json")).unwrap();
    assert!(auth.check_password("admin", "fixture password").is_ok());

    assert!(report.has(Level::Skipped, "laptop.lan"), "{text}");
    assert!(report.has(Level::Skipped, ":eth1"), "{text}");
    assert!(report.has(Level::Skipped, "off.fixture.test"), "{text}");
    assert!(report.has(Level::Approximated, "paused"), "{text}");
    assert!(report.has(Level::Approximated, "tv.fixture.lan"), "{text}");
    assert!(report.has(Level::Mapped, "answering everyone"), "{text}");
}

#[test]
fn the_v6_folder_gives_the_same_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::read(fixture("v6/teleporter.zip")).unwrap();
    zip::ZipArchive::new(std::io::Cursor::new(data))
        .unwrap()
        .extract(dir.path())
        .unwrap();
    let p = Path::new("/x/netronym.toml");
    let from_folder = import(
        &Source::open(&dir.path().join("etc/pihole")).unwrap(),
        p,
        None,
    );
    let from_zip = import(
        &Source::open(&fixture("v6/teleporter.zip")).unwrap(),
        p,
        None,
    );
    assert_eq!(from_folder.unwrap().config, from_zip.unwrap().config);
}

fn check_v5(src: &Source) {
    use Reason::*;
    let Written {
        cfg,
        report,
        _dir: _keep,
    } = import_and_write(src);
    let text = report.to_string();
    assert_eq!(cfg.forwarding.forwarders, ["9.9.9.9", "1.1.1.1:5335"]);
    assert_eq!(cfg.rate_limit.ipv4[0].udp, 500);
    let z = zones(&cfg);
    for zone in ["corp.lan.", "168.192.in-addr.arpa."] {
        assert!(
            z.apex(&netronym_proto::Name::parse(zone).unwrap())
                .is_some(),
            "{zone}"
        );
    }
    let f = filtering(&cfg);
    expect(
        &f,
        &ip("192.0.2.99"),
        &[
            ("blocked.fixture.test", Rtype::A, BlockList),
            ("ads3.fixture.test", Rtype::A, BlockList),
            ("ads7.fixture.test", Rtype::A, AllowList),
            ("games.fixture.test", Rtype::A, NotFiltered),
            ("list2.fixture.test", Rtype::A, BlockList),
            ("list3.fixture.test", Rtype::A, NotFiltered),
        ],
    );
    expect(
        &f,
        &ip("10.89.77.50"),
        &[
            ("blocked.fixture.test", Rtype::A, BlockList),
            ("ads3.fixture.test", Rtype::A, NotFiltered),
            ("x.games.fixture.test", Rtype::A, BlockList),
            ("good1.games.fixture.test", Rtype::A, AllowList),
            ("list3.fixture.test", Rtype::A, BlockList),
            ("list2.fixture.test", Rtype::A, NotFiltered),
        ],
    );
    expect(
        &f,
        &ip("10.89.77.5"),
        &[
            ("iot-only.fixture.test", Rtype::A, BlockList),
            ("ads3.fixture.test", Rtype::A, BlockList),
        ],
    );
    let anyone = ip("192.0.2.99");
    let eff = f.identify(&anyone);
    let now = jiff::Timestamp::now();
    let nas = f.decide(eff, &anyone, "nas.fixture.lan", Rtype::A, now);
    assert_eq!(nas.addresses, ["192.0.2.10".parse::<IpAddr>().unwrap()]);
    let media = f.decide(eff, &anyone, "media.fixture.lan", Rtype::A, now);
    assert_eq!(media.cname.as_deref(), Some("nas.fixture.lan"));
    let scope = &cfg.dhcp.scopes[0];
    assert!(!scope.enabled);
    assert_eq!(scope.lease_hours, 12);
    assert_eq!(scope.reservations[0].address.to_string(), "192.168.77.110");
    assert_eq!(cfg.query_log.retention_days, 30);
    let auth = netronym_api::auth::store::AuthStore::open(&cfg.data_dir.join("auth.json")).unwrap();
    assert!(auth.check_password("admin", "fixture password").is_ok());
    assert!(report.has(Level::Approximated, "subnet mask"), "{text}");
}

#[test]
fn imports_a_pihole_v5_teleporter_archive() {
    check_v5(&Source::open(&fixture("v5/teleporter.tar.gz")).unwrap());
}

#[test]
fn imports_a_pihole_v5_folder() {
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::read(fixture("v5/etc-pihole.tar.gz")).unwrap();
    tar::Archive::new(flate2::read::GzDecoder::new(&data[..]))
        .unpack(dir.path())
        .unwrap();
    check_v5(&Source::open(&dir.path().join("etc/pihole")).unwrap());
    check_v5(&Source::open(dir.path()).unwrap());
}

#[test]
fn notations() {
    assert_eq!(
        reverse_zones("192.168.0.0/16").unwrap(),
        ["168.192.in-addr.arpa"]
    );
    let z = reverse_zones("10.1.16.0/20").unwrap();
    assert_eq!(z.len(), 16);
    assert_eq!(z[0], "16.1.10.in-addr.arpa");
    assert_eq!(z[15], "31.1.10.in-addr.arpa");
    assert_eq!(
        reverse_zones("2001:db8::/32").unwrap(),
        ["8.b.d.0.1.0.0.2.ip6.arpa"]
    );
    assert_eq!(
        reverse_zones("fd00::/7").unwrap(),
        ["c.f.ip6.arpa", "d.f.ip6.arpa"]
    );
    assert!(reverse_zones("10.0.0.0/0").is_none());
    assert!(reverse_zones("10.0.0.0/33").is_none());

    assert_eq!(server("1.1.1.1").as_deref(), Some("1.1.1.1"));
    assert_eq!(server("1.1.1.1#53").as_deref(), Some("1.1.1.1"));
    assert_eq!(server("127.0.0.1#5335").as_deref(), Some("127.0.0.1:5335"));
    assert_eq!(
        server("2620:fe::fe#5353").as_deref(),
        Some("[2620:fe::fe]:5353")
    );
    assert_eq!(server("dns.example"), None);

    assert_eq!(lease_secs("12h"), Some(43_200));
    assert_eq!(lease_secs("45m"), Some(2_700));
    assert_eq!(lease_secs("3600"), Some(3_600));
    assert_eq!(lease_secs("infinite"), Some(0));
    assert_eq!(lease_secs("1y"), None);

    assert_eq!(exact_rule("Ads.Example.com"), "|ads.example.com^");
    let mut r = Report::default();
    assert_eq!(
        regex_rule("^ads\\.example$;querytype=!A,AAAA", false, &mut r).as_deref(),
        Some("/^ads\\.example$/$dnstype=~A|~AAAA")
    );
    assert_eq!(
        regex_rule("(\\.|^)x\\.com$", true, &mut r).as_deref(),
        Some("@@/(\\.|^)x\\.com$/")
    );
    assert_eq!(regex_rule("^x$;invert", false, &mut r), None);
    assert_eq!(regex_rule("([a-z", false, &mut r), None);
    assert_eq!(r.count(Level::Skipped), 2);

    let mut s = Settings::default();
    dnsmasq_line("server=/lab.lan/10.0.0.1#5353", "f", &mut s);
    dnsmasq_line("address=/ads.lan/0.0.0.0", "f", &mut s);
    dnsmasq_line("cname=a.lan,b.lan", "f", &mut s);
    dnsmasq_line("dhcp-host=aa:bb:cc:dd:ee:ff,10.0.0.9,host", "f", &mut s);
    dnsmasq_line("log-queries", "f", &mut s);
    assert_eq!(
        s.domain_servers,
        [(vec!["lab.lan".to_string()], "10.0.0.1#5353".to_string())]
    );
    assert_eq!(
        s.addresses,
        [("ads.lan".to_string(), "0.0.0.0".to_string())]
    );
    assert_eq!(s.cnames, ["a.lan,b.lan"]);
    assert_eq!(s.dhcp.hosts.len(), 1);
    assert_eq!(s.extra, [("f".to_string(), "log-queries".to_string())]);
}

#[test]
fn bad_sources() {
    let dir = tempfile::tempdir().unwrap();
    assert!(Source::open(dir.path()).is_err());
    let file = dir.path().join("x.zip");
    std::fs::write(&file, b"not an archive").unwrap();
    assert!(Source::open(&file).is_err());
    assert!(Source::from_archive(b"PK\x03\x04garbage").is_err());
}
