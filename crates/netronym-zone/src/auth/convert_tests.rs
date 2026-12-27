use super::*;
use crate::zone_file::{ParseOptions, parse_str};
use netronym_proto::Rdata;

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}

fn defaults() -> PrimaryZoneDefaults {
    PrimaryZoneDefaults {
        server_domain: n("ns1.example."),
        ..PrimaryZoneDefaults::default()
    }
}

fn records(zone: &str, text: &str) -> Vec<(ResourceRecord, RecordInfo)> {
    let opts = ParseOptions {
        origin: Some(n(zone)),
        default_ttl: 300,
    };
    parse_str(text, &opts)
        .unwrap()
        .into_iter()
        .map(|e| (e.record, RecordInfo::with_comments("kept")))
        .collect()
}

fn types(z: &AuthZones, zone: &str) -> Vec<String> {
    let mut v: Vec<String> = z
        .zone_records(&n(zone))
        .iter()
        .map(|(r, _)| format!("{} {}", r.name, r.rtype))
        .collect();
    v.sort();
    v
}

fn secondary(z: &mut AuthZones, signed: bool) {
    let mut text = String::from(
        "@ SOA ns1.old. host.old. 7 900 300 604800 300\n@ NS ns1.old.\nwww A 192.0.2.1\nsub NS ns.sub\nns.sub A 192.0.2.9\nsub DS 1 13 2 abcd\n",
    );
    if signed {
        text.push_str("@ DNSKEY 257 3 13 AAAA\n@ NSEC www NS SOA RRSIG NSEC DNSKEY\n@ RRSIG SOA 13 2 300 20300101000000 20200101000000 1 s.test. AAAA\n");
    }
    let mut o = ZoneOptions::defaults_for(ZoneKind::Secondary);
    o.primary_name_servers = vec!["192.0.2.53".into()];
    o.query_access = QueryAccess::AllowOnlyPrivateNetworks;
    z.load_zone(
        &n("s.test."),
        ZoneKind::Secondary,
        false,
        o,
        records("s.test.", &text),
        Vec::new(),
        1,
    )
    .unwrap();
}

#[test]
fn secondary_becomes_primary() {
    let mut z = AuthZones::new();
    secondary(&mut z, true);
    assert_eq!(
        z.apex(&n("s.test.")).unwrap().dnssec_status,
        DnssecStatus::SignedWithNsec
    );
    let c = z
        .convert_zone(&n("s.test."), ZoneKind::Primary, &defaults())
        .unwrap();
    assert_eq!(c.zones, [(n("s.test."), ZoneKind::Primary)]);
    assert_eq!(c.unsigned, [n("s.test.")]);
    let a = z.apex(&n("s.test.")).unwrap();
    assert_eq!(a.kind, ZoneKind::Primary);
    assert_eq!(a.dnssec_status, DnssecStatus::Unsigned);
    // Records stay (the old SOA too, with its serial), DNSSEC records go; delegations and DS
    // below the apex are the zone's data.
    assert_eq!(
        types(&z, "s.test."),
        [
            "ns.sub.s.test. A",
            "s.test. NS",
            "s.test. SOA",
            "sub.s.test. DS",
            "sub.s.test. NS",
            "www.s.test. A"
        ]
    );
    let soa = a.soa_data().unwrap();
    assert_eq!(
        (soa.serial, soa.mname.to_string().as_str()),
        (7, "ns1.old.")
    );
    // Options: the user's query access carries over; transfers and NOTIFY become the primary
    // defaults; the primary name servers go.
    assert_eq!(
        a.options.query_access,
        QueryAccess::AllowOnlyPrivateNetworks
    );
    assert_eq!(
        a.options.zone_transfer,
        TransferAccess::AllowOnlyZoneNameServers
    );
    assert_eq!(a.options.notify, NotifyMode::ZoneNameServers);
    assert!(a.options.primary_name_servers.is_empty());
    // Comments stay.
    let www = z
        .zone_records(&n("s.test."))
        .into_iter()
        .find(|(r, _)| r.rtype == Rtype::A)
        .unwrap();
    assert_eq!(www.1.comments, "kept");
}

#[test]
fn secondary_becomes_forwarder() {
    let mut z = AuthZones::new();
    secondary(&mut z, true);
    z.convert_zone(&n("s.test."), ZoneKind::Forwarder, &defaults())
        .unwrap();
    let a = z.apex(&n("s.test.")).unwrap();
    assert_eq!(a.kind, ZoneKind::Forwarder);
    // Apex NS and the transferred SOA go (a placeholder SOA takes its place), DNSSEC and DS
    // records go; the delegation below the apex stays.
    assert_eq!(
        types(&z, "s.test."),
        [
            "ns.sub.s.test. A",
            "s.test. SOA",
            "sub.s.test. NS",
            "www.s.test. A"
        ]
    );
    match &a.data.get_records(Rtype::SOA)[0].rdata {
        Rdata::Soa(s) => assert_eq!(s.rname.to_string(), "invalid."),
        r => panic!("{r:?}"),
    }
}

#[test]
fn forwarder_and_primary_both_ways() {
    let mut z = AuthZones::new();
    let fwd = ResourceRecord::parse("f.test. 0 FWD udp 192.0.2.53", &Name::root(), 0).unwrap();
    z.create_forwarder(
        &n("f.test."),
        &n("ns1.example."),
        Some((fwd.rdata, RecordInfo::new())),
    )
    .unwrap();
    z.add_record(
        &n("f.test."),
        ResourceRecord::parse("host.f.test. 60 A 192.0.2.7", &Name::root(), 0).unwrap(),
        RecordInfo::new(),
    )
    .unwrap();
    z.convert_zone(&n("f.test."), ZoneKind::Primary, &defaults())
        .unwrap();
    let a = z.apex(&n("f.test."));
    assert_eq!(a.unwrap().kind, ZoneKind::Primary);
    // FWD gone; a real SOA and NS from the defaults instead of the placeholder.
    assert_eq!(
        types(&z, "f.test."),
        ["f.test. NS", "f.test. SOA", "host.f.test. A"]
    );
    let soa = z.apex(&n("f.test.")).unwrap().soa_data().unwrap().clone();
    assert_eq!(soa.mname, n("ns1.example."));
    assert_eq!(soa.rname, n("hostadmin.f.test."));

    // And back: apex SOA and NS go, a placeholder SOA comes back.
    z.convert_zone(&n("f.test."), ZoneKind::Forwarder, &defaults())
        .unwrap();
    assert_eq!(types(&z, "f.test."), ["f.test. SOA", "host.f.test. A"]);
    assert_eq!(z.apex(&n("f.test.")).unwrap().kind, ZoneKind::Forwarder);
}

#[test]
fn refused_conversions_change_nothing() {
    let mut z = AuthZones::new();
    secondary(&mut z, false);
    let before = types(&z, "s.test.");
    for to in [
        ZoneKind::Secondary,
        ZoneKind::Stub,
        ZoneKind::Catalog,
        ZoneKind::SecondaryForwarder,
    ] {
        assert!(
            z.convert_zone(&n("s.test."), to, &defaults()).is_err(),
            "{to}"
        );
    }
    assert!(
        z.convert_zone(&n("nope.test."), ZoneKind::Primary, &defaults())
            .is_err()
    );
    assert_eq!(types(&z, "s.test."), before);
    assert_eq!(z.apex(&n("s.test.")).unwrap().kind, ZoneKind::Secondary);

    // A signed primary would lose its keys.
    let mut text = String::from("@ SOA ns1 host 1 900 300 604800 300\n@ NS ns1\n");
    text.push_str("@ DNSKEY 257 3 13 AAAA\n@ RRSIG SOA 13 2 300 20300101000000 20200101000000 1 p.test. AAAA\n@ NSEC p.test. NS SOA RRSIG NSEC DNSKEY\n");
    z.load_zone(
        &n("p.test."),
        ZoneKind::Primary,
        false,
        ZoneOptions::defaults_for(ZoneKind::Primary),
        records("p.test.", &text),
        Vec::new(),
        1,
    )
    .unwrap();
    let e = z
        .convert_zone(&n("p.test."), ZoneKind::Forwarder, &defaults())
        .unwrap_err();
    assert!(e.to_string().contains("unsign"), "{e}");
    assert_eq!(z.apex(&n("p.test.")).unwrap().kind, ZoneKind::Primary);
}

#[test]
fn conversion_table() {
    use ZoneKind::*;
    assert_eq!(conversions(Secondary), [Primary, Forwarder]);
    assert_eq!(conversions(SecondaryForwarder), [Primary, Forwarder]);
    assert_eq!(conversions(SecondaryCatalog), [Catalog]);
    assert_eq!(conversions(Primary), [Forwarder]);
    assert_eq!(conversions(Forwarder), [Primary]);
    assert!(conversions(Stub).is_empty());
    assert!(conversions(Catalog).is_empty());
}
