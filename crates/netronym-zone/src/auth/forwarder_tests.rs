//! Conditional forwarder and secondary forwarder zones.

use super::*;
use crate::record::RecordInfo;
use netronym_proto::Question;

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}

fn rr(s: &str) -> ResourceRecord {
    ResourceRecord::parse(s, &Name::root(), 3600).unwrap()
}

fn fwd(text: &str) -> Rdata {
    rr(&format!("x. 0 FWD {text}")).rdata
}

fn ask(z: &AuthZones, name: &str, qtype: Rtype) -> Message {
    z.query(&Message::query(7, Question::new(n(name), qtype)), false)
        .unwrap_or_else(|| panic!("no authority for {name}"))
}

fn first_type(m: &Message) -> Option<Rtype> {
    m.authority.first().map(|r| r.rtype)
}

fn zone() -> AuthZones {
    let mut z = AuthZones::new();
    z.create_forwarder(
        &n("corp."),
        &n("dns1.example."),
        Some((fwd("Udp 192.0.2.53"), RecordInfo::with_comments("main"))),
    )
    .unwrap();
    let zn = n("corp.");
    for r in [
        "www.corp. 300 A 192.0.2.80",
        "lab.corp. 0 FWD Tcp 192.0.2.54",
        "ns.dc.corp. 300 A 192.0.2.99",
        "dc.corp. 300 NS ns.dc.corp.",
    ] {
        z.add_record(&zn, rr(r), RecordInfo::new()).unwrap();
    }
    z
}

#[test]
fn placeholder_soa_and_apex_fwd() {
    let z = zone();
    let apex = z.apex(&n("corp.")).unwrap();
    assert_eq!(apex.kind, ZoneKind::Forwarder);
    let soa = apex.soa_data().unwrap();
    assert_eq!(
        (
            soa.mname.to_string().as_str(),
            soa.rname.to_string().as_str(),
            soa.serial
        ),
        ("dns1.example.", "invalid.", 5),
        "serial 1, then one increment per added record"
    );
    // The SOA is not answered: the question is forwarded instead.
    let m = ask(&z, "corp.", Rtype::SOA);
    assert!(m.answers.is_empty());
    assert_eq!(first_type(&m), Some(Rtype::FWD));
    assert!(!m.header.aa);
}

#[test]
fn names_without_data_are_forwarded() {
    let z = zone();
    // Data in the zone answers authoritatively.
    let m = ask(&z, "www.corp.", Rtype::A);
    assert_eq!(m.answers.len(), 1);
    // NODATA: the apex forwarder.
    let m = ask(&z, "www.corp.", Rtype::AAAA);
    assert_eq!(first_type(&m), Some(Rtype::FWD));
    assert_eq!(m.authority[0].name, n("corp."));
    // Unknown name: the apex forwarder, never NXDOMAIN.
    let m = ask(&z, "nope.corp.", Rtype::A);
    assert_eq!(
        (m.rcode, first_type(&m)),
        (Rcode::NOERROR, Some(Rtype::FWD))
    );
    // A sub domain FWD record applies to its names.
    let m = ask(&z, "host.lab.corp.", Rtype::A);
    assert_eq!(m.authority[0].name, n("lab.corp."));
    assert_eq!(m.authority[0].rdata, fwd("Tcp 192.0.2.54"));
    let m = ask(&z, "lab.corp.", Rtype::TXT);
    assert_eq!(m.authority[0].name, n("lab.corp."));
}

#[test]
fn delegations_still_refer() {
    let z = zone();
    let m = ask(&z, "host.dc.corp.", Rtype::A);
    assert_eq!(first_type(&m), Some(Rtype::NS));
    assert_eq!(m.additional.len(), 1, "glue for ns.dc.corp.");
}

#[test]
fn apex_ns_makes_a_referral() {
    let mut z = zone();
    z.add_record(
        &n("corp."),
        rr("corp. 300 NS ns.dc.corp."),
        RecordInfo::new(),
    )
    .unwrap();
    let m = ask(&z, "nope.corp.", Rtype::A);
    assert_eq!(first_type(&m), Some(Rtype::NS));
}

#[test]
fn edit_rules() {
    let mut z = zone();
    let zn = n("corp.");
    assert!(
        z.add_record(&zn, rr("corp. 300 CNAME x.example."), RecordInfo::new())
            .is_err()
    );
    assert!(
        z.add_record(&zn, rr("sub.corp. 300 DS 1 13 2 0011"), RecordInfo::new())
            .is_err(),
        "no DNSSEC records in forwarder zones"
    );
    // An SOA keeps the placeholder RNAME and TTL 0.
    z.set_records(
        &zn,
        vec![(
            rr("corp. 600 SOA ns.example. admin.example. 50 900 300 604800 900"),
            RecordInfo::new(),
        )],
    )
    .unwrap();
    let apex = z.apex(&zn).unwrap();
    assert_eq!(apex.soa().unwrap().ttl, 0);
    let soa = apex.soa_data().unwrap();
    assert_eq!(
        (soa.rname.to_string().as_str(), soa.serial),
        ("invalid.", 50)
    );
    // Primary zones reject FWD records.
    let mut p = AuthZones::new();
    p.create_primary(&n("p."), &PrimaryZoneDefaults::default())
        .unwrap();
    assert!(
        p.add_record(&n("p."), rr("x.p. 0 FWD Udp 192.0.2.1"), RecordInfo::new())
            .is_err()
    );
}

#[test]
fn edits_are_transferable() {
    let mut z = zone();
    let zn = n("corp.");
    let before = z.apex(&zn).unwrap().soa_data().unwrap().serial;
    z.delete_record(&zn, &n("www.corp."), Rtype::A, &rr("x. A 192.0.2.80").rdata)
        .unwrap();
    assert_eq!(z.apex(&zn).unwrap().soa_data().unwrap().serial, before + 1);
    let records = z.zone_transfer_records(&zn).unwrap();
    assert!(records.iter().any(|r| r.rtype == Rtype::FWD));
    assert!(!z.apex(&zn).unwrap().history.is_empty());
}

#[test]
fn secondary_forwarder_keeps_no_history() {
    let mut z = AuthZones::new();
    let zn = n("corp.");
    z.create_refreshed_zone(
        &zn,
        ZoneKind::SecondaryForwarder,
        placeholder_soa(&zn, &n("dns2.example."), 0).unwrap(),
        crate::options::ZoneOptions::defaults_for(ZoneKind::SecondaryForwarder),
    )
    .unwrap();
    let soa = |s: u32| {
        rr(&format!(
            "corp. 0 SOA dns1.example. invalid. {s} 900 300 604800 900"
        ))
    };
    z.sync_zone_transfer(&zn, &[soa(3), rr("corp. 0 FWD Udp 192.0.2.53"), soa(3)])
        .unwrap();
    z.set_zone_expiry(&zn, Some(crate::record::now_secs() + 60))
        .unwrap();
    let m = ask(&z, "a.corp.", Rtype::A);
    assert_eq!(first_type(&m), Some(Rtype::FWD));
    let ixfr = [
        soa(4),
        soa(3),
        soa(4),
        rr("lab.corp. 0 FWD Tcp 192.0.2.54"),
        soa(4),
    ];
    assert!(z.sync_incremental_transfer(&zn, &ixfr).unwrap());
    assert!(z.apex(&zn).unwrap().history.is_empty());
    let m = ask(&z, "x.lab.corp.", Rtype::A);
    assert_eq!(m.authority[0].name, n("lab.corp."));
    let m = ask(&z, "corp.", Rtype::SOA);
    assert!(m.answers.is_empty(), "the placeholder SOA is not answered");
}
