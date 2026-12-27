use super::*;
use crate::auth::PrimaryZoneDefaults;
use netronym_proto::{Message, Question, Rcode};

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}

fn rr(s: &str) -> ResourceRecord {
    ResourceRecord::parse(s, &Name::root(), 3600).unwrap()
}

fn soa(serial: u32) -> ResourceRecord {
    rr(&format!(
        "example. 900 SOA ns1.example. h.example. {serial} 900 300 604800 900"
    ))
}

fn ask(z: &AuthZones, name: &str, qtype: Rtype) -> Option<Message> {
    z.query(&Message::query(1, Question::new(n(name), qtype)), false)
}

fn secondary() -> AuthZones {
    let mut z = AuthZones::new();
    z.create_refreshed_zone(
        &n("example."),
        ZoneKind::Secondary,
        soa(7),
        ZoneOptions::defaults_for(ZoneKind::Secondary),
    )
    .unwrap();
    z
}

fn axfr(serial: u32, body: &[&str]) -> Vec<ResourceRecord> {
    let mut v = vec![soa(serial)];
    v.extend(body.iter().map(|s| rr(s)));
    v.push(soa(serial));
    v
}

fn serial_now(z: &AuthZones) -> u32 {
    z.apex(&n("example.")).unwrap().soa_data().unwrap().serial
}

#[test]
fn new_secondary_is_inactive_until_refreshed() {
    let mut z = secondary();
    let zone = n("example.");
    assert_eq!(serial_now(&z), 0, "serial 0 so the first refresh transfers");
    assert!(
        ask(&z, "example.", Rtype::SOA).is_none(),
        "expired zones are not authoritative"
    );
    z.set_zone_expiry(&zone, Some(now_secs() + 60)).unwrap();
    assert_eq!(
        ask(&z, "example.", Rtype::SOA).unwrap().rcode,
        Rcode::NOERROR
    );
    z.set_zone_expiry(&zone, Some(now_secs() - 1)).unwrap();
    assert!(ask(&z, "example.", Rtype::SOA).is_none());
    assert!(
        z.add_record(&zone, rr("x.example. 60 A 192.0.2.1"), RecordInfo::new())
            .is_err(),
        "secondaries are read-only"
    );
    assert!(
        z.create_refreshed_zone(
            &n("p."),
            ZoneKind::Primary,
            soa(1),
            ZoneOptions::defaults_for(ZoneKind::Primary)
        )
        .is_err()
    );
}

#[test]
fn full_transfer_replaces_zone() {
    let mut z = secondary();
    let zone = n("example.");
    z.set_zone_expiry(&zone, Some(now_secs() + 600)).unwrap();
    z.sync_zone_transfer(
        &zone,
        &axfr(
            10,
            &[
                "example. 300 NS ns1.example.",
                "example. 300 NS ns.other.",
                "ns1.example. 300 A 192.0.2.1",
                "www.example. 300 A 192.0.2.80",
                "ns.other. 300 A 192.0.2.53",
            ],
        ),
    )
    .unwrap();
    assert_eq!(serial_now(&z), 10);
    assert_eq!(ask(&z, "www.example.", Rtype::A).unwrap().answers.len(), 1);
    let ns = z.zone_name_servers(&zone, false);
    let other = ns.iter().find(|s| s.host == n("ns.other.")).unwrap();
    assert_eq!(
        other.glue,
        vec![rr("ns.other. 300 A 192.0.2.53")],
        "out-of-zone address is glue"
    );
    assert!(
        ask(&z, "ns.other.", Rtype::A).is_none(),
        "glue is not zone data"
    );

    // A second AXFR removes what is gone.
    z.sync_zone_transfer(
        &zone,
        &axfr(
            11,
            &[
                "example. 300 NS ns1.example.",
                "mail.example. 300 A 192.0.2.25",
            ],
        ),
    )
    .unwrap();
    assert_eq!(
        ask(&z, "www.example.", Rtype::A).unwrap().rcode,
        Rcode::NXDOMAIN
    );
    assert_eq!(ask(&z, "mail.example.", Rtype::A).unwrap().answers.len(), 1);
    assert!(z.apex(&zone).unwrap().history.is_empty());
    // The zone can be transferred onwards.
    assert_eq!(z.zone_transfer_records(&zone).unwrap().len(), 4);

    for bad in [
        vec![soa(12)],
        vec![soa(12), rr("a.example. 300 A 192.0.2.1"), soa(13)],
        vec![rr("a.example. 300 A 192.0.2.1"), soa(12)],
    ] {
        assert!(z.sync_zone_transfer(&zone, &bad).is_err());
    }
    assert_eq!(serial_now(&z), 11, "failed transfers change nothing");
    // CNAME conflicts reject the transfer without touching the zone.
    assert!(
        z.sync_zone_transfer(
            &zone,
            &axfr(
                12,
                &["c.example. 300 CNAME x.", "c.example. 300 A 192.0.2.1"]
            )
        )
        .is_err()
    );
    assert_eq!(ask(&z, "mail.example.", Rtype::A).unwrap().answers.len(), 1);
}

#[test]
fn incremental_transfer() {
    let mut z = secondary();
    let zone = n("example.");
    z.set_zone_expiry(&zone, Some(now_secs() + 600)).unwrap();
    z.sync_zone_transfer(
        &zone,
        &axfr(
            10,
            &[
                "example. 300 NS ns.other.",
                "a.example. 300 A 192.0.2.1",
                "ns.other. 300 A 192.0.2.53",
            ],
        ),
    )
    .unwrap();
    let ixfr = vec![
        soa(12),
        soa(10),
        rr("a.example. 300 A 192.0.2.1"),
        rr("ns.other. 300 A 192.0.2.53"),
        soa(11),
        rr("b.example. 300 A 192.0.2.2"),
        soa(11),
        soa(12),
        rr("c.example. 300 A 192.0.2.3"),
        rr("ns.other. 300 A 192.0.2.54"),
        soa(12),
    ];
    assert!(z.sync_incremental_transfer(&zone, &ixfr).unwrap());
    assert_eq!(serial_now(&z), 12);
    assert_eq!(
        ask(&z, "a.example.", Rtype::A).unwrap().rcode,
        Rcode::NXDOMAIN
    );
    assert_eq!(ask(&z, "b.example.", Rtype::A).unwrap().answers.len(), 1);
    assert_eq!(ask(&z, "c.example.", Rtype::A).unwrap().answers.len(), 1);
    assert_eq!(
        z.zone_name_servers(&zone, false)[0].glue,
        vec![rr("ns.other. 300 A 192.0.2.54")],
        "glue replaced"
    );
    // The history is kept, so this secondary can serve IXFR itself.
    assert_eq!(z.apex(&zone).unwrap().history.len(), ixfr.len() - 2);
    let x = z.incremental_transfer_records(&zone, &soa(10)).unwrap();
    assert!(x.len() > 2 && x[1] == soa(10));

    // Not chaining from the current serial: error (the caller falls back to AXFR).
    let stale = vec![soa(20), soa(15), soa(20), soa(20)];
    assert!(z.sync_incremental_transfer(&zone, &stale).is_err());
    assert_eq!(serial_now(&z), 12);
    // AXFR-form answer to an IXFR.
    assert!(
        !z.sync_incremental_transfer(&zone, &axfr(30, &["d.example. 300 A 192.0.2.4"]))
            .unwrap()
    );
    assert_eq!(serial_now(&z), 30);
    assert_eq!(
        ask(&z, "c.example.", Rtype::A).unwrap().rcode,
        Rcode::NXDOMAIN
    );
}

#[test]
fn stub_zone_answers_with_referral() {
    let mut z = AuthZones::new();
    let zone = n("example.");
    z.create_refreshed_zone(
        &zone,
        ZoneKind::Stub,
        soa(1),
        ZoneOptions::defaults_for(ZoneKind::Stub),
    )
    .unwrap();
    z.set_zone_expiry(&zone, Some(now_secs() + 600)).unwrap();
    z.sync_stub(
        &zone,
        soa(5),
        &[
            rr("example. 300 NS ns1.example."),
            rr("example. 300 NS ns.other."),
            rr("x. 300 NS bogus."),
        ],
        &[rr("ns1.example. 300 A 192.0.2.1")],
    )
    .unwrap();
    for (name, qtype) in [
        ("www.example.", Rtype::A),
        ("example.", Rtype::SOA),
        ("example.", Rtype::NS),
    ] {
        let r = ask(&z, name, qtype).unwrap();
        assert!(!r.header.aa, "{name}");
        assert!(r.answers.is_empty());
        assert_eq!(r.authority.len(), 2);
        assert_eq!(r.additional, vec![rr("ns1.example. 300 A 192.0.2.1")]);
    }
    let closest = z
        .query_closest_delegation(&Message::query(
            1,
            Question::new(n("a.b.example."), Rtype::A),
        ))
        .unwrap();
    assert_eq!(closest.authority.len(), 2);
    assert!(z.sync_stub(&zone, soa(6), &[], &[]).is_err());
    // A primary zone is not a stub.
    let mut p = AuthZones::new();
    p.create_primary(&zone, &PrimaryZoneDefaults::default())
        .unwrap();
    assert!(
        p.sync_stub(&zone, soa(6), &[rr("example. 300 NS ns1.example.")], &[])
            .is_err()
    );
}

#[test]
fn secondary_soa_expire_option() {
    use netronym_proto::edns::{Edns, EdnsOption};
    let mut z = secondary();
    let zone = n("example.");
    z.set_zone_expiry(&zone, Some(now_secs() + 1000)).unwrap();
    let mut q = Message::query(1, Question::new(zone, Rtype::SOA));
    q.edns = Some(Edns {
        options: vec![EdnsOption::Expire(None)],
        ..Edns::default()
    });
    let r = z.query(&q, false).unwrap();
    let opts = r.edns.unwrap().options;
    assert!(
        matches!(opts.as_slice(), [EdnsOption::Expire(Some(v))] if (998..=1000).contains(v)),
        "{opts:?}"
    );
}
