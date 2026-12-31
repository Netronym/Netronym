use super::*;
use netronym_proto::{Message, Question, Rcode};

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}

fn rr(s: &str) -> ResourceRecord {
    ResourceRecord::parse(s, &Name::root(), 3600).unwrap()
}

fn with(s: &str) -> (ResourceRecord, RecordInfo) {
    (rr(s), RecordInfo::new())
}

fn zones() -> AuthZones {
    let mut z = AuthZones::new();
    z.create_primary(
        &n("example."),
        &PrimaryZoneDefaults {
            server_domain: n("ns1.example."),
            ..PrimaryZoneDefaults::default()
        },
    )
    .unwrap();
    z
}

fn serial(z: &AuthZones) -> u32 {
    z.apex(&n("example.")).unwrap().soa_data().unwrap().serial
}

fn ask(z: &AuthZones, name: &str, qtype: Rtype) -> Message {
    z.query(&Message::query(1, Question::new(n(name), qtype)), false)
        .unwrap()
}

#[test]
fn create_primary_defaults() {
    let z = zones();
    let apex = z.apex(&n("example.")).unwrap();
    assert_eq!(apex.kind, ZoneKind::Primary);
    let soa = apex.soa_data().unwrap();
    assert_eq!(soa.mname, n("ns1.example."));
    assert_eq!(soa.rname, n("hostadmin.example."));
    assert_eq!(
        (soa.serial, soa.refresh, soa.retry, soa.expire, soa.minimum),
        (1, 900, 300, 604_800, 900)
    );
    assert_eq!(apex.data.get_records(Rtype::NS)[0].ttl, 14_400);
    assert_eq!(
        apex.options.zone_transfer,
        crate::options::TransferAccess::AllowOnlyZoneNameServers
    );
    let mut z = z;
    assert_eq!(
        z.create_primary(&n("example."), &PrimaryZoneDefaults::default()),
        Err(ZoneError::Exists(n("example.")))
    );
}

#[test]
fn add_update_delete_with_serial_and_history() {
    let mut z = zones();
    let zone = n("example.");
    assert!(
        z.add_record(&zone, rr("www.example. 300 A 192.0.2.1"), RecordInfo::new())
            .unwrap()
    );
    assert_eq!(serial(&z), 2);
    assert!(
        !z.add_record(&zone, rr("www.example. 300 A 192.0.2.1"), RecordInfo::new())
            .unwrap(),
        "identical record"
    );
    assert_eq!(serial(&z), 2);
    // A TTL change rewrites the whole RRset.
    assert!(
        z.add_record(&zone, rr("www.example. 600 A 192.0.2.2"), RecordInfo::new())
            .unwrap()
    );
    assert_eq!(serial(&z), 3);
    assert!(
        z.get_rrset(&zone, &n("www.example."), Rtype::A)
            .unwrap()
            .records()
            .iter()
            .all(|r| r.ttl == 600)
    );
    assert_eq!(ask(&z, "www.example.", Rtype::A).answers.len(), 2);

    z.update_record(
        &zone,
        &rr("www.example. 600 A 192.0.2.2"),
        rr("www.example. 600 A 192.0.2.3"),
        RecordInfo::new(),
    )
    .unwrap();
    let addrs: Vec<String> = z
        .get_rrset(&zone, &n("www.example."), Rtype::A)
        .unwrap()
        .records()
        .iter()
        .map(|r| r.rdata.to_string())
        .collect();
    assert_eq!(addrs, ["192.0.2.1", "192.0.2.3"]);

    // Renaming moves the record and removes the empty name.
    z.update_record(
        &zone,
        &rr("www.example. 600 A 192.0.2.3"),
        rr("web.example. 600 A 192.0.2.3"),
        RecordInfo::new(),
    )
    .unwrap();
    assert_eq!(ask(&z, "web.example.", Rtype::A).answers.len(), 1);

    assert!(
        z.delete_record(
            &zone,
            &n("web.example."),
            Rtype::A,
            &rr("x. A 192.0.2.3").rdata
        )
        .unwrap()
    );
    assert_eq!(
        ask(&z, "web.example.", Rtype::A).rcode,
        Rcode::NXDOMAIN,
        "empty name removed"
    );
    assert!(
        !z.delete_record(
            &zone,
            &n("web.example."),
            Rtype::A,
            &rr("x. A 192.0.2.3").rdata
        )
        .unwrap()
    );
    assert!(
        z.delete_records(&zone, &n("www.example."), Rtype::A)
            .unwrap()
    );
    let s = serial(&z);

    // History holds one difference sequence per change: old SOA, deletions, new SOA, additions.
    let h = &z.apex(&zone).unwrap().history;
    let soas: Vec<u32> = h
        .iter()
        .filter_map(|e| match &e.record.rdata {
            Rdata::Soa(s) => Some(s.serial),
            _ => None,
        })
        .collect();
    assert_eq!(soas.len() as u32, 2 * (s - 1));
    assert_eq!(soas.first(), Some(&1));
    assert_eq!(soas.last(), Some(&s));
    assert_eq!(
        h[2].record,
        rr("www.example. 300 A 192.0.2.1"),
        "first sequence: SOA 1, SOA 2, added A"
    );
}

#[test]
fn set_records_and_soa() {
    let mut z = zones();
    let zone = n("example.");
    z.set_records(&zone, vec![with("alias.example. 300 CNAME www.example.")])
        .unwrap();
    assert_eq!(
        z.add_record(
            &zone,
            rr("alias.example. 300 A 192.0.2.1"),
            RecordInfo::new()
        ),
        Err(ZoneError::CnameConflict(n("alias.example.")))
    );
    assert!(
        z.set_records(&zone, vec![with("example. 300 CNAME x.example.")])
            .is_err(),
        "no CNAME at apex"
    );
    assert!(
        z.set_records(
            &zone,
            vec![with(
                "x.example. 300 RRSIG A 8 2 300 20300101000000 20200101000000 1 example. AAAA"
            )]
        )
        .is_err()
    );
    assert!(
        z.add_record(
            &zone,
            rr("x.example. 700000 A 192.0.2.1"),
            RecordInfo::new()
        )
        .is_err(),
        "TTL above SOA expire"
    );
    assert!(
        z.set_records(
            &zone,
            vec![
                with("x.example. 300 A 192.0.2.1"),
                with("y.example. 300 A 192.0.2.1")
            ]
        )
        .is_err()
    );

    // A new SOA keeps the higher serial and the date scheme flag; history gets one sequence.
    let before = serial(&z);
    z.set_records(
        &zone,
        vec![with(
            "example. 300 SOA ns1.example. admin.example. 500 3600 600 86400 60",
        )],
    )
    .unwrap();
    assert_eq!(serial(&z), 500);
    z.set_records(
        &zone,
        vec![with(
            "example. 300 SOA ns1.example. admin.example. 1 3600 600 86400 60",
        )],
    )
    .unwrap();
    assert_eq!(serial(&z), 501, "lower serial just increments");
    assert!(before < 500);
    assert!(
        z.set_records(
            &zone,
            vec![with(
                "example. 300 SOA ns1.example. a.example. 1 100 600 86400 60"
            )]
        )
        .is_err(),
        "retry > refresh"
    );
    assert!(
        z.set_records(
            &zone,
            vec![with(
                "example. 90000 SOA ns1.example. a.example. 1 3600 600 86400 60"
            )]
        )
        .is_err(),
        "ttl > expire"
    );
    assert!(z.delete_records(&zone, &zone, Rtype::SOA).is_err());

    z.set_soa_serial(&zone, 7).unwrap();
    assert_eq!(serial(&z), 7);
    assert!(z.apex(&zone).unwrap().history.is_empty());
}

#[test]
fn disabled_records_and_names() {
    let mut z = zones();
    let zone = n("example.");
    let off = RecordInfo {
        disabled: true,
        ..RecordInfo::new()
    };
    z.add_record(&zone, rr("a.example. 300 A 192.0.2.1"), off.clone())
        .unwrap();
    // Every record at the name is disabled: the name acts as missing, yet stays an ENT parent.
    assert_eq!(ask(&z, "a.example.", Rtype::A).answers.len(), 0);
    z.add_record(&zone, rr("a.example. 300 TXT on"), RecordInfo::new())
        .unwrap();
    assert_eq!(
        ask(&z, "a.example.", Rtype::A).answers.len(),
        0,
        "the A record is still disabled"
    );
    assert_eq!(ask(&z, "a.example.", Rtype::TXT).answers.len(), 1);
    // Disabled records do not enter the IXFR history.
    let h = &z.apex(&zone).unwrap().history;
    assert!(!h.iter().any(|e| e.record.rtype == Rtype::A));

    // A disabled NS does not make a delegation.
    z.add_record(&zone, rr("sub.example. 300 NS ns.other."), off)
        .unwrap();
    assert_eq!(ask(&z, "x.sub.example.", Rtype::A).rcode, Rcode::NXDOMAIN);

    z.set_zone_disabled(&zone, true).unwrap();
    assert!(
        z.query(
            &Message::query(1, Question::new(n("a.example."), Rtype::TXT)),
            false
        )
        .is_none()
    );
}

#[test]
fn glue_with_ns_records() {
    let mut z = zones();
    let zone = n("example.");
    let info = RecordInfo {
        glue: vec![rr("ns.sub.example. 300 A 192.0.2.53")],
        ..RecordInfo::new()
    };
    z.add_record(&zone, rr("sub.example. 300 NS ns.sub.example."), info)
        .unwrap();
    let r = ask(&z, "www.sub.example.", Rtype::A);
    assert_eq!(r.authority.len(), 1);
    assert_eq!(r.additional, vec![rr("ns.sub.example. 300 A 192.0.2.53")]);
    // Glue goes into the history with its NS.
    assert!(
        z.apex(&zone)
            .unwrap()
            .history
            .iter()
            .any(|e| e.record.rtype == Rtype::A)
    );
}

#[test]
fn child_zone_boundaries() {
    let mut z = zones();
    z.create_primary(&n("child.example."), &PrimaryZoneDefaults::default())
        .unwrap();
    let parent = n("example.");
    // The parent may hold the delegation at the child apex, but nothing below it.
    z.add_record(
        &parent,
        rr("child.example. 300 NS ns1.example."),
        RecordInfo::new(),
    )
    .unwrap();
    assert!(matches!(
        z.add_record(
            &parent,
            rr("www.child.example. 300 A 192.0.2.1"),
            RecordInfo::new()
        ),
        Err(ZoneError::OutOfZone(..))
    ));
    assert!(matches!(
        z.add_record(&parent, rr("www.other. 300 A 192.0.2.1"), RecordInfo::new()),
        Err(ZoneError::OutOfZone(..))
    ));
    z.add_record(
        &n("child.example."),
        rr("www.child.example. 300 A 192.0.2.9"),
        RecordInfo::new(),
    )
    .unwrap();
    assert_eq!(ask(&z, "www.child.example.", Rtype::A).answers.len(), 1);
    assert_eq!(
        z.zone_owner_names(&parent),
        vec![parent.clone(), n("child.example.")]
    );
}

#[test]
fn import_records_modes() {
    let mut z = zones();
    let zone = n("example.");
    z.add_record(
        &zone,
        rr("keep.example. 300 A 192.0.2.1"),
        RecordInfo::new(),
    )
    .unwrap();
    z.import_records(
        &zone,
        vec![
            with("keep.example. 300 A 192.0.2.2"),
            with("new.example. 300 TXT hi"),
        ],
        false,
        false,
        false,
    )
    .unwrap();
    assert_eq!(
        z.get_rrset(&zone, &n("keep.example."), Rtype::A)
            .unwrap()
            .len(),
        2,
        "merged"
    );
    z.import_records(
        &zone,
        vec![with("keep.example. 300 A 192.0.2.3")],
        true,
        false,
        false,
    )
    .unwrap();
    assert_eq!(
        z.get_rrset(&zone, &n("keep.example."), Rtype::A)
            .unwrap()
            .len(),
        1,
        "RRset replaced"
    );
    assert!(
        z.get_rrset(&zone, &n("new.example."), Rtype::TXT).is_some(),
        "other RRsets kept"
    );
    z.import_records(
        &zone,
        vec![
            with("example. 300 SOA ns1.example. admin.example. 2024010101 3600 600 86400 60"),
            with("only.example. 300 A 192.0.2.4"),
        ],
        false,
        true,
        true,
    )
    .unwrap();
    assert!(
        z.get_rrset(&zone, &n("new.example."), Rtype::TXT).is_none(),
        "zone overwritten"
    );
    assert!(
        z.get_rrset(&zone, &zone, Rtype::NS).is_none(),
        "NS deleted with the rest"
    );
    assert_eq!(serial(&z), 2_024_010_101, "serial taken as-is");
    assert!(z.apex(&zone).unwrap().history.is_empty());
}

#[test]
fn record_expiry() {
    let mut z = zones();
    let zone = n("example.");
    let info = RecordInfo {
        expiry_ttl: 60,
        ..RecordInfo::new()
    };
    let now = now_secs();
    z.add_record(&zone, rr("tmp.example. 300 A 192.0.2.1"), info)
        .unwrap();
    z.add_record(
        &zone,
        rr("perm.example. 300 A 192.0.2.2"),
        RecordInfo::new(),
    )
    .unwrap();
    let next = z.next_record_expiry(now).unwrap();
    assert!((59..=60).contains(&next), "{next}");
    assert!(z.expire_records(now + 30).is_empty(), "not due");
    assert_eq!(z.expire_records(now + 61), vec![zone.clone()]);
    assert_eq!(ask(&z, "tmp.example.", Rtype::A).rcode, Rcode::NXDOMAIN);
    assert_eq!(ask(&z, "perm.example.", Rtype::A).answers.len(), 1);
    assert_eq!(z.next_record_expiry(now), None);
}

#[test]
fn history_cleanup() {
    let mut z = zones();
    let zone = n("example.");
    z.add_record(&zone, rr("a.example. 300 A 192.0.2.1"), RecordInfo::new())
        .unwrap();
    z.add_record(&zone, rr("b.example. 300 A 192.0.2.1"), RecordInfo::new())
        .unwrap();
    // Age the first sequence beyond refresh + retry + 300.
    let a = z.apex_zone_mut(&zone).unwrap();
    let old = now_secs() - 900 - 300 - 301;
    for e in a.history.iter_mut().take(3) {
        e.deleted_on = old;
    }
    z.add_record(&zone, rr("c.example. 300 A 192.0.2.1"), RecordInfo::new())
        .unwrap();
    let h = &z.apex(&zone).unwrap().history;
    assert_eq!(h.len(), 6, "two sequences of SOA, SOA, A remain");
    assert!(matches!(&h[0].record.rdata, Rdata::Soa(s) if s.serial == 2));
}

#[test]
fn load_zone_validates_and_restores() {
    let mut z = AuthZones::new();
    let zone = n("example.");
    let recs = vec![
        with("example. 300 SOA ns1.example. admin.example. 9 3600 600 86400 60"),
        with("www.example. 300 A 192.0.2.1"),
        with("www.example. 300 A 192.0.2.2"),
    ];
    z.load_zone(
        &zone,
        ZoneKind::Primary,
        false,
        ZoneOptions::defaults_for(ZoneKind::Primary),
        recs,
        Vec::new(),
        1234,
    )
    .unwrap();
    assert_eq!(serial(&z), 9, "loading does not bump the serial");
    assert_eq!(z.apex(&zone).unwrap().last_modified, 1234);
    assert_eq!(ask(&z, "www.example.", Rtype::A).answers.len(), 2);
    let bad = vec![
        with("example. 300 SOA ns1.example. a.example. 1 2 3 4 5"),
        with("www.other. 300 A 192.0.2.1"),
    ];
    assert!(
        z.load_zone(
            &n("x."),
            ZoneKind::Primary,
            false,
            ZoneOptions::defaults_for(ZoneKind::Primary),
            bad,
            Vec::new(),
            0
        )
        .is_err()
    );
    assert!(z.apex(&n("x.")).is_none());
    let conflict = vec![
        with("x. 300 SOA ns1.x. a.x. 1 2 3 4 5"),
        with("c.x. 300 CNAME a.x."),
        with("c.x. 300 A 192.0.2.1"),
    ];
    assert!(
        z.load_zone(
            &n("x."),
            ZoneKind::Primary,
            false,
            ZoneOptions::defaults_for(ZoneKind::Primary),
            conflict,
            Vec::new(),
            0
        )
        .is_err()
    );
    assert!(
        z.apex(&n("x.")).is_none(),
        "failed load leaves nothing behind"
    );
    assert!(z.tree.get(&n("c.x.")).is_none());
}

#[test]
fn only_primary_zones_are_editable_for_now() {
    let mut z = AuthZones::new();
    let zone = n("sec.");
    z.load_zone(
        &zone,
        ZoneKind::Secondary,
        false,
        ZoneOptions::defaults_for(ZoneKind::Secondary),
        vec![with("sec. 300 SOA ns.sec. a.sec. 1 2 3 4 5")],
        Vec::new(),
        0,
    )
    .unwrap();
    assert!(
        z.add_record(&zone, rr("a.sec. 300 A 192.0.2.1"), RecordInfo::new())
            .is_err()
    );
}

#[test]
fn changes_are_captured_for_the_history_without_serial_bumps() {
    let mut z = zones();
    let zone = n("example.");
    // Nothing is kept unless a capture was started.
    z.add_record(&zone, rr("a.example. 300 A 192.0.2.9"), RecordInfo::new())
        .unwrap();
    assert!(z.take_capture().is_empty());

    z.begin_capture();
    z.add_record(&zone, rr("www.example. 300 A 192.0.2.1"), RecordInfo::new())
        .unwrap();
    z.update_record(
        &zone,
        &rr("www.example. 300 A 192.0.2.1"),
        rr("www.example. 300 A 192.0.2.2"),
        RecordInfo::new(),
    )
    .unwrap();
    z.delete_records(&zone, &n("a.example."), Rtype::A).unwrap();
    let mut off = RecordInfo::new();
    off.disabled = true;
    z.add_record(&zone, rr("off.example. 300 A 192.0.2.7"), off)
        .unwrap();
    // set_records replaces an RRset.
    z.set_records(&zone, vec![with("tool.example. 300 TXT \"one\"")])
        .unwrap();
    let captured = z.take_capture();
    assert_eq!(captured.len(), 1);
    let c = &captured[0];
    assert_eq!(c.zone, zone);
    assert_eq!(
        c.added,
        [
            "www.example. 300 IN A 192.0.2.1",
            "www.example. 300 IN A 192.0.2.2",
            "off.example. 300 IN A 192.0.2.7 ; disabled",
            "tool.example. 300 IN TXT \"one\"",
        ]
    );
    assert_eq!(
        c.removed,
        [
            "www.example. 300 IN A 192.0.2.1",
            "a.example. 300 IN A 192.0.2.9",
        ]
    );
    assert!(
        !c.added.iter().chain(&c.removed).any(|l| l.contains("SOA")),
        "the serial bump is not a change"
    );
    // Capturing stopped.
    z.add_record(&zone, rr("b.example. 300 A 192.0.2.8"), RecordInfo::new())
        .unwrap();
    assert!(z.take_capture().is_empty());
}
