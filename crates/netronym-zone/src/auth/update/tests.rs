use super::*;
use crate::options::{ZoneKind, ZoneOptions};

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}

fn rr(s: &str) -> ResourceRecord {
    ResourceRecord::parse(s, &Name::root(), 3600).unwrap()
}

fn with_class(mut r: ResourceRecord, class: Rclass) -> ResourceRecord {
    r.class = class;
    r.ttl = 0;
    r
}

/// An empty-RDATA record of `class` (as decoded from the wire).
fn empty(name: &str, rtype: Rtype, class: Rclass) -> ResourceRecord {
    ResourceRecord::with_type(n(name), rtype, class, 0, Rdata::Unknown(Vec::new()))
}

fn zone() -> AuthZones {
    let mut z = AuthZones::new();
    let records = [
        "example. 900 SOA ns1.example. h.example. 10 900 300 604800 900",
        "example. 3600 NS ns1.example.",
        "ns1.example. 3600 A 192.0.2.1",
        "www.example. 300 A 192.0.2.10",
        "www.example. 300 A 192.0.2.11",
        "alias.example. 300 CNAME www.example.",
        "txt.example. 300 TXT \"hello\"",
    ]
    .iter()
    .map(|s| (rr(s), RecordInfo::new()))
    .collect();
    z.load_zone(
        &n("example."),
        ZoneKind::Primary,
        false,
        ZoneOptions::defaults_for(ZoneKind::Primary),
        records,
        Vec::new(),
        0,
    )
    .unwrap();
    z
}

fn zn() -> Name {
    n("example.")
}

fn serial(z: &AuthZones) -> u32 {
    z.apex(&zn()).unwrap().soa_data().unwrap().serial
}

fn rdatas(z: &AuthZones, name: &str, rtype: Rtype) -> Vec<String> {
    z.get_rrset(&zn(), &n(name), rtype)
        .map(|s| s.records().iter().map(|r| r.rdata.to_string()).collect())
        .unwrap_or_default()
}

fn update(z: &mut AuthZones, updates: &[ResourceRecord]) -> Result<bool, ZoneError> {
    z.prescan_update(&zn(), updates).unwrap();
    z.apply_update(&zn(), updates, &[], "test")
}

#[test]
fn prerequisites() {
    let z = zone();
    let check = |p: Vec<ResourceRecord>| z.check_update_prerequisites(&zn(), &p);
    assert_eq!(check(vec![]), Ok(()));
    assert_eq!(
        check(vec![rr("www.example. 1 A 192.0.2.10")]),
        Err(Rcode::FORMERR)
    );
    assert_eq!(
        check(vec![empty("www.other.", Rtype::A, Rclass::ANY)]),
        Err(Rcode::NOTZONE)
    );
    // Name is in use / not in use.
    assert_eq!(
        check(vec![empty("www.example.", Rtype::ANY, Rclass::ANY)]),
        Ok(())
    );
    assert_eq!(
        check(vec![empty("no.example.", Rtype::ANY, Rclass::ANY)]),
        Err(Rcode::NXDOMAIN)
    );
    assert_eq!(
        check(vec![empty("no.example.", Rtype::ANY, Rclass::NONE)]),
        Ok(())
    );
    assert_eq!(
        check(vec![empty("www.example.", Rtype::ANY, Rclass::NONE)]),
        Err(Rcode::YXDOMAIN)
    );
    // RRset exists / does not exist (value independent).
    assert_eq!(
        check(vec![empty("www.example.", Rtype::A, Rclass::ANY)]),
        Ok(())
    );
    assert_eq!(
        check(vec![empty("www.example.", Rtype::MX, Rclass::ANY)]),
        Err(Rcode::NXRRSET)
    );
    assert_eq!(
        check(vec![empty("www.example.", Rtype::MX, Rclass::NONE)]),
        Ok(())
    );
    assert_eq!(
        check(vec![empty("www.example.", Rtype::A, Rclass::NONE)]),
        Err(Rcode::YXRRSET)
    );
    // Class ANY/NONE prerequisites carry no RDATA.
    assert_eq!(
        check(vec![with_class(
            rr("www.example. 0 A 192.0.2.10"),
            Rclass::ANY
        )]),
        Err(Rcode::FORMERR)
    );
    // RRset exists (value dependent): the whole RRset must match.
    let a10 = rr("www.example. 0 A 192.0.2.10");
    let a11 = rr("www.example. 0 A 192.0.2.11");
    let a12 = rr("www.example. 0 A 192.0.2.12");
    assert_eq!(check(vec![a11.clone(), a10.clone()]), Ok(()));
    assert_eq!(check(vec![a10.clone()]), Err(Rcode::NXRRSET));
    assert_eq!(check(vec![a10, a12]), Err(Rcode::NXRRSET));
    assert_eq!(
        check(vec![with_class(a11, Rclass::CH)]),
        Err(Rcode::FORMERR)
    );
}

#[test]
fn prescan() {
    let z = zone();
    let scan = |u: Vec<ResourceRecord>| z.prescan_update(&zn(), &u);
    assert_eq!(scan(vec![rr("new.example. 300 A 192.0.2.5")]), Ok(()));
    assert_eq!(
        scan(vec![rr("new.other. 300 A 192.0.2.5")]),
        Err(Rcode::NOTZONE)
    );
    assert_eq!(
        scan(vec![empty("new.example.", Rtype::A, Rclass::IN)]),
        Err(Rcode::FORMERR)
    );
    assert_eq!(
        scan(vec![empty("www.example.", Rtype::AXFR, Rclass::ANY)]),
        Err(Rcode::FORMERR)
    );
    assert_eq!(
        scan(vec![empty("www.example.", Rtype::ANY, Rclass::ANY)]),
        Ok(())
    );
    let mut ttl = empty("www.example.", Rtype::A, Rclass::ANY);
    ttl.ttl = 5;
    assert_eq!(scan(vec![ttl]), Err(Rcode::FORMERR));
    assert_eq!(
        scan(vec![empty("www.example.", Rtype::A, Rclass::NONE)]),
        Err(Rcode::FORMERR)
    );
    assert_eq!(
        scan(vec![with_class(
            rr("www.example. 0 A 192.0.2.10"),
            Rclass::NONE
        )]),
        Ok(())
    );
    assert_eq!(
        scan(vec![with_class(
            rr("www.example. 0 A 192.0.2.10"),
            Rclass::HS
        )]),
        Err(Rcode::FORMERR)
    );
}

#[test]
fn one_update_is_one_change() {
    let mut z = zone();
    let updates = [
        rr("new.example. 300 A 192.0.2.5"),
        with_class(rr("www.example. 0 A 192.0.2.10"), Rclass::NONE),
        empty("txt.example.", Rtype::TXT, Rclass::ANY),
        // Added and deleted again within the update: no trace in the history.
        rr("tmp.example. 300 A 192.0.2.6"),
        empty("tmp.example.", Rtype::ANY, Rclass::ANY),
    ];
    assert!(update(&mut z, &updates).unwrap());
    assert_eq!(serial(&z), 11, "one serial increment per UPDATE");
    assert_eq!(rdatas(&z, "new.example.", Rtype::A), ["192.0.2.5"]);
    assert_eq!(rdatas(&z, "www.example.", Rtype::A), ["192.0.2.11"]);
    assert!(rdatas(&z, "txt.example.", Rtype::TXT).is_empty());
    assert!(rdatas(&z, "tmp.example.", Rtype::A).is_empty());
    assert_eq!(
        z.get_rrset(&zn(), &n("new.example."), Rtype::A)
            .unwrap()
            .info()[0]
            .comments,
        "test"
    );
    let client = rr("example. 900 SOA ns1.example. h.example. 10 900 300 604800 900");
    let ixfr: Vec<String> = z
        .incremental_transfer_records(&zn(), &client)
        .unwrap()
        .iter()
        .map(|r| format!("{} {} {}", r.name, r.rtype, r.rdata))
        .collect();
    let soa = |s: u32| format!("example. SOA ns1.example. h.example. {s} 900 300 604800 900");
    assert_eq!(
        ixfr,
        [
            soa(11),
            soa(10),
            "www.example. A 192.0.2.10".into(),
            "txt.example. TXT \"hello\"".into(),
            soa(11),
            "new.example. A 192.0.2.5".into(),
            soa(11),
        ]
    );
    // Nothing to do: no serial change.
    assert!(!update(&mut z, &[empty("gone.example.", Rtype::A, Rclass::ANY)]).unwrap());
    assert_eq!(serial(&z), 11);
}

#[test]
fn cname_rules() {
    let mut z = zone();
    // The same CNAME again changes nothing, not even its comment.
    assert!(!update(&mut z, &[rr("alias.example. 300 CNAME www.example.")]).unwrap());
    let data = z.data(&zn(), &n("alias.example.")).unwrap();
    let info = data.rrset(Rtype::CNAME).unwrap().info();
    assert_eq!(info[0].comments, "");
    // Other data at a CNAME, and a CNAME at other data, are ignored.
    assert!(!update(&mut z, &[rr("alias.example. 300 A 192.0.2.7")]).unwrap());
    assert!(!update(&mut z, &[rr("www.example. 300 CNAME other.example.")]).unwrap());
    // A CNAME replaces the CNAME.
    assert!(update(&mut z, &[rr("alias.example. 300 CNAME ns1.example.")]).unwrap());
    assert_eq!(rdatas(&z, "alias.example.", Rtype::CNAME), ["ns1.example."]);
    // A CNAME at an unused name.
    assert!(update(&mut z, &[rr("c2.example. 300 CNAME www.example.")]).unwrap());
}

#[test]
fn apex_is_protected() {
    let mut z = zone();
    assert!(!update(&mut z, &[empty("example.", Rtype::ANY, Rclass::ANY)]).unwrap());
    assert!(!update(&mut z, &[empty("example.", Rtype::NS, Rclass::ANY)]).unwrap());
    assert!(!update(&mut z, &[empty("example.", Rtype::SOA, Rclass::ANY)]).unwrap());
    assert!(
        !update(
            &mut z,
            &[with_class(rr("example. 0 NS ns1.example."), Rclass::NONE)]
        )
        .unwrap(),
        "the last apex NS stays"
    );
    assert!(update(&mut z, &[rr("example. 3600 NS ns2.example.")]).unwrap());
    assert!(
        update(
            &mut z,
            &[with_class(rr("example. 0 NS ns1.example."), Rclass::NONE)]
        )
        .unwrap()
    );
    assert_eq!(rdatas(&z, "example.", Rtype::NS), ["ns2.example."]);
    assert!(z.apex(&zn()).unwrap().soa().is_some());
}

#[test]
fn soa_needs_a_newer_serial() {
    let mut z = zone();
    let soa = |s: u32| {
        rr(&format!(
            "example. 900 SOA ns1.example. h2.example. {s} 900 300 604800 900"
        ))
    };
    assert!(!update(&mut z, &[soa(10)]).unwrap());
    assert!(!update(&mut z, &[soa(9)]).unwrap());
    assert!(update(&mut z, &[soa(50)]).unwrap());
    let now = z.apex(&zn()).unwrap().soa_data().unwrap().clone();
    assert_eq!(now.serial, 50);
    assert_eq!(now.rname, n("h2.example."));
    // An SOA outside the apex is ignored.
    assert!(
        !update(
            &mut z,
            &[rr("www.example. 900 SOA a. b. 99 900 300 604800 900")]
        )
        .unwrap()
    );
}

#[test]
fn failure_changes_nothing() {
    let mut z = zone();
    let before = z.zone_records(&zn()).len();
    let updates = [
        rr("new.example. 300 A 192.0.2.5"),
        with_class(rr("www.example. 0 A 192.0.2.10"), Rclass::NONE),
        // TTL above SOA EXPIRE is rejected.
        rr("bad.example. 999999 A 192.0.2.9"),
    ];
    assert!(update(&mut z, &updates).is_err());
    assert_eq!(serial(&z), 10);
    assert_eq!(z.zone_records(&zn()).len(), before);
    assert_eq!(rdatas(&z, "www.example.", Rtype::A).len(), 2);
    assert!(rdatas(&z, "new.example.", Rtype::A).is_empty());
    // A failed CNAME replacement puts the old CNAME back.
    let updates = [
        empty("alias.example.", Rtype::CNAME, Rclass::ANY),
        rr("alias.example. 300 A 192.0.2.8"),
        rr("bad.example. 999999 A 192.0.2.9"),
    ];
    assert!(update(&mut z, &updates).is_err());
    assert_eq!(rdatas(&z, "alias.example.", Rtype::CNAME), ["www.example."]);
    assert!(rdatas(&z, "alias.example.", Rtype::A).is_empty());
}

#[test]
fn ns_glue_from_additional() {
    let mut z = zone();
    let ns = rr("sub.example. 3600 NS ns.sub.example.");
    let glue = [
        rr("ns.sub.example. 3600 A 192.0.2.53"),
        rr("other.example. 3600 A 192.0.2.54"),
    ];
    z.prescan_update(&zn(), std::slice::from_ref(&ns)).unwrap();
    assert!(z.apply_update(&zn(), &[ns], &glue, "test").unwrap());
    let set = z.get_rrset(&zn(), &n("sub.example."), Rtype::NS).unwrap();
    assert_eq!(set.info()[0].glue, [glue[0].clone()]);
}
