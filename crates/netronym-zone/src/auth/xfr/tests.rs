use super::*;
use crate::auth::PrimaryZoneDefaults;
use crate::record::RecordInfo;

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}

fn rr(s: &str) -> ResourceRecord {
    ResourceRecord::parse(s, &Name::root(), 3600).unwrap()
}

fn serial_of(r: &ResourceRecord) -> u32 {
    soa_serial(r).unwrap()
}

fn zones() -> AuthZones {
    let mut z = AuthZones::new();
    let zone = n("example.");
    z.create_primary(
        &zone,
        &PrimaryZoneDefaults {
            server_domain: n("ns1.example."),
            ..PrimaryZoneDefaults::default()
        },
    )
    .unwrap();
    z.add_record(
        &zone,
        rr("example. 300 NS ns2.other."),
        RecordInfo {
            glue: vec![rr("ns2.other. 300 A 192.0.2.2")],
            ..RecordInfo::new()
        },
    )
    .unwrap();
    z.add_record(&zone, rr("ns1.example. 300 A 192.0.2.1"), RecordInfo::new())
        .unwrap();
    z
}

fn soa(serial: u32) -> ResourceRecord {
    rr(&format!(
        "example. 900 SOA ns1.example. hostadmin.example. {serial} 900 300 604800 900"
    ))
}

#[test]
fn name_servers() {
    let mut z = zones();
    let zone = n("example.");
    let all = z.zone_name_servers(&zone, false);
    assert_eq!(
        all.iter().map(|n| n.host.to_string()).collect::<Vec<_>>(),
        ["ns1.example.", "ns2.other."]
    );
    assert_eq!(all[1].glue, vec![rr("ns2.other. 300 A 192.0.2.2")]);
    let secondaries = z.zone_name_servers(&zone, true);
    assert_eq!(secondaries.len(), 1, "SOA MNAME is the primary");
    z.add_record(
        &zone,
        rr("example. 300 NS ns3.other."),
        RecordInfo {
            disabled: true,
            ..RecordInfo::new()
        },
    )
    .unwrap();
    assert_eq!(
        z.zone_name_servers(&zone, false).len(),
        2,
        "disabled NS skipped"
    );
}

#[test]
fn full_transfer() {
    let mut z = zones();
    let zone = n("example.");
    z.add_record(
        &zone,
        rr("off.example. 300 TXT x"),
        RecordInfo {
            disabled: true,
            ..RecordInfo::new()
        },
    )
    .unwrap();
    let xfr = z.zone_transfer_records(&zone).unwrap();
    assert_eq!(xfr.first(), xfr.last());
    assert_eq!(xfr[0].rtype, Rtype::SOA);
    assert_eq!(xfr.iter().filter(|r| r.rtype == Rtype::SOA).count(), 2);
    assert!(
        !xfr.iter().any(|r| r.rtype == Rtype::TXT),
        "disabled records are not transferred"
    );
    let pos = xfr
        .iter()
        .position(|r| r.rdata == Rdata::Ns(n("ns2.other.")))
        .unwrap();
    assert_eq!(
        xfr[pos + 1],
        rr("ns2.other. 300 A 192.0.2.2"),
        "glue follows its NS"
    );
    assert!(z.zone_transfer_records(&n("missing.")).is_none());
}

#[test]
fn incremental_transfer() {
    let mut z = zones();
    let zone = n("example.");
    let start = serial_of(z.apex(&zone).unwrap().soa().unwrap());
    // Up to date: just the SOA.
    let x = z.incremental_transfer_records(&zone, &soa(start)).unwrap();
    assert_eq!(x.len(), 1);

    z.add_record(&zone, rr("a.example. 300 A 192.0.2.10"), RecordInfo::new())
        .unwrap();
    z.add_record(&zone, rr("b.example. 300 A 192.0.2.11"), RecordInfo::new())
        .unwrap();
    z.delete_record(
        &zone,
        &n("a.example."),
        Rtype::A,
        &rr("x. A 192.0.2.10").rdata,
    )
    .unwrap();
    z.delete_record(
        &zone,
        &n("ns1.example."),
        Rtype::A,
        &rr("x. A 192.0.2.1").rdata,
    )
    .unwrap();
    let now = serial_of(z.apex(&zone).unwrap().soa().unwrap());
    assert_eq!(now, start + 4);

    // From `start`: a.example was added and removed again, so only b and the ns1 removal show.
    let x = z.incremental_transfer_records(&zone, &soa(start)).unwrap();
    let serials: Vec<u32> = x
        .iter()
        .filter(|r| r.rtype == Rtype::SOA)
        .map(serial_of)
        .collect();
    assert_eq!(serials, [now, start, now, now]);
    assert_eq!(x[2], rr("ns1.example. 300 A 192.0.2.1"), "deleted");
    assert_eq!(x[4], rr("b.example. 300 A 192.0.2.11"), "added");
    assert_eq!(x.len(), 6);

    // From the middle of the history.
    let x = z
        .incremental_transfer_records(&zone, &soa(start + 2))
        .unwrap();
    let serials: Vec<u32> = x
        .iter()
        .filter(|r| r.rtype == Rtype::SOA)
        .map(serial_of)
        .collect();
    assert_eq!(serials, [now, start + 2, now, now]);
    assert_eq!(x.len(), 6, "a and ns1 deleted, nothing added");

    // Unknown serial: full transfer.
    let x = z.incremental_transfer_records(&zone, &soa(12345)).unwrap();
    assert_eq!(x, z.zone_transfer_records(&zone).unwrap());
}

#[test]
fn condense_rules() {
    let zone = n("example.");
    let a = rr("a.example. 300 A 192.0.2.1");
    let glue = rr("ns.other. 300 A 192.0.2.53");
    // Two sequences 1->2->3: add a, then delete it again; out-of-zone glue tracked separately.
    let xfr = vec![
        soa(3),
        soa(1),
        soa(2),
        a.clone(),
        glue.clone(),
        soa(2),
        a.clone(),
        soa(3),
        soa(3),
    ];
    let c = condense(&zone, 1, &xfr).unwrap();
    assert_eq!(c, vec![soa(3), soa(1), soa(3), glue, soa(3)]);
    // Broken chain: the second sequence does not start at 2.
    let broken = vec![soa(3), soa(1), soa(2), soa(5), soa(3), soa(3)];
    assert!(condense(&zone, 1, &broken).is_none());
    // Must start at the given serial.
    assert!(condense(&zone, 2, &xfr).is_none());
    // Duplicate deletions (as some servers emit) are folded.
    let dup = vec![soa(2), soa(1), a.clone(), a.clone(), soa(2), soa(2)];
    assert_eq!(
        condense(&zone, 1, &dup).unwrap(),
        vec![soa(2), soa(1), a, soa(2), soa(2)]
    );
}
