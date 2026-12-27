#![no_main]

// Arbitrary messages as dynamic updates (RFC 2136) of a primary zone: nothing may panic, a
// failed update leaves the zone exactly as it was, and an update that reports no change keeps
// the serial.
use libfuzzer_sys::fuzz_target;
use netronym_proto::{Message, Name, ResourceRecord};
use netronym_zone::auth::AuthZones;
use netronym_zone::options::{ZoneKind, ZoneOptions};
use netronym_zone::record::RecordInfo;

const ZONE: &[&str] = &[
    "example. 900 SOA ns1.example. h.example. 10 900 300 604800 900",
    "example. 3600 NS ns1.example.",
    "ns1.example. 3600 A 192.0.2.1",
    "www.example. 300 A 192.0.2.10",
    "www.example. 300 AAAA 2001:db8::1",
    "alias.example. 300 CNAME www.example.",
    "sub.example. 300 NS ns.sub.example.",
    "ns.sub.example. 300 A 192.0.2.53",
];

fn snapshot(z: &AuthZones, zone: &Name) -> Vec<String> {
    let mut v: Vec<String> = z
        .zone_records(zone)
        .iter()
        .map(|(r, i)| format!("{r} {i:?}"))
        .collect();
    v.sort();
    v
}

fuzz_target!(|data: &[u8]| {
    let Ok(m) = Message::from_wire(data) else { return };
    let zone = Name::parse("example.").unwrap();
    let mut z = AuthZones::new();
    let records = ZONE
        .iter()
        .map(|s| (ResourceRecord::parse(s, &Name::root(), 300).unwrap(), RecordInfo::default()))
        .collect();
    z.load_zone(
        &zone,
        ZoneKind::Primary,
        false,
        ZoneOptions::defaults_for(ZoneKind::Primary),
        records,
        Vec::new(),
        0,
    )
    .unwrap();
    if z.check_update_prerequisites(&zone, &m.answers).is_err()
        || z.prescan_update(&zone, &m.authority).is_err()
    {
        return;
    }
    let before = snapshot(&z, &zone);
    match z.apply_update(&zone, &m.authority, &m.additional, "fuzz") {
        Err(_) => assert_eq!(snapshot(&z, &zone), before, "a failed update changed the zone"),
        Ok(false) => assert_eq!(snapshot(&z, &zone), before, "no change reported, zone changed"),
        Ok(true) => {}
    }
});
