use super::*;
use crate::auth::PrimaryZoneDefaults;
use crate::options::TransferAccess;

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}

fn rr(s: &str) -> ResourceRecord {
    ResourceRecord::parse(s, &Name::root(), 3600).unwrap()
}

fn sample() -> AuthZones {
    let mut z = AuthZones::new();
    let zone = n("example.");
    z.create_primary(
        &zone,
        &PrimaryZoneDefaults {
            server_domain: n("ns1.example."),
            serial_date_scheme: true,
            ..PrimaryZoneDefaults::default()
        },
    )
    .unwrap();
    z.add_record(
        &zone,
        rr("www.example. 300 A 192.0.2.1"),
        RecordInfo {
            comments: "web \"front\"".into(),
            expiry_ttl: 86_400,
            ..RecordInfo::new()
        },
    )
    .unwrap();
    z.add_record(
        &zone,
        rr("off.example. 300 TXT \"a b\" c"),
        RecordInfo {
            disabled: true,
            ..RecordInfo::new()
        },
    )
    .unwrap();
    z.add_record(
        &zone,
        rr("sub.example. 300 NS ns.sub.example."),
        RecordInfo {
            glue: vec![
                rr("ns.sub.example. 300 A 192.0.2.53"),
                rr("ns.sub.example. 300 AAAA 2001:db8::53"),
            ],
            ..RecordInfo::new()
        },
    )
    .unwrap();
    z.add_record(
        &zone,
        rr("_sip._tcp.example. 300 SRV 1 2 5060 sip.example."),
        RecordInfo::new(),
    )
    .unwrap();
    let mut opts = z.apex(&zone).unwrap().options.clone();
    opts.zone_transfer = TransferAccess::UseSpecifiedNetworkAcl;
    opts.zone_transfer_acl = vec![
        "192.0.2.0/24".parse().unwrap(),
        "!192.0.2.1".parse().unwrap(),
    ];
    opts.zone_transfer_tsig_key_names.insert("xfr-key".into());
    opts.update_policies
        .entry("upd-key".into())
        .or_default()
        .insert("*.example".into(), vec![Rtype::A, Rtype::AAAA]);
    opts.notify_name_servers = vec!["192.0.2.10".parse().unwrap()];
    z.set_zone_options(&zone, opts).unwrap();
    z
}

#[test]
fn file_names() {
    assert_eq!(file_stem(&n("Example.COM.")), "example.com");
    assert_eq!(file_stem(&Name::root()), "@");
    assert_eq!(file_stem(&n("a\\.b.c\\/d.example.")), "a%2Eb.c%2Fd.example");
    assert_eq!(file_stem(&n("0.0.10.in-addr.arpa.")), "0.0.10.in-addr.arpa");
}

#[test]
fn round_trip_through_disk() {
    let dir = tempfile::tempdir().unwrap();
    let store = ZoneStore::open(dir.path().join("zones")).unwrap();
    let z = sample();
    let zone = n("example.");
    store.save(&z, &zone).unwrap();
    let path = store.path_for(&zone);
    assert!(path.ends_with("example.json"));
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(
        text.contains("\"rr\": \"www.example. 300 IN A 192.0.2.1\""),
        "{text}"
    );
    assert!(text.contains("\"use-specified-network-acl\""));

    let mut loaded = AuthZones::new();
    let results = store.load_all(&mut loaded).unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].1.as_ref().unwrap(), &zone);
    let (a, b) = (z.apex(&zone).unwrap(), loaded.apex(&zone).unwrap());
    assert_eq!(a.options, b.options);
    assert_eq!(a.history, b.history);
    assert_eq!(a.last_modified, b.last_modified);
    assert_eq!(z.zone_records(&zone), loaded.zone_records(&zone));
    assert_eq!(
        ZoneDocument::from_zone(&z, &zone),
        ZoneDocument::from_zone(&loaded, &zone)
    );
    // Record expiry survives the restart.
    assert!(
        loaded
            .next_record_expiry(crate::record::now_secs())
            .is_some()
    );
}

#[test]
fn bad_files_do_not_stop_loading() {
    let dir = tempfile::tempdir().unwrap();
    let store = ZoneStore::open(dir.path()).unwrap();
    store.save(&sample(), &n("example.")).unwrap();
    std::fs::write(dir.path().join("broken.json"), "{ nope").unwrap();
    // An old leftover of an interrupted write, and another process's write in progress.
    let leftover = dir.path().join("leftover.json.1-0.tmp");
    std::fs::write(&leftover, "x").unwrap();
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    std::fs::File::options()
        .write(true)
        .open(&leftover)
        .unwrap()
        .set_modified(old)
        .unwrap();
    let in_progress = dir.path().join("example.json.2-0.tmp");
    std::fs::write(&in_progress, "x").unwrap();
    std::fs::write(dir.path().join("README.txt"), "ignored").unwrap();
    // A document whose file name does not match its zone.
    let mut doc = ZoneDocument::from_zone(&sample(), &n("example.")).unwrap();
    doc.name = "other.".into();
    for r in &mut doc.records {
        r.rr = r.rr.replace("example.", "other.");
        r.glue.clear();
    }
    doc.history.clear();
    std::fs::write(
        dir.path().join("wrong.json"),
        serde_json::to_string(&doc).unwrap(),
    )
    .unwrap();

    let mut zones = AuthZones::new();
    let results = store.load_all(&mut zones).unwrap();
    let ok: Vec<_> = results.iter().filter(|(_, r)| r.is_ok()).collect();
    assert_eq!(ok.len(), 1);
    assert_eq!(results.len(), 3);
    assert!(
        zones.apex(&n("other.")).is_none(),
        "mismatched file is not kept"
    );
    assert!(!leftover.exists(), "stale leftovers are removed");
    assert!(in_progress.exists(), "a write in progress is left alone");
}

#[test]
fn rejects_invalid_documents() {
    let base = ZoneDocument::from_zone(&sample(), &n("example.")).unwrap();
    let mut z = AuthZones::new();
    let mut d = base.clone();
    d.version = 2;
    assert!(d.load_into(&mut z).unwrap_err().contains("version"));
    let mut d = base.clone();
    d.kind = "weird".into();
    assert!(d.load_into(&mut z).is_err());
    let mut d = base.clone();
    d.options.zone_transfer_acl.push("10.0.0.0/99".into());
    assert!(d.load_into(&mut z).is_err());
    let mut d = base.clone();
    d.records.push(RecordDoc {
        rr: "www.elsewhere. 300 IN A 192.0.2.1".into(),
        ..d.records[1].clone()
    });
    assert!(d.load_into(&mut z).is_err());
    assert!(serde_json::from_str::<ZoneDocument>(r#"{"format":"netronym-zone","version":1,"name":"x.","kind":"primary","records":[],"surprise":1}"#).is_err());
    assert!(z.apex(&n("example.")).is_none());
    base.load_into(&mut z).unwrap();
}

#[test]
fn secondary_zone_round_trip() {
    use crate::options::{ZoneKind, ZoneOptions};
    let mut z = AuthZones::new();
    let zone = n("sec.");
    let mut opts = ZoneOptions::defaults_for(ZoneKind::Secondary);
    opts.primary_name_servers = vec!["192.0.2.1".into()];
    opts.primary_zone_transfer_tsig_key_name = Some("xfr.key".into());
    z.create_refreshed_zone(
        &zone,
        ZoneKind::Secondary,
        rr("sec. 60 SOA ns.sec. h.sec. 9 60 30 600 60"),
        opts,
    )
    .unwrap();
    z.set_zone_expiry(&zone, Some(4_000_000_000)).unwrap();
    let doc = ZoneDocument::from_zone(&z, &zone).unwrap();
    let mut back = AuthZones::new();
    doc.load_into(&mut back).unwrap();
    let a = back.apex(&zone).unwrap();
    assert_eq!(
        (a.kind, a.expiry),
        (ZoneKind::Secondary, Some(4_000_000_000))
    );
    assert_eq!(
        a.options.primary_zone_transfer_tsig_key_name.as_deref(),
        Some("xfr.key")
    );
}

#[test]
fn delete_and_save_missing_zone() {
    let dir = tempfile::tempdir().unwrap();
    let store = ZoneStore::open(dir.path()).unwrap();
    let mut z = sample();
    store.save(&z, &n("example.")).unwrap();
    z.remove_zone(&n("example."));
    store.save(&z, &n("example.")).unwrap();
    assert!(!store.path_for(&n("example.")).exists());
    store.delete(&n("example.")).unwrap();
}

#[test]
fn signed_zone_keeps_its_keys() {
    use crate::auth::signing::{KeyType, NxProof, ZoneKey};
    use netronym_dnssec::{Algorithm, SigningKey};
    let mut z = AuthZones::new();
    let zone = n("signed.example.");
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
        rr("www.signed.example. 300 A 192.0.2.1"),
        RecordInfo::new(),
    )
    .unwrap();
    let keys = vec![
        ZoneKey::new(
            SigningKey::generate_with_size(Algorithm::RSASHA256, 1024).unwrap(),
            KeyType::KeySigning,
        ),
        ZoneKey::new(
            SigningKey::generate(Algorithm::ECDSAP256SHA256).unwrap(),
            KeyType::ZoneSigning,
        ),
    ];
    z.sign_zone(&zone, keys, 3600, NxProof::nsec3(0, 4).unwrap())
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let store = ZoneStore::open(dir.path()).unwrap();
    store.save(&z, &zone).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(store.path_for(&zone))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "private keys are not world readable");
    }
    let mut loaded = AuthZones::new();
    for (_, r) in store.load_all(&mut loaded).unwrap() {
        r.unwrap();
    }
    let (a, b) = (z.apex(&zone).unwrap(), loaded.apex(&zone).unwrap());
    assert_eq!(a.dnssec_status, b.dnssec_status);
    let summary = |k: &ZoneKey| (k.key_tag(), k.key_type, k.state, k.key.public_key());
    assert_eq!(
        a.dnssec_keys.iter().map(summary).collect::<Vec<_>>(),
        b.dnssec_keys.iter().map(summary).collect::<Vec<_>>()
    );
    // The loaded zone keeps signing changes.
    loaded
        .add_record(
            &zone,
            rr("new.signed.example. 300 A 192.0.2.2"),
            RecordInfo::new(),
        )
        .unwrap();
    assert!(
        loaded
            .zone_records(&zone)
            .iter()
            .any(|(r, _)| r.name == n("new.signed.example.") && r.rtype == Rtype::RRSIG)
    );
}

#[test]
fn store_lock_is_exclusive() {
    let dir = tempfile::tempdir().unwrap();
    let store = ZoneStore::open(dir.path()).unwrap();
    let held = store.lock().unwrap();
    let err = store.lock().unwrap_err();
    assert!(
        matches!(&err, StoreError::Locked(_, pid) if pid.contains(&std::process::id().to_string())),
        "{err}"
    );
    drop(held);
    store.lock().unwrap();
}
