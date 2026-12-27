use super::*;
use netronym_zone::options::ZoneOptions;

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}

fn defaults() -> PrimaryZoneDefaults {
    PrimaryZoneDefaults {
        server_domain: n("ns.example."),
        ..PrimaryZoneDefaults::default()
    }
}

fn node(id: u32, name: &str, addrs: &[&str], kind: NodeKind) -> Node {
    Node {
        id,
        name: name.into(),
        url: format!("https://{name}:8453/"),
        addresses: addrs.iter().map(|a| a.parse().unwrap()).collect(),
        kind,
        certificate_sha256: None,
        last_seen: None,
    }
}

fn rdatas(z: &AuthZones, zone: &str, owner: &str, rtype: Rtype) -> Vec<String> {
    let mut v: Vec<String> = z
        .get_rrset(&n(zone), &n(owner), rtype)
        .map(|s| s.records().iter().map(|r| r.rdata.to_string()).collect())
        .unwrap_or_default();
    v.sort();
    v
}

fn serial(z: &AuthZones, zone: &str) -> u32 {
    z.apex(&n(zone)).unwrap().soa_data().unwrap().serial
}

#[test]
fn init_creates_zones_joins_members_and_names_nodes() {
    let mut z = AuthZones::new();
    z.create_primary(&n("example.com."), &defaults()).unwrap();
    z.create_primary(&n("file.example."), &defaults()).unwrap();
    z.create_forwarder(&n("corp."), &n("ns.example."), None)
        .unwrap();
    // A zone in another catalog stays there.
    z.create_catalog(&n("other-catalog.")).unwrap();
    z.create_primary(&n("in-other.example."), &defaults())
        .unwrap();
    let mut o = z.apex(&n("in-other.example.")).unwrap().options.clone();
    o.catalog = Some(n("other-catalog."));
    z.set_zone_options(&n("in-other.example."), o).unwrap();
    let mut o = z.apex(&n("example.com.")).unwrap().options.clone();
    o.zone_transfer_acl = vec![];
    let custom = o.clone();
    z.set_zone_options(&n("example.com."), o).unwrap();

    let domain = n("cluster.example.");
    let nodes = [node(
        1,
        "ns1.cluster.example",
        &["192.0.2.1", "2001:db8::1"],
        NodeKind::Primary,
    )];
    let keep_out = |z: &Name| *z == n("file.example.");
    let changed = init_zones(&mut z, &domain, &nodes, &defaults(), &keep_out).unwrap();
    let catalog = n("cluster-catalog.cluster.example.");
    for zone in [
        "cluster.example.",
        "cluster-catalog.cluster.example.",
        "example.com.",
        "corp.",
    ] {
        assert!(changed.contains(&n(zone)), "{zone} not in {changed:?}");
    }
    assert_eq!(z.apex(&catalog).unwrap().kind, ZoneKind::Catalog);
    let mut members: Vec<String> = z
        .catalog_members(&catalog)
        .into_iter()
        .map(|(m, _)| m.to_string())
        .collect();
    members.sort();
    assert_eq!(members, ["cluster.example.", "corp.", "example.com."]);
    assert_eq!(
        z.apex(&n("in-other.example.")).unwrap().options.catalog,
        Some(n("other-catalog."))
    );
    assert_eq!(z.apex(&n("file.example.")).unwrap().options.catalog, None);
    // Members keep their own settings.
    let o = z.apex(&n("example.com.")).unwrap().options.clone();
    assert!(o.override_catalog_zone_transfer && o.override_catalog_notify);
    let eff = z.effective_options(&n("example.com.")).unwrap();
    assert_eq!(eff.zone_transfer, custom.zone_transfer);
    assert_eq!(eff.notify, custom.notify);

    assert_eq!(
        rdatas(&z, "cluster.example.", "cluster.example.", Rtype::NS),
        ["ns1.cluster.example."]
    );
    assert_eq!(
        rdatas(&z, "cluster.example.", "ns1.cluster.example.", Rtype::A),
        ["192.0.2.1"]
    );
    assert_eq!(
        rdatas(&z, "cluster.example.", "ns1.cluster.example.", Rtype::AAAA),
        ["2001:db8::1"]
    );
    let soa = z.apex(&domain).unwrap().soa_data().unwrap().clone();
    assert_eq!(soa.mname, n("ns1.cluster.example."));

    // Syncing again changes nothing (no serial bump).
    let s = serial(&z, "cluster.example.");
    assert!(!sync_node_records(&mut z, &domain, &nodes).unwrap());
    assert_eq!(serial(&z, "cluster.example."), s);

    // New zones join; zones in a catalog or of other kinds do not.
    z.create_primary(&n("new.example."), &defaults()).unwrap();
    assert!(join_zone(&mut z, &n("new.example."), &catalog).unwrap());
    assert!(!join_zone(&mut z, &n("in-other.example."), &catalog).unwrap());
    assert!(!join_zone(&mut z, &catalog, &catalog).unwrap());
}

#[test]
fn node_records_follow_the_node_list() {
    let mut z = AuthZones::new();
    let domain = n("cluster.example.");
    let one = [node(
        1,
        "ns1.cluster.example",
        &["192.0.2.1"],
        NodeKind::Primary,
    )];
    init_zones(&mut z, &domain, &one, &defaults(), &|_| false).unwrap();
    let two = [
        node(1, "ns1.cluster.example", &["192.0.2.1"], NodeKind::Primary),
        node(
            2,
            "ns2.cluster.example",
            &["192.0.2.2", "2001:db8::2"],
            NodeKind::Secondary,
        ),
    ];
    assert!(sync_node_records(&mut z, &domain, &two).unwrap());
    assert_eq!(
        rdatas(&z, "cluster.example.", "cluster.example.", Rtype::NS),
        ["ns1.cluster.example.", "ns2.cluster.example."]
    );
    assert_eq!(
        rdatas(&z, "cluster.example.", "ns2.cluster.example.", Rtype::AAAA),
        ["2001:db8::2"]
    );
    // ns2 leaves and ns1 loses nothing.
    assert!(sync_node_records(&mut z, &domain, &one).unwrap());
    assert!(rdatas(&z, "cluster.example.", "ns2.cluster.example.", Rtype::A).is_empty());
    assert!(rdatas(&z, "cluster.example.", "ns2.cluster.example.", Rtype::AAAA).is_empty());
    assert_eq!(
        rdatas(&z, "cluster.example.", "cluster.example.", Rtype::NS),
        ["ns1.cluster.example."]
    );
    // A node outside the cluster domain is refused.
    let bad = [node(
        1,
        "ns1.elsewhere.example",
        &["192.0.2.1"],
        NodeKind::Primary,
    )];
    assert!(sync_node_records(&mut z, &domain, &bad).is_err());
}

#[test]
fn init_refuses_clashing_zones_and_changes_nothing() {
    let mut z = AuthZones::new();
    let domain = n("cluster.example.");
    z.create_forwarder(&domain, &n("ns.example."), None)
        .unwrap();
    let nodes = [node(
        1,
        "ns1.cluster.example",
        &["192.0.2.1"],
        NodeKind::Primary,
    )];
    assert!(init_zones(&mut z, &domain, &nodes, &defaults(), &|_| false).is_err());
    assert!(z.apex(&n("cluster-catalog.cluster.example.")).is_none());

    let mut z = AuthZones::new();
    z.create_primary(&n("cluster-catalog.cluster.example."), &defaults())
        .unwrap();
    assert!(init_zones(&mut z, &domain, &nodes, &defaults(), &|_| false).is_err());
    assert!(z.apex(&domain).is_none());

    // A bad node name rolls back the zones created.
    let mut z = AuthZones::new();
    let bad = [node(
        1,
        "ns1.elsewhere.example",
        &["192.0.2.1"],
        NodeKind::Primary,
    )];
    assert!(init_zones(&mut z, &domain, &bad, &defaults(), &|_| false).is_err());
    assert!(z.apex(&domain).is_none());
    assert!(z.apex(&n("cluster-catalog.cluster.example.")).is_none());
}

#[test]
fn remove_catalog_releases_members() {
    let mut z = AuthZones::new();
    z.create_primary(&n("example.com."), &defaults()).unwrap();
    let domain = n("cluster.example.");
    let nodes = [node(
        1,
        "ns1.cluster.example",
        &["192.0.2.1"],
        NodeKind::Primary,
    )];
    init_zones(&mut z, &domain, &nodes, &defaults(), &|_| false).unwrap();
    let changed = remove_catalog(&mut z, &domain).unwrap();
    assert!(changed.contains(&n("example.com.")));
    assert!(changed.contains(&n("cluster-catalog.cluster.example.")));
    assert!(z.apex(&n("cluster-catalog.cluster.example.")).is_none());
    let o: ZoneOptions = z.apex(&n("example.com.")).unwrap().options.clone();
    assert_eq!(o.catalog, None);
    assert!(!o.override_catalog_zone_transfer);
    // The cluster zone stays.
    assert!(z.apex(&domain).is_some());
    assert!(remove_catalog(&mut z, &domain).unwrap().is_empty());
}

/// A secondary's copy of `zone` from `primary`, as `kind`.
fn copy_as(
    primary: &AuthZones,
    to: &mut AuthZones,
    zone: &str,
    kind: ZoneKind,
    catalog: &str,
    extra: &[&str],
) {
    let mut o = ZoneOptions::defaults_for(kind);
    o.catalog = (kind != ZoneKind::SecondaryCatalog).then(|| n(catalog));
    o.primary_name_servers = vec!["192.0.2.1".into()];
    if kind == ZoneKind::Secondary {
        o.query_access = netronym_zone::options::QueryAccess::AllowOnlyPrivateNetworks;
    }
    let mut records = primary.zone_records(&n(zone));
    for e in extra {
        records.push((
            ResourceRecord::parse(e, &Name::root(), 0).unwrap(),
            RecordInfo::new(),
        ));
    }
    to.load_zone(&n(zone), kind, false, o, records, Vec::new(), 1)
        .unwrap();
}

#[test]
fn promotion_turns_copies_into_primary_zones() {
    let mut a = AuthZones::new();
    a.create_primary(&n("example.com."), &defaults()).unwrap();
    a.add_record(
        &n("example.com."),
        ResourceRecord::parse("www.example.com. 60 A 192.0.2.80", &Name::root(), 0).unwrap(),
        RecordInfo::new(),
    )
    .unwrap();
    a.create_forwarder(&n("corp."), &n("ns.example."), None)
        .unwrap();
    let domain = n("cluster.example.");
    let primary = node(1, "ns1.cluster.example", &["192.0.2.1"], NodeKind::Primary);
    let second = node(
        2,
        "ns2.cluster.example",
        &["192.0.2.2"],
        NodeKind::Secondary,
    );
    init_zones(
        &mut a,
        &domain,
        &[primary, second.clone()],
        &defaults(),
        &|_| false,
    )
    .unwrap();
    let catalog = "cluster-catalog.cluster.example.";

    let mut b = AuthZones::new();
    copy_as(
        &a,
        &mut b,
        catalog,
        ZoneKind::SecondaryCatalog,
        catalog,
        &[],
    );
    // Signed on the primary.
    let dnskey = "example.com. 3600 DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==";
    copy_as(
        &a,
        &mut b,
        "example.com.",
        ZoneKind::Secondary,
        catalog,
        &[dnskey],
    );
    copy_as(
        &a,
        &mut b,
        "cluster.example.",
        ZoneKind::Secondary,
        catalog,
        &[],
    );
    copy_as(
        &a,
        &mut b,
        "corp.",
        ZoneKind::SecondaryForwarder,
        catalog,
        &[],
    );
    // A zone of B's own stays as it is.
    b.create_primary(&n("own.example."), &defaults()).unwrap();
    assert_eq!(
        signed_members(&b, &n(catalog), &Default::default()),
        [n("example.com.")]
    );

    let mut promoted = second.clone();
    promoted.kind = NodeKind::Primary;
    let p = promote_zones(&mut b, &domain, &[promoted], &Default::default()).unwrap();
    assert_eq!(p.unsigned, [n("example.com.")]);
    for z in [catalog, "example.com.", "cluster.example.", "corp."] {
        assert!(p.changed.contains(&n(z)), "{z} not in {:?}", p.changed);
    }
    assert_eq!(b.apex(&n(catalog)).unwrap().kind, ZoneKind::Catalog);
    let ex = b.apex(&n("example.com.")).unwrap();
    assert_eq!(ex.kind, ZoneKind::Primary);
    assert_eq!(
        ex.options.query_access,
        netronym_zone::options::QueryAccess::AllowOnlyPrivateNetworks
    );
    assert!(ex.options.primary_name_servers.is_empty());
    assert!(ex.data.get_records(Rtype::DNSKEY).is_empty());
    assert_eq!(
        rdatas(&b, "example.com.", "www.example.com.", Rtype::A),
        ["192.0.2.80"]
    );
    assert_eq!(b.apex(&n("corp.")).unwrap().kind, ZoneKind::Forwarder);
    assert_eq!(b.apex(&n("own.example.")).unwrap().options.catalog, None);
    // The cluster zone names the new primary only, and the catalog lists the members.
    assert_eq!(
        rdatas(&b, "cluster.example.", "cluster.example.", Rtype::NS),
        ["ns2.cluster.example."]
    );
    assert!(rdatas(&b, "cluster.example.", "ns1.cluster.example.", Rtype::A).is_empty());
    let mut members: Vec<String> = b
        .catalog_members(&n(catalog))
        .into_iter()
        .map(|(m, _)| m.to_string())
        .collect();
    members.sort();
    assert_eq!(members, ["cluster.example.", "corp.", "example.com."]);
    // The records still change: the zone is a primary zone now.
    b.add_record(
        &n("example.com."),
        ResourceRecord::parse("new.example.com. 60 A 192.0.2.81", &Name::root(), 0).unwrap(),
        RecordInfo::new(),
    )
    .unwrap();
}

#[test]
fn promotion_keeps_signing_with_shared_keys() {
    use netronym_zone::auth::signing::{KeyType, NxProof, ZoneKey};
    let mut a = AuthZones::new();
    let domain = n("cluster.example.");
    let primary = node(1, "ns1.cluster.example", &["192.0.2.1"], NodeKind::Primary);
    let second = node(
        2,
        "ns2.cluster.example",
        &["192.0.2.2"],
        NodeKind::Secondary,
    );
    a.create_primary(&n("signed.example."), &defaults())
        .unwrap();
    init_zones(
        &mut a,
        &domain,
        &[primary, second.clone()],
        &defaults(),
        &|_| false,
    )
    .unwrap();
    let catalog = "cluster-catalog.cluster.example.";
    let key = || {
        ZoneKey::new(
            netronym_dnssec::SigningKey::generate(netronym_dnssec::Algorithm::ECDSAP256SHA256)
                .unwrap(),
            KeyType::Combined,
        )
    };
    a.sign_zone(&n("signed.example."), vec![key()], 3600, NxProof::Nsec)
        .unwrap();
    let shared = crate::keys::gather(&a, &n(catalog));
    assert_eq!(shared.keys().collect::<Vec<_>>(), ["signed.example."]);
    let stale = {
        // Keys of another signing (as after a rollover the secondary has not fetched yet).
        let mut other = AuthZones::new();
        other
            .create_primary(&n("signed.example."), &defaults())
            .unwrap();
        let mut o = other.apex(&n("signed.example.")).unwrap().options.clone();
        o.catalog = Some(n(catalog));
        other.set_zone_options(&n("signed.example."), o).unwrap();
        other
            .sign_zone(&n("signed.example."), vec![key()], 3600, NxProof::Nsec)
            .unwrap();
        crate::keys::gather(&other, &n(catalog))
    };
    assert_ne!(crate::keys::hash(&shared), crate::keys::hash(&stale));

    let copy = |keys: &crate::keys::SharedKeys| {
        let mut b = AuthZones::new();
        copy_as(
            &a,
            &mut b,
            catalog,
            ZoneKind::SecondaryCatalog,
            catalog,
            &[],
        );
        copy_as(
            &a,
            &mut b,
            "signed.example.",
            ZoneKind::Secondary,
            catalog,
            &[],
        );
        copy_as(
            &a,
            &mut b,
            "cluster.example.",
            ZoneKind::Secondary,
            catalog,
            &[],
        );
        let mut promoted = second.clone();
        promoted.kind = NodeKind::Primary;
        let unsigned = signed_members(&b, &n(catalog), keys);
        let p = promote_zones(&mut b, &domain, &[promoted], keys).unwrap();
        assert_eq!(p.unsigned, unsigned);
        (b, p)
    };
    let (mut b, p) = copy(&shared);
    assert!(p.unsigned.is_empty());
    assert_eq!(p.kept_signed, [n("signed.example.")]);
    let z = b.apex(&n("signed.example.")).unwrap();
    assert_eq!(z.kind, ZoneKind::Primary);
    assert_ne!(z.dnssec_status, netronym_zone::auth::DnssecStatus::Unsigned);
    assert_eq!(z.dnssec_keys.len(), 1);
    // New records are signed here.
    b.add_record(
        &n("signed.example."),
        ResourceRecord::parse("new.signed.example. 60 A 192.0.2.81", &Name::root(), 0).unwrap(),
        RecordInfo::new(),
    )
    .unwrap();
    assert!(!rdatas(&b, "signed.example.", "new.signed.example.", Rtype::RRSIG).is_empty());

    // Keys that do not fit the published DNSKEYs: unsigned, as before.
    let (b, p) = copy(&stale);
    assert_eq!(p.unsigned, [n("signed.example.")]);
    assert!(p.kept_signed.is_empty());
    assert!(
        b.apex(&n("signed.example."))
            .unwrap()
            .dnssec_keys
            .is_empty()
    );
    assert!(rdatas(&b, "signed.example.", "signed.example.", Rtype::DNSKEY).is_empty());

    // Saved and loaded again.
    let dir = tempfile::tempdir().unwrap();
    crate::keys::save(dir.path(), &shared).unwrap();
    assert_eq!(
        crate::keys::hash(&crate::keys::load(dir.path()).unwrap()),
        crate::keys::hash(&shared)
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path().join("cluster-dnssec-keys.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "private");
    }
    crate::keys::delete(dir.path()).unwrap();
    assert!(crate::keys::load(dir.path()).unwrap().is_empty());
}
