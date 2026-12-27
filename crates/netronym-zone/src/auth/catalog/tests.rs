use super::*;
use crate::auth::PrimaryZoneDefaults;

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}

fn txt(z: &AuthZones, cat: &Name, name: &Name) -> Option<String> {
    z.catalog_txt(cat, name)
}

fn soa_for(zone: &str) -> ResourceRecord {
    ResourceRecord::parse(
        &format!("{zone} 0 SOA invalid. invalid. 0 300 60 604800 900"),
        &Name::root(),
        0,
    )
    .unwrap()
}

/// A catalog `cat.` with a primary, a secondary, a stub and a forwarder member.
fn primary_side() -> AuthZones {
    let mut z = AuthZones::new();
    let cat = n("cat.");
    z.create_catalog(&cat).unwrap();
    let defaults = PrimaryZoneDefaults {
        server_domain: n("ns1.example."),
        ..PrimaryZoneDefaults::default()
    };
    z.create_primary(&n("p1.test."), &defaults).unwrap();
    let mut o = z.apex(&n("p1.test.")).unwrap().options.clone();
    o.catalog = Some(cat.clone());
    o.override_catalog_zone_transfer = true;
    o.zone_transfer = TransferAccess::UseSpecifiedNetworkAcl;
    o.zone_transfer_acl = vec!["192.0.2.0/24".parse().unwrap()];
    o.zone_transfer_tsig_key_names = ["xfr.key".to_string()].into();
    z.set_zone_options(&n("p1.test."), o).unwrap();

    let mut o = ZoneOptions::defaults_for(ZoneKind::Secondary);
    o.catalog = Some(cat.clone());
    o.primary_name_servers = vec!["192.0.2.53".into()];
    o.primary_zone_transfer_protocol = "tls".into();
    o.primary_zone_transfer_tsig_key_name = Some("xfr.key".into());
    o.validate_zone = true;
    z.create_refreshed_zone(&n("s1.test."), ZoneKind::Secondary, soa_for("s1.test."), o)
        .unwrap();

    let mut o = ZoneOptions::defaults_for(ZoneKind::Stub);
    o.catalog = Some(cat.clone());
    o.primary_name_servers = vec!["192.0.2.54".into()];
    o.override_catalog_query_access = true;
    o.query_access = QueryAccess::AllowOnlyPrivateNetworks;
    z.create_refreshed_zone(&n("st.test."), ZoneKind::Stub, soa_for("st.test."), o)
        .unwrap();

    z.create_forwarder(&n("f.test."), &n("ns1.example."), None)
        .unwrap();
    let mut o = z.apex(&n("f.test.")).unwrap().options.clone();
    o.catalog = Some(cat.clone());
    z.set_zone_options(&n("f.test."), o).unwrap();
    z.sync_catalog(&cat).unwrap();
    z
}

#[test]
fn acl_property_round_trip() {
    let mut o = ZoneOptions::defaults_for(ZoneKind::Primary);
    for q in [
        QueryAccess::Allow,
        QueryAccess::AllowOnlyPrivateNetworks,
        QueryAccess::AllowOnlyZoneNameServers,
        QueryAccess::Deny,
    ] {
        o.query_access = q;
        let acl = apl_to_acl(&acl_to_apl(&query_access_acl(&o)));
        assert_eq!(query_access_from_acl(&acl).0, q);
    }
    o.query_access = QueryAccess::AllowZoneNameServersAndUseSpecifiedNetworkAcl;
    o.query_access_acl = vec!["10.1.0.0/16".parse().unwrap(), "!10.1.2.3".parse().unwrap()];
    let acl = apl_to_acl(&acl_to_apl(&query_access_acl(&o)));
    assert_eq!(
        query_access_from_acl(&acl),
        (o.query_access, o.query_access_acl.clone())
    );
    // A zone transfer "deny" is written as deny-all and read back as a network ACL.
    o.zone_transfer = TransferAccess::Deny;
    let (mode, acl) = transfer_from_acl(&transfer_acl(&o));
    assert_eq!(mode, TransferAccess::UseSpecifiedNetworkAcl);
    assert!(!netronym_proto::net::is_address_allowed(
        "192.0.2.1".parse().unwrap(),
        &acl,
        false
    ));
}

#[test]
fn catalog_records_follow_members() {
    let mut z = primary_side();
    let cat = n("cat.");
    assert_eq!(txt(&z, &cat, &n("version.cat.")).as_deref(), Some("2"));
    let index = z.catalog_member_index(&cat);
    assert_eq!(
        index.keys().map(ToString::to_string).collect::<Vec<_>>(),
        ["f.test.", "p1.test.", "s1.test.", "st.test."]
    );
    let ext = |m: &str, p: &str| label(p, &label("ext", &index[&n(m)]));
    assert_eq!(
        txt(&z, &cat, &ext("s1.test.", "zone-type")).as_deref(),
        Some("secondary")
    );
    assert_eq!(
        txt(&z, &cat, &ext("f.test.", "zone-type")).as_deref(),
        Some("forwarder")
    );
    assert_eq!(
        txt(&z, &cat, &ext("s1.test.", "primary-transfer-protocol")).as_deref(),
        Some("Tls")
    );
    assert_eq!(
        txt(&z, &cat, &ext("s1.test.", "zonemd-validation")).as_deref(),
        Some("True")
    );
    assert!(
        z.catalog_apl(&cat, &ext("p1.test.", "allow-transfer"))
            .contains(&"192.0.2.0/24".parse().unwrap())
    );
    assert!(
        z.catalog_apl(&cat, &ext("p1.test.", "allow-query"))
            .is_empty(),
        "not overridden"
    );
    assert_eq!(
        query_access_from_acl(&z.catalog_apl(&cat, &ext("st.test.", "allow-query"))).0,
        QueryAccess::AllowOnlyPrivateNetworks
    );

    // Idempotent; a removed member disappears; labels are kept.
    let serial = |z: &AuthZones| z.apex(&cat).unwrap().soa_data().unwrap().serial;
    let before = serial(&z);
    assert!(!z.sync_catalog(&cat).unwrap());
    assert_eq!(serial(&z), before);
    z.remove_zone(&n("f.test."));
    assert!(z.sync_catalog(&cat).unwrap());
    assert_eq!(serial(&z), before + 1);
    let after = z.catalog_member_index(&cat);
    assert!(!after.contains_key(&n("f.test.")));
    assert_eq!(after[&n("p1.test.")], index[&n("p1.test.")]);
    assert!(z.data(&cat, &label("ext", &index[&n("f.test.")])).is_none());
    // Catalog zones only answer their SOA.
    let ask = |name: &str, t| {
        z.query(
            &netronym_proto::Message::query(1, netronym_proto::Question::new(n(name), t)),
            false,
        )
        .unwrap()
    };
    assert_eq!(ask("cat.", Rtype::SOA).answers.len(), 1);
    assert!(ask("version.cat.", Rtype::TXT).answers.is_empty());
}

#[test]
fn members_inherit_catalog_options() {
    let mut z = primary_side();
    let mut o = z.apex(&n("cat.")).unwrap().options.clone();
    o.query_access = QueryAccess::Deny;
    o.notify = crate::options::NotifyMode::SpecifiedNameServers;
    o.notify_name_servers = vec!["192.0.2.9".parse().unwrap()];
    z.set_zone_options(&n("cat."), o).unwrap();
    let p1 = z.effective_options(&n("p1.test.")).unwrap();
    assert_eq!(p1.query_access, QueryAccess::Deny, "inherited");
    assert_eq!(
        p1.zone_transfer,
        TransferAccess::UseSpecifiedNetworkAcl,
        "overridden"
    );
    assert_eq!(p1.notify_name_servers.len(), 1);
    let st = z.effective_options(&n("st.test.")).unwrap();
    assert_eq!(
        st.query_access,
        QueryAccess::AllowOnlyPrivateNetworks,
        "overridden"
    );
}

/// Copies `cat.` into a secondary catalog `cat.` on another server through an AXFR.
fn secondary_side(primary: &AuthZones) -> (AuthZones, CatalogChanges) {
    let cat = n("cat.");
    let mut z = AuthZones::new();
    let mut o = ZoneOptions::defaults_for(ZoneKind::SecondaryCatalog);
    o.primary_name_servers = vec!["192.0.2.1".into()];
    z.create_refreshed_zone(&cat, ZoneKind::SecondaryCatalog, soa_for("cat."), o)
        .unwrap();
    let previous = z.catalog_member_index(&cat);
    let records = primary.zone_transfer_records(&cat).unwrap();
    z.sync_zone_transfer(&cat, &records).unwrap();
    let changes = z.provision_secondary_catalog(&cat, &previous).unwrap();
    (z, changes)
}

#[test]
fn secondary_catalog_provisions_members() {
    let primary = primary_side();
    let (z, changes) = secondary_side(&primary);
    let names = |v: &[Name]| v.iter().map(ToString::to_string).collect::<Vec<_>>();
    assert_eq!(
        names(&changes.added),
        ["f.test.", "p1.test.", "s1.test.", "st.test."]
    );
    let kind = |m: &str| z.apex(&n(m)).unwrap().kind;
    assert_eq!(kind("p1.test."), ZoneKind::Secondary);
    assert_eq!(kind("s1.test."), ZoneKind::Secondary);
    assert_eq!(kind("st.test."), ZoneKind::Stub);
    assert_eq!(kind("f.test."), ZoneKind::SecondaryForwarder);
    let o = |m: &str| z.apex(&n(m)).unwrap().options.clone();
    // A primary member is transferred from the catalog's primaries.
    assert!(!o("p1.test.").override_catalog_primary_name_servers);
    assert_eq!(
        z.effective_options(&n("p1.test."))
            .unwrap()
            .primary_name_servers,
        ["192.0.2.1"]
    );
    // Its own transfer ACL comes along.
    assert!(o("p1.test.").override_catalog_zone_transfer);
    assert_eq!(
        o("p1.test.").zone_transfer_tsig_key_names,
        ["xfr.key".to_string()].into()
    );
    // A secondary member keeps its own primaries, protocol, key and ZONEMD setting.
    let s1 = o("s1.test.");
    assert_eq!(s1.primary_name_servers, ["192.0.2.53"]);
    assert_eq!(s1.primary_zone_transfer_protocol, "tls");
    assert_eq!(
        s1.primary_zone_transfer_tsig_key_name.as_deref(),
        Some("xfr.key")
    );
    assert!(s1.validate_zone && s1.override_catalog_primary_name_servers);
    let st = o("st.test.");
    assert_eq!(st.primary_name_servers, ["192.0.2.54"]);
    assert_eq!(st.query_access, QueryAccess::AllowOnlyPrivateNetworks);
    // Global properties: query allowed, transfers denied.
    let cat = z.apex(&n("cat.")).unwrap().options.clone();
    assert_eq!(cat.query_access, QueryAccess::Allow);
    assert_ne!(cat.zone_transfer, TransferAccess::Allow);
}

#[test]
fn secondary_catalog_follows_changes() {
    let mut primary = primary_side();
    let (mut z, _) = secondary_side(&primary);
    let cat = n("cat.");
    // The primary drops one member and changes another's query access.
    primary.remove_zone(&n("st.test."));
    let mut o = primary.apex(&n("p1.test.")).unwrap().options.clone();
    o.override_catalog_query_access = true;
    o.query_access = QueryAccess::UseSpecifiedNetworkAcl;
    o.query_access_acl = vec!["198.51.100.0/24".parse().unwrap()];
    primary.set_zone_options(&n("p1.test."), o).unwrap();
    primary.sync_catalog(&cat).unwrap();

    let previous = z.catalog_member_index(&cat);
    let records = primary.zone_transfer_records(&cat).unwrap();
    z.sync_zone_transfer(&cat, &records).unwrap();
    let changes = z.provision_secondary_catalog(&cat, &previous).unwrap();
    assert_eq!(changes.removed, [n("st.test.")]);
    assert!(z.apex(&n("st.test.")).is_none());
    assert!(changes.updated.contains(&n("p1.test.")));
    let p1 = z.apex(&n("p1.test.")).unwrap().options.clone();
    assert!(p1.override_catalog_query_access);
    assert_eq!(p1.query_access_acl, ["198.51.100.0/24".parse().unwrap()]);
    // Deleting the secondary catalog deletes its members.
    let (released, deleted) = z.release_catalog_members(&cat);
    assert!(released.is_empty());
    assert_eq!(deleted.len(), 3);
}

#[test]
fn unsupported_version_is_refused() {
    let mut z = AuthZones::new();
    let cat = n("cat.");
    z.create_refreshed_zone(
        &cat,
        ZoneKind::SecondaryCatalog,
        soa_for("cat."),
        ZoneOptions::defaults_for(ZoneKind::SecondaryCatalog),
    )
    .unwrap();
    let mut new_soa = soa_for("cat.");
    if let Rdata::Soa(s) = &mut new_soa.rdata {
        s.serial = 5;
    }
    let version = ResourceRecord::parse("version.cat. 0 TXT \"1\"", &Name::root(), 0).unwrap();
    z.sync_zone_transfer(&cat, &[new_soa.clone(), version, new_soa])
        .unwrap();
    assert!(
        z.provision_secondary_catalog(&cat, &BTreeMap::new())
            .is_err()
    );
}

#[test]
fn converting_a_secondary_catalog_converts_its_members() {
    let primary = primary_side();
    let (mut z, _) = secondary_side(&primary);
    let defaults = PrimaryZoneDefaults {
        server_domain: n("ns2.example."),
        ..PrimaryZoneDefaults::default()
    };
    let c = z
        .convert_zone(&n("cat."), ZoneKind::Catalog, &defaults)
        .unwrap();
    let kind = |m: &str| z.apex(&n(m)).unwrap().kind;
    assert_eq!(kind("cat."), ZoneKind::Catalog);
    // p1 was a primary zone on the old primary: it becomes primary here. s1 was a secondary
    // there and stays one; the stub stays; the forwarder member becomes a forwarder zone.
    assert_eq!(kind("p1.test."), ZoneKind::Primary);
    assert_eq!(kind("s1.test."), ZoneKind::Secondary);
    assert_eq!(kind("st.test."), ZoneKind::Stub);
    assert_eq!(kind("f.test."), ZoneKind::Forwarder);
    let mut converted: Vec<String> = c.zones.iter().map(|(z, k)| format!("{z} {k}")).collect();
    converted.sort();
    assert_eq!(
        converted,
        ["cat. catalog", "f.test. forwarder", "p1.test. primary"]
    );
    // Every member is still in the catalog, now a catalog hosted here.
    for m in ["p1.test.", "s1.test.", "st.test.", "f.test."] {
        assert_eq!(
            z.apex(&n(m)).unwrap().options.catalog,
            Some(n("cat.")),
            "{m}"
        );
    }
    let mut members: Vec<String> = z
        .catalog_members(&n("cat."))
        .into_iter()
        .map(|(m, _)| m.to_string())
        .collect();
    members.sort();
    assert_eq!(members, ["f.test.", "p1.test.", "s1.test.", "st.test."]);
}
