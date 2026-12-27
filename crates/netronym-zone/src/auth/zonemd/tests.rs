use super::*;
use crate::zone_file::{ParseOptions, parse_str};

fn zone(text: &str) -> (AuthZones, Name) {
    let origin = Name::parse("example.").unwrap();
    let entries = parse_str(
        text,
        &ParseOptions {
            origin: Some(origin.clone()),
            default_ttl: 3600,
        },
    )
    .unwrap()
    .into_iter()
    // Out-of-zone data is not part of the zone (and not digested).
    .filter(|e| e.record.name.is_subdomain_of(&origin))
    .collect();
    let mut z = AuthZones::new();
    z.load_primary(&origin, entries).unwrap();
    (z, origin)
}

/// RFC 8976 appendix A.1.
const SIMPLE: &str = r#"
example.      86400  IN  SOA     ns1 admin 2018031900 ( 1800 900 604800 86400 )
              86400  IN  NS      ns1
              86400  IN  NS      ns2
              86400  IN  ZONEMD  2018031900 1 1 (
                                 c68090d90a7aed71
                                 6bc459f9340e3d7c
                                 1370d4d24b7e2fc3
                                 a1ddc0b9a87153b9
                                 a9713b3c9ae5cc27
                                 777f98b8e730044c )
ns1           3600   IN  A       203.0.113.63
ns2           3600   IN  AAAA    2001:db8::63
"#;

/// RFC 8976 appendix A.2: duplicates, occluded data, uppercase names, a wildcard, a non-apex
/// ZONEMD and out-of-zone data.
const COMPLEX: &str = r#"
example.      86400  IN  SOA     ns1 admin 2018031900 ( 1800 900 604800 86400 )
              86400  IN  NS      ns1
              86400  IN  NS      ns2
              86400  IN  ZONEMD  2018031900 1 1 (
                                 a3b69bad980a3504
                                 e1cffcb0fd6397f9
                                 3848071c93151f55
                                 2ae2f6b1711d4bd2
                                 d8b39808226d7b9d
                                 b71e34b72077f8fe )
ns1           3600   IN  A       203.0.113.63
NS2           3600   IN  AAAA    2001:db8::63
occluded.sub  7200   IN  TXT     "I'm occluded but must be digested"
sub           7200   IN  NS      ns1
duplicate     300    IN  TXT     "I must be digested just once"
duplicate     300    IN  TXT     "I must be digested just once"
foo.test.     555    IN  TXT     "out-of-zone data must be excluded"
UPPERCASE     3600   IN  TXT     "canonicalize uppercase owner names"
*             777    IN  PTR     dont-forget-about-wildcards
mail          3600   IN  MX      20 MAIL1
mail          3600   IN  MX      10 Mail2.Example.
sortme        3600   IN  AAAA    2001:db8::5:61
sortme        3600   IN  AAAA    2001:db8::3:62
sortme        3600   IN  AAAA    2001:db8::4:63
sortme        3600   IN  AAAA    2001:db8::1:65
sortme        3600   IN  AAAA    2001:db8::2:64
non-apex      900    IN  ZONEMD  2018031900 1 1 (
                                 616c6c6f77656420
                                 6275742069676e6f
                                 7265642e20616c6c
                                 6f77656420627574
                                 2069676e6f726564
                                 2e20616c6c6f7765 )
"#;

/// RFC 8976 appendix A.3: SHA384, SHA512 and private-range digests.
const MULTIPLE: &str = r#"
example.      86400  IN  SOA     ns1 admin 2018031900 ( 1800 900 604800 86400 )
example.      86400  IN  NS      ns1.example.
example.      86400  IN  NS      ns2.example.
example.      86400  IN  ZONEMD  2018031900 1 1 (
                                 62e6cf51b02e54b9
                                 b5f967d547ce4313
                                 6792901f9f88e637
                                 493daaf401c92c27
                                 9dd10f0edb1c56f8
                                 080211f8480ee306 )
example.      86400  IN  ZONEMD  2018031900 1 2 (
                                 08cfa1115c7b948c
                                 4163a901270395ea
                                 226a930cd2cbcf2f
                                 a9a5e6eb85f37c8a
                                 4e114d884e66f176
                                 eab121cb02db7d65
                                 2e0cc4827e7a3204
                                 f166b47e5613fd27 )
example.      86400  IN  ZONEMD  2018031900 1 240 (
                                 e2d523f654b9422a
                                 96c5a8f44607bbee )
example.      86400  IN  ZONEMD  2018031900 241 1 (
                                 e1846540e33a9e41
                                 89792d18d5d131f6
                                 05fc283e )
ns1.example.  3600   IN  A       203.0.113.63
ns2.example.  86400  IN  TXT     "This example has multiple digests"
NS2.EXAMPLE.  3600   IN  AAAA    2001:db8::63
"#;

fn hex(s: &str) -> Vec<u8> {
    netronym_proto::text::decode_hex(&s.replace(char::is_whitespace, "")).unwrap()
}

#[test]
fn rfc8976_simple() {
    let (z, o) = zone(SIMPLE);
    assert_eq!(z.validate_zonemd(&o), ZonemdOutcome::Valid);
    assert_eq!(
        z.zone_digest(&o, ZONEMD_SHA384).unwrap(),
        hex(
            "c68090d90a7aed716bc459f9340e3d7c1370d4d24b7e2fc3a1ddc0b9a87153b9a9713b3c9ae5cc27777f98b8e730044c"
        )
    );
}

#[test]
fn rfc8976_complex() {
    let (z, o) = zone(COMPLEX);
    assert_eq!(z.validate_zonemd(&o), ZonemdOutcome::Valid);
}

#[test]
fn rfc8976_multiple_digests() {
    let (z, o) = zone(MULTIPLE);
    assert_eq!(z.validate_zonemd(&o), ZonemdOutcome::Valid);
    assert_eq!(
        z.zone_digest(&o, ZONEMD_SHA512).unwrap(),
        hex(
            "08cfa1115c7b948c4163a901270395ea226a930cd2cbcf2fa9a5e6eb85f37c8a4e114d884e66f176eab121cb02db7d652e0cc4827e7a3204f166b47e5613fd27"
        )
    );
}

#[test]
fn failures() {
    // A changed record no longer matches.
    let (z, o) = zone(&SIMPLE.replace("203.0.113.63", "203.0.113.64"));
    assert!(z.validate_zonemd(&o).failed());
    // A ZONEMD for another serial is not used.
    let (z, o) = zone(&SIMPLE.replace("ZONEMD  2018031900", "ZONEMD  2018031901"));
    assert!(z.validate_zonemd(&o).failed());
    // No ZONEMD: nothing to verify.
    let no_zonemd: String = SIMPLE
        .lines()
        .take_while(|l| !l.contains("ZONEMD"))
        .chain(SIMPLE.lines().skip_while(|l| !l.starts_with("ns1")))
        .collect::<Vec<_>>()
        .join("\n");
    let (z, o) = zone(&no_zonemd);
    assert_eq!(z.validate_zonemd(&o), ZonemdOutcome::Absent);
    // Two records with the same scheme and algorithm.
    let dup = MULTIPLE.replace("ZONEMD  2018031900 1 240", "ZONEMD  2018031900 1 1");
    let (z, o) = zone(&dup);
    assert!(z.validate_zonemd(&o).failed());
}

#[test]
fn ns_glue_is_digested() {
    // A secondary keeps out-of-zone NS glue with the NS record; it is part of the digest.
    let (mut z, o) = zone(SIMPLE);
    let before = z.zone_digest(&o, ZONEMD_SHA384).unwrap();
    let ns = ResourceRecord::parse("example. 86400 NS ns.other.", &Name::root(), 0).unwrap();
    let glue = ResourceRecord::parse("ns.other. 3600 A 192.0.2.1", &Name::root(), 0).unwrap();
    let info = crate::record::RecordInfo {
        glue: vec![glue],
        ..crate::record::RecordInfo::new()
    };
    z.add_record(&o, ns, info).unwrap();
    assert_ne!(z.zone_digest(&o, ZONEMD_SHA384).unwrap(), before);
}

/// A zone signed with `key`, its ZONEMD digest computed over the signed zone and signed too
/// (unless `sign_zonemd` is false).
fn signed_zone(key: &netronym_dnssec::SigningKey, sign_zonemd: bool) -> (AuthZones, Name) {
    use netronym_dnssec::zone::{Denial, ZoneSigning, sign_zone};
    use netronym_proto::rdata::Dnskey;
    let (plain, o) = zone(SIMPLE);
    let records: Vec<ResourceRecord> = plain.zone_records(&o).into_iter().map(|(r, _)| r).collect();
    let now = crate::record::now_secs() as u32;
    let (inception, expiration) = (now - 3600, now + 86_400);
    let signing = ZoneSigning {
        denial: Denial::Nsec,
        inception,
        expiration,
        ttl: 3600,
    };
    let signed = sign_zone(&o, &records, key, &signing).unwrap();
    let load = |records: Vec<ResourceRecord>| {
        let mut z = AuthZones::new();
        let entries = records
            .into_iter()
            .map(|record| crate::zone_file::ZoneFileEntry {
                record,
                comment: None,
            })
            .collect();
        z.load_primary(&o, entries).unwrap();
        z
    };
    // The digest leaves out the ZONEMD RRset and its RRSIGs, so it can be computed first.
    let digest = load(signed.clone()).zone_digest(&o, ZONEMD_SHA384).unwrap();
    let mut out: Vec<ResourceRecord> = signed
        .into_iter()
        .filter(|r| {
            r.rtype != Rtype::ZONEMD
                && !matches!(&r.rdata, Rdata::Rrsig(s) if s.type_covered == Rtype::ZONEMD)
        })
        .collect();
    let zonemd = ResourceRecord::new(
        o.clone(),
        86_400,
        Rdata::Zonemd(Zonemd {
            serial: 2018031900,
            scheme: ZONEMD_SCHEME_SIMPLE,
            hash_algorithm: ZONEMD_SHA384,
            digest,
        }),
    );
    if sign_zonemd {
        let tag = key.dnskey(Dnskey::FLAG_ZONE | Dnskey::FLAG_SEP).key_tag();
        let sig = netronym_dnssec::sign_rrset(
            std::slice::from_ref(&zonemd),
            key,
            tag,
            &o,
            inception,
            expiration,
        )
        .unwrap();
        out.push(sig);
    }
    out.push(zonemd);
    (load(out), o)
}

#[test]
fn signed_zone_signature_checks() {
    use netronym_dnssec::digest::create_ds;
    use netronym_dnssec::{Algorithm, DigestType, SigningKey};
    use netronym_proto::rdata::Dnskey;
    let key = SigningKey::generate(Algorithm::ED25519).unwrap();
    let other = SigningKey::generate(Algorithm::ED25519).unwrap();
    let ds_of = |k: &SigningKey| {
        create_ds(
            &Name::parse("example.").unwrap(),
            &k.dnskey(Dnskey::FLAG_ZONE | Dnskey::FLAG_SEP),
            DigestType::SHA256,
        )
        .unwrap()
    };
    let (z, o) = signed_zone(&key, true);
    for parent in [
        ParentDs::Unknown,
        ParentDs::None,
        ParentDs::Secure(vec![ds_of(&key)]),
    ] {
        assert_eq!(
            z.validate_zonemd_with(&o, &parent),
            ZonemdOutcome::Valid,
            "{parent:?}"
        );
    }
    // Keys the parent's DS does not cover (a zone whose keys were swapped in transit).
    let out = z.validate_zonemd_with(&o, &ParentDs::Secure(vec![ds_of(&other)]));
    assert!(
        matches!(&out, ZonemdOutcome::Invalid(w) if w.contains("DS")),
        "{out:?}"
    );
    // The ZONEMD RRset must be signed in a signed zone.
    let (z, o) = signed_zone(&key, false);
    let out = z.validate_zonemd(&o);
    assert!(
        matches!(&out, ZonemdOutcome::Invalid(w) if w.contains("ZONEMD")),
        "{out:?}"
    );
    // A broken ZONEMD signature.
    let (mut z, o) = signed_zone(&key, true);
    let sig = z
        .get_rrset(&o, &o, Rtype::RRSIG)
        .unwrap()
        .records()
        .iter()
        .find(|r| matches!(&r.rdata, Rdata::Rrsig(s) if s.type_covered == Rtype::ZONEMD))
        .unwrap()
        .clone();
    let mut bad = sig.clone();
    if let Rdata::Rrsig(s) = &mut bad.rdata {
        s.signature[0] ^= 0xff;
    }
    let mut records: Vec<ResourceRecord> = z.zone_records(&o).into_iter().map(|(r, _)| r).collect();
    records.retain(|r| *r != sig);
    records.push(bad);
    z.remove_zone(&o);
    let entries = records
        .into_iter()
        .map(|record| crate::zone_file::ZoneFileEntry {
            record,
            comment: None,
        })
        .collect();
    z.load_primary(&o, entries).unwrap();
    assert!(z.validate_zonemd(&o).failed());
    // The parent has a DS but the zone is not signed (stripped in transit).
    let (z, o) = zone(SIMPLE);
    let out = z.validate_zonemd_with(&o, &ParentDs::Secure(vec![ds_of(&key)]));
    assert!(out.failed(), "{out:?}");
    assert_eq!(
        z.validate_zonemd_with(&o, &ParentDs::None),
        ZonemdOutcome::Valid
    );
}
