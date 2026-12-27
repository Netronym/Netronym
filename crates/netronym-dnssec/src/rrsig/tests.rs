use super::*;
use crate::DigestType;
use crate::digest::{create_ds, dnskey_matches_ds};

fn rr(s: &str) -> ResourceRecord {
    ResourceRecord::parse(s, &Name::root(), 3600).unwrap()
}

fn rrsig_of(r: &ResourceRecord) -> &Rrsig {
    match &r.rdata {
        Rdata::Rrsig(s) => s,
        _ => panic!("not an RRSIG"),
    }
}

fn dnskey_of(r: &ResourceRecord) -> &Dnskey {
    match &r.rdata {
        Rdata::Dnskey(k) => k,
        _ => panic!("not a DNSKEY"),
    }
}

/// A time inside the RRSIG's validity window.
fn during(sig: &ResourceRecord) -> u64 {
    let s = rrsig_of(sig);
    u64::from(s.inception) + u64::from(s.expiration.wrapping_sub(s.inception)) / 2
}

struct Vector {
    dnskey: &'static str,
    ds: &'static str,
    rrset: &'static str,
    rrsig: &'static str,
}

/// RFC 8080 section 6 (RRSIGs as corrected by verified erratum 4935), RFC 6605
/// section 6 and RFC 5702 section 6.2. (RFC 5702 section 6.1 uses a 512-bit key, which is
/// below ring's 1024-bit minimum.)
const VECTORS: &[Vector] = &[
    Vector {
        dnskey: "example.com. 3600 IN DNSKEY 257 3 15 l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=",
        ds: "example.com. 3600 IN DS 3613 15 2 3aa5ab37efce57f737fc1627013fee07bdf241bd10f3b1964ab55c78e79a304b",
        rrset: "example.com. 3600 IN MX 10 mail.example.com.",
        rrsig: "example.com. 3600 IN RRSIG MX 15 2 3600 1440021600 1438207200 3613 example.com. oL9krJun7xfBOIWcGHi7mag5/hdZrKWw15jPGrHpjQeRAvTdszaPD+QLs3fx8A4M3e23mRZ9VrbpMngwcrqNAg==",
    },
    Vector {
        dnskey: "example.com. 3600 IN DNSKEY 257 3 15 zPnZ/QwEe7S8C5SPz2OfS5RR40ATk2/rYnE9xHIEijs=",
        ds: "example.com. 3600 IN DS 35217 15 2 401781b934e392de492ec77ae2e15d70f6575a1c0bc59c5275c04ebe80c6614c",
        rrset: "example.com. 3600 IN MX 10 mail.example.com.",
        rrsig: "example.com. 3600 IN RRSIG MX 15 2 3600 1440021600 1438207200 35217 example.com. zXQ0bkYgQTEFyfLyi9QoiY6D8ZdYo4wyUhVioYZXFdT410QPRITQSqJSnzQoSm5poJ7gD7AQR0O7KuI5k2pcBg==",
    },
    Vector {
        dnskey: "example.com. 3600 IN DNSKEY 257 3 16 3kgROaDjrh0H2iuixWBrc8g2EpBBLCdGzHmn+G2MpTPhpj/OiBVHHSfPodx1FYYUcJKm1MDpJtIA",
        ds: "example.com. 3600 IN DS 9713 16 2 6ccf18d5bc5d7fc2fceb1d59d17321402f2aa8d368048db93dd811f5cb2b19c7",
        rrset: "example.com. 3600 IN MX 10 mail.example.com.",
        rrsig: "example.com. 3600 IN RRSIG MX 16 2 3600 1440021600 1438207200 9713 example.com. 3cPAHkmlnxcDHMyg7vFC34l0blBhuG1qpwLmjInI8w1CMB29FkEAIJUA0amxWndkmnBZ6SKiwZSAxGILn/NBtOXft0+Gj7FSvOKxE/07+4RQvE581N3Aj/JtIyaiYVdnYtyMWbSNyGEY2213WKsJlwEA",
    },
    Vector {
        dnskey: "example.com. 3600 IN DNSKEY 257 3 16 kkreGWoccSDmUBGAe7+zsbG6ZAFQp+syPmYUurBRQc3tDjeMCJcVMRDmgcNLp5HlHAMy12VoISsA",
        ds: "example.com. 3600 IN DS 38353 16 2 645ff078b3568f5852b70cb60e8e696cc77b75bfaaffc118cf79cbda1ba28af4",
        rrset: "example.com. 3600 IN MX 10 mail.example.com.",
        rrsig: "example.com. 3600 IN RRSIG MX 16 2 3600 1440021600 1438207200 38353 example.com. E1/oLjSGIbmLny/4fcgM1z4oL6aqo+izT3urCyHyvEp4Sp8Syg1eI+lJ57CSnZqjJP41O/9l4m0AsQ4f7qI1gVnML8vWWiyW2KXhT9kuAICUSxv5OWbf81Rq7Yu60npabODB0QFPb/rkW3kUZmQ0YQUA",
    },
    Vector {
        dnskey: "example.net. 3600 IN DNSKEY 257 3 13 GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==",
        ds: "example.net. 3600 IN DS 55648 13 2 b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17",
        rrset: "www.example.net. 3600 IN A 192.0.2.1",
        rrsig: "www.example.net. 3600 IN RRSIG A 13 3 3600 20100909100439 20100812100439 55648 example.net. qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==",
    },
    Vector {
        dnskey: "example.net. 3600 IN DNSKEY 257 3 14 xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40",
        ds: "example.net. 3600 IN DS 10771 14 4 72d7b62976ce06438e9c0bf319013cf801f09ecc84b8d7e9495f27e305c6a9b0563a9b5f4d288405c3008a946df983d6",
        rrset: "www.example.net. 3600 IN A 192.0.2.1",
        rrsig: "www.example.net. 3600 IN RRSIG A 14 3 3600 20100909102025 20100812102025 10771 example.net. /L5hDKIvGDyI1fcARX3z65qrmPsVz73QD1Mr5CEqOiLP95hxQouuroGCeZOvzFaxsT8Glr74hbavRKayJNuydCuzWTSSPdz7wnqXL5bdcJzusdnI0RSMROxxwGipWcJm",
    },
    Vector {
        dnskey: "example.net. 3600 IN DNSKEY 256 3 10 AwEAAdHoNTOW+et86KuJOWRDp1pndvwb6Y83nSVXXyLA3DLroROUkN6X0O6pnWnjJQujX/AyhqFDxj13tOnD9u/1kTg7cV6rklMrZDtJCQ5PCl/D7QNPsgVsMu1J2Q8gpMpztNFLpPBz1bWXjDtaR7ZQBlZ3PFY12ZTSncorffcGmhOL",
        ds: "",
        rrset: "www.example.net. 3600 IN A 192.0.2.91",
        rrsig: "www.example.net. 3600 IN RRSIG A 10 3 3600 20300101000000 20000101000000 3740 example.net. tsb4wnjRUDnB1BUi+t6TMTXThjVnG+eCkWqjvvjhzQL1d0YRoOe0CbxrVDYd0xDtsuJRaeUw1ep94PzEWzr0iGYgZBWm/zpq+9fOuagYJRfDqfReKBzMweOLDiNa8iP5g9vMhpuv6OPlvpXwm9Sa9ZXIbNl1MBGk0fthPgxdDLw=",
    },
];

fn check(
    s: &Rrsig,
    rrset: &[ResourceRecord],
    keys: &[ResourceRecord],
    now: u64,
) -> Result<(), RrsigError> {
    verify_rrsig(s, rrset, keys, now, &mut CryptoBudget::default())
}

#[test]
fn rfc_vectors_verify() {
    for v in VECTORS {
        let key = rr(v.dnskey);
        let sig = rr(v.rrsig);
        let rrset = vec![rr(v.rrset)];
        assert_eq!(
            dnskey_of(&key).key_tag(),
            rrsig_of(&sig).key_tag,
            "{}",
            v.dnskey
        );
        assert_eq!(
            check(
                rrsig_of(&sig),
                &rrset,
                std::slice::from_ref(&key),
                during(&sig)
            ),
            Ok(()),
            "{}",
            v.rrsig
        );
        if !v.ds.is_empty() {
            let Rdata::Ds(ds) = rr(v.ds).rdata else {
                panic!("not a DS")
            };
            assert!(dnskey_matches_ds(&key.name, dnskey_of(&key), &ds));
            assert_eq!(
                create_ds(&key.name, dnskey_of(&key), DigestType(ds.digest_type)),
                Some(ds)
            );
        }
    }
}

fn with_key(key: &ResourceRecord, f: impl FnOnce(&mut Dnskey)) -> ResourceRecord {
    let mut k = key.clone();
    if let Rdata::Dnskey(d) = &mut k.rdata {
        f(d);
    }
    k
}

#[test]
fn failures_are_reported_like_upstream() {
    let v = &VECTORS[4];
    let key = rr(v.dnskey);
    let sig = rr(v.rrsig);
    let rrset = vec![rr(v.rrset)];
    let keys = std::slice::from_ref(&key);
    let s = rrsig_of(&sig);
    let now = during(&sig);
    assert_eq!(
        check(s, &rrset, keys, u64::from(s.expiration) + 1),
        Err(RrsigError::Expired)
    );
    assert_eq!(
        check(s, &rrset, keys, u64::from(s.inception) - 1),
        Err(RrsigError::NotYetValid)
    );
    let mut backwards = s.clone();
    std::mem::swap(&mut backwards.inception, &mut backwards.expiration);
    assert_eq!(
        check(&backwards, &rrset, keys, now),
        Err(RrsigError::ExpiredBeforeValid)
    );
    // Changed data.
    let other = vec![rr("www.example.net. 3600 IN A 192.0.2.2")];
    assert_eq!(check(s, &other, keys, now), Err(RrsigError::Bogus));
    // The records' TTL does not matter, the original TTL does; nor does the owner's case.
    assert_eq!(
        check(s, &[rr("www.example.net. 60 IN A 192.0.2.1")], keys, now),
        Ok(())
    );
    assert_eq!(
        check(s, &[rr("WWW.Example.NET. 3600 IN A 192.0.2.1")], keys, now),
        Ok(())
    );
    // Duplicates are signed once.
    let dup = vec![rr(v.rrset), rr(v.rrset)];
    assert_eq!(check(s, &dup, keys, now), Ok(()));
    // No matching key, unsupported algorithm, no zone bit.
    assert_eq!(check(s, &rrset, &[], now), Err(RrsigError::DnskeyMissing));
    let dsa_key = with_key(&key, |k| k.algorithm = 3);
    let mut dsa = s.clone();
    dsa.algorithm = 3;
    dsa.key_tag = dnskey_of(&dsa_key).key_tag();
    assert_eq!(
        check(&dsa, &rrset, std::slice::from_ref(&dsa_key), now),
        Err(RrsigError::UnsupportedAlgorithm)
    );
    let no_zone = with_key(&key, |k| k.flags &= !Dnskey::FLAG_ZONE);
    let mut s2 = s.clone();
    s2.key_tag = dnskey_of(&no_zone).key_tag();
    assert_eq!(
        check(&s2, &rrset, std::slice::from_ref(&no_zone), now),
        Err(RrsigError::NoZoneKeyBit)
    );
    // More labels than the owner has.
    let mut labels = s.clone();
    labels.labels = 4;
    assert_eq!(
        check(&labels, &rrset, keys, now),
        Err(RrsigError::LabelMismatch)
    );
    // A revoked key validates only DNSKEY RRsets.
    let revoked = with_key(&key, |k| k.flags |= Dnskey::FLAG_REVOKE);
    let mut s3 = s.clone();
    s3.key_tag = dnskey_of(&revoked).key_tag();
    assert_eq!(
        check(&s3, &rrset, std::slice::from_ref(&revoked), now),
        Err(RrsigError::DnskeyMissing)
    );
}

#[test]
fn crypto_failure_budget() {
    let v = &VECTORS[4];
    let key = rr(v.dnskey);
    let sig = rr(v.rrsig);
    let other = vec![rr("www.example.net. 3600 IN A 192.0.2.2")];
    let keys = std::slice::from_ref(&key);
    let mut budget = CryptoBudget::default();
    for _ in 0..MAX_CRYPTO_FAILURES {
        assert_eq!(
            verify_rrsig(rrsig_of(&sig), &other, keys, during(&sig), &mut budget),
            Err(RrsigError::Bogus)
        );
    }
    assert_eq!(
        verify_rrsig(rrsig_of(&sig), &other, keys, during(&sig), &mut budget),
        Err(RrsigError::TooManyFailures)
    );
    assert_eq!(
        RrsigError::TooManyFailures.ede(),
        ede::TOO_MANY_CRYPTO_VALIDATIONS
    );
}

#[test]
fn wildcard_owner() {
    let n = |s: &str| Name::parse(s).unwrap();
    assert_eq!(label_count(&n("*.example.com.")), 2);
    assert_eq!(
        signed_owner(&n("a.b.example.com."), 2),
        Some(n("*.example.com."))
    );
    assert_eq!(
        signed_owner(&n("A.example.com."), 3),
        Some(n("a.example.com."))
    );
    assert_eq!(signed_owner(&n("example.com."), 3), None);
}

#[test]
fn verify_rrset_picks_matching_rrsig() {
    let v = &VECTORS[4];
    let key = rr(v.dnskey);
    let good = rr(v.rrsig);
    let mut bad = good.clone();
    if let Rdata::Rrsig(s) = &mut bad.rdata {
        s.signature[0] ^= 1;
    }
    let rrset = vec![rr(v.rrset)];
    let now = during(&good);
    let keys = std::slice::from_ref(&key);
    let mut budget = CryptoBudget::default();
    assert_eq!(
        verify_rrset(&rrset, &[bad.clone(), good], keys, now, &mut budget),
        Ok(())
    );
    assert_eq!(budget.remaining_failures, MAX_CRYPTO_FAILURES - 1);
    assert_eq!(
        verify_rrset(&rrset, &[bad], keys, now, &mut CryptoBudget::default()),
        Err(RrsigError::Bogus)
    );
    assert_eq!(
        verify_rrset(&rrset, &[], keys, now, &mut CryptoBudget::default()),
        Err(RrsigError::Missing)
    );
}
