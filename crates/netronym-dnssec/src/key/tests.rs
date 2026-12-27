use super::*;
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Sign, PrivateKey as RsaPrivateKey};

/// RFC 3110 public key from an `rsa` key.
fn dnskey_public_key(key: &RsaPrivateKey) -> Vec<u8> {
    let e = key.e_bytes();
    let n = key.n_bytes();
    let mut out = Vec::new();
    if e.len() < 256 {
        out.push(e.len() as u8);
    } else {
        out.push(0);
        out.extend_from_slice(&(e.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(&e);
    out.extend_from_slice(&n);
    out
}

/// RSA signatures made by an independent implementation (the `rsa` crate) verify with ring.
#[test]
fn rsa_signatures_from_another_implementation() {
    use sha1::Digest as _;
    let key = RsaPrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
    let public = dnskey_public_key(&key);
    let data = b"netronym dnssec test data";
    let sha1 = key
        .sign(Pkcs1v15Sign::new::<sha1::Sha1>(), &sha1::Sha1::digest(data))
        .unwrap();
    let sha256 = key
        .sign(
            Pkcs1v15Sign::new::<sha2::Sha256>(),
            &sha2::Sha256::digest(data),
        )
        .unwrap();
    let sha512 = key
        .sign(
            Pkcs1v15Sign::new::<sha2::Sha512>(),
            &sha2::Sha512::digest(data),
        )
        .unwrap();
    let cases = [
        (Algorithm::RSASHA1, &sha1),
        (Algorithm::RSASHA1_NSEC3_SHA1, &sha1),
        (Algorithm::RSASHA256, &sha256),
        (Algorithm::RSASHA512, &sha512),
    ];
    for (alg, sig) in cases {
        assert!(verify_signature(alg, &public, data, sig), "{}", alg.name());
        assert!(
            !verify_signature(alg, &public, b"other data", sig),
            "{}",
            alg.name()
        );
    }
    assert!(!verify_signature(
        Algorithm::RSASHA512,
        &public,
        data,
        &sha256
    ));
}

#[test]
fn rfc3110_key_format() {
    assert_eq!(
        rsa_components(&[1, 3, 0xaa, 0xbb]),
        Some((&[3u8][..], &[0xaa, 0xbb][..]))
    );
    assert_eq!(
        rsa_components(&[0, 0, 1, 3, 0xaa]),
        Some((&[3u8][..], &[0xaa][..]))
    );
    assert_eq!(rsa_components(&[]), None);
    assert_eq!(rsa_components(&[5, 1, 2]), None);
    assert_eq!(rsa_components(&[1, 3]), None, "no modulus");
}

#[test]
fn malformed_keys_never_verify() {
    for alg in [
        Algorithm::RSASHA256,
        Algorithm::ECDSAP256SHA256,
        Algorithm::ECDSAP384SHA384,
        Algorithm::ED25519,
        Algorithm::ED448,
        Algorithm::DSA,
        Algorithm::RSAMD5,
        Algorithm(200),
    ] {
        assert!(
            !verify_signature(alg, &[1, 2, 3], b"x", &[0; 64]),
            "{}",
            alg.name()
        );
    }
}
