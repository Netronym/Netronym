//! Signature verification with a DNSKEY public key.
//!
//! Derived from TechnitiumLibrary
//! `TechnitiumLibrary.Net/Dns/Dnssec/Dnssec{Rsa,Ecdsa,Eddsa}PublicKey.cs` (GPL-3.0).
//!
//! Public key formats: RSA per RFC 3110 (exponent length, exponent, modulus), ECDSA per RFC 6605
//! (X || Y), EdDSA per RFC 8080 (the encoded point). Signatures: RSA PKCS#1 v1.5, ECDSA as
//! r || s, EdDSA as RFC 8032 (Ed448 with an empty context).

use ring::signature::{self as rs, UnparsedPublicKey};

use crate::algorithm::Algorithm;

/// RFC 3110: the exponent and modulus of an RSA public key.
pub fn rsa_components(key: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&first, rest) = key.split_first()?;
    let (exp_len, rest) = if first == 0 {
        let (len, rest) = rest.split_at_checked(2)?;
        (usize::from(u16::from_be_bytes([len[0], len[1]])), rest)
    } else {
        (usize::from(first), rest)
    };
    let (e, n) = rest.split_at_checked(exp_len)?;
    (!e.is_empty() && !n.is_empty()).then_some((e, n))
}

/// Whether `signature` over `data` verifies with `public_key` (DNSKEY public key field) for
/// `algorithm`. Unsupported algorithms and malformed keys never verify.
pub fn verify_signature(
    algorithm: Algorithm,
    public_key: &[u8],
    data: &[u8],
    signature: &[u8],
) -> bool {
    match algorithm {
        Algorithm::RSASHA1 | Algorithm::RSASHA1_NSEC3_SHA1 => verify_rsa(
            &rs::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
            public_key,
            data,
            signature,
        ),
        Algorithm::RSASHA256 => verify_rsa(
            &rs::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
            public_key,
            data,
            signature,
        ),
        Algorithm::RSASHA512 => verify_rsa(
            &rs::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
            public_key,
            data,
            signature,
        ),
        Algorithm::ECDSAP256SHA256 => verify_ecdsa(
            &rs::ECDSA_P256_SHA256_FIXED,
            64,
            public_key,
            data,
            signature,
        ),
        Algorithm::ECDSAP384SHA384 => verify_ecdsa(
            &rs::ECDSA_P384_SHA384_FIXED,
            96,
            public_key,
            data,
            signature,
        ),
        Algorithm::ED25519 => {
            public_key.len() == 32
                && UnparsedPublicKey::new(&rs::ED25519, public_key)
                    .verify(data, signature)
                    .is_ok()
        }
        Algorithm::ED448 => verify_ed448(public_key, data, signature),
        _ => false,
    }
}

fn verify_rsa(
    params: &'static rs::RsaParameters,
    public_key: &[u8],
    data: &[u8],
    signature: &[u8],
) -> bool {
    let Some((e, n)) = rsa_components(public_key) else {
        return false;
    };
    rs::RsaPublicKeyComponents { n, e }
        .verify(params, data, signature)
        .is_ok()
}

fn verify_ecdsa(
    alg: &'static rs::EcdsaVerificationAlgorithm,
    key_len: usize,
    public_key: &[u8],
    data: &[u8],
    signature: &[u8],
) -> bool {
    if public_key.len() != key_len {
        return false;
    }
    // Uncompressed SEC1 point.
    let mut point = Vec::with_capacity(key_len + 1);
    point.push(0x04);
    point.extend_from_slice(public_key);
    UnparsedPublicKey::new(alg, &point)
        .verify(data, signature)
        .is_ok()
}

fn verify_ed448(public_key: &[u8], data: &[u8], signature: &[u8]) -> bool {
    use ed448_goldilocks_plus::{Signature, VerifyingKey};
    let (Ok(key), Ok(sig)) = (
        <&[u8; 57]>::try_from(public_key),
        <&[u8; 114]>::try_from(signature),
    ) else {
        return false;
    };
    let (Ok(key), Ok(sig)) = (VerifyingKey::from_bytes(key), Signature::from_bytes(sig)) else {
        return false;
    };
    key.verify_raw(&sig, data).is_ok()
}

#[cfg(test)]
mod tests;
