//! RRset signing (RFC 4034 section 3.1.8.1) and DNSSEC private keys.
//!
//! Derived from the server's `Dns/Dnssec/Dnssec{Rsa,Ecdsa,Eddsa}PrivateKey.cs` (`Create`,
//! `SignHash`, public key formats). ring signs ECDSA and Ed25519; the `rsa` crate generates and
//! signs RSA keys (PKCS #1 v1.5, RFC 5702/3110) and `ed448-goldilocks-plus` Ed448 (RFC 8080).
//! Private keys are kept as bytes for storage: PKCS #8 DER for RSA and ECDSA, the raw secret for
//! Ed25519 (32 bytes) and Ed448 (57 bytes).

use netronym_proto::rdata::{Dnskey, Rrsig};
use netronym_proto::{Name, Rdata, ResourceRecord, Rtype};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair,
    KeyPair,
};
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rsa::traits::PublicKeyParts;
use rsa::{BoxedUint, Pkcs1v15Sign, PrivateKey as RsaPrivateKey};

use crate::algorithm::Algorithm;
use crate::rrsig::{label_count, signed_data};

#[derive(Debug, thiserror::Error)]
pub enum SignError {
    #[error("invalid key material")]
    Key,
    #[error("unsupported signing algorithm {0}")]
    Algorithm(u8),
    #[error("RSA key size must be 1024-4096 bits")]
    KeySize,
    #[error("signing failed")]
    Sign,
    #[error("the records do not form one RRset")]
    RRset,
    #[error("{0}")]
    Pem(&'static str),
}

/// The first `-----BEGIN X-----` block: its label and decoded bytes.
fn pem_block(text: &str) -> Option<(String, Vec<u8>)> {
    let start = text.find("-----BEGIN ")?;
    let rest = &text[start + 11..];
    let label_end = rest.find("-----")?;
    let label = rest[..label_end].to_string();
    let body = &rest[label_end + 5..];
    let end = body.find(&format!("-----END {label}-----"))?;
    let b64: String = body[..end].chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = data_encoding::BASE64.decode(b64.as_bytes()).ok()?;
    Some((label, bytes))
}

/// One DER element: its tag, content and what follows.
fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n].iter().fold(0usize, |a, b| (a << 8) | *b as usize);
        (len, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// `len` random bytes from the system's secure generator (NSEC3 salts).
pub fn random_bytes(len: usize) -> Result<Vec<u8>, SignError> {
    let mut v = vec![0u8; len];
    SystemRandom::new()
        .fill(&mut v)
        .map_err(|_| SignError::Key)?;
    Ok(v)
}

/// `b` without its leading zero octets.
fn trim(b: &[u8]) -> &[u8] {
    &b[b.iter().position(|x| *x != 0).unwrap_or(b.len())..]
}

/// A DER element (definite length).
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend_from_slice(&bytes);
    }
    out.extend_from_slice(content);
    out
}

/// A private key that signs RRsets.
pub enum SigningKey {
    Ed25519 {
        pair: Ed25519KeyPair,
        seed: [u8; 32],
    },
    Ecdsa {
        algorithm: Algorithm,
        pair: EcdsaKeyPair,
        pkcs8: Vec<u8>,
    },
    Ed448(Box<ed448_goldilocks_plus::SigningKey>),
    Rsa {
        algorithm: Algorithm,
        key: Box<RsaPrivateKey>,
    },
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("algorithm", &self.algorithm())
            .finish_non_exhaustive()
    }
}

fn ecdsa_alg(a: Algorithm) -> Option<&'static ring::signature::EcdsaSigningAlgorithm> {
    match a {
        Algorithm::ECDSAP256SHA256 => Some(&ECDSA_P256_SHA256_FIXED_SIGNING),
        Algorithm::ECDSAP384SHA384 => Some(&ECDSA_P384_SHA384_FIXED_SIGNING),
        _ => None,
    }
}

fn is_rsa_signing(a: Algorithm) -> bool {
    matches!(
        a,
        Algorithm::RSASHA1
            | Algorithm::RSASHA1_NSEC3_SHA1
            | Algorithm::RSASHA256
            | Algorithm::RSASHA512
    )
}

impl SigningKey {
    /// An Ed25519 key from its 32-byte seed.
    pub fn ed25519_from_seed(seed: &[u8; 32]) -> Result<Self, SignError> {
        Ed25519KeyPair::from_seed_unchecked(seed)
            .map(|pair| SigningKey::Ed25519 { pair, seed: *seed })
            .map_err(|_| SignError::Key)
    }

    /// A new random key for `algorithm`. `rsa_bits` is the RSA modulus size (1024-4096);
    /// other algorithms ignore it.
    pub fn generate_with_size(algorithm: Algorithm, rsa_bits: usize) -> Result<Self, SignError> {
        let rng = SystemRandom::new();
        match algorithm {
            Algorithm::ED25519 => {
                let mut seed = [0u8; 32];
                rng.fill(&mut seed).map_err(|_| SignError::Key)?;
                Self::ed25519_from_seed(&seed)
            }
            Algorithm::ED448 => {
                let mut secret = [0u8; 57];
                rng.fill(&mut secret).map_err(|_| SignError::Key)?;
                Self::from_private_bytes(algorithm, &secret)
            }
            a if ecdsa_alg(a).is_some() => {
                let alg = ecdsa_alg(a).ok_or(SignError::Key)?;
                let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng).map_err(|_| SignError::Key)?;
                Self::from_private_bytes(a, pkcs8.as_ref())
            }
            a if is_rsa_signing(a) => {
                if !(1024..=4096).contains(&rsa_bits) {
                    return Err(SignError::KeySize);
                }
                let key = RsaPrivateKey::new(&mut getrandom::SysRng, rsa_bits)
                    .map_err(|_| SignError::Key)?;
                Ok(SigningKey::Rsa {
                    algorithm: a,
                    key: Box::new(key),
                })
            }
            a => Err(SignError::Algorithm(a.0)),
        }
    }

    /// An RSA key from its components (big-endian unsigned integers), as other servers store
    /// them.
    pub fn rsa_from_components(
        algorithm: Algorithm,
        modulus: &[u8],
        exponent: &[u8],
        d: &[u8],
        p: &[u8],
        q: &[u8],
    ) -> Result<Self, SignError> {
        if !is_rsa_signing(algorithm) {
            return Err(SignError::Algorithm(algorithm.0));
        }
        let modulus = trim(modulus);
        // The private components share the modulus's (public) storage width.
        let bits = u32::try_from(modulus.len() * 8).map_err(|_| SignError::KeySize)?;
        let private =
            |b: &[u8]| BoxedUint::from_be_slice(trim(b), bits).map_err(|_| SignError::Key);
        let key = RsaPrivateKey::from_components(
            BoxedUint::from_be_slice_vartime(modulus),
            BoxedUint::from_be_slice_vartime(trim(exponent)),
            private(d)?,
            vec![private(p)?, private(q)?],
        )
        .map_err(|_| SignError::Key)?;
        key.validate().map_err(|_| SignError::Key)?;
        if !(1024..=4096).contains(&(key.size() * 8)) {
            return Err(SignError::KeySize);
        }
        Ok(SigningKey::Rsa {
            algorithm,
            key: Box::new(key),
        })
    }

    /// An ECDSA key from its private scalar and public point (big-endian), as other servers
    /// store them.
    pub fn ecdsa_from_components(
        algorithm: Algorithm,
        d: &[u8],
        x: &[u8],
        y: &[u8],
    ) -> Result<Self, SignError> {
        // id-ecPublicKey, and the curve: prime256v1 or secp384r1.
        const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
        let (curve, size): (&[u8], usize) = match algorithm {
            Algorithm::ECDSAP256SHA256 => (&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07], 32),
            Algorithm::ECDSAP384SHA384 => (&[0x2b, 0x81, 0x04, 0x00, 0x22], 48),
            a => return Err(SignError::Algorithm(a.0)),
        };
        let fixed = |b: &[u8]| -> Result<Vec<u8>, SignError> {
            let b = &b[b.iter().position(|x| *x != 0).unwrap_or(b.len())..];
            if b.len() > size {
                return Err(SignError::Key);
            }
            let mut v = vec![0u8; size - b.len()];
            v.extend_from_slice(b);
            Ok(v)
        };
        let (d, x, y) = (fixed(d)?, fixed(x)?, fixed(y)?);
        let mut point = vec![0x04];
        point.extend_from_slice(&x);
        point.extend_from_slice(&y);
        let mut bits = vec![0x00];
        bits.extend_from_slice(&point);
        // RFC 5915 ECPrivateKey inside RFC 5208 PrivateKeyInfo.
        let ec_private_key = der(
            0x30,
            &[
                der(0x02, &[0x01]),
                der(0x04, &d),
                der(0xa1, &der(0x03, &bits)),
            ]
            .concat(),
        );
        let pkcs8 = der(
            0x30,
            &[
                der(0x02, &[0x00]),
                der(0x30, &[der(0x06, EC_PUBLIC_KEY), der(0x06, curve)].concat()),
                der(0x04, &ec_private_key),
            ]
            .concat(),
        );
        Self::from_private_bytes(algorithm, &pkcs8)
    }

    /// A key from a PEM file (bring your own key): PKCS#8 (`PRIVATE KEY`, every algorithm),
    /// PKCS#1 (`RSA PRIVATE KEY`) or SEC1 (`EC PRIVATE KEY`, with its public key). The key must
    /// suit `algorithm`.
    pub fn from_pem(algorithm: Algorithm, pem: &str) -> Result<Self, SignError> {
        let (label, der) = pem_block(pem).ok_or(SignError::Pem("no PEM private key block"))?;
        let mismatch = SignError::Pem("the key does not match the algorithm");
        match label.as_str() {
            "PRIVATE KEY" => {
                let info = rsa::pkcs8::PrivateKeyInfoRef::try_from(der.as_slice())
                    .map_err(|_| SignError::Pem("not a PKCS#8 private key"))?;
                let oid = info.algorithm.oid.as_bytes();
                match algorithm {
                    Algorithm::ED25519 | Algorithm::ED448 => {
                        let (want, len) = if algorithm == Algorithm::ED25519 {
                            (&[0x2b, 0x65, 0x70][..], 32)
                        } else {
                            (&[0x2b, 0x65, 0x71][..], 57)
                        };
                        if oid != want {
                            return Err(mismatch);
                        }
                        match tlv(info.private_key.as_bytes()) {
                            Some((0x04, key, [])) if key.len() == len => {
                                Self::from_private_bytes(algorithm, key)
                            }
                            _ => Err(SignError::Key),
                        }
                    }
                    a if ecdsa_alg(a).is_some() => {
                        if oid != [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01] {
                            return Err(mismatch);
                        }
                        Self::from_sec1(algorithm, info.private_key.as_bytes())
                    }
                    a if is_rsa_signing(a) => {
                        if oid != [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01] {
                            return Err(mismatch);
                        }
                        Self::from_private_bytes(algorithm, &der)
                    }
                    a => Err(SignError::Algorithm(a.0)),
                }
            }
            "RSA PRIVATE KEY" if is_rsa_signing(algorithm) => {
                use rsa::pkcs1::DecodeRsaPrivateKey;
                let key = RsaPrivateKey::from_pkcs1_der(&der).map_err(|_| SignError::Key)?;
                let pkcs8 = key.to_pkcs8_der().map_err(|_| SignError::Key)?;
                Self::from_private_bytes(algorithm, pkcs8.as_bytes())
            }
            "EC PRIVATE KEY" if ecdsa_alg(algorithm).is_some() => Self::from_sec1(algorithm, &der),
            "RSA PRIVATE KEY" | "EC PRIVATE KEY" => Err(mismatch),
            _ => Err(SignError::Pem(
                "unsupported PEM block (expected a private key)",
            )),
        }
    }

    /// An RFC 5915 ECPrivateKey: the private scalar and the public point (`[1]`).
    fn from_sec1(algorithm: Algorithm, der_bytes: &[u8]) -> Result<Self, SignError> {
        let Some((0x30, mut body, _)) = tlv(der_bytes) else {
            return Err(SignError::Key);
        };
        let mut d = None;
        let mut point = None;
        while let Some((tag, content, rest)) = tlv(body) {
            match tag {
                0x04 => d = Some(content),
                0xa1 => {
                    if let Some((0x03, [0x00, 0x04, xy @ ..], _)) = tlv(content) {
                        point = Some(xy);
                    }
                }
                _ => {}
            }
            body = rest;
        }
        let (d, xy) = d
            .zip(point)
            .ok_or(SignError::Pem("the EC key has no public key part"))?;
        if xy.len() % 2 != 0 {
            return Err(SignError::Key);
        }
        let (x, y) = xy.split_at(xy.len() / 2);
        let size = if algorithm == Algorithm::ECDSAP256SHA256 {
            32
        } else {
            48
        };
        if x.len() != size {
            return Err(SignError::Pem("the key does not match the algorithm"));
        }
        Self::ecdsa_from_components(algorithm, d, x, y)
    }

    /// A new random key for `algorithm` (2048-bit for RSA).
    pub fn generate(algorithm: Algorithm) -> Result<Self, SignError> {
        Self::generate_with_size(algorithm, 2048)
    }

    /// A key from the bytes [`Self::private_bytes`] returned.
    pub fn from_private_bytes(algorithm: Algorithm, bytes: &[u8]) -> Result<Self, SignError> {
        match algorithm {
            Algorithm::ED25519 => {
                let seed: [u8; 32] = bytes.try_into().map_err(|_| SignError::Key)?;
                Self::ed25519_from_seed(&seed)
            }
            Algorithm::ED448 => ed448_goldilocks_plus::SigningKey::try_from(bytes)
                .map(|k| SigningKey::Ed448(Box::new(k)))
                .map_err(|_| SignError::Key),
            a if ecdsa_alg(a).is_some() => {
                let alg = ecdsa_alg(a).ok_or(SignError::Key)?;
                EcdsaKeyPair::from_pkcs8(alg, bytes, &SystemRandom::new())
                    .map(|pair| SigningKey::Ecdsa {
                        algorithm: a,
                        pair,
                        pkcs8: bytes.to_vec(),
                    })
                    .map_err(|_| SignError::Key)
            }
            a if is_rsa_signing(a) => {
                let key = RsaPrivateKey::from_pkcs8_der(bytes).map_err(|_| SignError::Key)?;
                if !(1024..=4096).contains(&(key.size() * 8)) {
                    return Err(SignError::KeySize);
                }
                Ok(SigningKey::Rsa {
                    algorithm: a,
                    key: Box::new(key),
                })
            }
            a => Err(SignError::Algorithm(a.0)),
        }
    }

    /// The private key for storage (see the module documentation for the formats).
    pub fn private_bytes(&self) -> Result<Vec<u8>, SignError> {
        Ok(match self {
            SigningKey::Ed25519 { seed, .. } => seed.to_vec(),
            SigningKey::Ecdsa { pkcs8, .. } => pkcs8.clone(),
            SigningKey::Ed448(k) => k.to_bytes().to_vec(),
            SigningKey::Rsa { key, .. } => key
                .to_pkcs8_der()
                .map_err(|_| SignError::Key)?
                .as_bytes()
                .to_vec(),
        })
    }

    pub fn algorithm(&self) -> Algorithm {
        match self {
            SigningKey::Ed25519 { .. } => Algorithm::ED25519,
            SigningKey::Ecdsa { algorithm, .. } | SigningKey::Rsa { algorithm, .. } => *algorithm,
            SigningKey::Ed448(_) => Algorithm::ED448,
        }
    }

    /// The RSA modulus size in bits (`None` for other algorithms).
    pub fn rsa_bits(&self) -> Option<usize> {
        match self {
            SigningKey::Rsa { key, .. } => Some(key.size() * 8),
            _ => None,
        }
    }

    /// The public key in DNSKEY form: RFC 3110 for RSA, RFC 6605 (the uncompressed point
    /// without its `0x04` prefix) for ECDSA, RFC 8080 for EdDSA.
    pub fn public_key(&self) -> Vec<u8> {
        match self {
            SigningKey::Ed25519 { pair, .. } => pair.public_key().as_ref().to_vec(),
            SigningKey::Ecdsa { pair, .. } => pair.public_key().as_ref()[1..].to_vec(),
            SigningKey::Ed448(k) => k.verifying_key().to_bytes().to_vec(),
            SigningKey::Rsa { key, .. } => {
                let e = key.e_bytes();
                let n = key.n_bytes();
                let mut out = Vec::with_capacity(3 + e.len() + n.len());
                match u8::try_from(e.len()) {
                    Ok(len) => out.push(len),
                    Err(_) => {
                        out.push(0);
                        out.extend_from_slice(&(e.len() as u16).to_be_bytes());
                    }
                }
                out.extend_from_slice(&e);
                out.extend_from_slice(&n);
                out
            }
        }
    }

    /// The DNSKEY record data for this key.
    pub fn dnskey(&self, flags: u16) -> Dnskey {
        Dnskey {
            flags,
            protocol: 3,
            algorithm: self.algorithm().0,
            public_key: self.public_key(),
        }
    }

    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>, SignError> {
        match self {
            SigningKey::Ed25519 { pair, .. } => Ok(pair.sign(data).as_ref().to_vec()),
            SigningKey::Ecdsa { pair, .. } => pair
                .sign(&SystemRandom::new(), data)
                .map(|s| s.as_ref().to_vec())
                .map_err(|_| SignError::Sign),
            SigningKey::Ed448(k) => Ok(k.sign_raw(data).to_bytes().to_vec()),
            SigningKey::Rsa { algorithm, key } => {
                use sha1::Digest as _;
                let (scheme, hash) = match *algorithm {
                    Algorithm::RSASHA1 | Algorithm::RSASHA1_NSEC3_SHA1 => (
                        Pkcs1v15Sign::new::<sha1::Sha1>(),
                        sha1::Sha1::digest(data).to_vec(),
                    ),
                    Algorithm::RSASHA256 => (
                        Pkcs1v15Sign::new::<sha2::Sha256>(),
                        sha2::Sha256::digest(data).to_vec(),
                    ),
                    Algorithm::RSASHA512 => (
                        Pkcs1v15Sign::new::<sha2::Sha512>(),
                        sha2::Sha512::digest(data).to_vec(),
                    ),
                    a => return Err(SignError::Algorithm(a.0)),
                };
                // Blinded private-key operation (hardening against timing side channels,
                // RUSTSEC-2023-0071).
                key.sign_with_rng(&mut getrandom::SysRng, scheme, &hash)
                    .map_err(|_| SignError::Sign)
            }
        }
    }
}

/// Signs `rrset` (records sharing owner, type and class) with `key`, whose DNSKEY has
/// `key_tag`, as zone `signer`, valid from `inception` to `expiration` (Unix seconds mod 2^32).
pub fn sign_rrset(
    rrset: &[ResourceRecord],
    key: &SigningKey,
    key_tag: u16,
    signer: &Name,
    inception: u32,
    expiration: u32,
) -> Result<ResourceRecord, SignError> {
    let first = rrset.first().ok_or(SignError::RRset)?;
    if rrset
        .iter()
        .any(|r| r.name != first.name || r.rtype != first.rtype || r.class != first.class)
    {
        return Err(SignError::RRset);
    }
    let mut rrsig = Rrsig {
        type_covered: first.rtype,
        algorithm: key.algorithm().0,
        labels: label_count(&first.name),
        original_ttl: first.ttl,
        expiration,
        inception,
        key_tag,
        signer_name: signer.clone(),
        signature: Vec::new(),
    };
    let data = signed_data(&rrsig, rrset).ok_or(SignError::RRset)?;
    rrsig.signature = key.sign(&data)?;
    Ok(ResourceRecord::with_type(
        first.name.clone(),
        Rtype::RRSIG,
        first.class,
        first.ttl,
        Rdata::Rrsig(rrsig),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rrsig::{CryptoBudget, verify_rrset};
    use rsa::traits::PrivateKeyParts;

    #[test]
    fn keys_from_components() {
        let hex = |s: &str| data_encoding::HEXUPPER.decode(s.as_bytes()).unwrap();
        // RFC 6979 A.2.5 (P-256).
        let (d, x, y) = (
            hex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721"),
            hex("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"),
            hex("7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299"),
        );
        let key =
            SigningKey::ecdsa_from_components(Algorithm::ECDSAP256SHA256, &d, &x, &y).unwrap();
        assert_eq!(key.public_key(), [x.clone(), y.clone()].concat());
        // A public point that does not belong to the scalar is refused.
        let mut wrong = y.clone();
        wrong[31] ^= 1;
        assert!(
            SigningKey::ecdsa_from_components(Algorithm::ECDSAP256SHA256, &d, &x, &wrong).is_err()
        );
        assert!(SigningKey::ecdsa_from_components(Algorithm::RSASHA256, &d, &x, &y).is_err());

        let generated = RsaPrivateKey::new(&mut getrandom::SysRng, 1024).unwrap();
        let p = &generated.primes()[0];
        let q = &generated.primes()[1];
        let key = SigningKey::rsa_from_components(
            Algorithm::RSASHA256,
            &generated.n_bytes(),
            &generated.e_bytes(),
            &generated.d().to_be_bytes(),
            &p.to_be_bytes(),
            &q.to_be_bytes(),
        )
        .unwrap();
        let expected = SigningKey::Rsa {
            algorithm: Algorithm::RSASHA256,
            key: Box::new(generated),
        };
        assert_eq!(key.public_key(), expected.public_key());
    }

    #[test]
    fn signatures_verify() {
        let origin = Name::parse("example.").unwrap();
        for alg in [
            Algorithm::ED25519,
            Algorithm::ED448,
            Algorithm::ECDSAP256SHA256,
            Algorithm::ECDSAP384SHA384,
            Algorithm::RSASHA1,
            Algorithm::RSASHA1_NSEC3_SHA1,
            Algorithm::RSASHA256,
            Algorithm::RSASHA512,
        ] {
            let generated = SigningKey::generate_with_size(alg, 1024).unwrap();
            // Keys survive a round trip through their stored form.
            let key =
                SigningKey::from_private_bytes(alg, &generated.private_bytes().unwrap()).unwrap();
            assert_eq!(key.public_key(), generated.public_key(), "{alg:?}");
            let dnskey = ResourceRecord::new(
                origin.clone(),
                3600,
                Rdata::Dnskey(key.dnskey(Dnskey::FLAG_ZONE | Dnskey::FLAG_SEP)),
            );
            let tag = match &dnskey.rdata {
                Rdata::Dnskey(k) => k.key_tag(),
                _ => unreachable!(),
            };
            let rrset =
                vec![ResourceRecord::parse("www.example. 300 IN A 192.0.2.1", &origin, 0).unwrap()];
            let sig = sign_rrset(&rrset, &key, tag, &origin, 1_000, 2_000_000_000).unwrap();
            assert_eq!(
                verify_rrset(
                    &rrset,
                    &[sig],
                    &[dnskey],
                    1_700_000_000,
                    &mut CryptoBudget::default()
                ),
                Ok(()),
                "{alg:?}"
            );
        }
    }

    #[test]
    fn keys_from_pem_files() {
        use crate::key::verify_signature;
        let pem = |f: &str| {
            std::fs::read_to_string(format!(
                "{}/tests/throwaway-keys/{f}.pem",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap()
        };
        // The public keys openssl derives from the same files.
        let cases = [
            (
                "ed25519",
                Algorithm::ED25519,
                Some("0353412d90caa0833908241283e833c94a3b8304cccd90954b5325354fee15a6"),
            ),
            (
                "ed448",
                Algorithm::ED448,
                Some(
                    "bdc4b646b912a833c8c8fd094db595821ff69e4cae806e675510238a698d8f19abc23bf175ffc6c81a6e3cb5d6f5aa778d503dec8db2ff7f00",
                ),
            ),
            (
                "p256",
                Algorithm::ECDSAP256SHA256,
                Some(
                    "1698087987d6a8e9387c3f678506e4df550c675003bd84534dd6883c00037a51116261accebb0f75975f37491d7ded8de6b1fd1e605fa2476daac3de70f876b3",
                ),
            ),
            (
                "p384-sec1",
                Algorithm::ECDSAP384SHA384,
                Some(
                    "3110f9fb0b0895716f5bd0d1ee4bbfdbdfa09aad1b97ebb19990dfffe61bda5b9a6f2577e23c71f58306b24d9df5e4415a3f668ef7c9817950bb9076e8c5138486f8ce380f50256642468af50425f9748ceb823f8d04ba8d62d106b0d3d50bce",
                ),
            ),
            ("rsa1", Algorithm::RSASHA256, None),
            ("rsa8", Algorithm::RSASHA512, None),
        ];
        for (file, alg, public) in cases {
            let key =
                SigningKey::from_pem(alg, &pem(file)).unwrap_or_else(|e| panic!("{file}: {e}"));
            if let Some(p) = public {
                assert_eq!(
                    data_encoding::HEXLOWER.encode(&key.public_key()),
                    p,
                    "{file}"
                );
            }
            let sig = key.sign(b"data").unwrap();
            assert!(
                verify_signature(alg, &key.public_key(), b"data", &sig),
                "{file}"
            );
            // Stored and loaded again.
            let again = SigningKey::from_private_bytes(alg, &key.private_bytes().unwrap()).unwrap();
            assert_eq!(again.public_key(), key.public_key());
        }
        for (file, alg) in [
            ("ed25519", Algorithm::ED448),
            ("ed25519", Algorithm::ECDSAP256SHA256),
            ("p256", Algorithm::ECDSAP384SHA384),
            ("p384-sec1", Algorithm::ECDSAP256SHA256),
            ("rsa1", Algorithm::ED25519),
            ("rsa8", Algorithm::ECDSAP256SHA256),
        ] {
            assert!(
                SigningKey::from_pem(alg, &pem(file)).is_err(),
                "{file} as {alg:?}"
            );
        }
        // PKCS #1 v1.5 signatures are deterministic: these match `openssl pkeyutl -sign`.
        for (file, alg, expected) in [
            (
                "rsa1",
                Algorithm::RSASHA1,
                "769994ca40c9e5c5fabbd976d4ccfa385a1b04eb75ac02a98ddabe64de59583b042a9f9248acd3b82dbf801f100447ce71a5e973629302bcfacfbf872550073503e3bb4eaf91dbec26abb35916da972fc9a78b0b857feeb98620a064ed95773b88834e564d62779cafe54613116ca68aeadeb60a1876268e55f379518e023205",
            ),
            (
                "rsa1",
                Algorithm::RSASHA256,
                "ba80809c88e4b98637bb4f98e625fe8fc1acbfe4fb9b86592eab018331af90d3c0a02ebc1850c77331a73dbb55c27e31b47016ecc399a50103d2e2cc966963e431ca5192c5a52a6d21abc024bc3ef68fbff1322dbd7762291f6ad317552506ab3e7f9b5572e646c9b1e49ed58c576ad73eb49020c2116535a68b42903c149b10",
            ),
            (
                "rsa8",
                Algorithm::RSASHA512,
                "5a07330849fc01a2324474553b78a9a30cb523dc18e0e1d04d51a1d9f7de13c9e7b76024ec0f9ba7488f7f0e72457d16cdb31f2a89bacd94227b0c1ecbcbe6582014fce35f1b7cb8e93575094adf559b3795b4c0a73c3d90d1691d83808a344096e0b309a77b8586b7b515a91d79fc9e732e84c9462f4d497e1f2593d8e96b53",
            ),
        ] {
            let key = SigningKey::from_pem(alg, &pem(file)).unwrap();
            let sig = key.sign(b"data").unwrap();
            assert_eq!(
                data_encoding::HEXLOWER.encode(&sig),
                expected,
                "{file} {alg:?}"
            );
        }
        assert!(SigningKey::from_pem(Algorithm::ED25519, "not a key").is_err());
        assert!(
            SigningKey::from_pem(
                Algorithm::ED25519,
                "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"
            )
            .is_err()
        );
    }
}
