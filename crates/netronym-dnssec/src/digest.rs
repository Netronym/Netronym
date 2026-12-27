//! DS digests (RFC 4034 section 5.1.4, RFC 4509, RFC 6605): `digest = hash(owner | DNSKEY RDATA)`
//! with the owner name in canonical form.

use netronym_proto::Name;
use netronym_proto::rdata::{Dnskey, Ds};
use netronym_proto::wire::{Canonical, Compression, Writer};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384};

use crate::algorithm::DigestType;

fn digest_input(owner: &Name, key: &Dnskey) -> Vec<u8> {
    let mut w = Writer::new();
    w.name(owner, Compression::Never, Canonical::Lowercase);
    w.u16(key.flags);
    w.u8(key.protocol);
    w.u8(key.algorithm);
    w.bytes(&key.public_key);
    w.into_bytes()
}

/// The digest of `key` at `owner` with `digest_type`, or `None` for an unsupported type.
pub fn dnskey_digest(owner: &Name, key: &Dnskey, digest_type: DigestType) -> Option<Vec<u8>> {
    let data = digest_input(owner, key);
    Some(match digest_type {
        DigestType::SHA1 => Sha1::digest(&data).to_vec(),
        DigestType::SHA256 => Sha256::digest(&data).to_vec(),
        DigestType::SHA384 => Sha384::digest(&data).to_vec(),
        _ => return None,
    })
}

pub fn create_ds(owner: &Name, key: &Dnskey, digest_type: DigestType) -> Option<Ds> {
    Some(Ds {
        key_tag: key.key_tag(),
        algorithm: key.algorithm,
        digest_type: digest_type.0,
        digest: dnskey_digest(owner, key, digest_type)?,
    })
}

/// The DS digest matches the key (callers also compare the key tag and
/// algorithm).
pub fn dnskey_matches_ds(owner: &Name, key: &Dnskey, ds: &Ds) -> bool {
    dnskey_digest(owner, key, DigestType(ds.digest_type)).is_some_and(|d| d == ds.digest)
}
