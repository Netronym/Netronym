//! NSEC3 owner name hashing.

use netronym_proto::Name;
use netronym_proto::wire::{Canonical, Compression, Writer};
use sha1::{Digest, Sha1};

/// NSEC3 hash algorithm SHA-1, the only one defined.
pub const NSEC3_SHA1: u8 = 1;

/// `IH(salt, x, k)` with SHA-1, or `None` for another hash algorithm.
pub fn hash_owner_name(
    name: &Name,
    hash_algorithm: u8,
    iterations: u16,
    salt: &[u8],
) -> Option<Vec<u8>> {
    if hash_algorithm != NSEC3_SHA1 {
        return None;
    }
    let mut w = Writer::new();
    w.name(name, Compression::Never, Canonical::Lowercase);
    let mut h = Sha1::new();
    h.update(w.into_bytes());
    h.update(salt);
    let mut digest = h.finalize();
    for _ in 0..iterations {
        let mut h = Sha1::new();
        h.update(digest);
        h.update(salt);
        digest = h.finalize();
    }
    Some(digest.to_vec())
}

/// Lowercase unpadded base32hex, the form of NSEC3 owner labels.
pub fn base32hex(bytes: &[u8]) -> String {
    data_encoding::BASE32HEX_NOPAD
        .encode(bytes)
        .to_ascii_lowercase()
}

/// The hashed owner label in its base32hex form (lowercase, no padding).
pub fn hashed_owner_label(
    name: &Name,
    hash_algorithm: u8,
    iterations: u16,
    salt: &[u8],
) -> Option<String> {
    hash_owner_name(name, hash_algorithm, iterations, salt).map(|h| base32hex(&h))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 5155 appendix A: salt aabbccdd, 12 iterations.
    #[test]
    fn rfc5155_appendix_a() {
        let salt = [0xaa, 0xbb, 0xcc, 0xdd];
        let cases = [
            ("example.", "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom"),
            ("a.example.", "35mthgpgcu1qg68fab165klnsnk3dpvl"),
            ("ai.example.", "gjeqe526plbf1g8mklp59enfd789njgi"),
            ("ns1.example.", "2t7b4g4vsa5smi47k61mv5bv1a22bojr"),
            ("ns2.example.", "q04jkcevqvmu85r014c7dkba38o0ji5r"),
            ("w.example.", "k8udemvp1j2f7eg6jebps17vp3n8i58h"),
            ("*.w.example.", "r53bq7cc2uvmubfu5ocmm6pers9tk9en"),
            ("x.w.example.", "b4um86eghhds6nea196smvmlo4ors995"),
            ("y.w.example.", "ji6neoaepv8b5o6k4ev33abha8ht9fgc"),
            ("x.y.w.example.", "2vptu5timamqttgl4luu9kg21e0aor3s"),
            ("xx.example.", "t644ebqk9bibcna874givr6joj62mlhv"),
        ];
        for (name, hash) in cases {
            let n = Name::parse(name).unwrap();
            assert_eq!(
                hashed_owner_label(&n, NSEC3_SHA1, 12, &salt).as_deref(),
                Some(hash),
                "{name}"
            );
        }
        assert!(hash_owner_name(&Name::root(), 2, 0, &[]).is_none());
    }
}
