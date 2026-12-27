//! Password hashes: Argon2id (RFC 9106) for every password set in Netronym, and Technitium DNS
//! Server's PBKDF2-HMAC-SHA256 so users imported from it can log in; their hash is
//! replaced with Argon2id at the first successful login. AdGuard Home's bcrypt hashes are
//! verified the same way for users imported from it, and so are Pi-hole's (BALLOON-SHA256, or
//! the double SHA-256 of Pi-hole v5).

use std::num::NonZeroU32;

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};

/// A stored password hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordHashValue {
    /// PHC string (`$argon2id$v=19$m=...`).
    Argon2(String),
    /// The imported users' scheme: lowercase hex of PBKDF2-HMAC-SHA256(UTF-8 password, salt,
    /// iterations, 32 bytes).
    Pbkdf2Sha256 {
        iterations: u32,
        /// Hex.
        salt: String,
        /// Hex.
        hash: String,
    },
    /// AdGuard Home's scheme: a bcrypt string (`$2a$10$...`).
    Bcrypt(String),
    /// Pi-hole's schemes: v6's PHC string (`$BALLOON-SHA256$v=1$s=1024,t=32$salt$hash`, nettle's
    /// `balloon_sha256`), or v5's lowercase hex of SHA-256 of the hex of SHA-256(password).
    Pihole(String),
    /// No password here: the user signs in through single sign-on or LDAP.
    External,
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    for p in parts {
        ctx.update(p);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

/// Balloon hashing (Boneh, Corrigan-Gibbs, Schechter 2016) as nettle's `balloon()`, with
/// SHA-256 and delta 3.
fn balloon_sha256(s_cost: usize, t_cost: usize, password: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut buf = vec![[0u8; 32]; s_cost];
    let mut cnt: u64 = 0;
    let mut next = || {
        cnt += 1;
        (cnt - 1).to_le_bytes()
    };
    buf[0] = sha256(&[&next(), password, salt]);
    for i in 1..s_cost {
        buf[i] = sha256(&[&next(), &buf[i - 1]]);
    }
    for i in 0..t_cost {
        for j in 0..s_cost {
            let prev = buf[if j > 0 { j - 1 } else { s_cost - 1 }];
            buf[j] = sha256(&[&next(), &prev, &buf[j]]);
            for k in 0..3u64 {
                let ints = [
                    (i as u64).to_le_bytes(),
                    (j as u64).to_le_bytes(),
                    k.to_le_bytes(),
                ]
                .concat();
                let block = sha256(&[&ints]);
                let block = sha256(&[&next(), salt, &block]);
                // The block as a little-endian number, modulo s_cost.
                let other = block
                    .iter()
                    .rev()
                    .fold(0usize, |r, b| ((r << 8) + usize::from(*b)) % s_cost);
                let other = buf[other];
                buf[j] = sha256(&[&next(), &buf[j], &other]);
            }
        }
    }
    buf[s_cost - 1]
}

fn verify_pihole(stored: &str, password: &str) -> bool {
    let Some(phc) = stored.strip_prefix("$BALLOON-SHA256$v=1$") else {
        let hex = |b: &[u8]| data_encoding::HEXLOWER.encode(b);
        let double = hex(&sha256(&[hex(&sha256(&[password.as_bytes()])).as_bytes()]));
        return eq(double.as_bytes(), stored.as_bytes());
    };
    let mut parts = phc.split('$');
    let (Some(params), Some(salt), Some(hash)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let mut s_cost = 0usize;
    let mut t_cost = 0usize;
    for p in params.split(',') {
        match p.split_once('=') {
            Some(("s", v)) => s_cost = v.parse().unwrap_or(0),
            Some(("t", v)) => t_cost = v.parse().unwrap_or(0),
            _ => return false,
        }
    }
    let (Ok(salt), Ok(hash)) = (
        data_encoding::BASE64.decode(salt.as_bytes()),
        data_encoding::BASE64.decode(hash.as_bytes()),
    ) else {
        return false;
    };
    // Bounds keep a crafted hash from costing more than Pi-hole's own parameters by far.
    if !(1..=1 << 16).contains(&s_cost) || !(1..=1024).contains(&t_cost) || password.is_empty() {
        return false;
    }
    eq(
        &balloon_sha256(s_cost, t_cost, password.as_bytes(), &salt),
        &hash,
    )
}

/// Constant-time comparison (for equal lengths).
fn eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Argon2id with OWASP's recommended minimum (19 MiB, 2 passes, 1 lane).
fn argon2() -> Argon2<'static> {
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(19 * 1024, 2, 1, None).unwrap_or_default(),
    )
}

/// Hashes a new password with Argon2id.
pub fn hash(password: &str) -> PasswordHashValue {
    let mut salt = [0u8; 16];
    crate::random(&mut salt);
    // Encoding 16 random bytes as a PHC salt cannot fail, nor can hashing with valid params.
    let phc = SaltString::encode_b64(&salt)
        .ok()
        .and_then(|s| {
            argon2()
                .hash_password(password.as_bytes(), &s)
                .ok()
                .map(|h| h.to_string())
        })
        .unwrap_or_default();
    PasswordHashValue::Argon2(phc)
}

impl PasswordHashValue {
    /// Whether `password` matches. Comparisons are constant-time.
    pub fn verify(&self, password: &str) -> bool {
        match self {
            PasswordHashValue::Argon2(phc) => PasswordHash::new(phc)
                .map(|h| argon2().verify_password(password.as_bytes(), &h).is_ok())
                .unwrap_or(false),
            PasswordHashValue::Pbkdf2Sha256 {
                iterations,
                salt,
                hash,
            } => {
                let (Some(iterations), Ok(salt), Ok(expected)) = (
                    NonZeroU32::new(*iterations),
                    data_encoding::HEXLOWER_PERMISSIVE.decode(salt.as_bytes()),
                    data_encoding::HEXLOWER_PERMISSIVE.decode(hash.as_bytes()),
                ) else {
                    return false;
                };
                ring::pbkdf2::verify(
                    ring::pbkdf2::PBKDF2_HMAC_SHA256,
                    iterations,
                    &salt,
                    password.as_bytes(),
                    &expected,
                )
                .is_ok()
            }
            PasswordHashValue::Bcrypt(h) => bcrypt::verify(password, h).unwrap_or(false),
            PasswordHashValue::Pihole(h) => verify_pihole(h, password),
            PasswordHashValue::External => false,
        }
    }

    /// Whether the hash should be replaced at the next successful login.
    pub fn needs_rehash(&self) -> bool {
        !matches!(
            self,
            PasswordHashValue::Argon2(_) | PasswordHashValue::External
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2_round_trip() {
        let h = hash("correct horse");
        assert!(
            matches!(&h, PasswordHashValue::Argon2(s) if s.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"))
        );
        assert!(h.verify("correct horse"));
        assert!(!h.verify("correct horsf"));
        assert!(!h.needs_rehash());
        assert_ne!(hash("correct horse"), h, "salted");
    }

    #[test]
    fn pbkdf2_hashes() {
        // RFC 7914 section 11's PBKDF2-HMAC-SHA256 vector (P="passwd", S="salt", c=1; the first
        // 32 of its 64 bytes).
        let h = PasswordHashValue::Pbkdf2Sha256 {
            iterations: 1,
            salt: "73616c74".into(),
            hash: "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc".into(),
        };
        assert!(h.verify("passwd"));
        assert!(!h.verify("passwe"));
        assert!(h.needs_rehash());
        let bad = PasswordHashValue::Pbkdf2Sha256 {
            iterations: 0,
            salt: "00".into(),
            hash: "00".into(),
        };
        assert!(!bad.verify(""));
    }

    #[test]
    fn adguard_bcrypt() {
        let h = PasswordHashValue::Bcrypt(bcrypt::hash("fixture password", 4).unwrap());
        assert!(h.verify("fixture password"));
        assert!(!h.verify("fixture passworD"));
        assert!(h.needs_rehash());
        assert!(!PasswordHashValue::Bcrypt("not a hash".into()).verify(""));
    }

    #[test]
    fn pihole_hashes() {
        // Written by Pi-hole v6.9.1 (FTL) for the password "fixture password".
        let v6 = PasswordHashValue::Pihole(
            "$BALLOON-SHA256$v=1$s=1024,t=32$z9uLw/EKyGftsC25hD41Vw==$baRXqguPiefk/6R1BSq99tN5h6rdPCrSVF8CE8D6rMM=".into(),
        );
        assert!(v6.verify("fixture password"));
        assert!(!v6.verify("fixture passworD"));
        assert!(v6.needs_rehash());
        // v5: sha256(hex(sha256("fixture password"))).
        let v5 = PasswordHashValue::Pihole(
            "adfd76a3360cfa631d3b59e1fb6c2f9d712c85b6d87a7e3e864b5407d168ba3b".into(),
        );
        assert!(v5.verify("fixture password"));
        assert!(!v5.verify("fixture passworD"));
        assert!(
            !PasswordHashValue::Pihole("$BALLOON-SHA256$v=1$s=99999999,t=1$AA==$AA==".into())
                .verify("x")
        );
    }
}
