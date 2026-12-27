//! DNSSEC (RFC 4033–4035): algorithms, signature verification and record math.
//!
//! Derived from TechnitiumLibrary `Dns/Dnssec/*` (public keys per algorithm) and the DNSSEC
//! parts of `Dns/ResourceRecords/Dns{RRSIG,DNSKEY,DS,NSEC3}RecordData.cs` and
//! `CanonicallySerializedResourceRecord.cs`. Validation of whole responses (chain of trust,
//! denial of existence) builds on this in the resolver; zone signing in the server.

pub mod algorithm;
pub mod denial;
pub mod digest;
pub mod ede;
pub mod key;
pub mod nsec3;
pub mod rrsig;
pub mod sign;
pub mod zone;

pub use algorithm::{Algorithm, DigestType};
pub use denial::{Nsec3Budget, Proof, nsec_proof, nsec3_proof};
pub use digest::{create_ds, dnskey_digest, dnskey_matches_ds};
pub use key::verify_signature;
pub use nsec3::{hash_owner_name, hashed_owner_label};
pub use rrsig::{
    CryptoBudget, RrsigError, signed_data, signed_owner, verify_rrset, verify_rrsig,
    wildcard_next_closer,
};
pub use sign::{SignError, SigningKey, sign_rrset};
