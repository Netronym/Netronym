//! Extended DNS Error codes used by DNSSEC.

pub const OTHER: u16 = 0;
pub const UNSUPPORTED_DNSKEY_ALGORITHM: u16 = 1;
pub const UNSUPPORTED_DS_DIGEST_TYPE: u16 = 2;
pub const DNSSEC_INDETERMINATE: u16 = 5;
pub const DNSSEC_BOGUS: u16 = 6;
pub const SIGNATURE_EXPIRED: u16 = 7;
pub const SIGNATURE_NOT_YET_VALID: u16 = 8;
pub const DNSKEY_MISSING: u16 = 9;
pub const RRSIGS_MISSING: u16 = 10;
pub const NO_ZONE_KEY_BIT_SET: u16 = 11;
pub const NSEC_MISSING: u16 = 12;
pub const SIGNATURE_EXPIRED_BEFORE_VALID: u16 = 25;
pub const UNSUPPORTED_NSEC3_ITERATIONS_VALUE: u16 = 27;
/// Too many crypto validations (private use, KeyTrap mitigation).
pub const TOO_MANY_CRYPTO_VALIDATIONS: u16 = 49152;
