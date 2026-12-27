//! DNSSEC algorithm and DS digest type numbers (IANA registries) and which ones are supported.

/// DNS Security Algorithm Numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Algorithm(pub u8);

impl Algorithm {
    pub const RSAMD5: Self = Self(1);
    pub const DSA: Self = Self(3);
    pub const RSASHA1: Self = Self(5);
    pub const DSA_NSEC3_SHA1: Self = Self(6);
    pub const RSASHA1_NSEC3_SHA1: Self = Self(7);
    pub const RSASHA256: Self = Self(8);
    pub const RSASHA512: Self = Self(10);
    pub const ECC_GOST: Self = Self(12);
    pub const ECDSAP256SHA256: Self = Self(13);
    pub const ECDSAP384SHA384: Self = Self(14);
    pub const ED25519: Self = Self(15);
    pub const ED448: Self = Self(16);

    /// Algorithms whose signatures can be verified.
    pub fn is_supported(self) -> bool {
        matches!(
            self,
            Self::RSASHA1
                | Self::RSASHA256
                | Self::RSASHA512
                | Self::RSASHA1_NSEC3_SHA1
                | Self::ECDSAP256SHA256
                | Self::ECDSAP384SHA384
                | Self::ED25519
                | Self::ED448
        )
    }

    pub fn is_rsa(self) -> bool {
        matches!(
            self,
            Self::RSAMD5
                | Self::RSASHA1
                | Self::RSASHA256
                | Self::RSASHA512
                | Self::RSASHA1_NSEC3_SHA1
        )
    }

    /// The algorithm's name.
    pub fn name(self) -> String {
        match self.0 {
            1 => "RSAMD5".into(),
            3 => "DSA".into(),
            5 => "RSASHA1".into(),
            6 => "DSA_NSEC3_SHA1".into(),
            7 => "RSASHA1_NSEC3_SHA1".into(),
            8 => "RSASHA256".into(),
            10 => "RSASHA512".into(),
            12 => "ECC_GOST".into(),
            13 => "ECDSAP256SHA256".into(),
            14 => "ECDSAP384SHA384".into(),
            15 => "ED25519".into(),
            16 => "ED448".into(),
            n => n.to_string(),
        }
    }
}

/// DS RR digest types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DigestType(pub u8);

impl DigestType {
    pub const SHA1: Self = Self(1);
    pub const SHA256: Self = Self(2);
    pub const GOST: Self = Self(3);
    pub const SHA384: Self = Self(4);

    pub fn is_supported(self) -> bool {
        matches!(self, Self::SHA1 | Self::SHA256 | Self::SHA384)
    }
}
