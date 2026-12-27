//! Serial number arithmetic (RFC 1982) for SOA serials and RRSIG timestamps.

use std::cmp::Ordering;

/// A 32-bit serial number. `partial_cmp` returns `None` for the undefined case where the two
/// values are exactly 2^31 apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct Serial(pub u32);

impl Serial {
    /// RFC 1982 section 3.1 addition; `n` must be at most 2^31 - 1.
    pub fn wrapping_add(self, n: u32) -> Serial {
        debug_assert!(n <= 0x7FFF_FFFF);
        Serial(self.0.wrapping_add(n))
    }
}

impl PartialOrd for Serial {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        let (a, b) = (self.0, other.0);
        if a == b {
            return Some(Ordering::Equal);
        }
        let d = b.wrapping_sub(a);
        match d.cmp(&0x8000_0000) {
            Ordering::Less => Some(Ordering::Less),
            Ordering::Greater => Some(Ordering::Greater),
            Ordering::Equal => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1982_comparisons() {
        assert!(Serial(1) < Serial(2));
        assert!(Serial(u32::MAX) < Serial(0));
        assert!(Serial(0x7FFF_FFFF) > Serial(0));
        assert_eq!(Serial(0).partial_cmp(&Serial(0x8000_0000)), None);
        assert_eq!(Serial(u32::MAX).wrapping_add(2), Serial(1));
    }
}
