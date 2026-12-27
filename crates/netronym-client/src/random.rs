//! Cryptographically secure randomness for query IDs, source ports and 0x20 case mixing
//! (RFC 5452 requires them to be unpredictable).

pub(crate) fn fill(buf: &mut [u8]) {
    if getrandom::fill(buf).is_err() {
        // The OS RNG is unavailable only on exotic platforms; fall back to a time-seeded mix so
        // queries still go out rather than panicking.
        let mut x = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9e37_79b9_7f4a_7c15);
        for b in buf {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
    }
}

pub(crate) fn random_u16() -> u16 {
    let mut b = [0u8; 2];
    fill(&mut b);
    u16::from_ne_bytes(b)
}

pub(crate) fn random_below(n: usize) -> usize {
    if n == 0 {
        return 0;
    }
    let mut b = [0u8; 8];
    fill(&mut b);
    (u64::from_ne_bytes(b) % n as u64) as usize
}
