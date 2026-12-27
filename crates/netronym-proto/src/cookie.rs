//! DNS Cookies (RFC 7873) with interoperable version 1 server cookies (RFC 9018): SipHash-2-4
//! over the client cookie, the version, reserved and timestamp fields and the client address,
//! keyed with a server secret.

use std::net::IpAddr;

/// SipHash-2-4 (Aumasson and Bernstein), the RFC 9018 hash.
pub fn siphash24(key: &[u8; 16], data: &[u8]) -> u64 {
    let k0 = u64::from_le_bytes(key[..8].try_into().unwrap_or_default());
    let k1 = u64::from_le_bytes(key[8..].try_into().unwrap_or_default());
    let mut v = [
        k0 ^ 0x736f_6d65_7073_6575,
        k1 ^ 0x646f_7261_6e64_6f6d,
        k0 ^ 0x6c79_6765_6e65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];
    fn round(v: &mut [u64; 4]) {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(13) ^ v[0];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(16) ^ v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(21) ^ v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(17) ^ v[2];
        v[2] = v[2].rotate_left(32);
    }
    let (chunks, rest) = data.as_chunks::<8>();
    for c in chunks {
        let m = u64::from_le_bytes(*c);
        v[3] ^= m;
        round(&mut v);
        round(&mut v);
        v[0] ^= m;
    }
    let mut last = [0u8; 8];
    last[..rest.len()].copy_from_slice(rest);
    let b = u64::from_le_bytes(last) | ((data.len() as u64 & 0xff) << 56);
    v[3] ^= b;
    round(&mut v);
    round(&mut v);
    v[0] ^= b;
    v[2] ^= 0xff;
    for _ in 0..4 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

/// RFC 9018 server cookie version.
pub const SERVER_COOKIE_VERSION: u8 = 1;
/// RFC 9018 section 4.3: accepted ages of a server cookie.
pub const MAX_COOKIE_AGE: u32 = 3600;
pub const MAX_COOKIE_FUTURE: u32 = 300;
/// RFC 9018 section 4.3: a new server cookie is sent once the client's is this old.
pub const COOKIE_RENEW_AGE: u32 = 1800;

fn hash(secret: &[u8; 16], client: &[u8; 8], head: &[u8; 8], ip: IpAddr) -> [u8; 8] {
    let mut data = Vec::with_capacity(32);
    data.extend_from_slice(client);
    data.extend_from_slice(head);
    match ip {
        IpAddr::V4(a) => data.extend_from_slice(&a.octets()),
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => data.extend_from_slice(&v4.octets()),
            None => data.extend_from_slice(&a.octets()),
        },
    }
    siphash24(secret, &data).to_le_bytes()
}

/// A version 1 server cookie for `client` at `ip`, stamped `timestamp` (Unix seconds).
pub fn server_cookie(secret: &[u8; 16], client: &[u8; 8], ip: IpAddr, timestamp: u32) -> Vec<u8> {
    let mut head = [0u8; 8];
    head[0] = SERVER_COOKIE_VERSION;
    head[4..].copy_from_slice(&timestamp.to_be_bytes());
    let mut out = head.to_vec();
    out.extend_from_slice(&hash(secret, client, &head, ip));
    out
}

/// What a received server cookie is worth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerCookieCheck {
    /// Made by one of `secrets` for this client and address, within the time window; `renew`
    /// when it is old enough to be replaced.
    Valid { renew: bool },
    /// Not ours, wrong client or address, or out of the time window.
    Invalid,
}

/// RFC 9018 section 4: checks `server` (the server part of a COOKIE option) against each of
/// `secrets` (the current one, then a previous one during a secret rollover).
pub fn check_server_cookie(
    secrets: &[[u8; 16]],
    client: &[u8; 8],
    server: &[u8],
    ip: IpAddr,
    now: u32,
) -> ServerCookieCheck {
    if server.len() != 16 || server[0] != SERVER_COOKIE_VERSION {
        return ServerCookieCheck::Invalid;
    }
    let head: [u8; 8] = server[..8].try_into().unwrap_or_default();
    let stamp = u32::from_be_bytes(head[4..].try_into().unwrap_or_default());
    // Serial number arithmetic (RFC 1982).
    let age = now.wrapping_sub(stamp);
    let ahead = stamp.wrapping_sub(now);
    let in_window = if age < 1 << 31 {
        age <= MAX_COOKIE_AGE
    } else {
        ahead <= MAX_COOKIE_FUTURE
    };
    if !in_window {
        return ServerCookieCheck::Invalid;
    }
    if secrets
        .iter()
        .any(|s| hash(s, client, &head, ip) == server[8..])
    {
        ServerCookieCheck::Valid {
            renew: (COOKIE_RENEW_AGE..1 << 31).contains(&age),
        }
    } else {
        ServerCookieCheck::Invalid
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        crate::text::decode_hex(s).unwrap()
    }

    fn secret(s: &str) -> [u8; 16] {
        hex(s).try_into().unwrap()
    }

    fn client(s: &str) -> [u8; 8] {
        hex(s).try_into().unwrap()
    }

    #[test]
    fn siphash_reference_vector() {
        // The SipHash paper, appendix A: key 00..0f, message 00..0e.
        let key: [u8; 16] = std::array::from_fn(|i| i as u8);
        let msg: Vec<u8> = (0..15).collect();
        assert_eq!(siphash24(&key, &msg), 0xa129_ca61_49be_45e5);
    }

    #[test]
    fn rfc9018_vectors() {
        // A.1: learning a new server cookie.
        let s1 = secret("e5e973e5a6b2a43f48e7dc849e37bfcf");
        let ip1: IpAddr = "198.51.100.100".parse().unwrap();
        let c1 = client("2464c4abcf10c957");
        let sc = server_cookie(&s1, &c1, ip1, 1_559_731_985);
        assert_eq!(sc, hex("010000005cf79f111f8130c3eee29480"));
        // A.2: 40 minutes later the cookie is still valid but due for renewal.
        assert_eq!(
            check_server_cookie(&[s1], &c1, &sc, ip1, 1_559_734_385),
            ServerCookieCheck::Valid { renew: true }
        );
        assert_eq!(
            server_cookie(&s1, &c1, ip1, 1_559_734_385),
            hex("010000005cf7a871d4a564a1442aca77")
        );
        // A.3: reserved bytes set in a received cookie still verify. (At the vector's reply
        // time the cookie is 1 h 52 min old, past the recommended 1-hour window, so it is
        // checked within the window here.)
        let ip3: IpAddr = "203.0.113.203".parse().unwrap();
        let c3 = client("fc93fc62807ddb86");
        let received = hex("01abcdef5cf78f71a314227b6679ebf5");
        assert_eq!(
            check_server_cookie(&[s1], &c3, &received, ip3, 1_559_727_985 + 60),
            ServerCookieCheck::Valid { renew: false }
        );
        assert_eq!(
            check_server_cookie(&[s1], &c3, &received, ip3, 1_559_734_700),
            ServerCookieCheck::Invalid
        );
        assert_eq!(
            server_cookie(&s1, &c3, ip3, 1_559_734_700),
            hex("010000005cf7a9acf73a7810aca2381e")
        );
        // A.4: IPv6, rolled-over secret.
        let old = secret("dd3bdf9344b678b185a6f5cb60fca715");
        let new = secret("445536bcd2513298075a5d379663c962");
        let ip4: IpAddr = "2001:db8:220:1:59de:d0f4:8769:82b8".parse().unwrap();
        let c4 = client("22681ab97d52c298");
        let received = hex("010000005cf7c57926556bd0934c72f8");
        assert_eq!(
            check_server_cookie(&[new, old], &c4, &received, ip4, 1_559_741_961),
            ServerCookieCheck::Valid { renew: false }
        );
        assert_eq!(
            check_server_cookie(&[new], &c4, &received, ip4, 1_559_741_961),
            ServerCookieCheck::Invalid
        );
        assert_eq!(
            server_cookie(&new, &c4, ip4, 1_559_741_961),
            hex("010000005cf7c609a6bb79d16625507a")
        );
    }

    #[test]
    fn invalid_cookies() {
        let s = secret("e5e973e5a6b2a43f48e7dc849e37bfcf");
        let ip: IpAddr = "198.51.100.100".parse().unwrap();
        let c = client("2464c4abcf10c957");
        let sc = server_cookie(&s, &c, ip, 1_000_000);
        let check =
            |cookie: &[u8], ip: IpAddr, now: u32| check_server_cookie(&[s], &c, cookie, ip, now);
        assert_eq!(
            check(&sc, ip, 1_000_000 + 3600),
            ServerCookieCheck::Valid { renew: true }
        );
        assert_eq!(
            check(&sc, ip, 1_000_000 + 3601),
            ServerCookieCheck::Invalid,
            "too old"
        );
        assert_eq!(
            check(&sc, ip, 1_000_000 - 300),
            ServerCookieCheck::Valid { renew: false }
        );
        assert_eq!(
            check(&sc, ip, 1_000_000 - 301),
            ServerCookieCheck::Invalid,
            "from the future"
        );
        assert_eq!(
            check(&sc, "198.51.100.101".parse().unwrap(), 1_000_000),
            ServerCookieCheck::Invalid
        );
        assert_eq!(check(&sc[..15], ip, 1_000_000), ServerCookieCheck::Invalid);
        let mut other = sc.clone();
        other[15] ^= 1;
        assert_eq!(check(&other, ip, 1_000_000), ServerCookieCheck::Invalid);
        // An IPv4-mapped IPv6 address is the IPv4 client.
        assert_eq!(
            check(&sc, "::ffff:198.51.100.100".parse().unwrap(), 1_000_000),
            ServerCookieCheck::Valid { renew: false }
        );
    }
}
