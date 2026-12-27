//! Time-based one-time passwords (RFC 6238 over RFC 4226: HMAC-SHA1, 6 digits, 30 seconds),
//! the scheme authenticator apps use, and single-use recovery codes.

use ring::hmac;

pub const PERIOD: u64 = 30;
const DIGITS: u32 = 6;
pub const RECOVERY_CODES: usize = 10;

/// A new 160-bit secret, base32 as authenticator apps take it.
pub fn new_secret() -> String {
    let mut b = [0u8; 20];
    crate::random(&mut b);
    data_encoding::BASE32_NOPAD.encode(&b)
}

/// The code for time step `step` (RFC 4226 section 5.3).
pub fn code(secret: &str, step: u64) -> Option<u32> {
    let key = data_encoding::BASE32_NOPAD
        .decode(secret.trim_end_matches('=').as_bytes())
        .ok()?;
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &key);
    let tag = hmac::sign(&key, &step.to_be_bytes());
    let h = tag.as_ref();
    let offset = usize::from(h[h.len() - 1] & 0x0f);
    let bin = u32::from_be_bytes([
        h[offset] & 0x7f,
        h[offset + 1],
        h[offset + 2],
        h[offset + 3],
    ]);
    Some(bin % 10u32.pow(DIGITS))
}

pub fn step_at(unix_secs: u64) -> u64 {
    unix_secs / PERIOD
}

/// The time step `given` matches, allowing one step of clock drift either way and refusing
/// steps at or before `last_used` (a code works once).
pub fn verify(secret: &str, given: &str, now_step: u64, last_used: Option<u64>) -> Option<u64> {
    let given = given.trim().replace(' ', "");
    if given.len() != DIGITS as usize || !given.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let value: u32 = given.parse().ok()?;
    let mut found = None;
    for step in [now_step.saturating_sub(1), now_step, now_step + 1] {
        // Every candidate is computed, so timing does not tell which step matched.
        if code(secret, step) == Some(value) && last_used.is_none_or(|l| step > l) {
            found = Some(step);
        }
    }
    found
}

/// `otpauth://` URI for authenticator apps (the Key Uri Format).
pub fn uri(issuer: &str, account: &str, secret: &str) -> String {
    let enc = |s: &str| {
        s.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'@') {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect::<String>()
    };
    format!(
        "otpauth://totp/{}:{}?secret={secret}&issuer={}&algorithm=SHA1&digits={DIGITS}&period={PERIOD}",
        enc(issuer),
        enc(account),
        enc(issuer)
    )
}

/// New recovery codes, shown once: `xxxxx-xxxxx` in lowercase base32.
pub fn new_recovery_codes() -> Vec<String> {
    (0..RECOVERY_CODES)
        .map(|_| {
            let mut b = [0u8; 7];
            crate::random(&mut b);
            let s = data_encoding::BASE32_NOPAD.encode(&b).to_ascii_lowercase();
            format!("{}-{}", &s[..5], &s[5..10])
        })
        .collect()
}

/// The form recovery codes are compared in: lowercase, no separators.
pub fn normalize_recovery(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// An SVG QR code of `text`.
pub fn qr_svg(text: &str) -> Option<String> {
    let code = qrcode::QrCode::new(text.as_bytes()).ok()?;
    Some(
        code.render::<qrcode::render::svg::Color<'_>>()
            .min_dimensions(200, 200)
            .quiet_zone(true)
            .build(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 appendix B, SHA-1 (8-digit values; the 6-digit code is their last six).
    #[test]
    fn rfc6238_vectors() {
        let secret = data_encoding::BASE32_NOPAD.encode(b"12345678901234567890");
        for (t, expected) in [
            (59u64, 94_287_082u32),
            (1_111_111_109, 7_081_804),
            (1_111_111_111, 14_050_471),
            (1_234_567_890, 89_005_924),
            (2_000_000_000, 69_279_037),
        ] {
            assert_eq!(
                code(&secret, step_at(t)),
                Some(expected % 1_000_000),
                "t={t}"
            );
        }
    }

    #[test]
    fn window_and_replay() {
        let secret = new_secret();
        let now = 1_000_000;
        let c = |s| format!("{:06}", code(&secret, s).unwrap_or(0));
        assert_eq!(verify(&secret, &c(now), now, None), Some(now));
        assert_eq!(verify(&secret, &c(now - 1), now, None), Some(now - 1));
        assert_eq!(verify(&secret, &c(now + 1), now, None), Some(now + 1));
        assert_eq!(verify(&secret, &c(now - 2), now, None), None);
        assert_eq!(verify(&secret, &c(now), now, Some(now)), None, "used once");
        assert_eq!(verify(&secret, "12345", now, None), None);
        assert_eq!(verify(&secret, "abcdef", now, None), None);
        let u = uri("Netronym", "a b", &secret);
        assert!(u.starts_with("otpauth://totp/Netronym:a%20b?secret="));
        assert!(qr_svg(&u).is_some_and(|s| s.contains("<svg")));
        let codes = new_recovery_codes();
        assert_eq!(codes.len(), RECOVERY_CODES);
        assert_eq!(normalize_recovery(&codes[0].to_uppercase()).len(), 10);
    }
}
