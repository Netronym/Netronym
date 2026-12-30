//! DNSSEC trust anchors: the root zone's KSK digests from IANA's `root-anchors.xml`
//! , embedded and replaceable at startup.
//!
//! Derived from TechnitiumLibrary `TechnitiumLibrary.Net/Dns/DnsClient.cs` (loading the root trust
//! anchors from `root-anchors.xml`) (GPL-3.0).

use std::sync::{Arc, LazyLock, RwLock};

use netronym_proto::rdata::Ds;
use netronym_proto::{Name, Rdata, ResourceRecord};

const ROOT_ANCHORS_XML: &str = include_str!("root-anchors.xml");

/// The fallback when the XML yields nothing.
const BUILT_IN: [(u16, &str); 2] = [
    (
        20326,
        "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
    ),
    (
        38696,
        "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
    ),
];

static ROOT: LazyLock<RwLock<Arc<Vec<ResourceRecord>>>> = LazyLock::new(|| {
    let now = unix_now();
    let parsed = parse_root_anchors(ROOT_ANCHORS_XML, now);
    RwLock::new(Arc::new(if parsed.is_empty() {
        built_in()
    } else {
        parsed
    }))
});

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn ds(key_tag: u16, algorithm: u8, digest_type: u8, digest: Vec<u8>) -> ResourceRecord {
    ResourceRecord::new(
        Name::root(),
        0,
        Rdata::Ds(Ds {
            key_tag,
            algorithm,
            digest_type,
            digest,
        }),
    )
}

fn built_in() -> Vec<ResourceRecord> {
    BUILT_IN
        .iter()
        .filter_map(|(tag, hex)| decode_hex(hex).map(|d| ds(*tag, 8, 2, d)))
        .collect()
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// The root trust anchors (DS records owned by the root).
pub fn root_trust_anchors() -> Arc<Vec<ResourceRecord>> {
    ROOT.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Replaces the root trust anchors (from a configured `root-anchors.xml`); an empty list keeps
/// the current ones. Returns how many were installed.
pub fn set_root_trust_anchors(anchors: Vec<ResourceRecord>) -> usize {
    if anchors.is_empty() {
        return 0;
    }
    let n = anchors.len();
    *ROOT.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(anchors);
    n
}

fn element<'a>(block: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let end = block[start..].find(&close)? + start;
    Some(block[start..end].trim())
}

fn attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let key = format!("{name}=\"");
    let start = tag.find(&key)? + key.len();
    let end = tag[start..].find('"')? + start;
    Some(&tag[start..end])
}

/// Days since 1970-01-01 of a civil date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Parses `yyyy-MM-ddTHH:mm:ss±hh:mm` to Unix seconds.
fn parse_time(s: &str) -> Option<i64> {
    let num = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, se) = (num(11..13)?, num(14..16)?, num(17..19)?);
    let offset = match s.get(19..)? {
        "" | "Z" => 0,
        tz => {
            let sign = if tz.starts_with('-') { -1 } else { 1 };
            let oh = tz.get(1..3)?.parse::<i64>().ok()?;
            let om = tz.get(4..6)?.parse::<i64>().ok()?;
            sign * (oh * 3600 + om * 60)
        }
    };
    Some(days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se - offset)
}

/// Parses IANA's `root-anchors.xml` format, keeping the key digests valid at `now` (Unix
/// seconds).
pub fn parse_root_anchors(xml: &str, now: i64) -> Vec<ResourceRecord> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<KeyDigest") {
        let Some(end) = rest[start..].find("</KeyDigest>") else {
            break;
        };
        let block = &rest[start..start + end];
        rest = &rest[start + end..];
        let tag_end = block.find('>').unwrap_or(block.len());
        let open_tag = &block[..tag_end];
        if let Some(from) = attribute(open_tag, "validFrom").and_then(parse_time)
            && from > now
        {
            continue;
        }
        if let Some(until) = attribute(open_tag, "validUntil").and_then(parse_time)
            && until < now
        {
            continue;
        }
        let (Some(tag), Some(alg), Some(dt), Some(digest)) = (
            element(block, "KeyTag").and_then(|v| v.parse().ok()),
            element(block, "Algorithm").and_then(|v| v.parse().ok()),
            element(block, "DigestType").and_then(|v| v.parse().ok()),
            element(block, "Digest").and_then(decode_hex),
        ) else {
            continue;
        };
        out.push(ds(tag, alg, dt, digest));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_anchors() {
        // 2025-01-01: KSK-2010 expired, KSK-2017 and KSK-2024 valid.
        let now = parse_time("2025-01-01T00:00:00+00:00").unwrap();
        assert_eq!(now, 1_735_689_600);
        let a = parse_root_anchors(ROOT_ANCHORS_XML, now);
        let tags: Vec<u16> = a
            .iter()
            .map(|r| match &r.rdata {
                Rdata::Ds(d) => d.key_tag,
                _ => 0,
            })
            .collect();
        assert_eq!(tags, vec![20326, 38696]);
        // 2015: only KSK-2010.
        let a = parse_root_anchors(ROOT_ANCHORS_XML, 1_420_070_400);
        assert_eq!(a.len(), 1);
        assert_eq!(built_in().len(), 2);
        assert_eq!(a[0].name, Name::root());
    }
}
