//! Helpers shared by the apps: JSON reading (comments allowed, object order kept),
//! networks, reverse names and answer building.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use netronym_proto::net::Subnet;
use netronym_proto::{Message, Name, ResourceRecord};
use netronym_server::pipeline::AppRecord;
use serde_json::Value;

/// Removes `//` and `/* */` comments outside strings.
pub fn strip_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut in_string = false;
    while let Some(c) = chars.next() {
        if in_string {
            out.push(c);
            match c {
                '\\' => {
                    if let Some(n) = chars.next() {
                        out.push(n);
                    }
                }
                '"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match (c, chars.peek()) {
            ('"', _) => {
                in_string = true;
                out.push(c);
            }
            ('/', Some('/')) => {
                for n in chars.by_ref() {
                    if n == '\n' {
                        out.push('\n');
                        break;
                    }
                }
            }
            ('/', Some('*')) => {
                chars.next();
                let mut prev = ' ';
                for n in chars.by_ref() {
                    if prev == '*' && n == '/' {
                        break;
                    }
                    prev = n;
                }
            }
            _ => out.push(c),
        }
    }
    out
}

/// Parses JSON (comments allowed).
pub fn parse_json(text: &str) -> Result<Value, String> {
    serde_json::from_str(&strip_comments(text)).map_err(|e| format!("invalid JSON: {e}"))
}

/// A JSON object's members in document order (the first matching member can win).
pub fn ordered_members(text: &str) -> Result<Vec<(String, Value)>, String> {
    struct Members(Vec<(String, Value)>);
    impl<'de> serde::Deserialize<'de> for Members {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> serde::de::Visitor<'de> for V {
                type Value = Members;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a JSON object")
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut m: A,
                ) -> Result<Members, A::Error> {
                    let mut v = Vec::new();
                    while let Some((k, val)) = m.next_entry::<String, Value>()? {
                        v.push((k, val));
                    }
                    Ok(Members(v))
                }
            }
            d.deserialize_map(V)
        }
    }
    serde_json::from_str::<Members>(&strip_comments(text))
        .map(|m| m.0)
        .map_err(|e| format!("invalid JSON: {e}"))
}

/// The configuration text, or `{}` for none (empty or `#`-prefixed text means "use the
/// default").
pub fn config_or_default<'a>(config: Option<&'a str>, default: &'a str) -> &'a str {
    match config {
        Some(c) if !c.trim().is_empty() && !c.trim_start().starts_with('#') => c,
        _ => default,
    }
}

pub fn parse_subnet(s: &str) -> Result<Subnet, String> {
    s.parse::<Subnet>()
        .map_err(|_| format!("invalid network address: {s}"))
}

/// The record applies to the question: its own name, or any name under a wildcard record.
pub fn name_matches(question: &Name, record: &AppRecord<'_>) -> bool {
    question == record.name || record.name.is_wildcard()
}

/// The usual app answer: authoritative, echoing RD, with RA as given.
pub fn answer(request: &Message, ra: bool, answers: Vec<ResourceRecord>) -> Message {
    let mut r = Message::response_to(request);
    r.header.aa = true;
    r.header.ra = ra;
    r.header.cd = false;
    r.answers = answers;
    r
}

/// Shuffles records.
pub fn shuffle<T>(v: &mut [T]) {
    for i in (1..v.len()).rev() {
        let j = random_below(i as u32 + 1) as usize;
        v.swap(i, j);
    }
}

/// A uniform random number in `0..n` (`n > 0`).
pub fn random_below(n: u32) -> u32 {
    let mut b = [0u8; 4];
    if getrandom::fill(&mut b).is_err() {
        return 0;
    }
    let x = u32::from_le_bytes(b);
    // Rejection sampling keeps it uniform.
    let zone = u32::MAX - (u32::MAX % n);
    if x >= zone {
        return random_below(n);
    }
    x % n
}

/// The address a reverse name stands for:
/// `4.3.2.1.in-addr.arpa` → 1.2.3.4, nibbles for `ip6.arpa`; missing low parts are zeros.
pub fn parse_reverse_name(name: &Name) -> Option<IpAddr> {
    let s = name.to_string().to_ascii_lowercase();
    let s = s.trim_end_matches('.');
    if let Some(v4) = s.strip_suffix(".in-addr.arpa") {
        let parts: Vec<&str> = v4.split('.').collect();
        if parts.len() > 4 {
            return None;
        }
        let mut b = [0u8; 4];
        for (i, p) in parts.iter().rev().enumerate() {
            b[i] = p.parse().ok()?;
        }
        return Some(IpAddr::V4(Ipv4Addr::from(b)));
    }
    let v6 = s.strip_suffix(".ip6.arpa")?;
    let nibbles: Vec<&str> = v6.split('.').collect();
    if nibbles.len() > 32 {
        return None;
    }
    let mut b = [0u8; 16];
    for (i, n) in nibbles.iter().rev().enumerate() {
        if n.len() != 1 {
            return None;
        }
        let v = u8::from_str_radix(n, 16).ok()?;
        b[i / 2] |= if i % 2 == 0 { v << 4 } else { v };
    }
    Some(IpAddr::V6(Ipv6Addr::from(b)))
}

/// The reverse name of an address.
pub fn reverse_name(ip: IpAddr) -> Name {
    let s = match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            format!("{}.{}.{}.{}.in-addr.arpa.", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(a) => {
            let mut s = String::new();
            for b in a.octets().iter().rev() {
                s.push_str(&format!("{:x}.{:x}.", b & 0xf, b >> 4));
            }
            s + "ip6.arpa."
        }
    };
    Name::parse(&s).unwrap_or_else(|_| Name::root())
}

/// A domain name from app data.
pub fn domain(s: &str) -> Option<Name> {
    let s = s.trim().trim_end_matches('.');
    if s.is_empty() {
        return None;
    }
    Name::parse(&format!("{s}.")).ok()
}

/// NODATA with the zone's SOA, which the NODATA-answering apps ask the server for.
pub(crate) async fn nodata(
    host: &std::sync::RwLock<Option<netronym_server::pipeline::AppHost>>,
    request: &Message,
    ra: bool,
    zone: &netronym_proto::Name,
) -> Option<Message> {
    let host = host.read().unwrap_or_else(|e| e.into_inner()).clone()?;
    let soa = host
        .direct_query(
            netronym_proto::Question::new(zone.clone(), netronym_proto::Rtype::SOA),
            std::time::Duration::from_secs(4),
        )
        .await
        .map(|m| m.answers)
        .unwrap_or_default();
    let mut r = answer(request, ra, Vec::new());
    r.authority = soa;
    Some(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comments_order_and_reverse_names() {
        let text = "{ // a comment\n \"b\": \"x // not a comment\", /* block */ \"a\": [1] }";
        let m = ordered_members(text).unwrap_or_default();
        assert_eq!(
            m.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
            ["b", "a"]
        );
        assert_eq!(m[0].1, "x // not a comment");
        let n = |s: &str| Name::parse(s).unwrap_or_else(|_| Name::root());
        assert_eq!(
            parse_reverse_name(&n("1.10.168.192.in-addr.arpa.")),
            Some(
                "192.168.10.1"
                    .parse()
                    .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
            )
        );
        let v6: IpAddr = "64:ff9b::8b3b:3eb"
            .parse()
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(parse_reverse_name(&reverse_name(v6)), Some(v6));
        assert_eq!(
            reverse_name("192.0.2.1".parse().unwrap_or(v6)),
            n("1.2.0.192.in-addr.arpa.")
        );
        assert_eq!(parse_reverse_name(&n("example.com.")), None);
        let mut v: Vec<u32> = (0..10).collect();
        shuffle(&mut v);
        v.sort_unstable();
        assert_eq!(v, (0..10).collect::<Vec<_>>());
        assert!((0..1000).all(|_| random_below(7) < 7));
    }
}
