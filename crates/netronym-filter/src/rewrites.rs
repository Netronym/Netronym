//! DNS rewrites: the simple "domain → answer" table of AdGuard Home's UI
//! (`internal/filtering/rewrites.go`, `LegacyRewrite`).
//!
//! Derived from AdGuard Home `internal/filtering/rewrites.go` and `internal/filtering/rewrite/*`
//! (GPL-3.0), translated to Rust and modified.
//!
//! A domain is a name or a wildcard (`*.example.org`, which matches names below it but not
//! itself). An answer is an IPv4 or IPv6 address (answers A or AAAA queries), a host name (a
//! CNAME, followed through further rewrites), or the words `A`/`AAAA`, which exempt that type
//! from the other rewrites of the domain (the query goes on as usual).

use std::net::IpAddr;

use netronym_proto::Rtype;
use serde::{Deserialize, Serialize};

/// One rewrite as written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct Rewrite {
    pub domain: String,
    pub answer: String,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
}

fn is_true(b: &bool) -> bool {
    *b
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Answer {
    Ip(IpAddr),
    Cname(String),
    /// `A` or `AAAA`: that type is exempt.
    Exempt(Rtype),
}

#[derive(Debug, Clone)]
struct Entry {
    domain: String,
    answer: Answer,
    text: String,
}

impl Entry {
    fn is_wildcard(&self) -> bool {
        self.domain.starts_with("*.")
    }

    fn matches(&self, host: &str) -> bool {
        self.domain == host || (self.is_wildcard() && host.ends_with(&self.domain[1..]))
    }

    fn rtype(&self) -> Rtype {
        match &self.answer {
            Answer::Ip(IpAddr::V4(_)) => Rtype::A,
            Answer::Ip(IpAddr::V6(_)) => Rtype::AAAA,
            Answer::Cname(_) => Rtype::CNAME,
            Answer::Exempt(t) => *t,
        }
    }

    fn applies_to(&self, qtype: Rtype) -> bool {
        match &self.answer {
            Answer::Cname(_) => true,
            _ => {
                (qtype == Rtype::A || qtype == Rtype::AAAA)
                    && (self.rtype() == qtype || matches!(self.answer, Answer::Exempt(_)))
            }
        }
    }
}

/// The result of the rewrite table for a query.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RewriteResult {
    /// The name the query ends up at, when a CNAME rewrite applied.
    pub cname: Option<String>,
    /// Addresses for the query's type.
    pub addresses: Vec<IpAddr>,
    /// The rewrites that applied, as `domain answer`.
    pub rules: Vec<String>,
}

/// The rewrite table.
#[derive(Debug, Clone, Default)]
pub struct Rewrites {
    entries: Vec<Entry>,
}

impl Rewrites {
    /// Builds the table; disabled entries are skipped.
    pub fn new(list: &[Rewrite]) -> Result<Rewrites, String> {
        let mut entries = Vec::new();
        for (i, r) in list.iter().enumerate() {
            if !r.enabled {
                continue;
            }
            let domain = r.domain.trim().trim_end_matches('.').to_ascii_lowercase();
            if domain.is_empty() {
                return Err(format!("rewrite {i}: empty domain"));
            }
            let answer = match r.answer.trim() {
                "A" => Answer::Exempt(Rtype::A),
                "AAAA" => Answer::Exempt(Rtype::AAAA),
                a => match a.parse::<IpAddr>() {
                    Ok(ip) => Answer::Ip(ip),
                    // A wildcard answer only makes sense as `*.x → *.x`, an exception.
                    Err(_)
                        if crate::rule::is_domain_name(
                            a.trim_end_matches('.').trim_start_matches("*."),
                        ) =>
                    {
                        Answer::Cname(a.trim_end_matches('.').to_ascii_lowercase())
                    }
                    Err(_) => return Err(format!("rewrite {i}: invalid answer {a:?}")),
                },
            };
            entries.push(Entry {
                text: format!("{} {}", r.domain, r.answer),
                domain,
                answer,
            });
        }
        Ok(Rewrites { entries })
    }

    /// Whether the table is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The domains of exact (not wildcard) rewrites to `ip`, for PTR answers, with the
    /// rewrites as `domain answer`.
    pub fn names_of(&self, ip: IpAddr) -> Vec<(String, String)> {
        self.entries
            .iter()
            .filter(|e| !e.is_wildcard() && e.answer == Answer::Ip(ip))
            .map(|e| (e.domain.clone(), e.text.clone()))
            .collect()
    }

    /// AdGuard Home `findRewrites`: the applicable entries for `host`, CNAMEs first, then the
    /// more specific domains; after the first wildcard only one entry is kept. `matched` tells
    /// whether any entry named the host at all.
    fn find(&self, host: &str, qtype: Rtype) -> (Vec<&Entry>, bool) {
        let mut matched = false;
        let mut found: Vec<&Entry> = Vec::new();
        for e in self.entries.iter().filter(|e| e.matches(host)) {
            matched = true;
            if e.applies_to(qtype) {
                found.push(e);
            }
        }
        found.sort_by_key(|e| {
            (
                e.rtype() != Rtype::CNAME,
                e.is_wildcard(),
                std::cmp::Reverse(e.domain.len()),
            )
        });
        if let Some(i) = found.iter().position(|e| e.is_wildcard()) {
            found.truncate(i.max(1));
        }
        (found, matched)
    }

    /// AdGuard Home `processRewrites`: follows CNAME rewrites (stopping at loops), then collects
    /// the addresses for `qtype`. `None` when no rewrite applies.
    pub fn check(&self, host: &str, qtype: Rtype) -> Option<RewriteResult> {
        let orig = host.trim_end_matches('.').to_ascii_lowercase();
        let (mut found, matched) = self.find(&orig, qtype);
        if !matched {
            return None;
        }
        let mut res = RewriteResult::default();
        let mut host = orig.clone();
        let mut seen = std::collections::HashSet::new();
        while let Some(e) = found.first().copied() {
            let Answer::Cname(target) = &e.answer else {
                break;
            };
            if *target == orig || e.domain == *target {
                // A rewrite of the name (or the pattern) to itself is an exception.
                return None;
            }
            if *target == host && e.is_wildcard() {
                // "*.example.org → sub.example.org" while resolving sub.example.org.
                res.cname = Some(host.clone());
                break;
            }
            res.rules.push(e.text.clone());
            host = target.clone();
            if !seen.insert(host.clone()) {
                return Some(res);
            }
            res.cname = Some(host.clone());
            found = self.find(&host, qtype).0;
        }
        for e in found {
            if e.rtype() == qtype && (qtype == Rtype::A || qtype == Rtype::AAAA) {
                match e.answer {
                    Answer::Exempt(_) => return None,
                    Answer::Ip(ip) => {
                        res.addresses.push(ip);
                        res.rules.push(e.text.clone());
                    }
                    Answer::Cname(_) => {}
                }
            }
        }
        Some(res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(rows: &[(&str, &str)]) -> Rewrites {
        let list: Vec<Rewrite> = rows
            .iter()
            .map(|(d, a)| Rewrite {
                domain: d.to_string(),
                answer: a.to_string(),
                enabled: true,
            })
            .collect();
        Rewrites::new(&list).unwrap()
    }

    fn ips(r: &Option<RewriteResult>) -> Vec<String> {
        r.as_ref()
            .map(|r| r.addresses.iter().map(|a| a.to_string()).collect())
            .unwrap_or_default()
    }

    /// AdGuard Home `rewrites_internal_test.go` `TestRewrites`.
    #[test]
    fn adguard_rewrites() {
        let t = table(&[
            ("somecname", "somehost.com"),
            ("somehost.com", "0.0.0.0"),
            ("host.com", "1.2.3.4"),
            ("host.com", "1.2.3.5"),
            ("host.com", "1:2:3::4"),
            ("www.host.com", "host.com"),
            ("*.host.com", "1.2.3.5"),
            ("a.host.com", "1.2.3.4"),
            ("*.host2.com", "host.com"),
            ("b.host.com", "somecname"),
            ("b.host3.com", "a.host3.com"),
            ("a.host3.com", "x.host.com"),
            ("*.hostboth.com", "1.2.3.6"),
            ("*.hostboth.com", "1234::5678"),
            ("BIGHOST.COM", "1.2.3.7"),
            ("*.issue4016.com", "sub.issue4016.com"),
            ("*.sub.issue6226.com", "1.2.3.5"),
            ("*.issue6226.com", "1.2.3.4"),
        ]);
        let case = |host: &str, qtype: Rtype, cname: Option<&str>, want: &[&str]| {
            let r = t
                .check(host, qtype)
                .unwrap_or_else(|| panic!("{host} {qtype}: not rewritten"));
            if cname.is_some() {
                assert_eq!(r.cname.as_deref(), cname, "{host}");
            }
            assert_eq!(ips(&Some(r)), want, "{host} {qtype}");
        };
        assert!(t.check("hoost.com", Rtype::A).is_none());
        case(
            "www.host.com",
            Rtype::A,
            Some("host.com"),
            &["1.2.3.4", "1.2.3.5"],
        );
        case("www.host.com", Rtype::AAAA, Some("host.com"), &["1:2:3::4"]);
        case("abc.host.com", Rtype::A, None, &["1.2.3.5"]);
        case("a.host.com", Rtype::A, None, &["1.2.3.4"]);
        case(
            "www.host2.com",
            Rtype::A,
            Some("host.com"),
            &["1.2.3.4", "1.2.3.5"],
        );
        case("b.host.com", Rtype::A, Some("somehost.com"), &["0.0.0.0"]);
        case("b.host3.com", Rtype::A, Some("x.host.com"), &["1.2.3.5"]);
        case("www.hostboth.com", Rtype::AAAA, None, &["1234::5678"]);
        case("bighost.com", Rtype::A, None, &["1.2.3.7"]);
        case("somehost.com", Rtype::HTTPS, None, &[]);
        case(
            "www.issue4016.com",
            Rtype::A,
            Some("sub.issue4016.com"),
            &[],
        );
        assert!(t.check("sub.issue4016.com", Rtype::A).is_none());
        case("www.issue6226.com", Rtype::A, None, &["1.2.3.4"]);
        case("www.sub.issue6226.com", Rtype::A, None, &["1.2.3.5"]);
    }

    /// AdGuard Home `TestRewritesLevels`, `TestRewritesExceptionCNAME`, `TestRewritesExceptionIP`
    /// and `TestLegacyRewrite_trailingDot`.
    #[test]
    fn adguard_levels_and_exceptions() {
        let t = table(&[
            ("host.com", "1.1.1.1"),
            ("*.host.com", "2.2.2.2"),
            ("*.sub.host.com", "3.3.3.3"),
        ]);
        assert_eq!(ips(&t.check("host.com", Rtype::A)), ["1.1.1.1"]);
        assert_eq!(ips(&t.check("sub.host.com", Rtype::A)), ["2.2.2.2"]);
        assert_eq!(ips(&t.check("my.sub.host.com", Rtype::A)), ["3.3.3.3"]);

        let t = table(&[
            ("*.host.com", "2.2.2.2"),
            ("sub.host.com", "sub.host.com"),
            ("*.sub.host.com", "*.sub.host.com"),
        ]);
        assert_eq!(ips(&t.check("my.host.com", Rtype::A)), ["2.2.2.2"]);
        assert!(t.check("sub.host.com", Rtype::A).is_none());
        assert!(t.check("my.sub.host.com", Rtype::A).is_none());

        let t = table(&[
            ("host.com", "1.2.3.4"),
            ("host.com", "AAAA"),
            ("host2.com", "::1"),
            ("host2.com", "A"),
            ("host3.com", "A"),
        ]);
        assert_eq!(ips(&t.check("host.com", Rtype::A)), ["1.2.3.4"]);
        assert!(t.check("host.com", Rtype::AAAA).is_none());
        assert!(t.check("host2.com", Rtype::A).is_none());
        assert_eq!(ips(&t.check("host2.com", Rtype::AAAA)), ["::1"]);
        assert!(t.check("host3.com", Rtype::A).is_none());
        let r = t.check("host3.com", Rtype::AAAA).unwrap();
        assert!(r.addresses.is_empty() && r.cname.is_none());

        let t = table(&[
            ("example.test.", "192.0.2.1"),
            ("*.example.test.", "192.0.2.1"),
        ]);
        assert_eq!(ips(&t.check("example.test", Rtype::A)), ["192.0.2.1"]);
        assert_eq!(ips(&t.check("sub.example.test", Rtype::A)), ["192.0.2.1"]);
    }

    #[test]
    fn loops_and_validation() {
        // A loop back to the queried name is an exception; another loop stops where it closes.
        let t = table(&[
            ("x.example", "y.example"),
            ("y.example", "x.example"),
            ("a.example", "b.example"),
            ("b.example", "c.example"),
            ("c.example", "b.example"),
        ]);
        assert!(t.check("x.example", Rtype::A).is_none());
        let r = t.check("a.example", Rtype::A).unwrap();
        assert_eq!(
            (r.cname.as_deref(), r.addresses.len()),
            (Some("c.example"), 0)
        );
        assert!(
            Rewrites::new(&[Rewrite {
                domain: "a.example".into(),
                answer: "not valid!".into(),
                enabled: true
            }])
            .is_err()
        );
        let off = Rewrites::new(&[Rewrite {
            domain: "a.example".into(),
            answer: "1.2.3.4".into(),
            enabled: false,
        }])
        .unwrap();
        assert!(off.is_empty());
    }
}
