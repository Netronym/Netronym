//! Server-wide features: request dropping (`[access]`, as in AdGuard Home's access settings) and
//! default records for hosted zones.
//!
//! Derived from Technitium DNS Server `Apps/DropRequestsApp/App.cs` and
//! `Apps/DefaultRecordsApp/App.cs` and AdGuard Home `internal/dnsforward/access.go` (GPL-3.0),
//! translated to Rust and modified.
//!
//! ```toml
//! [access]
//! allowed_clients = []          # when not empty, requests from other clients are dropped
//! disallowed_clients = ["192.0.2.0/24", "bad-device"]   # addresses, networks, ClientIDs
//! exempt_clients = ["10.0.0.0/8"]   # never dropped by disallowed_clients or blocked_questions
//! drop_malformed = false        # drop requests that do not parse or have not one question
//! blocked_questions = [
//!   { name = "example.com", subdomains = true },   # every type, the name and its subdomains
//!   { type = "ANY" },                               # ANY queries for every name
//!   { name = "a.example", type = "A" },
//! ]
//!
//! [[default_records]]           # records every matching hosted zone answers when it has none
//! zones = ["*", "*.net", "example.org"]   # every zone, zones under net, one zone
//! records = ["@ MX 10 mail.example.com.", "www CNAME @"]
//! ttl = 3600                    # for records without a TTL
//! enabled = true
//! ```
//!
//! Dropped requests get no response (and close the connection on TCP).
//!
//! The block page web server is configured here and served by
//! `netronym-api` (`blockpage.rs`):
//!
//! ```toml
//! [block_page]
//! enabled = true
//! listen = ["0.0.0.0:80", "[::]:80"]          # the defaults
//! https_listen = ["0.0.0.0:443", "[::]:443"]
//! # certificate = "blockpage.pem"            # with private_key: one certificate for every
//! # private_key = "blockpage.key"            #   name; else a local CA signs one per name
//! title = "Website Blocked"
//! heading = "Website Blocked"
//! message = "This website has been blocked by your network administrator."
//! show_reason = true                        # say why, when the client's policy allows it
//! # page = "blockpage.html"                 # own HTML: {TITLE} {HEADING} {MESSAGE} {REASON}
//! ```
//!
//! Point a blocking mode at the server (`blocking_mode = { mode = "custom_ip", ipv4 = ... }`)
//! so blocked names lead browsers to it.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use netronym_filter::clients::validate_client_id;
use netronym_filter::features::Net;
use netronym_proto::{Message, Name, Rtype};
use netronym_zone::zone_file::{ParseOptions, parse_str};
use serde::{Deserialize, Serialize};

/// The `[block_page]` section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BlockPageConfig {
    pub enabled: bool,
    #[serde(deserialize_with = "crate::listenaddr::deserialize")]
    pub listen: Vec<SocketAddr>,
    #[serde(deserialize_with = "crate::listenaddr::deserialize")]
    pub https_listen: Vec<SocketAddr>,
    pub certificate: Option<PathBuf>,
    pub private_key: Option<PathBuf>,
    pub title: String,
    pub heading: String,
    pub message: String,
    pub show_reason: bool,
    pub page: Option<PathBuf>,
}

impl Default for BlockPageConfig {
    fn default() -> BlockPageConfig {
        let all = |port| {
            vec![
                SocketAddr::from(([0, 0, 0, 0], port)),
                SocketAddr::from(([0u16; 8], port)),
            ]
        };
        BlockPageConfig {
            enabled: false,
            listen: all(80),
            https_listen: all(443),
            certificate: None,
            private_key: None,
            title: "Website Blocked".into(),
            heading: "Website Blocked".into(),
            message: "This website has been blocked by your network administrator.".into(),
            show_reason: true,
            page: None,
        }
    }
}

/// The `[access]` section.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AccessConfig {
    pub allowed_clients: Vec<String>,
    pub disallowed_clients: Vec<String>,
    pub exempt_clients: Vec<String>,
    pub drop_malformed: bool,
    pub blocked_questions: Vec<BlockedQuestion>,
}

/// A question whose requests are dropped.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockedQuestion {
    /// None: every name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The name's subdomains too.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub subdomains: bool,
    /// None: every type.
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub qtype: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
enum ClientMatch {
    Net(Net),
    Id(String),
}

fn clients(list: &[String], what: &str) -> Result<Vec<ClientMatch>, String> {
    list.iter()
        .map(|s| {
            let s = s.trim();
            if let Ok(n) = Net::parse(s) {
                return Ok(ClientMatch::Net(n));
            }
            validate_client_id(s)
                .map(|_| ClientMatch::Id(s.to_ascii_lowercase()))
                .map_err(|_| format!("access: {what} {s:?} is not an address, network or ClientID"))
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq)]
struct QuestionMatch {
    /// Lower case, no trailing dot; empty: the root.
    name: Option<String>,
    subdomains: bool,
    qtype: Option<Rtype>,
}

/// The loaded `[access]` settings.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Access {
    allowed: Vec<ClientMatch>,
    disallowed: Vec<ClientMatch>,
    exempt: Vec<ClientMatch>,
    pub drop_malformed: bool,
    questions: Vec<QuestionMatch>,
}

fn matches(list: &[ClientMatch], ip: IpAddr, client_id: Option<&str>) -> bool {
    list.iter().any(|m| match m {
        ClientMatch::Net(n) => n.contains(ip),
        ClientMatch::Id(id) => client_id.is_some_and(|c| c.eq_ignore_ascii_case(id)),
    })
}

impl Access {
    pub fn new(c: &AccessConfig) -> Result<Access, String> {
        let questions = c
            .blocked_questions
            .iter()
            .map(|q| {
                Ok(QuestionMatch {
                    name: q
                        .name
                        .as_ref()
                        .map(|n| n.trim().trim_end_matches('.').to_ascii_lowercase()),
                    subdomains: q.subdomains,
                    qtype: q
                        .qtype
                        .as_ref()
                        .map(|t| {
                            t.parse::<Rtype>()
                                .map_err(|_| format!("access: unknown record type {t:?}"))
                        })
                        .transpose()?,
                })
            })
            .collect::<Result<_, String>>()?;
        Ok(Access {
            allowed: clients(&c.allowed_clients, "allowed client")?,
            disallowed: clients(&c.disallowed_clients, "disallowed client")?,
            exempt: clients(&c.exempt_clients, "exempt client")?,
            drop_malformed: c.drop_malformed,
            questions,
        })
    }

    /// Whether nothing is configured.
    pub fn is_empty(&self) -> bool {
        *self == Access::default()
    }

    /// Whether a request from `ip` (canonical) with `client_id` for `request` is dropped.
    pub fn drops(&self, ip: IpAddr, client_id: Option<&str>, request: &Message) -> bool {
        if self.drop_malformed && request.questions.len() != 1 {
            return true;
        }
        if !self.allowed.is_empty() && !matches(&self.allowed, ip, client_id) {
            return true;
        }
        if matches(&self.exempt, ip, client_id) {
            return false;
        }
        if matches(&self.disallowed, ip, client_id) {
            return true;
        }
        let Some(q) = request.questions.first() else {
            return false;
        };
        let qname = q.name.to_string().to_ascii_lowercase();
        let qname = qname.trim_end_matches('.');
        self.questions.iter().any(|m| {
            m.qtype.is_none_or(|t| t == q.qtype)
                && m.name.as_ref().is_none_or(|n| {
                    qname == n
                        || (m.subdomains && (n.is_empty() || qname.ends_with(&format!(".{n}"))))
                })
        })
    }
}

/// One `[[default_records]]` set.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultRecordSet {
    /// Optional label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// `example.org` (that zone), `*.net` (zones under net), `*` (every zone).
    pub zones: Vec<String>,
    /// Zone file lines, relative to the zone (`@` is its apex).
    pub records: Vec<String>,
    /// TTL of records without one. Default 3600.
    #[serde(default = "default_ttl")]
    pub ttl: u32,
}

fn yes() -> bool {
    true
}

fn default_ttl() -> u32 {
    3600
}

/// The loaded default records.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DefaultRecords {
    /// (zone key: `*`, `*.net`, `example.org`; set index).
    keys: Vec<(String, usize)>,
    sets: Vec<DefaultRecordSet>,
}

impl DefaultRecords {
    pub fn new(sets: &[DefaultRecordSet]) -> Result<DefaultRecords, String> {
        let mut keys = Vec::new();
        let check = Name::parse("check.invalid.").map_err(|e| e.to_string())?;
        for (i, s) in sets.iter().enumerate() {
            let label = s.name.clone().unwrap_or_else(|| format!("#{}", i + 1));
            if !s.enabled {
                continue;
            }
            parse_records(s, &check).map_err(|e| format!("default records {label}: {e}"))?;
            for z in &s.zones {
                let k = z.trim().trim_end_matches('.').to_ascii_lowercase();
                let rest = k.strip_prefix("*.").unwrap_or(&k);
                if k.is_empty() || (k != "*" && rest.contains('*')) {
                    return Err(format!("default records {label}: bad zone {z:?}"));
                }
                keys.push((k, i));
            }
        }
        Ok(DefaultRecords {
            keys,
            sets: sets.to_vec(),
        })
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    fn sets_for(&self, key: &str) -> Vec<usize> {
        self.keys
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, i)| *i)
            .collect()
    }

    /// The sets for `name` and whether they were found through a wildcard (then the zone is
    /// the hosted zone holding the name; otherwise the matched name): the name or the nearest
    /// ancestor named exactly, a `*.parent` on the way, or `*`.
    pub fn lookup(&self, name: &Name) -> Option<(Option<Name>, Vec<usize>)> {
        let mut current = name.to_string().to_ascii_lowercase();
        loop {
            let plain = current.trim_end_matches('.');
            let sets = self.sets_for(plain);
            if !sets.is_empty() {
                return Some((Name::parse(&current).ok(), sets));
            }
            let parent = match plain.split_once('.') {
                Some((_, p)) => p.to_string(),
                None => {
                    let sets = self.sets_for("*");
                    return (!sets.is_empty()).then_some((None, sets));
                }
            };
            let sets = self.sets_for(&format!("*.{parent}"));
            if !sets.is_empty() {
                return Some((None, sets));
            }
            current = format!("{parent}.");
        }
    }

    /// The records of `sets` for `zone`.
    pub fn records(&self, sets: &[usize], zone: &Name) -> Vec<netronym_proto::ResourceRecord> {
        let mut out = Vec::new();
        for &i in sets {
            match parse_records(&self.sets[i], zone) {
                Ok(r) => out.extend(r),
                Err(e) => tracing::warn!(zone = %zone, error = %e, "default records unusable"),
            }
        }
        out
    }
}

fn parse_records(
    set: &DefaultRecordSet,
    zone: &Name,
) -> Result<Vec<netronym_proto::ResourceRecord>, String> {
    let text = set.records.join("\n");
    let opts = ParseOptions {
        origin: Some(zone.clone()),
        default_ttl: set.ttl,
    };
    Ok(parse_str(&text, &opts)
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|e| e.record)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use netronym_proto::Question;

    fn query(name: &str, t: Rtype) -> Message {
        Message::query(1, Question::new(Name::parse(name).unwrap(), t))
    }

    #[test]
    fn access_rules() {
        let c: AccessConfig = toml::from_str(
            r#"disallowed_clients = ["192.0.2.0/24", "Bad-Device"]
               exempt_clients = ["192.0.2.7"]
               blocked_questions = [
                 { name = "example.com", subdomains = true },
                 { type = "ANY" },
                 { name = "a.test.", type = "A" },
               ]"#,
        )
        .unwrap();
        let a = Access::new(&c).unwrap();
        let ok: IpAddr = "198.51.100.1".parse().unwrap();
        let q = query("www.test.", Rtype::A);
        assert!(!a.drops(ok, None, &q));
        assert!(a.drops("192.0.2.1".parse().unwrap(), None, &q));
        assert!(!a.drops("192.0.2.7".parse().unwrap(), None, &q));
        assert!(a.drops(ok, Some("bad-device"), &q));
        assert!(a.drops(ok, None, &query("x.example.com.", Rtype::MX)));
        assert!(a.drops(ok, None, &query("example.com.", Rtype::A)));
        assert!(!a.drops(ok, None, &query("notexample.com.", Rtype::A)));
        assert!(a.drops(ok, None, &query("anything.", Rtype::ANY)));
        assert!(a.drops(ok, None, &query("A.test.", Rtype::A)));
        assert!(!a.drops(ok, None, &query("a.test.", Rtype::AAAA)));
        assert!(!a.drops(
            "192.0.2.7".parse().unwrap(),
            None,
            &query("example.com.", Rtype::A)
        ));

        let only = Access::new(&AccessConfig {
            allowed_clients: vec!["10.0.0.0/8".into()],
            drop_malformed: true,
            ..AccessConfig::default()
        })
        .unwrap();
        assert!(only.drops(ok, None, &q));
        assert!(!only.drops("10.1.2.3".parse().unwrap(), None, &q));
        let mut two = q.clone();
        two.questions.push(two.questions[0].clone());
        assert!(only.drops("10.1.2.3".parse().unwrap(), None, &two));

        for bad in [
            r#"disallowed_clients = ["-bad-"]"#,
            r#"blocked_questions = [{ type = "NOPE" }]"#,
        ] {
            assert!(Access::new(&toml::from_str(bad).unwrap()).is_err(), "{bad}");
        }
        assert!(Access::new(&AccessConfig::default()).unwrap().is_empty());
    }

    #[test]
    fn default_record_lookup() {
        let sets: Vec<DefaultRecordSet> = toml::from_str::<toml::Table>(
            r#"[[s]]
               zones = ["*"]
               records = ["@ MX 10 mail.example.com."]
               [[s]]
               zones = ["*.net", "Example.org."]
               records = ["www CNAME @", "@ 60 A 192.0.2.1"]
               [[s]]
               enabled = false
               zones = ["off.example"]
               records = ["not a record"]"#,
        )
        .unwrap()["s"]
            .clone()
            .try_into()
            .unwrap();
        let d = DefaultRecords::new(&sets).unwrap();
        let n = |s: &str| Name::parse(s).unwrap();
        assert_eq!(
            d.lookup(&n("www.example.org.")),
            Some((Some(n("example.org.")), vec![1]))
        );
        assert_eq!(d.lookup(&n("a.b.net.")), Some((None, vec![1])));
        assert_eq!(d.lookup(&n("example.com.")), Some((None, vec![0])));
        assert_eq!(d.lookup(&n("off.example.")), Some((None, vec![0])));
        let r = d.records(&[1], &n("example.org."));
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].name, n("www.example.org."));
        assert_eq!(r[0].ttl, 3600);
        assert_eq!(r[1].ttl, 60);

        let bad = vec![DefaultRecordSet {
            name: Some("broken".into()),
            enabled: true,
            zones: vec!["*".into()],
            records: vec!["@ IN BOGUS x".into()],
            ttl: 1,
        }];
        assert!(DefaultRecords::new(&bad).unwrap_err().contains("broken"));
    }
}
