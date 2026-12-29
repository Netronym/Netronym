//! DNS Block List: APP records answer RFC 5782 DNSBL queries
//! from block list files named in the app's configuration. `2.0.0.127.dnsbl.example` asks
//! about 127.0.0.2 (32 reversed nibbles for IPv6), `bad.example.dnsbl.example` about the
//! domain `bad.example` (and its parents). A listed entry answers A with its address (default
//! 127.0.0.2) and TXT with its text (`{ip}` and `{domain}` filled in); other types get NODATA;
//! unlisted entries NXDOMAIN. Files are read again when they change (checked at most once a
//! minute, when queried).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

use netronym_proto::net::Subnet;
use netronym_proto::{Message, Name, Rdata, ResourceRecord, Rtype};
use netronym_server::apps::{AppClass, AppDescriptor};
use netronym_server::pipeline::{
    AppHost, AppRecord, AppRecordHandler, ClassHooks, HookFuture, RequestContext,
};
use serde_json::Value;

use crate::util;

const DEFAULT_CONFIG: &str = r#"{
  "dnsBlockLists": [
    {
      "name": "ipblocklist1",
      "type": "ip",
      "enabled": true,
      "responseA": "127.0.0.2",
      "responseTXT": "https://example.com/dnsbl?ip={ip}",
      "blockListFile": "ip-blocklist.txt"
    },
    {
      "name": "domainblocklist1",
      "type": "domain",
      "enabled": true,
      "responseA": "127.0.0.2",
      "responseTXT": "https://example.com/dnsbl?domain={domain}",
      "blockListFile": "domain-blocklist.txt"
    }
  ]
}"#;

pub const DESCRIPTOR: AppDescriptor = AppDescriptor {
    name: "DNS Block List (DNSBL)",
    version: "5.1",
    description: "Returns A or TXT records based on the DNS Block Lists (DNSBL) configured in the APP record data. Returns NXDOMAIN response when an IP address or domain name is not blocked in any of the configured blocklists.",
    default_config: Some(DEFAULT_CONFIG),
    retired: false,
    classes: || vec![Arc::new(App::default())],
};

/// How often a block list file's modification time is looked at.
const RECHECK: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Ip,
    Domain,
}

#[derive(Clone, Debug, Default)]
struct Entry {
    a: Option<Ipv4Addr>,
    txt: Option<String>,
}

#[derive(Default)]
struct Entries {
    addresses: HashMap<IpAddr, Entry>,
    /// Longest prefix first.
    networks: Vec<(Subnet, Entry)>,
    domains: HashMap<String, Entry>,
}

struct List {
    kind: Kind,
    enabled: bool,
    a: Ipv4Addr,
    txt: Option<String>,
    file: PathBuf,
    state: RwLock<FileState>,
}

struct FileState {
    checked: Option<Instant>,
    modified: Option<SystemTime>,
    entries: Arc<Entries>,
}

/// Splits a line into a word and the rest.
fn pop_word(line: &str) -> (&str, &str) {
    let line = line.trim_start_matches([' ', '\t', '|']);
    match line.find([' ', '\t', '|']) {
        Some(i) => (&line[..i], &line[i + 1..]),
        None => (line, ""),
    }
}

fn entry(a: &str, txt: &str) -> Entry {
    Entry {
        a: a.parse().ok(),
        txt: (!txt.is_empty()).then(|| txt.to_string()),
    }
}

/// The RFC 5782 test entries, then the file's.
fn parse(kind: Kind, text: &str) -> Entries {
    let mut e = Entries::default();
    let test = || entry("127.0.0.2", "rfc5782 test entry");
    match kind {
        Kind::Ip => {
            e.addresses
                .insert(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), test());
            e.addresses.insert(
                IpAddr::V6(Ipv4Addr::new(127, 0, 0, 2).to_ipv6_mapped()),
                test(),
            );
        }
        Kind::Domain => {
            e.domains.insert("test".into(), test());
        }
    }
    for line in text.lines() {
        let line = line.trim_start_matches([' ', '\t', '|', ':', ',']);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, rest) = pop_word(line);
        let (a, txt) = pop_word(rest);
        let value = entry(a, txt.trim_matches([' ', '\t', '|']));
        match kind {
            Kind::Ip => {
                let Ok(net) = key.parse::<Subnet>() else {
                    continue;
                };
                let full = if net.address().is_ipv4() { 32 } else { 128 };
                if net.prefix() == full {
                    e.addresses.entry(net.address()).or_insert(value);
                } else {
                    e.networks.push((net, value));
                }
            }
            Kind::Domain => {
                let d = key.trim_end_matches('.').to_ascii_lowercase();
                if !d.is_empty() && Name::parse(&d).is_ok() {
                    e.domains.entry(d).or_insert(value);
                }
            }
        }
    }
    e.networks
        .sort_by_key(|(n, _)| std::cmp::Reverse(n.prefix()));
    e
}

impl List {
    /// The entries, read again when the file changed (looked at most once a minute).
    fn entries(&self) -> Arc<Entries> {
        {
            let s = self.state.read().unwrap_or_else(|e| e.into_inner());
            if s.checked.is_some_and(|c| c.elapsed() < RECHECK) {
                return s.entries.clone();
            }
        }
        let mut s = self.state.write().unwrap_or_else(|e| e.into_inner());
        s.checked = Some(Instant::now());
        let modified = std::fs::metadata(&self.file)
            .and_then(|m| m.modified())
            .ok();
        if modified.is_some() && modified == s.modified {
            return s.entries.clone();
        }
        match std::fs::read_to_string(&self.file) {
            Ok(text) => {
                s.entries = Arc::new(parse(self.kind, &text));
                s.modified = modified;
                tracing::info!(file = %self.file.display(), "DNSBL block list loaded");
            }
            Err(e) => {
                tracing::warn!(file = %self.file.display(), error = %e, "DNSBL block list unreadable");
                if s.modified.is_none() {
                    s.entries = Arc::new(parse(self.kind, ""));
                }
            }
        }
        s.entries.clone()
    }

    /// The A address and TXT text for `ip`, when listed.
    fn ip(&self, ip: IpAddr) -> Option<(Ipv4Addr, Option<String>)> {
        let e = self.entries();
        let found = e.addresses.get(&ip).or_else(|| {
            e.networks
                .iter()
                .find(|(n, _)| n.contains(ip))
                .map(|(_, v)| v)
        })?;
        let txt = found
            .txt
            .clone()
            .or_else(|| self.txt.clone())
            .map(|t| t.replace("{ip}", &ip.to_string()));
        Some((found.a.unwrap_or(self.a), txt))
    }

    /// The same for a domain, matching its parents too.
    fn domain(&self, domain: &str) -> Option<(Ipv4Addr, Option<String>)> {
        let e = self.entries();
        let mut d = domain;
        loop {
            if let Some(found) = e.domains.get(d) {
                let txt = found
                    .txt
                    .clone()
                    .or_else(|| self.txt.clone())
                    .map(|t| t.replace("{domain}", d));
                return Some((found.a.unwrap_or(self.a), txt));
            }
            d = d.split_once('.')?.1;
        }
    }
}

/// What a DNSBL query asks about: the labels before the APP record's name, as an address
/// (4 decimal or 32 hex labels, reversed) or a domain.
enum Subject {
    Ip(IpAddr),
    Domain(String),
}

fn subject(qname: &Name, record: &Name) -> Option<Subject> {
    let q = qname.to_string().to_ascii_lowercase();
    let r = record.to_string().to_ascii_lowercase();
    let sub = q.strip_suffix(&r)?.strip_suffix('.')?;
    let parts: Vec<&str> = sub.split('.').collect();
    let last = *parts.last()?;
    let numeric = last.parse::<u8>().is_ok() || u8::from_str_radix(last, 16).is_ok();
    if !numeric {
        return Some(Subject::Domain(sub.to_string()));
    }
    match parts.len() {
        4 => {
            let mut b = [0u8; 4];
            for (i, p) in parts.iter().rev().enumerate() {
                b[i] = p.parse().ok()?;
            }
            Some(Subject::Ip(IpAddr::V4(Ipv4Addr::from(b))))
        }
        32 => {
            let mut b = [0u8; 16];
            for (i, p) in parts.iter().rev().enumerate() {
                if p.len() != 1 {
                    return None;
                }
                let v = u8::from_str_radix(p, 16).ok()?;
                b[i / 2] |= if i % 2 == 0 { v << 4 } else { v };
            }
            Some(Subject::Ip(IpAddr::V6(Ipv6Addr::from(b))))
        }
        _ => None,
    }
}

#[derive(Default)]
pub struct App {
    host: RwLock<Option<AppHost>>,
    lists: RwLock<HashMap<String, Arc<List>>>,
}

fn read_lists(
    config: &Value,
    app_dir: &std::path::Path,
) -> Result<HashMap<String, Arc<List>>, String> {
    let mut out = HashMap::new();
    let Some(items) = config.get("dnsBlockLists").and_then(Value::as_array) else {
        return Ok(out);
    };
    for item in items {
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .ok_or("a DNS block list needs a name")?;
        let kind = match item.get("type").and_then(Value::as_str).unwrap_or("ip") {
            t if t.eq_ignore_ascii_case("ip") => Kind::Ip,
            t if t.eq_ignore_ascii_case("domain") => Kind::Domain,
            t => return Err(format!("DNS block list {name}: unknown type {t:?}")),
        };
        let a = match item.get("responseA").and_then(Value::as_str) {
            Some(a) => a
                .parse()
                .map_err(|_| format!("DNS block list {name}: invalid responseA {a:?}"))?,
            None => Ipv4Addr::new(127, 0, 0, 2),
        };
        let file = item
            .get("blockListFile")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("DNS block list {name} needs a blockListFile"))?;
        let file = PathBuf::from(file);
        out.insert(
            name.to_string(),
            Arc::new(List {
                kind,
                enabled: item.get("enabled").and_then(Value::as_bool).unwrap_or(true),
                a,
                txt: item
                    .get("responseTXT")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                file: if file.is_relative() {
                    app_dir.join(file)
                } else {
                    file
                },
                state: RwLock::new(FileState {
                    checked: None,
                    modified: None,
                    entries: Arc::new(Entries::default()),
                }),
            }),
        );
    }
    Ok(out)
}

impl AppClass for App {
    fn class_path(&self) -> &'static str {
        "DnsBlockList.App"
    }

    fn init<'a>(
        &'a self,
        host: &'a AppHost,
        config: Option<&'a str>,
    ) -> HookFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let config = util::parse_json(util::config_or_default(config, DEFAULT_CONFIG))?;
            let lists = read_lists(&config, &host.app_dir)?;
            *self.lists.write().unwrap_or_else(|e| e.into_inner()) = lists;
            *self.host.write().unwrap_or_else(|e| e.into_inner()) = Some(host.clone());
            Ok(())
        })
    }

    fn hooks(self: Arc<Self>) -> ClassHooks {
        ClassHooks {
            record: Some(self),
            ..ClassHooks::default()
        }
    }
}

impl AppRecordHandler for App {
    fn handle<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        request: &'a Message,
        ra: bool,
        record: AppRecord<'a>,
    ) -> HookFuture<'a, Option<Message>> {
        Box::pin(async move {
            let q = request.question()?.clone();
            if q.name == *record.name {
                return None;
            }
            let subject = subject(&q.name, record.name)?;
            let data = util::parse_json(record.data).ok()?;
            let names: Vec<String> = data
                .get("dnsBlockLists")?
                .as_array()?
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect();
            let lists: Vec<Arc<List>> = {
                let all = self.lists.read().unwrap_or_else(|e| e.into_inner());
                names.iter().filter_map(|n| all.get(n).cloned()).collect()
            };
            let found =
                lists
                    .iter()
                    .filter(|l| l.enabled)
                    .find_map(|l| match (&subject, l.kind) {
                        (Subject::Ip(ip), Kind::Ip) => l.ip(*ip),
                        (Subject::Domain(d), Kind::Domain) => l.domain(d),
                        _ => None,
                    })?;
            let (a, txt) = found;
            let rdata = match (q.qtype, txt) {
                (Rtype::A, _) => Some(Rdata::A(a)),
                (Rtype::TXT, Some(t)) => {
                    Some(Rdata::Txt(netronym_proto::rdata::Txt::from_text(&t)))
                }
                _ => None,
            };
            match rdata {
                Some(d) => Some(util::answer(
                    request,
                    ra,
                    vec![ResourceRecord::new(q.name.clone(), record.ttl, d)],
                )),
                None => util::nodata(&self.host, request, ra, record.zone).await,
            }
        })
    }

    fn record_data_template(&self) -> Option<&str> {
        Some(
            r#"{
  "dnsBlockLists": [
    "ipblocklist1",
    "domainblocklist1"
  ]
}"#,
        )
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn subjects() {
        let rec = Name::parse("dnsbl.example.").unwrap();
        let s = |q: &str| subject(&Name::parse(q).unwrap(), &rec);
        assert!(
            matches!(s("2.0.0.127.dnsbl.example."), Some(Subject::Ip(ip)) if ip.to_string() == "127.0.0.2")
        );
        let v6 = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.dnsbl.example.";
        assert!(matches!(s(v6), Some(Subject::Ip(ip)) if ip.to_string() == "2001:db8::1"));
        assert!(
            matches!(s("bad.example.dnsbl.example."), Some(Subject::Domain(d)) if d == "bad.example")
        );
        assert!(s("1.2.3.dnsbl.example.").is_none(), "three octets");
        assert!(s("www.other.").is_none());
    }

    #[test]
    fn lists() {
        let ips = parse(
            Kind::Ip,
            "# comment\n192.0.2.1\n198.51.100.0/24\t127.0.0.3\n10.0.0.0/8 | 127.0.0.4 | spam see {ip}\n\nnot-an-ip\n",
        );
        let list = |kind, entries: Entries| List {
            kind,
            enabled: true,
            a: Ipv4Addr::new(127, 0, 0, 2),
            txt: Some(
                if kind == Kind::Ip {
                    "listed {ip}"
                } else {
                    "listed {domain}"
                }
                .into(),
            ),
            file: PathBuf::new(),
            state: RwLock::new(FileState {
                checked: Some(Instant::now()),
                modified: None,
                entries: Arc::new(entries),
            }),
        };
        let l = list(Kind::Ip, ips);
        let ip = |s: &str| l.ip(s.parse().unwrap());
        assert_eq!(
            ip("192.0.2.1"),
            Some((
                "127.0.0.2".parse().unwrap(),
                Some("listed 192.0.2.1".into())
            ))
        );
        assert_eq!(ip("198.51.100.9").unwrap().0.to_string(), "127.0.0.3");
        assert_eq!(
            ip("10.1.2.3"),
            Some((
                "127.0.0.4".parse().unwrap(),
                Some("spam see 10.1.2.3".into())
            ))
        );
        assert_eq!(
            ip("127.0.0.2").unwrap().1.as_deref(),
            Some("rfc5782 test entry")
        );
        assert!(ip("203.0.113.1").is_none());
        let d = list(
            Kind::Domain,
            parse(Kind::Domain, "bad.example 127.0.0.5\nMalware.Test.\n"),
        );
        assert_eq!(
            d.domain("www.bad.example").unwrap().0.to_string(),
            "127.0.0.5"
        );
        assert_eq!(
            d.domain("malware.test").unwrap().1.as_deref(),
            Some("listed malware.test")
        );
        assert!(d.domain("test").is_some(), "RFC 5782 test entry");
        assert!(d.domain("good.example").is_none());
    }
}
