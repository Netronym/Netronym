// Shared by tests/adguard_xcheck.rs and examples/xcheck.rs: runs a corpus directory (block.txt,
// allow.txt, queries.txt) through netronym-filter and prints one line per query, in the format
// of scripts/filter-xcheck/xcheck_internal_test.go (AdGuard Home's side).

use std::path::Path;

use netronym_filter::{Engine, Filter, Reason, Request, Verdict};
use netronym_proto::{Rdata, Rtype};

pub fn run(dir: &Path) -> Vec<String> {
    let read = |name: &str| {
        std::fs::read_to_string(dir.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
    };
    let (allow, block, queries) = (read("allow.txt"), read("block.txt"), read("queries.txt"));
    let filter = Filter {
        allow: Engine::new([(100, allow.as_str())]),
        block: Engine::new([(1, block.as_str())]),
    };
    queries
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|line| {
            let f: Vec<&str> = line.split('|').collect();
            let tags: Vec<String> = opt(f[4])
                .map(|t| t.split(',').map(String::from).collect())
                .unwrap_or_default();
            let req = Request {
                client_ip: opt(f[2]).map(|ip| ip.parse().expect("client ip")),
                client_name: opt(f[3]),
                client_tags: &tags,
                ..Request::new(f[0], Rtype::from_mnemonic(f[1]).expect("qtype"))
            };
            format(f[0], f[1], &filter.check(&req, true))
        })
        .collect()
}

fn opt(s: &str) -> Option<&str> {
    (s != "-").then_some(s)
}

fn format(host: &str, qtype: &str, v: &Verdict) -> String {
    let reason = match v.reason {
        Reason::NotFiltered => "NotFiltered",
        Reason::AllowList => "AllowList",
        Reason::BlockList => "BlockList",
        Reason::RewrittenRule => "RewrittenRule",
        other => panic!("rule checks don't give {other:?}"),
    };
    let rules: Vec<String> = v
        .rules
        .iter()
        .map(|r| match r.ip {
            Some(ip) => format!("{}:{}@{ip}", r.list, r.text),
            None => format!("{}:{}", r.list, r.text),
        })
        .collect();
    let rewrite = match &v.rewrite {
        None => "-".to_string(),
        Some(rw) => {
            let mut recs: Vec<String> = rw
                .records
                .iter()
                .map(|(t, d)| format!("{t} {}", value(d)))
                .collect();
            recs.sort();
            format!("{} [{}]", rw.rcode, recs.join("; "))
        }
    };
    format!(
        "{host} {qtype} => {reason} | {} | cname={} | rewrite={rewrite}",
        rules.join(" ;; "),
        v.cname.as_deref().unwrap_or("-")
    )
}

fn value(d: &Rdata) -> String {
    let norm = |n: &netronym_proto::Name| n.to_string().trim_end_matches('.').to_ascii_lowercase();
    match d {
        Rdata::A(a) => a.to_string(),
        Rdata::Aaaa(a) => a.to_string(),
        Rdata::Txt(t) => t.text(),
        Rdata::Ptr(n) => n.to_string(),
        Rdata::Mx(m) => format!("{} {}", m.preference, norm(&m.exchange)),
        Rdata::Srv(s) => format!("{} {} {} {}", s.priority, s.weight, s.port, norm(&s.target)),
        Rdata::Svcb(s) | Rdata::Https(s) => format!("{} {}", s.priority, norm(&s.target)),
        other => other.to_string(),
    }
}

/// The whole decision for a `tests/xcheck-full`-style directory (block.txt, rewrites.txt,
/// hosts.txt, services.txt, queries.txt), in the format of
/// scripts/filter-xcheck/xcheck_full_test.go.
pub fn run_full(dir: &Path) -> Vec<String> {
    use netronym_filter::policy::BlockedServices;
    use netronym_filter::rewrites::Rewrite;
    use netronym_filter::safesearch::SafeSearch;
    use netronym_filter::{
        ClientInfo, Filtering, FilteringConfig, HostsTable, ListContent, ListKind, ListMode,
    };

    let read = |name: &str| {
        std::fs::read_to_string(dir.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
    };
    let lines = |text: &str| -> Vec<String> {
        text.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(String::from)
            .collect()
    };
    let block = read("block.txt");
    let mut config = FilteringConfig::default();
    config.global.rewrites = lines(&read("rewrites.txt"))
        .iter()
        .map(|l| {
            let (d, a) = l.split_once(' ').expect("domain answer");
            Rewrite {
                domain: d.into(),
                answer: a.trim().into(),
                enabled: true,
            }
        })
        .collect();
    config.global.blocked_services = Some(BlockedServices {
        ids: lines(&read("services.txt")),
        pause: None,
    });
    config.global.safe_search = Some(SafeSearch {
        enabled: true,
        ..Default::default()
    });
    let mut hosts = HostsTable::default();
    hosts.add(&read("hosts.txt"));
    let lists = [ListContent {
        id: 1,
        kind: ListKind::Block,
        mode: ListMode::Enforce,
        enabled: true,
        text: &block,
    }];
    let f = Filtering::new(&config, &lists, hosts).expect("configuration");
    let info = ClientInfo::default();
    let eff = f.identify(&info);
    lines(&read("queries.txt"))
        .iter()
        .map(|l| {
            let (host, qtype) = l.split_once(' ').expect("host qtype");
            let v = f.decide(
                eff,
                &info,
                host,
                Rtype::from_mnemonic(qtype).expect("qtype"),
                jiff::Timestamp::now(),
            );
            let reason = format!("{:?}", v.reason);
            let mut answers: Vec<String> = v.addresses.iter().map(|a| a.to_string()).collect();
            answers.extend(v.names.iter().cloned());
            if let Some(rw) = &v.rewrite {
                answers.extend(
                    rw.records
                        .iter()
                        .filter(|(t, _)| t.to_string() == qtype)
                        .map(|(_, d)| value(d)),
                );
            }
            answers.sort();
            format!(
                "{host} {qtype} => {reason} | cname={} | answers=[{}] | service={}",
                v.cname.as_deref().unwrap_or("-"),
                answers.join(" "),
                v.service.as_deref().unwrap_or("-")
            )
        })
        .collect()
}
