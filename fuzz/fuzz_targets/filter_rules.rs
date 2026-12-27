#![no_main]

//! Filter rules: lines before an empty line are rules, lines after it are host names to match.
//! Nothing may panic, and the `||domain^` fast path must agree with its regular expression.

use libfuzzer_sys::fuzz_target;
use netronym_filter::{Engine, Filter, Request};
use netronym_proto::Rtype;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    let (rules, hosts) = s.split_once("\n\n").unwrap_or((s, "example.org"));
    let filter = Filter { allow: Engine::default(), block: Engine::new([(1, rules)]) };
    let tags = ["device_tv".to_string()];
    let lower: Vec<String> = hosts.lines().take(16).map(str::to_ascii_lowercase).collect();
    for host in hosts.lines().take(16) {
        for qtype in [Rtype::A, Rtype::AAAA, Rtype::MX] {
            let req = Request {
                client_ip: Some("192.168.1.2".parse().unwrap()),
                client_name: Some("kid"),
                client_tags: &tags,
                ..Request::new(host, qtype)
            };
            let _ = filter.check(&req, true);
        }
    }
    let lower: Vec<&str> = lower.iter().map(String::as_str).collect();
    for line in rules.lines().take(16) {
        let pattern = line.trim().split('$').next().unwrap_or_default();
        if let Some(host) = netronym_filter::fuzz::domain_fast_path_disagrees(pattern, &lower) {
            panic!("{pattern} on {host}");
        }
    }
});
