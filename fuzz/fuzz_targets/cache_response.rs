#![no_main]

// Feeds arbitrary responses into the resolver cache and queries them back: nothing may panic,
// and every answer must encode.
use libfuzzer_sys::fuzz_target;
use netronym_proto::{Message, Question, Rtype};
use netronym_resolver::{CacheSettings, DnsCache, QueryOptions};

fuzz_target!(|data: &[u8]| {
    let Ok(m) = Message::from_wire(data) else { return };
    let cache = DnsCache::new(CacheSettings { maximum_entries: 8, ..CacheSettings::default() }, 1232);
    let cut = m.questions.first().and_then(|q| q.name.parent());
    cache.cache_response(&m, cut.as_ref(), None, &[]);
    for q in &m.questions {
        cache.cache_failure(q, None, &[]);
    }
    let mut names: Vec<_> = m.questions.iter().map(|q| q.name.clone()).collect();
    names.extend(m.answers.iter().chain(&m.authority).map(|r| r.name.clone()));
    for name in names {
        for qtype in [Rtype::A, Rtype::NS, Rtype::CNAME, Rtype::MX, Rtype::DS, Rtype::ANY] {
            let req = Message::query(1, Question::new(name.clone(), qtype));
            for opts in [
                QueryOptions::default(),
                QueryOptions { serve_stale: true, find_closest_name_servers: true, reset_expiry: true },
            ] {
                if let Some(r) = cache.query(&req, None, opts) {
                    r.to_wire().expect("cache answers encode");
                }
            }
            let _ = cache.query_closest_delegation(&req, None);
        }
    }
    cache.remove_expired();
});
