#![no_main]

// Technitium's binary configuration files (people import backups they were sent): every parser
// must fail cleanly on anything, never panic or allocate without bound.
use libfuzzer_sys::fuzz_target;
use netronym_import::technitium::{auth, dhcp, dns_config, webservice, zones};

fuzz_target!(|data: &[u8]| {
    let Some((&which, data)) = data.split_first() else { return };
    match which % 5 {
        0 => {
            let _ = dns_config::parse(data);
        }
        1 => {
            if let Ok(z) = zones::parse("fuzz.zone", data) {
                let _ = zones::convert(&z);
            }
        }
        2 => {
            if let Ok(a) = auth::parse(data) {
                let _ = auth::convert(&a, &mut Default::default(), &mut Default::default());
            }
        }
        3 => {
            if let Ok(s) = dhcp::parse_scope("fuzz.scope", data) {
                dhcp::map_scope(&s, &mut Default::default(), &mut Default::default());
            }
        }
        _ => {
            let _ = webservice::parse(data);
        }
    }
});
