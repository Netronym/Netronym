#![no_main]

use libfuzzer_sys::fuzz_target;
use netronym_client::{NameServerAddress, Protocol};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(ns) = NameServerAddress::parse(s) {
        let _ = ns.to_string();
        let _ = ns.endpoint();
        for p in [Protocol::Udp, Protocol::Tcp, Protocol::Tls, Protocol::Https, Protocol::Quic] {
            let _ = ns.with_protocol(p);
        }
    }
    let _ = NameServerAddress::parse_with_protocol(s, Protocol::Tls);
});
