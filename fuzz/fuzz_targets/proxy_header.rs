#![no_main]

//! PROXY protocol headers: parsing never panics, a header never claims more bytes than it was
//! given, and parsing is stable as data is appended.

use libfuzzer_sys::fuzz_target;
use netronym_server::proxyproto::parse;

fuzz_target!(|data: &[u8]| {
    if let Ok(Some(h)) = parse(data) {
        assert!(h.len <= data.len());
        let mut longer = data.to_vec();
        longer.extend_from_slice(b"trailing data");
        assert_eq!(parse(&longer).ok().flatten(), Some(h));
    }
});
