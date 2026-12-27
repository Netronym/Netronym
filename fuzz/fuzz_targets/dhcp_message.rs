#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    netronym_dhcp::fuzz::message_roundtrip(data);
});
