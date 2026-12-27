#![no_main]

// Arbitrary JSON into the zone store loader: nothing may panic, and a document that loads must
// save and load again to the same document.
use libfuzzer_sys::fuzz_target;
use netronym_zone::auth::AuthZones;
use netronym_zone::store::ZoneDocument;

fuzz_target!(|data: &[u8]| {
    let Ok(doc) = serde_json::from_slice::<ZoneDocument>(data) else { return };
    let mut zones = AuthZones::new();
    let Ok(name) = doc.load_into(&mut zones) else { return };
    let saved = ZoneDocument::from_zone(&zones, &name).expect("loaded zone exists");
    let mut again = AuthZones::new();
    let name2 = saved.load_into(&mut again).expect("saved document loads");
    assert_eq!(name, name2);
    assert_eq!(ZoneDocument::from_zone(&again, &name2), Some(saved));
});
