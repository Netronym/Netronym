#![no_main]

// AdGuard Home's YAML and Pi-hole's Teleporter archives (zip and tar.gz, with a SQLite file
// inside), as imported from files people were sent.
use libfuzzer_sys::fuzz_target;
use std::path::Path;

fuzz_target!(|data: &[u8]| {
    let Some((&which, data)) = data.split_first() else { return };
    let path = Path::new("/nonexistent/netronym.toml");
    if which % 2 == 0 {
        let Ok(text) = std::str::from_utf8(data) else { return };
        let src = netronym_import::adguard::Source { yaml: text.to_string(), leases: None };
        let _ = netronym_import::adguard::import(&src, path, None);
    } else if let Ok(src) = netronym_import::pihole::Source::from_archive(data) {
        let _ = netronym_import::pihole::import(&src, path, None);
    }
});
