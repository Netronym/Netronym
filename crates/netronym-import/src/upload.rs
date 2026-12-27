//! Imports from an uploaded file (the web UI's import), into a configuration and data folder
//! that the caller then stages like a backup restore.

use std::io::Read;
use std::path::Path;

use crate::report::Report;

/// The server an upload comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A backup zip.
    Technitium,
    /// `AdGuardHome.yaml`, or a zip of its folder (with `data/leases.json`).
    AdGuard,
    /// A Teleporter archive (`.zip` from v6, `.tar.gz` from v5).
    PiHole,
}

impl Kind {
    pub fn parse(s: &str) -> Option<Kind> {
        match s.trim().to_ascii_lowercase().as_str() {
            "technitium" => Some(Kind::Technitium),
            "adguard" | "adguard-home" | "adguardhome" => Some(Kind::AdGuard),
            "pihole" | "pi-hole" => Some(Kind::PiHole),
            _ => None,
        }
    }
}

/// The most an uploaded file may unpack to.
const MAX_UNPACKED: u64 = 512 << 20;

/// Imports `data` into `config_path` and `data_dir` (both new: the import refuses to replace
/// anything) and returns the report.
pub fn import(
    kind: Kind,
    data: &[u8],
    config_path: &Path,
    data_dir: &Path,
) -> Result<Report, String> {
    if config_path.exists() {
        return Err(format!("{} exists", config_path.display()));
    }
    let work = tempfile::tempdir().map_err(|e| e.to_string())?;
    let mut imported = match kind {
        Kind::Technitium => {
            if !data.starts_with(b"PK") {
                return Err("not a zip file: give a Technitium backup (Settings → Backup)".into());
            }
            let file = work.path().join("backup.zip");
            std::fs::write(&file, data).map_err(|e| e.to_string())?;
            let src = crate::technitium::Source::open(&file).map_err(|e| e.to_string())?;
            crate::technitium::import(&src, config_path, Some(data_dir))
                .map_err(|e| e.to_string())?
        }
        Kind::AdGuard => {
            let path = if data.starts_with(b"PK") {
                let dir = work.path().join("adguard");
                unzip(data, &dir)?;
                dir
            } else {
                std::str::from_utf8(data)
                    .map_err(|_| "not AdGuardHome.yaml or a zip of its folder".to_string())?;
                let file = work.path().join("AdGuardHome.yaml");
                std::fs::write(&file, data).map_err(|e| e.to_string())?;
                file
            };
            let src = crate::adguard::Source::open(&path)?;
            crate::adguard::import(&src, config_path, Some(data_dir))?
        }
        Kind::PiHole => {
            let src = crate::pihole::Source::from_archive(data)?;
            crate::pihole::import(&src, config_path, Some(data_dir))?
        }
    };
    crate::output::write(&mut imported, config_path)?;
    Ok(imported.report)
}

/// Unpacks a zip into `dir`, refusing paths outside it and archives that unpack too large.
fn unzip(data: &[u8], dir: &Path) -> Result<(), String> {
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(data))
        .map_err(|e| format!("not a zip file: {e}"))?;
    let mut total = 0u64;
    for i in 0..zip.len() {
        let mut f = zip.by_index(i).map_err(|e| e.to_string())?;
        let Some(rel) = f.enclosed_name() else {
            return Err("the archive has a path outside its folder".into());
        };
        let out = dir.join(rel);
        if f.is_dir() {
            std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
            continue;
        }
        if let Some(parent) = out.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut buf = Vec::new();
        (&mut f)
            .take(MAX_UNPACKED.saturating_sub(total) + 1)
            .read_to_end(&mut buf)
            .map_err(|e| e.to_string())?;
        total += buf.len() as u64;
        if total > MAX_UNPACKED {
            return Err("the archive unpacks to more than 512 MiB".into());
        }
        std::fs::write(&out, buf).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn fixture(rel: &str) -> Vec<u8> {
        std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../tests/fixtures")
                .join(rel),
        )
        .unwrap()
    }

    #[test]
    fn each_kind_imports_from_its_upload() {
        for (kind, file) in [
            (Kind::Technitium, "technitium/backup.zip"),
            (Kind::PiHole, "pihole/v6/teleporter.zip"),
            (Kind::PiHole, "pihole/v5/teleporter.tar.gz"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let config = dir.path().join("etc/netronym.toml");
            let data = dir.path().join("data");
            let report = import(kind, &fixture(file), &config, &data).unwrap();
            assert!(report.count(crate::report::Level::Mapped) > 0, "{file}");
            assert!(
                config.exists() && dir.path().join("etc/import-report.txt").exists(),
                "{file}"
            );
            netronym_server::Config::from_file(&config).unwrap();
        }
    }

    #[test]
    fn adguard_yaml_or_zip_of_its_folder() {
        let yaml = b"schema_version: 29\nhttp:\n  address: 0.0.0.0:3000\ndns:\n  bind_hosts: [0.0.0.0]\n  port: 53\n  upstream_dns: [1.1.1.1]\nfiltering:\n  protection_enabled: true\n";
        let dir = tempfile::tempdir().unwrap();
        let report = import(
            Kind::AdGuard,
            yaml,
            &dir.path().join("a/netronym.toml"),
            &dir.path().join("a/data"),
        )
        .unwrap();
        assert!(
            report.has(crate::report::Level::Mapped, "1.1.1.1")
                || report.count(crate::report::Level::Mapped) > 0
        );

        let mut zipped = Vec::new();
        {
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut zipped));
            w.start_file("AdGuardHome.yaml", zip::write::SimpleFileOptions::default())
                .unwrap();
            std::io::Write::write_all(&mut w, yaml).unwrap();
            w.finish().unwrap();
        }
        import(
            Kind::AdGuard,
            &zipped,
            &dir.path().join("b/netronym.toml"),
            &dir.path().join("b/data"),
        )
        .unwrap();
    }

    #[test]
    fn wrong_files_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let c = dir.path().join("netronym.toml");
        assert!(import(Kind::Technitium, b"hello", &c, dir.path()).is_err());
        assert!(import(Kind::PiHole, b"hello", &c, dir.path()).is_err());
        assert!(import(Kind::AdGuard, &[0xff, 0xfe, 0x00], &c, dir.path()).is_err());
        assert!(!c.exists());
        assert_eq!(Kind::parse("Pi-hole"), Some(Kind::PiHole));
        assert_eq!(Kind::parse("bind"), None);
    }
}
