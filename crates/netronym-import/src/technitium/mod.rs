//! Import from a Technitium DNS Server config folder or backup zip (read offline; Technitium
//! need not run): readers for its binary files; the result is a checked `netronym.toml` and a
//! report.
//!
//! Derived from Technitium DNS Server `DnsServerCore/*` (the config readers named in each module)
//! (GPL-3.0), translated to Rust and modified.

pub mod apps;
pub mod auth;
pub mod binary;
pub mod dhcp;
pub mod dns_config;
pub mod lists;
pub mod settings;
pub mod webservice;
pub mod zones;

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use toml::{Table, Value};

pub use crate::output::{Imported, write};
use crate::report::Report;

#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    #[error("{0}")]
    Io(String),
    #[error("{0}")]
    Invalid(String),
}

/// Where Technitium's files come from.
pub enum Source {
    /// Its config folder (`/etc/dns` in the container).
    Dir(PathBuf),
    /// A backup zip from Settings → Backup.
    Zip(BTreeMap<String, Vec<u8>>),
}

impl Source {
    /// A folder or a `.zip` file.
    pub fn open(path: &Path) -> Result<Source, ImportError> {
        let io = |e: std::io::Error| ImportError::Io(format!("{}: {e}", path.display()));
        if path.is_dir() {
            return Ok(Source::Dir(path.to_path_buf()));
        }
        let file = std::fs::File::open(path).map_err(io)?;
        let mut zip = zip::ZipArchive::new(file).map_err(|e| {
            ImportError::Invalid(format!("{}: not a zip file: {e}", path.display()))
        })?;
        let mut files = BTreeMap::new();
        for i in 0..zip.len() {
            let mut f = zip
                .by_index(i)
                .map_err(|e| ImportError::Invalid(format!("{}: {e}", path.display())))?;
            if f.is_dir() {
                continue;
            }
            let name = f
                .name()
                .map_err(|e| ImportError::Invalid(format!("{}: {e}", path.display())))?
                .replace('\\', "/");
            let mut data = Vec::new();
            f.read_to_end(&mut data).map_err(io)?;
            files.insert(name, data);
        }
        Ok(Source::Zip(files))
    }

    pub fn read(&self, name: &str) -> Option<Vec<u8>> {
        match self {
            Source::Dir(d) => std::fs::read(d.join(name)).ok(),
            Source::Zip(m) => m.get(name).cloned(),
        }
    }

    /// Every file, as relative paths with `/`.
    pub fn names(&self) -> Vec<String> {
        match self {
            Source::Zip(m) => m.keys().cloned().collect(),
            Source::Dir(d) => {
                let mut out = Vec::new();
                let mut stack = vec![d.clone()];
                while let Some(dir) = stack.pop() {
                    let Ok(rd) = std::fs::read_dir(&dir) else {
                        continue;
                    };
                    for e in rd.flatten() {
                        let p = e.path();
                        if p.is_dir() {
                            stack.push(p);
                        } else if let Ok(rel) = p.strip_prefix(d) {
                            out.push(rel.to_string_lossy().replace('\\', "/"));
                        }
                    }
                }
                out.sort();
                out
            }
        }
    }
}

/// Files a later import step handles, by prefix.
const NOT_YET: &[(&str, &str)] = &[
    (
        "cluster.config",
        "cluster membership is not imported: create or join the cluster again",
    ),
    ("blocklists/", "downloaded block lists are fetched again"),
    ("stats/", "statistics are not imported"),
    ("logs/", "log files are not imported"),
];

/// Reads `src` and builds `netronym.toml` for `config_path` (relative paths resolve against
/// it; the result is checked as netronymd would).
pub fn import(
    src: &Source,
    config_path: &Path,
    data_dir: Option<&Path>,
) -> Result<Imported, ImportError> {
    let mut report = Report::default();
    let mut t = Table::new();
    if let Some(d) = data_dir {
        settings::set(&mut t, "data_dir", d.to_string_lossy().into_owned());
    }
    let dns = src.read("dns.config").ok_or_else(|| {
        ImportError::Invalid(
            "no dns.config: give a Technitium config folder or a backup zip made with the DNS settings".into(),
        )
    })?;
    let dns = dns_config::parse(&dns).map_err(|e| ImportError::Invalid(e.to_string()))?;
    settings::map_dns(&dns, &mut t, &mut report);
    // Technitium does not answer from the system's hosts file.
    settings::set(&mut t, "filtering.hosts_files", Value::Array(Vec::new()));
    match src.read("webservice.config").map(|d| webservice::parse(&d)) {
        Some(Ok(w)) => settings::map_web(&w, &mut t, &mut report),
        Some(Err(e)) => report.skipped("webservice.config", e.to_string()),
        None => {}
    }
    let zones = |name: &str, magic: &str, report: &mut Report| match src
        .read(name)
        .map(|d| lists::parse_zones(name, magic, &d))
    {
        Some(Ok(z)) => z,
        Some(Err(e)) => {
            report.skipped(name, e.to_string());
            Vec::new()
        }
        None => Vec::new(),
    };
    let allowed = zones("allowed.config", "AZ", &mut report);
    let blocked = zones("blocked.config", "BZ", &mut report);
    settings::map_allowed_blocked(&allowed, &blocked, &mut t, &mut report);
    match src
        .read("blocklist.config")
        .map(|d| lists::parse_block_lists(&d))
    {
        Some(Ok(b)) => settings::map_block_lists(&b, &mut t, &mut report),
        Some(Err(e)) => report.skipped("blocklist.config", e.to_string()),
        None => {}
    }
    let names = src.names();
    let mut imported_zones = Vec::new();
    for n in names
        .iter()
        .filter(|n| n.starts_with("zones/") && n.ends_with(".zone"))
    {
        let Some(data) = src.read(n) else { continue };
        match zones::parse(n, &data)
            .map_err(|e| e.to_string())
            .and_then(|z| zones::convert(&z))
        {
            Ok(z) => imported_zones.push(z),
            Err(e) => report.skipped(n, e),
        }
    }
    for z in &imported_zones {
        let unknown = z
            .records
            .iter()
            .filter(|(rr, _)| match &rr.rdata {
                netronym_proto::Rdata::App(a) => {
                    netronym_server::recordtypes::kind_of(&a.app_name, &a.class_path).is_none()
                }
                _ => false,
            })
            .count();
        if unknown > 0 {
            report.approximated(
                &format!("zones/{}zone", z.name),
                format!(
                    "{unknown} APP records of a record type Netronym does not have (Split Horizon, Auto PTR, or other); kept, they answer SERVFAIL"
                ),
            );
        }
    }
    if !imported_zones.is_empty() {
        let signed = imported_zones.iter().filter(|z| !z.keys.is_empty()).count();
        report.mapped(
            "zones",
            format!(
                "{} zones with their options, records, record comments and history{}",
                imported_zones.len(),
                if signed > 0 {
                    format!("; {signed} signed zones with their DNSSEC private keys")
                } else {
                    String::new()
                }
            ),
        );
    }
    let auth = match src.read("auth.config").map(|d| auth::parse(&d)) {
        Some(Ok(a)) => Some(auth::convert(&a, &mut t, &mut report)),
        Some(Err(e)) => {
            report.skipped("auth.config", e.to_string());
            None
        }
        None => None,
    };
    // Apps: folders under apps/ with their configuration and data files (not the app's own
    // binaries, documentation or package).
    let mut folders: BTreeMap<String, apps::AppFolder> = BTreeMap::new();
    for n in names.iter().filter(|n| n.starts_with("apps/")) {
        let mut parts = n.splitn(3, '/');
        let (Some(_), Some(app), Some(file)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if file.contains('/') {
            continue;
        }
        let f = folders
            .entry(app.to_string())
            .or_insert_with(|| apps::AppFolder {
                name: app.to_string(),
                config: None,
                files: Vec::new(),
            });
        if file == "dnsApp.config" {
            f.config = src
                .read(n)
                .map(|d| String::from_utf8_lossy(&d).into_owned());
            continue;
        }
        let ext = file
            .rsplit('.')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let data_file = !matches!(
            ext.as_str(),
            "dll" | "pdb" | "json" | "zip" | "md" | "config" | "exists"
        ) && file
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        if data_file && let Some(d) = src.read(n) {
            f.files.push((file.to_string(), d));
        }
    }
    let folders: Vec<apps::AppFolder> = folders.into_values().collect();
    let kept = apps::map(&folders, &mut t, &mut report);
    let mut scopes: Vec<&String> = names
        .iter()
        .filter(|n| n.starts_with("scopes/") && n.ends_with(".scope"))
        .collect();
    scopes.sort();
    for n in scopes {
        let Some(data) = src.read(n) else { continue };
        match dhcp::parse_scope(n, &data) {
            Ok(sc) => dhcp::map_scope(&sc, &mut t, &mut report),
            Err(e) => report.skipped(n, e.to_string()),
        }
    }
    apps::lease_notification_scopes(&folders, &mut t, &mut report);
    if let Some(d) = src.read("log.config")
        && let Err(e) = dhcp::map_log(&d, &mut t, &mut report)
    {
        report.skipped("log.config", e.to_string());
    }
    for (prefix, why) in NOT_YET {
        let n = names.iter().filter(|n| n.starts_with(prefix)).count();
        if n > 0 {
            report.skipped(prefix.trim_end_matches('/'), format!("{why} ({n} files)"));
        }
    }
    let config = crate::output::render(&t, "Technitium DNS Server", "import-technitium")
        .map_err(ImportError::Invalid)?;
    crate::output::check(&config, config_path).map_err(ImportError::Invalid)?;
    Ok(Imported {
        config,
        report,
        zones: imported_zones,
        auth,
        files: kept,
    })
}

/// `netronymd import-technitium` usage.
pub const USAGE: &str = "netronymd [-c FILE] import-technitium SOURCE [--data-dir DIR] [--force]
    Imports a Technitium DNS Server config folder or backup zip (SOURCE): settings into FILE
    (default /etc/netronym/netronym.toml), zones, users and API tokens into the data folder
    (DIR, default /var/lib/netronym), and writes import-report.txt beside FILE. Existing files
    are kept unless --force is given.";

/// Runs `import-technitium` with its arguments; writes to `config_path`.
pub fn run(
    args: &[String],
    config_path: &Path,
    out: &mut dyn std::io::Write,
) -> Result<(), String> {
    crate::output::run_command(args, config_path, out, USAGE, |source, data_dir| {
        let src = Source::open(source).map_err(|e| e.to_string())?;
        import(&src, config_path, data_dir).map_err(|e| e.to_string())
    })
}

#[cfg(test)]
mod tests;
