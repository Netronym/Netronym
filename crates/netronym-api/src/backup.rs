//! Backup and restore.
//!
//! A backup is a `.tar.gz` with `manifest.json`, `netronym.toml`, the zone store (`zones/`),
//! the users and sessions (`auth.json`), the GeoIP databases and DNSBL files (`geoip/`,
//! `dnsbl/`) and, if asked, the downloaded filter lists (`filters/`), the query log
//! and statistics (`querylog.db`, a consistent copy; the statistics alone when only they are
//! asked for), the unusual activity findings and what the detectors learned (`anomalies.json`,
//! with the query log: it names domains per device), the change history (`audit.db`, a consistent
//! copy, with the History section) and the DHCP leases (`dhcp/leases.json`). Zone files named by `[[zone]]` are not
//! included: they live wherever the configuration points.
//!
//! A backup, a restore and an import can each take only some sections ([`Part`]): a
//! section is a group of `netronym.toml` keys and/or data files. Restoring sections replaces
//! only their keys in this server's `netronym.toml` and leaves the rest as it is. The result is
//! checked (only those paths, the configuration must load) and staged in
//! `<data_dir>/restore-pending/`. [`apply_pending`] moves it into place when netronymd starts,
//! before anything is opened, keeping the replaced files as `*.before-restore`; restoring
//! under a running server would let its in-memory state overwrite the restored files. The
//! configuration always keeps this server's `data_dir`, so a backup moves between machines.
//!
//! The change history is the exception to replacing: restoring it adds the backup's entries to
//! this server's (entries it already has are kept once), so a restore can never roll the
//! history back; the restore itself is then recorded.

use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

const MANIFEST: &str = "manifest.json";
const CONFIG: &str = "netronym.toml";
const PENDING: &str = "restore-pending";
const FORMAT: u32 = 1;
/// The largest archive accepted, and the most it may unpack to.
pub const MAX_RESTORE_BYTES: u64 = 512 << 20;

#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    format: u32,
    netronym_version: String,
    created: String,
    /// The sections the backup holds.
    parts: Vec<Part>,
}

fn io(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// What a backup holds.
#[derive(Debug, Clone, Default)]
pub struct BackupOptions {
    /// The sections (`None`: all).
    pub parts: Option<Vec<Part>>,
    /// With [`Part::Filtering`]: the downloaded filter list copies (fetched again otherwise).
    pub filter_lists: bool,
    /// With [`Part::History`]: the query log and the statistics.
    pub query_log: bool,
    /// With [`Part::History`]: the statistics without the query log (ignored with `query_log`).
    pub statistics: bool,
    /// With [`Part::Dhcp`]: the leases.
    pub dhcp_leases: bool,
}

/// A section of a backup, restore or import.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Part {
    /// Every `netronym.toml` key the other sections leave: listeners, DNSSEC, cookies, TLS,
    /// rate limits, the update check, ...
    Server,
    /// `[recursion]`, `[forwarding]`, `[cache]`, `[ecs]` and `[proxy]`.
    Resolving,
    /// `[filtering]` (lists, rules, rewrites, blocked services, clients, groups), `[access]`,
    /// `[block_page]` and `[runtime_clients]`; the downloaded list copies if included.
    Filtering,
    /// `[[zone]]`, `[authoritative]`, `[[default_records]]`, `[[tsig_key]]`, the record type
    /// settings (`[health_checks]`, `[geoip]`, `[dnsbl]`, `[zone_aliases]`), the zone store and
    /// the GeoIP and DNSBL files.
    Zones,
    /// `[dhcp]`, and the leases if included.
    Dhcp,
    /// `[http]`: the web service, single sign-on and LDAP.
    Web,
    /// `[log]`, `[log_export]`, `[dnstap]`, `[otlp]`, `[query_log]`, `[statistics]` and
    /// `[anomalies]`.
    Logging,
    /// Users, roles, sessions and API tokens.
    Users,
    /// The query log and statistics database, the unusual activity state and the change
    /// history.
    History,
}

impl Part {
    pub const ALL: [Part; 9] = [
        Part::Server,
        Part::Resolving,
        Part::Filtering,
        Part::Zones,
        Part::Dhcp,
        Part::Web,
        Part::Logging,
        Part::Users,
        Part::History,
    ];

    /// The sections made of `netronym.toml` keys.
    pub const CONFIG: [Part; 7] = [
        Part::Server,
        Part::Resolving,
        Part::Filtering,
        Part::Zones,
        Part::Dhcp,
        Part::Web,
        Part::Logging,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Part::Server => "server",
            Part::Resolving => "resolving",
            Part::Filtering => "filtering",
            Part::Zones => "zones",
            Part::Dhcp => "dhcp",
            Part::Web => "web",
            Part::Logging => "logging",
            Part::Users => "users",
            Part::History => "history",
        }
    }

    /// A comma-separated list of sections.
    pub fn parse_list(s: &str) -> Result<Vec<Part>, String> {
        let mut out = Vec::new();
        for name in s.split(',').map(str::trim).filter(|n| !n.is_empty()) {
            let p = Part::ALL
                .into_iter()
                .find(|p| p.name() == name)
                .ok_or_else(|| {
                    format!(
                        "unknown section {name:?} (one of {})",
                        Part::ALL.map(Part::name).join(", ")
                    )
                })?;
            if !out.contains(&p) {
                out.push(p);
            }
        }
        out.sort();
        Ok(out)
    }

    /// The section a top-level `netronym.toml` key belongs to (`None`: `data_dir`, which
    /// always stays this server's).
    fn of_key(key: &str) -> Option<Part> {
        Some(match key {
            "data_dir" => return None,
            "recursion" | "forwarding" | "cache" | "ecs" | "proxy" => Part::Resolving,
            "filtering" | "access" | "block_page" | "runtime_clients" => Part::Filtering,
            "zone" | "authoritative" | "default_records" | "tsig_key" | "health_checks"
            | "geoip" | "dnsbl" | "zone_aliases" => Part::Zones,
            "dhcp" => Part::Dhcp,
            "http" => Part::Web,
            "log" | "log_export" | "dnstap" | "otlp" | "query_log" | "statistics" | "anomalies"
            | "audit" => Part::Logging,
            _ => Part::Server,
        })
    }

    /// The section a data file belongs to (`None`: the manifest or the configuration).
    fn of(path: &Path) -> Option<Part> {
        let first = path.components().next()?.as_os_str().to_str()?;
        Some(match first {
            "zones" | "geoip" | "dnsbl" => Part::Zones,
            "auth.json" => Part::Users,
            "filters" => Part::Filtering,
            QUERY_LOG | ANOMALIES | AUDIT => Part::History,
            "dhcp" => Part::Dhcp,
            _ => return None,
        })
    }
}

fn parse_doc(text: &str, what: &str) -> Result<toml_edit::DocumentMut, String> {
    text.parse().map_err(|e| format!("{what}: {e}"))
}

/// The configuration sections `text` sets keys of.
pub fn config_parts(text: &str) -> Result<Vec<Part>, String> {
    let doc = parse_doc(text, "netronym.toml")?;
    let mut out: Vec<Part> = doc.iter().filter_map(|(k, _)| Part::of_key(k)).collect();
    out.sort();
    out.dedup();
    Ok(out)
}

/// `text` with only the keys of `parts` (and `data_dir`).
fn config_subset(text: &str, parts: &[Part]) -> Result<String, String> {
    let mut doc = parse_doc(text, "netronym.toml")?;
    let drop: Vec<String> = doc
        .iter()
        .filter(|(k, _)| Part::of_key(k).is_some_and(|p| !parts.contains(&p)))
        .map(|(k, _)| k.to_string())
        .collect();
    for k in drop {
        doc.remove(&k);
    }
    Ok(doc.to_string())
}

/// `current` with the keys of `parts` taken from `source`: those keys are replaced, removed
/// when `source` lacks them, and every other key (and `data_dir`) stays as it is.
pub fn merge_config(current: &str, source: &str, parts: &[Part]) -> Result<String, String> {
    let mut doc = parse_doc(current, "this server's configuration")?;
    let from = parse_doc(source, "the configuration to restore")?;
    let mine = |k: &str| Part::of_key(k).is_some_and(|p| parts.contains(&p));
    let drop: Vec<String> = doc
        .iter()
        .filter(|(k, _)| mine(k))
        .map(|(k, _)| k.to_string())
        .collect();
    for k in drop {
        doc.remove(&k);
    }
    for (k, item) in from.iter() {
        if mine(k) {
            doc.insert(k, item.clone());
        }
    }
    Ok(doc.to_string())
}

/// The sections a configuration and data folder have content for (what an import offers).
pub fn content_parts(config_path: &Path, data_dir: &Path) -> Result<Vec<Part>, String> {
    let text = std::fs::read_to_string(config_path)
        .map_err(|e| format!("{}: {e}", config_path.display()))?;
    let mut out = config_parts(&text)?;
    let nonempty = |p: &Path| std::fs::read_dir(p).is_ok_and(|mut d| d.next().is_some());
    for (part, present) in [
        (
            Part::Zones,
            ["zones", "geoip", "dnsbl"]
                .iter()
                .any(|d| nonempty(&data_dir.join(d))),
        ),
        (Part::Users, data_dir.join("auth.json").exists()),
        (Part::Dhcp, data_dir.join("dhcp/leases.json").exists()),
    ] {
        if present && !out.contains(&part) {
            out.push(part);
        }
    }
    out.sort();
    Ok(out)
}

const QUERY_LOG: &str = "querylog.db";
const ANOMALIES: &str = netronym_server::anomalies::STATE_FILE;
const AUDIT: &str = netronym_server::audit::FILE;

/// Writes a backup of `config_path` and `data_dir` as `.tar.gz`.
pub fn create(config_path: &Path, data_dir: &Path, opts: BackupOptions) -> Result<Vec<u8>, String> {
    let parts: Vec<Part> = opts.parts.clone().unwrap_or_else(|| Part::ALL.to_vec());
    let want = |p: Part| parts.contains(&p);
    let config_text = std::fs::read_to_string(config_path)
        .map_err(|e| format!("{}: {e}", config_path.display()))?;
    let config_text = config_subset(&config_text, &parts)?;
    let mut held: Vec<Part> = Part::CONFIG.into_iter().filter(|p| want(*p)).collect();
    let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut tar = tar::Builder::new(gz);
    tar.mode(tar::HeaderMode::Deterministic);
    let add = |tar: &mut tar::Builder<_>, name: &str, data: &[u8]| -> Result<(), String> {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o600);
        h.set_mtime(jiff::Timestamp::now().as_second().max(0) as u64);
        h.set_cksum();
        tar.append_data(&mut h, name, data).map_err(io)
    };
    add(&mut tar, CONFIG, config_text.as_bytes())?;
    let auth = data_dir.join("auth.json");
    if want(Part::Users) && auth.exists() {
        add(&mut tar, "auth.json", &std::fs::read(&auth).map_err(io)?)?;
        held.push(Part::Users);
    }
    if want(Part::Dhcp) && opts.dhcp_leases {
        let leases = data_dir.join("dhcp/leases.json");
        if leases.exists() {
            add(
                &mut tar,
                "dhcp/leases.json",
                &std::fs::read(&leases).map_err(io)?,
            )?;
        }
    }
    if want(Part::History) && (opts.query_log || opts.statistics) {
        let mut rnd = [0u8; 8];
        crate::random(&mut rnd);
        let copy = data_dir.join(format!(
            ".backup-{}.db.tmp",
            data_encoding::HEXLOWER.encode(&rnd)
        ));
        let taken = netronym_stats::snapshot(data_dir, &copy, opts.query_log);
        let read = match taken {
            Ok(true) => std::fs::read(&copy).map(Some).map_err(io),
            Ok(false) => Ok(None),
            Err(e) => Err(e),
        };
        let _ = std::fs::remove_file(&copy);
        if let Some(db) = read? {
            add(&mut tar, QUERY_LOG, &db)?;
            held.push(Part::History);
        }
    }
    // The change history comes with the History section whatever else was asked for.
    if want(Part::History) {
        let mut rnd = [0u8; 8];
        crate::random(&mut rnd);
        let copy = data_dir.join(format!(
            ".backup-audit-{}.db.tmp",
            data_encoding::HEXLOWER.encode(&rnd)
        ));
        let taken = netronym_server::audit::backup_copy_file(data_dir, &copy);
        let read = match taken {
            Ok(true) => std::fs::read(&copy).map(Some).map_err(io),
            Ok(false) => Ok(None),
            Err(e) => Err(e),
        };
        let _ = std::fs::remove_file(&copy);
        if let Some(db) = read? {
            add(&mut tar, AUDIT, &db)?;
            held.push(Part::History);
        }
    }
    // Findings and baselines name domains per device, like the query log.
    let anomalies = data_dir.join(ANOMALIES);
    if want(Part::History) && opts.query_log && anomalies.exists() {
        add(&mut tar, ANOMALIES, &std::fs::read(&anomalies).map_err(io)?)?;
        held.push(Part::History);
    }
    let mut dirs = Vec::new();
    if want(Part::Zones) {
        dirs.extend(["zones", "geoip", "dnsbl"]);
    }
    if want(Part::Filtering) && opts.filter_lists {
        dirs.push("filters");
    }
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(data_dir.join(dir)) else {
            continue;
        };
        let mut files: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        files.sort();
        for f in files {
            let Some(name) = f.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.contains(".tmp") || name.starts_with('.') {
                continue;
            }
            add(
                &mut tar,
                &format!("{dir}/{name}"),
                &std::fs::read(&f).map_err(io)?,
            )?;
        }
    }
    held.sort();
    held.dedup();
    let manifest = Manifest {
        format: FORMAT,
        netronym_version: env!("CARGO_PKG_VERSION").into(),
        created: jiff::Timestamp::now().to_string(),
        parts: held,
    };
    add(
        &mut tar,
        MANIFEST,
        &serde_json::to_vec_pretty(&manifest).map_err(io)?,
    )?;
    let gz = tar.into_inner().map_err(io)?;
    gz.finish().map_err(io)
}

/// Whether an archive path is one a backup contains.
fn allowed(path: &Path) -> bool {
    let parts: Vec<&str> = path
        .components()
        .map(|c| match c {
            Component::Normal(s) => s.to_str().unwrap_or("/"),
            _ => "/",
        })
        .collect();
    match parts.as_slice() {
        [MANIFEST]
        | [CONFIG]
        | ["auth.json"]
        | [QUERY_LOG]
        | [AUDIT]
        | [ANOMALIES]
        | ["dhcp", "leases.json"] => true,
        ["zones" | "filters" | "geoip" | "dnsbl", f] => {
            !f.contains('/') && !f.starts_with('.') && !f.is_empty()
        }
        _ => false,
    }
}

const OLD_APPS_NOTE: &str = "The backup holds settings of the old apps (Netronym 0.2.4 and earlier); they were skipped. Record types now take their settings from the configuration.";

/// What a staged restore contains.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Staged {
    /// When the backup was made.
    pub created: String,
    /// The Netronym version that made it.
    pub netronym_version: String,
    pub zones: usize,
    pub users: bool,
    pub filter_lists: usize,
    /// GeoIP databases and DNSBL files.
    pub data_files: usize,
    pub query_log: bool,
    pub dhcp_leases: bool,
    /// The sections the backup holds.
    pub available: Vec<Part>,
    /// The sections that will be restored.
    pub parts: Vec<Part>,
    /// What was left out of the restore.
    pub notes: Vec<String>,
}

/// A backup archive, read and checked.
struct Archive {
    manifest: Manifest,
    manifest_bytes: Vec<u8>,
    config: String,
    files: Vec<(PathBuf, Vec<u8>)>,
    /// The backup holds the old apps' settings, which are skipped.
    old_apps: bool,
}

impl Archive {
    fn read(archive: &[u8]) -> Result<Archive, String> {
        let mut files: Vec<(PathBuf, Vec<u8>)> = Vec::new();
        let mut total = 0u64;
        let mut old_apps = false;
        let gz = flate2::read::GzDecoder::new(archive);
        let mut tar = tar::Archive::new(gz);
        for entry in tar
            .entries()
            .map_err(|e| format!("not a backup archive: {e}"))?
        {
            let mut entry = entry.map_err(|e| format!("damaged archive: {e}"))?;
            let path = entry.path().map_err(io)?.into_owned();
            match entry.header().entry_type() {
                tar::EntryType::Directory => continue,
                tar::EntryType::Regular => {}
                t => return Err(format!("unexpected {t:?} entry {}", path.display())),
            }
            // Backups of 0.2.4 and earlier hold the old apps' files; they are not restored.
            if path.components().next() == Some(Component::Normal("apps".as_ref())) {
                old_apps = true;
                continue;
            }
            if !allowed(&path) {
                return Err(format!("unexpected file in the backup: {}", path.display()));
            }
            let mut data = Vec::new();
            entry
                .by_ref()
                .take(MAX_RESTORE_BYTES - total + 1)
                .read_to_end(&mut data)
                .map_err(io)?;
            total += data.len() as u64;
            if total > MAX_RESTORE_BYTES {
                return Err("the backup unpacks to more than 512 MiB".into());
            }
            files.push((path, data));
        }
        let take = |files: &mut Vec<(PathBuf, Vec<u8>)>, name: &str| {
            files
                .iter()
                .position(|(p, _)| p == Path::new(name))
                .map(|i| files.remove(i).1)
        };
        let manifest_bytes =
            take(&mut files, MANIFEST).ok_or("not a Netronym backup (no manifest.json)")?;
        let mut raw: serde_json::Value =
            serde_json::from_slice(&manifest_bytes).map_err(|e| format!("manifest.json: {e}"))?;
        // Older manifests list an `apps` section, which is not a section any more.
        if let Some(list) = raw.get_mut("parts").and_then(|p| p.as_array_mut()) {
            let before = list.len();
            list.retain(|p| p.as_str() != Some("apps"));
            old_apps |= list.len() != before;
        }
        let manifest: Manifest =
            serde_json::from_value(raw).map_err(|e| format!("manifest.json: {e}"))?;
        if manifest.format > FORMAT {
            return Err(format!(
                "the backup was made by a newer Netronym ({})",
                manifest.netronym_version
            ));
        }
        let config =
            String::from_utf8(take(&mut files, CONFIG).ok_or("the backup has no netronym.toml")?)
                .map_err(|_| "netronym.toml is not UTF-8".to_string())?;
        if let Some((_, auth)) = files.iter().find(|(p, _)| p == Path::new("auth.json")) {
            serde_json::from_slice::<serde_json::Value>(auth)
                .map_err(|e| format!("auth.json: {e}"))?;
        }
        if let Some((_, db)) = files.iter().find(|(p, _)| p == Path::new(QUERY_LOG))
            && !db.starts_with(b"SQLite format 3\0")
        {
            return Err("querylog.db in the backup is not an SQLite database".into());
        }
        if let Some((_, db)) = files.iter().find(|(p, _)| p == Path::new(AUDIT))
            && !db.starts_with(b"SQLite format 3\0")
        {
            return Err("audit.db in the backup is not an SQLite database".into());
        }
        Ok(Archive {
            manifest,
            manifest_bytes,
            config,
            files,
            old_apps,
        })
    }

    /// The sections it holds, as its manifest says.
    fn available(&self) -> Vec<Part> {
        let mut out = self.manifest.parts.clone();
        out.sort();
        out.dedup();
        out
    }
}

/// The sections a backup archive holds.
pub fn sections(archive: &[u8]) -> Result<Vec<Part>, String> {
    Ok(Archive::read(archive)?.available())
}

/// Checks `archive` and stages the sections `parts` (or all it holds) in
/// `<data_dir>/restore-pending/`: their configuration keys merged into this server's
/// configuration (which must then load), and their data files. With `keep_listeners`, this
/// server's listen addresses and ports stay as they are.
pub fn stage(
    archive: &[u8],
    config_path: &Path,
    data_dir: &Path,
    parts: Option<&[Part]>,
    keep_listeners: bool,
) -> Result<Staged, String> {
    let read = Archive::read(archive)?;
    let available = read.available();
    let Archive {
        manifest,
        manifest_bytes,
        config,
        mut files,
        old_apps,
    } = read;
    let wanted: Vec<Part> = available
        .iter()
        .copied()
        .filter(|p| parts.is_none_or(|list| list.contains(p)))
        .collect();
    if wanted.is_empty() {
        return Err(format!(
            "nothing to restore: the backup holds none of the sections asked for (it holds {})",
            available
                .iter()
                .map(|p| p.name())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let current = std::fs::read_to_string(config_path).map_err(io)?;
    let config_parts: Vec<Part> = wanted
        .iter()
        .copied()
        .filter(|p| Part::CONFIG.contains(p))
        .collect();
    let mut merged = merge_config(&current, &config, &config_parts)?;
    if keep_listeners {
        merged = self::keep_listeners(&merged, &current)?;
    }
    let config_changed = merged != current;
    if config_changed {
        netronym_server::Config::from_toml(&merged, config_path)
            .map_err(|e| format!("the backed-up configuration does not load here: {e}"))?;
    }
    files.retain(|(p, _)| Part::of(p).is_some_and(|part| wanted.contains(&part)));

    let pending = data_dir.join(PENDING);
    if pending.exists() {
        std::fs::remove_dir_all(&pending).map_err(io)?;
    }
    let write = |rel: &Path, data: &[u8]| -> Result<(), String> {
        let p = pending.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).map_err(io)?;
        }
        let mut f = std::fs::File::create(&p).map_err(io)?;
        f.write_all(data).map_err(io)
    };
    for (p, d) in &files {
        write(p, d)?;
    }
    if config_changed {
        write(Path::new(CONFIG), merged.as_bytes())?;
    }
    let count = |dir: &str| files.iter().filter(|(p, _)| p.starts_with(dir)).count();
    // The manifest goes last: its presence marks a complete stage.
    write(Path::new(MANIFEST), &manifest_bytes)?;
    Ok(Staged {
        created: manifest.created,
        netronym_version: manifest.netronym_version,
        zones: count("zones"),
        users: files.iter().any(|(p, _)| p == Path::new("auth.json")),
        filter_lists: count("filters"),
        data_files: count("geoip") + count("dnsbl"),
        query_log: files.iter().any(|(p, _)| p == Path::new(QUERY_LOG)),
        dhcp_leases: files.iter().any(|(p, _)| p.starts_with("dhcp")),
        available,
        parts: wanted,
        notes: if old_apps {
            vec![OLD_APPS_NOTE.into()]
        } else {
            Vec::new()
        },
    })
}

/// Where a server listens: kept from this server's configuration by an import, so the web UI
/// stays where it is (a container publishes fixed ports).
pub const LISTENER_KEYS: &[&[&str]] = &[
    &["listen"],
    &["dot_listen"],
    &["doh_listen"],
    &["doh_plain_listen"],
    &["doq_listen"],
    &["doh3_listen"],
    &["proxy_listen"],
    &["http", "listen"],
    &["http", "https_listen"],
    &["http", "base_path"],
];

/// `imported` with the [`LISTENER_KEYS`] of `current` (as written there, or removed when
/// `current` does not set them, so the defaults apply).
pub fn keep_listeners(imported: &str, current: &str) -> Result<String, String> {
    let mut doc: toml_edit::DocumentMut = imported
        .parse()
        .map_err(|e| format!("the imported configuration: {e}"))?;
    let here: toml_edit::DocumentMut = current
        .parse()
        .map_err(|e| format!("this server's configuration: {e}"))?;
    for path in LISTENER_KEYS {
        let found = path
            .iter()
            .try_fold(here.as_item(), |item, k| item.get(k))
            .cloned();
        set_path(doc.as_table_mut(), path, found);
    }
    Ok(doc.to_string())
}

/// Sets (or, with `None`, removes) the key at `path`, creating tables only to set.
fn set_path(table: &mut toml_edit::Table, path: &[&str], value: Option<toml_edit::Item>) {
    match path {
        [] => {}
        [last] => match value {
            Some(item) => {
                table.insert(last, item);
            }
            None => {
                table.remove(last);
            }
        },
        [first, rest @ ..] => {
            if !table.contains_key(first) {
                if value.is_none() {
                    return;
                }
                table.insert(first, toml_edit::table());
            }
            if let Some(t) = table.get_mut(first).and_then(toml_edit::Item::as_table_mut) {
                set_path(t, rest, value);
            }
        }
    }
}

/// Applies a staged restore, if there is one; returns whether one was applied. Called at
/// startup before the configuration is read.
pub fn apply_pending(config_path: &Path, data_dir: &Path) -> Result<bool, String> {
    let pending = data_dir.join(PENDING);
    if !pending.join(MANIFEST).exists() {
        return Ok(false);
    }
    let aside = |p: &Path| -> Result<(), String> {
        if p.exists() {
            let mut name = p.as_os_str().to_owned();
            name.push(".before-restore");
            let old = PathBuf::from(name);
            if old.is_dir() {
                std::fs::remove_dir_all(&old).map_err(io)?;
            } else if old.exists() {
                std::fs::remove_file(&old).map_err(io)?;
            }
            std::fs::rename(p, &old).map_err(|e| format!("{}: {e}", p.display()))?;
        }
        Ok(())
    };
    if pending.join(CONFIG).exists() {
        aside(config_path)?;
        std::fs::copy(pending.join(CONFIG), config_path).map_err(io)?;
    }
    for name in [
        "zones",
        "filters",
        "geoip",
        "dnsbl",
        "auth.json",
        QUERY_LOG,
        ANOMALIES,
        "dhcp/leases.json",
    ] {
        let staged = pending.join(name);
        if staged.exists() {
            let target = data_dir.join(name);
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent).map_err(io)?;
            }
            if name == QUERY_LOG
                && let Err(e) = netronym_stats::carry_id_floor(&target, &staged)
            {
                tracing::warn!(error = %e, "the query log ids of the restore may repeat earlier ones");
            }
            aside(&target)?;
            if name == QUERY_LOG {
                // The replaced database's journal must not be applied to the restored one.
                for ext in ["-wal", "-shm"] {
                    let _ = std::fs::remove_file(data_dir.join(format!("{QUERY_LOG}{ext}")));
                }
            }
            std::fs::rename(&staged, &target).map_err(io)?;
        }
    }
    // The history is added to, never replaced.
    let staged = pending.join(AUDIT);
    if staged.exists() {
        match netronym_server::audit::merge_into(&data_dir.join(AUDIT), &staged) {
            Ok(n) => tracing::info!(entries = n, "change history of the restore merged"),
            Err(e) => tracing::warn!(error = %e, "the restored change history was not merged"),
        }
        let _ = std::fs::remove_file(&staged);
    }
    std::fs::remove_dir_all(&pending).map_err(io)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_keep_this_servers_listeners() {
        let imported = "listen = [\"0.0.0.0:53\"]\ndot_listen = [\"0.0.0.0:853\"]\n\n[http]\nlisten = [\"0.0.0.0:5380\"]\nlogin_attempts = 3\n\n[forwarding]\nforwarders = [\"1.1.1.1\"]\n";
        let current = "listen = [\"192.0.2.1:53\"]\n\n[http]\nlisten = [\"0.0.0.0:8053\"]\nbase_path = \"/dns\"\n";
        let out: toml_edit::DocumentMut =
            keep_listeners(imported, current).unwrap().parse().unwrap();
        assert_eq!(out["listen"][0].as_str(), Some("192.0.2.1:53"));
        assert!(
            !out.contains_key("dot_listen"),
            "the default applies: {out:?}"
        );
        assert_eq!(out["http"]["listen"][0].as_str(), Some("0.0.0.0:8053"));
        assert_eq!(out["http"]["base_path"].as_str(), Some("/dns"));
        assert_eq!(
            out["http"]["login_attempts"].as_integer(),
            Some(3),
            "other settings stay"
        );
        assert_eq!(out["forwarding"]["forwarders"][0].as_str(), Some("1.1.1.1"));
        // An import without an [http] table gets this server's.
        let out: toml_edit::DocumentMut = keep_listeners("data_dir = \"x\"\n", current)
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(out["http"]["listen"][0].as_str(), Some("0.0.0.0:8053"));
    }

    #[test]
    fn restoring_an_older_query_log_keeps_the_ids_growing() {
        let src = tempfile::tempdir().unwrap();
        let data = src.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        let cfg = src.path().join("netronym.toml");
        std::fs::write(&cfg, "data_dir = \"x\"\n").unwrap();
        let record = |dir: &Path, n: usize| {
            let stats =
                netronym_stats::Stats::open(dir, netronym_stats::Settings::default()).unwrap();
            for _ in 0..n {
                stats.record(netronym_stats::Entry {
                    time_ms: netronym_stats::now_ms() - 1000,
                    client: "192.0.2.1".parse().unwrap(),
                    client_name: None,
                    persistent: false,
                    dns_client_id: None,
                    group: None,
                    client_id: None,
                    group_id: None,
                    protocol: "udp".into(),
                    qname: "a.test".into(),
                    qtype: "A".into(),
                    rcode: "NOERROR".into(),
                    kind: netronym_stats::Kind::Recursive,
                    reason: None,
                    rule: None,
                    list: None,
                    also_lists: Vec::new(),
                    service: None,
                    answer: None,
                    elapsed_us: 1,
                    upstream: None,
                    dnssec: None,
                    log: true,
                    count: true,
                });
            }
            stats.flush();
        };
        record(&data, 1);
        let archive = create(
            &cfg,
            &data,
            BackupOptions {
                query_log: true,
                ..BackupOptions::default()
            },
        )
        .unwrap();
        record(&data, 4);
        stage(&archive, &cfg, &data, Some(&[Part::History]), false).unwrap();
        assert!(apply_pending(&cfg, &data).unwrap());
        let search = netronym_stats::Search::default();
        let rows = netronym_stats::LogReader::open(&data)
            .unwrap()
            .search(&search)
            .unwrap()
            .entries;
        assert_eq!(rows.len(), 1, "the older log is back");
        record(&data, 1);
        let rows = netronym_stats::LogReader::open(&data)
            .unwrap()
            .search(&search)
            .unwrap()
            .entries;
        assert_eq!(
            rows[0].id, 6,
            "the ids continue above the replaced log's (5 rows)"
        );
    }

    #[test]
    fn the_change_history_is_backed_up_and_merged_on_restore() {
        use netronym_server::audit::{Actor, ActorKind, AuditConfig, AuditLog, Query, Via};
        let record = |log: &AuditLog, action: &str| {
            log.record(
                Actor::new(ActorKind::User, "alice", Via::Api),
                action,
                "",
                Vec::new(),
                Default::default(),
            )
        };
        let actions = |dir: &Path| {
            let log = AuditLog::open(dir, &AuditConfig::default()).unwrap();
            let q = Query {
                include_sync: true,
                limit: 100,
                ..Query::default()
            };
            let mut a: Vec<String> = log
                .query(&q)
                .unwrap()
                .entries
                .into_iter()
                .map(|e| e.action)
                .collect();
            a.sort();
            a
        };
        let src = tempfile::tempdir().unwrap();
        let cfg = src.path().join("netronym.toml");
        std::fs::write(&cfg, "data_dir = \"data\"\n").unwrap();
        let data = src.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        let log = AuditLog::open(&data, &AuditConfig::default()).unwrap();
        record(&log, "from.backup");
        record(&log, "in.both");
        // The key of the list URL fingerprints stays on this server.
        let _ = log.url_key();
        assert!(data.join(netronym_server::audit::KEY_FILE).exists());

        // History alone brings it, without asking for the query log.
        let archive = create(
            &cfg,
            &data,
            BackupOptions {
                parts: Some(vec![Part::History]),
                ..BackupOptions::default()
            },
        )
        .unwrap();
        let mut names = Vec::new();
        for e in tar::Archive::new(flate2::read::GzDecoder::new(&archive[..]))
            .entries()
            .unwrap()
        {
            names.push(e.unwrap().path().unwrap().to_string_lossy().into_owned());
        }
        assert!(names.contains(&"audit.db".to_string()), "{names:?}");
        assert!(
            !names.iter().any(|n| n.contains("audit.key")),
            "the key is not backed up: {names:?}"
        );
        let without = create(
            &cfg,
            &data,
            BackupOptions {
                parts: Some(vec![Part::Filtering]),
                ..BackupOptions::default()
            },
        )
        .unwrap();
        assert!(!format!("{:?}", sections(&without).unwrap()).contains("History"));

        // Another server's history is added to, not replaced.
        let dst = tempfile::tempdir().unwrap();
        let cfg2 = dst.path().join("netronym.toml");
        std::fs::write(&cfg2, "data_dir = \"data\"\n").unwrap();
        let data2 = dst.path().join("data");
        std::fs::create_dir_all(&data2).unwrap();
        {
            let own = AuditLog::open(&data2, &AuditConfig::default()).unwrap();
            record(&own, "only.here");
        }
        stage(&archive, &cfg2, &data2, None, false).unwrap();
        assert!(apply_pending(&cfg2, &data2).unwrap());
        assert!(!data2.join("audit.db.before-restore").exists());
        assert_eq!(actions(&data2), ["from.backup", "in.both", "only.here"]);

        // The same backup again adds nothing.
        stage(&archive, &cfg2, &data2, None, false).unwrap();
        apply_pending(&cfg2, &data2).unwrap();
        assert_eq!(actions(&data2).len(), 3);
    }

    #[test]
    fn backup_stage_and_apply() {
        let src = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let cfg = src.path().join("netronym.toml");
        std::fs::write(
            &cfg,
            "data_dir = \"old-data\"\nlisten = [\"127.0.0.1:5353\"]\n",
        )
        .unwrap_or_default();
        let data = src.path().join("old-data");
        std::fs::create_dir_all(data.join("zones")).unwrap_or_default();
        std::fs::create_dir_all(data.join("filters")).unwrap_or_default();
        std::fs::write(data.join("zones/a.test.json"), "{}").unwrap_or_default();
        std::fs::write(data.join("zones/a.test.json.tmp1"), "partial").unwrap_or_default();
        std::fs::write(data.join("filters/1.txt"), "||x^").unwrap_or_default();
        std::fs::write(data.join("auth.json"), "{\"version\":1}").unwrap_or_default();
        std::fs::create_dir_all(data.join("geoip")).unwrap_or_default();
        std::fs::create_dir_all(data.join("dnsbl")).unwrap_or_default();
        std::fs::write(data.join("geoip/GeoLite2-City.mmdb"), "db").unwrap_or_default();
        std::fs::write(data.join("dnsbl/l.txt"), "192.0.2.1\n").unwrap_or_default();
        let without = create(&cfg, &data, BackupOptions::default()).unwrap_or_default();
        let archive = create(
            &cfg,
            &data,
            BackupOptions {
                filter_lists: true,
                ..BackupOptions::default()
            },
        )
        .unwrap_or_default();
        assert!(archive.len() > without.len());

        // Another server, with its own data_dir and an old zone.
        let dst = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let cfg2 = dst.path().join("netronym.toml");
        std::fs::write(&cfg2, "# mine\ndata_dir = \"/srv/netronym\"\n").unwrap_or_default();
        let data2 = dst.path().join("data");
        std::fs::create_dir_all(data2.join("zones")).unwrap_or_default();
        std::fs::write(data2.join("zones/old.test.json"), "{}").unwrap_or_default();
        let staged = stage(&archive, &cfg2, &data2, None, false).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            (
                staged.zones,
                staged.users,
                staged.filter_lists,
                staged.data_files
            ),
            (1, true, 1, 2)
        );
        assert!(apply_pending(&cfg2, &data2).unwrap_or(false));
        let restored = std::fs::read_to_string(&cfg2).unwrap_or_default();
        assert!(
            restored.contains("listen = [\"127.0.0.1:5353\"]"),
            "{restored}"
        );
        assert!(
            restored.contains("data_dir = \"/srv/netronym\""),
            "{restored}"
        );
        assert!(data2.join("zones/a.test.json").exists());
        assert_eq!(
            std::fs::read(data2.join("geoip/GeoLite2-City.mmdb")).unwrap(),
            b"db"
        );
        assert_eq!(
            std::fs::read_to_string(data2.join("dnsbl/l.txt")).unwrap(),
            "192.0.2.1\n"
        );
        assert!(!data2.join("zones/a.test.json.tmp1").exists());
        assert!(data2.join("zones.before-restore/old.test.json").exists());
        assert!(dst.path().join("netronym.toml.before-restore").exists());
        assert!(!data2.join(PENDING).exists());
        assert!(
            !apply_pending(&cfg2, &data2).unwrap_or(true),
            "nothing pending"
        );

        // Refused: not gzip, foreign paths, a configuration that does not load.
        assert!(stage(b"hello", &cfg2, &data2, None, false).is_err());
        let evil = {
            let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            let mut tar = tar::Builder::new(gz);
            let mut h = tar::Header::new_gnu();
            h.set_size(1);
            h.set_cksum();
            tar.append_data(&mut h, "etc/passwd", &b"x"[..])
                .unwrap_or_default();
            tar.into_inner()
                .and_then(|g| g.finish())
                .unwrap_or_default()
        };
        assert!(
            stage(&evil, &cfg2, &data2, None, false)
                .unwrap_err()
                .contains("unexpected file")
        );
        std::fs::write(&cfg, "listen = 5\n").unwrap_or_default();
        let bad = create(&cfg, &data, BackupOptions::default()).unwrap_or_default();
        assert!(
            stage(&bad, &cfg2, &data2, None, false)
                .unwrap_err()
                .contains("does not load")
        );
        assert!(!data2.join(PENDING).join(MANIFEST).exists());
    }

    #[test]
    fn options_and_selective_restore() {
        let src = tempfile::tempdir().unwrap();
        let cfg = src.path().join("netronym.toml");
        std::fs::write(&cfg, "data_dir = \"d\"\nlisten = [\"127.0.0.1:5353\"]\n").unwrap();
        let data = src.path().join("d");
        std::fs::create_dir_all(data.join("zones")).unwrap();
        std::fs::create_dir_all(data.join("dhcp")).unwrap();
        std::fs::write(data.join("zones/a.test.json"), "{}").unwrap();
        std::fs::write(data.join("auth.json"), "{\"version\":1}").unwrap();
        std::fs::write(data.join("dhcp/leases.json"), "{\"lan\":[]}").unwrap();
        std::fs::write(data.join(ANOMALIES), "{\"version\":1}").unwrap();
        let stats =
            netronym_stats::Stats::open(&data, netronym_stats::Settings::default()).unwrap();
        stats.flush();
        let opts = BackupOptions {
            query_log: true,
            dhcp_leases: true,
            ..BackupOptions::default()
        };
        let archive = create(&cfg, &data, opts).unwrap();
        drop(stats);
        assert!(
            !std::fs::read_dir(&data).unwrap().any(|e| e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp"))
        );

        // Only the zones and the query log, onto another server.
        let dst = tempfile::tempdir().unwrap();
        let cfg2 = dst.path().join("netronym.toml");
        std::fs::write(&cfg2, "# mine\n").unwrap();
        let data2 = dst.path().join("data");
        std::fs::create_dir_all(&data2).unwrap();
        std::fs::write(data2.join("auth.json"), "mine").unwrap();
        std::fs::write(data2.join("querylog.db-wal"), "stale").unwrap();
        let staged = stage(
            &archive,
            &cfg2,
            &data2,
            Some(&[Part::Zones, Part::History]),
            false,
        )
        .unwrap();
        assert_eq!(staged.parts, [Part::Zones, Part::History]);
        assert!(staged.query_log && !staged.users && !staged.dhcp_leases);
        assert!(apply_pending(&cfg2, &data2).unwrap());
        assert_eq!(
            std::fs::read_to_string(&cfg2).unwrap(),
            "# mine\n",
            "configuration kept"
        );
        assert_eq!(
            std::fs::read_to_string(data2.join("auth.json")).unwrap(),
            "mine",
            "users kept"
        );
        assert!(data2.join("zones/a.test.json").exists());
        assert!(
            std::fs::read(data2.join("querylog.db"))
                .unwrap()
                .starts_with(b"SQLite format 3")
        );
        assert!(!data2.join("querylog.db-wal").exists());
        assert_eq!(
            std::fs::read_to_string(data2.join(ANOMALIES)).unwrap(),
            "{\"version\":1}",
            "the unusual activity state comes with the history"
        );
        assert!(!dst.path().join("netronym.toml.before-restore").exists());

        // The leases, which need their folder.
        let staged = stage(&archive, &cfg2, &data2, Some(&[Part::Dhcp]), false).unwrap();
        assert!(staged.dhcp_leases);
        assert!(apply_pending(&cfg2, &data2).unwrap());
        assert!(data2.join("dhcp/leases.json").exists());

        // A section the backup lacks.
        let zones_only = create(
            &cfg,
            &data,
            BackupOptions {
                parts: Some(vec![Part::Zones]),
                ..BackupOptions::default()
            },
        )
        .unwrap();
        assert_eq!(sections(&zones_only).unwrap(), [Part::Zones]);
        let e = stage(&zones_only, &cfg2, &data2, Some(&[Part::Dhcp]), false).unwrap_err();
        assert!(e.contains("nothing to restore"), "{e}");
        assert!(!data2.join(PENDING).exists());
        assert_eq!(
            Part::parse_list("history, zones,dhcp").unwrap(),
            [Part::Zones, Part::Dhcp, Part::History]
        );
        assert!(Part::parse_list("everything").is_err());
        assert!(
            Part::parse_list("apps").is_err(),
            "no apps section any more"
        );
    }

    #[test]
    fn an_old_backup_with_apps_restores_without_them() {
        let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        let manifest = "{\"format\":1,\"netronym_version\":\"0.2.4\",\"created\":\"t\",\"parts\":[\"zones\",\"users\",\"apps\"]}";
        for (name, data) in [
            (CONFIG, "listen = []\n"),
            ("zones/a.test.json", "{}"),
            ("auth.json", "{\"version\":1}"),
            ("apps/Failover/dnsApp.config", "{}"),
            (MANIFEST, manifest),
        ] {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_cksum();
            tar.append_data(&mut h, name, data.as_bytes()).unwrap();
        }
        let archive = tar.into_inner().unwrap().finish().unwrap();
        assert_eq!(
            sections(&archive).unwrap(),
            [Part::Zones, Part::Users],
            "apps is dropped"
        );

        let dst = tempfile::tempdir().unwrap();
        let cfg = dst.path().join("netronym.toml");
        std::fs::write(&cfg, "# mine\n").unwrap();
        let data = dst.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        let staged = stage(&archive, &cfg, &data, None, false).unwrap();
        assert_eq!((staged.zones, staged.users), (1, true));
        assert_eq!(staged.parts, [Part::Zones, Part::Users]);
        assert_eq!(staged.notes.len(), 1);
        assert!(staged.notes[0].contains("old apps"), "{:?}", staged.notes);
        assert!(apply_pending(&cfg, &data).unwrap());
        assert!(data.join("zones/a.test.json").exists());
        assert!(data.join("auth.json").exists());
        assert!(!data.join("apps").exists(), "no app files are restored");

        // A restore that leaves nothing else out has no note.
        let plain = create(&cfg, &data, BackupOptions::default()).unwrap();
        assert!(
            stage(&plain, &cfg, &data, None, false)
                .unwrap()
                .notes
                .is_empty()
        );
    }

    #[test]
    fn record_type_settings_belong_to_zones() {
        for key in ["health_checks", "geoip", "dnsbl", "zone_aliases"] {
            assert_eq!(Part::of_key(key), Some(Part::Zones), "{key}");
        }
        let text = "[health_checks]\n[geoip]\n[dnsbl]\n[zone_aliases]\n";
        assert_eq!(config_parts(text).unwrap(), [Part::Zones]);
        assert_eq!(Part::of(Path::new("geoip/x.mmdb")), Some(Part::Zones));
        assert_eq!(Part::of(Path::new("dnsbl/x.txt")), Some(Part::Zones));
        assert!(!allowed(Path::new("apps/Failover/dnsApp.config")));
    }

    #[test]
    fn sections_replace_only_their_keys() {
        let src = tempfile::tempdir().unwrap();
        let cfg = src.path().join("netronym.toml");
        std::fs::write(
            &cfg,
            "data_dir = \"d\"\nlisten = [\"127.0.0.1:5353\"]\n\n[forwarding]\nforwarders = [\"1.1.1.1\"]\n\n[dhcp]\nenabled = false\n\n[[dhcp.scope]]\nname = \"lan\"\nrange = [\"192.168.1.100\", \"192.168.1.200\"]\nsubnet_mask = \"255.255.255.0\"\n",
        )
        .unwrap();
        let data = src.path().join("d");
        std::fs::create_dir_all(&data).unwrap();
        let archive = create(&cfg, &data, BackupOptions::default()).unwrap();
        assert_eq!(
            sections(&archive).unwrap().len(),
            Part::CONFIG.len(),
            "all configuration sections"
        );

        // Another server: only its DHCP settings are replaced.
        let dst = tempfile::tempdir().unwrap();
        let cfg2 = dst.path().join("netronym.toml");
        let mine = "# my server\nlisten = [\"127.0.0.1:5354\"]\n\n[forwarding]\nforwarders = [\"9.9.9.9\"]\n";
        std::fs::write(&cfg2, mine).unwrap();
        let data2 = dst.path().join("data");
        std::fs::create_dir_all(&data2).unwrap();
        let staged = stage(&archive, &cfg2, &data2, Some(&[Part::Dhcp]), false).unwrap();
        assert_eq!(staged.parts, [Part::Dhcp]);
        assert!(apply_pending(&cfg2, &data2).unwrap());
        let after = std::fs::read_to_string(&cfg2).unwrap();
        assert!(after.starts_with("# my server"), "{after}");
        assert!(
            after.contains("9.9.9.9") && !after.contains("1.1.1.1"),
            "{after}"
        );
        assert!(after.contains("127.0.0.1:5354"), "{after}");
        assert!(after.contains("name = \"lan\""), "{after}");
        assert!(
            !after.contains("data_dir"),
            "data_dir stays this server's: {after}"
        );

        // Resolving too, keeping this server's listeners.
        stage(
            &archive,
            &cfg2,
            &data2,
            Some(&[Part::Resolving, Part::Server]),
            true,
        )
        .unwrap();
        assert!(apply_pending(&cfg2, &data2).unwrap());
        let after = std::fs::read_to_string(&cfg2).unwrap();
        assert!(
            after.contains("1.1.1.1") && after.contains("127.0.0.1:5354"),
            "{after}"
        );

        // An export of some sections holds only those keys.
        let dhcp_only = create(
            &cfg,
            &data,
            BackupOptions {
                parts: Some(vec![Part::Dhcp]),
                ..BackupOptions::default()
            },
        )
        .unwrap();
        let a = Archive::read(&dhcp_only).unwrap();
        assert!(
            a.config.contains("[dhcp]")
                && !a.config.contains("forwarders")
                && !a.config.contains("listen"),
            "{}",
            a.config
        );
        assert!(a.files.is_empty(), "no data files");
    }
}
