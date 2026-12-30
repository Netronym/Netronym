//! What an import produces and how it is written: `netronym.toml`, the zone store, `auth.json`,
//! data files (GeoIP databases, DNSBL files) and `import-report.txt`.

use std::path::Path;

use toml::Table;

use crate::report::Report;

pub use crate::technitium::zones::Converted as Zone;

/// A data file for the data folder.
pub struct ImportedFile {
    /// Relative to the data folder (`dnsbl/ip-blocklist.txt`).
    pub path: std::path::PathBuf,
    pub data: Vec<u8>,
}

/// The import's result.
pub struct Imported {
    /// The new `netronym.toml`.
    pub config: String,
    pub report: Report,
    /// Hosted zones, for the zone store.
    pub zones: Vec<crate::output::Zone>,
    /// Users, roles, API tokens and zone access, for `auth.json`.
    pub auth: Option<netronym_api::auth::store::ImportedAuth>,
    /// Data files of the built-in record types (GeoIP databases, DNSBL files).
    pub files: Vec<ImportedFile>,
}

/// Checks a generated configuration as netronymd does at startup (settings, filtering).
pub fn check(config: &str, config_path: &Path) -> Result<(), String> {
    let bug =
        |e: String| format!("the imported configuration does not load (a bug in the import): {e}");
    let cfg =
        netronym_server::Config::from_toml(config, config_path).map_err(|e| bug(e.to_string()))?;
    netronym_server::PipelineSettings::from_config(&cfg).map_err(|e| bug(e.to_string()))?;
    let name = netronym_proto::Name::parse("localhost.").map_err(|e| bug(e.to_string()))?;
    netronym_server::filterlists::FilterService::new(&cfg.data_dir, cfg.filtering.clone(), name)
        .map_err(bug)?;
    cfg.dhcp.check().map_err(bug)?;
    Ok(())
}

/// The configuration as TOML, with arrays of tables written as such.
pub fn render(t: &Table, from: &str, command: &str) -> Result<String, String> {
    let mut table = netronym_server::tomledit::to_table(t)?;
    netronym_server::tomledit::as_array_of_tables(
        &mut table,
        &[
            "tsig_key",
            "filtering.filter_list",
            "filtering.client",
            "filtering.group",
            "dhcp.scope",
            "notifications.channel",
        ]
        .into_iter()
        .chain(netronym_server::recordtypes::TABLE_ARRAYS.iter().copied())
        .collect::<Vec<_>>(),
    );
    let mut doc = toml_edit::DocumentMut::new();
    netronym_server::tomledit::merge_document(&mut doc, table, &[]);
    Ok(format!(
        "# Imported from {from} by `netronymd {command}`.\n# What was mapped, approximated or skipped is in import-report.txt.\n\n{doc}"
    ))
}

/// Writes the configuration, the zone store, `auth.json` and `import-report.txt`.
pub fn write(imported: &mut Imported, config_path: &Path) -> Result<(), String> {
    let cfg = netronym_server::Config::from_toml(&imported.config, config_path)
        .map_err(|e| e.to_string())?;
    let mut zones = netronym_zone::auth::AuthZones::new();
    let mut loaded = Vec::new();
    for z in &imported.zones {
        let r = zones
            .load_zone(
                &z.name,
                z.kind,
                z.disabled,
                z.options.clone(),
                z.records.clone(),
                z.history.clone(),
                z.last_modified,
            )
            .map_err(|e| e.to_string());
        match r {
            Ok(()) => {
                if let Some(a) = zones.apex_zone_mut(&z.name) {
                    a.expiry = z.expiry;
                    a.validation_failed = z.validation_failed;
                    a.dnssec_keys = z.keys.clone();
                }
                loaded.push(z.name.clone());
            }
            Err(e) => imported
                .report
                .skipped(&format!("zones/{}zone", z.name), format!("not loaded: {e}")),
        }
    }
    if let Some(dir) = config_path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    std::fs::create_dir_all(&cfg.data_dir)
        .map_err(|e| format!("{}: {e}", cfg.data_dir.display()))?;
    let store =
        netronym_zone::store::ZoneStore::open(cfg.zones_dir()).map_err(|e| e.to_string())?;
    for name in &loaded {
        store.save(&zones, name).map_err(|e| e.to_string())?;
    }
    for file in &imported.files {
        let plain = file
            .path
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)));
        if !plain || file.path.as_os_str().is_empty() {
            return Err(format!(
                "{} is not a path inside the data folder",
                file.path.display()
            ));
        }
        let target = cfg.data_dir.join(&file.path);
        if let Some(dir) = target.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        std::fs::write(&target, &file.data).map_err(|e| format!("{}: {e}", target.display()))?;
    }
    if let Some(auth) = imported.auth.take() {
        netronym_api::auth::store::AuthStore::write_imported(&cfg.data_dir.join("auth.json"), auth)
            .map_err(|e| e.to_string())?;
    }
    std::fs::write(config_path, &imported.config)
        .map_err(|e| format!("{}: {e}", config_path.display()))?;
    let report_path = config_path.with_file_name("import-report.txt");
    std::fs::write(&report_path, imported.report.to_string())
        .map_err(|e| format!("{}: {e}", report_path.display()))?;
    Ok(())
}

/// An import command's arguments (`SOURCE [--data-dir DIR] [--force]`), checks against
/// overwriting, then `import` and [`write`].
pub fn run_command(
    args: &[String],
    config_path: &Path,
    out: &mut dyn std::io::Write,
    usage: &str,
    import: impl FnOnce(&Path, Option<&Path>) -> Result<Imported, String>,
) -> Result<(), String> {
    use std::path::PathBuf;
    let mut source = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut force = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--force" => force = true,
            "--data-dir" => match it.next() {
                Some(d) => data_dir = Some(PathBuf::from(d)),
                None => return Err(format!("--data-dir needs a folder\n\n{usage}")),
            },
            "-h" | "--help" => {
                let _ = writeln!(out, "{usage}");
                return Ok(());
            }
            s if source.is_none() && !s.starts_with('-') => source = Some(PathBuf::from(s)),
            other => return Err(format!("unknown argument {other}\n\n{usage}")),
        }
    }
    let source = source.ok_or_else(|| format!("SOURCE is missing\n\n{usage}"))?;
    if config_path.exists() && !force {
        return Err(format!(
            "{} exists; give --force to replace it (or -c for another file)",
            config_path.display()
        ));
    }
    let mut imported = import(&source, data_dir.as_deref())?;
    let cfg = netronym_server::Config::from_toml(&imported.config, config_path)
        .map_err(|e| e.to_string())?;
    let auth_json = cfg.data_dir.join("auth.json");
    let has_zones = std::fs::read_dir(cfg.zones_dir())
        .map(|mut d| d.next().is_some())
        .unwrap_or(false);
    if !force && (auth_json.exists() || has_zones) {
        return Err(format!(
            "{} already holds users or zones; give --force to replace them (or --data-dir for another folder)",
            cfg.data_dir.display()
        ));
    }
    write(&mut imported, config_path)?;
    let _ = writeln!(
        out,
        "wrote {}, {} and import-report.txt\n\n{}",
        config_path.display(),
        cfg.data_dir.display(),
        imported.report
    );
    Ok(())
}
