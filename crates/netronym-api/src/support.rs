//! The support package: one `.tar.gz` for a bug report (version, configuration without secrets,
//! checks, probes, certificates, watchdog dumps, counts, the end of the log).
//!
//! Built by the running server (`POST /system/support-package`), or, when the server cannot be
//! reached, from the files by `netronymd support-package`. Secrets are masked everywhere; IP and
//! MAC addresses in free text (log lines, dumps, message texts) are replaced by labels that stay
//! the same for the same address within one package, unless asked to keep them. Structured files
//! keep the server's own addresses, which are needed for triage. Names (hosts, clients, domains)
//! in log lines are not removed, so the package must be reviewed before it is attached anywhere.
//! Never included: the query log, per-client statistics, DHCP leases, client and group
//! definitions, zone contents, users and tokens.

use std::fmt::Write as _;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use netronym_server::Config;
use netronym_server::redact::{self, Pseudonymizer};
use serde_json::{Value, json};

use crate::auth::{Access, Auth, Section};
use crate::routes::system;
use crate::{ApiState, Server};

/// Uncompressed bytes a package may hold.
const MAX_TOTAL: usize = 20 << 20;
/// Lines of each log.
const LOG_LINES: usize = 2000;
/// Bytes read from the end of a log file.
const LOG_TAIL_BYTES: u64 = 2 << 20;
/// Dumps included, newest first.
const DUMPS: usize = 2;

/// What goes into a package.
#[derive(Debug, Clone, Copy)]
pub struct SupportOptions {
    /// The end of the server log.
    pub logs: bool,
    /// Leave IP and MAC addresses in free text as they are.
    pub keep_addresses: bool,
}

/// The files of a package while it is built.
struct Package {
    files: Vec<(String, String, Vec<u8>)>,
    left_out: Vec<(String, String)>,
    pz: Pseudonymizer,
    secrets: usize,
    total: usize,
}

impl Package {
    fn new(keep_addresses: bool) -> Package {
        Package {
            files: Vec::new(),
            left_out: Vec::new(),
            pz: Pseudonymizer::new(keep_addresses),
            secrets: 0,
            total: 0,
        }
    }

    fn push(&mut self, name: &str, meaning: &str, data: Vec<u8>) {
        if self.total + data.len() > MAX_TOTAL {
            self.left_out.push((
                name.into(),
                format!("the package would pass {} MiB", MAX_TOTAL >> 20),
            ));
            return;
        }
        self.total += data.len();
        self.files.push((name.into(), meaning.into(), data));
    }

    fn text(&mut self, name: &str, meaning: &str, text: &str) {
        self.push(name, meaning, text.as_bytes().to_vec());
    }

    /// Free text: secrets masked and addresses replaced.
    fn free_text(&mut self, name: &str, meaning: &str, text: &str) {
        let t = self.pz.text(text);
        self.push(name, meaning, t.into_bytes());
    }

    /// Structured data: secret-looking keys masked.
    fn json(&mut self, name: &str, meaning: &str, mut v: Value) {
        self.secrets += redact::json(&mut v);
        let mut text = serde_json::to_string_pretty(&v).unwrap_or_default();
        text.push('\n');
        self.push(name, meaning, text.into_bytes());
    }

    fn leave_out(&mut self, name: &str, why: &str) {
        self.left_out.push((name.into(), why.into()));
    }

    fn manifest(&self, time: &str, mode: &str, opts: &SupportOptions) -> String {
        let mut m = String::new();
        let _ = writeln!(m, "Netronym support package");
        let _ = writeln!(m, "time: {time}");
        let _ = writeln!(m, "version: {}", env!("CARGO_PKG_VERSION"));
        let _ = writeln!(m, "mode: {mode}");
        let _ = writeln!(
            m,
            "options: logs={}, addresses={}",
            if opts.logs { "yes" } else { "no" },
            if opts.keep_addresses {
                "keep"
            } else {
                "pseudonymize"
            }
        );
        let _ = writeln!(m, "\nFiles:");
        for (name, meaning, data) in &self.files {
            let _ = writeln!(m, "  {name} ({} bytes): {meaning}", data.len());
        }
        if self.left_out.is_empty() {
            let _ = writeln!(m, "\nLeft out: nothing");
        } else {
            let _ = writeln!(m, "\nLeft out:");
            for (name, why) in &self.left_out {
                let _ = writeln!(m, "  {name}: {why}");
            }
        }
        let c = self.pz.counts();
        let _ = writeln!(
            m,
            "\nRedaction: {} secret values masked, {} distinct IP addresses and {} MAC addresses {}",
            self.secrets + c.secrets,
            c.addresses,
            c.macs,
            if opts.keep_addresses {
                "kept (addresses=keep)"
            } else {
                "replaced by labels (lan4-N, pub4-N, lan6-N, pub6-N, mac-N) in log lines, dumps \
                 and message texts; the same address has the same label throughout this package"
            }
        );
        let _ = writeln!(
            m,
            "Structured files (configuration, listeners, upstreams, cluster) keep the server's \
             own addresses; their secret-looking values are masked."
        );
        let _ = writeln!(
            m,
            "\nNever included: the query log, per-client statistics, DHCP leases, zone contents, \
             users and tokens."
        );
        let _ = writeln!(
            m,
            "Left out of config.toml and replaced by counts: client and group definitions, DHCP \
             reservations, filtering rules and rewrites, default records, the client names of \
             anomaly mutes. Query strings of URLs are masked, and so are the paths of webhook \
             and log export URLs."
        );
        let _ = writeln!(
            m,
            "Not removed: host, client and domain names in log lines; zone names, networks and \
             e-mail addresses in config.toml. Review this package before attaching it to \
             anything."
        );
        m
    }

    /// The `.tar.gz`: the manifest first, then the files.
    fn finish(
        self,
        stamp: &str,
        time: &str,
        mode: &str,
        opts: &SupportOptions,
    ) -> Result<(Vec<u8>, String), String> {
        let top = format!("netronym-support-{stamp}");
        let manifest = self.manifest(time, mode, opts);
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut tar = tar::Builder::new(gz);
        tar.mode(tar::HeaderMode::Deterministic);
        let add = |tar: &mut tar::Builder<_>, name: &str, data: &[u8]| -> Result<(), String> {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            tar.append_data(&mut h, format!("{top}/{name}"), data)
                .map_err(|e| e.to_string())
        };
        add(&mut tar, "MANIFEST.txt", manifest.as_bytes())?;
        for (name, _, data) in &self.files {
            add(&mut tar, name, data)?;
        }
        let bytes = tar
            .into_inner()
            .and_then(flate2::write::GzEncoder::finish)
            .map_err(|e| e.to_string())?;
        Ok((bytes, format!("{top}.tar.gz")))
    }
}

fn now() -> (String, String) {
    let t = jiff::Timestamp::now();
    (t.strftime("%Y%m%d-%H%M%SZ").to_string(), t.to_string())
}

fn kernel() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|k| k.trim().to_string())
        .unwrap_or_default()
}

fn version_text(uptime: Option<u64>) -> String {
    let container = ["/run/.containerenv", "/.dockerenv"]
        .iter()
        .any(|p| Path::new(p).exists());
    let mut t = String::new();
    let _ = writeln!(t, "version: {}", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(
        t,
        "system: {} {} (kernel {})",
        std::env::consts::OS,
        std::env::consts::ARCH,
        kernel()
    );
    let _ = writeln!(t, "container: {}", if container { "yes" } else { "no" });
    let _ = writeln!(
        t,
        "systemd: {}",
        if std::env::var_os("INVOCATION_ID").is_some() {
            "yes"
        } else {
            "no"
        }
    );
    let _ = writeln!(
        t,
        "systemd watchdog: {}",
        netronym_server::sdnotify::watchdog_interval().map_or_else(
            || "not asked for".to_string(),
            |d| format!("every {} s", d.as_secs())
        )
    );
    if let Some(u) = uptime {
        let _ = writeln!(t, "uptime: {u} s");
    }
    t
}

/// The last `n` lines of a file, reading only its end.
fn tail_lines(path: &Path, n: usize) -> std::io::Result<Vec<String>> {
    let mut f = std::fs::File::open(path)?;
    let len = f.metadata()?.len();
    let start = len.saturating_sub(LOG_TAIL_BYTES);
    f.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::new();
    f.take(LOG_TAIL_BYTES).read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    if start > 0 && !lines.is_empty() {
        // The first line is probably cut.
        lines.remove(0);
    }
    let skip = lines.len().saturating_sub(n);
    Ok(lines.split_off(skip))
}

/// The newest log files in `dir` (oldest first), enough of them for `n` lines.
fn log_file_lines(dir: &Path, n: usize) -> Option<String> {
    let mut names: Vec<PathBuf> = std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|f| f.to_str())
                .is_some_and(|f| f.starts_with("netronym") && f.ends_with(".log"))
        })
        .collect();
    // The names carry the date, so they sort by time.
    names.sort();
    let mut chunks: Vec<(String, Vec<String>)> = Vec::new();
    let mut have = 0;
    for p in names.iter().rev().take(3) {
        let lines = tail_lines(p, n - have.min(n)).ok()?;
        have += lines.len();
        let name = p.file_name()?.to_string_lossy().into_owned();
        chunks.push((name, lines));
        if have >= n {
            break;
        }
    }
    if chunks.is_empty() {
        return None;
    }
    chunks.reverse();
    let mut out = String::new();
    for (name, lines) in chunks {
        let _ = writeln!(out, "# {name}");
        for l in lines {
            out.push_str(&l);
            out.push('\n');
        }
    }
    Some(out)
}

fn watchdog_json(data_dir: &Path, live: bool) -> Value {
    let dumps: Vec<Value> = netronym_server::watchdog::dumps(data_dir)
        .iter()
        .map(|p| {
            json!({
                "file": p.file_name().map(|f| f.to_string_lossy().into_owned()),
                "bytes": std::fs::metadata(p).map(|m| m.len()).ok(),
            })
        })
        .collect();
    json!({
        "status": live.then(netronym_server::watchdog::status),
        "restarts": netronym_server::watchdog::restarts(data_dir),
        "dumps": dumps,
    })
}

/// What the configuration and the data directory give, live or offline.
fn from_files(
    pkg: &mut Package,
    config_path: &Path,
    config: &Result<Config, String>,
    opts: &SupportOptions,
    live_checks: &[String],
) {
    match std::fs::read_to_string(config_path) {
        Ok(text) => {
            let (clean, n) = redact::config(&text);
            pkg.secrets += n;
            pkg.text(
                "config.toml",
                "the configuration with secret values masked",
                &clean,
            );
        }
        Err(e) => pkg.leave_out("config.toml", &format!("cannot read: {e}")),
    }
    let mut checks = String::new();
    match config {
        Ok(_) => checks.push_str("configuration: valid\n"),
        Err(e) => {
            let _ = writeln!(checks, "configuration: INVALID: {e}");
        }
    }
    for l in live_checks {
        let _ = writeln!(checks, "{l}");
    }
    let Ok(c) = config else {
        pkg.text("checks.txt", "whether the configuration is valid", &checks);
        for f in [
            "system.json",
            "data-dir.txt",
            "certificates.json",
            "watchdog.json",
        ] {
            pkg.leave_out(
                f,
                "the configuration is invalid, so the data directory is not known",
            );
        }
        return;
    };
    if live_checks.is_empty() {
        let name = netronym_server::probes::read_token_file(&c.data_dir)
            .and_then(|t| netronym_server::probes::name_for(&t))
            .or_else(|| netronym_proto::Name::parse("localhost.").ok());
        let line = match (c.listen.first(), name) {
            (Some(addr), Some(name)) => {
                let addr = netronym_server::probes::reachable(*addr);
                let answered = (0..3).any(|_| {
                    netronym_server::probes::ask_udp_blocking(
                        addr,
                        &name,
                        std::time::Duration::from_secs(1),
                    )
                });
                if answered {
                    format!("DNS on {addr}: answers")
                } else {
                    format!("DNS on {addr}: NO ANSWER")
                }
            }
            _ => "DNS: no plain listener to ask".to_string(),
        };
        checks.push_str(&line);
        checks.push('\n');
    }
    pkg.text(
        "checks.txt",
        "whether the configuration is valid, settings waiting for a restart, whether DNS answers",
        &checks,
    );
    if live_checks.is_empty() {
        pkg.json(
            "system.json",
            "host resources (memory, disk, load)",
            json!({ "host": netronym_server::system::HostInfo::read(&c.data_dir) }),
        );
    }
    pkg.text(
        "data-dir.txt",
        "the top level of the data directory with sizes",
        &netronym_server::system::listing(&c.data_dir),
    );
    pkg.json(
        "certificates.json",
        "the certificates in use and when they expire",
        serde_json::to_value(system::certificates_of(c, &c.data_dir)).unwrap_or_default(),
    );
    pkg.json(
        "watchdog.json",
        "the watchdog's status, restarts and dumps",
        watchdog_json(&c.data_dir, !live_checks.is_empty()),
    );
    for p in netronym_server::watchdog::dumps(&c.data_dir)
        .into_iter()
        .take(DUMPS)
    {
        let Some(name) = p.file_name().map(|f| f.to_string_lossy().into_owned()) else {
            continue;
        };
        match std::fs::read_to_string(&p) {
            Ok(text) => pkg.free_text(
                &format!("watchdog/{name}"),
                "a watchdog dump: why the server was called stuck, threads, the log before it",
                &text,
            ),
            Err(e) => pkg.leave_out(&format!("watchdog/{name}"), &format!("cannot read: {e}")),
        }
    }
    match (&c.log.dir, opts.logs) {
        (_, false) => pkg.leave_out("log-file.txt", "not asked for (logs=no)"),
        (None, true) => pkg.leave_out("log-file.txt", "[log] dir is not set"),
        (Some(dir), true) => match log_file_lines(dir, LOG_LINES) {
            Some(text) => pkg.free_text(
                "log-file.txt",
                "the end of the newest log files in [log] dir",
                &text,
            ),
            None => pkg.leave_out(
                "log-file.txt",
                &format!("no log files in {}", dir.display()),
            ),
        },
    }
}

/// A package from the running server, with what `auth` may see.
pub fn build_live(
    server: &Server,
    state: &ApiState,
    auth: &Auth,
    opts: &SupportOptions,
) -> Result<(Vec<u8>, String), String> {
    let (stamp, time) = now();
    let mut pkg = Package::new(opts.keep_addresses);
    let config_path = server.reloader.path().to_path_buf();
    let config = Config::from_file(&config_path).map_err(|e| e.to_string());
    let restart = server.reloader.restart_pending();
    let live_checks = vec![if restart.is_empty() {
        "settings waiting for a restart: none".to_string()
    } else {
        format!("settings waiting for a restart: {}", restart.join(", "))
    }];
    pkg.text(
        "version.txt",
        "version, system, container and systemd",
        &version_text(Some(netronym_server::system::started().elapsed().as_secs())),
    );
    from_files(&mut pkg, &config_path, &config, opts, &live_checks);
    let c = server.reloader.config();
    let dir = &server.data_dir;

    let mut sys = json!({
        "host": netronym_server::system::HostInfo::read(dir),
        "uptime_secs": netronym_server::system::started().elapsed().as_secs(),
    });
    let size = |f: &str| netronym_server::system::tree_size(&dir.join(f));
    sys["query_log_bytes"] = json!(size("querylog.db") + size("querylog.db-wal"));
    sys["zone_store_bytes"] = json!(size("zones"));
    sys["filter_lists_bytes"] = json!(size("filters"));
    pkg.json("system.json", "host resources and sizes on disk", sys);

    pkg.json(
        "listeners.json",
        "the listeners configured and the addresses bound",
        json!({
            "configured": {
                "dns": c.listen, "dot": c.dot_listen, "doh": c.doh_listen,
                "doh_plain": c.doh_plain_listen, "doq": c.doq_listen, "doh3": c.doh3_listen,
                "proxy": c.proxy_listen, "http": c.http.listen, "https": c.http.https_listen,
            },
            "bound": server.probes.addresses(),
        }),
    );
    server.probes.set_config(&c.probes);
    pkg.json(
        "probes.json",
        "the latest probe of each listener",
        serde_json::to_value(server.probes.status()).unwrap_or_default(),
    );

    let admin = auth.0.allows(Section::Administration, Access::View);
    if admin {
        pkg.json(
            "cluster.json",
            "the cluster as this node knows it",
            serde_json::to_value(crate::routes::cluster::status_of(
                state.cluster.state().as_ref(),
            ))
            .unwrap_or_default(),
        );
    } else {
        pkg.leave_out("cluster.json", "needs Administration access");
    }

    let dashboard = auth.0.allows(Section::Dashboard, Access::View);
    if dashboard {
        let pipeline = &server.pipeline;
        pkg.json(
            "upstreams.json",
            "the health of every upstream",
            serde_json::to_value(crate::routes::stats::health_report(
                pipeline.upstream_health(),
                pipeline.recursor().settings().forwarder_strategy.as_str(),
                // Without the names of the questions.
                pipeline.upstream_checks().map(|mut c| {
                    c.recent.clear();
                    c
                }),
            ))
            .unwrap_or_default(),
        );
        let messages: Vec<Value> = system::collect(server)
            .into_iter()
            .map(|m| {
                let mut v = serde_json::to_value(&m).unwrap_or_default();
                if let Some(t) = v["text"].as_str().map(str::to_owned) {
                    v["text"] = Value::String(pkg.pz.text(&t));
                }
                v
            })
            .collect();
        pkg.json(
            "messages.json",
            "the server messages (what needs attention)",
            Value::Array(messages),
        );
        pkg.text(
            "metrics.txt",
            "the metrics in the Prometheus text format",
            &system::metrics_text(server),
        );
    } else {
        for f in ["upstreams.json", "messages.json", "metrics.txt"] {
            pkg.leave_out(f, "needs Dashboard access");
        }
    }

    pkg.json("counts.json", "counts only, no content", counts(server, &c));

    if opts.logs {
        let lines = netronym_server::logring::lines(netronym_server::logring::CAPACITY);
        let tail = &lines[lines.len().saturating_sub(LOG_LINES)..];
        pkg.free_text(
            "log.txt",
            "the last log lines kept in memory",
            &tail.join("\n"),
        );
    } else {
        pkg.leave_out("log.txt", "not asked for (logs=no)");
    }
    pkg.finish(&stamp, &time, "live (built by the running server)", opts)
}

/// How many of what there is (never what it is).
fn counts(server: &Server, c: &Config) -> Value {
    let dir = &server.data_dir;
    let f = server.filters.current();
    let lists = &c.filtering.lists;
    let failed = lists
        .iter()
        .filter(|l| l.enabled)
        .filter(|l| {
            server
                .filters
                .store()
                .meta(l.id)
                .and_then(|m| m.error)
                .is_some()
        })
        .count();
    let query_log_bytes: u64 = ["querylog.db", "querylog.db-wal"]
        .iter()
        .map(|f| netronym_server::system::tree_size(&dir.join(f)))
        .sum();
    json!({
        "zones": server.pipeline.zones().read().map_or(0, |z| z.zone_names().count()),
        "cache_entries": server.pipeline.cache_entries(),
        "block_rules": f.filter().block.rule_count(),
        "allow_rules": f.filter().allow.rule_count(),
        "filter_lists": {
            "total": lists.len(),
            "enabled": lists.iter().filter(|l| l.enabled).count(),
            "failed": failed,
        },
        "clients": c.filtering.config.clients.len(),
        "groups": c.filtering.config.groups.len(),
        "dhcp": {
            "scopes": c.dhcp.scopes.len(),
            "leases": server.dhcp.as_ref().map(|d| d.leases().len()),
        },
        "query_log_bytes": query_log_bytes,
        "zone_store_bytes": netronym_server::system::tree_size(&dir.join("zones")),
    })
}

/// A package from the files only, for a server that cannot be asked. `why` is what went wrong.
pub fn build_offline(
    config_path: &Path,
    opts: &SupportOptions,
    why: Option<&str>,
) -> Result<(Vec<u8>, String), String> {
    let (stamp, time) = now();
    let mut pkg = Package::new(opts.keep_addresses);
    let config = Config::from_file(config_path).map_err(|e| e.to_string());
    pkg.text(
        "version.txt",
        "version, system, container and systemd",
        &version_text(None),
    );
    from_files(&mut pkg, config_path, &config, opts, &[]);
    for f in [
        "listeners.json",
        "probes.json",
        "cluster.json",
        "upstreams.json",
        "messages.json",
        "counts.json",
        "metrics.txt",
        "log.txt",
    ] {
        pkg.leave_out(f, "needs the running server (this is an offline package)");
    }
    let mode = match why {
        Some(w) => {
            format!("offline (built from the files; the running server could not be asked: {w})")
        }
        None => "offline (built from the files, as asked)".to_string(),
    };
    pkg.finish(&stamp, &time, &mode, opts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files(bytes: &[u8]) -> Vec<(String, String)> {
        let gz = flate2::read::GzDecoder::new(bytes);
        let mut ar = tar::Archive::new(gz);
        ar.entries()
            .unwrap()
            .map(|e| {
                let mut e = e.unwrap();
                let name = e.path().unwrap().to_string_lossy().into_owned();
                let mut text = String::new();
                e.read_to_string(&mut text).unwrap();
                (name, text)
            })
            .collect()
    }

    #[test]
    fn an_offline_package_says_so_and_masks_the_configuration() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("zones.db"), "x").unwrap();
        std::fs::write(
            data.join(netronym_server::audit::KEY_FILE),
            "history-key-marker",
        )
        .unwrap();
        let config = dir.path().join("netronym.toml");
        std::fs::write(
            &config,
            format!(
                "listen = [\"127.0.0.1:9\"]\ndata_dir = {data:?}\ncookie_secret = \"zzz-secret\"\n\
                 [[tsig_key]]\nname = \"k\"\nalgorithm = \"hmac-sha256\"\nsecret = \"c2VjcmV0\"\n"
            ),
        )
        .unwrap();
        let (bytes, name) = build_offline(
            &config,
            &SupportOptions {
                logs: true,
                keep_addresses: false,
            },
            Some("connection refused"),
        )
        .unwrap();
        assert!(name.starts_with("netronym-support-") && name.ends_with(".tar.gz"));
        let f = files(&bytes);
        let top = name.trim_end_matches(".tar.gz");
        let get = |n: &str| {
            f.iter()
                .find(|(p, _)| *p == format!("{top}/{n}"))
                .map(|(_, t)| t.as_str())
        };
        let manifest = get("MANIFEST.txt").expect("manifest");
        assert!(manifest.contains("mode: offline"), "{manifest}");
        assert!(manifest.contains("connection refused"), "{manifest}");
        assert!(
            manifest.contains("probes.json: needs the running server"),
            "{manifest}"
        );
        assert!(manifest.contains("Review this package"), "{manifest}");
        let cfg = get("config.toml").expect("config");
        assert!(
            !cfg.contains("zzz-secret") && !cfg.contains("c2VjcmV0"),
            "{cfg}"
        );
        assert!(cfg.contains("********"));
        assert!(get("probes.json").is_none() && get("log.txt").is_none());
        assert!(get("version.txt").is_some() && get("certificates.json").is_some());
        assert!(get("data-dir.txt").unwrap().contains("zones.db  1 bytes"));
        assert!(
            f.iter().all(|(_, t)| !t.contains("history-key-marker")),
            "the history key is never in a package"
        );
        assert!(get("checks.txt").unwrap().contains("configuration: valid"));
        assert!(get("watchdog.json").is_some());
        assert!(manifest.contains("2 secret values masked"), "{manifest}");
    }

    #[test]
    fn an_invalid_configuration_still_gives_a_package() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("netronym.toml");
        std::fs::write(&config, "listen = 5\n").unwrap();
        let (bytes, _) = build_offline(
            &config,
            &SupportOptions {
                logs: false,
                keep_addresses: true,
            },
            None,
        )
        .unwrap();
        let all: String = files(&bytes).into_iter().map(|(_, t)| t).collect();
        assert!(all.contains("configuration: INVALID"), "{all}");
        assert!(all.contains("as asked"), "{all}");
    }

    #[test]
    fn the_log_tail_reads_the_end_of_the_newest_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("netronym.2026-01-01.log"), "old 1\nold 2\n").unwrap();
        std::fs::write(
            dir.path().join("netronym.2026-01-02.log"),
            "new 1\nnew 2\nnew 3\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("other.log"), "no\n").unwrap();
        let text = log_file_lines(dir.path(), 4).unwrap();
        assert_eq!(
            text,
            "# netronym.2026-01-01.log\nold 2\n# netronym.2026-01-02.log\nnew 1\nnew 2\nnew 3\n"
        );
        assert_eq!(
            log_file_lines(dir.path(), 2).unwrap(),
            "# netronym.2026-01-02.log\nnew 2\nnew 3\n"
        );
        assert!(log_file_lines(&dir.path().join("none"), 4).is_none());
    }

    #[test]
    fn a_package_stops_at_the_size_limit_and_says_so() {
        let mut p = Package::new(false);
        p.push("a", "first", vec![0; MAX_TOTAL - 10]);
        p.push("b", "second", vec![0; 11]);
        p.push("c", "third", vec![0; 10]);
        let names: Vec<&str> = p.files.iter().map(|f| f.0.as_str()).collect();
        assert_eq!(names, ["a", "c"]);
        assert_eq!(p.left_out.len(), 1);
        let m = p.manifest(
            "t",
            "live",
            &SupportOptions {
                logs: true,
                keep_addresses: false,
            },
        );
        assert!(m.contains("b: the package would pass 20 MiB"), "{m}");
    }
}
