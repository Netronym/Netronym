//! The host and process (Pi-hole `/info/system`, `/info/host`; AdGuard Home `/status`): uptime,
//! load, memory and disk space. Linux reads `/proc`; elsewhere the host values are absent.

use std::path::Path;
use std::time::Instant;

use serde::Serialize;

/// The process and the host it runs on.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct HostInfo {
    pub hostname: Option<String>,
    pub os: String,
    pub arch: String,
    pub cpus: usize,
    pub host_uptime_secs: Option<u64>,
    /// 1, 5 and 15 minute load averages.
    pub load: Option<[f64; 3]>,
    pub memory_total_bytes: Option<u64>,
    pub memory_available_bytes: Option<u64>,
    /// The server's resident memory.
    pub process_memory_bytes: Option<u64>,
    /// Free and total space where `data_dir` is.
    pub disk_free_bytes: Option<u64>,
    pub disk_total_bytes: Option<u64>,
}

/// The top level of `dir`: its path, then each entry with its size (a folder ends in `/`).
pub fn listing(dir: &Path) -> String {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return format!("{}: cannot read", dir.display());
    };
    let mut lines: Vec<String> = entries
        .flatten()
        .map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            match e.metadata() {
                Ok(m) if m.is_dir() => format!("{name}/"),
                Ok(m) => format!("{name}  {} bytes", m.len()),
                Err(_) => name,
            }
        })
        .collect();
    lines.sort();
    format!("{}\n{}", dir.display(), lines.join("\n"))
}

/// The newest `netronym*.log` in `dir`.
pub fn newest_log_file(dir: &Path) -> Option<std::path::PathBuf> {
    std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter(|e| {
            let n = e.file_name();
            let n = n.to_string_lossy();
            n.starts_with("netronym") && n.ends_with(".log")
        })
        .max_by_key(|e| e.metadata().and_then(|m| m.modified()).ok())
        .map(|e| e.path())
}

/// When the process started (set at first use, early in `main`).
pub fn started() -> Instant {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    *START.get_or_init(Instant::now)
}

fn read(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// `MemTotal: 16316152 kB` → bytes.
fn meminfo_value(text: &str, key: &str) -> Option<u64> {
    text.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))
        .and_then(|v| v.split_whitespace().next()?.parse::<u64>().ok())
        .map(|kb| kb * 1024)
}

fn parse_load(text: &str) -> Option<[f64; 3]> {
    let mut it = text.split_whitespace().map(|v| v.parse::<f64>().ok());
    Some([it.next()??, it.next()??, it.next()??])
}

impl HostInfo {
    pub fn read(data_dir: &Path) -> HostInfo {
        let meminfo = read("/proc/meminfo").unwrap_or_default();
        let status = read("/proc/self/status").unwrap_or_default();
        let (free, total) = disk_space(data_dir).unzip();
        HostInfo {
            hostname: read("/proc/sys/kernel/hostname")
                .or_else(|| read("/etc/hostname"))
                .map(|h| h.trim().to_string())
                .filter(|h| !h.is_empty()),
            os: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
            cpus: std::thread::available_parallelism().map_or(1, |n| n.get()),
            host_uptime_secs: read("/proc/uptime")
                .and_then(|u| u.split_whitespace().next()?.parse::<f64>().ok())
                .map(|s| s as u64),
            load: read("/proc/loadavg").as_deref().and_then(parse_load),
            memory_total_bytes: meminfo_value(&meminfo, "MemTotal"),
            memory_available_bytes: meminfo_value(&meminfo, "MemAvailable"),
            process_memory_bytes: meminfo_value(&status, "VmRSS"),
            disk_free_bytes: free,
            disk_total_bytes: total,
        }
    }
}

/// Free (for unprivileged users) and total bytes of the file system holding `path`.
pub fn disk_space(path: &Path) -> Option<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        let s = nix::sys::statvfs::statvfs(path).ok()?;
        let unit = s.fragment_size();
        #[allow(clippy::useless_conversion)]
        Some((
            u64::from(s.blocks_available()) * unit,
            u64::from(s.blocks()) * unit,
        ))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        None
    }
}

/// The total size of the files under `path` (one level of directories deep is enough for the
/// zone store and filter lists; deeper levels are summed too).
pub fn tree_size(path: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    std::fs::read_dir(path)
        .map(|rd| rd.flatten().map(|e| tree_size(&e.path())).sum())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing() {
        let mem = "MemTotal:       16316152 kB\nMemFree:  100 kB\nMemAvailable:    8000000 kB\n";
        assert_eq!(meminfo_value(mem, "MemTotal"), Some(16316152 * 1024));
        assert_eq!(meminfo_value(mem, "MemAvailable"), Some(8_000_000 * 1024));
        assert_eq!(meminfo_value(mem, "Mem"), None);
        assert_eq!(
            parse_load("0.52 0.58 0.59 2/1234 5678\n"),
            Some([0.52, 0.58, 0.59])
        );
        assert_eq!(parse_load("x"), None);
    }

    #[test]
    fn reads_this_host() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("a"), [0u8; 100]).unwrap();
        std::fs::write(dir.path().join("sub/b"), [0u8; 50]).unwrap();
        assert_eq!(tree_size(dir.path()), 150);
        let h = HostInfo::read(dir.path());
        assert!(h.cpus >= 1);
        if cfg!(target_os = "linux") {
            assert!(h.memory_total_bytes.is_some() && h.process_memory_bytes.is_some());
            let (free, total) = (h.disk_free_bytes.unwrap(), h.disk_total_bytes.unwrap());
            assert!(free <= total && total > 0);
        }
    }
}
