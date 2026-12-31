//! `netronymd diagnose`: a support report to attach to a bug report (Pi-hole's debug log,
//! AdGuard Home's "Copy diagnostics"). Secrets in the configuration are replaced by `********`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const USAGE: &str = "netronymd [-c FILE] diagnose [-o FILE] [--no-logs] [--lines N]
  prints a support report: version and system, the configuration with secrets removed, whether
  the server answers DNS, the data directory and the end of the newest log file (which can
  contain client addresses and names; --no-logs leaves it out). -o writes it to a file.";

struct Options {
    out: Option<PathBuf>,
    logs: bool,
    lines: usize,
}

fn options(args: &[String]) -> Result<Options, String> {
    let mut o = Options {
        out: None,
        logs: true,
        lines: 200,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-o" | "--output" => o.out = Some(it.next().ok_or("-o needs a file")?.into()),
            "--no-logs" => o.logs = false,
            "--lines" => {
                o.lines = it
                    .next()
                    .and_then(|n| n.parse().ok())
                    .ok_or("--lines needs a number")?;
            }
            other => return Err(format!("diagnose: unknown argument {other}\n{USAGE}")),
        }
    }
    Ok(o)
}

pub fn run(config_path: &Path, args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let o = options(args)?;
    let report = report(config_path, &o);
    match &o.out {
        Some(path) => {
            std::fs::write(path, report).map_err(|e| format!("{}: {e}", path.display()))?;
            writeln!(out, "wrote {}", path.display()).map_err(|e| e.to_string())
        }
        None => out.write_all(report.as_bytes()).map_err(|e| e.to_string()),
    }
}

/// The report as the web UI's download gives it (the last 200 log lines).
pub fn report_for_api(config_path: &Path, logs: bool) -> String {
    report(
        config_path,
        &Options {
            out: None,
            logs,
            lines: 200,
        },
    )
}

fn report(config_path: &Path, o: &Options) -> String {
    let mut r = String::new();
    let mut section = |title: &str, body: &str| {
        r.push_str(&format!("===== {title} =====\n{}\n\n", body.trim_end()));
    };
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    section(
        "netronym",
        &format!(
            "version: {}\nsystem: {} {} (kernel {})\ntime: {}\nconfig: {}",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH,
            kernel.trim(),
            jiff::Timestamp::now(),
            config_path.display()
        ),
    );
    let text = std::fs::read_to_string(config_path);
    section(
        "configuration (secrets removed)",
        &match &text {
            Ok(t) => netronym_server::redact::config(t).0,
            Err(e) => format!("cannot read: {e}"),
        },
    );
    let config = netronym_server::Config::from_file(config_path);
    let mut checks = Vec::new();
    match &config {
        Ok(_) => checks.push("configuration: valid".to_string()),
        Err(e) => checks.push(format!("configuration: INVALID: {e}")),
    }
    if let Ok(c) = &config {
        checks.push(match crate::health::target(&c.listen) {
            Some(addr) => match crate::health::ask(
                addr,
                &crate::health::name(&c.data_dir),
                Duration::from_secs(2),
            ) {
                Ok(()) => format!("DNS on {addr}: answers"),
                Err(e) => format!("DNS on {addr}: NO ANSWER ({e})"),
            },
            None => "DNS: no plain listener to ask".into(),
        });
    }
    section("checks", &checks.join("\n"));
    if let Ok(c) = &config {
        section(
            "data directory",
            &netronym_server::system::listing(&c.data_dir),
        );
        if o.logs {
            section(
                &format!("log (last {} lines)", o.lines),
                &match &c.log.dir {
                    Some(dir) => log_tail(dir, o.lines),
                    None => "[log] dir is not set: the log goes to standard output (journalctl -u netronym)".into(),
                },
            );
        }
    }
    r
}

fn log_tail(dir: &Path, lines: usize) -> String {
    let newest = netronym_server::system::newest_log_file(dir);
    let Some(file) = newest else {
        return format!("no log files in {}", dir.display());
    };
    match std::fs::read_to_string(&file) {
        Ok(text) => {
            let all: Vec<&str> = text.lines().collect();
            let start = all.len().saturating_sub(lines);
            format!("{}\n{}", file.display(), all[start..].join("\n"))
        }
        Err(e) => format!("{}: {e}", file.display()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_has_every_section() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let logs = dir.path().join("logs");
        std::fs::create_dir_all(&logs).unwrap();
        std::fs::write(logs.join("netronym.2026-01-01.log"), "old\n").unwrap();
        std::thread::sleep(Duration::from_millis(20));
        let body: String = (1..=5).map(|i| format!("line {i}\n")).collect();
        std::fs::write(logs.join("netronym.2026-01-02.log"), body).unwrap();
        let config = dir.path().join("netronym.toml");
        std::fs::write(
            &config,
            format!(
                "listen = [\"127.0.0.1:9\"]\ndata_dir = {:?}\ncookie_secret = \"zzz\"\n[log]\ndir = {:?}\n",
                data, logs
            ),
        )
        .unwrap();
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("zones.db"), "x").unwrap();
        let args: Vec<String> = ["--lines", "2"].iter().map(|s| s.to_string()).collect();
        let mut out = Vec::new();
        run(&config, &args, &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains(env!("CARGO_PKG_VERSION")), "{out}");
        assert!(out.contains("configuration: valid"), "{out}");
        assert!(out.contains("NO ANSWER"), "{out}");
        assert!(out.contains("zones.db  1 bytes"), "{out}");
        assert!(
            out.contains("line 4\nline 5") && !out.contains("line 3"),
            "{out}"
        );
        assert!(!out.contains("zzz") && !out.contains("old"), "{out}");

        let args: Vec<String> = ["--no-logs"].iter().map(|s| s.to_string()).collect();
        let mut out = Vec::new();
        run(&config, &args, &mut out).unwrap();
        assert!(!String::from_utf8(out).unwrap().contains("line 5"));
    }
}
