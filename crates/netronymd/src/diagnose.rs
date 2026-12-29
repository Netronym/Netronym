//! `netronymd diagnose`: a support report to attach to a bug report (Pi-hole's debug log,
//! AdGuard Home's "Copy diagnostics"). Secrets in the configuration are replaced by `********`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const USAGE: &str = "netronymd [-c FILE] diagnose [-o FILE] [--no-logs] [--lines N]
  prints a support report: version and system, the configuration with secrets removed, whether
  the server answers DNS, the data directory and the end of the newest log file (which can
  contain client addresses and names; --no-logs leaves it out). -o writes it to a file.";

const REDACTED: &str = "********";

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
            Ok(t) => redacted_config(t),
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
            Some(addr) => match crate::health::ask(addr, Duration::from_secs(2)) {
                Ok(()) => format!("DNS on {addr}: answers"),
                Err(e) => format!("DNS on {addr}: NO ANSWER ({e})"),
            },
            None => "DNS: no plain listener to ask".into(),
        });
    }
    section("checks", &checks.join("\n"));
    if let Ok(c) = &config {
        section("data directory", &listing(&c.data_dir));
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

/// The configuration with the values of secret-looking keys, credentials in URLs and HTTP
/// header values replaced.
pub fn redacted_config(text: &str) -> String {
    match toml::from_str::<toml::Table>(text) {
        Ok(mut t) => {
            redact_table(&mut t, false);
            toml::to_string(&t).unwrap_or_else(|e| format!("cannot show: {e}"))
        }
        Err(e) => format!("cannot parse ({e}); not shown"),
    }
}

fn secret_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    [
        "secret",
        "password",
        "passwd",
        "token",
        "psk",
        "private",
        "credential",
        "api_key",
        "webhook_url",
    ]
    .iter()
    .any(|s| k.contains(s))
}

fn redact_table(t: &mut toml::Table, all: bool) {
    for (k, v) in t.iter_mut() {
        redact_value(v, all || secret_key(k) || k.eq_ignore_ascii_case("headers"));
    }
}

fn redact_value(v: &mut toml::Value, secret: bool) {
    match v {
        toml::Value::Table(t) => redact_table(t, secret),
        toml::Value::Array(a) => a.iter_mut().for_each(|v| redact_value(v, secret)),
        toml::Value::String(s) if secret => *s = REDACTED.into(),
        toml::Value::String(s) => {
            if let Some(clean) = url_without_credentials(s) {
                *s = clean;
            }
        }
        _ if secret => *v = toml::Value::String(REDACTED.into()),
        _ => {}
    }
}

/// `https://user:pass@host/x` becomes `https://********@host/x`.
fn url_without_credentials(s: &str) -> Option<String> {
    let (scheme, rest) = s.split_once("://")?;
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let at = rest[..authority_end].rfind('@')?;
    Some(format!("{scheme}://{REDACTED}{}", &rest[at..]))
}

fn listing(dir: &Path) -> String {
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

fn log_tail(dir: &Path, lines: usize) -> String {
    let newest = std::fs::read_dir(dir).ok().and_then(|entries| {
        entries
            .flatten()
            .filter(|e| {
                let n = e.file_name();
                let n = n.to_string_lossy();
                n.starts_with("netronym") && n.ends_with(".log")
            })
            .max_by_key(|e| e.metadata().and_then(|m| m.modified()).ok())
    });
    let Some(file) = newest else {
        return format!("no log files in {}", dir.display());
    };
    match std::fs::read_to_string(file.path()) {
        Ok(text) => {
            let all: Vec<&str> = text.lines().collect();
            let start = all.len().saturating_sub(lines);
            format!("{}\n{}", file.path().display(), all[start..].join("\n"))
        }
        Err(e) => format!("{}: {e}", file.path().display()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_removed() {
        let text = r#"
listen = ["0.0.0.0:53"]
forwarders = ["https://user:hunter2@dns.example/dns-query", "1.1.1.1"]
[http]
cookie_secret = "abc"
[proxy]
address = "proxy.example:1080"
password = "p"
[[tsig_key]]
name = "k"
secret = "c2VjcmV0"
[log_export.http]
url = "https://logs.example/in"
headers = { Authorization = "Bearer xyz" }
[cluster]
shared_secret = 12345
[[runtime_clients.source]]
name = "fw"
type = "opnsense"
url = "https://192.0.2.1"
api_key = "opn-key"
api_secret = "opn-secret"
[[runtime_clients.source]]
name = "udm"
type = "unifi"
url = "https://192.0.2.2"
username = "ro"
password = "unifi-pass"
[[runtime_clients.source]]
name = "dns"
type = "technitium"
url = "http://192.0.2.3:5380"
token = "tech-token"
"#;
        let out = redacted_config(text);
        for secret in [
            "hunter2",
            "abc",
            "\"p\"",
            "c2VjcmV0",
            "Bearer xyz",
            "12345",
            "opn-key",
            "opn-secret",
            "unifi-pass",
            "tech-token",
        ] {
            assert!(!out.contains(secret), "{secret} left in:\n{out}");
        }
        assert!(
            out.contains("https://********@dns.example/dns-query"),
            "{out}"
        );
        assert!(
            out.contains("proxy.example:1080") && out.contains("1.1.1.1"),
            "{out}"
        );
        assert!(out.contains("https://logs.example/in"), "{out}");
    }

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
