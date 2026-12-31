//! `netronymd support-package`: the support package (see `netronym_api::support`) from the
//! running server, or built from the files when the server cannot be asked.

use std::io::Write;
use std::path::{Path, PathBuf};

use netronym_api::support::{SupportOptions, build_offline};

pub const USAGE: &str =
    "netronymd [-c FILE] support-package [-o FILE] [--no-logs] [--keep-addresses] [--offline]
  writes a .tar.gz for a bug report: version, the configuration with secrets removed, checks,
  probes, certificates, watchdog dumps, counts and the end of the log (IP and MAC addresses in
  log lines are replaced by labels unless --keep-addresses; --no-logs leaves the log out). It
  asks the running server; when that is not possible, or with --offline, it is built from the
  files and says so. Host and domain names in log lines stay: review the package before you
  attach it. -o names the file (default netronym-support-<time>.tar.gz here).";

#[derive(Debug)]
struct Options {
    out: Option<PathBuf>,
    logs: bool,
    keep_addresses: bool,
    offline: bool,
}

fn options(args: &[String]) -> Result<Options, String> {
    let mut o = Options {
        out: None,
        logs: true,
        keep_addresses: false,
        offline: false,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-o" | "--output" => o.out = Some(it.next().ok_or("-o needs a file")?.into()),
            "--no-logs" => o.logs = false,
            "--keep-addresses" => o.keep_addresses = true,
            "--offline" => o.offline = true,
            other => {
                return Err(format!(
                    "support-package: unknown argument {other}\n{USAGE}"
                ));
            }
        }
    }
    Ok(o)
}

pub fn run(config_path: &Path, args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let o = options(args)?;
    let opts = SupportOptions {
        logs: o.logs,
        keep_addresses: o.keep_addresses,
    };
    let mut why = None;
    let mut live = None;
    if !o.offline {
        let asked = netronym_server::Config::from_file(config_path)
            .map_err(|e| e.to_string())
            .and_then(|config| crate::remote::Server::from_config(&config))
            .and_then(|server| {
                server.download(
                    "POST",
                    &format!(
                        "/system/support-package?logs={}&addresses={}",
                        o.logs,
                        if o.keep_addresses {
                            "keep"
                        } else {
                            "pseudonymize"
                        }
                    ),
                )
            });
        match asked {
            Ok(p) => live = Some(p),
            Err(e) => {
                writeln!(
                    out,
                    "the running server could not be asked ({e}); writing an offline package"
                )
                .map_err(|e| e.to_string())?;
                why = Some(e);
            }
        }
    }
    let (bytes, name, mode) = match live {
        Some((bytes, name)) => (bytes, name, "live"),
        None => {
            let (bytes, name) = build_offline(config_path, &opts, why.as_deref())?;
            (bytes, name, "offline")
        }
    };
    let path = o.out.unwrap_or_else(|| PathBuf::from(name));
    std::fs::write(&path, &bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    writeln!(
        out,
        "wrote {} ({} KiB, {mode}). Review it before attaching it: MANIFEST.txt lists what is inside.",
        path.display(),
        bytes.len().div_ceil(1024)
    )
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn arguments() {
        let o = options(&args(&[
            "-o",
            "x.tar.gz",
            "--no-logs",
            "--keep-addresses",
            "--offline",
        ]))
        .unwrap();
        assert_eq!(o.out, Some(PathBuf::from("x.tar.gz")));
        assert!(!o.logs && o.keep_addresses && o.offline);
        let d = options(&[]).unwrap();
        assert!(d.logs && !d.keep_addresses && !d.offline && d.out.is_none());
        assert!(options(&args(&["-o"])).is_err());
        assert!(
            options(&args(&["--bogus"]))
                .unwrap_err()
                .contains("unknown argument")
        );
    }

    #[test]
    fn a_server_that_cannot_be_reached_gives_an_offline_package_with_the_reason() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("netronym.toml");
        let data = dir.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(
            &config,
            format!("listen = [\"127.0.0.1:9\"]\ndata_dir = {data:?}\n[http]\nlisten = [\"127.0.0.1:9\"]\n"),
        )
        .unwrap();
        let target = dir.path().join("out.tar.gz");
        let mut out = Vec::new();
        run(&config, &args(&["-o", target.to_str().unwrap()]), &mut out).unwrap();
        let said = String::from_utf8(out).unwrap();
        assert!(
            said.contains("could not be asked") && said.contains("writing an offline package"),
            "{said}"
        );
        assert!(
            said.contains("offline). Review it before attaching it"),
            "{said}"
        );
        assert!(target.metadata().unwrap().len() > 100);
    }
}
