//! `netronymd user ...`: users in `<data_dir>/auth.json`, edited on the file (Pi-hole
//! `pihole setpassword`), so a lost administrator password can be recovered. A running server
//! picks up the change within seconds.

use std::io::{BufRead, Write};
use std::path::Path;

use netronym_api::auth::permissions::ADMINISTRATORS;
use netronym_api::auth::store::{AuthStore, NewUser, UserChanges};

pub const USAGE: &str = "user commands (on the server's files; a running server picks up changes):
  netronymd user list                        users, their roles and state
  netronymd user passwd NAME [--password-stdin]
                                             set a new password (ends the user's logins)
  netronymd user add NAME [--role ROLE]... [--password-stdin]
                                             a new user (default role: Administrators)
  netronymd user enable|disable NAME
  netronymd user reset-2fa NAME              remove a lost second factor (TOTP)
Without --password-stdin the password is asked for on the terminal.";

fn w(out: &mut dyn Write, s: impl std::fmt::Display) -> Result<(), String> {
    writeln!(out, "{s}").map_err(|e| e.to_string())
}

/// Reads a password: one line from stdin, or twice from the terminal without echo.
fn password(from_stdin: bool) -> Result<String, String> {
    if from_stdin {
        let mut line = String::new();
        std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| e.to_string())?;
        return Ok(line.trim_end_matches(['\r', '\n']).to_string());
    }
    let first = prompt("New password: ")?;
    let again = prompt("Repeat the password: ")?;
    if first != again {
        return Err("the passwords differ".into());
    }
    Ok(first)
}

#[cfg(unix)]
fn prompt(text: &str) -> Result<String, String> {
    use nix::sys::termios::{LocalFlags, SetArg, tcgetattr, tcsetattr};
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|e| format!("no terminal to ask for the password ({e}); use --password-stdin"))?;
    let saved = tcgetattr(&tty).map_err(|e| e.to_string())?;
    let mut quiet = saved.clone();
    quiet.local_flags.remove(LocalFlags::ECHO);
    quiet.local_flags.insert(LocalFlags::ECHONL);
    (&tty)
        .write_all(text.as_bytes())
        .map_err(|e| e.to_string())?;
    tcsetattr(&tty, SetArg::TCSANOW, &quiet).map_err(|e| e.to_string())?;
    let mut line = String::new();
    let read = std::io::BufReader::new(&tty).read_line(&mut line);
    let _ = tcsetattr(&tty, SetArg::TCSANOW, &saved);
    read.map_err(|e| e.to_string())?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

#[cfg(not(unix))]
fn prompt(_: &str) -> Result<String, String> {
    Err("use --password-stdin".into())
}

pub fn run(args: &[String], data_dir: &Path, out: &mut dyn Write) -> Result<(), String> {
    run_with(args, data_dir, out, &password)
}

fn run_with(
    args: &[String],
    data_dir: &Path,
    out: &mut dyn Write,
    password: &dyn Fn(bool) -> Result<String, String>,
) -> Result<(), String> {
    let path = data_dir.join("auth.json");
    let store = || AuthStore::open(&path).map_err(|e| e.to_string());
    let cmd = args.first().map(String::as_str);
    let name = args.get(1).filter(|n| !n.starts_with('-'));
    let flags = &args[2.min(args.len())..];
    let stdin = flags.iter().any(|f| f == "--password-stdin");
    match (cmd, name) {
        (Some("list"), None) => {
            let s = store()?;
            for u in s.users() {
                let mut state = Vec::new();
                if u.disabled {
                    state.push("disabled");
                }
                if u.totp_enabled() {
                    state.push("2FA");
                }
                w(
                    out,
                    format!(
                        "{:<20} {:<30} {}",
                        u.username,
                        u.groups.join(", "),
                        state.join(", ")
                    ),
                )?;
            }
            Ok(())
        }
        (Some("passwd"), Some(n)) => {
            let s = store()?;
            let p = password(stdin)?;
            s.update_user(
                &n.to_ascii_lowercase(),
                UserChanges {
                    password: Some(p),
                    ..UserChanges::default()
                },
            )
            .map_err(|e| e.to_string())?;
            w(out, format!("password of {n} changed; their logins ended"))
        }
        (Some("add"), Some(n)) => {
            let mut roles = Vec::new();
            let mut it = flags.iter();
            while let Some(f) = it.next() {
                match f.as_str() {
                    "--role" => roles.push(it.next().ok_or("--role needs a role")?.clone()),
                    "--password-stdin" => {}
                    other => return Err(format!("unknown argument {other}\n\n{USAGE}")),
                }
            }
            if roles.is_empty() {
                roles.push(ADMINISTRATORS.to_string());
            }
            let s = store()?;
            let p = password(stdin)?;
            let u = s
                .create_user(NewUser {
                    username: n.clone(),
                    display_name: None,
                    password: p,
                    groups: roles,
                    disabled: false,
                    session_timeout_secs: None,
                })
                .map_err(|e| e.to_string())?;
            w(
                out,
                format!("user {} added ({})", u.username, u.groups.join(", ")),
            )
        }
        (Some(c @ ("enable" | "disable" | "reset-2fa")), Some(n)) => {
            let s = store()?;
            let changes = match c {
                "enable" => UserChanges {
                    disabled: Some(false),
                    ..UserChanges::default()
                },
                "disable" => UserChanges {
                    disabled: Some(true),
                    ..UserChanges::default()
                },
                _ => UserChanges {
                    reset_totp: true,
                    ..UserChanges::default()
                },
            };
            s.update_user(&n.to_ascii_lowercase(), changes)
                .map_err(|e| e.to_string())?;
            let done = match c {
                "enable" => "enabled",
                "disable" => "disabled; their logins and tokens ended",
                _ => "second factor removed; their logins ended",
            };
            w(out, format!("{n} {done}"))
        }
        _ => Err(USAGE.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(dir: &Path, args: &[&str]) -> Result<String, String> {
        let mut out = Vec::new();
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        run_with(&args, dir, &mut out, &|_| Ok("a new long password".into()))?;
        Ok(String::from_utf8(out).unwrap())
    }

    #[test]
    fn users_on_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("auth.json");
        let s = AuthStore::open(&file).unwrap();
        s.create_first_admin("admin", None, "first password!")
            .unwrap();
        drop(s);
        assert!(call(dir.path(), &["list"]).unwrap().contains("admin"));

        call(dir.path(), &["passwd", "Admin"]).unwrap();
        let s = AuthStore::open(&file).unwrap();
        assert!(s.check_password("admin", "a new long password").is_ok());
        assert!(s.check_password("admin", "first password!").is_err());

        assert!(
            call(
                dir.path(),
                &["add", "viewer", "--role", "DNS Administrators"]
            )
            .unwrap()
            .contains("DNS Administrators")
        );
        assert!(call(dir.path(), &["add", "viewer"]).is_err(), "exists");
        assert!(call(dir.path(), &["add", "x", "--role", "Nope"]).is_err());
        call(dir.path(), &["disable", "viewer"]).unwrap();
        assert!(call(dir.path(), &["list"]).unwrap().contains("disabled"));
        call(dir.path(), &["enable", "viewer"]).unwrap();
        // The last administrator cannot be disabled.
        assert!(call(dir.path(), &["disable", "admin"]).is_err());
        call(dir.path(), &["reset-2fa", "admin"]).unwrap();
        assert!(call(dir.path(), &["passwd", "nobody"]).is_err());
        assert!(call(dir.path(), &["frobnicate"]).is_err());
    }
}
