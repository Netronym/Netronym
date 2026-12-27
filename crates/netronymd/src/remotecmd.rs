//! `netronymd filter pause|resume|block|unblock|rule`, `netronymd cache ...` and
//! `netronymd querylog clear`: changes to the running server (Pi-hole `pihole enable|disable`,
//! `pihole allow|deny`, `pihole flush`).

use std::io::Write;

use serde_json::{Value, json};

use crate::remote::Server;

pub const FILTER_USAGE: &str = "filter commands for the running server:
  netronymd filter pause [MINUTES]           pause blocking (default 5 minutes)
  netronymd filter resume                    resume blocking
  netronymd filter block NAME [--client C | --group G]
  netronymd filter unblock NAME [--client C | --group G]
                                             block or allow NAME and its subdomains (globally,
                                             or for one client or group)
  netronymd filter rule list|add RULE|remove RULE
                                             the global custom rules";

pub const CACHE_USAGE: &str = "cache commands for the running server:
  netronymd cache show [NAME]                cached records at NAME and the names below it
  netronymd cache delete NAME                remove NAME and everything below it
  netronymd cache flush                      empty the cache";

/// The filter subcommands handled here (the others work on the files).
pub fn is_remote_filter(cmd: &str) -> bool {
    matches!(cmd, "pause" | "resume" | "block" | "unblock" | "rule")
}

fn w(out: &mut dyn Write, s: impl std::fmt::Display) -> Result<(), String> {
    writeln!(out, "{s}").map_err(|e| e.to_string())
}

fn status_line(v: &Value) -> String {
    match (v["active"].as_bool(), v["paused_until"].as_str()) {
        (_, Some(until)) => format!("blocking paused until {until}"),
        (Some(true), None) => "blocking is on".into(),
        _ => "blocking is off (protection switched off in the settings)".into(),
    }
}

pub fn filter(server: &Server, args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let cmd = args.first().map(String::as_str).unwrap_or_default();
    let rest = &args[1.min(args.len())..];
    match cmd {
        "pause" => {
            let minutes: u32 = match rest.first() {
                Some(m) => m
                    .parse()
                    .ok()
                    .filter(|m| *m > 0)
                    .ok_or_else(|| format!("minutes must be a positive number, not {m:?}"))?,
                None => 5,
            };
            let v = server.call(
                "POST",
                "/filtering/pause",
                Some(&json!({ "minutes": minutes })),
            )?;
            w(out, status_line(&v))
        }
        "resume" => {
            let v = server.call("POST", "/filtering/pause", Some(&json!({ "minutes": 0 })))?;
            w(out, status_line(&v))
        }
        "block" | "unblock" => {
            let mut name = None;
            let (mut client, mut group) = (None, None);
            let mut it = rest.iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--client" => client = Some(it.next().ok_or("--client needs a client name")?),
                    "--group" => group = Some(it.next().ok_or("--group needs a group name")?),
                    other if name.is_none() && !other.starts_with('-') => name = Some(other),
                    other => return Err(format!("unknown argument {other}\n\n{FILTER_USAGE}")),
                }
            }
            let name = name.ok_or_else(|| format!("{cmd} needs a name\n\n{FILTER_USAGE}"))?;
            if client.is_some() && group.is_some() {
                return Err("give --client or --group, not both".into());
            }
            let v = server.call(
                "POST",
                "/filtering/rules/quick",
                Some(&json!({ "domain": name, "action": cmd, "client": client, "group": group })),
            )?;
            let place = match (client, group) {
                (Some(c), _) => format!(" for client {c}"),
                (_, Some(g)) => format!(" for group {g}"),
                _ => String::new(),
            };
            match (v["added"].as_str(), v["removed"].as_str()) {
                (Some(r), _) => w(out, format!("added {r}{place}")),
                (_, Some(r)) => w(out, format!("removed {r}{place}")),
                _ => w(out, format!("no change needed{place}")),
            }
        }
        "rule" => {
            let current = server.call("GET", "/filtering/rules", None)?;
            let mut rules: Vec<String> = current["rules"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|r| r.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            match (rest.first().map(String::as_str), rest.get(1)) {
                (Some("list") | None, _) => {
                    for r in &rules {
                        w(out, r)?;
                    }
                    Ok(())
                }
                (Some("add"), Some(rule)) => {
                    if rules.iter().any(|r| r == rule) {
                        return w(out, "the rule is already there");
                    }
                    rules.push(rule.clone());
                    server.call("PUT", "/filtering/rules", Some(&json!({ "rules": rules })))?;
                    w(out, format!("added {rule}"))
                }
                (Some("remove"), Some(rule)) => {
                    let before = rules.len();
                    rules.retain(|r| r != rule);
                    if rules.len() == before {
                        return Err(format!("no global rule {rule:?}"));
                    }
                    server.call("PUT", "/filtering/rules", Some(&json!({ "rules": rules })))?;
                    w(out, format!("removed {rule}"))
                }
                _ => Err(FILTER_USAGE.to_string()),
            }
        }
        _ => Err(FILTER_USAGE.to_string()),
    }
}

pub fn cache(server: &Server, args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let name_path = |n: &str| {
        // The name is one path segment; names have no slashes or spaces worth keeping.
        n.chars()
            .filter(|c| !matches!(c, '/' | '?' | '#' | ' ' | '%'))
            .collect::<String>()
    };
    match (args.first().map(String::as_str), args.get(1)) {
        (Some("flush"), None) => {
            let v = server.call("DELETE", "/cache", None)?;
            w(
                out,
                format!("cache flushed: {} entries removed", v["removed"]),
            )
        }
        (Some("delete"), Some(name)) => {
            server.call("DELETE", &format!("/cache/{}", name_path(name)), None)?;
            w(out, format!("removed {name} and everything below it"))
        }
        (Some("show"), name) => {
            let q = name
                .map(|n| format!("?name={}", name_path(n)))
                .unwrap_or_default();
            let v = server.call("GET", &format!("/cache{q}"), None)?;
            w(
                out,
                format!(
                    "{} ({} entries in all)",
                    v["name"].as_str().unwrap_or("."),
                    v["total_entries"]
                ),
            )?;
            for r in v["records"].as_array().into_iter().flatten() {
                w(
                    out,
                    format!(
                        "  {} {} {}",
                        r["type"].as_str().unwrap_or_default(),
                        r["ttl"],
                        r["rdata"].as_str().unwrap_or_default()
                    ),
                )?;
            }
            for c in v["children"].as_array().into_iter().flatten() {
                w(out, format!("  > {}", c.as_str().unwrap_or_default()))?;
            }
            if v["truncated"].as_bool() == Some(true) {
                w(out, "  (only the first 1000 names)")?;
            }
            Ok(())
        }
        _ => Err(CACHE_USAGE.to_string()),
    }
}

pub fn clear_query_log(server: &Server, out: &mut dyn Write) -> Result<(), String> {
    server.call("DELETE", "/querylog", None)?;
    w(out, "query log cleared")
}
