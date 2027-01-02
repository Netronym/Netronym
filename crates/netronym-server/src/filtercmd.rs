//! `netronymd filter ...`: filter list status and refresh, checking how a name would be
//! filtered, and the blocked services catalog.

use std::io::Write;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use netronym_client::http::HttpSettings;
use netronym_client::{Ipv6Mode, SystemResolver, TlsSettings};
use netronym_filter::{ClientInfo, ListMode, Reason};
use netronym_proto::Rtype;

use crate::Config;
use crate::filterlists::{ListStore, RefreshOutcome, build};

pub const USAGE: &str = "filter commands:
  netronymd filter lists                     filter lists and the state of their copies
  netronymd filter refresh [ID...]           download the lists now (all enabled lists by default)
  netronymd filter check NAME [TYPE] [--client IP] [--client-id ID]
                                             how a query would be filtered (default type A)
  netronymd filter services [TEXT]           blocked services that can be used in settings

A running server refreshes the lists itself (update_interval_hours) and picks up copies
refreshed here at its next reload. Pausing, blocking and rules: see the commands for the
running server.";

fn ago(secs: u64) -> String {
    if secs == 0 {
        return "never".into();
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    match now.saturating_sub(secs) {
        s if s < 120 => format!("{s} s ago"),
        s if s < 7200 => format!("{} min ago", s / 60),
        s if s < 172_800 => format!("{} h ago", s / 3600),
        s => format!("{} days ago", s / 86_400),
    }
}

pub fn run(config: &Config, args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let io = |e: std::io::Error| e.to_string();
    // So `services` and `check` see the downloaded catalog, and lists their catalog mirrors.
    let catalog = crate::catalog::CatalogService::new(&config.data_dir, &config.catalog);
    catalog.install_services();
    let link = Arc::new(crate::filterlists::CatalogLink::default());
    link.set(catalog);
    let store = ListStore::new(&config.data_dir, &config.filtering)?.with_catalog(link);
    match args.first().map(String::as_str) {
        Some("lists") => {
            if store.lists().is_empty() {
                writeln!(out, "no filter lists configured").map_err(io)?;
            }
            for l in store.lists() {
                let meta = store
                    .meta(l.id)
                    .filter(|m| m.source == l.url)
                    .unwrap_or_default();
                let name = l
                    .name
                    .clone()
                    .or(meta.title.clone())
                    .unwrap_or_else(|| crate::filterlists::list_label(l));
                writeln!(
                    out,
                    "{:>4} {:<5} {:<8}{:<6} {:>8} rules  updated {:<12} checked {:<12} {name}",
                    l.id,
                    format!("{:?}", l.kind).to_lowercase(),
                    if l.enabled { "enabled" } else { "disabled" },
                    if l.mode == ListMode::Trial {
                        " trial"
                    } else {
                        ""
                    },
                    meta.rule_lines,
                    ago(meta.updated),
                    ago(meta.checked),
                )
                .map_err(io)?;
                if let Some(e) = &meta.error {
                    writeln!(out, "     last refresh failed: {e}").map_err(io)?;
                }
                if let Some(from) = &meta.served_from {
                    writeln!(
                        out,
                        "     copy from mirror {} since {} ({})",
                        crate::filterlists::mirrors::host_of(from),
                        ago(meta.fallback_since),
                        meta.url_error
                            .as_deref()
                            .unwrap_or("the list's own address failed")
                    )
                    .map_err(io)?;
                }
            }
            Ok(())
        }
        Some("refresh") => {
            let ids: Vec<u32> = args[1..]
                .iter()
                .map(|a| a.parse().map_err(|_| format!("invalid list id {a:?}")))
                .collect::<Result<_, _>>()?;
            let http = HttpSettings {
                tls: TlsSettings::system(),
                resolver: Arc::new(SystemResolver),
                // IPv4: hosts without an IPv6 route would otherwise fail (no fallback yet).
                ipv6_mode: Ipv6Mode::Disabled,
                proxy: None,
                timeout: Duration::from_secs(120),
                max_size: store.max_size(),
                user_agent: format!("Netronym/{}", env!("CARGO_PKG_VERSION")),
            };
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(io)?;
            let only = (!ids.is_empty()).then_some(ids.as_slice());
            let report = rt.block_on(store.refresh(&http, true, only));
            let mut failed = false;
            for (id, outcome) in report {
                let text = match outcome {
                    RefreshOutcome::Updated { rule_lines } => {
                        format!("updated, {rule_lines} rules")
                    }
                    RefreshOutcome::Unchanged => "unchanged".into(),
                    RefreshOutcome::Skipped => "skipped".into(),
                    RefreshOutcome::Failed(e) => {
                        failed = true;
                        format!("failed: {e}")
                    }
                };
                writeln!(out, "{id:>4} {text}").map_err(io)?;
            }
            if failed {
                Err("some lists failed to refresh".into())
            } else {
                Ok(())
            }
        }
        Some("check") => check(config, &store, &args[1..], out),
        Some("services") => {
            let filter = args.get(1).map(|s| s.to_lowercase());
            let services = netronym_filter::services::with_custom(
                &netronym_filter::services::catalog(),
                &config.filtering.config.services,
            )?;
            for s in services.values() {
                if filter.as_ref().is_none_or(|f| {
                    s.id.contains(f.as_str()) || s.name.to_lowercase().contains(f.as_str())
                }) {
                    let marker = s.custom.map_or("", |k| k.as_str());
                    writeln!(out, "{:<24} {:<28} {:<16} {marker}", s.id, s.name, s.group)
                        .map_err(io)?;
                }
            }
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

/// A readable name for a rule's list id.
fn list_label(config: &Config, id: u32) -> String {
    use netronym_filter::check::{HOSTS_LIST, REWRITES_LIST, SERVICES_LIST};
    use netronym_filter::filtering::{CLIENT_RULES, GROUP_RULES};
    let f = &config.filtering;
    match id {
        0 => "custom rules".into(),
        SERVICES_LIST => "blocked services".into(),
        REWRITES_LIST => "rewrites".into(),
        HOSTS_LIST => "hosts file".into(),
        i if i >= CLIENT_RULES => {
            let name = f
                .config
                .clients
                .get((i - CLIENT_RULES) as usize)
                .map_or("?", |c| c.name.as_str());
            format!("custom rules of client {name:?}")
        }
        i if i >= GROUP_RULES => {
            let name = f
                .config
                .groups
                .get((i - GROUP_RULES) as usize)
                .map_or("?", |g| g.name.as_str());
            format!("custom rules of group {name:?}")
        }
        i => match f.lists.iter().find(|l| l.id == i) {
            Some(l) => format!("list {i}, {}", crate::filterlists::list_label(l)),
            None => format!("list {i}"),
        },
    }
}

fn check(
    config: &Config,
    store: &ListStore,
    args: &[String],
    out: &mut dyn Write,
) -> Result<(), String> {
    let io = |e: std::io::Error| e.to_string();
    let mut positional = Vec::new();
    let (mut ip, mut client_id): (Option<IpAddr>, Option<String>) = (None, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--client" => {
                ip = Some(
                    it.next()
                        .and_then(|v| v.parse().ok())
                        .ok_or("--client needs an IP address")?,
                )
            }
            "--client-id" => {
                client_id = Some(it.next().ok_or("--client-id needs a ClientID")?.clone())
            }
            _ => positional.push(a.clone()),
        }
    }
    let name = positional.first().ok_or(USAGE)?;
    let qtype = match positional.get(1) {
        Some(t) => Rtype::from_mnemonic(t).ok_or_else(|| format!("unknown type {t:?}"))?,
        None => Rtype::A,
    };
    let filtering = build(&config.filtering, store)?;
    let info = ClientInfo {
        ip,
        client_id: client_id.as_deref(),
        mac: None,
        name: None,
    };
    let eff = filtering.identify(&info);
    writeln!(
        out,
        "client: {}  group: {}",
        eff.client.as_deref().unwrap_or("-"),
        eff.group.as_deref().unwrap_or("-")
    )
    .map_err(io)?;
    let v = filtering.decide(eff, &info, name, qtype, jiff::Timestamp::now());
    let verdict = match v.reason {
        Reason::NotFiltered => "not filtered",
        Reason::AllowList => "allowed",
        Reason::BlockList => "blocked",
        Reason::BlockedService => "blocked (service)",
        Reason::RewrittenRule | Reason::Rewritten => "rewritten",
        Reason::RewrittenHosts => "answered from a hosts file",
        Reason::SafeSearch => "safe search",
    };
    writeln!(out, "{name} {qtype}: {verdict}").map_err(io)?;
    for r in &v.rules {
        writeln!(out, "  rule ({}): {}", list_label(config, r.list), r.text).map_err(io)?;
    }
    if let Some(s) = &v.service {
        writeln!(out, "  service: {s}").map_err(io)?;
    }
    if let Some(c) = &v.cname {
        writeln!(out, "  CNAME {c}").map_err(io)?;
    }
    for a in &v.addresses {
        writeln!(out, "  address {a}").map_err(io)?;
    }
    for n in &v.names {
        writeln!(out, "  name {n}").map_err(io)?;
    }
    if let Some(rw) = &v.rewrite {
        writeln!(out, "  answer {}", rw.rcode).map_err(io)?;
        for (t, d) in &rw.records {
            writeln!(out, "  {t} {d}").map_err(io)?;
        }
    }
    Ok(())
}
