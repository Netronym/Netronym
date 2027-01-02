//! `netronymd querylog`: reads the query log beside a running server (Pi-hole `pihole -t`).

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use netronym_stats::{LogReader, LogRow, Search};

pub const USAGE: &str = "\
netronymd querylog tail [-n N] [-f] [--client C] [--group G] [--name PART] [--kind KIND]
  prints the newest N queries (default 20), oldest first; -f keeps printing new ones
  (Ctrl-C stops). KIND: blocked, allowed, filtered, cached, recursive, authoritative, ...
  C and G: exactly, or a pattern with * and ?.";

/// Runs `querylog ARGS` against the query log in `data_dir`.
pub fn run(args: &[String], data_dir: &Path, out: &mut dyn Write) -> Result<(), String> {
    let mut it = args.iter();
    match it.next().map(String::as_str) {
        Some("tail") => {}
        Some(other) => return Err(format!("unknown querylog command {other}\n\n{USAGE}")),
        None => return Err(USAGE.to_string()),
    }
    let mut lines = 20u32;
    let mut follow = false;
    let mut search = Search::default();
    while let Some(a) = it.next() {
        let mut value = |what: &str| {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{a} needs {what}"))
        };
        match a.as_str() {
            "-n" => {
                lines = value("a number")?
                    .parse()
                    .map_err(|_| "-n needs a number".to_string())?
            }
            "-f" | "--follow" => follow = true,
            "--client" => search.client = Some(value("an address or name")?),
            "--group" => search.group = Some(value("a group")?),
            "--name" => search.name = Some(value("a name")?),
            "--kind" => search.kind = Some(value("a kind")?),
            other => return Err(format!("unknown argument {other}\n\n{USAGE}")),
        }
    }
    let reader = LogReader::open(data_dir).map_err(|e| format!("query log: {e}"))?;
    search.limit = Some(lines.clamp(1, 1000));
    let page = reader.search(&search)?;
    let mut last = page.entries.first().map_or(0, |e| e.id);
    print_rows(out, page.entries.iter().rev())?;
    if !follow {
        return Ok(());
    }
    if last == 0 {
        // Start after the newest entry whatever the filters, so old ones are not printed.
        last = reader
            .search(&Search {
                limit: Some(1),
                ..Search::default()
            })?
            .entries
            .first()
            .map_or(0, |e| e.id);
    }
    loop {
        std::thread::sleep(Duration::from_millis(500));
        let page = reader.search(&Search {
            after: Some(last),
            limit: Some(1000),
            ..search.clone()
        })?;
        if let Some(e) = page.entries.first() {
            last = e.id;
        }
        print_rows(out, page.entries.iter().rev())?;
    }
}

fn print_rows<'a>(
    out: &mut dyn Write,
    rows: impl Iterator<Item = &'a LogRow>,
) -> Result<(), String> {
    for r in rows {
        writeln!(out, "{}", format_row(r)).map_err(|e| e.to_string())?;
    }
    out.flush().map_err(|e| e.to_string())
}

/// `time client(name)[clientid] protocol qtype qname -> kind rcode [reason rule] answer (upstream)`.
pub fn format_row(r: &LogRow) -> String {
    let time = jiff::Timestamp::from_millisecond(r.time_ms)
        .map(|t| {
            t.to_zoned(jiff::tz::TimeZone::system())
                .strftime("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_default();
    let mut client = match &r.client_name {
        Some(n) => format!("{}({n})", r.client),
        None => r.client.clone(),
    };
    if let Some(id) = &r.dns_client_id {
        client.push_str(&format!("[{id}]"));
    }
    let mut s = format!(
        "{time} {client} {} {} {} -> {} {}",
        r.protocol,
        r.qtype,
        r.qname,
        r.kind.as_str(),
        r.rcode
    );
    if let Some(rule) = &r.rule {
        s.push_str(&format!(" [{rule}]"));
    } else if let Some(reason) = &r.reason {
        s.push_str(&format!(" [{reason}]"));
    }
    if let Some(a) = &r.answer {
        s.push(' ');
        s.push_str(a);
    }
    if let Some(u) = &r.upstream {
        s.push_str(&format!(" ({u})"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use netronym_stats::Kind;

    #[test]
    fn row_text() {
        let r = LogRow {
            id: 1,
            time_ms: 0,
            client: "192.0.2.1".into(),
            client_name: Some("Tablet".into()),
            persistent: false,
            dns_client_id: None,
            group: None,
            protocol: "udp".into(),
            qname: "ads.test".into(),
            qtype: "A".into(),
            rcode: "NOERROR".into(),
            kind: Kind::Blocked,
            reason: Some("block_list".into()),
            rule: Some("||ads.test^".into()),
            list: Some(0),
            service: None,
            answer: Some("A 0.0.0.0".into()),
            elapsed_us: 10,
            upstream: None,
            dnssec: None,
            node: None,
        };
        let s = format_row(&r);
        assert!(
            s.ends_with(
                "192.0.2.1(Tablet) udp A ads.test -> blocked NOERROR [||ads.test^] A 0.0.0.0"
            ),
            "{s}"
        );
    }

    #[test]
    fn arguments() {
        let dir = tempfile::tempdir().unwrap();
        let mut out = Vec::new();
        assert!(run(&[], dir.path(), &mut out).is_err());
        assert!(run(&["tail".into(), "-n".into()], dir.path(), &mut out).is_err());
        let e = run(&["tail".into(), "--group".into()], dir.path(), &mut out).unwrap_err();
        assert!(e.contains("--group needs"), "{e}");
        // No query log yet.
        assert!(run(&["tail".into()], dir.path(), &mut out).is_err());
    }
}
