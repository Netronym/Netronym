//! Query log export: every logged query as one JSON
//! object, to a file, an HTTP endpoint and/or syslog.
//!
//! Derived from Technitium DNS Server `Apps/LogExporterApp/*` (GPL-3.0), translated to Rust and
//! modified. Its files also carry the copyright of Zafer Balkan (see NOTICE).
//!
//! ```toml
//! [log_export]
//! queue = 100000                       # entries waiting; when full, new ones are dropped
//! [log_export.file]
//! path = "/var/log/netronym/queries.jsonl"   # JSON Lines, relative to this file
//! max_size_mb = 100                    # then renamed to .1 (older ones shift up)
//! keep = 5                             # rotated files kept
//! [log_export.http]
//! url = "https://collector.example/dns"    # POSTs a JSON array per batch
//! headers = { Authorization = "Bearer abc123" }
//! batch = 500
//! [log_export.syslog]
//! address = "127.0.0.1:514"            # with protocol udp or tcp (RFC 5424, octet counting)
//! protocol = "udp"                     # udp, tcp or local (/dev/log)
//! facility = "local6"
//! ```
//!
//! Each entry: `{"time", "client", "client_name", "group", "protocol", "qname", "qtype",
//! "rcode", "outcome", "reason", "rule", "list", "service", "answer", "elapsed_ms"}` (absent
//! values left out). Queries kept out of the query log (by policy or `ignored`) are not exported.

use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use netronym_stats::Entry;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

/// `[log_export]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LogExportConfig {
    pub queue: usize,
    pub file: Option<FileExport>,
    pub http: Option<HttpExport>,
    pub syslog: Option<SyslogExport>,
}

impl Default for LogExportConfig {
    fn default() -> LogExportConfig {
        LogExportConfig {
            queue: 100_000,
            file: None,
            http: None,
            syslog: None,
        }
    }
}

impl LogExportConfig {
    pub fn is_empty(&self) -> bool {
        self.file.is_none() && self.http.is_none() && self.syslog.is_none()
    }

    /// Makes a relative file path relative to `base`; checks the values.
    pub fn resolve(&mut self, base: &Path) -> Result<(), String> {
        if let Some(f) = &mut self.file
            && f.path.is_relative()
        {
            f.path = base.join(&f.path);
        }
        if let Some(h) = &self.http {
            url::Url::parse(&h.url).map_err(|e| format!("[log_export.http] url: {e}"))?;
        }
        if let Some(s) = &mut self.syslog {
            facility(&s.facility)?;
            match s.protocol.as_str() {
                "udp" | "tcp" => {
                    s.address
                        .parse::<SocketAddr>()
                        .map_err(|e| format!("[log_export.syslog] address: {e}"))?;
                }
                "tls" => {
                    host_port(&s.address)?;
                }
                "local" => {}
                p => return Err(format!("[log_export.syslog] unknown protocol {p:?}")),
            }
            if let Some(ca) = &mut s.ca_file {
                if s.protocol != "tls" {
                    return Err("[log_export.syslog] ca_file is for protocol = \"tls\"".into());
                }
                if ca.is_relative() {
                    *ca = base.join(&*ca);
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileExport {
    pub path: PathBuf,
    #[serde(default = "default_max_size")]
    pub max_size_mb: u64,
    #[serde(default = "default_keep")]
    pub keep: u32,
}

fn default_max_size() -> u64 {
    100
}

fn default_keep() -> u32 {
    5
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpExport {
    pub url: String,
    #[serde(default)]
    pub headers: std::collections::BTreeMap<String, String>,
    #[serde(default = "default_batch")]
    pub batch: usize,
}

fn default_batch() -> usize {
    500
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyslogExport {
    #[serde(default)]
    pub address: String,
    #[serde(default = "default_protocol")]
    pub protocol: String,
    #[serde(default = "default_facility")]
    pub facility: String,
    /// For `tls`: CA certificates (PEM) to trust besides the system's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
}

/// `host:port` (a name or an address; IPv6 in brackets).
fn host_port(address: &str) -> Result<(String, u16), String> {
    let (host, port) = address
        .rsplit_once(':')
        .ok_or_else(|| format!("[log_export.syslog] address {address:?}: expected host:port"))?;
    let port = port
        .parse()
        .map_err(|_| format!("[log_export.syslog] address {address:?}: invalid port"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return Err(format!("[log_export.syslog] address {address:?}: no host"));
    }
    Ok((host.to_string(), port))
}

fn default_protocol() -> String {
    "udp".into()
}

fn default_facility() -> String {
    "local6".into()
}

fn facility(name: &str) -> Result<u8, String> {
    const NAMES: [&str; 24] = [
        "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron",
        "authpriv", "ftp", "ntp", "audit", "alert", "clock", "local0", "local1", "local2",
        "local3", "local4", "local5", "local6", "local7",
    ];
    NAMES
        .iter()
        .position(|n| *n == name)
        .map(|i| i as u8)
        .ok_or_else(|| format!("[log_export.syslog] unknown facility {name:?}"))
}

/// One exported entry.
#[derive(Debug, Serialize)]
struct Record<'a> {
    time: String,
    client: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    group: Option<&'a str>,
    protocol: &'a str,
    qname: &'a str,
    qtype: &'a str,
    rcode: &'a str,
    outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    list: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    service: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    answer: Option<&'a str>,
    elapsed_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    upstream: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dnssec: Option<bool>,
}

fn to_json(e: &Entry) -> String {
    let time = jiff::Timestamp::from_millisecond(e.time_ms)
        .map(|t| t.to_string())
        .unwrap_or_default();
    let r = Record {
        time,
        client: e.client.to_string(),
        client_name: e.client_name.as_deref(),
        group: e.group.as_deref(),
        protocol: &e.protocol,
        qname: &e.qname,
        qtype: &e.qtype,
        rcode: &e.rcode,
        outcome: e.kind.as_str(),
        reason: e.reason.as_deref(),
        rule: e.rule.as_deref(),
        list: e.list,
        service: e.service.as_deref(),
        answer: e.answer.as_deref(),
        elapsed_ms: f64::from(e.elapsed_us) / 1000.0,
        upstream: e.upstream.as_deref(),
        dnssec: e.dnssec,
    };
    serde_json::to_string(&r).unwrap_or_default()
}

/// The running exporter.
#[derive(Debug)]
pub struct LogExport {
    tx: mpsc::Sender<Arc<Entry>>,
    config: LogExportConfig,
    dropped: std::sync::atomic::AtomicU64,
    /// Ends once the queue is closed (the exporter dropped) and drained.
    _task: tokio::task::JoinHandle<()>,
}

const BATCH_WAIT: Duration = Duration::from_secs(1);

impl LogExport {
    /// Starts exporting with `config` (already resolved); `http` is used for the HTTP target.
    pub fn start(config: LogExportConfig, http: netronym_client::http::HttpSettings) -> LogExport {
        let (tx, rx) = mpsc::channel(config.queue.max(1));
        let task = tokio::spawn(run(config.clone(), http, rx));
        LogExport {
            tx,
            config,
            dropped: Default::default(),
            _task: task,
        }
    }

    pub fn config(&self) -> &LogExportConfig {
        &self.config
    }

    /// Queues an entry; never waits.
    pub fn send(&self, e: Arc<Entry>) {
        if self.tx.try_send(e).is_err() {
            let n = self
                .dropped
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if n.is_power_of_two() {
                tracing::warn!(lost = n + 1, "log export queue full; entries not exported");
            }
        }
    }
}

async fn run(
    config: LogExportConfig,
    http: netronym_client::http::HttpSettings,
    mut rx: mpsc::Receiver<Arc<Entry>>,
) {
    let mut file = config.file.clone().map(FileSink::new);
    let mut syslog = match &config.syslog {
        Some(s) => match SyslogSink::new(s).await {
            Ok(s) => Some(s),
            Err(e) => {
                tracing::warn!(error = %e, "syslog export unavailable");
                None
            }
        },
        None => None,
    };
    let batch_max = config.http.as_ref().map_or(500, |h| h.batch.max(1));
    let mut batch: Vec<Arc<Entry>> = Vec::new();
    loop {
        let first = match rx.recv().await {
            Some(e) => e,
            None => break,
        };
        batch.push(first);
        let deadline = tokio::time::Instant::now() + BATCH_WAIT;
        while batch.len() < batch_max {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(e)) => batch.push(e),
                Ok(None) | Err(_) => break,
            }
        }
        let lines: Vec<String> = batch.iter().map(|e| to_json(e)).collect();
        if let Some(f) = &mut file {
            let lines = lines.clone();
            let mut sink = std::mem::replace(f, FileSink::placeholder());
            let back = tokio::task::spawn_blocking(move || {
                sink.write(&lines);
                sink
            })
            .await;
            if let Ok(s) = back {
                *f = s;
            }
        }
        if let Some(s) = &mut syslog {
            s.send(&lines).await;
        }
        if let Some(h) = &config.http {
            let body = format!("[{}]", lines.join(","));
            let headers: Vec<(String, String)> = h
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            if let Err(e) = netronym_client::http::post(
                &h.url,
                "application/json",
                body.into_bytes(),
                &headers,
                &http,
            )
            .await
            {
                tracing::warn!(url = %h.url, error = %e, lost = batch.len(), "log export to HTTP failed");
            }
        }
        batch.clear();
    }
}

/// JSON Lines file with size rotation.
struct FileSink {
    config: Option<FileExport>,
    file: Option<std::fs::File>,
    size: u64,
}

impl FileSink {
    fn new(config: FileExport) -> FileSink {
        FileSink {
            config: Some(config),
            file: None,
            size: 0,
        }
    }

    fn placeholder() -> FileSink {
        FileSink {
            config: None,
            file: None,
            size: 0,
        }
    }

    fn open(&mut self, c: &FileExport) -> std::io::Result<()> {
        if let Some(dir) = c.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&c.path)?;
        self.size = f.metadata()?.len();
        self.file = Some(f);
        Ok(())
    }

    fn rotate(&mut self, c: &FileExport) -> std::io::Result<()> {
        self.file = None;
        let name = |i: u32| {
            let mut p = c.path.clone().into_os_string();
            p.push(format!(".{i}"));
            PathBuf::from(p)
        };
        if c.keep == 0 {
            std::fs::remove_file(&c.path)?;
        } else {
            let _ = std::fs::remove_file(name(c.keep));
            for i in (1..c.keep).rev() {
                let _ = std::fs::rename(name(i), name(i + 1));
            }
            std::fs::rename(&c.path, name(1))?;
        }
        self.open(c)
    }

    fn write(&mut self, lines: &[String]) {
        let Some(c) = self.config.clone() else {
            return;
        };
        let result = (|| -> std::io::Result<()> {
            if self.file.is_none() {
                self.open(&c)?;
            }
            let mut buf = String::new();
            for l in lines {
                buf.push_str(l);
                buf.push('\n');
            }
            if let Some(f) = &mut self.file {
                f.write_all(buf.as_bytes())?;
                self.size += buf.len() as u64;
            }
            if self.size >= c.max_size_mb.max(1) * 1024 * 1024 {
                self.rotate(&c)?;
            }
            Ok(())
        })();
        if let Err(e) = result {
            tracing::warn!(path = %c.path.display(), error = %e, "log export to file failed");
            self.file = None;
        }
    }
}

/// RFC 6587 octet counting (also RFC 5425's framing).
fn octet_counted(msgs: &[String]) -> Vec<u8> {
    let mut buf = Vec::new();
    for m in msgs {
        buf.extend_from_slice(format!("{} ", m.len()).as_bytes());
        buf.extend_from_slice(m.as_bytes());
    }
    buf
}

enum SyslogTarget {
    Udp(tokio::net::UdpSocket),
    Tcp(SocketAddr, Option<tokio::net::TcpStream>),
    /// RFC 5425.
    Tls {
        host: String,
        port: u16,
        config: Arc<rustls::ClientConfig>,
        conn: Option<Box<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>>,
    },
    #[cfg(unix)]
    Local(tokio::net::UnixDatagram),
}

struct SyslogSink {
    target: SyslogTarget,
    pri: u8,
    host: String,
}

impl SyslogSink {
    async fn new(c: &SyslogExport) -> std::io::Result<SyslogSink> {
        let pri = facility(&c.facility).map_err(std::io::Error::other)? * 8 + 6;
        let host = std::fs::read_to_string("/etc/hostname")
            .ok()
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "-".into());
        let target = match c.protocol.as_str() {
            "udp" => {
                let addr: SocketAddr = c.address.parse().map_err(std::io::Error::other)?;
                let bind: SocketAddr = if addr.is_ipv4() {
                    "0.0.0.0:0".parse().map_err(std::io::Error::other)?
                } else {
                    "[::]:0".parse().map_err(std::io::Error::other)?
                };
                let s = tokio::net::UdpSocket::bind(bind).await?;
                s.connect(addr).await?;
                SyslogTarget::Udp(s)
            }
            "tcp" => SyslogTarget::Tcp(c.address.parse().map_err(std::io::Error::other)?, None),
            "tls" => {
                let (host, port) = host_port(&c.address).map_err(std::io::Error::other)?;
                let settings = match &c.ca_file {
                    Some(path) => {
                        let pem = std::fs::read(path).map_err(|e| {
                            std::io::Error::other(format!("{}: {e}", path.display()))
                        })?;
                        Arc::new(
                            netronym_client::TlsSettings::system_with_pem(&pem)
                                .map_err(std::io::Error::other)?,
                        )
                    }
                    None => netronym_client::TlsSettings::system(),
                };
                SyslogTarget::Tls {
                    host,
                    port,
                    config: settings.dot(),
                    conn: None,
                }
            }
            #[cfg(unix)]
            "local" => {
                let s = tokio::net::UnixDatagram::unbound()?;
                s.connect("/dev/log")?;
                SyslogTarget::Local(s)
            }
            p => return Err(std::io::Error::other(format!("unsupported protocol {p}"))),
        };
        Ok(SyslogSink { target, pri, host })
    }

    fn format(&self, msg: &str) -> String {
        format!(
            "<{}>1 {} {} netronym - query - {}",
            self.pri,
            jiff::Timestamp::now(),
            self.host,
            msg
        )
    }

    async fn send(&mut self, lines: &[String]) {
        use tokio::io::AsyncWriteExt;
        let msgs: Vec<String> = lines.iter().map(|l| self.format(l)).collect();
        let result: std::io::Result<()> = async {
            match &mut self.target {
                SyslogTarget::Udp(s) => {
                    for m in &msgs {
                        s.send(m.as_bytes()).await?;
                    }
                }
                #[cfg(unix)]
                SyslogTarget::Local(s) => {
                    for m in &msgs {
                        s.send(m.as_bytes()).await?;
                    }
                }
                SyslogTarget::Tcp(addr, conn) => {
                    if conn.is_none() {
                        *conn = Some(tokio::net::TcpStream::connect(*addr).await?);
                    }
                    if let Some(c) = conn.as_mut()
                        && let Err(e) = c.write_all(&octet_counted(&msgs)).await
                    {
                        *conn = None;
                        return Err(e);
                    }
                }
                SyslogTarget::Tls {
                    host,
                    port,
                    config,
                    conn,
                } => {
                    if conn.is_none() {
                        let tcp = tokio::net::TcpStream::connect((host.as_str(), *port)).await?;
                        let name = rustls::pki_types::ServerName::try_from(host.clone())
                            .map_err(std::io::Error::other)?;
                        let tls = tokio_rustls::TlsConnector::from(config.clone())
                            .connect(name, tcp)
                            .await?;
                        *conn = Some(Box::new(tls));
                    }
                    if let Some(c) = conn.as_mut() {
                        let sent = async {
                            c.write_all(&octet_counted(&msgs)).await?;
                            c.flush().await
                        }
                        .await;
                        if let Err(e) = sent {
                            *conn = None;
                            return Err(e);
                        }
                    }
                }
            }
            Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!(error = %e, lost = lines.len(), "log export to syslog failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netronym_stats::Kind;

    fn entry(n: u32) -> Entry {
        Entry {
            time_ms: 1_700_000_000_000,
            client: "192.0.2.1".parse().unwrap(),
            client_name: Some("Tablet".into()),
            group: None,
            protocol: "udp".into(),
            qname: format!("n{n}.example"),
            qtype: "A".into(),
            rcode: "NOERROR".into(),
            kind: Kind::Blocked,
            reason: Some("block_list".into()),
            rule: Some("||n.example^".into()),
            list: Some(0),
            also_lists: Vec::new(),
            service: None,
            answer: Some("A 0.0.0.0".into()),
            elapsed_us: 1500,
            upstream: None,
            dnssec: None,
            log: true,
            count: true,
        }
    }

    #[test]
    fn json_shape() {
        let v: serde_json::Value = serde_json::from_str(&to_json(&entry(1))).unwrap();
        assert_eq!(v["time"], "2023-11-14T22:13:20Z");
        assert_eq!(v["client_name"], "Tablet");
        assert_eq!(v["outcome"], "blocked");
        assert_eq!(v["elapsed_ms"], 1.5);
        assert!(v.get("group").is_none());
    }

    #[test]
    fn file_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("q.jsonl");
        let mut sink = FileSink::new(FileExport {
            path: path.clone(),
            max_size_mb: 1,
            keep: 2,
        });
        let big = "x".repeat(600 * 1024);
        for _ in 0..5 {
            sink.write(std::slice::from_ref(&big));
        }
        assert!(path.exists());
        assert!(dir.path().join("q.jsonl.1").exists());
        assert!(dir.path().join("q.jsonl.2").exists());
        assert!(!dir.path().join("q.jsonl.3").exists());
    }

    #[test]
    fn config_checks() {
        let base = Path::new("/etc/netronym");
        let mut c: LogExportConfig = toml::from_str(
            "[file]\npath = \"q.jsonl\"\n[syslog]\naddress = \"127.0.0.1:514\"\n[http]\nurl = \"https://x.example/\"\nheaders = { Authorization = \"Bearer t\" }",
        )
        .unwrap();
        c.resolve(base).unwrap();
        assert_eq!(c.file.unwrap().path, Path::new("/etc/netronym/q.jsonl"));
        for bad in [
            "[syslog]\naddress = \"nope\"",
            "[syslog]\naddress = \"127.0.0.1:514\"\nfacility = \"bogus\"",
            "[syslog]\nprotocol = \"sctp\"",
            "[http]\nurl = \"not a url\"",
        ] {
            let mut c: LogExportConfig = toml::from_str(bad).unwrap();
            assert!(c.resolve(base).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn exports_to_syslog_and_http() {
        use tokio::io::AsyncReadExt;
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let http = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = LogExportConfig {
            syslog: Some(SyslogExport {
                address: udp.local_addr().unwrap().to_string(),
                protocol: "udp".into(),
                facility: "local6".into(),
                ca_file: None,
            }),
            http: Some(HttpExport {
                url: format!("http://{}/logs", http.local_addr().unwrap()),
                headers: [("Authorization".to_string(), "Bearer t".to_string())].into(),
                batch: 2,
            }),
            ..LogExportConfig::default()
        };
        let settings = netronym_client::http::HttpSettings {
            tls: netronym_client::TlsSettings::system(),
            resolver: Arc::new(netronym_client::SystemResolver),
            ipv6_mode: netronym_client::Ipv6Mode::Disabled,
            proxy: None,
            timeout: Duration::from_secs(5),
            max_size: 1024,
            user_agent: "netronym-test".into(),
        };
        let export = LogExport::start(config, settings);
        export.send(Arc::new(entry(1)));
        export.send(Arc::new(entry(2)));
        let mut buf = [0u8; 2048];
        let n = udp.recv(&mut buf).await.unwrap();
        let msg = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(msg.starts_with("<182>1 "), "{msg}");
        assert!(msg.contains(" netronym - query - {\"time\""), "{msg}");
        let (mut conn, _) = http.accept().await.unwrap();
        let mut req = Vec::new();
        loop {
            let mut chunk = [0u8; 4096];
            let n = conn.read(&mut chunk).await.unwrap();
            req.extend_from_slice(&chunk[..n]);
            let text = String::from_utf8_lossy(&req);
            if let Some(i) = text.find("\r\n\r\n")
                && text[i + 4..].ends_with(']')
            {
                break;
            }
        }
        let text = String::from_utf8_lossy(&req).to_string();
        assert!(text.starts_with("POST /logs"), "{text}");
        assert!(
            text.to_ascii_lowercase()
                .contains("authorization: bearer t"),
            "{text}"
        );
        assert!(
            text.contains("n1.example") && text.contains("n2.example"),
            "{text}"
        );
        use tokio::io::AsyncWriteExt;
        conn.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn exports_to_syslog_over_tls() {
        use tokio::io::AsyncReadExt;
        let dir = tempfile::tempdir().unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        std::fs::write(dir.path().join("cert.pem"), cert.cert.pem()).unwrap();
        std::fs::write(dir.path().join("key.pem"), cert.signing_key.serialize_pem()).unwrap();
        let tls = crate::tls::TlsConfig {
            certificate: dir.path().join("cert.pem"),
            private_key: dir.path().join("key.pem"),
            server_name: Some("localhost".into()),
        };
        let certs = Arc::new(crate::tls::Certificates::load(&tls, "unused").unwrap());
        let acceptor = tokio_rustls::TlsAcceptor::from(certs.server_config(&[]).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut config: LogExportConfig = toml::from_str(&format!(
            "[syslog]\nprotocol = \"tls\"\naddress = \"localhost:{port}\"\nca_file = \"cert.pem\"\n"
        ))
        .unwrap();
        config.resolve(dir.path()).unwrap();
        assert_eq!(
            config.syslog.as_ref().unwrap().ca_file.as_deref(),
            Some(dir.path().join("cert.pem").as_path())
        );
        let settings = netronym_client::http::HttpSettings {
            tls: netronym_client::TlsSettings::system(),
            resolver: Arc::new(netronym_client::SystemResolver),
            ipv6_mode: netronym_client::Ipv6Mode::Disabled,
            proxy: None,
            timeout: Duration::from_secs(5),
            max_size: 1024,
            user_agent: "netronym-test".into(),
        };
        let export = LogExport::start(config, settings);
        export.send(Arc::new(entry(7)));
        let (tcp, _) = listener.accept().await.unwrap();
        let mut conn = acceptor.accept(tcp).await.unwrap();
        let mut got = Vec::new();
        while !String::from_utf8_lossy(&got).contains("n7.example") {
            let mut chunk = [0u8; 4096];
            let n = conn.read(&mut chunk).await.unwrap();
            assert!(n > 0, "closed early: {}", String::from_utf8_lossy(&got));
            got.extend_from_slice(&chunk[..n]);
        }
        let text = String::from_utf8_lossy(&got);
        let (len, rest) = text.split_once(' ').unwrap();
        assert_eq!(
            len.parse::<usize>().unwrap(),
            rest.len(),
            "octet counting: {text}"
        );
        assert!(rest.starts_with("<182>1 "), "{text}");

        let bad = |t: &str| {
            let mut c: LogExportConfig = toml::from_str(t).unwrap();
            c.resolve(dir.path()).is_err()
        };
        assert!(bad("[syslog]\nprotocol = \"tls\"\naddress = \"nohost\""));
        assert!(bad("[syslog]\nprotocol = \"tls\"\naddress = \":6514\""));
        assert!(bad(
            "[syslog]\naddress = \"127.0.0.1:514\"\nca_file = \"x.pem\""
        ));
    }
}
