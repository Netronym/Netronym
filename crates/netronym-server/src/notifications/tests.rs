#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use netronym_client::{Ipv6Mode, SystemResolver, TlsSettings};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use super::*;

/// A request the fake server received.
#[derive(Debug)]
struct Seen {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Seen {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

/// An HTTP/1.1 server answering every request with `status` and `answer`; returns its base URL
/// and the requests it gets.
async fn fake_http(status: u16, answer: &'static str) -> (String, mpsc::UnboundedReceiver<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (sock, _) = listener.accept().await.unwrap();
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut r = BufReader::new(sock);
                let mut line = String::new();
                r.read_line(&mut line).await.unwrap();
                let mut parts = line.split_whitespace();
                let method = parts.next().unwrap_or_default().to_string();
                let path = parts.next().unwrap_or_default().to_string();
                let mut headers = Vec::new();
                loop {
                    let mut h = String::new();
                    r.read_line(&mut h).await.unwrap();
                    let h = h.trim_end();
                    if h.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':') {
                        headers.push((k.trim().to_string(), v.trim().to_string()));
                    }
                }
                let len: usize = headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    .map_or(0, |(_, v)| v.parse().unwrap());
                let mut body = vec![0u8; len];
                r.read_exact(&mut body).await.unwrap();
                let reply = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                    answer.len()
                );
                r.get_mut().write_all(reply.as_bytes()).await.unwrap();
                let _ = tx.send(Seen {
                    method,
                    path,
                    headers,
                    body,
                });
            });
        }
    });
    (format!("http://{addr}"), rx)
}

fn http() -> HttpSettings {
    HttpSettings {
        tls: TlsSettings::system(),
        resolver: Arc::new(SystemResolver),
        ipv6_mode: Ipv6Mode::Disabled,
        proxy: None,
        timeout: Duration::from_secs(5),
        max_size: 1 << 20,
        user_agent: "netronym-test".into(),
    }
}

fn note() -> Notification {
    Notification {
        event: "low_disk".into(),
        title: "Disk".into(),
        body: "Only 10 MiB free".into(),
        fields: vec![
            ("Server".into(), "ns1".into()),
            ("Level".into(), "warning".into()),
        ],
        time: jiff::Timestamp::from_second(1_800_000_000).unwrap(),
    }
}

async fn sent(ch: &ChannelConfig, rx: &mut mpsc::UnboundedReceiver<Seen>) -> Seen {
    send(ch, &note(), &http()).await.unwrap();
    rx.recv().await.unwrap()
}

#[tokio::test]
async fn gotify() {
    let (url, mut rx) = fake_http(200, "{}").await;
    let mut ch = ChannelConfig::new("g", ChannelType::Gotify);
    ch.url = Some(format!("{url}/gotify/"));
    ch.token = Some("AppToken1".into());
    ch.validate().unwrap();
    let r = sent(&ch, &mut rx).await;
    assert_eq!(
        (r.method.as_str(), r.path.as_str()),
        ("POST", "/gotify/message")
    );
    assert_eq!(r.header("X-Gotify-Key"), Some("AppToken1"));
    assert_eq!(r.header("Content-Type"), Some("application/json"));
    let j = r.json();
    assert_eq!(j["title"], "Disk");
    assert_eq!(
        j["message"],
        "Only 10 MiB free\n\nServer: ns1\nLevel: warning"
    );
    assert_eq!(j["priority"], 5);
}

#[tokio::test]
async fn ntfy() {
    let (url, mut rx) = fake_http(200, "{}").await;
    let mut ch = ChannelConfig::new("n", ChannelType::Ntfy);
    ch.url = Some(url.clone());
    ch.topic = Some("netronym".into());
    ch.token = Some("tk_abc".into());
    ch.priority = Some(4);
    ch.validate().unwrap();
    let r = sent(&ch, &mut rx).await;
    assert_eq!((r.method.as_str(), r.path.as_str()), ("POST", "/netronym"));
    assert_eq!(r.header("Title"), Some("Disk"));
    assert_eq!(r.header("Priority"), Some("4"));
    assert_eq!(r.header("Authorization"), Some("Bearer tk_abc"));
    assert_eq!(r.body, b"Only 10 MiB free\n\nServer: ns1\nLevel: warning");

    // Basic authentication; a non-ASCII title is RFC 2047 encoded.
    ch.token = None;
    ch.username = Some("u".into());
    ch.password = Some("p".into());
    ch.priority = None;
    let mut n = note();
    n.title = "Bail élargi".into();
    send(&ch, &n, &http()).await.unwrap();
    let r = rx.recv().await.unwrap();
    assert_eq!(r.header("Authorization"), Some("Basic dTpw"));
    assert_eq!(r.header("Priority"), Some("3"));
    assert_eq!(r.header("Title"), Some("=?UTF-8?B?QmFpbCDDqWxhcmdp?="));
}

#[tokio::test]
async fn webhook() {
    let (url, mut rx) = fake_http(204, "").await;
    let mut ch = ChannelConfig::new("w", ChannelType::Webhook);
    ch.url = Some(format!("{url}/hooks/dns?x=1"));
    ch.method = Some("put".into());
    ch.headers
        .insert("Authorization".into(), "Bearer s3cret".into());
    ch.validate().unwrap();
    let r = sent(&ch, &mut rx).await;
    assert_eq!(
        (r.method.as_str(), r.path.as_str()),
        ("PUT", "/hooks/dns?x=1")
    );
    assert_eq!(r.header("Authorization"), Some("Bearer s3cret"));
    assert_eq!(
        r.json(),
        serde_json::json!({
            "event": "low_disk",
            "title": "Disk",
            "message": "Only 10 MiB free",
            "fields": {"Server": "ns1", "Level": "warning"},
            "time": "2027-01-15T08:00:00Z",
        })
    );
}

#[tokio::test]
async fn discord() {
    let (url, mut rx) = fake_http(204, "").await;
    let mut ch = ChannelConfig::new("d", ChannelType::Discord);
    ch.webhook_url = Some(format!("{url}/api/webhooks/1/abc"));
    let r = sent(&ch, &mut rx).await;
    assert_eq!(
        (r.method.as_str(), r.path.as_str()),
        ("POST", "/api/webhooks/1/abc")
    );
    let e = &r.json()["embeds"][0];
    assert_eq!(e["title"], "Disk");
    assert_eq!(e["description"], "Only 10 MiB free");
    assert_eq!(
        e["fields"][0],
        serde_json::json!({"name": "Server", "value": "ns1", "inline": true})
    );
    assert_eq!(e["timestamp"], "2027-01-15T08:00:00Z");
}

#[tokio::test]
async fn slack_and_mattermost() {
    let (url, mut rx) = fake_http(200, "ok").await;
    let mut ch = ChannelConfig::new("s", ChannelType::Slack);
    ch.webhook_url = Some(format!("{url}/services/T/B/X"));
    let r = sent(&ch, &mut rx).await;
    assert_eq!(
        (r.method.as_str(), r.path.as_str()),
        ("POST", "/services/T/B/X")
    );
    assert_eq!(
        r.json(),
        serde_json::json!({"text": "*Disk*\nOnly 10 MiB free\n\nServer: ns1\nLevel: warning"})
    );

    let mut ch = ChannelConfig::new("m", ChannelType::Mattermost);
    ch.webhook_url = Some(format!("{url}/hooks/xyz"));
    ch.channel = Some("ops".into());
    ch.username = Some("netronym".into());
    ch.validate().unwrap();
    let r = sent(&ch, &mut rx).await;
    assert_eq!(r.path, "/hooks/xyz");
    let j = r.json();
    assert_eq!(j["channel"], "ops");
    assert_eq!(j["username"], "netronym");
    assert!(j.get("icon_url").is_none());
    assert_eq!(
        j["text"],
        "#### Disk\nOnly 10 MiB free\n\n| Field | Value |\n|:--|:--|\n| Server | ns1 |\n| Level | warning |\n"
    );
}

#[tokio::test]
async fn telegram() {
    let (url, mut rx) = fake_http(200, r#"{"ok":true}"#).await;
    let mut ch = ChannelConfig::new("t", ChannelType::Telegram);
    ch.url = Some(url.clone());
    ch.bot_token = Some("123:ABC".into());
    ch.chat_id = Some("-1001".into());
    ch.validate().unwrap();
    let r = sent(&ch, &mut rx).await;
    assert_eq!(
        (r.method.as_str(), r.path.as_str()),
        ("POST", "/bot123:ABC/sendMessage")
    );
    let j = r.json();
    assert_eq!(j["chat_id"], "-1001");
    assert_eq!(
        j["text"],
        "Disk\n\nOnly 10 MiB free\n\nServer: ns1\nLevel: warning"
    );
}

#[tokio::test]
async fn failures_say_why_without_secrets() {
    let (url, _rx) = fake_http(401, r#"{"ok":false,"description":"Unauthorized 123:ABC"}"#).await;
    let mut ch = ChannelConfig::new("t", ChannelType::Telegram);
    ch.url = Some(url);
    ch.bot_token = Some("123:ABC".into());
    ch.chat_id = Some("1".into());
    let e = send(&ch, &note(), &http()).await.unwrap_err();
    assert!(e.starts_with("HTTP 401: "), "{e}");
    assert!(
        e.contains("Unauthorized ********") && !e.contains("123:ABC"),
        "{e}"
    );

    // Nothing listens there.
    let mut ch = ChannelConfig::new("w", ChannelType::Webhook);
    ch.url = Some("http://127.0.0.1:9/hook".into());
    assert!(send(&ch, &note(), &http()).await.is_err());
}

/// Speaks enough SMTP for one message; returns the address and the session's client lines.
async fn fake_smtp() -> (std::net::SocketAddr, tokio::sync::oneshot::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let mut r = BufReader::new(sock);
        let mut log = String::new();
        r.get_mut().write_all(b"220 fake ESMTP\r\n").await.unwrap();
        let mut data = false;
        loop {
            let mut line = String::new();
            if r.read_line(&mut line).await.unwrap() == 0 {
                break;
            }
            log.push_str(&line);
            if data {
                if line == ".\r\n" {
                    data = false;
                    r.get_mut()
                        .write_all(b"250 2.0.0 queued as 42\r\n")
                        .await
                        .unwrap();
                }
                continue;
            }
            let cmd = line.to_ascii_uppercase();
            let reply: &[u8] = if cmd.starts_with("EHLO") {
                b"250-fake\r\n250 8BITMIME\r\n"
            } else if cmd.starts_with("DATA") {
                data = true;
                b"354 go on\r\n"
            } else if cmd.starts_with("QUIT") {
                r.get_mut().write_all(b"221 bye\r\n").await.unwrap();
                break;
            } else {
                b"250 ok\r\n"
            };
            r.get_mut().write_all(reply).await.unwrap();
        }
        let _ = tx.send(log);
    });
    (addr, rx)
}

#[tokio::test]
async fn smtp() {
    let (addr, rx) = fake_smtp().await;
    let mut ch = ChannelConfig::new("Email", ChannelType::Smtp);
    ch.server = Some("127.0.0.1".into());
    ch.port = Some(addr.port());
    ch.security = Some(SmtpSecurity::None);
    ch.from = Some("dns@example.com".into());
    ch.from_name = Some("Netronym".into());
    ch.to = vec!["a@example.com".into(), "b@example.com".into()];
    ch.validate().unwrap();
    let said = send(&ch, &note(), &http()).await.unwrap();
    assert!(said.contains("queued as 42"), "{said}");
    let log = rx.await.unwrap();
    assert!(log.contains("MAIL FROM:<dns@example.com>"), "{log}");
    assert!(
        log.contains("RCPT TO:<a@example.com>") && log.contains("RCPT TO:<b@example.com>"),
        "{log}"
    );
    assert!(log.contains("Subject: Disk\r\n"), "{log}");
    assert!(
        log.contains("From: \"Netronym\" <dns@example.com>")
            || log.contains("From: Netronym <dns@example.com>"),
        "{log}"
    );
    assert!(log.contains("Content-Type: text/plain"), "{log}");
    assert!(
        log.contains("Only 10 MiB free\r\n\r\nServer: ns1\r\nLevel: warning"),
        "{log}"
    );
}

fn parse(toml_text: &str) -> Result<(), String> {
    let c: NotificationsConfig = toml::from_str(toml_text).map_err(|e| e.to_string())?;
    let scopes: Vec<netronym_dhcp::ScopeConfig> = vec![
        toml::from_str(
            r#"name = "lan"
           range = ["10.0.0.10", "10.0.0.20"]
           subnet_mask = "255.255.255.0"
           notify = "new_device"
           notify_channels = ["Hook"]"#,
        )
        .unwrap(),
    ];
    c.validate(&scopes)
}

#[test]
fn validation() {
    let hook =
        "[[channel]]\nname = \"Hook\"\ntype = \"webhook\"\nurl = \"https://example.com/x\"\n";
    parse(&format!(
        "{hook}[events]\nlow_disk = {{ enabled = true, channels = [\"hook\"] }}\n"
    ))
    .unwrap();
    let cases = [
        (format!("{hook}{hook}"), "defined twice"),
        (format!("{hook}[events]\nno_such = {{ enabled = true }}\n"), "not a server message code"),
        (format!("{hook}[events]\nlow_disk = {{ channels = [\"Mail\"] }}\n"), "no notification channel \"Mail\""),
        ("[[channel]]\nname = \"Hook\"\ntype = \"webhook\"\n".into(), "url is missing"),
        ("[[channel]]\nname = \"Hook\"\ntype = \"webhook\"\nurl = \"ftp://x\"\n".into(), "not an http(s) URL"),
        ("[[channel]]\nname = \"Hook\"\ntype = \"webhook\"\nurl = \"https://x\"\ntopic = \"t\"\n".into(), "topic does not apply to type webhook"),
        ("[[channel]]\nname = \"Other\"\ntype = \"discord\"\nwebhook_url = \"https://x\"\n".into(), "notify_channels: no notification channel \"Hook\""),
        ("[[channel]]\nname = \"Hook\"\ntype = \"smtp\"\nserver = \"m\"\nfrom = \"x@y\"\n".into(), "to is missing"),
        ("[[channel]]\nname = \"Hook\"\ntype = \"telegram\"\nbot_token = \"1:A\"\n".into(), "chat_id is missing"),
        ("[[channel]]\nname = \"Hook\"\ntype = \"ntfy\"\ntopic = \"t\"\npriority = 9\n".into(), "priority must be 1-5"),
        ("[[channel]]\nname = \"Hook\"\ntype = \"nope\"\n".into(), "unknown variant"),
    ];
    for (text, want) in cases {
        let e = parse(&text).unwrap_err();
        assert!(e.contains(want), "{text}: {e}");
    }
}

#[test]
fn secrets_come_back_by_channel() {
    let mut old = ChannelConfig::new("Hook", ChannelType::Webhook);
    old.url = Some("https://x".into());
    old.headers
        .insert("Authorization".into(), "Bearer a".into());
    let mut new = old.clone();
    new.headers.insert("Authorization".into(), REDACTED.into());
    new.headers.insert("X-New".into(), REDACTED.into());
    new.restore_secrets(Some(&old));
    assert_eq!(new.headers.len(), 1);
    assert_eq!(new.headers["Authorization"], "Bearer a");
    let mut t = ChannelConfig::new("T", ChannelType::Telegram);
    t.bot_token = Some(REDACTED.into());
    t.restore_secrets(None);
    assert_eq!(t.bot_token, None);
}

#[test]
fn server_messages_are_edge_triggered() {
    let m = |c: &str, t: &str| (c.to_string(), t.to_string());
    let mut w = EventWatch::default();
    assert!(
        w.check(&[m("low_disk", "Only 5 MiB free")]).is_empty(),
        "the first check records"
    );
    assert!(
        w.check(&[m("low_disk", "Only 4 MiB free")]).is_empty(),
        "numbers aside, the same"
    );
    assert_eq!(
        w.check(&[
            m("low_disk", "Only 4 MiB free"),
            m("update_available", "Netronym 1.0.0")
        ]),
        [1]
    );
    assert!(
        w.check(&[m("update_available", "Netronym 1.0.0")])
            .is_empty()
    );
    assert_eq!(
        w.check(&[m("update_available", "Netronym 1.0.1")]),
        [0],
        "a newer release"
    );
    assert!(w.check(&[]).is_empty());
    assert_eq!(
        w.check(&[m("low_disk", "Only 3 MiB free")]),
        [0],
        "back again"
    );

    // The state outlives a restart.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("x/events.json");
    w.save(&path).unwrap();
    let mut w = EventWatch::load(&path);
    assert!(w.check(&[m("low_disk", "Only 2 MiB free")]).is_empty());
    assert_eq!(w.check(&[m("low_disk", "x"), m("low_memory", "y")]), [0, 1]);
}

#[test]
fn lease_templates() {
    let mut c = NotificationsConfig::default();
    c.templates.dhcp_title = Some("{KIND}: {HOST_NAME} in {SCOPE_NAME}".into());
    let n = Notifier::new(c, "ns1.example.", http());
    n.set_vendor_lookup(|mac| (mac[0] == 0).then_some("Acme"));
    let l = LeaseInfo {
        scope: "lan".into(),
        host_name: Some("pc.home.arpa".into()),
        address: "10.0.0.5".parse().unwrap(),
        mac: vec![0, 1, 2, 3, 4, 5],
        obtained: 0,
        expires: 3600,
        comments: None,
        new_device: true,
    };
    let note = n.lease_notification(&l);
    assert_eq!(note.title, "New device: pc.home.arpa in lan");
    assert!(
        note.body
            .starts_with("pc.home.arpa (00-01-02-03-04-05, Acme) got 10.0.0.5 until "),
        "{}",
        note.body
    );
    assert_eq!(
        note.fields[3],
        ("MAC address".into(), "00-01-02-03-04-05".into())
    );
    assert_eq!(note.event, "dhcp_lease");
}

#[test]
fn every_event_is_offered_in_the_web_ui() {
    let tsx = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../web/src/pages/settings/NotificationSettings.tsx"),
    )
    .unwrap();
    for (code, label) in EVENTS {
        assert!(
            tsx.contains(&format!("[\"{code}\", \"{label}\"]")),
            "{code} is missing in NotificationSettings.tsx"
        );
    }
}
