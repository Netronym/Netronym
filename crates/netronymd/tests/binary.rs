//! Drives the `netronymd` binary over real UDP and TCP sockets, parsing responses with both
//! netronym-proto and hickory-proto.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use hickory_proto::op::Message as HMessage;
use netronym_proto::{Message, Name, Question, Rcode, Rtype};

const ZONE: &str = "$TTL 300
@       SOA   ns1 hostmaster 2026122201 7200 3600 1209600 300
@       NS    ns1
@       MX    10 mail
ns1     A     192.0.2.53
mail    A     192.0.2.25
www     CNAME host
host    A     192.0.2.80
*.wild  TXT   \"wildcard\"
child   NS    ns.child
ns.child A    192.0.2.99
";

struct Server {
    child: Child,
    addr: SocketAddr,
    dir: PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn free_port() -> u16 {
    loop {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = udp.local_addr().unwrap().port();
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

/// Writes a config (with the example.com zone file and a private data directory) and returns
/// its directory and port.
fn prepare(extra: &str) -> (PathBuf, u16) {
    let port = free_port();
    let dir = std::env::temp_dir().join(format!("netronym-it-{}-{port}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("example.zone"), ZONE).unwrap();
    std::fs::write(
        dir.join("netronym.toml"),
        format!(
            "listen = [\"127.0.0.1:{port}\"]\ndata_dir = \"data\"\n{extra}\n[http]\nlisten = []\n[[zone]]\nname = \"example.com\"\nfile = \"example.zone\"\n"
        ),
    )
    .unwrap();
    (dir, port)
}

fn netronymd(dir: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_netronymd"))
        .arg("--config")
        .arg(dir.join("netronym.toml"))
        .args(args)
        .output()
        .unwrap()
}

fn start(extra: &str) -> Server {
    let (dir, port) = prepare(extra);
    launch(dir, port)
}

fn launch(dir: PathBuf, port: u16) -> Server {
    launch_with(dir, port, &[], Stdio::null())
}

/// [`launch`] with extra environment variables and a place for standard error.
fn launch_with(dir: PathBuf, port: u16, env: &[(&str, &str)], stderr: Stdio) -> Server {
    let child = Command::new(env!("CARGO_BIN_EXE_netronymd"))
        .arg("--config")
        .arg(dir.join("netronym.toml"))
        .envs(env.iter().copied())
        .stdout(Stdio::null())
        .stderr(stderr)
        .spawn()
        .unwrap();
    let server = Server {
        child,
        addr: SocketAddr::from(([127, 0, 0, 1], port)),
        dir,
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if TcpStream::connect(server.addr).is_ok() {
            return server;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("server did not start");
}

fn q(id: u16, name: &str, qtype: Rtype) -> Vec<u8> {
    let mut m = Message::query(id, Question::new(Name::parse(name).unwrap(), qtype));
    m.header.rd = false;
    m.to_wire().unwrap()
}

fn udp(server: &Server, wire: &[u8]) -> Vec<u8> {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let mut buf = [0u8; 4096];
    // Retried as DNS clients do: readiness is checked over TCP, and a busy machine can lose
    // the first datagram.
    for _ in 0..5 {
        sock.send_to(wire, server.addr).unwrap();
        if let Ok(len) = sock.recv(&mut buf) {
            return buf[..len].to_vec();
        }
    }
    panic!("no UDP answer from {}", server.addr);
}

fn read_framed(s: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut len = [0u8; 2];
    s.read_exact(&mut len)?;
    let mut msg = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut msg)?;
    Ok(msg)
}

fn frame(wire: &[u8]) -> Vec<u8> {
    let mut v = (wire.len() as u16).to_be_bytes().to_vec();
    v.extend_from_slice(wire);
    v
}

#[test]
fn serves_zone_over_udp_and_tcp() {
    let server = start("");

    let raw = udp(&server, &q(1, "www.example.com.", Rtype::A));
    let r = Message::from_wire(&raw).unwrap();
    assert_eq!(
        (r.header.id, r.rcode, r.header.aa),
        (1, Rcode::NOERROR, true)
    );
    assert_eq!(r.answers.len(), 2);
    let h = HMessage::from_vec(&raw).unwrap();
    assert_eq!(h.answers.len(), 2, "hickory agrees");

    let r = Message::from_wire(&udp(&server, &q(2, "missing.example.com.", Rtype::A))).unwrap();
    assert_eq!(r.rcode, Rcode::NXDOMAIN);
    assert_eq!(r.authority[0].rtype, Rtype::SOA);

    let r = Message::from_wire(&udp(&server, &q(3, "a.b.wild.example.com.", Rtype::TXT))).unwrap();
    assert_eq!(
        r.answers[0].name,
        Name::parse("a.b.wild.example.com.").unwrap()
    );

    let r = Message::from_wire(&udp(&server, &q(4, "x.child.example.com.", Rtype::A))).unwrap();
    assert!(!r.header.aa);
    assert_eq!(r.authority[0].rtype, Rtype::NS);
    assert_eq!(r.additional.len(), 1);

    let r = Message::from_wire(&udp(&server, &q(5, "example.org.", Rtype::A))).unwrap();
    assert_eq!(r.rcode, Rcode::REFUSED);

    let mut tcp = TcpStream::connect(server.addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    tcp.write_all(&frame(&q(6, "example.com.", Rtype::ANY)))
        .unwrap();
    let raw = read_framed(&mut tcp).unwrap();
    let r = Message::from_wire(&raw).unwrap();
    assert!(
        !r.header.tc && r.answers.len() >= 3,
        "ANY is answered over TCP"
    );
    assert_eq!(
        HMessage::from_vec(&raw).unwrap().answers.len(),
        r.answers.len()
    );
}

#[test]
fn tcp_pipelining_and_idle_timeout() {
    let server = start("tcp_receive_timeout_ms = 300");
    let mut tcp = TcpStream::connect(server.addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut batch = Vec::new();
    for (id, name) in [
        (10, "ns1.example.com."),
        (11, "mail.example.com."),
        (12, "host.example.com."),
    ] {
        batch.extend(frame(&q(id, name, Rtype::A)));
    }
    tcp.write_all(&batch).unwrap();
    let mut ids: Vec<u16> = (0..3)
        .map(|_| {
            Message::from_wire(&read_framed(&mut tcp).unwrap())
                .unwrap()
                .header
                .id
        })
        .collect();
    ids.sort();
    assert_eq!(ids, [10, 11, 12]);

    std::thread::sleep(Duration::from_millis(600));
    let mut buf = [0u8; 1];
    let closed = matches!(tcp.read(&mut buf), Ok(0) | Err(_));
    assert!(closed, "idle connection is closed");
}

#[test]
fn check_flag_validates_config() {
    let dir = std::env::temp_dir().join(format!("netronym-check-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("bad.zone"), "@ 60 A 192.0.2.1\n").unwrap();
    std::fs::write(
        dir.join("netronym.toml"),
        "listen = [\"127.0.0.1:1\"]\n[[zone]]\nname = \"example.com\"\nfile = \"bad.zone\"\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_netronymd"))
        .args(["--check", "--config"])
        .arg(dir.join("netronym.toml"))
        .output()
        .unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(!out.status.success(), "zone without SOA must fail");
}

#[test]
fn serves_zones_from_the_store() {
    let (dir, port) = prepare("");
    std::fs::write(
        dir.join("stored.zone"),
        "$TTL 60\n@ SOA ns hostmaster 7 3600 600 86400 60\n@ NS ns\nns A 192.0.2.7\n",
    )
    .unwrap();
    let out = netronymd(
        &dir,
        &[
            "zone",
            "import",
            "stored.test",
            dir.join("stored.zone").to_str().unwrap(),
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(dir.join("data/zones/stored.test.json").exists());
    // A configured zone file cannot be imported over.
    let out = netronymd(
        &dir,
        &[
            "zone",
            "import",
            "example.com",
            dir.join("stored.zone").to_str().unwrap(),
        ],
    );
    assert!(!out.status.success());
    let out = netronymd(&dir, &["zone", "list"]);
    let list = String::from_utf8_lossy(&out.stdout);
    assert!(
        list.contains("stored.test.\tprimary\tstore\tserial=7"),
        "{list}"
    );
    assert!(list.contains("example.com.\tprimary\tfile"), "{list}");
    assert!(netronymd(&dir, &["--check"]).status.success());

    let server = launch(dir, port);
    let r = Message::from_wire(&udp(&server, &q(9, "ns.stored.test.", Rtype::A))).unwrap();
    assert_eq!(r.rcode, Rcode::NOERROR);
    assert!(r.header.aa);
    assert_eq!(r.answers.len(), 1);
    let r = Message::from_wire(&udp(&server, &q(10, "www.example.com.", Rtype::A))).unwrap();
    assert_eq!(r.rcode, Rcode::NOERROR, "file zones still served");
}

#[test]
fn duplicate_zone_in_store_and_config_is_rejected() {
    let (dir, _) = prepare("");
    std::fs::create_dir_all(dir.join("data/zones")).unwrap();
    // Put example.com into the store behind the configuration's back.
    let out = netronymd(&dir, &["zone", "list"]);
    assert!(out.status.success());
    std::fs::write(
        dir.join("netronym.toml.bak"),
        std::fs::read(dir.join("netronym.toml")).unwrap(),
    )
    .unwrap();
    std::fs::write(dir.join("netronym.toml"), "data_dir = \"data\"\n").unwrap();
    let out = netronymd(
        &dir,
        &[
            "zone",
            "import",
            "example.com",
            dir.join("example.zone").to_str().unwrap(),
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::rename(dir.join("netronym.toml.bak"), dir.join("netronym.toml")).unwrap();
    let out = netronymd(&dir, &["--check"]);
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("both in the zone store"));
}

/// One HTTP/1.1 request over a fresh connection; returns the status line and body.
fn http(port: u16, method: &str, path: &str, body: &str) -> (String, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let status = out.lines().next().unwrap_or_default().to_string();
    let body = out
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

#[test]
fn web_service_setup_survives_a_restart() {
    let (dir, port) = prepare("");
    let web = free_port();
    let config = std::fs::read_to_string(dir.join("netronym.toml"))
        .unwrap()
        .replace(
            "[http]\nlisten = []",
            &format!("[http]\nlisten = [\"127.0.0.1:{web}\"]"),
        );
    std::fs::write(dir.join("netronym.toml"), config).unwrap();
    let wait_web = || {
        let deadline = Instant::now() + Duration::from_secs(10);
        while TcpStream::connect(("127.0.0.1", web)).is_err() {
            assert!(Instant::now() < deadline, "web service did not start");
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    let server = launch(dir.clone(), port);
    wait_web();
    let (status, body) = http(web, "GET", "/api/v1/status", "");
    assert!(status.contains("200"), "{status}");
    assert!(body.contains("\"setup_required\":true"), "{body}");
    let (status, body) = http(
        web,
        "POST",
        "/api/v1/setup",
        r#"{"username":"admin","password":"long enough password"}"#,
    );
    assert!(status.contains("200"), "{status} {body}");
    let (status, _) = http(web, "GET", "/api/v1/session", "");
    assert!(status.contains("401"), "{status}");

    // A new process reads auth.json: setup stays done, the password works.
    let mut server = server;
    let _ = server.child.kill();
    let _ = server.child.wait();
    let auth = dir.join("data/auth.json");
    assert!(auth.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&auth).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let child = Command::new(env!("CARGO_BIN_EXE_netronymd"))
        .arg("--config")
        .arg(dir.join("netronym.toml"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    server.child = child;
    wait_web();
    let (_, body) = http(web, "GET", "/api/v1/status", "");
    assert!(body.contains("\"setup_required\":false"), "{body}");
    let (status, body) = http(
        web,
        "POST",
        "/api/v1/session",
        r#"{"username":"admin","password":"long enough password","cookie":false}"#,
    );
    assert!(
        status.contains("200") && body.contains("\"token\":\"nrm_"),
        "{status} {body}"
    );
}

/// An authenticated HTTP/1.1 request; returns the status code and body bytes.
fn http_bytes(
    port: u16,
    method: &str,
    path: &str,
    token: &str,
    ctype: &str,
    body: &[u8],
) -> (u16, Vec<u8>) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: Bearer {token}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .unwrap();
    s.write_all(body).unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    let split = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let head = String::from_utf8_lossy(&out[..split]).into_owned();
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, out[split..].to_vec())
}

#[test]
fn backup_restore_with_restart() {
    let (dir, port) = prepare("");
    let web = free_port();
    let config = std::fs::read_to_string(dir.join("netronym.toml"))
        .unwrap()
        .replace(
            "[http]\nlisten = []",
            &format!("[http]\nlisten = [\"127.0.0.1:{web}\"]"),
        );
    std::fs::write(dir.join("netronym.toml"), config).unwrap();
    let server = launch(dir.clone(), port);
    let wait_web = || {
        let deadline = Instant::now() + Duration::from_secs(15);
        while TcpStream::connect(("127.0.0.1", web)).is_err() {
            assert!(Instant::now() < deadline, "web service did not start");
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    wait_web();
    http(
        web,
        "POST",
        "/api/v1/setup",
        r#"{"username":"admin","password":"long enough password"}"#,
    );
    let (_, body) = http(
        web,
        "POST",
        "/api/v1/session",
        r#"{"username":"admin","password":"long enough password","cookie":false}"#,
    );
    let token = body
        .split("\"token\":\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let json = "application/json";
    let (status, _) = http_bytes(
        web,
        "POST",
        "/api/v1/zones",
        &token,
        json,
        br#"{"name":"kept.test","kind":"primary"}"#,
    );
    assert_eq!(status, 201);
    // Errors (the server is restarting) count as "not served".
    let soa_aa = |server: &Server| {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let mut buf = [0u8; 4096];
        sock.send_to(&q(7, "kept.test.", Rtype::SOA), server.addr)
            .ok()
            .and_then(|_| sock.recv(&mut buf).ok())
            .and_then(|n| Message::from_wire(&buf[..n]).ok())
            .is_some_and(|r| r.header.aa && r.rcode == Rcode::NOERROR)
    };
    assert!(soa_aa(&server));

    let (status, archive) = http_bytes(web, "GET", "/api/v1/settings/backup", &token, json, b"");
    assert_eq!(status, 200);
    let (status, _) = http_bytes(web, "DELETE", "/api/v1/zones/kept.test", &token, json, b"");
    assert_eq!(status, 204);
    assert!(!soa_aa(&server));

    // Restore and restart: the same process starts again and serves the restored zone.
    let (status, body) = http_bytes(
        web,
        "POST",
        "/api/v1/settings/restore?restart=true",
        &token,
        "application/gzip",
        &archive,
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        std::thread::sleep(Duration::from_millis(200));
        if TcpStream::connect(("127.0.0.1", web)).is_ok() && soa_aa(&server) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the restored zone is not served after the restart"
        );
    }
    assert!(dir.join("data/zones.before-restore").exists());
    assert!(dir.join("netronym.toml.before-restore").exists());
    // The old token still works: auth.json was restored with the session in it.
    let (status, _) = http_bytes(web, "GET", "/api/v1/zones/kept.test", &token, json, b"");
    assert_eq!(status, 200);
}

/// The web UI's import: a Technitium backup, previewed, then two of its sections applied with a
/// restart; the web service stays on its port and this server's users stay.
#[test]
fn import_sections_through_the_api() {
    let (dir, port) = prepare("");
    let web = free_port();
    let config = std::fs::read_to_string(dir.join("netronym.toml"))
        .unwrap()
        .replace(
            "[http]\nlisten = []",
            &format!("[http]\nlisten = [\"127.0.0.1:{web}\"]"),
        );
    std::fs::write(dir.join("netronym.toml"), config).unwrap();
    let server = launch(dir.clone(), port);
    let deadline = Instant::now() + Duration::from_secs(15);
    while TcpStream::connect(("127.0.0.1", web)).is_err() {
        assert!(Instant::now() < deadline, "web service did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    http(
        web,
        "POST",
        "/api/v1/setup",
        r#"{"username":"admin","password":"long enough password"}"#,
    );
    let (_, body) = http(
        web,
        "POST",
        "/api/v1/session",
        r#"{"username":"admin","password":"long enough password","cookie":false}"#,
    );
    let token = body
        .split("\"token\":\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let backup = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/technitium/backup.zip"),
    )
    .unwrap();
    let octets = "application/octet-stream";

    // Preview: a report and the sections, nothing staged.
    let (status, body) = http_bytes(
        web,
        "POST",
        "/api/v1/settings/import?source=technitium",
        &token,
        octets,
        &backup,
    );
    let body = String::from_utf8_lossy(&body).into_owned();
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("\"available\":[") && body.contains("\"zones\""),
        "{body}"
    );
    assert!(body.contains("\"staged\":null"), "{body}");
    assert!(!dir.join("data/restore-pending").exists());
    let (status, _) = http_bytes(
        web,
        "POST",
        "/api/v1/settings/import?source=pihole",
        &token,
        octets,
        b"not an archive",
    );
    assert_eq!(status, 400);

    // Zones and filtering only, applied with a restart.
    let soa = |name: &str| {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let mut buf = [0u8; 4096];
        sock.send_to(&q(9, name, Rtype::SOA), server.addr)
            .ok()
            .and_then(|_| sock.recv(&mut buf).ok())
            .and_then(|n| Message::from_wire(&buf[..n]).ok())
            .is_some_and(|r| r.header.aa && r.rcode == Rcode::NOERROR)
    };
    assert!(!soa("fixture.lab."));
    let (status, body) = http_bytes(
        web,
        "POST",
        "/api/v1/settings/import?source=technitium&apply=true&parts=zones,filtering&restart=true",
        &token,
        octets,
        &backup,
    );
    let body = String::from_utf8_lossy(&body).into_owned();
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("\"parts\":[\"filtering\",\"zones\"]"),
        "{body}"
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        std::thread::sleep(Duration::from_millis(200));
        if TcpStream::connect(("127.0.0.1", web)).is_ok() && soa("fixture.lab.") {
            break;
        }
        assert!(Instant::now() < deadline, "the imported zone is not served");
    }
    // Same port, same users (the token still works), DNS listener unchanged.
    let (status, _) = http_bytes(web, "GET", "/api/v1/zones/fixture.lab", &token, octets, b"");
    assert_eq!(status, 200);
    let config = std::fs::read_to_string(dir.join("netronym.toml")).unwrap();
    assert!(config.contains(&format!("127.0.0.1:{web}")), "{config}");
    assert!(config.contains(&format!("127.0.0.1:{port}")), "{config}");

    // The support report.
    let (status, body) = http_bytes(
        web,
        "GET",
        "/api/v1/system/diagnose?logs=false",
        &token,
        octets,
        b"",
    );
    let body = String::from_utf8_lossy(&body).into_owned();
    assert_eq!(status, 200);
    assert!(
        body.contains("===== netronym =====") && body.contains("configuration: valid"),
        "{body}"
    );
}

#[test]
fn writes_the_log_to_daily_files() {
    let server = start("[log]\ndir = \"logs\"\nmax_files = 3");
    let logs = server.dir.join("logs");
    let deadline = Instant::now() + Duration::from_secs(10);
    let text = loop {
        let text: String = std::fs::read_dir(&logs)
            .map(|d| {
                d.flatten()
                    .filter(|e| e.file_name().to_string_lossy().starts_with("netronym."))
                    .map(|e| std::fs::read_to_string(e.path()).unwrap_or_default())
                    .collect()
            })
            .unwrap_or_default();
        if text.contains("logging to files") || Instant::now() > deadline {
            break text;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(text.contains("logging to files"), "{text:?}");
    assert!(!text.contains('\u{1b}'), "no colour codes in files");
    let names: Vec<String> = std::fs::read_dir(&logs)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        names
            .iter()
            .all(|n| n.starts_with("netronym.") && n.ends_with(".log")),
        "{names:?}"
    );
}

#[test]
fn first_start_from_environment_variables() {
    let port = free_port();
    let web = free_port();
    let dir = std::env::temp_dir().join(format!("netronym-it-env-{}-{port}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let config = dir.join("etc/netronym.toml");
    let mut child = Command::new(env!("CARGO_BIN_EXE_netronymd"))
        .arg("--config")
        .arg(&config)
        .env("NETRONYM_DATA_DIR", dir.join("data"))
        .env("NETRONYM_DNS_LISTEN", format!("127.0.0.1:{port}"))
        .env("NETRONYM_WEB_ADDRESSES", "127.0.0.1")
        .env("NETRONYM_WEB_HTTP_PORT", web.to_string())
        .env("NETRONYM_ADMIN_PASSWORD", "environment password")
        .env("NETRONYM_RECURSION", "deny")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(("127.0.0.1", web)).is_err() {
        assert!(Instant::now() < deadline, "web service did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    let text = std::fs::read_to_string(&config).unwrap();
    assert!(text.contains("NETRONYM_RECURSION"), "{text}");
    assert!(text.contains("mode = \"deny\""), "{text}");
    let (_, body) = http(web, "GET", "/api/v1/status", "");
    assert!(body.contains("\"setup_required\":false"), "{body}");
    let (status, body) = http(
        web,
        "POST",
        "/api/v1/session",
        r#"{"username":"admin","password":"environment password","cookie":false}"#,
    );
    assert!(status.contains("200"), "{status} {body}");
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn commands_for_the_running_server() {
    let (dir, port) = prepare("[filtering]\nhosts_files = []\nrules = [\"||ads.test^\"]\n");
    let web = free_port();
    let config = std::fs::read_to_string(dir.join("netronym.toml"))
        .unwrap()
        .replace(
            "[http]\nlisten = []",
            &format!("[http]\nlisten = [\"0.0.0.0:{web}\"]"),
        );
    std::fs::write(dir.join("netronym.toml"), config).unwrap();
    let server = launch(dir.clone(), port);
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(("127.0.0.1", web)).is_err() {
        assert!(Instant::now() < deadline, "web service did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("data/cli.token"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let run = |args: &[&str]| {
        let o = netronymd(&dir, args);
        (
            o.status.success(),
            String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr),
        )
    };
    let (ok, out) = run(&["filter", "pause", "10"]);
    assert!(ok && out.contains("paused until"), "{out}");
    let (ok, out) = run(&["filter", "resume"]);
    assert!(ok && out.contains("blocking is on"), "{out}");
    let (ok, out) = run(&["filter", "unblock", "ads.test"]);
    assert!(ok && out.contains("removed ||ads.test^"), "{out}");
    let (ok, out) = run(&["filter", "rule", "add", "||tracker.test^"]);
    assert!(ok && out.contains("added"), "{out}");
    let (_, out) = run(&["filter", "rule", "list"]);
    assert_eq!(out.trim(), "||tracker.test^");
    assert!(
        std::fs::read_to_string(dir.join("netronym.toml"))
            .unwrap()
            .contains("||tracker.test^")
    );
    let (ok, out) = run(&["filter", "rule", "remove", "||nope^"]);
    assert!(!ok && out.contains("no global rule"), "{out}");
    let (ok, out) = run(&["cache", "flush"]);
    assert!(ok && out.contains("cache flushed"), "{out}");
    let (ok, out) = run(&["cache", "show"]);
    assert!(ok && out.starts_with(". ("), "{out}");
    let (ok, out) = run(&["cache", "delete", "nothing.test"]);
    assert!(!ok && out.contains("not cached"), "{out}");
    let (ok, out) = run(&["querylog", "clear"]);
    assert!(ok && out.contains("cleared"), "{out}");
    // A wrong token is refused.
    std::fs::write(dir.join("data/cli.token"), "nrcli_wrong").unwrap();
    let (ok, out) = run(&["cache", "flush"]);
    assert!(!ok && out.contains("invalid"), "{out}");
    drop(server);
}

/// A data folder of the older layout: a Zone Alias app and an `auth.json` with the `apps`
/// permission (dropped when read).
fn old_layout(dir: &std::path::Path) {
    let app = dir.join("data/apps/Zone Alias");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(
        app.join("dnsApp.config"),
        r#"{"zoneAliases":{"example.com":["alias.test"]}}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("data/auth.json"),
        r#"{"version":1,"users":[],"groups":[{"name":"Administrators","description":"d","permissions":{"apps":["view"],"zones":["view"]}}],"sessions":[]}"#,
    )
    .unwrap();
}

#[test]
fn start_moves_the_old_apps_folder_aside() {
    let (dir, port) = prepare("");
    old_layout(&dir);
    let original = std::fs::read_to_string(dir.join("netronym.toml")).unwrap();
    // --check changes nothing.
    let o = netronymd(&dir, &["--check"]);
    assert!(o.status.success());
    assert!(dir.join("data/apps/Zone Alias/dnsApp.config").exists());

    let server = launch(dir.clone(), port);
    let r = Message::from_wire(&udp(&server, &q(7, "www.example.com.", Rtype::A))).unwrap();
    assert_eq!(r.rcode, Rcode::NOERROR);
    assert!(!dir.join("data/apps").exists());
    let aside: Vec<_> = std::fs::read_dir(dir.join("data"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("apps.removed-"))
        .collect();
    assert_eq!(aside.len(), 1);
    assert!(aside[0].path().join("Zone Alias/dnsApp.config").is_file());
    // The settings of the old app are not read: the configuration is as it was.
    assert_eq!(
        std::fs::read_to_string(dir.join("netronym.toml")).unwrap(),
        original
    );
    drop(server);
}

/// The files of the `.tar.gz` at `path`, as `(path inside, text)`.
fn archive(path: &std::path::Path) -> Vec<(String, String)> {
    let names = Command::new("tar").arg("-tzf").arg(path).output().unwrap();
    assert!(names.status.success(), "tar -t failed");
    String::from_utf8(names.stdout)
        .unwrap()
        .lines()
        .map(|name| {
            let out = Command::new("tar")
                .arg("-xzOf")
                .arg(path)
                .arg(name)
                .output()
                .unwrap();
            (
                name.to_string(),
                String::from_utf8_lossy(&out.stdout).into_owned(),
            )
        })
        .collect()
}

fn wait_for_exit(server: &mut Server, secs: u64) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        if let Some(status) = server.child.try_wait().unwrap() {
            return Some(status);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    None
}

#[test]
fn watchdog_restarts_a_stuck_server() {
    let (dir, port) = prepare("[watchdog]\nstall_secs = 10\n");
    let mut server = launch_with(
        dir.clone(),
        port,
        &[("NETRONYM_TEST_WEDGE_AFTER_SECS", "2")],
        Stdio::null(),
    );
    let status = wait_for_exit(&mut server, 45).expect("the watchdog restarts the stuck server");
    assert_eq!(status.code(), Some(70), "{status:?}");
    let watchdog = dir.join("data/watchdog");
    let dumps: Vec<PathBuf> = std::fs::read_dir(&watchdog)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("dump-")
        })
        .collect();
    assert_eq!(dumps.len(), 1, "{dumps:?}");
    let text = std::fs::read_to_string(&dumps[0]).unwrap();
    assert!(text.contains("runtime"), "{text}");
    assert!(text.contains("== threads"), "{text}");
    assert!(text.contains("runtime workers:"), "{text}");
    let restarts = std::fs::read_to_string(watchdog.join("restarts")).unwrap();
    assert_eq!(restarts.lines().count(), 1, "{restarts}");
}

#[test]
fn watchdog_cap_keeps_the_server_running() {
    let (dir, port) = prepare("[watchdog]\nstall_secs = 10\nmax_restarts_per_hour = 0\n");
    let log = dir.join("stderr.log");
    let server = launch_with(
        dir.clone(),
        port,
        &[
            ("NETRONYM_TEST_WEDGE_AFTER_SECS", "2"),
            ("NETRONYM_TEST_WEDGE_SECS", "24"),
        ],
        Stdio::from(std::fs::File::create(&log).unwrap()),
    );
    // Stuck from 2 s to 26 s. A round takes up to 9 s while both checks time out, so the stall is
    // reported at the round after 10 s (14 s) and the recovery at the first round after 26 s.
    let deadline = Instant::now() + Duration::from_secs(45);
    let mut seen = String::new();
    while Instant::now() < deadline {
        seen = std::fs::read_to_string(&log).unwrap_or_default();
        if seen.contains("the server answers again") {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(
        seen.contains("restart cap reached; not restarting"),
        "{seen}"
    );
    assert!(seen.contains("the server answers again"), "{seen}");
    let dumps = std::fs::read_dir(dir.join("data/watchdog"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("dump-"))
        .count();
    assert_eq!(dumps, 1);
    let text = std::fs::read_dir(dir.join("data/watchdog"))
        .unwrap()
        .flatten()
        .find(|e| e.file_name().to_string_lossy().starts_with("dump-"))
        .map(|e| std::fs::read_to_string(e.path()).unwrap())
        .unwrap();
    assert!(
        text.starts_with("Netronym watchdog dump: restart cap reached; not restarting"),
        "{text}"
    );
    assert!(!dir.join("data/watchdog/restarts").exists());
    let a = udp(&server, &q(7, "www.example.com.", Rtype::A));
    assert_eq!(Message::from_wire(&a).unwrap().rcode, Rcode::NOERROR);
    let mut server = server;
    assert!(server.child.try_wait().unwrap().is_none(), "still running");
}

#[test]
fn support_package_offline() {
    let (dir, _) = prepare("cookie_secret = \"super-secret-cookie-value-1234\"\n");
    let out = dir.join("out.tar.gz");
    let o = netronymd(
        &dir,
        &["support-package", "--offline", "-o", out.to_str().unwrap()],
    );
    let said =
        String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{said}");
    assert!(
        said.contains("(") && said.contains("offline). Review it before attaching it"),
        "{said}"
    );
    let files = archive(&out);
    let get = |n: &str| {
        files
            .iter()
            .find(|(p, _)| p.ends_with(&format!("/{n}")))
            .map(|(_, t)| t.as_str())
    };
    let manifest = get("MANIFEST.txt").expect("manifest");
    assert!(manifest.contains("mode: offline"), "{manifest}");
    let config = get("config.toml").expect("config");
    assert!(
        config.contains("********") && !config.contains("super-secret-cookie"),
        "{config}"
    );
    assert!(get("probes.json").is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn support_package_falls_back_to_offline_with_the_reason() {
    let (dir, _) = prepare("");
    let out = dir.join("fallback.tar.gz");
    let o = netronymd(
        &dir,
        &["support-package", "-o", out.to_str().unwrap(), "--no-logs"],
    );
    let said =
        String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{said}");
    assert!(
        said.contains("the running server could not be asked"),
        "{said}"
    );
    let files = archive(&out);
    assert!(
        files
            .iter()
            .any(|(p, t)| p.ends_with("/MANIFEST.txt") && t.contains("could not be asked")),
        "{files:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn healthcheck_uses_the_probe_name() {
    let server = start("");
    let token = std::fs::read_to_string(server.dir.join("data/probe.token")).unwrap();
    assert_eq!(token.trim().len(), 16, "{token}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(server.dir.join("data/probe.token"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let o = netronymd(&server.dir, &["healthcheck"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    // The probe name is answered NXDOMAIN, whatever the zones hold; a guess is an ordinary query.
    let probe = format!("{}.probe.netronym.invalid.", token.trim());
    let a = Message::from_wire(&udp(&server, &q(9, &probe, Rtype::A))).unwrap();
    assert_eq!(a.rcode, Rcode::NXDOMAIN);
}

#[test]
fn a_second_instance_leaves_the_probe_name_alone() {
    let server = start("");
    let file = server.dir.join("data/probe.token");
    let before = std::fs::read_to_string(&file).unwrap();
    // The zone store is locked by the running server, so this one gives up.
    let o = netronymd(&server.dir, &[]);
    assert!(!o.status.success());
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("in use by a running netronymd"),
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(std::fs::read_to_string(&file).unwrap(), before);
    let o = netronymd(&server.dir, &["healthcheck"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}
