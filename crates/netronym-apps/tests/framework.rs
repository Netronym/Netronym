//! The app framework end to end: apps that always run, configuration files and resets, every hook kind in the
//! pipeline, APP records, and What Is My Dns.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use netronym_proto::edns::Edns;
use netronym_proto::{Message, Name, Question, Rcode, Rdata, ResourceRecord, Rtype};
use netronym_server::apps::{AppClass, AppDescriptor, AppManager};
use netronym_server::pipeline::*;
use netronym_server::recursion::RecursionMode;
use netronym_server::{Pipeline, PipelineSettings, Protocol};
use netronym_zone::auth::AuthZones;
use netronym_zone::zone_file::{ParseOptions, parse_str};

const ZONE: &str = "
$TTL 300
@ SOA ns hostmaster 1 3600 600 86400 60
@ NS ns
ns A 192.0.2.53
whoami APP \"What Is My Dns\" \"WhatIsMyDns.App\" -
*.wild APP \"what is my dns\" \"whatismydns.app\" -
gone APP \"Missing App\" \"Missing.App\" -
";

fn pipeline() -> Arc<Pipeline> {
    let mut zones = AuthZones::new();
    let origin = Name::parse("example.").unwrap();
    let entries = parse_str(
        ZONE,
        &ParseOptions {
            origin: Some(origin.clone()),
            default_ttl: 300,
        },
    )
    .unwrap();
    zones.load_primary(&origin, entries).unwrap();
    let mut s = PipelineSettings::default();
    s.recursion.mode = RecursionMode::Deny;
    s.dnssec_validation = false;
    Arc::new(Pipeline::new(zones, s))
}

fn ctx(remote: &str) -> RequestContext {
    RequestContext {
        remote: remote.parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        protocol: Protocol::Udp,
        client_id: None,
    }
}

async fn ask_from(p: &Pipeline, name: &str, qtype: Rtype, remote: &str) -> Option<Message> {
    let mut m = Message::query(7, Question::new(Name::parse(name).unwrap(), qtype));
    m.edns = Some(Edns::default());
    let raw = p.handle(&ctx(remote), &m.to_wire().unwrap()).await?;
    Some(Message::from_wire(&raw).unwrap())
}

async fn ask(p: &Pipeline, name: &str, qtype: Rtype) -> Message {
    ask_from(p, name, qtype, "192.0.2.200:5353")
        .await
        .expect("an answer")
}

fn answers(m: &Message) -> Vec<String> {
    m.answers.iter().map(|r| r.rdata.to_string()).collect()
}

// A test app with every hook; its configuration is the address `app.example.` answers with.
#[derive(Default)]
struct Shared {
    logged: AtomicUsize,
    answer: Mutex<String>,
}

static SHARED: std::sync::OnceLock<Arc<Shared>> = std::sync::OnceLock::new();

fn shared() -> Arc<Shared> {
    SHARED.get_or_init(Default::default).clone()
}

struct Everything {
    shared: Arc<Shared>,
}

impl AppClass for Everything {
    fn class_path(&self) -> &'static str {
        "Everything.App"
    }

    fn preference(&self) -> u8 {
        10
    }

    fn init<'a>(
        &'a self,
        host: &'a AppHost,
        config: Option<&'a str>,
    ) -> HookFuture<'a, Result<(), String>> {
        Box::pin(async move {
            assert_eq!(host.app_name, "Everything");
            assert!(host.app_dir.ends_with("apps/Everything"));
            let v: serde_json::Value =
                serde_json::from_str(config.unwrap_or("{}")).map_err(|e| e.to_string())?;
            let a = v["answer"].as_str().ok_or("answer is missing")?;
            a.parse::<std::net::Ipv4Addr>().map_err(|e| e.to_string())?;
            *self.shared.answer.lock().unwrap() = a.to_string();
            Ok(())
        })
    }

    fn hooks(self: Arc<Self>) -> ClassHooks {
        ClassHooks {
            controller: Some(self.clone()),
            authoritative: Some(self.clone()),
            post: Some(self.clone()),
            logger: Some(self),
            ..ClassHooks::default()
        }
    }
}

impl RequestController for Everything {
    fn action<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        request: &'a Message,
    ) -> HookFuture<'a, ControllerAction> {
        Box::pin(async move {
            match request.question().map(|q| q.name.to_string()).as_deref() {
                Some("drop.example.") => ControllerAction::Drop,
                Some("refuse.example.") => ControllerAction::Refuse,
                _ => ControllerAction::Allow,
            }
        })
    }
}

impl AuthoritativeHandler for Everything {
    fn handle<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        request: &'a Message,
        ra: bool,
    ) -> HookFuture<'a, Option<Message>> {
        Box::pin(async move {
            let q = request.question()?;
            if q.name.to_string() != "app.test-app." {
                return None;
            }
            let ip = self.shared.answer.lock().unwrap().parse().ok()?;
            let mut r = Message::response_to(request);
            r.header.aa = true;
            r.header.ra = ra;
            r.answers = vec![ResourceRecord::new(q.name.clone(), 60, Rdata::A(ip))];
            Some(r)
        })
    }
}

impl PostProcessor for Everything {
    fn post_process<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        request: &'a Message,
        mut response: Message,
    ) -> HookFuture<'a, Option<Message>> {
        Box::pin(async move {
            if request.question()?.name.to_string() == "ns.example." {
                return None;
            }
            response.header.ad = false;
            Some(response)
        })
    }
}

impl QueryLogger for Everything {
    fn log(&self, entry: Arc<QueryLogEntry>) -> HookFuture<'_, ()> {
        Box::pin(async move {
            assert!(entry.response.header.qr);
            self.shared.logged.fetch_add(1, Ordering::SeqCst);
        })
    }
}

fn catalog() -> &'static [AppDescriptor] {
    let mut v: Vec<AppDescriptor> = netronym_apps::CATALOG
        .iter()
        .map(|d| AppDescriptor { ..*d })
        .collect();
    v.push(AppDescriptor {
        name: "Everything",
        version: "1",
        description: "test",
        default_config: Some("{\"answer\": \"203.0.113.1\"}"),
        retired: false,
        classes: || vec![Arc::new(Everything { shared: shared() }) as Arc<dyn AppClass>],
    });
    Box::leak(v.into_boxed_slice())
}

#[tokio::test(flavor = "multi_thread")]
async fn apps_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let p = pipeline();
    let apps = AppManager::new(
        dir.path(),
        catalog(),
        &p,
        Name::parse("ns1.example.").unwrap(),
    );
    apps.load_all().await.unwrap();

    // Every app runs from the start, without a folder: What Is My Dns answers the client.
    assert!(!dir.path().join("apps/What Is My Dns").exists());
    let list = apps.list().await;
    let wimd = list.iter().find(|a| a.name == "What Is My Dns").unwrap();
    assert!(wimd.installed && wimd.available && !wimd.configured && !wimd.retired);
    assert_eq!(wimd.classes[0].kinds, ["app_record"]);
    let r = ask(&p, "whoami.example.", Rtype::A).await;
    assert_eq!(
        (r.rcode, r.header.aa, answers(&r)),
        (Rcode::NOERROR, true, vec!["192.0.2.200".to_string()])
    );
    assert_eq!(r.answers[0].ttl, 300);
    let r = ask_from(&p, "whoami.example.", Rtype::AAAA, "[2001:db8::7]:53")
        .await
        .unwrap();
    assert_eq!(answers(&r), ["2001:db8::7"]);
    let r = ask(&p, "whoami.example.", Rtype::AAAA).await;
    assert_eq!(
        (r.rcode, r.answers.len(), r.authority[0].rtype),
        (Rcode::NOERROR, 0, Rtype::SOA),
        "NODATA for the other family"
    );
    let r = ask(&p, "x.wild.example.", Rtype::TXT).await;
    assert_eq!(
        answers(&r),
        ["\"192.0.2.200\""],
        "wildcard APP records, app names in any case"
    );
    let r = ask(&p, "gone.example.", Rtype::A).await;
    assert_eq!(r.rcode, Rcode::SERVFAIL, "an app that is not in this build");
    assert_eq!(r.authority[0].rtype, Rtype::SOA);
    assert!(!dir.path().join("apps/What Is My Dns").exists());

    // Every hook kind, running with the app's default configuration.
    let r = ask(&p, "app.test-app.", Rtype::A).await;
    assert_eq!(answers(&r), ["203.0.113.1"], "authoritative handler");
    assert_eq!(apps.config("everything").await.unwrap(), None);
    assert!(
        ask_from(&p, "drop.example.", Rtype::A, "192.0.2.200:5353")
            .await
            .is_none(),
        "dropped"
    );
    assert_eq!(
        ask(&p, "refuse.example.", Rtype::A).await.rcode,
        Rcode::REFUSED
    );
    assert!(
        ask_from(&p, "ns.example.", Rtype::A, "192.0.2.200:5353")
            .await
            .is_none(),
        "dropped by the post-processor"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        shared().logged.load(Ordering::SeqCst) >= 2,
        "query logger: the answered requests"
    );

    // Configuration: a bad one is refused and the running app kept.
    assert!(
        apps.set_config("Everything", "{\"answer\": \"nope\"}")
            .await
            .is_err()
    );
    assert_eq!(
        answers(&ask(&p, "app.test-app.", Rtype::A).await),
        ["203.0.113.1"]
    );
    assert!(!dir.path().join("apps/Everything").exists());
    let info = apps
        .set_config("Everything", "{\"answer\": \"203.0.113.2\"}")
        .await
        .unwrap();
    assert!(info.configured);
    assert_eq!(
        answers(&ask(&p, "app.test-app.", Rtype::A).await),
        ["203.0.113.2"]
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("apps/Everything/dnsApp.config")).unwrap(),
        "{\"answer\": \"203.0.113.2\"}"
    );

    // Deleting the configuration goes back to the default.
    let info = apps.clear_config("everything").await.unwrap();
    assert!(!info.configured && info.error.is_none());
    assert!(!dir.path().join("apps/Everything/dnsApp.config").exists());
    assert_eq!(
        answers(&ask(&p, "app.test-app.", Rtype::A).await),
        ["203.0.113.1"]
    );
    assert!(apps.clear_config("No Such App").await.is_err());

    // A reset deletes the folder with its files; the app keeps running with its defaults.
    apps.set_config("Everything", "{\"answer\": \"203.0.113.3\"}")
        .await
        .unwrap();
    apps.put_file("Everything", "data.txt", b"abc")
        .await
        .unwrap();
    assert_eq!(
        apps.read_file("everything", "data.txt").await.unwrap(),
        b"abc"
    );
    assert!(apps.read_file("everything", "other.txt").await.is_err());
    // Only the folder's or the app's own name resets it, not the name in another case.
    assert!(apps.reset("everything").await.is_err());
    assert!(dir.path().join("apps/Everything").exists());
    apps.reset("Everything").await.unwrap().unwrap();
    assert!(!dir.path().join("apps/Everything").exists());
    assert_eq!(apps.files("everything").await.unwrap().len(), 0);
    assert_eq!(
        answers(&ask(&p, "app.test-app.", Rtype::A).await),
        ["203.0.113.1"]
    );
    assert!(apps.reset("No Such App").await.is_err());

    // A restart loads the configured apps; a folder of an unknown app is listed as unavailable
    // and can be removed.
    apps.set_config("Everything", "{\"answer\": \"203.0.113.2\"}")
        .await
        .unwrap();
    std::fs::create_dir_all(dir.path().join("apps/Query Logs (Sqlite)")).unwrap();
    let p2 = pipeline();
    let apps2 = AppManager::new(
        dir.path(),
        catalog(),
        &p2,
        Name::parse("ns1.example.").unwrap(),
    );
    apps2.load_all().await.unwrap();
    assert_eq!(
        answers(&ask(&p2, "app.test-app.", Rtype::A).await),
        ["203.0.113.2"]
    );
    let q = apps2.get("query logs (sqlite)").await.unwrap();
    assert!(q.installed && !q.available && q.error.is_some());
    assert!(apps2.reset("query logs (sqlite)").await.is_err());
    assert!(dir.path().join("apps/Query Logs (Sqlite)").exists());
    assert!(
        apps2.reset("Query Logs (Sqlite)").await.unwrap().is_none(),
        "not an app of this build"
    );
    assert!(!dir.path().join("apps/Query Logs (Sqlite)").exists());
    assert!(apps2.get("query logs (sqlite)").await.is_err());
    assert!(!apps2.list().await.iter().any(|a| !a.available));
}
