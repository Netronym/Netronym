//! The feature framework end to end: features that always run, every hook kind in the pipeline,
//! APP records, What Is My Dns, and settings that restart only the features reading them.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use netronym_proto::edns::Edns;
use netronym_proto::{Message, Name, Question, Rcode, Rdata, ResourceRecord, Rtype};
use netronym_server::pipeline::*;
use netronym_server::recordtypes::{
    Feature, FeatureClass, FeatureSettings, RecordTypes, SettingsSection, ZoneAlias,
    ZoneAliasesConfig,
};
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

// A test feature with every hook; it answers `app.test-app.` with 203.0.113.1.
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

impl FeatureClass for Everything {
    fn class_path(&self) -> &'static str {
        "Everything.App"
    }

    fn preference(&self) -> u8 {
        10
    }

    fn init<'a>(
        &'a self,
        host: &'a FeatureHost,
        _settings: &'a FeatureSettings,
    ) -> HookFuture<'a, Result<(), String>> {
        Box::pin(async move {
            assert_eq!(host.feature, "Everything");
            assert!(host.files_dir.is_absolute());
            *self.shared.answer.lock().unwrap() = "203.0.113.1".to_string();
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

static ALIAS_INITS: AtomicUsize = AtomicUsize::new(0);
static DNSBL_INITS: AtomicUsize = AtomicUsize::new(0);

/// Counts how often it is started.
struct Counting(&'static AtomicUsize, &'static str);

impl FeatureClass for Counting {
    fn class_path(&self) -> &'static str {
        self.1
    }

    fn init<'a>(
        &'a self,
        _host: &'a FeatureHost,
        _settings: &'a FeatureSettings,
    ) -> HookFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }

    fn hooks(self: Arc<Self>) -> ClassHooks {
        ClassHooks::default()
    }
}

fn everything() -> Feature {
    Feature {
        technitium_app: "Everything",
        section: None,
        classes: || vec![Arc::new(Everything { shared: shared() }) as Arc<dyn FeatureClass>],
    }
}

fn counting() -> [Feature; 2] {
    [
        Feature {
            technitium_app: "Counts aliases",
            section: Some(SettingsSection::ZoneAliases),
            classes: || {
                vec![Arc::new(Counting(&ALIAS_INITS, "Counts.Aliases")) as Arc<dyn FeatureClass>]
            },
        },
        Feature {
            technitium_app: "Counts lists",
            section: Some(SettingsSection::Dnsbl),
            classes: || {
                vec![Arc::new(Counting(&DNSBL_INITS, "Counts.Lists")) as Arc<dyn FeatureClass>]
            },
        },
    ]
}

/// The built-in features and `extra`.
fn catalog(extra: impl IntoIterator<Item = Feature>) -> &'static [Feature] {
    let mut v: Vec<Feature> = netronym_recordtypes::FEATURES
        .iter()
        .map(|d| Feature { ..*d })
        .collect();
    v.extend(extra);
    Box::leak(v.into_boxed_slice())
}

#[tokio::test(flavor = "multi_thread")]
async fn features_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    let p = pipeline();
    let types = RecordTypes::new(
        &data,
        catalog([everything()]),
        &p,
        Name::parse("ns1.example.").unwrap(),
        FeatureSettings::default(),
    );
    types.load_all().await;

    // Every feature runs from the start: What Is My Dns answers the client.
    let kinds = types.kinds().await;
    let wimd = kinds.iter().find(|k| k.kind.id == "what_is_my_ip").unwrap();
    assert!(wimd.error.is_none() && wimd.section.is_none());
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

    // Every hook kind.
    let r = ask(&p, "app.test-app.", Rtype::A).await;
    assert_eq!(answers(&r), ["203.0.113.1"], "authoritative handler");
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
}

#[tokio::test(flavor = "multi_thread")]
async fn changed_settings_restart_only_the_features_reading_them() {
    let dir = tempfile::tempdir().unwrap();
    let p = pipeline();
    let types = RecordTypes::new(
        dir.path(),
        catalog(counting()),
        &p,
        Name::parse("ns1.example.").unwrap(),
        FeatureSettings::default(),
    );
    types.load_all().await;
    let counts = || {
        (
            ALIAS_INITS.load(Ordering::SeqCst),
            DNSBL_INITS.load(Ordering::SeqCst),
        )
    };
    let before = counts();
    let r = ask(&p, "ns.alias.test.", Rtype::A).await;
    assert_eq!(r.rcode, Rcode::REFUSED, "not aliased yet");

    let settings = FeatureSettings {
        zone_aliases: ZoneAliasesConfig {
            alias: vec![ZoneAlias {
                name: "alias.test".into(),
                zone: "example".into(),
                enabled: true,
            }],
        },
        ..FeatureSettings::default()
    };
    assert_eq!(types.reconfigure(settings.clone()), ["zone_aliases"]);
    assert_eq!(
        types.reconfigure(settings),
        Vec::<&str>::new(),
        "the same again changes nothing"
    );
    types.settle().await;
    types.settle().await;
    let after = counts();
    assert_eq!(after.0, before.0 + 1, "the alias feature restarted once");
    assert_eq!(after.1, before.1, "the DNSBL feature did not");
    let r = ask(&p, "ns.alias.test.", Rtype::A).await;
    assert_eq!(
        (r.rcode, answers(&r)),
        (Rcode::NOERROR, vec!["192.0.2.53".to_string()])
    );

    // Files changing restarts the section's features whatever the settings say.
    types.restart_section(SettingsSection::Dnsbl).await;
    assert_eq!(counts(), (after.0, after.1 + 1));
}
