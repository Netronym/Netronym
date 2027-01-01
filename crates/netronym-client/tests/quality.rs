//! Per-upstream Extended DNS Error and DNSSEC verdict counts, through real UDP queries.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use netronym_client::client::{DnssecFailure, Rejection, ResponseValidator};
use netronym_client::{
    ClientSettings, ConnectionPool, DnsClient, HealthRegistry, NameServerAddress, Strategy,
    UpstreamOptions,
};
use netronym_proto::edns::{Edns, EdnsOption};
use netronym_proto::{DnssecStatus, Message, Name, Question, Rtype};
use support::*;

fn question() -> Question {
    Question::new(Name::parse("www.example.").unwrap(), Rtype::A)
}

fn client(addr: std::net::SocketAddr, registry: &Arc<HealthRegistry>) -> DnsClient {
    DnsClient::with_upstreams(
        vec![(
            NameServerAddress::parse(&format!("udp://{addr}")).unwrap(),
            UpstreamOptions::default(),
        )],
        ClientSettings {
            timeout: Duration::from_millis(500),
            retries: 1,
            strategy: Strategy::Sequential,
            health: Some(registry.clone()),
            pool: Arc::new(ConnectionPool::default()),
            ..ClientSettings::default()
        },
    )
}

fn snapshot(registry: &HealthRegistry) -> netronym_client::QualitySnapshot {
    registry
        .snapshot(Instant::now())
        .into_iter()
        .next()
        .unwrap()
        .quality
}

#[tokio::test]
async fn extended_errors_in_an_answer_are_counted_for_its_upstream() {
    let registry = Arc::new(HealthRegistry::new());
    let (addr, _) = udp_server(
        "127.0.0.1:0",
        handler(|req| {
            let mut r = answer(&req);
            r.edns = Some(Edns {
                options: vec![EdnsOption::ExtendedError {
                    info_code: 15,
                    extra_text: String::new(),
                }],
                ..Edns::default()
            });
            Some(r)
        }),
    )
    .await;
    let c = client(addr, &registry);
    c.resolve(question()).await.unwrap();
    assert_eq!(snapshot(&registry).ede, [(15, 1)]);
}

fn validator(
    f: impl Fn(Message) -> Result<Message, Rejection> + Send + Sync + 'static,
) -> ResponseValidator {
    Arc::new(move |m, _| {
        let r = f(m).map(|m| (m, Vec::new()));
        Box::pin(async move { r })
    })
}

#[tokio::test]
async fn a_secure_answer_and_a_bogus_one_are_counted() {
    let registry = Arc::new(HealthRegistry::new());
    let (addr, _) = udp_server("127.0.0.1:0", answering()).await;
    let c = client(addr, &registry);
    let request = Message::query(1, question());

    let secure = validator(|mut m| {
        for r in &mut m.answers {
            r.dnssec = DnssecStatus::Secure;
        }
        Ok(m)
    });
    c.internal_resolve_validated(&request, false, Some(secure))
        .await
        .unwrap();
    assert_eq!(snapshot(&registry).dnssec, [1, 0, 0, 0]);

    let bogus = validator(|m| {
        Err(Rejection::Dnssec(Box::new(DnssecFailure {
            reason: "bad signature".into(),
            response: m,
            extended_errors: Vec::new(),
            upstream: None,
        })))
    });
    assert!(
        c.internal_resolve_validated(&request, false, Some(bogus))
            .await
            .is_err()
    );
    assert_eq!(snapshot(&registry).dnssec, [1, 0, 1, 0]);
}

#[tokio::test]
async fn missing_rrsigs_are_bogus_only_for_the_try_the_caller_gives_up_on() {
    use netronym_client::{ClientError, ExtendedError};
    let registry = Arc::new(HealthRegistry::new());
    let (addr, _) = udp_server("127.0.0.1:0", answering()).await;
    let c = client(addr, &registry);
    let request = Message::query(1, question());
    let missing = || {
        validator(|m| {
            Err(Rejection::Dnssec(Box::new(DnssecFailure {
                reason: "RRSIGs missing".into(),
                response: m,
                extended_errors: vec![ExtendedError::new(10, "")],
                upstream: None,
            })))
        })
    };
    let secure = validator(|mut m| {
        for r in &mut m.answers {
            r.dnssec = DnssecStatus::Secure;
        }
        Ok(m)
    });
    // A first try that lacked RRSIGs and a second that validated: one Secure, no Bogus.
    let Err(ClientError::Dnssec(_)) = c
        .internal_resolve_validated(&request, false, Some(missing()))
        .await
    else {
        panic!("expected a DNSSEC failure");
    };
    c.internal_resolve_validated(&request, false, Some(secure))
        .await
        .unwrap();
    assert_eq!(snapshot(&registry).dnssec, [1, 0, 0, 0]);
    // A try the caller gives up on is counted by the caller.
    let Err(ClientError::Dnssec(f)) = c
        .internal_resolve_validated(&request, false, Some(missing()))
        .await
    else {
        panic!("expected a DNSSEC failure");
    };
    assert_eq!(snapshot(&registry).dnssec, [1, 0, 0, 0]);
    f.note_bogus();
    assert_eq!(snapshot(&registry).dnssec, [1, 0, 1, 0]);
}

#[tokio::test]
async fn without_a_validator_no_verdict_is_counted() {
    let registry = Arc::new(HealthRegistry::new());
    let (addr, _) = udp_server("127.0.0.1:0", answering()).await;
    let c = client(addr, &registry);
    c.resolve(question()).await.unwrap();
    assert_eq!(snapshot(&registry).dnssec, [0; 4]);
}

fn secure_answers(mut m: Message) -> Message {
    for r in &mut m.answers {
        r.dnssec = DnssecStatus::Secure;
    }
    m
}

/// A validator that finds RRSIGs missing in what the server on `stripping` sent.
fn strips_rrsigs_from(stripping: std::net::SocketAddr) -> ResponseValidator {
    Arc::new(move |m, server| {
        let r = if server.port() == stripping.port() {
            Err(Rejection::Dnssec(Box::new(DnssecFailure {
                reason: "RRSIGs missing".into(),
                response: m,
                extended_errors: vec![netronym_client::ExtendedError::new(10, "")],
                upstream: None,
            })))
        } else {
            Ok((secure_answers(m), Vec::new()))
        };
        Box::pin(async move { r })
    })
}

fn pair(
    a: std::net::SocketAddr,
    b: std::net::SocketAddr,
    strategy: Strategy,
    concurrency: usize,
    registry: &Arc<HealthRegistry>,
) -> DnsClient {
    DnsClient::with_upstreams(
        [a, b]
            .map(|s| {
                (
                    NameServerAddress::parse(&format!("udp://{s}")).unwrap(),
                    UpstreamOptions::default(),
                )
            })
            .to_vec(),
        ClientSettings {
            timeout: Duration::from_millis(2000),
            retries: 1,
            concurrency,
            strategy,
            health: Some(registry.clone()),
            pool: Arc::new(ConnectionPool::default()),
            ..ClientSettings::default()
        },
    )
}

fn dnssec_of(c: &DnsClient, i: usize) -> [u64; 4] {
    c.upstreams()[i].entry().unwrap().quality.snapshot().dnssec
}

#[tokio::test]
async fn a_missing_rrsigs_failure_another_forwarder_made_up_for_is_counted() {
    // Asked in order (a worker), asked at once (two workers), and hedged over after the first
    // is slow: in each the second answers and the first, which sent no RRSIGs, is Bogus.
    let ms = Duration::from_millis;
    let cases = [
        (Strategy::Sequential, 1, ms(0), ms(0)),
        (Strategy::Parallel, 2, ms(0), ms(300)),
        (Strategy::Fastest, 1, ms(800), ms(0)),
    ];
    for (strategy, concurrency, a_delay, b_delay) in cases {
        let registry = Arc::new(HealthRegistry::new());
        let (a, _) = slow_udp_server("127.0.0.1:0", a_delay, answering()).await;
        let (b, _) = slow_udp_server("127.0.0.1:0", b_delay, answering()).await;
        let c = pair(a, b, strategy, concurrency, &registry);
        let request = Message::query(1, question());
        c.internal_resolve_validated(&request, true, Some(strips_rrsigs_from(a)))
            .await
            .unwrap_or_else(|e| panic!("{strategy:?}: {e}"));
        // The ones that finish after the answer are counted when they do.
        let mut counts = (dnssec_of(&c, 0), dnssec_of(&c, 1));
        for _ in 0..40 {
            if counts.0[2] == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            counts = (dnssec_of(&c, 0), dnssec_of(&c, 1));
        }
        assert_eq!(counts, ([0, 0, 1, 0], [1, 0, 0, 0]), "{strategy:?}");
    }
}

#[tokio::test]
async fn a_missing_rrsigs_failure_a_later_error_replaced_is_counted() {
    let registry = Arc::new(HealthRegistry::new());
    let (a, _) = udp_server("127.0.0.1:0", answering()).await;
    // The second forwarder is refused by the validator for another reason.
    let (b, _) = udp_server("127.0.0.1:0", answering()).await;
    let c = pair(a, b, Strategy::Sequential, 1, &registry);
    let request = Message::query(1, question());
    let validator: ResponseValidator = Arc::new(move |m, server| {
        let r = if server.port() == a.port() {
            Err(Rejection::Dnssec(Box::new(DnssecFailure {
                reason: "RRSIGs missing".into(),
                response: m,
                extended_errors: vec![netronym_client::ExtendedError::new(10, "")],
                upstream: None,
            })))
        } else {
            Err(Rejection::Error(Box::new(
                netronym_client::ClientError::Io(std::io::Error::other("no DNSKEY")),
            )))
        };
        Box::pin(async move { r })
    });
    let Err(netronym_client::ClientError::Io(_)) = c
        .internal_resolve_validated(&request, true, Some(validator))
        .await
    else {
        panic!("expected the second failure");
    };
    assert_eq!(dnssec_of(&c, 0), [0, 0, 1, 0], "replaced, so counted");
}

#[tokio::test]
async fn a_failure_is_attributed_to_its_upstream_after_a_fallback_to_tcp() {
    let registry = Arc::new(HealthRegistry::new());
    let (addr, _, tcp) = udp_tcp_server(
        handler(|m| {
            let mut r = answer(&m);
            r.header.tc = true;
            r.answers.clear();
            Some(r)
        }),
        answering(),
    )
    .await;
    let c = client(addr, &registry);
    let entry = c.upstreams()[0].entry().unwrap().clone();
    let request = Message::query(1, question());

    let secure = validator(|m| Ok(secure_answers(m)));
    let r = c
        .internal_resolve_validated(&request, false, Some(secure))
        .await
        .unwrap();
    assert_eq!(tcp.count(), 1);
    assert_eq!(r.server.unwrap().protocol(), netronym_client::Protocol::Tcp);
    assert!(Arc::ptr_eq(r.upstream.as_ref().unwrap(), &entry));

    let Err(netronym_client::ClientError::Dnssec(f)) = c
        .internal_resolve_validated(&request, false, Some(strips_rrsigs_from(addr)))
        .await
    else {
        panic!("expected a DNSSEC failure");
    };
    assert!(Arc::ptr_eq(f.upstream.as_ref().unwrap(), &entry));
    f.note_bogus();
    assert_eq!(snapshot(&registry).dnssec, [1, 0, 1, 0]);
}
