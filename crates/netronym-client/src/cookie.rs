//! Client side of DNS Cookies (RFC 7873 section 5.1 and 5.3, RFC 9018 section 3).
//!
//! Each server address (IP and port) gets its own random client cookie and the server cookie it returned.
//! A server that answers without a cookie is sent none for five minutes and then a new client
//! cookie, so an old one is never shown to a server not known to support cookies (RFC 9018
//! section 8.1). A response carrying a cookie must echo our client cookie, or it is dropped as
//! spoofed. The jar is bounded; forgetting a server only costs one round of learning.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use netronym_proto::Message;
use netronym_proto::edns::EdnsOption;

/// RFC 9018 section 8.1: how long a server without cookie support is sent none.
const NO_SUPPORT_PAUSE: Duration = Duration::from_secs(300);
const MAX_SERVERS: usize = 10_000;

#[derive(Debug, Clone)]
struct Entry {
    client: [u8; 8],
    server: Vec<u8>,
    paused_until: Option<Instant>,
}

static JAR: LazyLock<Mutex<HashMap<SocketAddr, Entry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn new_client_cookie() -> [u8; 8] {
    let mut c = [0u8; 8];
    if getrandom::fill(&mut c).is_err() {
        c = (crate::random::random_u16() as u64 * 0x9e37_79b9_7f4a_7c15).to_le_bytes();
    }
    c
}

/// What the response said about cookies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CookieResponse {
    /// No cookie was sent, so there is nothing to check.
    NotSent,
    /// The response echoes our client cookie.
    Good,
    /// BADCOOKIE with our client cookie: resend with the new server cookie (now in the jar).
    Retry,
    /// The response carries a cookie that is not ours: a spoofed answer.
    Mismatch,
    /// The server answered without a cookie.
    Unsupported,
}

/// Puts our COOKIE option into `request` for `server` (replacing any), unless the server is
/// known not to support cookies or the request has no EDNS. Returns the client cookie sent.
pub fn attach(request: &mut Message, server: SocketAddr) -> Option<[u8; 8]> {
    let edns = request.edns.as_mut()?;
    let now = Instant::now();
    let mut jar = JAR.lock().unwrap_or_else(|e| e.into_inner());
    if !jar.contains_key(&server) && jar.len() >= MAX_SERVERS {
        jar.clear();
    }
    let e = jar.entry(server).or_insert_with(|| Entry {
        client: new_client_cookie(),
        server: Vec::new(),
        paused_until: None,
    });
    if let Some(until) = e.paused_until {
        if now < until {
            return None;
        }
        // Back after a pause: a client cookie never seen by this server.
        *e = Entry {
            client: new_client_cookie(),
            server: Vec::new(),
            paused_until: None,
        };
    }
    edns.options
        .retain(|o| !matches!(o, EdnsOption::Cookie { .. }));
    edns.options.push(EdnsOption::Cookie {
        client: e.client,
        server: e.server.clone(),
    });
    Some(e.client)
}

/// RFC 7873 section 5.3: checks the response to a request sent with `sent` and learns the
/// server cookie.
pub fn check(response: &Message, server: SocketAddr, sent: Option<[u8; 8]>) -> CookieResponse {
    let Some(sent) = sent else {
        return CookieResponse::NotSent;
    };
    let cookie = response.edns.as_ref().and_then(|e| {
        e.options.iter().find_map(|o| match o {
            EdnsOption::Cookie { client, server } => Some((*client, server.clone())),
            _ => None,
        })
    });
    let mut jar = JAR.lock().unwrap_or_else(|e| e.into_inner());
    match cookie {
        None => {
            if let Some(e) = jar.get_mut(&server) {
                e.paused_until = Some(Instant::now() + NO_SUPPORT_PAUSE);
            }
            CookieResponse::Unsupported
        }
        Some((client, _)) if client != sent => CookieResponse::Mismatch,
        Some((client, server_cookie)) => {
            if let Some(e) = jar.get_mut(&server)
                && e.client == client
                && (8..=32).contains(&server_cookie.len())
            {
                e.server = server_cookie;
            }
            if response.rcode == netronym_proto::Rcode::BADCOOKIE {
                CookieResponse::Retry
            } else {
                CookieResponse::Good
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn forget(server: SocketAddr) {
    JAR.lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&server);
}

#[cfg(test)]
mod tests {
    use super::*;
    use netronym_proto::edns::Edns;
    use netronym_proto::{Name, Question, Rcode, Rtype};

    fn query() -> Message {
        let mut m = Message::query(1, Question::new(Name::parse("example.").unwrap(), Rtype::A));
        m.edns = Some(Edns::default());
        m
    }

    fn reply(cookie: Option<EdnsOption>, rcode: Rcode) -> Message {
        let mut r = Message::response_to(&query());
        r.rcode = rcode;
        r.edns = Some(Edns {
            options: cookie.into_iter().collect(),
            ..Edns::default()
        });
        r
    }

    fn sent_server(m: &Message) -> Vec<u8> {
        m.edns
            .as_ref()
            .unwrap()
            .options
            .iter()
            .find_map(|o| match o {
                EdnsOption::Cookie { server, .. } => Some(server.clone()),
                _ => None,
            })
            .unwrap()
    }

    #[test]
    fn learn_check_and_pause() {
        let ip: SocketAddr = "192.0.2.201:53".parse().unwrap();
        forget(ip);
        let mut q = query();
        let c = attach(&mut q, ip).unwrap();
        assert!(sent_server(&q).is_empty());
        // The server cookie is learned and sent next time.
        let sc = vec![1u8; 16];
        let good = reply(
            Some(EdnsOption::Cookie {
                client: c,
                server: sc.clone(),
            }),
            Rcode::NOERROR,
        );
        assert_eq!(check(&good, ip, Some(c)), CookieResponse::Good);
        let mut q = query();
        assert_eq!(
            attach(&mut q, ip),
            Some(c),
            "same client cookie for the same server"
        );
        assert_eq!(sent_server(&q), sc);
        // Someone else's cookie: spoofed.
        let spoof = reply(
            Some(EdnsOption::Cookie {
                client: [9; 8],
                server: sc.clone(),
            }),
            Rcode::NOERROR,
        );
        assert_eq!(check(&spoof, ip, Some(c)), CookieResponse::Mismatch);
        // BADCOOKIE teaches a new server cookie.
        let nsc = vec![2u8; 16];
        let bad = reply(
            Some(EdnsOption::Cookie {
                client: c,
                server: nsc.clone(),
            }),
            Rcode::BADCOOKIE,
        );
        assert_eq!(check(&bad, ip, Some(c)), CookieResponse::Retry);
        let mut q = query();
        attach(&mut q, ip);
        assert_eq!(sent_server(&q), nsc);
        // Another server, another client cookie.
        let other: SocketAddr = "192.0.2.202:53".parse().unwrap();
        forget(other);
        let mut q = query();
        assert_ne!(attach(&mut q, other), Some(c));
        // No cookie in the answer: none sent for a while.
        assert_eq!(
            check(&reply(None, Rcode::NOERROR), ip, Some(c)),
            CookieResponse::Unsupported
        );
        let mut q = query();
        assert_eq!(attach(&mut q, ip), None);
        assert!(q.edns.unwrap().options.is_empty());
        // No EDNS, no cookie.
        let mut plain = Message::query(1, Question::new(Name::root(), Rtype::NS));
        assert_eq!(attach(&mut plain, other), None);
    }
}
