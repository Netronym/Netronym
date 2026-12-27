//! Server side of DNS Cookies (RFC 7873 section 5.2, RFC 9018).
//!
//! A request carrying a COOKIE option gets the client cookie back with a server cookie: the one
//! it sent when that is still valid and fresh, else a new one. In `required` mode a UDP request
//! without a valid server cookie is not answered in full: with a client cookie it gets
//! BADCOOKIE and a fresh server cookie (RFC 7873 section 5.2.3), without one a truncated reply
//! that sends it to TCP, so spoofed-source UDP cannot be used for amplification.

use std::net::IpAddr;

use netronym_proto::cookie::{ServerCookieCheck, check_server_cookie, server_cookie};
use netronym_proto::edns::EdnsOption;
use netronym_proto::{Message, Rcode};

/// How the server treats DNS Cookies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CookieMode {
    /// COOKIE options are ignored.
    Off,
    /// Cookies are answered; requests without a valid server cookie are still answered.
    #[default]
    On,
    /// UDP requests need a valid server cookie (see the module documentation).
    Required,
}

#[derive(Debug, Clone)]
pub struct CookieSettings {
    pub mode: CookieMode,
    /// The current secret first, then a previous one still accepted during a rollover
    /// (RFC 9018 section 5).
    pub secrets: Vec<[u8; 16]>,
}

impl Default for CookieSettings {
    fn default() -> Self {
        CookieSettings {
            mode: CookieMode::On,
            secrets: vec![random_secret()],
        }
    }
}

/// A fresh random server secret.
pub fn random_secret() -> [u8; 16] {
    let mut s = [0u8; 16];
    // A failing OS RNG leaves a zero secret: cookies still work, only less unguessable.
    let _ = getrandom::fill(&mut s);
    s
}

/// What the request's cookie means for its processing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CookieVerdict {
    /// No cookie handling (mode off, or no COOKIE option outside `required`).
    None,
    /// Answer normally and add this COOKIE option to the response.
    Answer(EdnsOption),
    /// `required`: answer BADCOOKIE with this COOKIE option instead.
    BadCookie(EdnsOption),
    /// `required`, UDP without any cookie: answer truncated (TC) so the client retries over TCP.
    Truncate,
}

fn unix_now() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as u32)
}

impl CookieSettings {
    /// RFC 7873 section 5.2 for one request from `client_ip` (`udp`: over UDP).
    pub fn verdict(&self, request: &Message, client_ip: IpAddr, udp: bool) -> CookieVerdict {
        self.verdict_at(request, client_ip, udp, unix_now())
    }

    pub fn verdict_at(
        &self,
        request: &Message,
        client_ip: IpAddr,
        udp: bool,
        now: u32,
    ) -> CookieVerdict {
        if self.mode == CookieMode::Off || self.secrets.is_empty() {
            return CookieVerdict::None;
        }
        let cookie = request.edns.as_ref().and_then(|e| {
            e.options.iter().find_map(|o| match o {
                EdnsOption::Cookie { client, server } => Some((*client, server.clone())),
                _ => None,
            })
        });
        let Some((client, server)) = cookie else {
            return if self.mode == CookieMode::Required && udp && request.edns.is_some() {
                CookieVerdict::Truncate
            } else {
                CookieVerdict::None
            };
        };
        let check = if server.is_empty() {
            ServerCookieCheck::Invalid
        } else {
            check_server_cookie(&self.secrets, &client, &server, client_ip, now)
        };
        let fresh = || EdnsOption::Cookie {
            client,
            server: server_cookie(&self.secrets[0], &client, client_ip, now),
        };
        match check {
            ServerCookieCheck::Valid { renew: false } => {
                CookieVerdict::Answer(EdnsOption::Cookie { client, server })
            }
            ServerCookieCheck::Valid { renew: true } => CookieVerdict::Answer(fresh()),
            ServerCookieCheck::Invalid if self.mode == CookieMode::Required && udp => {
                CookieVerdict::BadCookie(fresh())
            }
            ServerCookieCheck::Invalid => CookieVerdict::Answer(fresh()),
        }
    }
}

/// Adds the COOKIE option to a response that carries EDNS.
pub fn add_to(response: &mut Message, option: &EdnsOption) {
    if let Some(e) = &mut response.edns {
        e.options
            .retain(|o| !matches!(o, EdnsOption::Cookie { .. }));
        e.options.push(option.clone());
    }
}

/// The BADCOOKIE rcode (an extended rcode, RFC 7873 section 8).
pub const BADCOOKIE: Rcode = Rcode::BADCOOKIE;

#[cfg(test)]
mod tests {
    use super::*;
    use netronym_proto::edns::Edns;
    use netronym_proto::{Name, Question, Rtype};

    fn request(cookie: Option<EdnsOption>) -> Message {
        let mut m = Message::query(1, Question::new(Name::parse("example.").unwrap(), Rtype::A));
        m.edns = Some(Edns {
            options: cookie.into_iter().collect(),
            ..Edns::default()
        });
        m
    }

    fn server_part(v: &CookieVerdict) -> Vec<u8> {
        match v {
            CookieVerdict::Answer(EdnsOption::Cookie { server, .. })
            | CookieVerdict::BadCookie(EdnsOption::Cookie { server, .. }) => server.clone(),
            _ => panic!("{v:?}"),
        }
    }

    #[test]
    fn verdicts() {
        let s = CookieSettings::default();
        let ip: IpAddr = "192.0.2.7".parse().unwrap();
        let now = 1_900_000_000;
        assert_eq!(
            s.verdict_at(&request(None), ip, true, now),
            CookieVerdict::None
        );
        // Client cookie only: a new server cookie.
        let first = s.verdict_at(
            &request(Some(EdnsOption::Cookie {
                client: [7; 8],
                server: Vec::new(),
            })),
            ip,
            true,
            now,
        );
        let sc = server_part(&first);
        assert_eq!(sc.len(), 16);
        // The valid cookie is echoed while fresh, renewed after half an hour.
        let with = |server: Vec<u8>| {
            request(Some(EdnsOption::Cookie {
                client: [7; 8],
                server,
            }))
        };
        assert_eq!(
            server_part(&s.verdict_at(&with(sc.clone()), ip, true, now + 60)),
            sc
        );
        assert_ne!(
            server_part(&s.verdict_at(&with(sc.clone()), ip, true, now + 1900)),
            sc
        );
        // From another address it is not valid: a new one (mode on).
        let other: IpAddr = "192.0.2.8".parse().unwrap();
        assert!(matches!(
            s.verdict_at(&with(sc.clone()), other, true, now),
            CookieVerdict::Answer(_)
        ));

        let req = CookieSettings {
            mode: CookieMode::Required,
            ..s.clone()
        };
        assert!(matches!(
            req.verdict_at(&with(sc.clone()), other, true, now),
            CookieVerdict::BadCookie(_)
        ));
        assert!(matches!(
            req.verdict_at(&with(Vec::new()), ip, true, now),
            CookieVerdict::BadCookie(_)
        ));
        assert!(matches!(
            req.verdict_at(&with(sc.clone()), ip, true, now),
            CookieVerdict::Answer(_)
        ));
        assert_eq!(
            req.verdict_at(&request(None), ip, true, now),
            CookieVerdict::Truncate
        );
        // TCP already proves the address.
        assert!(matches!(
            req.verdict_at(&with(Vec::new()), ip, false, now),
            CookieVerdict::Answer(_)
        ));
        assert_eq!(
            req.verdict_at(&request(None), ip, false, now),
            CookieVerdict::None
        );

        let off = CookieSettings {
            mode: CookieMode::Off,
            ..s
        };
        assert_eq!(
            off.verdict_at(&with(sc), ip, true, now),
            CookieVerdict::None
        );
    }
}
