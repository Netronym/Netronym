//! Safe search (AdGuard Home `internal/filtering/safesearch`): search engines' hosts are pointed
//! at their safe variants (`www.google.com` → `forcesafesearch.google.com`). The rules ship
//! with Netronym (`data/safesearch/*.txt`, from AdGuard Home).
//!
//! Derived from AdGuard Home `internal/filtering/safesearch.go` and
//! `internal/filtering/safesearch/*` (GPL-3.0), translated to Rust and modified.

use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::engine::{Engine, Request};
use crate::rewrite::DnsRewrite;

/// Which engines safe search covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields, default)]
pub struct SafeSearch {
    pub enabled: bool,
    pub bing: bool,
    pub duckduckgo: bool,
    pub ecosia: bool,
    pub google: bool,
    pub pixabay: bool,
    pub yandex: bool,
    pub youtube: bool,
}

impl Default for SafeSearch {
    /// Off, with every engine selected for when it is turned on (as AdGuard Home).
    fn default() -> SafeSearch {
        SafeSearch {
            enabled: false,
            bing: true,
            duckduckgo: true,
            ecosia: true,
            google: true,
            pixabay: true,
            yandex: true,
            youtube: true,
        }
    }
}

const ENGINES: [(&str, &str); 7] = [
    ("bing", include_str!("../data/safesearch/bing.txt")),
    (
        "duckduckgo",
        include_str!("../data/safesearch/duckduckgo.txt"),
    ),
    ("ecosia", include_str!("../data/safesearch/ecosia.txt")),
    ("google", include_str!("../data/safesearch/google.txt")),
    ("pixabay", include_str!("../data/safesearch/pixabay.txt")),
    ("yandex", include_str!("../data/safesearch/yandex.txt")),
    ("youtube", include_str!("../data/safesearch/youtube.txt")),
];

fn engine() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| Engine::new(ENGINES.iter().enumerate().map(|(i, (_, t))| (i as u32, *t))))
}

impl SafeSearch {
    fn covers(&self, engine: usize) -> bool {
        [
            self.bing,
            self.duckduckgo,
            self.ecosia,
            self.google,
            self.pixabay,
            self.yandex,
            self.youtube,
        ][engine]
    }

    /// The rewrite for `host`, with the rule text, when safe search is on and covers it.
    pub fn check(&self, host: &str) -> Option<(&'static DnsRewrite, &'static str)> {
        if !self.enabled {
            return None;
        }
        self.rewrite_in(engine(), host)
    }

    fn rewrite_in<'e>(&self, engine: &'e Engine, host: &str) -> Option<(&'e DnsRewrite, &'e str)> {
        let m = engine.matches(&Request::new(host, netronym_proto::Rtype::A));
        m.dns_rewrites()
            .into_iter()
            .find(|r| r.lists().any(|l| self.covers(l as usize)))
            .and_then(|r| r.dnsrewrite.as_deref().map(|d| (d, &*r.text)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engines() {
        for (i, (name, _)) in ENGINES.iter().enumerate() {
            let stats = &engine().stats().lists[&(i as u32)];
            assert!(
                stats.invalid == 0 && stats.ignored == 0 && stats.rules > 0,
                "{name}: {stats:?}"
            );
        }
        let on = SafeSearch {
            enabled: true,
            ..Default::default()
        };
        let (rw, _) = on.check("www.google.de").unwrap();
        assert_eq!(rw.cname.as_deref(), Some("forcesafesearch.google.com"));
        assert!(on.check("sub.www.google.de").is_none());
        let (rw, _) = on.check("www.yandex.ru").unwrap();
        assert_eq!(rw.value.as_ref().unwrap().to_string(), "213.180.193.56");
        assert!(SafeSearch::default().check("www.google.de").is_none());
        let no_google = SafeSearch {
            google: false,
            ..on
        };
        assert!(no_google.check("www.google.de").is_none());
        assert!(no_google.check("www.youtube.com").is_some());
    }

    #[test]
    fn rule_in_several_engines() {
        let e = Engine::new([
            (0, "||x.example^$dnsrewrite=safe.example"),
            (3, "||x.example^$dnsrewrite=safe.example"),
        ]);
        let only_google = SafeSearch {
            enabled: true,
            bing: false,
            duckduckgo: false,
            ecosia: false,
            google: true,
            pixabay: false,
            yandex: false,
            youtube: false,
        };
        let (rw, text) = only_google.rewrite_in(&e, "x.example").unwrap();
        assert_eq!(
            (rw.cname.as_deref(), text),
            (Some("safe.example"), "||x.example^$dnsrewrite=safe.example")
        );
        let neither = SafeSearch {
            google: false,
            ..only_google
        };
        assert!(neither.rewrite_in(&e, "x.example").is_none());
    }
}
