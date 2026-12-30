//! The `$dnsrewrite` modifier value (urlfilter `rules/dnsrewrite.go`).
//!
//! Derived from urlfilter v0.23.4 `rules/dnsrewrite.go` (GPL-3.0), translated to Rust and modified.
//!
//! Forms:
//! - empty: only meaningful in an exception (`@@||x^$dnsrewrite` cancels all rewrites);
//! - shorthand: `NXDOMAIN`/`REFUSED`/`SERVFAIL`/`NOERROR`, an IPv4 or IPv6 address (A/AAAA), or a
//!   host name (CNAME);
//! - full: `RCODE;TYPE;VALUE`, with values for A, AAAA, CNAME, MX, PTR, TXT, SRV, SVCB and HTTPS
//!   (other types carry no value).

use std::net::IpAddr;

use netronym_proto::rdata::{Mx, Srv, Txt};
use netronym_proto::text::tokenize;
use netronym_proto::{Name, Rcode, Rdata, Rtype};

use crate::rule::RuleError;

/// A parsed `$dnsrewrite` value.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DnsRewrite {
    /// The response code (NOERROR unless set).
    pub rcode: Rcode,
    /// The record type of [`DnsRewrite::value`]; `None` when no type was given.
    pub rtype: Option<Rtype>,
    /// The record data, for the types listed in the module documentation.
    pub value: Option<Rdata>,
    /// A CNAME rewrite: the query is answered for this name instead.
    pub cname: Option<String>,
}

impl DnsRewrite {
    /// True for the empty form, which only exceptions use.
    pub fn is_empty(&self) -> bool {
        *self == DnsRewrite::default()
    }

    pub(crate) fn parse(s: &str) -> Result<DnsRewrite, RuleError> {
        let parts: Vec<&str> = s.splitn(3, ';').collect();
        match parts.as_slice() {
            [short] => parse_short(short),
            [rcode, rtype, value] => parse_full(rcode, rtype, value),
            _ => Err(RuleError::new(
                "invalid $dnsrewrite: expected zero or two delimiters",
            )),
        }
    }
}

fn parse_short(s: &str) -> Result<DnsRewrite, RuleError> {
    if s.is_empty() {
        return Ok(DnsRewrite::default());
    }
    if s.bytes().all(|b| b.is_ascii_uppercase()) {
        let rcode = match s {
            "NOERROR" => Rcode::NOERROR,
            "SERVFAIL" => Rcode::SERVFAIL,
            "NXDOMAIN" => Rcode::NXDOMAIN,
            "REFUSED" => Rcode::REFUSED,
            _ => return Err(RuleError::new(format!("unknown $dnsrewrite keyword {s:?}"))),
        };
        return Ok(DnsRewrite {
            rcode,
            ..Default::default()
        });
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(address(Rcode::NOERROR, ip));
    }
    Ok(DnsRewrite {
        cname: Some(hostname(s, "shorthand host name")?),
        ..Default::default()
    })
}

fn address(rcode: Rcode, ip: IpAddr) -> DnsRewrite {
    let (rtype, value) = match ip {
        IpAddr::V4(a) => (Rtype::A, Rdata::A(a)),
        IpAddr::V6(a) => (Rtype::AAAA, Rdata::Aaaa(a)),
    };
    DnsRewrite {
        rcode,
        rtype: Some(rtype),
        value: Some(value),
        cname: None,
    }
}

/// Validates a host name and returns it lowercased, without a trailing dot.
fn hostname(s: &str, what: &str) -> Result<String, RuleError> {
    let bare = s.strip_suffix('.').unwrap_or(s);
    let valid = !bare.is_empty()
        && bare.len() <= 253
        && bare.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                && !l.starts_with('-')
                && !l.ends_with('-')
        });
    if !valid {
        return Err(RuleError::new(format!("invalid {what} {s:?}")));
    }
    Ok(bare.to_ascii_lowercase())
}

fn name(s: &str, what: &str) -> Result<Name, RuleError> {
    if s == "." {
        return Ok(Name::root());
    }
    Name::parse(&hostname(s, what)?).map_err(|e| RuleError::new(format!("invalid {what}: {e}")))
}

fn num(s: &str, what: &str) -> Result<u16, RuleError> {
    s.parse()
        .map_err(|_| RuleError::new(format!("invalid {what} {s:?}")))
}

fn parse_full(rcode: &str, rtype: &str, value: &str) -> Result<DnsRewrite, RuleError> {
    let rcode =
        rcode_from_name(rcode).ok_or_else(|| RuleError::new(format!("unknown rcode {rcode:?}")))?;
    if rcode != Rcode::NOERROR || (rtype.is_empty() && value.is_empty()) {
        return Ok(DnsRewrite {
            rcode,
            ..Default::default()
        });
    }
    let rtype = crate::rule::rtype_from_name(rtype)?;
    let rdata = match rtype {
        Rtype::A | Rtype::AAAA => {
            let ip: IpAddr = value
                .parse()
                .map_err(|_| RuleError::new(format!("{value:?} is not a valid address")))?;
            if ip.is_ipv4() != (rtype == Rtype::A) {
                return Err(RuleError::new(format!(
                    "{value:?} does not fit type {rtype}"
                )));
            }
            return Ok(address(rcode, ip));
        }
        Rtype::CNAME => {
            let cname = hostname(value, "CNAME host")?;
            return Ok(DnsRewrite {
                cname: Some(cname),
                ..Default::default()
            });
        }
        Rtype::MX => {
            let (pref, exchange) = value
                .split_once(' ')
                .ok_or_else(|| RuleError::new(format!("invalid MX {value:?}")))?;
            Rdata::Mx(Mx {
                preference: num(pref, "MX preference")?,
                exchange: name(exchange, "MX exchange")?,
            })
        }
        Rtype::PTR => Rdata::Ptr(name(value, "PTR host")?),
        Rtype::TXT => Rdata::Txt(Txt::from_text(value)),
        Rtype::SRV => {
            let f: Vec<&str> = value.split(' ').collect();
            if f.len() < 4 {
                return Err(RuleError::new(format!(
                    "invalid SRV {value:?}: need four fields"
                )));
            }
            Rdata::Srv(Srv {
                priority: num(f[0], "SRV priority")?,
                weight: num(f[1], "SRV weight")?,
                port: num(f[2], "SRV port")?,
                target: name(f[3], "SRV target")?,
            })
        }
        Rtype::SVCB | Rtype::HTTPS => svcb(rtype, value)?,
        _ => {
            return Ok(DnsRewrite {
                rcode,
                rtype: Some(rtype),
                value: None,
                cname: None,
            });
        }
    };
    Ok(DnsRewrite {
        rcode,
        rtype: Some(rtype),
        value: Some(rdata),
        cname: None,
    })
}

/// `PRIORITY TARGET [key=value ...]`, read with the standard SVCB presentation parser.
fn svcb(rtype: Rtype, value: &str) -> Result<Rdata, RuleError> {
    let f: Vec<&str> = value.split(' ').collect();
    if f.len() < 2 {
        return Err(RuleError::new(format!(
            "invalid {rtype} {value:?}: need at least two fields"
        )));
    }
    num(f[0], "priority")?;
    let target = name(f[1], "target")?;
    let mut text = format!("{} {}", f[0], target);
    for pair in &f[2..] {
        let (k, v) = pair
            .split_once('=')
            .filter(|(_, v)| !v.contains('='))
            .ok_or_else(|| RuleError::new(format!("invalid {rtype} parameter {pair:?}")))?;
        if v.is_empty() {
            text.push_str(&format!(" {k}"));
        } else {
            text.push_str(&format!(" {k}={v}"));
        }
    }
    let tokens = tokenize(&text).map_err(|e| RuleError::new(format!("invalid {rtype}: {e}")))?;
    Rdata::parse(rtype, &tokens, &Name::root())
        .map_err(|e| RuleError::new(format!("invalid {rtype}: {e}")))
}

/// Response codes by name, as miekg/dns `StringToRcode` (case-insensitive).
fn rcode_from_name(s: &str) -> Option<Rcode> {
    let upper = s.to_ascii_uppercase();
    match upper.as_str() {
        "NOERROR" => Some(Rcode::NOERROR),
        "FORMERR" => Some(Rcode::FORMERR),
        "SERVFAIL" => Some(Rcode::SERVFAIL),
        "NXDOMAIN" => Some(Rcode::NXDOMAIN),
        "NOTIMP" => Some(Rcode::NOTIMP),
        "REFUSED" => Some(Rcode::REFUSED),
        "YXDOMAIN" => Some(Rcode::YXDOMAIN),
        "YXRRSET" => Some(Rcode::YXRRSET),
        "NXRRSET" => Some(Rcode::NXRRSET),
        "NOTAUTH" => Some(Rcode::NOTAUTH),
        "NOTZONE" => Some(Rcode::NOTZONE),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> DnsRewrite {
        DnsRewrite::parse(s).unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    #[test]
    fn forms() {
        assert!(p("").is_empty());
        assert_eq!(p("REFUSED").rcode, Rcode::REFUSED);
        assert!(DnsRewrite::parse("BOGUS").is_err());
        assert_eq!(
            p("1.2.3.4").value,
            Some(Rdata::A("1.2.3.4".parse().unwrap()))
        );
        assert_eq!(p("::1").rtype, Some(Rtype::AAAA));
        assert_eq!(p("Other.Example").cname.as_deref(), Some("other.example"));
        assert!(DnsRewrite::parse("a;b").is_err());
        assert_eq!(p("nxdomain;;").rcode, Rcode::NXDOMAIN);
        assert_eq!(
            p("NXDOMAIN;A;1.2.3.4"),
            DnsRewrite {
                rcode: Rcode::NXDOMAIN,
                ..Default::default()
            }
        );
        assert!(DnsRewrite::parse("NOERROR;A;::1").is_err());
        assert!(DnsRewrite::parse("NOERROR;AAAA;1.2.3.4").is_err());
        assert_eq!(
            p("NOERROR;CNAME;x.example").cname.as_deref(),
            Some("x.example")
        );
        let mx = p("NOERROR;MX;10 mail.example");
        assert_eq!(mx.value.unwrap().to_string(), "10 mail.example.");
        assert_eq!(
            p("NOERROR;TXT;hello world").value.unwrap().to_string(),
            "\"hello world\""
        );
        assert_eq!(
            p("NOERROR;PTR;host.example.").value.unwrap().to_string(),
            "host.example."
        );
        assert_eq!(
            p("NOERROR;SRV;10 60 5060 sip.example")
                .value
                .unwrap()
                .to_string(),
            "10 60 5060 sip.example."
        );
        assert!(DnsRewrite::parse("NOERROR;SRV;10 60 sip.example").is_err());
        let https = p("NOERROR;HTTPS;1 . alpn=h3 ipv4hint=1.2.3.4");
        assert_eq!(https.rtype, Some(Rtype::HTTPS));
        assert_eq!(
            https.value.unwrap().to_string(),
            "1 . alpn=\"h3\" ipv4hint=1.2.3.4"
        );
        let other = p("NOERROR;NULL;whatever");
        assert_eq!((other.rtype, other.value), (Some(Rtype::NULL), None));
        assert!(DnsRewrite::parse("NOERROR;NONE;x").is_err());
    }
}
