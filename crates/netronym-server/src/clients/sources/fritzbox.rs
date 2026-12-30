//! AVM FRITZ!Box hosts over TR-064 (`urn:dslforum-org:service:Hosts:1`, its control URL from
//! `tr64desc.xml`); only active hosts.
//!
//! With a user of the box (`username`, `password`: HTTP Digest), the whole host list comes in
//! one file (`X_AVM-DE_GetHostListPath`); without one, or on a box without that action, one
//! `GetGenericHostEntry` per host (`GetHostNumberOfEntries`), which needs "Allow access for
//! applications" (TR-064) on the box. TR-064 listens on port 49000 (`http://`) and 49443
//! (`https://`, a self-signed certificate).
//!
//! Adapted from TelltaleDNS `crates/telltale/src/routers/fritzbox.rs` (Apache-2.0 OR MIT; used here under the MIT license, see NOTICE): the Digest challenge
//! and answer (`challenge`, `authorization`).

use std::collections::HashMap;

use md5::Digest as _;

use super::{Entry, Http, SourceConfig, entry};

const HOSTS: &str = "urn:dslforum-org:service:Hosts:1";
const SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
/// A box listing more hosts than this isn't read one host at a time.
const MAX_HOSTS: usize = 1024;

/// XML entities in text.
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let Some(end) = rest.find(';').filter(|e| *e <= 10) else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let ent = &rest[1..end];
        let c = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => ent
                .strip_prefix("#x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| ent.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match c {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// The text of the first element named `name` (any namespace prefix) in `xml`; empty for
/// `<name/>`.
pub(super) fn tag(xml: &str, name: &str) -> Option<String> {
    let mut from = 0;
    while let Some(i) = xml[from..].find('<').map(|i| i + from) {
        from = i + 1;
        let rest = &xml[from..];
        let end = rest.find('>')?;
        let head = &rest[..end];
        let elem = head.split_whitespace().next().unwrap_or_default();
        let local = elem.rsplit(':').next().unwrap_or(elem);
        if local.trim_end_matches('/') != name || head.starts_with('/') {
            continue;
        }
        if head.ends_with('/') {
            return Some(String::new());
        }
        let body = &rest[end + 1..];
        let close = body.find(&format!("</{elem}>"))?;
        return Some(unescape(body[..close].trim()));
    }
    None
}

/// The control path of the Hosts service in `tr64desc.xml`.
pub(super) fn control_path(desc: &str) -> Option<String> {
    desc.split("<service>")
        .skip(1)
        .find(|s| tag(s, "serviceType").as_deref() == Some(HOSTS))
        .and_then(|s| tag(s, "controlURL"))
        .filter(|p| p.starts_with('/') && !p.starts_with("//"))
}

/// One host, from a `GetGenericHostEntry` answer (`prefix` `New`) or a host list row (none):
/// active hosts only.
pub(super) fn host(xml: &str, prefix: &str) -> Option<Entry> {
    let get = |n: &str| tag(xml, &format!("{prefix}{n}"));
    if !matches!(get("Active").as_deref(), Some("1" | "true")) {
        return None;
    }
    entry(
        &get("IPAddress")?,
        get("MACAddress").as_deref(),
        get("HostName").as_deref(),
    )
}

/// The rows of the host list file.
pub(super) fn host_list(xml: &str) -> Result<Vec<Entry>, String> {
    if tag(xml, "List").is_none() {
        return Err("the host list is not a host list".into());
    }
    Ok(xml
        .split("<Item>")
        .skip(1)
        .filter_map(|row| host(row.split("</Item>").next().unwrap_or(row), ""))
        .collect())
}

fn envelope(action: &str, args: &str) -> Vec<u8> {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><s:Envelope xmlns:s=\"{SOAP}\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"{HOSTS}\">{args}</u:{action}></s:Body></s:Envelope>"
    )
    .into_bytes()
}

/// The parameters of a `WWW-Authenticate: Digest` challenge (names lower-cased), or `None` for
/// another scheme.
pub(super) fn challenge(header: &str) -> Option<HashMap<String, String>> {
    let (scheme, mut rest) = header.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("digest") {
        return None;
    }
    let mut params = HashMap::new();
    loop {
        rest = rest.trim_start_matches([' ', ',']);
        let Some((name, after)) = rest.split_once('=') else {
            break;
        };
        let (value, after) = if let Some(quoted) = after.strip_prefix('"') {
            let mut value = String::new();
            let mut chars = quoted.char_indices();
            let mut end = None;
            while let Some((i, c)) = chars.next() {
                match c {
                    '\\' => value.extend(chars.next().map(|(_, c)| c)),
                    '"' => {
                        end = Some(i + 1);
                        break;
                    }
                    c => value.push(c),
                }
            }
            (value, &quoted[end?..])
        } else {
            let end = after.find(',').unwrap_or(after.len());
            (after[..end].trim().to_owned(), &after[end..])
        };
        params.insert(name.trim().to_ascii_lowercase(), value);
        rest = after;
    }
    Some(params)
}

/// FRITZ!OS answers HTTP Digest with MD5 only (RFC 7616 keeps it for compatibility).
fn md5_hex(input: &str) -> String {
    md5::Md5::digest(input.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn quoted(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

/// The `Authorization` answering `challenge` for `method` `uri` (RFC 7616 with MD5; `qop=auth`
/// when offered, else RFC 2069's form).
pub(super) fn authorization(
    user: &str,
    password: &str,
    method: &str,
    uri: &str,
    challenge: &HashMap<String, String>,
    cnonce: &str,
) -> Result<String, String> {
    let get = |name: &str| challenge.get(name).map(String::as_str);
    if !get("algorithm").is_none_or(|a| a.eq_ignore_ascii_case("md5")) {
        return Err("the box asks for a digest algorithm other than MD5".into());
    }
    let (Some(realm), Some(nonce)) = (get("realm"), get("nonce")) else {
        return Err("the box sent a Digest challenge without realm or nonce".into());
    };
    let ha1 = md5_hex(&format!("{user}:{realm}:{password}"));
    let ha2 = md5_hex(&format!("{method}:{uri}"));
    let auth = get("qop").is_some_and(|q| q.split(',').any(|q| q.trim() == "auth"));
    let (qop, response) = if auth {
        (
            format!(", qop=auth, nc=00000001, cnonce=\"{cnonce}\""),
            md5_hex(&format!("{ha1}:{nonce}:00000001:{cnonce}:auth:{ha2}")),
        )
    } else {
        (String::new(), md5_hex(&format!("{ha1}:{nonce}:{ha2}")))
    };
    let opaque = get("opaque")
        .map(|o| format!(", opaque=\"{}\"", quoted(o)))
        .unwrap_or_default();
    Ok(format!(
        "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", algorithm=MD5{qop}, response=\"{response}\"{opaque}",
        quoted(user),
        quoted(realm),
        quoted(nonce),
        quoted(uri)
    ))
}

fn cnonce() -> String {
    let mut b = [0u8; 8];
    let _ = getrandom::fill(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// One Hosts action at `control`, answering a Digest challenge when there is a login.
async fn action(
    http: &Http,
    control: &str,
    name: &str,
    args: &str,
    login: Option<(&str, &str)>,
) -> Result<(u16, String), String> {
    let headers = |auth: Option<String>| {
        let mut h = vec![("soapaction", format!("\"{HOSTS}#{name}\""))];
        h.extend(auth.map(|a| ("authorization", a)));
        h
    };
    let ct = "text/xml; charset=\"utf-8\"";
    let mut r = http
        .send(
            "POST",
            control,
            Some((ct, envelope(name, args))),
            &headers(None),
        )
        .await?;
    if r.status == 401
        && let Some((user, password)) = login
    {
        let digest = r
            .headers_named("www-authenticate")
            .find_map(challenge)
            .ok_or("the box asks for a sign-in other than HTTP Digest")?;
        let auth = authorization(user, password, "POST", control, &digest, &cnonce())?;
        r = http
            .send(
                "POST",
                control,
                Some((ct, envelope(name, args))),
                &headers(Some(auth)),
            )
            .await?;
        if r.status == 401 {
            return Err(format!("{name}: the box refused the username or password"));
        }
    }
    Ok((r.status, String::from_utf8_lossy(&r.body).into_owned()))
}

fn ok(name: &str, (status, body): (u16, String)) -> Result<String, String> {
    if (200..300).contains(&status) {
        Ok(body)
    } else if status == 401 {
        Err(format!(
            "{name}: HTTP 401 (give a username and password, or allow access for applications)"
        ))
    } else {
        Err(format!("{name}: HTTP {status}"))
    }
}

pub(super) async fn read(http: &Http, c: &SourceConfig) -> Result<Vec<Entry>, String> {
    let r = http.send("GET", "/tr64desc.xml", None, &[]).await?;
    if !(200..300).contains(&r.status) {
        return Err(format!("tr64desc.xml: HTTP {}", r.status));
    }
    let control = control_path(&String::from_utf8_lossy(&r.body))
        .ok_or("tr64desc.xml: the box does not offer the TR-064 Hosts service")?;
    let login = c.username.as_deref().zip(c.password.as_deref());
    if login.is_some() {
        let answer = action(http, &control, "X_AVM-DE_GetHostListPath", "", login).await?;
        if (200..300).contains(&answer.0) {
            let path = tag(&answer.1, "NewX_AVM-DE_HostListPath")
                .filter(|p| p.starts_with('/') && !p.starts_with("//"))
                .ok_or("X_AVM-DE_GetHostListPath: the box gave no host list path")?;
            let list = http.send("GET", &path, None, &[]).await?;
            if !(200..300).contains(&list.status) {
                return Err(format!("host list: HTTP {}", list.status));
            }
            return host_list(&String::from_utf8_lossy(&list.body));
        }
        // An older box without the action: one host at a time.
        if answer.0 != 500 {
            ok("X_AVM-DE_GetHostListPath", answer)?;
        }
    }
    let count = ok(
        "GetHostNumberOfEntries",
        action(http, &control, "GetHostNumberOfEntries", "", login).await?,
    )?;
    let count: usize = tag(&count, "NewHostNumberOfEntries")
        .and_then(|n| n.parse().ok())
        .filter(|n| *n <= MAX_HOSTS)
        .ok_or("GetHostNumberOfEntries: not a host count (or more than 1024 hosts)")?;
    let mut out = Vec::new();
    for i in 0..count {
        let args = format!("<NewIndex>{i}</NewIndex>");
        let (status, body) = action(http, &control, "GetGenericHostEntry", &args, login).await?;
        // 713 (SpecifiedArrayIndexInvalid): the list ended since the count.
        if status == 500 && tag(&body, "errorCode").as_deref() == Some("713") {
            break;
        }
        let body = ok(&format!("GetGenericHostEntry {i}"), (status, body))?;
        out.extend(host(&body, "New"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_pieces() {
        let desc = format!(
            "<root><device><serviceList><service><serviceType>urn:dslforum-org:service:WLANConfiguration:1</serviceType><controlURL>/upnp/control/wlan</controlURL></service><service><serviceType>{HOSTS}</serviceType><controlURL>/upnp/control/hosts</controlURL></service></serviceList></device></root>"
        );
        assert_eq!(control_path(&desc).as_deref(), Some("/upnp/control/hosts"));
        let entry = "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><u:GetGenericHostEntryResponse xmlns:u=\"urn:dslforum-org:service:Hosts:1\"><NewIPAddress>192.168.178.20</NewIPAddress><NewAddressSource>DHCP</NewAddressSource><NewLeaseTimeRemaining>0</NewLeaseTimeRemaining><NewMACAddress>3C:A6:2F:00:00:01</NewMACAddress><NewInterfaceType>802.11</NewInterfaceType><NewActive>1</NewActive><NewHostName>Ana&apos;s-Phone</NewHostName></u:GetGenericHostEntryResponse></s:Body></s:Envelope>";
        let e = host(entry, "New").unwrap();
        assert_eq!(e.ip.to_string(), "192.168.178.20");
        assert_eq!(e.mac.unwrap().to_string(), "3c:a6:2f:00:00:01");
        assert_eq!(e.name.as_deref(), Some("Ana's-Phone"));
        assert!(host(&entry.replace("<NewActive>1", "<NewActive>0"), "New").is_none());
        let list = "<?xml version=\"1.0\" ?>\n<List>\n<Item>\n<Index>0</Index>\n<IPAddress>192.168.178.30</IPAddress>\n<MACAddress>3C:A6:2F:00:00:02</MACAddress>\n<Active>1</Active>\n<HostName>tv &amp; sound</HostName>\n<InterfaceType>Ethernet</InterfaceType>\n<X_AVM-DE_FriendlyName>tv</X_AVM-DE_FriendlyName>\n</Item>\n<Item>\n<Index>1</Index>\n<IPAddress></IPAddress>\n<MACAddress>3C:A6:2F:00:00:03</MACAddress>\n<Active>0</Active>\n<HostName>offline</HostName>\n</Item>\n<Item><Index>2</Index><IPAddress>192.168.178.31</IPAddress><MACAddress/><Active>1</Active><HostName>no-mac</HostName></Item>\n</List>\n";
        let l = host_list(list).unwrap();
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].name.as_deref(), Some("tv & sound"));
        assert_eq!(l[1].mac, None);
        assert!(host_list("<html>error</html>").is_err());
    }

    #[test]
    fn digest_answer() {
        let c = challenge(
            "Digest realm=\"F!Box SOAP-Auth\", nonce=\"F758BCB3AE6B7D35\", algorithm=MD5, qop=\"auth\"",
        )
        .unwrap();
        assert_eq!(c["realm"], "F!Box SOAP-Auth");
        let a = authorization(
            "netronym",
            "secret",
            "POST",
            "/upnp/control/hosts",
            &c,
            "0a4f113b",
        )
        .unwrap();
        let ha1 = md5_hex("netronym:F!Box SOAP-Auth:secret");
        let ha2 = md5_hex("POST:/upnp/control/hosts");
        let want = md5_hex(&format!(
            "{ha1}:F758BCB3AE6B7D35:00000001:0a4f113b:auth:{ha2}"
        ));
        assert!(a.contains(&format!("response=\"{want}\"")), "{a}");
        assert!(a.starts_with("Digest username=\"netronym\""), "{a}");
        assert_eq!(md5_hex(""), "d41d8cd98f00b204e9800998ecf8427e");
        assert!(challenge("Basic realm=\"x\"").is_none());
    }
}
