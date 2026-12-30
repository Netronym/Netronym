//! URLs that carry secrets (credentials in the authority, tokens in the query): showing them
//! redacted, scrubbing them from messages, and putting the secrets back when a redacted URL
//! comes back unchanged.

use crate::clients::sources::same_destination;
use crate::reload::REDACTED;

/// `url` with its credentials and query replaced by [`REDACTED`] (`None` if it is no URL).
pub fn redact_url(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let host = match authority.rfind('@') {
        Some(i) => format!("{REDACTED}@{}", &authority[i + 1..]),
        None => authority.to_string(),
    };
    let (before, fragment) = match tail.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (tail, None),
    };
    let tail = match before.split_once('?') {
        Some((path, q)) if !q.is_empty() => format!("{path}?{REDACTED}"),
        _ => before.to_string(),
    };
    let fragment = fragment.map(|f| format!("#{f}")).unwrap_or_default();
    Some(format!("{scheme}://{host}{tail}{fragment}"))
}

/// `text` with the credentials and query of every URL in it replaced by [`REDACTED`].
pub fn redact_urls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("://") {
        let start = rest[..i]
            .char_indices()
            .rev()
            .find(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
            .map_or(0, |(p, c)| p + c.len_utf8());
        let end = rest[i + 3..]
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`'))
            .map_or(rest.len(), |e| i + 3 + e);
        let url = rest[start..end].trim_end_matches(['.', ',', ';', ':', ')', ']', '}']);
        out.push_str(&rest[..start]);
        out.push_str(&redact_url(url).unwrap_or_else(|| url.to_string()));
        out.push_str(&rest[start + url.len()..end]);
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

/// A redacted URL that does not point where the one it stands for did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UrlMoved;

/// `new` (a URL as the settings show it) with the credentials and query that it shows as
/// [`REDACTED`] put back from `old`. Fails when `new` reaches another scheme, host or port than
/// `old`, or hides what `old` does not have: a kept secret must not be sent elsewhere.
pub fn restore_url(new: &str, old: &str) -> Result<String, UrlMoved> {
    let (scheme, rest) = new.split_once("://").ok_or(UrlMoved)?;
    let hides_userinfo = rest
        .find(['/', '?', '#'])
        .map(|e| &rest[..e])
        .unwrap_or(rest)
        .rsplit_once('@')
        .is_some_and(|(u, _)| u == REDACTED);
    let before_fragment = rest.split('#').next().unwrap_or_default();
    let hides_query = before_fragment
        .split_once('?')
        .is_some_and(|(_, q)| q == REDACTED);
    if !hides_userinfo && !hides_query {
        return Ok(new.to_string());
    }
    if !same_destination((Some(old), true, None), (Some(new), true, None)) {
        return Err(UrlMoved);
    }
    let (_, old_rest) = old.split_once("://").ok_or(UrlMoved)?;
    let old_end = old_rest.find(['/', '?', '#']).unwrap_or(old_rest.len());
    let old_userinfo = old_rest[..old_end].rsplit_once('@').map(|(u, _)| u);
    let old_before_fragment = old_rest.split('#').next().unwrap_or_default();
    let old_query = old_before_fragment
        .split_once('?')
        .map(|(_, q)| q)
        .filter(|q| !q.is_empty());
    let mut out = rest.to_string();
    if hides_userinfo {
        let user = old_userinfo.ok_or(UrlMoved)?;
        out = out.replacen(&format!("{REDACTED}@"), &format!("{user}@"), 1);
    }
    if hides_query {
        let q = old_query.ok_or(UrlMoved)?;
        let at = out.find('?').ok_or(UrlMoved)?;
        let end = out[at..].find('#').map_or(out.len(), |i| at + i);
        out.replace_range(at + 1..end, q);
    }
    Ok(format!("{scheme}://{out}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_credentials_and_queries() {
        assert_eq!(
            redact_url("https://u:pw@c.example/p?key=k#f").unwrap(),
            "https://********@c.example/p?********#f"
        );
        assert_eq!(
            redact_url("https://plain.example/p").unwrap(),
            "https://plain.example/p"
        );
        assert_eq!(redact_url("not a url"), None);
        assert_eq!(
            redact_urls("see https://a:b@h.example/p?x=1, and ftp://z.example/ ok"),
            "see https://********@h.example/p?********, and ftp://z.example/ ok"
        );
    }

    #[test]
    fn a_redacted_url_gets_its_secrets_back_only_for_the_same_host() {
        let old = "https://u:pw@c.example:8443/p?key=k#f";
        let shown = redact_url(old).unwrap();
        assert_eq!(restore_url(&shown, old), Ok(old.to_string()));
        // The path may change; the secrets stay with the host.
        assert_eq!(
            restore_url("https://********@c.example:8443/other?********", old),
            Ok("https://u:pw@c.example:8443/other?key=k".to_string())
        );
        assert_eq!(
            restore_url("https://********@evil.example:8443/p?********#f", old),
            Err(UrlMoved)
        );
        assert_eq!(
            restore_url("http://********@c.example:8443/p", old),
            Err(UrlMoved)
        );
        // Nothing hidden: taken as typed, whatever the host.
        assert_eq!(
            restore_url("https://other.example/x", old),
            Ok("https://other.example/x".to_string())
        );
        // A hidden query the old URL did not have.
        assert_eq!(
            restore_url("https://c.example/p?********", "https://c.example/p"),
            Err(UrlMoved)
        );
    }
}
