//! Logins checked against an LDAP directory: the service account
//! (or an anonymous bind) searches for the user, then the user's DN is bound with the password.
//!
//! Derived from Technitium DNS Server `DnsServerCore/Auth/LdapAuthProvider.cs` (GPL-3.0),
//! translated to Rust and modified.

use std::sync::Arc;
use std::time::Duration;

use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
use netronym_server::config::{LdapConfig, LdapTls};

use super::store::{ExternalIdentity, UserSource};

const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub enum LdapError {
    /// Wrong password, or no such user: not told apart.
    #[error("invalid username or password")]
    BadCredentials,
    #[error("the directory: {0}")]
    Directory(String),
}

fn directory(e: impl std::fmt::Display) -> LdapError {
    LdapError::Directory(e.to_string())
}

fn url(c: &LdapConfig) -> String {
    let scheme = if c.tls == LdapTls::Ldaps {
        "ldaps"
    } else {
        "ldap"
    };
    let host = c.server.trim();
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    format!("{scheme}://{host}:{}", c.port())
}

fn settings(c: &LdapConfig) -> Result<LdapConnSettings, LdapError> {
    let mut s = LdapConnSettings::new()
        .set_conn_timeout(TIMEOUT)
        .set_starttls(c.tls == LdapTls::Starttls)
        .set_no_tls_verify(c.ignore_tls_errors);
    if let Some(ca) = &c.ca_file {
        let pem = std::fs::read(ca).map_err(|e| directory(format!("{}: {e}", ca.display())))?;
        let tls = netronym_client::TlsSettings::system_with_pem(&pem).map_err(directory)?;
        s = s.set_config(Arc::new((*tls.dot()).clone()));
    }
    Ok(s)
}

/// The first value of `attr`.
fn first(e: &SearchEntry, attr: &str) -> Option<String> {
    e.attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(attr))
        .and_then(|(_, v)| v.first().cloned())
}

/// Checks `username` and `password` against the directory; returns who they are.
pub async fn authenticate(
    c: &LdapConfig,
    username: &str,
    password: &str,
) -> Result<ExternalIdentity, LdapError> {
    // An empty password is an unauthenticated bind (RFC 4513 section 5.1.2), which many
    // servers accept: never a login.
    if password.is_empty() || username.trim().is_empty() {
        return Err(LdapError::BadCredentials);
    }
    let username = username.trim().to_lowercase();
    let bind_password = c.bind_password().map_err(directory)?;
    tokio::time::timeout(TIMEOUT * 2, async {
        let (conn, mut ldap) = LdapConnAsync::with_settings(settings(c)?, &url(c))
            .await
            .map_err(directory)?;
        ldap3::drive!(conn);
        ldap.with_timeout(TIMEOUT);
        ldap.simple_bind(&c.bind_dn, &bind_password)
            .await
            .and_then(|r| r.success())
            .map_err(|e| directory(format!("the search account's bind failed: {e}")))?;
        let filter = c
            .user_filter
            .replace("{username}", &ldap3::ldap_escape(&username));
        let attrs = vec![
            c.group_attribute.as_str(),
            c.display_name_attribute.as_str(),
            "cn",
        ];
        let (entries, _) = ldap
            .search(&c.search_base, Scope::Subtree, &filter, attrs)
            .await
            .and_then(|r| r.success())
            .map_err(|e| directory(format!("the user search failed: {e}")))?;
        let mut entries = entries.into_iter().map(SearchEntry::construct);
        let (Some(entry), None) = (entries.next(), entries.next()) else {
            // None, or more than one: either way not this login.
            return Err(LdapError::BadCredentials);
        };
        let bound = ldap
            .simple_bind(&entry.dn, password)
            .await
            .map_err(directory)?;
        // 49: invalidCredentials.
        if bound.rc == 49 {
            return Err(LdapError::BadCredentials);
        }
        bound.success().map_err(directory)?;
        let _ = ldap.unbind().await;
        let groups = entry
            .attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&c.group_attribute))
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        Ok(ExternalIdentity {
            source: UserSource::Ldap,
            display_name: first(&entry, &c.display_name_attribute).or_else(|| first(&entry, "cn")),
            username,
            groups,
        })
    })
    .await
    .map_err(|_| directory("no answer in time"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let mut c = LdapConfig {
            server: "ldap.example".into(),
            ..LdapConfig::default()
        };
        assert_eq!(url(&c), "ldaps://ldap.example:636");
        c.tls = LdapTls::Starttls;
        assert_eq!(url(&c), "ldap://ldap.example:389");
        c.server = "2001:db8::5".into();
        c.port = Some(1389);
        assert_eq!(url(&c), "ldap://[2001:db8::5]:1389");
    }

    #[tokio::test]
    async fn empty_passwords_never_bind() {
        let c = LdapConfig {
            server: "192.0.2.1".into(),
            ..LdapConfig::default()
        };
        assert!(matches!(
            authenticate(&c, "alice", "").await,
            Err(LdapError::BadCredentials)
        ));
    }
}
