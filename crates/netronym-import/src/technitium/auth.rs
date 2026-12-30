//! `auth.config` (`AuthManager.ReadConfigFrom`, format "AS", versions 1–4): roles, users,
//! permissions and API tokens.
//!
//! Derived from Technitium DNS Server `DnsServerCore/Auth/AuthManager.cs` (`ReadConfigFrom`),
//! `DnsServerCore/Auth/User.cs`, `DnsServerCore/Auth/Group.cs`, `DnsServerCore/Auth/Permission.cs`
//! and `DnsServerCore/Auth/UserSession.cs` (GPL-3.0), translated to Rust and modified.

use std::collections::BTreeMap;
use std::net::IpAddr;

use netronym_api::auth::password::PasswordHashValue;
use netronym_api::auth::permissions::{Access, Permissions, Section};
use netronym_api::auth::store::{
    Group, ImportedAuth, ImportedToken, LoginRecord, TotpState, User, ZoneAccess, zone_key,
};

use super::binary::{ReadResult, Reader};
use crate::report::Report;

#[derive(Debug, Clone, Default)]
pub struct TGroup {
    pub name: String,
    pub description: String,
}

#[derive(Debug, Clone, Default)]
pub struct TUser {
    pub display_name: String,
    pub username: String,
    /// 0 local, 1 SSO, 2 LDAP.
    pub kind: u8,
    pub hash_type: u8,
    pub iterations: i32,
    pub salt: Vec<u8>,
    pub hash: String,
    pub totp_uri: Option<String>,
    pub totp_enabled: bool,
    pub disabled: bool,
    pub session_timeout: i32,
    pub recent_login_ms: i64,
    pub recent_address: Option<IpAddr>,
    pub groups: Vec<String>,
}

/// A permission: per user and per group flags, and sub-items (zones, apps).
#[derive(Debug, Clone, Default)]
pub struct TPermission {
    /// `PermissionSection`.
    pub section: u8,
    pub users: Vec<(String, u8)>,
    pub groups: Vec<(String, u8)>,
    pub sub_items: Vec<(String, TPermission)>,
}

#[derive(Debug, Clone, Default)]
pub struct TSession {
    pub token: String,
    /// 1 login, 2 API token, 3 cluster API token, 4 single use.
    pub kind: u8,
    pub name: Option<String>,
    pub username: String,
    pub last_seen_ms: i64,
    pub last_address: Option<IpAddr>,
}

#[derive(Debug, Clone, Default)]
pub struct AuthConfig {
    pub version: u8,
    pub groups: Vec<TGroup>,
    pub users: Vec<TUser>,
    pub permissions: Vec<TPermission>,
    pub sessions: Vec<TSession>,
    pub sso_enabled: bool,
    pub sso: Option<TSso>,
    pub ldap: Option<TLdap>,
}

/// Technitium's SSO settings (`auth.config` version 2 and later).
#[derive(Debug, Clone, Default)]
pub struct TSso {
    pub enabled: bool,
    pub authority: String,
    pub client_id: String,
    pub client_secret: String,
    pub metadata: String,
    pub scopes: Vec<String>,
    pub allow_signup: bool,
    pub only_mapped: bool,
    pub group_map: Vec<(String, String)>,
}

/// Technitium's LDAP settings (version 4).
#[derive(Debug, Clone, Default)]
pub struct TLdap {
    pub enabled: bool,
    pub server: String,
    pub port: i32,
    /// 0 none, 1 StartTLS, 2 LDAPS.
    pub ssl: u8,
    pub ignore_ssl_errors: bool,
    pub bind_username: String,
    pub bind_password: String,
    pub search_base: String,
    pub user_filter: String,
    pub group_attribute: String,
    pub allow_signup: bool,
    pub only_mapped: bool,
    pub group_map: Vec<(String, String)>,
}

/// A group map as a TOML table.
fn map_table(m: &[(String, String)]) -> toml::Value {
    toml::Value::Table(
        m.iter()
            .map(|(k, v)| (k.clone(), toml::Value::String(v.clone())))
            .collect(),
    )
}

fn group_map(r: &mut Reader) -> ReadResult<Vec<(String, String)>> {
    let n = r.u8()?;
    let mut out = Vec::new();
    for _ in 0..n {
        out.push((r.short_string()?, r.short_string()?));
    }
    Ok(out)
}

fn permission(r: &mut Reader) -> ReadResult<TPermission> {
    let version = r.u8()?;
    if !(1..=2).contains(&version) {
        return r.err(format!("permission version {version}"));
    }
    let mut p = TPermission {
        section: r.u8()?,
        ..TPermission::default()
    };
    let n = r.u8()?;
    for _ in 0..n {
        p.users.push((r.short_string()?.to_lowercase(), r.u8()?));
    }
    let n = r.u8()?;
    for _ in 0..n {
        p.groups.push((r.short_string()?, r.u8()?));
    }
    let n = if version >= 2 {
        r.i32()?
    } else {
        i32::from(r.u8()?)
    };
    for _ in 0..n.max(0) {
        let name = r.short_string()?.to_lowercase();
        p.sub_items.push((name, permission(r)?));
    }
    Ok(p)
}

pub fn parse(data: &[u8]) -> ReadResult<AuthConfig> {
    let mut r = Reader::new("auth.config", data);
    r.magic("AS")?;
    let version = r.u8()?;
    if !(1..=4).contains(&version) {
        return r.err(format!("version {version} is not supported (1 to 4 are)"));
    }
    let mut c = AuthConfig {
        version,
        ..AuthConfig::default()
    };
    let n = r.u8()?;
    for _ in 0..n {
        match r.u8()? {
            1 => c.groups.push(TGroup {
                name: r.short_string()?,
                description: r.short_string()?,
            }),
            v => return r.err(format!("group version {v}")),
        }
    }
    let n = r.u8()?;
    for _ in 0..n {
        let uv = r.u8()?;
        if !(1..=4).contains(&uv) {
            return r.err(format!("user version {uv}"));
        }
        let mut u = TUser {
            display_name: r.short_string()?,
            username: r.short_string()?.to_lowercase(),
            ..TUser::default()
        };
        u.kind = if uv >= 4 {
            r.u8()?
        } else if uv >= 3 && r.bool()? {
            1
        } else {
            0
        };
        match u.kind {
            0 => {
                u.hash_type = r.u8()?;
                u.iterations = r.i32()?;
                u.salt = r.buffer()?;
                u.hash = r.short_string()?;
            }
            1 => {
                r.short_string()?;
            }
            _ => {}
        }
        if matches!(u.kind, 0 | 2) && uv >= 2 {
            let uri = r.string()?;
            u.totp_uri = (!uri.is_empty()).then_some(uri);
            u.totp_enabled = r.bool()?;
        }
        u.disabled = r.bool()?;
        u.session_timeout = r.i32()?;
        r.date_time_ms()?;
        r.ip()?;
        u.recent_login_ms = r.date_time_ms()?;
        u.recent_address = Some(r.ip()?);
        let n = r.u8()?;
        for _ in 0..n {
            u.groups.push(r.short_string()?);
        }
        c.users.push(u);
    }
    let n = r.i32()?;
    for _ in 0..n.max(0) {
        c.permissions.push(permission(&mut r)?);
    }
    let n = r.i32()?;
    for _ in 0..n.max(0) {
        match r.u8()? {
            1 => {}
            v => return r.err(format!("session version {v}")),
        }
        let token = r.short_string()?;
        let kind = r.u8()?;
        let name = r.short_string()?;
        let username = r.short_string()?.to_lowercase();
        let last_seen_ms = r.date_time_ms()?;
        let last_address = Some(r.ip()?);
        r.short_string()?;
        c.sessions.push(TSession {
            token,
            kind,
            name: (!name.is_empty()).then_some(name),
            username,
            last_seen_ms,
            last_address,
        });
    }
    if version >= 2 && !r.at_end() {
        c.sso_enabled = r.bool()?;
        let mut sso = TSso {
            enabled: c.sso_enabled,
            authority: r.short_string()?,
            client_id: r.short_string()?,
            client_secret: r.short_string()?,
            metadata: r.short_string()?,
            ..TSso::default()
        };
        if version >= 3 {
            let n = r.u8()?;
            for _ in 0..n {
                sso.scopes.push(r.short_string()?);
            }
        }
        sso.allow_signup = r.bool()?;
        sso.only_mapped = r.bool()?;
        sso.group_map = group_map(&mut r)?;
        c.sso = Some(sso);
    }
    if version >= 4 && !r.at_end() {
        c.ldap = Some(TLdap {
            enabled: r.bool()?,
            server: r.short_string()?,
            port: r.i32()?,
            ssl: r.u8()?,
            ignore_ssl_errors: r.bool()?,
            bind_username: r.short_string()?,
            bind_password: r.short_string()?,
            search_base: r.short_string()?,
            user_filter: r.short_string()?,
            group_attribute: r.short_string()?,
            allow_signup: r.bool()?,
            only_mapped: r.bool()?,
            group_map: group_map(&mut r)?,
        });
    }
    Ok(c)
}

fn access(flags: u8) -> Vec<Access> {
    let mut v = Vec::new();
    if flags & 1 != 0 {
        v.push(Access::View);
    }
    if flags & 2 != 0 {
        v.push(Access::Modify);
    }
    if flags & 4 != 0 {
        v.push(Access::Delete);
    }
    v
}

/// `PermissionSection` → Netronym's (allowed and blocked zones are filtering). Technitium's
/// section 6 (Apps) has no equivalent.
fn section(s: u8) -> Option<Section> {
    Some(match s {
        1 => Section::Dashboard,
        2 => Section::Zones,
        3 => Section::Cache,
        4 | 5 => Section::Filtering,
        7 => Section::DnsClient,
        8 => Section::Settings,
        9 => Section::Dhcp,
        10 => Section::Administration,
        11 => Section::Logs,
        _ => return None,
    })
}

fn add(p: &mut Permissions, s: Section, flags: u8) {
    let list = p.entry(s).or_default();
    for a in access(flags) {
        if !list.contains(&a) {
            list.push(a);
        }
    }
}

fn timestamp(ms: i64) -> Option<jiff::Timestamp> {
    jiff::Timestamp::from_millisecond(ms).ok()
}

/// The TOTP secret of an `otpauth://` URI with the parameters Netronym uses (SHA-1, 6
/// digits, 30 seconds).
fn totp_secret(uri: &str) -> Result<String, String> {
    let query = uri.split_once('?').map(|(_, q)| q).unwrap_or_default();
    let mut secret = None;
    for kv in query.split('&') {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        match k.to_ascii_lowercase().as_str() {
            "secret" => secret = Some(v.to_ascii_uppercase()),
            "algorithm" if !v.eq_ignore_ascii_case("sha1") => {
                return Err(format!("algorithm {v}"));
            }
            "digits" if v != "6" => return Err(format!("{v} digits")),
            "period" if v != "30" => return Err(format!("a {v} s period")),
            _ => {}
        }
    }
    secret.ok_or_else(|| "no secret".to_string())
}

/// Maps `auth.config`.
pub fn convert(c: &AuthConfig, t: &mut toml::Table, r: &mut Report) -> ImportedAuth {
    const AREA: &str = "auth.config";
    let mut out = ImportedAuth::default();
    // Section permissions per role, and per user (Netronym grants them through roles).
    let mut group_perms: BTreeMap<String, Permissions> = BTreeMap::new();
    let mut user_perms: BTreeMap<String, Permissions> = BTreeMap::new();
    for p in &c.permissions {
        let Some(s) = section(p.section) else {
            if p.section == 6 && (!p.users.is_empty() || !p.groups.is_empty()) {
                r.skipped(AREA, "Apps permission (no equivalent)");
            }
            continue;
        };
        for (g, f) in &p.groups {
            add(group_perms.entry(g.to_lowercase()).or_default(), s, *f);
        }
        for (u, f) in &p.users {
            add(user_perms.entry(u.clone()).or_default(), s, *f);
        }
        for (item, sub) in &p.sub_items {
            if p.section == 2 {
                let mut za = ZoneAccess::default();
                for (u, f) in &sub.users {
                    za.users.insert(u.clone(), access(*f));
                }
                for (g, f) in &sub.groups {
                    let name = c
                        .groups
                        .iter()
                        .find(|x| x.name.eq_ignore_ascii_case(g))
                        .map_or(g.clone(), |x| x.name.clone());
                    za.groups.insert(name, access(*f));
                }
                out.zone_access.insert(zone_key(item), za);
            } else if !sub.users.is_empty() || !sub.groups.is_empty() {
                r.skipped(
                    AREA,
                    format!(
                        "permissions for the single item {item} (Netronym has them for zones only)"
                    ),
                );
            }
        }
    }
    if !out.zone_access.is_empty() {
        r.mapped(
            AREA,
            format!("access lists of {} zones", out.zone_access.len()),
        );
    }
    for g in &c.groups {
        out.groups.push(Group {
            name: g.name.clone(),
            description: g.description.clone(),
            permissions: group_perms
                .remove(&g.name.to_lowercase())
                .unwrap_or_default(),
        });
    }
    r.mapped(
        AREA,
        format!("{} roles with their permissions", c.groups.len()),
    );
    let mut external = 0;
    for u in &c.users {
        if u.kind != 0 {
            external += 1;
            out.users.push(User {
                username: u.username.clone(),
                display_name: if u.display_name.is_empty() {
                    u.username.clone()
                } else {
                    u.display_name.clone()
                },
                password: PasswordHashValue::External,
                disabled: u.disabled,
                session_timeout_secs: u32::try_from(u.session_timeout).unwrap_or(0),
                groups: u
                    .groups
                    .iter()
                    .filter(|g| !g.eq_ignore_ascii_case("everyone"))
                    .map(|g| {
                        c.groups
                            .iter()
                            .find(|x| x.name.eq_ignore_ascii_case(g))
                            .map_or(g.clone(), |x| x.name.clone())
                    })
                    .collect(),
                created: jiff::Timestamp::now(),
                last_login: None,
                totp: None,
                source: if u.kind == 1 {
                    netronym_api::auth::store::UserSource::Oidc
                } else {
                    netronym_api::auth::store::UserSource::Ldap
                },
            });
            continue;
        }
        // 2 is PBKDF2-SHA256; 1 is the scheme before Technitium 10, which Netronym cannot check.
        if u.hash_type != 2 {
            r.skipped(
                AREA,
                format!(
                    "user {}: the password is stored in Technitium's old scheme (type {}); change it in Technitium first, or set a new one in Netronym",
                    u.username, u.hash_type
                ),
            );
            continue;
        }
        let Ok(iterations) = u32::try_from(u.iterations) else {
            r.skipped(AREA, format!("user {}: iteration count", u.username));
            continue;
        };
        let mut groups: Vec<String> = u
            .groups
            .iter()
            .filter(|g| !g.eq_ignore_ascii_case("everyone"))
            .map(|g| {
                c.groups
                    .iter()
                    .find(|x| x.name.eq_ignore_ascii_case(g))
                    .map_or(g.clone(), |x| x.name.clone())
            })
            .collect();
        if let Some(p) = user_perms.remove(&u.username) {
            let role = format!("User {} (imported)", u.username);
            out.groups.push(Group {
                name: role.clone(),
                description: format!(
                    "Section permissions Technitium gave {} directly",
                    u.username
                ),
                permissions: p,
            });
            groups.push(role.clone());
            r.approximated(
                AREA,
                format!(
                    "user {}: permissions granted to the user directly became the role \"{role}\"",
                    u.username
                ),
            );
        }
        let totp = match (&u.totp_uri, u.totp_enabled) {
            (Some(uri), true) => match totp_secret(uri) {
                Ok(secret) => Some(TotpState {
                    secret,
                    pending: false,
                    last_step: None,
                    recovery: Vec::new(),
                }),
                Err(e) => {
                    r.skipped(
                        AREA,
                        format!(
                            "user {}: two-factor authentication with {e} (set it up again)",
                            u.username
                        ),
                    );
                    None
                }
            },
            _ => None,
        };
        let created = jiff::Timestamp::now();
        out.users.push(User {
            username: u.username.clone(),
            display_name: if u.display_name.is_empty() {
                u.username.clone()
            } else {
                u.display_name.clone()
            },
            password: PasswordHashValue::Pbkdf2Sha256 {
                iterations,
                salt: data_encoding::HEXLOWER.encode(&u.salt),
                hash: u.hash.to_lowercase(),
            },
            disabled: u.disabled,
            session_timeout_secs: u32::try_from(u.session_timeout).unwrap_or(0),
            groups,
            created,
            last_login: match (timestamp(u.recent_login_ms), u.recent_address) {
                (Some(at), Some(from)) if u.recent_login_ms > 0 => Some(LoginRecord { at, from }),
                _ => None,
            },
            totp,
            source: netronym_api::auth::store::UserSource::Local,
        });
    }
    r.mapped(
        AREA,
        format!(
            "{} users (their passwords work as they are; Netronym rehashes them at the first login)",
            out.users.len()
        ),
    );
    let mut logins = 0;
    for s in &c.sessions {
        match s.kind {
            2 if out.users.iter().any(|u| u.username == s.username) => {
                out.tokens.push(ImportedToken {
                    token: s.token.clone(),
                    username: s.username.clone(),
                    name: s.name.clone(),
                    last_seen: timestamp(s.last_seen_ms).unwrap_or_else(jiff::Timestamp::now),
                    last_address: s.last_address.unwrap_or(IpAddr::from([0, 0, 0, 0])),
                });
            }
            3 => r.skipped(AREA, "the cluster API token (join the cluster again)"),
            _ => logins += 1,
        }
    }
    if !out.tokens.is_empty() {
        r.mapped(
            AREA,
            format!("{} API tokens (they keep working)", out.tokens.len()),
        );
    }
    if logins > 0 {
        r.skipped(
            AREA,
            format!("{logins} login sessions (people log in again)"),
        );
    }
    if external > 0 {
        r.mapped(
            AREA,
            format!("{external} single sign-on and LDAP users (they sign in there)"),
        );
    }
    if let Some(s) = c
        .sso
        .as_ref()
        .filter(|s| s.enabled || !s.authority.is_empty())
    {
        let set = |t: &mut toml::Table, k: &str, v: toml::Value| {
            crate::technitium::settings::set(t, &format!("http.oidc.{k}"), v);
        };
        set(t, "enabled", s.enabled.into());
        set(t, "issuer", s.authority.trim_end_matches('/').into());
        set(t, "client_id", s.client_id.clone().into());
        if !s.client_secret.is_empty() {
            set(t, "client_secret", s.client_secret.clone().into());
        }
        if !s.metadata.is_empty() {
            set(t, "metadata_url", s.metadata.clone().into());
        }
        if !s.scopes.is_empty() {
            set(
                t,
                "scopes",
                toml::Value::Array(s.scopes.iter().cloned().map(Into::into).collect()),
            );
        }
        set(t, "allow_signup", s.allow_signup.into());
        set(t, "signup_only_mapped", s.only_mapped.into());
        set(t, "group_map", map_table(&s.group_map));
        r.mapped(AREA, "single sign-on settings ([http.oidc])");
    }
    if let Some(l) = c
        .ldap
        .as_ref()
        .filter(|l| l.enabled || !l.server.is_empty())
    {
        let set = |t: &mut toml::Table, k: &str, v: toml::Value| {
            crate::technitium::settings::set(t, &format!("http.ldap.{k}"), v);
        };
        set(t, "enabled", l.enabled.into());
        set(t, "server", l.server.clone().into());
        if l.port > 0 {
            set(t, "port", i64::from(l.port).into());
        }
        set(
            t,
            "tls",
            match l.ssl {
                1 => "starttls",
                2 => "ldaps",
                _ => "none",
            }
            .into(),
        );
        set(t, "ignore_tls_errors", l.ignore_ssl_errors.into());
        if !l.bind_username.is_empty() {
            set(t, "bind_dn", l.bind_username.clone().into());
            set(t, "bind_password", l.bind_password.clone().into());
        }
        set(t, "search_base", l.search_base.clone().into());
        if !l.user_filter.is_empty() {
            set(
                t,
                "user_filter",
                l.user_filter.replace("{0}", "{username}").into(),
            );
        } else {
            set(t, "user_filter", "(sAMAccountName={username})".into());
        }
        if !l.group_attribute.is_empty() {
            set(t, "group_attribute", l.group_attribute.clone().into());
        }
        set(t, "allow_signup", l.allow_signup.into());
        set(t, "signup_only_mapped", l.only_mapped.into());
        set(t, "group_map", map_table(&l.group_map));
        r.mapped(AREA, "LDAP settings ([http.ldap])");
    }
    out
}
