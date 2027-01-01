//! Users, roles, sessions and API tokens, kept in `<data_dir>/auth.json`.
//!
//! Derived from Technitium DNS Server `DnsServerCore/Auth/AuthManager.cs`,
//! `DnsServerCore/Auth/User.cs`, `DnsServerCore/Auth/Group.cs` and
//! `DnsServerCore/Auth/UserSession.cs` (GPL-3.0), translated to Rust and modified.
//!
//! Tokens are never stored: only their SHA-256 is. Changes
//! to users, roles and sessions are written at once (atomically, mode 0600); session activity
//! is written by [`AuthStore::spawn_saver`] and at shutdown.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::password::{self, PasswordHashValue};
use super::permissions::{self, ADMINISTRATORS, Access, EVERYONE, Permissions};
use super::totp;

const VERSION: u32 = 1;
/// Default idle timeout for a login session.
pub const DEFAULT_SESSION_TIMEOUT: u32 = 30 * 60;
/// Longest idle timeout for a login session (one week).
pub const MAX_SESSION_TIMEOUT: u32 = 7 * 24 * 3600;
pub const MIN_PASSWORD_LENGTH: usize = 8;
const TOKEN_PREFIX: &str = "nrm_";

/// The stored data from the file's bytes, without the permissions of sections that no longer
/// exist (the flag says whether any were dropped).
fn parse_auth(bytes: &[u8]) -> Result<(AuthData, bool), String> {
    let mut v: serde_json::Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    let stripped = permissions::strip_removed_sections(&mut v);
    let data = serde_json::from_value(v).map_err(|e| e.to_string())?;
    Ok((data, stripped))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    /// Lowercase.
    pub username: String,
    pub display_name: String,
    pub password: PasswordHashValue,
    #[serde(default)]
    pub disabled: bool,
    /// Idle time after which a login session ends, seconds; 0 never.
    #[serde(default = "default_timeout")]
    pub session_timeout_secs: u32,
    /// Roles besides Everyone.
    #[serde(default)]
    pub groups: Vec<String>,
    pub created: Timestamp,
    #[serde(default)]
    pub last_login: Option<LoginRecord>,
    /// Second factor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<TotpState>,
    /// Where the user signs in: here, or at an identity provider or directory.
    #[serde(default, skip_serializing_if = "UserSource::is_local")]
    pub source: UserSource,
}

/// Where a user's login is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum UserSource {
    /// A password stored here.
    #[default]
    Local,
    /// The OpenID Connect provider (`[http.oidc]`).
    Oidc,
    /// The LDAP directory (`[http.ldap]`).
    Ldap,
}

impl UserSource {
    pub fn is_local(&self) -> bool {
        *self == UserSource::Local
    }
}

/// A user an identity provider or directory vouched for.
#[derive(Debug, Clone)]
pub struct ExternalIdentity {
    pub source: UserSource,
    pub username: String,
    pub display_name: Option<String>,
    /// The provider's group names (or DNs).
    pub groups: Vec<String>,
}

/// How external users are let in.
#[derive(Debug, Clone, Default)]
pub struct ExternalPolicy {
    pub allow_signup: bool,
    pub signup_only_mapped: bool,
    /// Provider group → role.
    pub group_map: std::collections::BTreeMap<String, String>,
}

impl ExternalPolicy {
    /// The roles `groups` map to (a group matches a key by name, case-insensitively; for an
    /// LDAP DN also its first RDN value: `cn=dns-admins,ou=groups,...` matches `dns-admins`).
    pub fn roles(&self, groups: &[String]) -> Vec<String> {
        let mut out = Vec::new();
        for g in groups {
            let short = g
                .split(',')
                .next()
                .and_then(|rdn| rdn.split_once('='))
                .map(|(_, v)| v.trim());
            for (k, role) in &self.group_map {
                if (k.eq_ignore_ascii_case(g.trim())
                    || short.is_some_and(|s| k.eq_ignore_ascii_case(s)))
                    && !out.contains(role)
                {
                    out.push(role.clone());
                }
            }
        }
        out
    }
}

impl User {
    /// Logins need a one-time code.
    pub fn totp_enabled(&self) -> bool {
        self.totp.as_ref().is_some_and(|t| !t.pending)
    }
}

/// A user's TOTP secret.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpState {
    /// Base32.
    pub secret: String,
    /// Generated but not confirmed with a code yet: logins don't need it.
    #[serde(default)]
    pub pending: bool,
    /// The last time step used, so a code works once.
    #[serde(default)]
    pub last_step: Option<u64>,
    /// Hex SHA-256 of the unused recovery codes (normalized).
    #[serde(default)]
    pub recovery: Vec<String>,
}

/// Who may do what in one zone, replacing the Zones section permissions for it. Members of
/// Administrators always have full access.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ZoneAccess {
    /// Access per username.
    #[serde(default)]
    #[schema(value_type = std::collections::BTreeMap<String, Vec<crate::auth::Access>>, example = json!({"alice": ["view", "modify"]}))]
    pub users: BTreeMap<String, Vec<Access>>,
    /// Access per role.
    #[serde(default)]
    #[schema(value_type = std::collections::BTreeMap<String, Vec<crate::auth::Access>>, example = json!({"DNS Administrators": ["view", "modify", "delete"]}))]
    pub groups: BTreeMap<String, Vec<Access>>,
}

fn default_timeout() -> u32 {
    DEFAULT_SESSION_TIMEOUT
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LoginRecord {
    #[schema(value_type = String, format = DateTime)]
    pub at: Timestamp,
    #[schema(value_type = String)]
    pub from: IpAddr,
}

/// A role.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Group {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub permissions: Permissions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionKind {
    /// A login from the web UI; ends after the user's idle timeout.
    Login,
    /// An API token; ends when deleted or at its expiry.
    Api,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    /// Public identifier, for listing and deleting.
    pub id: String,
    pub kind: SessionKind,
    /// API tokens: the name given at creation.
    #[serde(default)]
    pub name: Option<String>,
    pub username: String,
    /// Hex SHA-256 of the token.
    pub token_hash: String,
    pub created: Timestamp,
    pub last_seen: Timestamp,
    pub last_address: IpAddr,
    #[serde(default)]
    pub user_agent: Option<String>,
    /// API tokens may expire.
    #[serde(default)]
    pub expires: Option<Timestamp>,
}

/// Users, roles, API tokens and zone access from another server (`netronymd import-*`).
#[derive(Debug, Clone, Default)]
pub struct ImportedAuth {
    pub users: Vec<User>,
    /// Built-in roles not given keep their defaults.
    pub groups: Vec<Group>,
    /// API tokens: the token as the other server issued it, its owner, name and expiry.
    pub tokens: Vec<ImportedToken>,
    pub zone_access: BTreeMap<String, ZoneAccess>,
}

#[derive(Debug, Clone)]
pub struct ImportedToken {
    pub token: String,
    pub username: String,
    pub name: Option<String>,
    pub last_seen: Timestamp,
    pub last_address: IpAddr,
}

/// The part of the authentication data a cluster shares.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SharedAuth {
    pub users: Vec<User>,
    pub groups: Vec<Group>,
    pub zone_access: BTreeMap<String, ZoneAccess>,
    pub tokens: Vec<Session>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct AuthData {
    version: u32,
    #[serde(default)]
    users: Vec<User>,
    #[serde(default)]
    groups: Vec<Group>,
    #[serde(default)]
    sessions: Vec<Session>,
    /// Per-zone access lists, by lowercase zone name without the final dot ("." for the root).
    #[serde(default)]
    zone_access: BTreeMap<String, ZoneAccess>,
}

/// An authenticated request's user.
#[derive(Debug, Clone)]
pub struct Principal {
    pub username: String,
    pub display_name: String,
    pub session_id: String,
    pub kind: SessionKind,
    pub permissions: Permissions,
    /// Roles besides Everyone.
    pub groups: Vec<String>,
    /// Member of Administrators.
    pub admin: bool,
    /// The name of the API token the request used, if it used one.
    pub token_name: Option<String>,
}

impl Principal {
    pub fn allows(&self, section: permissions::Section, access: permissions::Access) -> bool {
        permissions::allows(&self.permissions, section, access)
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AuthError {
    #[error("invalid username or password")]
    BadCredentials,
    #[error("the account is disabled")]
    Disabled,
    #[error("{0}")]
    Invalid(String),
    #[error("{0} not found")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("saving the authentication data failed: {0}")]
    Io(String),
}

pub struct AuthStore {
    path: PathBuf,
    data: Mutex<AuthData>,
    /// Session activity not written yet.
    dirty: AtomicBool,
    /// The file's modification time and size as last read or written, to notice changes made
    /// by `netronymd user` while the server runs.
    stamp: Mutex<Option<(std::time::SystemTime, u64)>>,
    /// Where users, roles and tokens are recorded when they change.
    audit: std::sync::OnceLock<Arc<netronym_server::audit::AuditLog>>,
    /// The users as the change history last saw them (see [`view_of`]).
    view: Mutex<Option<serde_json::Value>>,
}

fn file_stamp(path: &Path) -> Option<(std::time::SystemTime, u64)> {
    let m = std::fs::metadata(path).ok()?;
    Some((m.modified().ok()?, m.len()))
}

pub fn hash_token(token: &str) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, token.as_bytes());
    data_encoding::HEXLOWER.encode(d.as_ref())
}

fn new_token() -> String {
    let mut b = [0u8; 32];
    crate::random(&mut b);
    format!(
        "{TOKEN_PREFIX}{}",
        data_encoding::BASE64URL_NOPAD.encode(&b)
    )
}

fn new_id() -> String {
    let mut b = [0u8; 8];
    crate::random(&mut b);
    data_encoding::HEXLOWER.encode(&b)
}

/// Letters, digits and `. _ - @`, at most 255 characters.
pub fn validate_username(name: &str) -> Result<String, AuthError> {
    let lower = name.trim().to_lowercase();
    if lower.is_empty()
        || lower.len() > 255
        || !lower
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'))
    {
        return Err(AuthError::Invalid(
            "a username is 1 to 255 letters, digits, '.', '_', '-' or '@'".into(),
        ));
    }
    Ok(lower)
}

pub fn validate_password(password: &str) -> Result<(), AuthError> {
    if password.chars().count() < MIN_PASSWORD_LENGTH {
        return Err(AuthError::Invalid(format!(
            "a password has at least {MIN_PASSWORD_LENGTH} characters"
        )));
    }
    Ok(())
}

impl Session {
    fn expired(&self, users: &[User], now: Timestamp) -> bool {
        match self.kind {
            SessionKind::Api => self.expires.is_some_and(|e| e <= now),
            SessionKind::Login => {
                let timeout = users
                    .iter()
                    .find(|u| u.username == self.username)
                    .map_or(0, |u| u.session_timeout_secs);
                timeout != 0
                    && self.last_seen + jiff::SignedDuration::from_secs(i64::from(timeout)) <= now
            }
        }
    }
}

impl AuthStore {
    /// Opens `path`, creating the built-in roles when the file is new.
    pub fn open(path: &Path) -> Result<AuthStore, AuthError> {
        let (mut data, stripped) = match std::fs::read(path) {
            Ok(bytes) => {
                parse_auth(&bytes).map_err(|e| AuthError::Io(format!("{}: {e}", path.display())))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (AuthData::default(), false),
            Err(e) => return Err(AuthError::Io(format!("{}: {e}", path.display()))),
        };
        if data.version > VERSION {
            return Err(AuthError::Io(format!(
                "{} was written by a newer Netronym (version {})",
                path.display(),
                data.version
            )));
        }
        data.version = VERSION;
        for (name, description, perms) in permissions::builtin_groups() {
            if !data
                .groups
                .iter()
                .any(|g| g.name.eq_ignore_ascii_case(name))
            {
                data.groups.push(Group {
                    name: name.into(),
                    description: description.into(),
                    permissions: perms,
                });
            }
        }
        let store = AuthStore {
            path: path.to_path_buf(),
            data: Mutex::new(data),
            // Dropped permissions are written with the next save.
            dirty: AtomicBool::new(stripped),
            stamp: Mutex::new(file_stamp(path)),
            audit: std::sync::OnceLock::new(),
            view: Mutex::new(None),
        };
        if stripped {
            tracing::debug!(path = %path.display(), "permissions of removed sections dropped");
        }
        Ok(store)
    }

    fn lock(&self) -> MutexGuard<'_, AuthData> {
        self.data.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn write(&self, data: &AuthData) -> Result<(), AuthError> {
        let io = |e: std::io::Error| AuthError::Io(format!("{}: {e}", self.path.display()));
        let json = serde_json::to_vec_pretty(data).map_err(|e| AuthError::Io(e.to_string()))?;
        let tmp = self.path.with_extension("json.tmp");
        {
            use std::io::Write;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
            let mut f = opts.open(&tmp).map_err(io)?;
            f.write_all(&json).map_err(io)?;
            f.sync_all().map_err(io)?;
        }
        std::fs::rename(&tmp, &self.path).map_err(io)?;
        self.dirty.store(false, Ordering::Release);
        *self.stamp.lock().unwrap_or_else(|e| e.into_inner()) = file_stamp(&self.path);
        self.record_changes(data);
        Ok(())
    }

    /// Lets changes to users, roles, tokens and zone access be recorded. What the file holds
    /// now is compared with what the history last saw: a difference was made outside the
    /// server (`netronymd user`), or by a restore.
    pub fn set_audit(&self, audit: Arc<netronym_server::audit::AuditLog>) {
        if self.audit.set(audit).is_err() {
            return;
        }
        let g = self.lock();
        self.compare_view(&view_of(&g, Timestamp::now()), true);
    }

    /// Records the difference between the users now and when the history last looked.
    fn record_changes(&self, data: &AuthData) {
        use netronym_server::audit::{Change, cap, diff, mask};
        let Some(audit) = self.audit.get() else {
            return;
        };
        let now = Timestamp::now();
        let new = view_of(data, now);
        let mut view = self.view.lock().unwrap_or_else(|e| e.into_inner());
        let Some(mut old) = view.take() else {
            audit.set_snapshot("users", &new);
            *view = Some(new);
            return;
        };
        drop_expired_tokens(&mut old, now);
        if old != new {
            let mut ops = diff(&old, &new);
            mask(&mut ops);
            let (ops, truncated) = cap(ops);
            if !ops.is_empty() {
                audit.change(Change::Users { ops, truncated }, "users.changed");
            }
            audit.set_snapshot("users", &new);
        }
        *view = Some(new);
    }

    /// Records what differs from the history's last snapshot as made outside the server.
    fn compare_view(&self, new: &serde_json::Value, startup: bool) {
        use netronym_server::audit::{Actor, ActorKind, Change, Via, cap, diff, mask};
        let Some(audit) = self.audit.get() else {
            return;
        };
        let old = audit.snapshot("users").map(|mut o| {
            drop_expired_tokens(&mut o, Timestamp::now());
            o
        });
        if let Some(old) = old
            && old != *new
        {
            let mut ops = diff(&old, new);
            mask(&mut ops);
            let (ops, truncated) = cap(ops);
            if !ops.is_empty() {
                let change = Change::Users { ops, truncated };
                if startup && audit.restored_pending() {
                    audit.record(
                        Actor::system(),
                        "backup.restored",
                        "",
                        vec![change],
                        serde_json::Map::new(),
                    );
                } else {
                    audit.record(
                        Actor::new(ActorKind::File, "auth.json", Via::File),
                        "users.changed_outside",
                        "",
                        vec![change],
                        serde_json::Map::new(),
                    );
                }
            }
        }
        audit.set_snapshot("users", new);
        *self.view.lock().unwrap_or_else(|e| e.into_inner()) = Some(new.clone());
    }

    /// Reads the file again when something else changed it (`netronymd user` beside the
    /// running server). Users, roles, tokens and access lists come from the file; login
    /// sessions only here are kept unless their user's password changed or the user is gone or
    /// disabled. Returns whether the file was read.
    pub fn reload_if_changed(&self) -> bool {
        let now = file_stamp(&self.path);
        {
            let stamp = self.stamp.lock().unwrap_or_else(|e| e.into_inner());
            if now.is_none() || *stamp == now {
                return false;
            }
        }
        let (mut disk, stripped) = match std::fs::read(&self.path)
            .map_err(|e| e.to_string())
            .and_then(|b| parse_auth(&b))
        {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!(path = %self.path.display(), error = %e, "changed authentication file not read");
                *self.stamp.lock().unwrap_or_else(|e| e.into_inner()) = now;
                return false;
            }
        };
        let mut g = self.lock();
        for s in &g.sessions {
            if disk.sessions.iter().any(|d| d.id == s.id) || s.kind != SessionKind::Login {
                continue;
            }
            let same_user = |u: &&User| u.username == s.username;
            let before = g.users.iter().find(same_user);
            let after = disk.users.iter().find(same_user);
            if let (Some(b), Some(a)) = (before, after)
                && a.password == b.password
                && !a.disabled
            {
                disk.sessions.push(s.clone());
            }
        }
        disk.version = VERSION;
        *g = disk;
        if stripped {
            self.dirty.store(true, Ordering::Release);
        }
        *self.stamp.lock().unwrap_or_else(|e| e.into_inner()) = now;
        self.compare_view(&view_of(&g, Timestamp::now()), false);
        tracing::info!(path = %self.path.display(), "authentication file changed on disk; reloaded");
        true
    }

    /// Writes pending session activity.
    pub fn flush(&self) -> Result<(), AuthError> {
        if self.dirty.load(Ordering::Acquire) {
            let g = self.lock();
            self.write(&g)?;
        }
        Ok(())
    }

    /// Picks up changes to the file every 5 seconds; writes session activity every 30 seconds
    /// and drops ended sessions.
    pub fn spawn_saver(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let store = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
            let mut n = 0u32;
            loop {
                tick.tick().await;
                store.reload_if_changed();
                n += 1;
                if n.is_multiple_of(6) {
                    store.purge_expired();
                    if let Err(e) = store.flush() {
                        tracing::warn!(error = %e, "authentication data not saved");
                    }
                }
            }
        })
    }

    fn purge_expired(&self) {
        let now = Timestamp::now();
        let mut g = self.lock();
        let data = &mut *g;
        let before = data.sessions.len();
        let users = &data.users;
        data.sessions.retain(|s| !s.expired(users, now));
        if data.sessions.len() != before {
            self.dirty.store(true, Ordering::Release);
        }
    }

    /// No user exists yet: the first-run setup creates the first administrator.
    pub fn needs_setup(&self) -> bool {
        self.lock().users.is_empty()
    }

    /// Creates the first user as an administrator; fails once any user exists.
    pub fn create_first_admin(
        &self,
        username: &str,
        display_name: Option<&str>,
        password: &str,
    ) -> Result<(), AuthError> {
        let username = validate_username(username)?;
        validate_password(password)?;
        let hash = password::hash(password);
        let mut g = self.lock();
        if !g.users.is_empty() {
            return Err(AuthError::Conflict("setup is already done".into()));
        }
        g.users.push(User {
            display_name: display_name
                .map(str::trim)
                .filter(|d| !d.is_empty())
                .unwrap_or(&username)
                .to_string(),
            username,
            password: hash,
            disabled: false,
            session_timeout_secs: DEFAULT_SESSION_TIMEOUT,
            groups: vec![permissions::ADMINISTRATORS.into()],
            created: Timestamp::now(),
            last_login: None,
            totp: None,
            source: UserSource::Local,
        });
        self.write(&g)
    }

    /// Checks a username and password; an imported PBKDF2 hash is replaced with Argon2id. The
    /// hash is checked outside the lock, and for unknown users too, so timing does not tell
    /// which usernames exist.
    pub fn check_password(&self, username: &str, password: &str) -> Result<User, AuthError> {
        let username = username.trim().to_lowercase();
        let user = self
            .lock()
            .users
            .iter()
            .find(|u| u.username == username)
            .cloned();
        let Some(user) = user else {
            static DUMMY: std::sync::OnceLock<PasswordHashValue> = std::sync::OnceLock::new();
            let _ = DUMMY
                .get_or_init(|| password::hash("dummy password"))
                .verify(password);
            return Err(AuthError::BadCredentials);
        };
        if !user.source.is_local() || !user.password.verify(password) {
            return Err(AuthError::BadCredentials);
        }
        if user.disabled {
            return Err(AuthError::Disabled);
        }
        if user.password.needs_rehash() {
            let hash = password::hash(password);
            let mut g = self.lock();
            if let Some(u) = g.users.iter_mut().find(|u| u.username == username) {
                u.password = hash;
            }
            self.write(&g)?;
        }
        Ok(user)
    }

    /// Lets in a user an identity provider or directory vouched for: creates them on their
    /// first login when the policy allows, sets their mapped roles (when there is a group map)
    /// and display name. A local user of the same name is never taken over.
    pub fn external_login(
        &self,
        id: &ExternalIdentity,
        policy: &ExternalPolicy,
    ) -> Result<User, AuthError> {
        let username = validate_username(&id.username)?;
        let mapped = policy.roles(&id.groups);
        let mut g = self.lock();
        let roles = g.resolve_groups(&mapped)?;
        let existing = g.users.iter().position(|u| u.username == username);
        let user = match existing {
            Some(i) => {
                let u = &mut g.users[i];
                if u.source != id.source {
                    return Err(AuthError::Conflict(format!(
                        "{username} is a {} user here; it cannot sign in through {}",
                        source_name(u.source),
                        source_name(id.source)
                    )));
                }
                if u.disabled {
                    return Err(AuthError::Disabled);
                }
                if !policy.group_map.is_empty() {
                    u.groups = roles;
                }
                if let Some(d) = id
                    .display_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|d| !d.is_empty())
                {
                    u.display_name = d.to_string();
                }
                u.clone()
            }
            None => {
                if !policy.allow_signup {
                    return Err(AuthError::Forbidden(format!(
                        "{username} has no account here, and sign-up through {} is off",
                        source_name(id.source)
                    )));
                }
                if policy.signup_only_mapped && roles.is_empty() {
                    return Err(AuthError::Forbidden(format!(
                        "{username} is in none of the mapped groups"
                    )));
                }
                let user = User {
                    display_name: id
                        .display_name
                        .clone()
                        .filter(|d| !d.trim().is_empty())
                        .unwrap_or_else(|| username.clone()),
                    username: username.clone(),
                    password: PasswordHashValue::External,
                    disabled: false,
                    session_timeout_secs: DEFAULT_SESSION_TIMEOUT,
                    groups: roles,
                    created: Timestamp::now(),
                    last_login: None,
                    totp: None,
                    source: id.source,
                };
                g.users.push(user.clone());
                user
            }
        };
        self.write(&g)?;
        Ok(user)
    }

    /// The user's source, if the user exists.
    pub fn user_source(&self, username: &str) -> Option<UserSource> {
        let username = username.trim().to_lowercase();
        self.lock()
            .users
            .iter()
            .find(|u| u.username == username)
            .map(|u| u.source)
    }

    /// Writes `auth.json` at `path` from imported data (replacing what is there).
    pub fn write_imported(path: &Path, imported: ImportedAuth) -> Result<(), AuthError> {
        let now = Timestamp::now();
        let mut groups = imported.groups;
        for (name, description, perms) in permissions::builtin_groups() {
            if !groups.iter().any(|g| g.name.eq_ignore_ascii_case(name)) {
                groups.push(Group {
                    name: name.into(),
                    description: description.into(),
                    permissions: perms,
                });
            }
        }
        let sessions = imported
            .tokens
            .into_iter()
            .map(|t| Session {
                id: new_id(),
                kind: SessionKind::Api,
                name: t.name,
                username: t.username,
                token_hash: hash_token(&t.token),
                created: now,
                last_seen: t.last_seen,
                last_address: t.last_address,
                user_agent: None,
                expires: None,
            })
            .collect();
        let store = AuthStore {
            path: path.to_path_buf(),
            data: Mutex::new(AuthData {
                version: VERSION,
                users: imported.users,
                groups,
                sessions,
                zone_access: imported.zone_access,
            }),
            dirty: AtomicBool::new(false),
            stamp: Mutex::new(None),
            audit: std::sync::OnceLock::new(),
            view: Mutex::new(None),
        };
        let g = store.lock();
        store.write(&g)
    }

    /// What a cluster shares: users, roles, per-zone access and API tokens (their activity
    /// left out, so using a token does not count as a change).
    pub fn export_shared(&self) -> SharedAuth {
        let g = self.lock();
        SharedAuth {
            users: g.users.clone(),
            groups: g.groups.clone(),
            zone_access: g.zone_access.clone(),
            tokens: g
                .sessions
                .iter()
                .filter(|s| s.kind == SessionKind::Api)
                .map(|s| Session {
                    last_seen: s.created,
                    last_address: IpAddr::from([0, 0, 0, 0]),
                    user_agent: None,
                    ..s.clone()
                })
                .collect(),
        }
    }

    /// Adopts the cluster primary's users, roles, zone access and API tokens. Login sessions
    /// here are kept unless their user is gone or disabled; tokens keep their activity here.
    /// Returns whether anything changed.
    pub fn import_shared(&self, shared: SharedAuth) -> Result<bool, AuthError> {
        let mut g = self.lock();
        let before = serde_json::to_value(&*g).map_err(|e| AuthError::Io(e.to_string()))?;
        let data = &mut *g;
        let old_tokens: Vec<Session> = data
            .sessions
            .iter()
            .filter(|s| s.kind == SessionKind::Api)
            .cloned()
            .collect();
        data.users = shared.users;
        data.groups = shared.groups;
        data.zone_access = shared.zone_access;
        let users = &data.users;
        data.sessions.retain(|s| {
            s.kind == SessionKind::Login
                && users
                    .iter()
                    .any(|u| u.username == s.username && !u.disabled)
        });
        for mut t in shared.tokens {
            if let Some(old) = old_tokens.iter().find(|o| o.id == t.id) {
                t.last_seen = old.last_seen;
                t.last_address = old.last_address;
                t.user_agent = old.user_agent.clone();
            }
            data.sessions.push(t);
        }
        let after = serde_json::to_value(&*g).map_err(|e| AuthError::Io(e.to_string()))?;
        if before == after {
            return Ok(false);
        }
        self.write(&g)?;
        Ok(true)
    }

    /// The user acting through the cluster primary on behalf of a secondary, which checked
    /// their session; `None` for unknown or disabled users.
    pub fn cluster_principal(&self, username: &str) -> Option<Principal> {
        let g = self.lock();
        let user = g
            .users
            .iter()
            .find(|u| u.username == username && !u.disabled)?;
        Some(Principal {
            username: user.username.clone(),
            display_name: user.display_name.clone(),
            session_id: String::new(),
            kind: SessionKind::Api,
            permissions: permissions_of(&g.groups, user),
            groups: user.groups.clone(),
            admin: is_admin(user),
            token_name: None,
        })
    }

    /// The kind of session `id`, if it exists.
    pub fn session_kind(&self, id: &str) -> Option<SessionKind> {
        self.lock()
            .sessions
            .iter()
            .find(|s| s.id == id)
            .map(|s| s.kind)
    }

    /// Whether `username` (enabled) may do `access` in `section`.
    pub fn user_allows(
        &self,
        username: &str,
        section: permissions::Section,
        access: permissions::Access,
    ) -> bool {
        let g = self.lock();
        g.users
            .iter()
            .find(|u| u.username == username && !u.disabled)
            .is_some_and(|u| permissions::allows(&permissions_of(&g.groups, u), section, access))
    }

    /// Starts a session for `username`; returns the token (shown once) and the session.
    pub fn create_session(
        &self,
        kind: SessionKind,
        username: &str,
        name: Option<String>,
        expires: Option<Timestamp>,
        from: IpAddr,
        user_agent: Option<String>,
    ) -> Result<(String, Session), AuthError> {
        let token = new_token();
        let now = Timestamp::now();
        let session = Session {
            id: new_id(),
            kind,
            name,
            username: username.to_string(),
            token_hash: hash_token(&token),
            created: now,
            last_seen: now,
            last_address: from,
            user_agent,
            expires,
        };
        let mut g = self.lock();
        let user = g
            .users
            .iter_mut()
            .find(|u| u.username == username)
            .ok_or_else(|| AuthError::NotFound(format!("user {username}")))?;
        if kind == SessionKind::Login {
            user.last_login = Some(LoginRecord { at: now, from });
        }
        g.sessions.push(session.clone());
        self.write(&g)?;
        drop(g);
        if kind == SessionKind::Login
            && let Some(audit) = self.audit.get()
        {
            use netronym_server::audit::{Actor, ActorKind, Via};
            let mut actor = Actor::new(ActorKind::User, username, Via::Web);
            actor.address = Some(from);
            audit.record(
                actor,
                "session.login",
                username,
                Vec::new(),
                Default::default(),
            );
        }
        Ok((token, session))
    }

    /// The user a token belongs to, recording the activity; `None` for unknown, ended or
    /// disabled users' tokens.
    pub fn authenticate(
        &self,
        token: &str,
        from: IpAddr,
        user_agent: Option<&str>,
    ) -> Option<Principal> {
        // Tokens issued here start with TOKEN_PREFIX; imported ones do not.
        if token.is_empty() || token.len() > 256 {
            return None;
        }
        let hash = hash_token(token);
        let now = Timestamp::now();
        let mut g = self.lock();
        let data = &mut *g;
        let pos = data.sessions.iter().position(|s| s.token_hash == hash)?;
        if data.sessions[pos].expired(&data.users, now) {
            data.sessions.remove(pos);
            self.dirty.store(true, Ordering::Release);
            return None;
        }
        let session = &mut data.sessions[pos];
        let user = data
            .users
            .iter()
            .find(|u| u.username == session.username && !u.disabled)?;
        session.last_seen = now;
        session.last_address = from;
        if let Some(ua) = user_agent
            && session.user_agent.as_deref() != Some(ua)
        {
            session.user_agent = Some(ua.to_string());
        }
        self.dirty.store(true, Ordering::Release);
        Some(Principal {
            username: user.username.clone(),
            display_name: user.display_name.clone(),
            session_id: session.id.clone(),
            kind: session.kind,
            permissions: permissions_of(&data.groups, user),
            groups: user.groups.clone(),
            admin: is_admin(user),
            token_name: session
                .name
                .clone()
                .filter(|_| session.kind == SessionKind::Api),
        })
    }

    /// The permissions of the user of session `id` now; `None` when the session is gone or
    /// expired, or its user is gone or disabled. Counts as activity, so a stream that is
    /// watched keeps a login session alive.
    pub fn session_permissions(&self, id: &str) -> Option<Permissions> {
        let now = Timestamp::now();
        let mut g = self.lock();
        let data = &mut *g;
        let pos = data.sessions.iter().position(|s| s.id == id)?;
        if data.sessions[pos].expired(&data.users, now) {
            data.sessions.remove(pos);
            self.dirty.store(true, Ordering::Release);
            return None;
        }
        let session = &mut data.sessions[pos];
        let user = data
            .users
            .iter()
            .find(|u| u.username == session.username && !u.disabled)?;
        session.last_seen = now;
        self.dirty.store(true, Ordering::Release);
        Some(permissions_of(&data.groups, user))
    }

    /// Ends a session of `username`.
    pub fn delete_session(&self, username: &str, id: &str) -> Result<(), AuthError> {
        let mut g = self.lock();
        let before = g.sessions.len();
        g.sessions
            .retain(|s| !(s.id == id && s.username == username));
        if g.sessions.len() == before {
            return Err(AuthError::NotFound(format!("session {id}")));
        }
        self.write(&g)
    }

    pub fn sessions_of(&self, username: &str) -> Vec<Session> {
        let now = Timestamp::now();
        let g = self.lock();
        g.sessions
            .iter()
            .filter(|s| s.username == username && !s.expired(&g.users, now))
            .cloned()
            .collect()
    }

    pub fn user(&self, username: &str) -> Option<User> {
        self.lock()
            .users
            .iter()
            .find(|u| u.username == username)
            .cloned()
    }

    /// Changes a password after checking the current one; the user's other login sessions
    /// end (API tokens stay).
    pub fn change_password(
        &self,
        username: &str,
        current: &str,
        new: &str,
        keep_session: &str,
    ) -> Result<(), AuthError> {
        validate_password(new)?;
        self.check_password(username, current)?;
        let hash = password::hash(new);
        let mut g = self.lock();
        let user = g
            .users
            .iter_mut()
            .find(|u| u.username == username)
            .ok_or_else(|| AuthError::NotFound(format!("user {username}")))?;
        user.password = hash;
        g.sessions.retain(|s| {
            s.username != username || s.kind == SessionKind::Api || s.id == keep_session
        });
        self.write(&g)
    }
}

/// A new user (administration).
#[derive(Debug, Clone)]
pub struct NewUser {
    pub username: String,
    pub display_name: Option<String>,
    pub password: String,
    pub groups: Vec<String>,
    pub disabled: bool,
    pub session_timeout_secs: Option<u32>,
}

/// Changes to a user (administration); `None` keeps the value.
#[derive(Debug, Clone, Default)]
pub struct UserChanges {
    pub display_name: Option<String>,
    pub password: Option<String>,
    pub groups: Option<Vec<String>>,
    pub disabled: Option<bool>,
    pub session_timeout_secs: Option<u32>,
    /// Removes the second factor (a user who lost their authenticator).
    pub reset_totp: bool,
}

/// Changes to a role; `None` keeps the value.
#[derive(Debug, Clone, Default)]
pub struct GroupChanges {
    pub name: Option<String>,
    pub description: Option<String>,
    pub permissions: Option<Permissions>,
}

/// The second factor a login needs.
#[derive(Debug, PartialEq, Eq)]
pub enum SecondFactor {
    /// No code was given.
    Missing,
    /// The code is wrong or was used already.
    Wrong,
}

fn is_admin(user: &User) -> bool {
    user.groups
        .iter()
        .any(|g| g.eq_ignore_ascii_case(ADMINISTRATORS))
}

/// The key zone access lists are stored under.
pub fn zone_key(zone: &str) -> String {
    let z = zone.trim().trim_end_matches('.').to_ascii_lowercase();
    if z.is_empty() { ".".into() } else { z }
}

fn validate_timeout(t: u32) -> Result<u32, AuthError> {
    if t > MAX_SESSION_TIMEOUT {
        return Err(AuthError::Invalid(format!(
            "the session timeout is at most {MAX_SESSION_TIMEOUT} seconds (0: never)"
        )));
    }
    Ok(t)
}

fn validate_group_name(name: &str) -> Result<String, AuthError> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > 64 || n.chars().any(char::is_control) {
        return Err(AuthError::Invalid(
            "a role name has 1 to 64 characters".into(),
        ));
    }
    Ok(n.to_string())
}

fn builtin(name: &str) -> bool {
    permissions::builtin_groups()
        .iter()
        .any(|(n, _, _)| n.eq_ignore_ascii_case(name))
}

impl AuthData {
    /// The roles' canonical names; fails for unknown roles. Everyone is implied, so dropped.
    fn resolve_groups(&self, names: &[String]) -> Result<Vec<String>, AuthError> {
        let mut out: Vec<String> = Vec::new();
        for n in names {
            let g = self
                .groups
                .iter()
                .find(|g| g.name.eq_ignore_ascii_case(n.trim()))
                .ok_or_else(|| AuthError::Invalid(format!("no role named {n:?}")))?;
            if !g.name.eq_ignore_ascii_case(EVERYONE) && !out.contains(&g.name) {
                out.push(g.name.clone());
            }
        }
        Ok(out)
    }

    /// Fails unless an enabled administrator remains, so nobody locks everyone out.
    fn check_admin_remains(&self) -> Result<(), AuthError> {
        if self.users.iter().any(|u| !u.disabled && is_admin(u)) {
            Ok(())
        } else {
            Err(AuthError::Conflict(
                "at least one enabled user must stay in Administrators".into(),
            ))
        }
    }
}

impl AuthStore {
    pub fn users(&self) -> Vec<User> {
        let mut v = self.lock().users.clone();
        v.sort_by(|a, b| a.username.cmp(&b.username));
        v
    }

    pub fn create_user(&self, new: NewUser) -> Result<User, AuthError> {
        let username = validate_username(&new.username)?;
        validate_password(&new.password)?;
        let timeout =
            validate_timeout(new.session_timeout_secs.unwrap_or(DEFAULT_SESSION_TIMEOUT))?;
        let hash = password::hash(&new.password);
        let mut g = self.lock();
        if g.users.iter().any(|u| u.username == username) {
            return Err(AuthError::Conflict(format!("user {username} exists")));
        }
        let groups = g.resolve_groups(&new.groups)?;
        let user = User {
            display_name: new
                .display_name
                .as_deref()
                .map(str::trim)
                .filter(|d| !d.is_empty())
                .unwrap_or(&username)
                .to_string(),
            username,
            password: hash,
            disabled: new.disabled,
            session_timeout_secs: timeout,
            groups,
            created: Timestamp::now(),
            last_login: None,
            totp: None,
            source: UserSource::Local,
        };
        g.users.push(user.clone());
        self.write(&g)?;
        Ok(user)
    }

    /// Changes a user. A new password, disabling, or resetting the second factor ends the
    /// user's login sessions; disabling also deletes their API tokens.
    pub fn update_user(&self, username: &str, c: UserChanges) -> Result<User, AuthError> {
        if let Some(p) = &c.password {
            validate_password(p)?;
        }
        let timeout = c.session_timeout_secs.map(validate_timeout).transpose()?;
        let hash = c.password.as_deref().map(password::hash);
        let mut g = self.lock();
        if hash.is_some()
            && g.users
                .iter()
                .any(|u| u.username == username.trim().to_lowercase() && !u.source.is_local())
        {
            return Err(AuthError::Invalid(
                "this user signs in through single sign-on or LDAP and has no password here".into(),
            ));
        }
        let groups = c
            .groups
            .as_deref()
            .map(|n| g.resolve_groups(n))
            .transpose()?;
        let mut next = g.clone_without_sessions();
        let user = next
            .users
            .iter_mut()
            .find(|u| u.username == username)
            .ok_or_else(|| AuthError::NotFound(format!("user {username}")))?;
        if let Some(d) = &c.display_name {
            let d = d.trim();
            if d.is_empty() {
                return Err(AuthError::Invalid("the display name is empty".into()));
            }
            user.display_name = d.to_string();
        }
        if let Some(h) = hash {
            user.password = h;
        }
        if let Some(gr) = groups {
            user.groups = gr;
        }
        if let Some(d) = c.disabled {
            user.disabled = d;
        }
        if let Some(t) = timeout {
            user.session_timeout_secs = t;
        }
        if c.reset_totp {
            user.totp = None;
        }
        let updated = user.clone();
        next.check_admin_remains()?;
        g.users = next.users;
        let end_logins = c.password.is_some() || c.reset_totp || updated.disabled;
        let end_tokens = updated.disabled;
        g.sessions.retain(|s| {
            s.username != username
                || match s.kind {
                    SessionKind::Login => !end_logins,
                    SessionKind::Api => !end_tokens,
                }
        });
        self.write(&g)?;
        Ok(updated)
    }

    /// Deletes a user with their sessions, tokens and zone access entries.
    pub fn delete_user(&self, username: &str) -> Result<(), AuthError> {
        let mut g = self.lock();
        let mut next = g.clone_without_sessions();
        let before = next.users.len();
        next.users.retain(|u| u.username != username);
        if next.users.len() == before {
            return Err(AuthError::NotFound(format!("user {username}")));
        }
        next.check_admin_remains()?;
        g.users = next.users;
        g.sessions.retain(|s| s.username != username);
        for a in g.zone_access.values_mut() {
            a.users.remove(username);
        }
        self.write(&g)
    }

    /// Renames a user, keeping their sessions, tokens and zone access entries.
    pub fn rename_user(&self, username: &str, new_name: &str) -> Result<User, AuthError> {
        let new_name = validate_username(new_name)?;
        let mut g = self.lock();
        if new_name != username && g.users.iter().any(|u| u.username == new_name) {
            return Err(AuthError::Conflict(format!("user {new_name} exists")));
        }
        let user = g
            .users
            .iter_mut()
            .find(|u| u.username == username)
            .ok_or_else(|| AuthError::NotFound(format!("user {username}")))?;
        user.username = new_name.clone();
        let renamed = user.clone();
        for s in g.sessions.iter_mut().filter(|s| s.username == username) {
            s.username = new_name.clone();
        }
        for a in g.zone_access.values_mut() {
            if let Some(v) = a.users.remove(username) {
                a.users.insert(new_name.clone(), v);
            }
        }
        self.write(&g)?;
        Ok(renamed)
    }

    pub fn groups(&self) -> Vec<Group> {
        self.lock().groups.clone()
    }

    /// Members of each role.
    pub fn members_of(&self, group: &str) -> Vec<String> {
        let g = self.lock();
        g.users
            .iter()
            .filter(|u| {
                group.eq_ignore_ascii_case(EVERYONE)
                    || u.groups.iter().any(|n| n.eq_ignore_ascii_case(group))
            })
            .map(|u| u.username.clone())
            .collect()
    }

    pub fn create_group(
        &self,
        name: &str,
        description: &str,
        perms: Permissions,
    ) -> Result<Group, AuthError> {
        let name = validate_group_name(name)?;
        let mut g = self.lock();
        if g.groups.iter().any(|x| x.name.eq_ignore_ascii_case(&name)) {
            return Err(AuthError::Conflict(format!("role {name} exists")));
        }
        let group = Group {
            name,
            description: description.trim().to_string(),
            permissions: normalized(perms),
        };
        g.groups.push(group.clone());
        self.write(&g)?;
        Ok(group)
    }

    /// Changes a role. Administrators cannot change; built-in roles keep their names.
    pub fn update_group(&self, name: &str, c: GroupChanges) -> Result<Group, AuthError> {
        if name.eq_ignore_ascii_case(ADMINISTRATORS) {
            return Err(AuthError::Conflict("Administrators cannot change".into()));
        }
        let new_name = c.name.as_deref().map(validate_group_name).transpose()?;
        let mut g = self.lock();
        let idx = g
            .groups
            .iter()
            .position(|x| x.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| AuthError::NotFound(format!("role {name}")))?;
        let old = g.groups[idx].name.clone();
        if let Some(n) = &new_name
            && n != &old
        {
            if builtin(&old) {
                return Err(AuthError::Conflict(format!(
                    "{old} is built in: it keeps its name"
                )));
            }
            if g.groups
                .iter()
                .enumerate()
                .any(|(i, x)| i != idx && x.name.eq_ignore_ascii_case(n))
            {
                return Err(AuthError::Conflict(format!("role {n} exists")));
            }
            for u in &mut g.users {
                for r in &mut u.groups {
                    if r.eq_ignore_ascii_case(&old) {
                        r.clone_from(n);
                    }
                }
            }
            for a in g.zone_access.values_mut() {
                if let Some(v) = a.groups.remove(&old) {
                    a.groups.insert(n.clone(), v);
                }
            }
            g.groups[idx].name.clone_from(n);
        }
        if let Some(d) = c.description {
            g.groups[idx].description = d.trim().to_string();
        }
        if let Some(p) = c.permissions {
            g.groups[idx].permissions = normalized(p);
        }
        let out = g.groups[idx].clone();
        self.write(&g)?;
        Ok(out)
    }

    /// Deletes a role (not Administrators or Everyone); its members leave it.
    pub fn delete_group(&self, name: &str) -> Result<(), AuthError> {
        if name.eq_ignore_ascii_case(ADMINISTRATORS) || name.eq_ignore_ascii_case(EVERYONE) {
            return Err(AuthError::Conflict(format!("{name} cannot be deleted")));
        }
        let mut g = self.lock();
        let idx = g
            .groups
            .iter()
            .position(|x| x.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| AuthError::NotFound(format!("role {name}")))?;
        let old = g.groups.remove(idx).name;
        for u in &mut g.users {
            u.groups.retain(|r| !r.eq_ignore_ascii_case(&old));
        }
        for a in g.zone_access.values_mut() {
            a.groups.remove(&old);
        }
        self.write(&g)
    }

    /// Every user's sessions and API tokens.
    pub fn all_sessions(&self) -> Vec<Session> {
        let now = Timestamp::now();
        let g = self.lock();
        g.sessions
            .iter()
            .filter(|s| !s.expired(&g.users, now))
            .cloned()
            .collect()
    }

    /// Ends any user's session or deletes any token (administration).
    pub fn delete_any_session(&self, id: &str) -> Result<(), AuthError> {
        let mut g = self.lock();
        let before = g.sessions.len();
        g.sessions.retain(|s| s.id != id);
        if g.sessions.len() == before {
            return Err(AuthError::NotFound(format!("session {id}")));
        }
        self.write(&g)
    }

    /// A zone's access list; `None`: the Zones section permissions apply.
    pub fn zone_access(&self, zone: &str) -> Option<ZoneAccess> {
        self.lock().zone_access.get(&zone_key(zone)).cloned()
    }

    /// Sets or (with `None`) removes a zone's access list; users and roles must exist.
    pub fn set_zone_access(&self, zone: &str, access: Option<ZoneAccess>) -> Result<(), AuthError> {
        let key = zone_key(zone);
        let mut g = self.lock();
        match access {
            None => {
                g.zone_access.remove(&key);
            }
            Some(a) => {
                let mut clean = ZoneAccess::default();
                for (u, list) in a.users {
                    let name = u.trim().to_lowercase();
                    if !g.users.iter().any(|x| x.username == name) {
                        return Err(AuthError::Invalid(format!("no user named {u:?}")));
                    }
                    clean.users.insert(name, sorted(list));
                }
                for (r, list) in a.groups {
                    let canon = g.resolve_groups(std::slice::from_ref(&r))?;
                    let name = canon
                        .into_iter()
                        .next()
                        .unwrap_or_else(|| EVERYONE.to_string());
                    clean.groups.insert(name, sorted(list));
                }
                g.zone_access.insert(key, clean);
            }
        }
        self.write(&g)
    }

    /// Drops the access lists of deleted zones.
    pub fn forget_zones(&self, zones: &[String]) {
        let mut g = self.lock();
        let before = g.zone_access.len();
        for z in zones {
            g.zone_access.remove(&zone_key(z));
        }
        if g.zone_access.len() != before
            && let Err(e) = self.write(&g)
        {
            tracing::warn!(error = %e, "zone access lists not saved");
        }
    }

    /// Whether `p` may do `access` in `zone`: Administrators always; otherwise the zone's
    /// access list when it has one, else the Zones section permissions.
    pub fn zone_allows(&self, p: &Principal, zone: &str, access: Access) -> bool {
        if p.admin {
            return true;
        }
        let g = self.lock();
        match g.zone_access.get(&zone_key(zone)) {
            None => p.allows(permissions::Section::Zones, access),
            Some(a) => {
                a.users
                    .get(&p.username)
                    .is_some_and(|l| l.contains(&access))
                    || a.groups.iter().any(|(r, l)| {
                        (r.eq_ignore_ascii_case(EVERYONE)
                            || p.groups.iter().any(|x| x.eq_ignore_ascii_case(r)))
                            && l.contains(&access)
                    })
            }
        }
    }

    /// Starts TOTP enrollment: a new secret, pending until confirmed with a code.
    pub fn totp_begin(&self, username: &str) -> Result<String, AuthError> {
        let mut g = self.lock();
        let user = g
            .users
            .iter_mut()
            .find(|u| u.username == username)
            .ok_or_else(|| AuthError::NotFound(format!("user {username}")))?;
        if user.totp_enabled() {
            return Err(AuthError::Conflict(
                "two-factor authentication is on; turn it off first".into(),
            ));
        }
        let secret = totp::new_secret();
        user.totp = Some(TotpState {
            secret: secret.clone(),
            pending: true,
            last_step: None,
            recovery: Vec::new(),
        });
        self.write(&g)?;
        Ok(secret)
    }

    /// Confirms enrollment with a code from the app; returns the recovery codes (shown once).
    /// The user's other login sessions end.
    pub fn totp_confirm(
        &self,
        username: &str,
        code: &str,
        now_step: u64,
        keep_session: &str,
    ) -> Result<Vec<String>, AuthError> {
        let mut g = self.lock();
        let user = g
            .users
            .iter_mut()
            .find(|u| u.username == username)
            .ok_or_else(|| AuthError::NotFound(format!("user {username}")))?;
        let state = user
            .totp
            .as_mut()
            .filter(|t| t.pending)
            .ok_or_else(|| AuthError::Conflict("no enrollment is pending".into()))?;
        let step = totp::verify(&state.secret, code, now_step, None).ok_or_else(|| {
            AuthError::Invalid("the code is wrong; check the device's clock".into())
        })?;
        let codes = totp::new_recovery_codes();
        state.pending = false;
        state.last_step = Some(step);
        state.recovery = codes
            .iter()
            .map(|c| hash_token(&totp::normalize_recovery(c)))
            .collect();
        g.sessions.retain(|s| {
            s.username != username || s.kind == SessionKind::Api || s.id == keep_session
        });
        self.write(&g)?;
        Ok(codes)
    }

    /// Turns the second factor off after checking the password.
    pub fn totp_disable(&self, username: &str, password: &str) -> Result<(), AuthError> {
        self.check_password(username, password)?;
        let mut g = self.lock();
        let user = g
            .users
            .iter_mut()
            .find(|u| u.username == username)
            .ok_or_else(|| AuthError::NotFound(format!("user {username}")))?;
        user.totp = None;
        self.write(&g)
    }

    /// Checks a login's second factor: a code from the app, or an unused recovery code
    /// (which is then used up). Users without TOTP pass.
    pub fn check_second_factor(
        &self,
        username: &str,
        code: Option<&str>,
        now_step: u64,
    ) -> Result<(), SecondFactor> {
        let mut g = self.lock();
        let Some(state) = g
            .users
            .iter_mut()
            .find(|u| u.username == username)
            .and_then(|u| u.totp.as_mut())
            .filter(|t| !t.pending)
        else {
            return Ok(());
        };
        let code = code
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .ok_or(SecondFactor::Missing)?;
        if let Some(step) = totp::verify(&state.secret, code, now_step, state.last_step) {
            state.last_step = Some(step);
        } else {
            let h = hash_token(&totp::normalize_recovery(code));
            let pos = state
                .recovery
                .iter()
                .position(|r| r == &h)
                .ok_or(SecondFactor::Wrong)?;
            state.recovery.remove(pos);
            tracing::warn!(username, left = state.recovery.len(), "recovery code used");
        }
        if let Err(e) = self.write(&g) {
            tracing::warn!(error = %e, "authentication data not saved");
        }
        Ok(())
    }

    /// Unused recovery codes; `None` without TOTP.
    pub fn recovery_codes_left(&self, username: &str) -> Option<usize> {
        self.lock()
            .users
            .iter()
            .find(|u| u.username == username)
            .and_then(|u| u.totp.as_ref())
            .filter(|t| !t.pending)
            .map(|t| t.recovery.len())
    }
}

impl AuthData {
    /// Users and roles, for checking a change before it is made.
    fn clone_without_sessions(&self) -> AuthData {
        AuthData {
            version: self.version,
            users: self.users.clone(),
            groups: Vec::new(),
            sessions: Vec::new(),
            zone_access: BTreeMap::new(),
        }
    }
}

fn sorted(mut l: Vec<Access>) -> Vec<Access> {
    l.sort();
    l.dedup();
    l
}

fn normalized(p: Permissions) -> Permissions {
    p.into_iter()
        .map(|(s, l)| (s, sorted(l)))
        .filter(|(_, l)| !l.is_empty())
        .collect()
}

/// Everyone's permissions plus those of the user's roles.
fn permissions_of(groups: &[Group], user: &User) -> Permissions {
    let mut p = Permissions::new();
    for g in groups {
        if g.name.eq_ignore_ascii_case(EVERYONE)
            || user.groups.iter().any(|n| n.eq_ignore_ascii_case(&g.name))
        {
            permissions::merge(&mut p, &g.permissions);
        }
    }
    p
}

/// The first 16 hex digits of the SHA-256 of `text`, marking a secret so that a change of it
/// can be told without keeping it (the change history drops the marker before storing).
fn secret_mark(text: &str) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, text.as_bytes());
    format!(
        "********#{}",
        &data_encoding::HEXLOWER.encode(d.as_ref())[..16]
    )
}

/// Tokens that expired since `view` was taken are not a change anyone made.
fn drop_expired_tokens(view: &mut serde_json::Value, now: Timestamp) {
    if let Some(t) = view.get_mut("tokens").and_then(|t| t.as_object_mut()) {
        t.retain(|_, v| {
            v.get("expires")
                .and_then(|e| e.as_str())
                .and_then(|e| e.parse::<Timestamp>().ok())
                .is_none_or(|e| e > now)
        });
    }
}

/// What the change history keeps of the users: their settings, roles, zone access and API
/// tokens, with passwords and second factors only as marks. Login sessions and activity
/// (last login, last seen) are left out.
fn view_of(data: &AuthData, now: Timestamp) -> serde_json::Value {
    use serde_json::{Value, json};
    let users: serde_json::Map<String, Value> = data
        .users
        .iter()
        .map(|u| {
            let password = serde_json::to_string(&u.password).unwrap_or_default();
            let totp = u
                .totp
                .as_ref()
                .map(|t| secret_mark(&format!("{}|{}", t.secret, t.pending)));
            (
                u.username.clone(),
                json!({
                    "display_name": u.display_name,
                    "disabled": u.disabled,
                    "session_timeout_secs": u.session_timeout_secs,
                    "groups": u.groups,
                    "source": source_name(u.source),
                    "password": secret_mark(&password),
                    "totp": totp,
                }),
            )
        })
        .collect();
    let roles: serde_json::Map<String, Value> = data
        .groups
        .iter()
        .map(|g| {
            (
                g.name.clone(),
                json!({"description": g.description, "permissions": g.permissions}),
            )
        })
        .collect();
    let tokens: serde_json::Map<String, Value> = data
        .sessions
        .iter()
        .filter(|s| s.kind == SessionKind::Api && s.expires.is_none_or(|e| e > now))
        .map(|s| {
            (
                s.id.clone(),
                json!({"user": s.username, "name": s.name, "expires": s.expires.map(|e| e.to_string())}),
            )
        })
        .collect();
    json!({
        "users": users,
        "roles": roles,
        "zone_access": data.zone_access,
        "tokens": tokens,
    })
}

fn source_name(s: UserSource) -> &'static str {
    match s {
        UserSource::Local => "local",
        UserSource::Oidc => "single sign-on",
        UserSource::Ldap => "LDAP",
    }
}

#[cfg(test)]
mod tests {
    use super::super::permissions::{Access, Section};
    use super::*;

    /// An `auth.json` of the live shape: one user, the 4 built-in groups each with `apps`.
    fn live_auth() -> serde_json::Value {
        let groups: Vec<serde_json::Value> = permissions::builtin_groups()
            .into_iter()
            .map(|(name, description, perms)| {
                let mut p = serde_json::to_value(perms).unwrap();
                p["apps"] = serde_json::json!(["view", "modify"]);
                serde_json::json!({"name": name, "description": description, "permissions": p})
            })
            .collect();
        serde_json::json!({"version": 1, "users": [], "groups": groups, "sessions": []})
    }

    #[test]
    fn a_stored_apps_permission_is_dropped_at_load() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let path = dir.path().join("auth.json");
        std::fs::write(&path, live_auth().to_string()).unwrap();
        let s = AuthStore::open(&path).unwrap_or_else(|e| panic!("{e}"));
        let groups = s.lock().groups.clone();
        assert_eq!(groups.len(), 4);
        for (g, (name, _, perms)) in groups.iter().zip(permissions::builtin_groups()) {
            assert_eq!(g.name, name);
            assert_eq!(g.permissions, perms, "{name}: the others are intact");
        }
        s.flush().unwrap_or_else(|e| panic!("{e}"));
        let written: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(!written.to_string().contains("apps"), "{written}");
    }

    fn ip() -> IpAddr {
        "192.0.2.1".parse().unwrap_or(IpAddr::from([0, 0, 0, 0]))
    }

    #[test]
    fn setup_login_sessions_and_persistence() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let path = dir.path().join("auth.json");
        let s = AuthStore::open(&path).unwrap_or_else(|e| panic!("{e}"));
        assert!(s.needs_setup());
        assert!(matches!(
            s.create_first_admin("Bad Name", None, "long enough"),
            Err(AuthError::Invalid(_))
        ));
        assert!(matches!(
            s.create_first_admin("admin", None, "short"),
            Err(AuthError::Invalid(_))
        ));
        s.create_first_admin("Admin", Some("The Admin"), "long enough")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(!s.needs_setup());
        assert!(matches!(
            s.create_first_admin("other", None, "long enough"),
            Err(AuthError::Conflict(_))
        ));
        assert_eq!(
            s.check_password("nobody", "long enough").err(),
            Some(AuthError::BadCredentials)
        );
        assert_eq!(
            s.check_password("admin", "wrong password").err(),
            Some(AuthError::BadCredentials)
        );
        let u = s
            .check_password("ADMIN", "long enough")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(u.display_name, "The Admin");

        let (token, session) = s
            .create_session(SessionKind::Login, "admin", None, None, ip(), None)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(token.starts_with("nrm_") && token.len() > 40);
        let p = s.authenticate(&token, ip(), Some("test")).expect("valid");
        assert!(p.allows(Section::Administration, Access::Delete));
        assert!(s.authenticate("nrm_wrong", ip(), None).is_none());
        assert!(s.authenticate(&token[4..], ip(), None).is_none());

        let (api, _) = s
            .create_session(
                SessionKind::Api,
                "admin",
                Some("script".into()),
                None,
                ip(),
                None,
            )
            .unwrap_or_else(|e| panic!("{e}"));
        let raw = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(
            !raw.contains(&token) && !raw.contains(&api),
            "tokens are not stored"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path)
                .map(|m| m.permissions().mode())
                .unwrap_or(0);
            assert_eq!(mode & 0o777, 0o600);
        }

        // Reopened: sessions and users are kept.
        s.flush().unwrap_or_else(|e| panic!("{e}"));
        let s = AuthStore::open(&path).unwrap_or_else(|e| panic!("{e}"));
        assert!(s.authenticate(&token, ip(), None).is_some());
        assert_eq!(s.sessions_of("admin").len(), 2);

        // A new password ends other login sessions, not API tokens.
        let (other, _) = s
            .create_session(SessionKind::Login, "admin", None, None, ip(), None)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            s.change_password("admin", "wrong", "new password", &session.id)
                .err(),
            Some(AuthError::BadCredentials)
        );
        s.change_password("admin", "long enough", "new password", &session.id)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(s.authenticate(&other, ip(), None).is_none());
        assert!(s.authenticate(&token, ip(), None).is_some());
        assert!(s.authenticate(&api, ip(), None).is_some());
        assert!(s.check_password("admin", "new password").is_ok());

        s.delete_session("admin", &session.id)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(s.authenticate(&token, ip(), None).is_none());
        assert!(s.delete_session("admin", &session.id).is_err());
    }

    #[test]
    fn session_permissions_follow_the_session_and_its_user() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let s = AuthStore::open(&dir.path().join("auth.json")).unwrap_or_else(|e| panic!("{e}"));
        s.create_first_admin("admin", None, "long enough")
            .unwrap_or_else(|e| panic!("{e}"));
        let (_, session) = s
            .create_session(SessionKind::Login, "admin", None, None, ip(), None)
            .unwrap_or_else(|e| panic!("{e}"));
        let perms = s.session_permissions(&session.id).expect("a live session");
        assert!(permissions::allows(&perms, Section::Logs, Access::View));
        assert!(s.session_permissions("nosuch").is_none());

        // Watching counts as activity.
        s.lock().users[0].session_timeout_secs = 60;
        s.lock().sessions[0].last_seen = Timestamp::now() - jiff::SignedDuration::from_secs(30);
        assert!(s.session_permissions(&session.id).is_some());
        assert!(
            s.lock().sessions[0].last_seen > Timestamp::now() - jiff::SignedDuration::from_secs(5)
        );
        s.lock().sessions[0].last_seen = Timestamp::now() - jiff::SignedDuration::from_secs(61);
        assert!(
            s.session_permissions(&session.id).is_none(),
            "idle too long"
        );
        assert!(s.lock().sessions.is_empty(), "and removed");

        let (_, session) = s
            .create_session(SessionKind::Login, "admin", None, None, ip(), None)
            .unwrap_or_else(|e| panic!("{e}"));
        s.lock().users[0].disabled = true;
        assert!(
            s.session_permissions(&session.id).is_none(),
            "disabled user"
        );
        s.lock().users[0].disabled = false;
        s.delete_session("admin", &session.id)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(
            s.session_permissions(&session.id).is_none(),
            "deleted session"
        );
    }

    #[test]
    fn expiry_rehash_and_disabled_users() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let path = dir.path().join("auth.json");
        // An imported user (PBKDF2, RFC 7914 vector) in the Everyone role only.
        let json = serde_json::json!({
            "version": 1,
            "users": [{
                "username": "imported", "display_name": "Imported",
                "password": {"pbkdf2_sha256": {"iterations": 1, "salt": "73616c74",
                    "hash": "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"}},
                "session_timeout_secs": 60, "created": "2026-01-01T00:00:00Z"
            }, {
                "username": "off", "display_name": "Off", "disabled": true,
                "password": {"pbkdf2_sha256": {"iterations": 1, "salt": "73616c74",
                    "hash": "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"}},
                "created": "2026-01-01T00:00:00Z"
            }]
        });
        std::fs::write(&path, json.to_string()).unwrap_or_default();
        let s = AuthStore::open(&path).unwrap_or_else(|e| panic!("{e}"));
        s.check_password("imported", "passwd")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(
            !s.user("imported").expect("user").password.needs_rehash(),
            "rehashed with Argon2id"
        );
        assert!(s.check_password("imported", "passwd").is_ok());
        assert_eq!(
            s.check_password("off", "passwd").err(),
            Some(AuthError::Disabled)
        );

        let (token, _) = s
            .create_session(SessionKind::Login, "imported", None, None, ip(), None)
            .unwrap_or_else(|e| panic!("{e}"));
        let p = s.authenticate(&token, ip(), None).expect("valid");
        assert!(p.allows(Section::Zones, Access::View));
        assert!(!p.allows(Section::Zones, Access::Modify));
        // Idle past the timeout.
        {
            let mut g = s.lock();
            g.sessions[0].last_seen = Timestamp::now() - jiff::SignedDuration::from_secs(61);
        }
        assert!(s.authenticate(&token, ip(), None).is_none());
        let (api, _) = s
            .create_session(
                SessionKind::Api,
                "imported",
                None,
                Some(Timestamp::now() - jiff::SignedDuration::from_secs(1)),
                ip(),
                None,
            )
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(s.authenticate(&api, ip(), None).is_none(), "expired token");
        assert!(s.sessions_of("imported").is_empty());
    }

    #[test]
    fn changes_made_beside_the_server_are_picked_up() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let path = dir.path().join("auth.json");
        let server = AuthStore::open(&path).unwrap_or_else(|e| panic!("{e}"));
        server
            .create_first_admin("admin", None, "first password!")
            .unwrap_or_else(|e| panic!("{e}"));
        server
            .create_user(NewUser {
                username: "other".into(),
                display_name: None,
                password: "other password!".into(),
                groups: vec![EVERYONE.into()],
                disabled: false,
                session_timeout_secs: None,
            })
            .unwrap_or_else(|e| panic!("{e}"));
        let login = |u: &str| {
            server
                .create_session(SessionKind::Login, u, None, None, ip(), None)
                .unwrap_or_else(|e| panic!("{e}"))
                .0
        };
        let (admin_token, other_token) = (login("admin"), login("other"));
        assert!(
            !server.reload_if_changed(),
            "its own writes are not changes"
        );
        // A session not written yet (activity only marks the store dirty).
        std::thread::sleep(std::time::Duration::from_millis(20));

        let cli = AuthStore::open(&path).unwrap_or_else(|e| panic!("{e}"));
        cli.update_user(
            "admin",
            UserChanges {
                password: Some("second password!".into()),
                ..UserChanges::default()
            },
        )
        .unwrap_or_else(|e| panic!("{e}"));
        drop(cli);

        assert!(server.reload_if_changed());
        assert!(!server.reload_if_changed());
        assert!(server.check_password("admin", "second password!").is_ok());
        assert!(server.check_password("admin", "first password!").is_err());
        assert!(
            server.authenticate(&admin_token, ip(), None).is_none(),
            "the password changed"
        );
        assert!(server.authenticate(&other_token, ip(), None).is_some());

        // A broken file is reported and left alone.
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&path, "{ not json").unwrap_or_else(|e| panic!("{e}"));
        assert!(!server.reload_if_changed());
        assert!(server.check_password("admin", "second password!").is_ok());
    }

    #[test]
    fn a_token_that_expired_since_the_last_look_is_not_a_change_made_outside() {
        use netronym_server::audit::{AuditConfig, AuditLog, Query};
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let path = dir.path().join("auth.json");
        let s = AuthStore::open(&path).unwrap_or_else(|e| panic!("{e}"));
        s.create_first_admin("admin", None, "first password!")
            .unwrap_or_else(|e| panic!("{e}"));
        s.create_session(
            SessionKind::Api,
            "admin",
            Some("short".into()),
            Some(Timestamp::now() + jiff::SignedDuration::from_millis(300)),
            ip(),
            None,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let log = AuditLog::open(dir.path(), &AuditConfig::default()).unwrap();
        // The history saw the token.
        s.set_audit(log.clone());
        assert!(
            log.snapshot("users").unwrap()["tokens"]
                .as_object()
                .is_some_and(|t| t.len() == 1)
        );
        std::thread::sleep(std::time::Duration::from_millis(400));
        // Another look, as when the file is read again: the token is gone by itself.
        s.compare_view(&view_of(&s.lock(), Timestamp::now()), false);
        let page = log
            .query(&Query {
                include_sync: true,
                ..Query::default()
            })
            .unwrap();
        assert!(page.entries.is_empty(), "{:?}", page.entries);
    }
}
