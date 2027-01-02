//! Notification channels (e-mail, Gotify, ntfy, webhooks, Discord, Slack, Mattermost,
//! Telegram) for DHCP leases (per scope: `notify`, `notify_channels`) and server messages.
//! (DNS NOTIFY is `notify.rs`.)
//!
//! ```toml
//! [[notifications.channel]]
//! name = "Email"                 # unique; events and scopes refer to it
//! type = "smtp"                  # smtp | gotify | ntfy | webhook | discord | slack | mattermost | telegram
//! enabled = true
//! server = "mail.example.com"    # smtp: server, port (default 587; 465 with tls, 25 with none),
//! security = "starttls"          #   security = starttls | tls | none, username, password,
//! from = "dns@example.com"       #   from, from_name, to
//! to = ["admin@example.com"]
//! # gotify: url, token, priority (0-10, default 5)
//! # ntfy: url (default https://ntfy.sh), topic, token or username + password, priority (1-5, default 3)
//! # webhook: url, method (POST or PUT), headers = { "Authorization" = "Bearer ..." }
//! # discord, slack: webhook_url; mattermost: webhook_url, channel, username, icon_url
//! # telegram: bot_token, chat_id, url (the Bot API, default https://api.telegram.org)
//!
//! [notifications.events]         # server messages by code; channels: empty = every enabled one
//! update_available = { enabled = true, channels = ["Email"] }
//! filter_list_failed = { enabled = true }
//!
//! [notifications.templates]      # DHCP lease notifications; {SCOPE_NAME} {HOST_NAME} {IP_ADDRESS}
//! dhcp_title = "{KIND} in DHCP scope {SCOPE_NAME}"   # {HARDWARE_ADDRESS} {VENDOR} {LEASE_OBTAINED}
//! dhcp_body = "{HOST_NAME} got {IP_ADDRESS}"          # {LEASE_EXPIRES} {COMMENTS} {KIND}
//! ```
//!
//! Sending never blocks its caller: each channel gets its own task, failures are logged with the
//! channel's name (never its secrets). HTTP channels go through the server's HTTP client (the
//! forwarders resolve names; the outgoing proxy applies); e-mail goes straight to the server.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use netronym_client::http::HttpSettings;
use serde::{Deserialize, Serialize};

/// How long one notification may take.
pub const TIMEOUT: Duration = Duration::from_secs(15);

/// The server message codes that can send notifications, with what they mean.
pub const EVENTS: &[(&str, &str)] = &[
    ("restart_needed", "Changed settings wait for a restart"),
    ("filter_list_failed", "A filter list could not be refreshed"),
    ("filter_list_on_mirror", "A filter list comes from a mirror"),
    (
        "filter_list_duplicates",
        "Filter lists are downloaded twice",
    ),
    (
        "filter_list_stale",
        "A filter list has not changed for a long time",
    ),
    (
        "blocked_service_missing",
        "A blocked service is not in the service catalog",
    ),
    (
        "catalog_failed",
        "The list and service catalogs could not be downloaded",
    ),
    ("low_disk", "Low disk space"),
    ("low_memory", "Low memory"),
    ("rate_limited", "Clients are rate limited"),
    ("queries_not_logged", "Queries were not logged"),
    ("certificate_expired", "A certificate expired"),
    ("certificate_expiring", "A certificate expires soon"),
    ("certificate_unreadable", "A certificate cannot be read"),
    ("update_available", "A newer Netronym release is available"),
    (
        "client_source_failed",
        "A device name source could not be read",
    ),
    (
        "trust_anchor_refresh_failed",
        "The root trust anchor refresh failed",
    ),
    ("health_check_down", "A health check failed"),
    ("health_check_up", "A health check passed again"),
    ("device_anomaly", "A device shows unusual activity"),
    (
        "listener_probe_failed",
        "A listener does not answer its own probe",
    ),
    ("watchdog_restarted", "The watchdog restarted the server"),
    (
        "watchdog_stalled",
        "The server is stuck and was not restarted",
    ),
    (
        "upstream_disagrees",
        "An upstream's answers often differ from another upstream's",
    ),
];

pub const DEFAULT_DHCP_TITLE: &str = "{KIND} in DHCP scope {SCOPE_NAME}";
pub const DEFAULT_DHCP_BODY: &str =
    "{HOST_NAME} ({HARDWARE_ADDRESS}, {VENDOR}) got {IP_ADDRESS} until {LEASE_EXPIRES}.";

const REDACTED: &str = crate::reload::REDACTED;

fn yes() -> bool {
    true
}

fn is_true(b: &bool) -> bool {
    *b
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// `[notifications]`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationsConfig {
    #[serde(default, rename = "channel", skip_serializing_if = "Vec::is_empty")]
    pub channels: Vec<ChannelConfig>,
    /// Server messages by code.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub events: BTreeMap<String, EventConfig>,
    #[serde(default, skip_serializing_if = "Templates::is_default")]
    pub templates: Templates,
}

/// Whether a server message sends a notification, and where.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventConfig {
    #[serde(default, skip_serializing_if = "is_false")]
    pub enabled: bool,
    /// Empty: every enabled channel.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub channels: Vec<String>,
}

/// Message templates (built-in defaults when unset).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Templates {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcp_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcp_body: Option<String>,
}

impl Templates {
    fn is_default(&self) -> bool {
        self.dhcp_title.is_none() && self.dhcp_body.is_none()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "lowercase")]
pub enum ChannelType {
    Smtp,
    Gotify,
    Ntfy,
    Webhook,
    Discord,
    Slack,
    Mattermost,
    Telegram,
}

impl ChannelType {
    pub fn name(self) -> &'static str {
        match self {
            ChannelType::Smtp => "smtp",
            ChannelType::Gotify => "gotify",
            ChannelType::Ntfy => "ntfy",
            ChannelType::Webhook => "webhook",
            ChannelType::Discord => "discord",
            ChannelType::Slack => "slack",
            ChannelType::Mattermost => "mattermost",
            ChannelType::Telegram => "telegram",
        }
    }

    /// The type-specific fields it takes.
    fn fields(self) -> &'static [&'static str] {
        match self {
            ChannelType::Smtp => &[
                "server",
                "port",
                "security",
                "username",
                "password",
                "from",
                "from_name",
                "to",
            ],
            ChannelType::Gotify => &["url", "token", "priority"],
            ChannelType::Ntfy => &["url", "topic", "token", "username", "password", "priority"],
            ChannelType::Webhook => &["url", "method", "headers"],
            ChannelType::Discord | ChannelType::Slack => &["webhook_url"],
            ChannelType::Mattermost => &["webhook_url", "channel", "username", "icon_url"],
            ChannelType::Telegram => &["bot_token", "chat_id", "url"],
        }
    }
}

/// How an SMTP connection is secured.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "lowercase")]
pub enum SmtpSecurity {
    /// STARTTLS on the submission port.
    #[default]
    Starttls,
    /// TLS from the start (port 465).
    Tls,
    /// Plain text (a trusted local relay only).
    None,
}

/// A notification channel. Which fields apply depends on `type`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct ChannelConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: ChannelType,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// smtp: the mail server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// smtp: default 587 (465 with `tls`, 25 with `none`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<SmtpSecurity>,
    /// smtp, ntfy; mattermost: the name posts show.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// smtp, ntfy (secret).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// smtp: the sender address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_name: Option<String>,
    /// smtp: the recipients.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub to: Vec<String>,
    /// gotify: the server; ntfy: the server (default https://ntfy.sh); webhook: where to send;
    /// telegram: the Bot API (default https://api.telegram.org).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// gotify: the application token; ntfy: an access token (secret).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// gotify: 0-10 (default 5); ntfy: 1-5 (default 3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u8>,
    /// ntfy: the topic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
    /// webhook: POST (default) or PUT.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// webhook: extra request headers (their values are secrets).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    /// discord, slack, mattermost: the incoming webhook (secret).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_url: Option<String>,
    /// mattermost: post in this channel instead of the webhook's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    /// mattermost: the picture posts show.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_url: Option<String>,
    /// telegram (secret).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot_token: Option<String>,
    /// telegram: the chat, group or channel (`@name`) to write to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat_id: Option<String>,
}

/// The keys of [`ChannelConfig`] holding secrets (besides `headers` values).
pub const SECRET_FIELDS: &[&str] = &["password", "token", "webhook_url", "bot_token"];

fn http_url(field: &str, v: &str) -> Result<url::Url, String> {
    match url::Url::parse(v) {
        Ok(u) if matches!(u.scheme(), "http" | "https") && u.host_str().is_some() => Ok(u),
        _ => Err(format!("{field} is not an http(s) URL")),
    }
}

fn header_ok(name: &str, value: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && value
            .bytes()
            .all(|b| (0x20..0x7f).contains(&b) || b == b'\t')
}

impl ChannelConfig {
    /// An enabled channel of `kind` without settings.
    pub fn new(name: &str, kind: ChannelType) -> ChannelConfig {
        ChannelConfig {
            name: name.into(),
            kind,
            enabled: true,
            server: None,
            port: None,
            security: None,
            username: None,
            password: None,
            from: None,
            from_name: None,
            to: Vec::new(),
            url: None,
            token: None,
            priority: None,
            topic: None,
            method: None,
            headers: BTreeMap::new(),
            webhook_url: None,
            channel: None,
            icon_url: None,
            bot_token: None,
            chat_id: None,
        }
    }

    fn present_fields(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        let mut add = |name, present: bool| {
            if present {
                out.push(name);
            }
        };
        add("server", self.server.is_some());
        add("port", self.port.is_some());
        add("security", self.security.is_some());
        add("username", self.username.is_some());
        add("password", self.password.is_some());
        add("from", self.from.is_some());
        add("from_name", self.from_name.is_some());
        add("to", !self.to.is_empty());
        add("url", self.url.is_some());
        add("token", self.token.is_some());
        add("priority", self.priority.is_some());
        add("topic", self.topic.is_some());
        add("method", self.method.is_some());
        add("headers", !self.headers.is_empty());
        add("webhook_url", self.webhook_url.is_some());
        add("channel", self.channel.is_some());
        add("icon_url", self.icon_url.is_some());
        add("bot_token", self.bot_token.is_some());
        add("chat_id", self.chat_id.is_some());
        out
    }

    /// Checks the fields `type` needs and refuses the ones it doesn't take.
    pub fn validate(&self) -> Result<(), String> {
        let what = format!("notification channel {:?}", self.name);
        let err = |m: String| Err(format!("{what}: {m}"));
        if self.name.trim().is_empty() || self.name.trim() != self.name {
            return Err("a notification channel needs a name (without spaces around it)".into());
        }
        let allowed = self.kind.fields();
        if let Some(f) = self
            .present_fields()
            .into_iter()
            .find(|f| !allowed.contains(f))
        {
            return err(format!("{f} does not apply to type {}", self.kind.name()));
        }
        fn need<'a>(v: &'a Option<String>, field: &str) -> Result<&'a str, String> {
            v.as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("{field} is missing"))
        }
        let checked = (|| -> Result<(), String> {
            match self.kind {
                ChannelType::Smtp => {
                    need(&self.server, "server")?;
                    let from = need(&self.from, "from")?;
                    mailbox(from, self.from_name.as_deref()).map_err(|e| format!("from: {e}"))?;
                    if self.to.is_empty() {
                        return Err("to is missing".into());
                    }
                    for to in &self.to {
                        mailbox(to, None).map_err(|e| format!("to {to:?}: {e}"))?;
                    }
                    if self.password.is_some() && self.username.is_none() {
                        return Err("password needs username".into());
                    }
                }
                ChannelType::Gotify => {
                    http_url("url", need(&self.url, "url")?)?;
                    need(&self.token, "token")?;
                    if self.priority.is_some_and(|p| p > 10) {
                        return Err("priority must be 0-10".into());
                    }
                }
                ChannelType::Ntfy => {
                    if let Some(u) = &self.url {
                        http_url("url", u)?;
                    }
                    let topic = need(&self.topic, "topic")?;
                    if topic.contains(['/', '?', '#']) {
                        return Err("topic must not contain / ? or #".into());
                    }
                    if self.token.is_some() && (self.username.is_some() || self.password.is_some())
                    {
                        return Err("use token or username and password, not both".into());
                    }
                    if self.username.is_some() != self.password.is_some() {
                        return Err("username and password go together".into());
                    }
                    if self.priority.is_some_and(|p| !(1..=5).contains(&p)) {
                        return Err("priority must be 1-5".into());
                    }
                }
                ChannelType::Webhook => {
                    http_url("url", need(&self.url, "url")?)?;
                    if let Some(m) = &self.method
                        && !matches!(m.to_ascii_uppercase().as_str(), "POST" | "PUT")
                    {
                        return Err(format!("method {m:?} is not POST or PUT"));
                    }
                    if let Some((k, _)) = self.headers.iter().find(|(k, v)| !header_ok(k, v)) {
                        return Err(format!("headers: invalid header {k:?}"));
                    }
                }
                ChannelType::Discord | ChannelType::Slack | ChannelType::Mattermost => {
                    http_url("webhook_url", need(&self.webhook_url, "webhook_url")?)?;
                    if let Some(u) = &self.icon_url {
                        http_url("icon_url", u)?;
                    }
                }
                ChannelType::Telegram => {
                    let token = need(&self.bot_token, "bot_token")?;
                    if token.contains(['/', '?', '#']) || token.contains(char::is_whitespace) {
                        return Err("bot_token is not a bot token".into());
                    }
                    need(&self.chat_id, "chat_id")?;
                    if let Some(u) = &self.url {
                        http_url("url", u)?;
                    }
                }
            }
            Ok(())
        })();
        checked.or_else(err)
    }

    /// Where `self` still says [`REDACTED`] (as the settings API shows secrets), takes the
    /// secret from `old`, or drops it when `old` has none.
    pub fn restore_secrets(&mut self, old: Option<&ChannelConfig>) {
        fn keep(new: &mut Option<String>, old: Option<&Option<String>>) {
            if new.as_deref() == Some(REDACTED) {
                *new = old.cloned().flatten();
            }
        }
        keep(&mut self.password, old.map(|o| &o.password));
        keep(&mut self.token, old.map(|o| &o.token));
        keep(&mut self.webhook_url, old.map(|o| &o.webhook_url));
        keep(&mut self.bot_token, old.map(|o| &o.bot_token));
        self.headers.retain(|k, v| {
            if v != REDACTED {
                return true;
            }
            match old.and_then(|o| o.headers.get(k)) {
                Some(o) => {
                    *v = o.clone();
                    true
                }
                None => false,
            }
        });
    }

    /// The secrets, to keep them out of error messages.
    fn secrets(&self) -> Vec<&str> {
        let mut v: Vec<&str> = [
            &self.password,
            &self.token,
            &self.webhook_url,
            &self.bot_token,
        ]
        .into_iter()
        .flatten()
        .map(String::as_str)
        .collect();
        v.extend(self.headers.values().map(String::as_str));
        v.retain(|s| s.len() >= 3);
        // Longest first, so a webhook URL goes before a token inside it.
        v.sort_by_key(|s| std::cmp::Reverse(s.len()));
        v
    }

    /// `msg` without this channel's secrets.
    fn scrub(&self, msg: &str) -> String {
        let mut out = msg.to_string();
        for s in self.secrets() {
            out = out.replace(s, REDACTED);
        }
        out
    }
}

impl NotificationsConfig {
    /// Checks the channels, events and the channels scopes name.
    pub fn validate(&self, scopes: &[netronym_dhcp::ScopeConfig]) -> Result<(), String> {
        for (i, c) in self.channels.iter().enumerate() {
            c.validate()?;
            if self.channels[..i]
                .iter()
                .any(|o| o.name.eq_ignore_ascii_case(&c.name))
            {
                return Err(format!(
                    "notification channel {:?} is defined twice",
                    c.name
                ));
            }
        }
        let known = |n: &str| self.channels.iter().any(|c| c.name.eq_ignore_ascii_case(n));
        for (code, e) in &self.events {
            if !EVENTS.iter().any(|(c, _)| c == code) {
                return Err(format!(
                    "[notifications.events] {code:?} is not a server message code (one of {})",
                    EVENTS.iter().map(|e| e.0).collect::<Vec<_>>().join(", ")
                ));
            }
            if let Some(c) = e.channels.iter().find(|c| !known(c)) {
                return Err(format!(
                    "[notifications.events] {code}: no notification channel {c:?}"
                ));
            }
        }
        for s in scopes {
            if let Some(c) = s.notify_channels.iter().find(|c| !known(c)) {
                return Err(format!(
                    "DHCP scope {:?}: notify_channels: no notification channel {c:?}",
                    s.name
                ));
            }
        }
        Ok(())
    }

    /// The channel named `name`.
    pub fn channel(&self, name: &str) -> Option<&ChannelConfig> {
        self.channels
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(name))
    }
}

fn mailbox(addr: &str, name: Option<&str>) -> Result<lettre::message::Mailbox, String> {
    let address: lettre::Address = addr.trim().parse().map_err(|e| format!("{e}"))?;
    Ok(lettre::message::Mailbox::new(
        name.map(str::to_string),
        address,
    ))
}

/// What a notification says.
#[derive(Debug, Clone, PartialEq)]
pub struct Notification {
    /// `dhcp_lease`, `test`, or the server message code.
    pub event: String,
    pub title: String,
    pub body: String,
    /// Details as label and value.
    pub fields: Vec<(String, String)>,
    pub time: jiff::Timestamp,
}

impl Notification {
    /// The body and the fields, for channels that show plain text.
    pub fn text(&self) -> String {
        let mut out = self.body.clone();
        if !self.fields.is_empty() {
            out.push_str("\n\n");
            let lines: Vec<String> = self
                .fields
                .iter()
                .map(|(k, v)| format!("{k}: {v}"))
                .collect();
            out.push_str(&lines.join("\n"));
        }
        out
    }
}

/// An HTTP request a channel sends.
#[derive(Debug, Clone, PartialEq)]
pub struct HttpRequest {
    pub method: &'static str,
    pub url: String,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub headers: Vec<(String, String)>,
}

fn cut(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn json(v: &serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap_or_default()
}

/// A header value as is when it is plain ASCII, else RFC 2047 encoded (ntfy decodes it).
fn header_text(s: &str) -> String {
    let flat = s.replace(['\r', '\n'], " ");
    if flat.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        flat
    } else {
        format!(
            "=?UTF-8?B?{}?=",
            data_encoding::BASE64.encode(flat.as_bytes())
        )
    }
}

fn slack_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn table_cell(s: &str) -> String {
    s.replace('|', "\\|").replace(['\r', '\n'], " ")
}

/// The request an HTTP channel sends for `n` (not for `smtp`).
pub fn http_request(ch: &ChannelConfig, n: &Notification) -> Result<HttpRequest, String> {
    let s = |v: &Option<String>| v.clone().unwrap_or_default();
    let base = |v: &Option<String>, default: &str| {
        v.as_deref()
            .unwrap_or(default)
            .trim_end_matches('/')
            .to_string()
    };
    let post_json =
        |url: String, body: serde_json::Value, headers: Vec<(String, String)>| HttpRequest {
            method: "POST",
            url,
            content_type: "application/json",
            body: json(&body),
            headers,
        };
    Ok(match ch.kind {
        ChannelType::Smtp => return Err("e-mail is not sent over HTTP".into()),
        ChannelType::Gotify => post_json(
            format!("{}/message", base(&ch.url, "")),
            serde_json::json!({
                "title": n.title,
                "message": n.text(),
                "priority": ch.priority.unwrap_or(5),
            }),
            vec![("X-Gotify-Key".into(), s(&ch.token))],
        ),
        ChannelType::Ntfy => {
            let mut headers = vec![
                ("Title".to_string(), header_text(&n.title)),
                ("Priority".to_string(), ch.priority.unwrap_or(3).to_string()),
            ];
            if let Some(t) = &ch.token {
                headers.push(("Authorization".into(), format!("Bearer {t}")));
            } else if let (Some(u), Some(p)) = (&ch.username, &ch.password) {
                headers.push((
                    "Authorization".into(),
                    format!(
                        "Basic {}",
                        data_encoding::BASE64.encode(format!("{u}:{p}").as_bytes())
                    ),
                ));
            }
            HttpRequest {
                method: "POST",
                url: format!("{}/{}", base(&ch.url, "https://ntfy.sh"), s(&ch.topic)),
                content_type: "text/plain; charset=utf-8",
                body: n.text().into_bytes(),
                headers,
            }
        }
        ChannelType::Webhook => {
            let fields: serde_json::Map<String, serde_json::Value> = n
                .fields
                .iter()
                .map(|(k, v)| (k.clone(), v.clone().into()))
                .collect();
            HttpRequest {
                method: match ch.method.as_deref().map(str::to_ascii_uppercase).as_deref() {
                    Some("PUT") => "PUT",
                    _ => "POST",
                },
                url: s(&ch.url),
                content_type: "application/json",
                body: json(&serde_json::json!({
                    "event": n.event,
                    "title": n.title,
                    "message": n.body,
                    "fields": fields,
                    "time": n.time.to_string(),
                })),
                headers: ch
                    .headers
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            }
        }
        ChannelType::Discord => {
            let fields: Vec<serde_json::Value> = n
                .fields
                .iter()
                .take(25)
                .map(|(k, v)| {
                    serde_json::json!({
                        "name": cut(k, 256),
                        "value": cut(if v.is_empty() { "—" } else { v }, 1024),
                        "inline": true,
                    })
                })
                .collect();
            post_json(
                s(&ch.webhook_url),
                serde_json::json!({"embeds": [{
                    "title": cut(&n.title, 256),
                    "description": cut(&n.body, 4096),
                    "fields": fields,
                    "timestamp": n.time.to_string(),
                }]}),
                Vec::new(),
            )
        }
        ChannelType::Slack => post_json(
            s(&ch.webhook_url),
            serde_json::json!({
                "text": format!("*{}*\n{}", slack_escape(&n.title), slack_escape(&n.text())),
            }),
            Vec::new(),
        ),
        ChannelType::Mattermost => {
            let mut text = format!("#### {}\n{}", n.title, n.body);
            if !n.fields.is_empty() {
                text.push_str("\n\n| Field | Value |\n|:--|:--|\n");
                for (k, v) in &n.fields {
                    text.push_str(&format!("| {} | {} |\n", table_cell(k), table_cell(v)));
                }
            }
            let mut body = serde_json::json!({ "text": text });
            for (key, v) in [
                ("channel", &ch.channel),
                ("username", &ch.username),
                ("icon_url", &ch.icon_url),
            ] {
                if let Some(v) = v {
                    body[key] = v.clone().into();
                }
            }
            post_json(s(&ch.webhook_url), body, Vec::new())
        }
        ChannelType::Telegram => post_json(
            format!(
                "{}/bot{}/sendMessage",
                base(&ch.url, "https://api.telegram.org"),
                s(&ch.bot_token)
            ),
            serde_json::json!({
                "chat_id": s(&ch.chat_id),
                "text": cut(&format!("{}\n\n{}", n.title, n.text()), 4096),
                "disable_web_page_preview": true,
            }),
            Vec::new(),
        ),
    })
}

/// Sends `n` through `ch`; returns what the server said, without the channel's secrets.
pub async fn send(
    ch: &ChannelConfig,
    n: &Notification,
    http: &HttpSettings,
) -> Result<String, String> {
    let result = match ch.kind {
        ChannelType::Smtp => send_mail(ch, n).await,
        _ => send_http(ch, n, http).await,
    };
    result.map(|m| ch.scrub(&m)).map_err(|e| ch.scrub(&e))
}

async fn send_http(
    ch: &ChannelConfig,
    n: &Notification,
    http: &HttpSettings,
) -> Result<String, String> {
    let r = http_request(ch, n)?;
    let settings = HttpSettings {
        timeout: TIMEOUT,
        max_size: 64 << 10,
        ..http.clone()
    };
    let (status, body) = netronym_client::http::request(
        r.method,
        &r.url,
        r.content_type,
        r.body,
        &r.headers,
        &settings,
    )
    .await
    .map_err(|e| e.to_string())?;
    let said = cut(String::from_utf8_lossy(&body).trim(), 300);
    if (200..300).contains(&status) {
        Ok(format!("HTTP {status}"))
    } else if said.is_empty() {
        Err(format!("HTTP {status}"))
    } else {
        Err(format!("HTTP {status}: {said}"))
    }
}

async fn send_mail(ch: &ChannelConfig, n: &Notification) -> Result<String, String> {
    use lettre::message::header::ContentType;
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};
    let server = ch.server.clone().unwrap_or_default();
    let from = mailbox(
        ch.from.as_deref().unwrap_or_default(),
        ch.from_name.as_deref(),
    )?;
    let mut m = lettre::Message::builder()
        .from(from)
        .subject(n.title.replace(['\r', '\n'], " "))
        .header(ContentType::TEXT_PLAIN);
    for to in &ch.to {
        m = m.to(mailbox(to, None)?);
    }
    let message = m.body(n.text()).map_err(|e| e.to_string())?;
    let security = ch.security.unwrap_or_default();
    let builder = match security {
        SmtpSecurity::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(&server),
        SmtpSecurity::Starttls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&server),
        SmtpSecurity::None => Ok(AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(
            &server,
        )),
    }
    .map_err(|e| e.to_string())?;
    let port = ch.port.unwrap_or(match security {
        SmtpSecurity::Starttls => 587,
        SmtpSecurity::Tls => 465,
        SmtpSecurity::None => 25,
    });
    let mut builder = builder.port(port).timeout(Some(TIMEOUT));
    if let Some(u) = &ch.username {
        builder = builder.credentials(Credentials::new(
            u.clone(),
            ch.password.clone().unwrap_or_default(),
        ));
    }
    let transport = builder.build();
    match tokio::time::timeout(TIMEOUT, transport.send(message)).await {
        Ok(Ok(r)) => Ok(format!(
            "{} {}",
            r.code(),
            r.message().collect::<Vec<_>>().join(" ")
        )),
        Ok(Err(e)) => Err(format!("{server}:{port}: {e}")),
        Err(_) => Err(format!(
            "{server}:{port}: no answer in {}s",
            TIMEOUT.as_secs()
        )),
    }
}

/// A new DHCP lease, for its notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseInfo {
    pub scope: String,
    pub host_name: Option<String>,
    pub address: std::net::Ipv4Addr,
    pub mac: Vec<u8>,
    /// Unix seconds.
    pub obtained: u64,
    pub expires: u64,
    pub comments: Option<String>,
    /// The scope never leased an address to this MAC address before.
    pub new_device: bool,
}

fn local_time(secs: u64) -> String {
    i64::try_from(secs)
        .ok()
        .and_then(|s| jiff::Timestamp::from_second(s).ok())
        .map(|t| {
            t.to_zoned(jiff::tz::TimeZone::system())
                .strftime("%Y-%m-%d %H:%M:%S %Z")
                .to_string()
        })
        .unwrap_or_default()
}

/// `template` with `{NAME}` replaced by the values.
pub fn fill(template: &str, vars: &[(&str, String)]) -> String {
    let mut out = template.to_string();
    for (k, v) in vars {
        out = out.replace(&format!("{{{k}}}"), v);
    }
    out
}

/// Names the vendor of a MAC address.
pub type VendorLookup = fn(&[u8]) -> Option<&'static str>;

/// Sends notifications with the current `[notifications]` settings.
pub struct Notifier {
    config: RwLock<NotificationsConfig>,
    server_name: String,
    http: HttpSettings,
    vendor: OnceLock<VendorLookup>,
}

impl std::fmt::Debug for Notifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Notifier")
            .field("server_name", &self.server_name)
            .finish()
    }
}

impl Notifier {
    /// `http`: the server's HTTP client settings (its timeout and size limit are replaced).
    pub fn new(
        config: NotificationsConfig,
        server_name: &str,
        http: HttpSettings,
    ) -> Arc<Notifier> {
        Arc::new(Notifier {
            config: RwLock::new(config),
            server_name: server_name.trim_end_matches('.').to_string(),
            http,
            vendor: OnceLock::new(),
        })
    }

    /// Applies changed settings; returns whether they changed.
    pub fn reconfigure(&self, config: &NotificationsConfig) -> bool {
        let mut c = self.config.write().unwrap_or_else(|e| e.into_inner());
        if *c == *config {
            return false;
        }
        *c = config.clone();
        true
    }

    pub fn config(&self) -> NotificationsConfig {
        self.config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Names MAC address vendors in DHCP notifications.
    pub fn set_vendor_lookup(&self, f: VendorLookup) {
        let _ = self.vendor.set(f);
    }

    /// The enabled channels among `names` (empty: every enabled channel).
    fn targets(&self, names: &[String]) -> Vec<ChannelConfig> {
        self.config()
            .channels
            .into_iter()
            .filter(|c| c.enabled)
            .filter(|c| names.is_empty() || names.iter().any(|n| n.eq_ignore_ascii_case(&c.name)))
            .collect()
    }

    /// Sends `n` to the enabled channels among `names` (empty: all), each in its own task;
    /// returns how many.
    pub fn dispatch(&self, names: &[String], n: Notification) -> usize {
        let targets = self.targets(names);
        if targets.is_empty() {
            return 0;
        }
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            tracing::debug!(event = %n.event, "notification not sent: no runtime");
            return 0;
        };
        let n = Arc::new(n);
        for ch in &targets {
            let (ch, n, http) = (ch.clone(), n.clone(), self.http.clone());
            rt.spawn(async move {
                match send(&ch, &n, &http).await {
                    Ok(_) => tracing::debug!(channel = %ch.name, event = %n.event, "notification sent"),
                    Err(e) => tracing::warn!(channel = %ch.name, event = %n.event, error = %e, "notification not sent"),
                }
            });
        }
        targets.len()
    }

    /// Whether a server event with this code would reach a channel now: it is enabled in
    /// `[notifications.events]` and an enabled channel receives it.
    pub fn event_deliverable(&self, code: &str) -> bool {
        self.config()
            .events
            .get(code)
            .filter(|e| e.enabled)
            .is_some_and(|e| !self.targets(&e.channels).is_empty())
    }

    /// A server message appeared: notifies if `[notifications.events]` enables its code.
    pub fn server_event(&self, code: &str, level: &str, text: &str) -> usize {
        self.server_event_fields(code, level, text, Vec::new())
    }

    /// [`Notifier::server_event`] with more fields after the usual three.
    pub fn server_event_fields(
        &self,
        code: &str,
        level: &str,
        text: &str,
        extra: Vec<(String, String)>,
    ) -> usize {
        let Some(e) = self
            .config()
            .events
            .get(code)
            .filter(|e| e.enabled)
            .cloned()
        else {
            return 0;
        };
        let label = EVENTS
            .iter()
            .find(|(c, _)| *c == code)
            .map_or(code, |e| e.1);
        let n = Notification {
            event: code.into(),
            title: format!("Netronym ({}): {label}", self.server_name),
            body: text.into(),
            fields: [
                ("Server".into(), self.server_name.clone()),
                ("Level".into(), level.into()),
                ("Code".into(), code.into()),
            ]
            .into_iter()
            .chain(extra)
            .collect(),
            time: jiff::Timestamp::now(),
        };
        self.dispatch(&e.channels, n)
    }

    /// The notification for a new lease, from the templates.
    pub fn lease_notification(&self, l: &LeaseInfo) -> Notification {
        let t = self.config().templates;
        let mac = netronym_dhcp::message::hex_dashed(&l.mac);
        let vendor = self
            .vendor
            .get()
            .and_then(|f| f(&l.mac))
            .unwrap_or("unknown vendor")
            .to_string();
        let host = l.host_name.clone().unwrap_or_else(|| "(no name)".into());
        let kind = if l.new_device {
            "New device"
        } else {
            "New DHCP lease"
        };
        let vars = [
            ("SCOPE_NAME", l.scope.clone()),
            ("HOST_NAME", host.clone()),
            ("IP_ADDRESS", l.address.to_string()),
            ("HARDWARE_ADDRESS", mac.clone()),
            ("VENDOR", vendor.clone()),
            ("LEASE_OBTAINED", local_time(l.obtained)),
            ("LEASE_EXPIRES", local_time(l.expires)),
            ("COMMENTS", l.comments.clone().unwrap_or_default()),
            ("KIND", kind.into()),
        ];
        let mut fields = vec![
            ("Scope".to_string(), l.scope.clone()),
            ("Host name".into(), host),
            ("IP address".into(), l.address.to_string()),
            ("MAC address".into(), mac),
            ("Vendor".into(), vendor),
            ("Lease obtained".into(), local_time(l.obtained)),
            ("Lease expires".into(), local_time(l.expires)),
        ];
        if let Some(c) = l.comments.as_ref().filter(|c| !c.is_empty()) {
            fields.push(("Comments".into(), c.clone()));
        }
        Notification {
            event: "dhcp_lease".into(),
            title: fill(t.dhcp_title.as_deref().unwrap_or(DEFAULT_DHCP_TITLE), &vars),
            body: fill(t.dhcp_body.as_deref().unwrap_or(DEFAULT_DHCP_BODY), &vars),
            fields,
            time: jiff::Timestamp::now(),
        }
    }

    /// Notifies about a new lease through `channels` (empty: all enabled ones).
    pub fn lease(&self, l: &LeaseInfo, channels: &[String]) -> usize {
        self.dispatch(channels, self.lease_notification(l))
    }

    /// Sends a test message through `ch` (enabled or not) and waits for the outcome.
    pub async fn test(&self, ch: &ChannelConfig) -> Result<String, String> {
        ch.validate()?;
        let n = Notification {
            event: "test".into(),
            title: "Netronym test notification".into(),
            body: format!(
                "This is a test of the notification channel {:?} from Netronym on {}.",
                ch.name, self.server_name
            ),
            fields: vec![("Server".into(), self.server_name.clone())],
            time: jiff::Timestamp::now(),
        };
        send(ch, &n, &self.http).await
    }
}

/// Which server messages appeared since the last check (edge-triggered): a message counts as
/// the same while its code and text stay, numbers in the text aside (free space, counts and days
/// change all the time), except `update_available`, where a newer version is news.
#[derive(Debug, Default)]
pub struct EventWatch {
    previous: Option<BTreeSet<String>>,
}

impl EventWatch {
    /// `previous`: the set recorded by the last check (from [`EventWatch::load`]); `None`: the
    /// first check only records.
    pub fn new(previous: Option<BTreeSet<String>>) -> EventWatch {
        EventWatch { previous }
    }

    fn key(code: &str, text: &str) -> String {
        let text: String = if code == "update_available" {
            text.into()
        } else {
            let mut out = String::with_capacity(text.len());
            for c in text.chars() {
                if c.is_ascii_digit() {
                    if !out.ends_with('#') {
                        out.push('#');
                    }
                } else {
                    out.push(c);
                }
            }
            out
        };
        format!("{code}\n{text}")
    }

    /// The indices of `current` (code, text) messages that were not there at the last check.
    pub fn check(&mut self, current: &[(String, String)]) -> Vec<usize> {
        let keys: Vec<String> = current.iter().map(|(c, t)| Self::key(c, t)).collect();
        let new = match &self.previous {
            Some(prev) => keys
                .iter()
                .enumerate()
                .filter(|(_, k)| !prev.contains(*k))
                .map(|(i, _)| i)
                .collect(),
            None => Vec::new(),
        };
        self.previous = Some(keys.into_iter().collect());
        new
    }

    /// The state saved in `path`, if any.
    pub fn load(path: &Path) -> EventWatch {
        let previous = std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice::<BTreeSet<String>>(&b).ok());
        EventWatch { previous }
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let Some(p) = &self.previous else {
            return Ok(());
        };
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec(p).unwrap_or_default())?;
        std::fs::rename(tmp, path)
    }
}

#[cfg(test)]
mod tests;
