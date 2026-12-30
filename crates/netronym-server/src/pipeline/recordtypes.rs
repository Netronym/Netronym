//! The built-in record types in the request pipeline. They are compiled in (see
//! `crate::recordtypes`), not loaded as plugins; each hook interface is a trait here, and a
//! feature class offers any of them through [`ClassHooks`].
//!
//! Derived from Technitium DNS Server `DnsServerCore.ApplicationCommon/*` (the application
//! interfaces) (GPL-3.0), translated to Rust and modified.
//!
//! Order: request controllers (before anything else), authoritative handlers
//! (after hosted zones), APP records in zones, blocking handlers (after the built-in filtering),
//! post-processors (every query response), query loggers (after the response is ready).
//! Hooks run in ascending preference. Queries a feature makes through [`FeatureHost`] do not pass
//! the hooks again (except APP records) and are not logged.

use std::collections::HashMap;
use std::sync::Weak;
use std::time::Duration;

pub use super::filter::HookFuture;
use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControllerAction {
    Allow,
    /// No answer at all.
    Drop,
    /// REFUSED.
    Refuse,
}

/// Decides whether a request is processed at all.
pub trait RequestController: Send + Sync {
    fn action<'a>(
        &'a self,
        ctx: &'a RequestContext,
        request: &'a Message,
    ) -> HookFuture<'a, ControllerAction>;
}

/// Answers queries as if it were a zone; asked
/// after hosted zones (and for special-use zones before the built-in answers).
pub trait AuthoritativeHandler: Send + Sync {
    fn handle<'a>(
        &'a self,
        ctx: &'a RequestContext,
        request: &'a Message,
        recursion_allowed: bool,
    ) -> HookFuture<'a, Option<Message>>;
}

/// Asked about a query the built-in filtering let through
/// (before it is resolved); `Some` answers it instead. `is_allowed` lets a name bypass blocking,
/// the built-in filtering's included.
pub trait RequestBlockingHandler: Send + Sync {
    fn is_allowed<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        _request: &'a Message,
    ) -> HookFuture<'a, bool> {
        Box::pin(async { false })
    }

    fn handle<'a>(
        &'a self,
        ctx: &'a RequestContext,
        request: &'a Message,
    ) -> HookFuture<'a, Option<Message>>;
}

/// Sees every query response before it is sent; `None` drops it.
pub trait PostProcessor: Send + Sync {
    fn post_process<'a>(
        &'a self,
        ctx: &'a RequestContext,
        request: &'a Message,
        response: Message,
    ) -> HookFuture<'a, Option<Message>>;
}

/// One answered request, for query loggers.
#[derive(Debug, Clone)]
pub struct QueryLogEntry {
    pub timestamp: jiff::Timestamp,
    pub ctx: RequestContext,
    pub request: Message,
    pub response: Message,
}

/// Told about every answered request (not awaited by the request).
pub trait QueryLogger: Send + Sync {
    fn log(&self, entry: Arc<QueryLogEntry>) -> HookFuture<'_, ()>;
}

/// What an APP record handler is given.
#[derive(Debug, Clone, Copy)]
pub struct AppRecord<'a> {
    /// The zone holding the record.
    pub zone: &'a Name,
    /// The record's owner name (may be a wildcard).
    pub name: &'a Name,
    pub ttl: u32,
    /// The record's app data (usually JSON).
    pub data: &'a str,
}

/// Answers queries for APP records in zones. `None`:
/// NODATA for the record's own name, else NXDOMAIN (both with the zone's SOA).
pub trait AppRecordHandler: Send + Sync {
    fn handle<'a>(
        &'a self,
        ctx: &'a RequestContext,
        request: &'a Message,
        recursion_allowed: bool,
        record: AppRecord<'a>,
    ) -> HookFuture<'a, Option<Message>>;

    /// A template of the record data, shown when creating an APP record.
    fn record_data_template(&self) -> Option<&str> {
        None
    }
}

/// The hooks one app class offers.
#[derive(Default, Clone)]
pub struct ClassHooks {
    pub controller: Option<Arc<dyn RequestController>>,
    pub authoritative: Option<Arc<dyn AuthoritativeHandler>>,
    pub blocking: Option<Arc<dyn RequestBlockingHandler>>,
    pub post: Option<Arc<dyn PostProcessor>>,
    pub logger: Option<Arc<dyn QueryLogger>>,
    pub record: Option<Arc<dyn AppRecordHandler>>,
}

/// Every hook of the running apps, sorted by preference.
#[derive(Default, Clone)]
pub struct FeatureHooks {
    pub controllers: Vec<Arc<dyn RequestController>>,
    pub authoritative: Vec<Arc<dyn AuthoritativeHandler>>,
    pub blocking: Vec<Arc<dyn RequestBlockingHandler>>,
    pub post: Vec<Arc<dyn PostProcessor>>,
    pub loggers: Vec<Arc<dyn QueryLogger>>,
    /// By lowercase app name, then lowercase class path.
    pub records: HashMap<String, HashMap<String, Arc<dyn AppRecordHandler>>>,
}

impl std::fmt::Debug for FeatureHooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FeatureHooks")
            .field("controllers", &self.controllers.len())
            .field("authoritative", &self.authoritative.len())
            .field("blocking", &self.blocking.len())
            .field("post", &self.post.len())
            .field("loggers", &self.loggers.len())
            .field("records", &self.records.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl FeatureHooks {
    /// Adds a class's hooks; `app` names its app (for APP records).
    pub fn add(&mut self, app: &str, class_path: &str, hooks: ClassHooks) {
        self.controllers.extend(hooks.controller);
        self.authoritative.extend(hooks.authoritative);
        self.blocking.extend(hooks.blocking);
        self.post.extend(hooks.post);
        self.loggers.extend(hooks.logger);
        if let Some(r) = hooks.record {
            self.records
                .entry(app.to_lowercase())
                .or_default()
                .insert(class_path.to_lowercase(), r);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.controllers.is_empty()
            && self.authoritative.is_empty()
            && self.blocking.is_empty()
            && self.post.is_empty()
            && self.loggers.is_empty()
            && self.records.is_empty()
    }
}

tokio::task_local! {
    /// Set while an app's own query runs: apps are not consulted again.
    static INTERNAL: ();
}

/// Inside an app's own query.
pub(super) fn internal() -> bool {
    INTERNAL.try_with(|_| ()).is_ok()
}

/// What a feature may use of the server.
#[derive(Debug, Clone)]
pub struct FeatureHost {
    pipeline: Weak<Pipeline>,
    /// The Technitium app name of the feature (what APP records call `appName`).
    pub feature: String,
    /// The folder of the feature's files: `<data_dir>/geoip`, `<data_dir>/dnsbl`, else the
    /// data folder.
    pub files_dir: std::path::PathBuf,
    pub server_domain: Name,
    /// Set once the server's notifications are running.
    notifier: Arc<std::sync::OnceLock<Arc<crate::notifications::Notifier>>>,
}

impl FeatureHost {
    pub fn new(
        pipeline: Weak<Pipeline>,
        feature: &str,
        files_dir: std::path::PathBuf,
        server_domain: Name,
        notifier: Arc<std::sync::OnceLock<Arc<crate::notifications::Notifier>>>,
    ) -> FeatureHost {
        FeatureHost {
            pipeline,
            feature: feature.to_string(),
            files_dir,
            server_domain,
            notifier,
        }
    }

    /// Sends a notification for the server message `code` (see `notifications::EVENTS`), if
    /// the notifications are up and enable it. URLs in `text` are redacted.
    pub fn notify(&self, code: &str, level: &str, text: &str) {
        if let Some(n) = self.notifier.get() {
            n.server_event(code, level, &crate::recordtypes::redact_urls(text));
        }
    }

    /// A question answered by this server with recursion allowed,
    /// without the apps (except APP records), statistics or logging.
    pub async fn direct_query(&self, question: Question, timeout: Duration) -> Option<Message> {
        let pipeline = self.pipeline.upgrade()?;
        INTERNAL
            .scope((), pipeline.direct_query(question, false, timeout))
            .await
    }

    /// A request answered as if `remote` asked
    /// it (so per-client policies apply), recursion allowed, without the apps.
    pub async fn direct_query_from(
        &self,
        request: &Message,
        remote: SocketAddr,
        timeout: Duration,
    ) -> Option<Message> {
        let pipeline = self.pipeline.upgrade()?;
        let ctx = RequestContext {
            remote,
            local: remote,
            protocol: Protocol::Tcp,
            client_id: None,
        };
        let fut = async {
            pipeline
                .process_request(&ctx, request, true, None)
                .await
                .and_then(|mut m| (!m.is_empty()).then(|| m.remove(0)))
        };
        tokio::time::timeout(timeout, INTERNAL.scope((), fut))
            .await
            .ok()
            .flatten()
    }

    pub fn is_locally_served_zone(&self, name: &Name) -> bool {
        self.pipeline
            .upgrade()
            .is_some_and(|p| p.live().locally_served_zones && p.special.covers(name))
    }

    pub fn udp_payload_size(&self) -> u16 {
        self.pipeline
            .upgrade()
            .map_or(1232, |p| p.settings.udp_payload_size)
    }

    /// Settings for HTTP requests apps make (the server's TLS roots, proxy, IPv6 mode and name
    /// resolution), with `timeout` and a 1 MiB body limit.
    pub fn http_settings(&self, timeout: Duration) -> Option<netronym_client::http::HttpSettings> {
        let p = self.pipeline.upgrade()?;
        let mut s = p.recursor().http_settings(1 << 20);
        s.timeout = timeout;
        s.user_agent = format!("Netronym/{} ({})", env!("CARGO_PKG_VERSION"), self.feature);
        Some(s)
    }

    /// Logs `message` (the credentials and query of any URL in it are replaced, as logs may be
    /// read by users who may not see the secrets).
    pub fn log(&self, message: &str) {
        tracing::info!(feature = %self.feature, "{}", crate::recordtypes::redact_urls(message));
    }

    pub fn log_error(&self, message: &str) {
        tracing::warn!(feature = %self.feature, "{}", crate::recordtypes::redact_urls(message));
    }
}

/// A response decides the question: an error,
/// answers, no authority, or an SOA/FWD (and for zones APP) first in the authority section.
fn decisive(r: &Message, app_record_counts: bool) -> bool {
    if r.rcode != Rcode::NOERROR || !r.answers.is_empty() || r.authority.is_empty() {
        return true;
    }
    match netronym_resolver::cache::first_authority(r).map(|f| f.rtype) {
        Some(Rtype::SOA | Rtype::FWD) => true,
        Some(Rtype::APP) => app_record_counts,
        _ => false,
    }
}

fn first_authority_len(r: &Message) -> usize {
    netronym_resolver::cache::first_authority(r).map_or(0, |f| f.name.wire_len())
}

impl Pipeline {
    /// Replaces the app hooks (the app manager calls this when apps change).
    pub fn set_feature_hooks(&self, hooks: FeatureHooks) {
        *self
            .feature_hooks
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Arc::new(hooks);
    }

    pub(super) fn app_hooks(&self) -> Arc<FeatureHooks> {
        self.feature_hooks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn edit_hooks(&self, f: impl FnOnce(&mut FeatureHooks)) {
        let mut g = self
            .feature_hooks
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let mut h = (**g).clone();
        f(&mut h);
        *g = Arc::new(h);
    }

    /// Adds an app request blocking handler.
    pub fn add_blocking_handler(&self, handler: Arc<dyn RequestBlockingHandler>) {
        self.edit_hooks(|h| h.blocking.push(handler));
    }

    /// Adds a response post-processor.
    pub fn add_post_processor(&self, processor: Arc<dyn PostProcessor>) {
        self.edit_hooks(|h| h.post.push(processor));
    }

    /// The request controller loop: the first that does not allow decides.
    pub(super) async fn app_request_action(
        &self,
        ctx: &RequestContext,
        request: &Message,
    ) -> ControllerAction {
        if internal() {
            return ControllerAction::Allow;
        }
        for c in &self.app_hooks().controllers {
            match c.action(ctx, request).await {
                ControllerAction::Allow => {}
                a => return a,
            }
        }
        ControllerAction::Allow
    }

    /// The post-processor app loop; `None` drops the request.
    pub(super) async fn post_process_hooks(
        &self,
        ctx: &RequestContext,
        request: &Message,
        mut response: Message,
    ) -> Option<Message> {
        if internal() {
            return Some(response);
        }
        for h in &self.app_hooks().post {
            response = h.post_process(ctx, request, response).await?;
        }
        Some(response)
    }

    /// The first decisive app answer, else the most
    /// specific referral.
    pub(super) async fn app_authoritative(
        &self,
        ctx: &RequestContext,
        request: &Message,
        ra: bool,
    ) -> Option<Message> {
        if internal() {
            return None;
        }
        let mut last: Option<Message> = None;
        for h in &self.app_hooks().authoritative {
            let Some(r) = h.handle(ctx, request, ra).await else {
                continue;
            };
            if decisive(&r, false) {
                return Some(r);
            }
            if last
                .as_ref()
                .is_none_or(|l| first_authority_len(&r) > first_authority_len(l))
            {
                last = Some(r);
            }
        }
        last
    }

    /// Hosted zones, then the apps, the more specific
    /// referral winning.
    pub(super) async fn authoritative_with_features(
        &self,
        ctx: &RequestContext,
        request: &Message,
        ra: bool,
    ) -> Option<Message> {
        let auth = self.authoritative_query_checked(ctx, request, ra).await;
        if auth.as_ref().is_some_and(|a| decisive(a, true)) {
            return auth;
        }
        let app = self.app_authoritative(ctx, request, ra).await;
        if app.as_ref().is_some_and(|a| decisive(a, false)) {
            return app;
        }
        match (auth, app) {
            (Some(a), Some(p)) if !a.authority.is_empty() => {
                if !p.authority.is_empty() && first_authority_len(&p) > first_authority_len(&a) {
                    Some(p)
                } else {
                    Some(a)
                }
            }
            (Some(a), None) if !a.authority.is_empty() => Some(a),
            (_, p) => p,
        }
    }

    /// The blocking handlers let the query bypass blocking.
    pub(super) async fn app_allows(&self, ctx: &RequestContext, request: &Message) -> bool {
        if internal() {
            return false;
        }
        for h in &self.app_hooks().blocking {
            if h.is_allowed(ctx, request).await {
                return true;
            }
        }
        false
    }

    /// The blocking handlers' answer, if one blocks the query.
    pub(super) async fn app_blocking(
        &self,
        ctx: &RequestContext,
        request: &Message,
    ) -> Option<Message> {
        if internal() {
            return None;
        }
        for h in &self.app_hooks().blocking {
            if let Some(r) = h.handle(ctx, request).await {
                return Some(r);
            }
        }
        None
    }

    /// Hands the response to the query loggers (in the background).
    pub(super) fn log_query(&self, ctx: &RequestContext, request: &Message, response: &Message) {
        if internal() {
            return;
        }
        self.record_query(ctx, request, Some(response));
        let loggers = self.app_hooks().loggers.clone();
        if loggers.is_empty() {
            return;
        }
        let entry = Arc::new(QueryLogEntry {
            timestamp: jiff::Timestamp::now(),
            ctx: *ctx,
            request: request.clone(),
            response: response.clone(),
        });
        tokio::spawn(async move {
            for l in loggers {
                l.log(entry.clone()).await;
            }
        });
    }

    /// The APP record (first in the authority section of
    /// `response`) is handed to its app; a missing app answers SERVFAIL with the zone's SOA.
    /// Boxed: CNAME chasing reaches here, and resolution reaches CNAME chasing.
    pub(super) fn process_app<'a>(
        &'a self,
        ctx: &'a RequestContext,
        request: &'a Message,
        response: &'a Message,
        ra: bool,
    ) -> HookFuture<'a, Option<Message>> {
        Box::pin(self.process_app_inner(ctx, request, response, ra))
    }

    async fn process_app_inner(
        &self,
        ctx: &RequestContext,
        request: &Message,
        response: &Message,
        ra: bool,
    ) -> Option<Message> {
        let qname = request.question()?.name.clone();
        let record = response.authority.first();
        let handler = record.and_then(|r| match &r.rdata {
            Rdata::App(a) => self
                .app_hooks()
                .records
                .get(&a.app_name.to_lowercase())
                .and_then(|m| m.get(&a.class_path.to_lowercase()))
                .cloned()
                .map(|h| (r.clone(), a.clone(), h)),
            _ => None,
        });
        let zone_info = |name: &Name| {
            let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
            zones.find_apex_zone(name).map(|a| {
                (
                    a.name().clone(),
                    a.kind,
                    a.data.get_records(Rtype::SOA).to_vec(),
                )
            })
        };
        if let Some((rr, app, handler)) = handler
            && let Some((zone, kind, soa)) = zone_info(&rr.name)
        {
            let rec = AppRecord {
                zone: &zone,
                name: &rr.name,
                ttl: rr.ttl,
                data: &app.data,
            };
            if let Some(r) = handler.handle(ctx, request, ra, rec).await {
                return Some(r);
            }
            use netronym_zone::options::ZoneKind;
            if matches!(kind, ZoneKind::Forwarder | ZoneKind::SecondaryForwarder) {
                let fwds = {
                    let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
                    let at = |n: &Name| {
                        zones
                            .get_rrset(&zone, n, Rtype::FWD)
                            .map(|s| s.records().to_vec())
                            .unwrap_or_default()
                    };
                    let mut f = if rr.name != zone {
                        at(&rr.name)
                    } else {
                        Vec::new()
                    };
                    if f.is_empty() {
                        f = at(&zone);
                    }
                    f
                };
                if !fwds.is_empty() {
                    return self
                        .process_recursive_query(ctx, request, Route::Conditional(Arc::new(fwds)))
                        .await;
                }
                let mut r = self.error(request, Opcode::QUERY, Rcode::NOERROR, ra, None);
                r.edns = None;
                return Some(r);
            }
            let nodata = qname.wire_len() == rr.name.wire_len() || rr.name.is_wildcard();
            let mut r = self.error(
                request,
                Opcode::QUERY,
                if nodata {
                    Rcode::NOERROR
                } else {
                    Rcode::NXDOMAIN
                },
                ra,
                None,
            );
            r.edns = None;
            r.authority = soa;
            return Some(r);
        }
        if let Some(Rdata::App(a)) = record.map(|r| &r.rdata) {
            tracing::warn!(name = %qname, app = %a.app_name, class = %a.class_path, "APP record names an app that is not in this build or is not running");
        }
        let mut r = self.error(request, Opcode::QUERY, Rcode::SERVFAIL, ra, None);
        r.edns = None;
        if let Some((_, _, soa)) = zone_info(&qname) {
            r.authority = soa;
        }
        Some(r)
    }
}
