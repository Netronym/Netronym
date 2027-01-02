//! `netronymd` binary: loads the TOML config, the zone store and zone files, then serves DNS and
//! the web UI/API. `netronymd zone ...` manages the zone store offline.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, RwLock};

use netronym_server::zones::ZoneManager;
use netronym_server::{
    Config, ListenerSettings, Pipeline, PipelineSettings, filtercmd, tsigcmd, zonecmd,
};
use netronym_zone::store::ZoneStore;

const USAGE: &str =
    "usage: netronymd [--config FILE] [--check]    (SIGHUP reloads the configuration)
       netronymd [--config FILE] zone list|import|export|delete ...
       netronymd [--config FILE] filter lists|refresh|check|services ...
       netronymd tsig generate NAME [ALGORITHM]
       netronymd [--config FILE] healthcheck
       netronymd [--config FILE] diagnose [-o FILE] [--no-logs]
       netronymd [--config FILE] support-package [-o FILE] [--no-logs] [--keep-addresses] [--offline]

  -c, --config FILE   configuration file (default: /etc/netronym/netronym.toml)
      --check         validate the configuration, zone store and zone files, then exit
  -V, --version       show the version
  -h, --help          show this help";

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Gives mimalloc's free pages back to the operating system (after a filter rebuild, which
/// frees hundreds of MiB at once).
#[allow(unsafe_code)]
fn return_freed_memory() {
    // SAFETY: mi_collect only walks mimalloc's own heaps; it takes no pointers.
    unsafe { libmimalloc_sys::mi_collect(true) }
}

mod diagnose;

/// The import and the support report, for the web UI.
struct Tools;

impl netronym_api::tools::ServerTools for Tools {
    fn import(
        &self,
        source: &str,
        data: &[u8],
        config_path: &std::path::Path,
        data_dir: &std::path::Path,
    ) -> Result<netronym_api::tools::ImportReport, String> {
        use netronym_import::report::Level;
        let kind = netronym_import::upload::Kind::parse(source)
            .ok_or_else(|| format!("unknown source {source:?}: technitium, adguard or pihole"))?;
        let report = netronym_import::upload::import(kind, data, config_path, data_dir)?;
        Ok(netronym_api::tools::ImportReport {
            mapped: report.count(Level::Mapped),
            approximated: report.count(Level::Approximated),
            skipped: report.count(Level::Skipped),
            notes: report
                .entries
                .into_iter()
                .map(|e| netronym_api::tools::ImportNote {
                    level: e.level.to_string(),
                    area: e.area,
                    message: e.message,
                })
                .collect(),
        })
    }

    fn diagnose(&self, config_path: &std::path::Path, logs: bool) -> String {
        diagnose::report_for_api(config_path, logs)
    }
}
mod health;
mod logging;
mod querylogcmd;
mod remote;
mod remotecmd;
mod seed;
mod supportcmd;
mod usercmd;

/// Records an import in the change history (what it wrote is noticed again at the next start
/// as a difference in the files).
fn record_import(config_path: &std::path::Path, cmd: &str, args: &[String]) {
    use netronym_server::audit::{Actor, ActorKind, AuditLog, Change, Via, os_user};
    let Ok(config) = Config::from_file(config_path) else {
        return;
    };
    let Ok(audit) = AuditLog::open(&config.data_dir, &config.audit) else {
        return;
    };
    let source = cmd.trim_start_matches("import-");
    let target = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .cloned()
        .unwrap_or_default();
    audit.record(
        Actor::new(ActorKind::Cli, os_user(), Via::Cli),
        &format!("import.{source}"),
        &target,
        vec![Change::Note {
            text: format!("netronymd {cmd} {}", args.join(" ")),
        }],
        Default::default(),
    );
}

fn main() -> ExitCode {
    netronym_server::system::started();
    netronym_server::filterlists::set_return_freed_memory(return_freed_memory);
    let logging = logging::init();

    let mut config_path = PathBuf::from("/etc/netronym/netronym.toml");
    let mut check = false;
    let mut zone_args: Option<Vec<String>> = None;
    let mut filter_args: Option<Vec<String>> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-c" | "--config" => match args.next() {
                Some(p) => config_path = PathBuf::from(p),
                None => return usage_error("--config needs a file"),
            },
            "--check" => check = true,
            "zone" => {
                zone_args = Some(args.by_ref().collect());
            }
            "filter" => {
                let rest: Vec<String> = args.by_ref().collect();
                if rest.first().is_some_and(|c| remotecmd::is_remote_filter(c)) {
                    return finish(
                        Config::from_file(&config_path)
                            .map_err(|e| e.to_string())
                            .and_then(|config| {
                                remotecmd::filter(
                                    &remote::Server::from_config(&config)?,
                                    &rest,
                                    &mut std::io::stdout(),
                                )
                            }),
                    );
                }
                filter_args = Some(rest);
            }
            cmd @ ("import-technitium" | "import-adguard" | "import-pihole") => {
                let rest: Vec<String> = args.by_ref().collect();
                let run = match cmd {
                    "import-adguard" => netronym_import::adguard::run,
                    "import-pihole" => netronym_import::pihole::run,
                    _ => netronym_import::technitium::run,
                };
                return match run(&rest, &config_path, &mut std::io::stdout()) {
                    Ok(()) => {
                        record_import(&config_path, cmd, &rest);
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("netronymd: {e}");
                        ExitCode::FAILURE
                    }
                };
            }
            "healthcheck" => {
                return match health::run(&config_path) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => {
                        eprintln!("netronymd: unhealthy: {e}");
                        ExitCode::FAILURE
                    }
                };
            }
            cmd @ ("querylog" | "cache" | "user") => {
                let rest: Vec<String> = args.by_ref().collect();
                return finish(
                    Config::from_file(&config_path)
                        .map_err(|e| e.to_string())
                        .and_then(|config| {
                            let out = &mut std::io::stdout();
                            match (cmd, rest.first().map(String::as_str)) {
                                ("querylog", Some("clear")) => remotecmd::clear_query_log(
                                    &remote::Server::from_config(&config)?,
                                    out,
                                ),
                                ("querylog", _) => querylogcmd::run(&rest, &config.data_dir, out),
                                ("cache", _) => remotecmd::cache(
                                    &remote::Server::from_config(&config)?,
                                    &rest,
                                    out,
                                ),
                                _ => usercmd::run(&rest, &config.data_dir, out),
                            }
                        }),
                );
            }
            "diagnose" => {
                let rest: Vec<String> = args.by_ref().collect();
                return finish(diagnose::run(&config_path, &rest, &mut std::io::stdout()));
            }
            "support-package" => {
                let rest: Vec<String> = args.by_ref().collect();
                return finish(supportcmd::run(&config_path, &rest, &mut std::io::stdout()));
            }
            "tsig" => {
                let rest: Vec<String> = args.by_ref().collect();
                return match tsigcmd::run(&rest, &mut std::io::stdout()) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => {
                        eprintln!("netronymd: {e}");
                        ExitCode::FAILURE
                    }
                };
            }
            "-V" | "--version" => {
                println!("netronymd {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "-h" | "--help" => {
                println!(
                    "{USAGE}\n\n{}\n\n{}\n\n{}\n\n{}\n\n{}\n\n{}\n\n{}\n\n{}\n\n{}\n\n{}\n\n{}\n\n{}\n\n{}",
                    zonecmd::USAGE,
                    filtercmd::USAGE,
                    remotecmd::FILTER_USAGE,
                    remotecmd::CACHE_USAGE,
                    usercmd::USAGE,
                    querylogcmd::USAGE,
                    tsigcmd::USAGE,
                    netronym_import::technitium::USAGE,
                    netronym_import::adguard::USAGE,
                    netronym_import::pihole::USAGE,
                    health::USAGE,
                    diagnose::USAGE,
                    supportcmd::USAGE
                );
                return ExitCode::SUCCESS;
            }
            other => return usage_error(&format!("unknown argument {other}")),
        }
    }

    let getenv = |k: &str| std::env::var(k).ok();
    // First start: the configuration from NETRONYM_* variables.
    if !check
        && zone_args.is_none()
        && filter_args.is_none()
        && let Err(e) = seed::config_file(&config_path, &getenv)
    {
        return fail(&e);
    }
    let mut config = match Config::from_file(&config_path) {
        Ok(c) => c,
        Err(e) => return fail(&e),
    };
    // A restore staged through the web API is applied before anything is opened.
    let mut restored = false;
    if !check && zone_args.is_none() && filter_args.is_none() {
        match netronym_api::backup::apply_pending(&config_path, &config.data_dir) {
            Ok(true) => {
                restored = true;
                tracing::warn!("restored a backup (the replaced files end in .before-restore)");
                config = match Config::from_file(&config_path) {
                    Ok(c) => c,
                    Err(e) => return fail(&e),
                };
            }
            Ok(false) => {}
            Err(e) => return fail(&format!("restoring the staged backup failed: {e}")),
        }
    }
    let _log_guard = if check || zone_args.is_some() || filter_args.is_some() {
        None
    } else {
        match logging.apply(&config.log) {
            Ok(g) => g,
            Err(e) => return fail(&e),
        }
    };
    if let Some(filter_args) = filter_args {
        return match filtercmd::run(&config, &filter_args, &mut std::io::stdout()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("netronymd: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if let Some(zone_args) = zone_args {
        return match zonecmd::run(&config, &zone_args, &mut std::io::stdout()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("netronymd: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if !check && let Err(e) = seed::admin(&config.data_dir, &getenv) {
        return fail(&e);
    }
    // The change history; without it the server runs, unrecorded.
    let audit = if check {
        None
    } else {
        match netronym_server::audit::AuditLog::open(&config.data_dir, &config.audit) {
            Ok(a) => {
                if restored {
                    a.mark_restored();
                    a.record(
                        netronym_server::audit::Actor::system(),
                        "backup.applied",
                        "",
                        Vec::new(),
                        Default::default(),
                    );
                }
                Some(a)
            }
            Err(e) => {
                tracing::warn!(error = %e, "running without a change history");
                None
            }
        }
    };
    // --check reads the store without creating it.
    let store = if check && !config.zones_dir().exists() {
        None
    } else {
        match ZoneStore::open(config.zones_dir()) {
            Ok(s) => Some(s),
            Err(e) => return fail(&e),
        }
    };
    // The running server owns the store: zone commands refuse to write while it runs.
    let _store_lock = match (&store, check) {
        (Some(s), false) => match s.lock() {
            Ok(l) => Some(l),
            Err(e) => return fail(&e),
        },
        _ => None,
    };
    // Only the instance that owns the zone store writes probe.token and starts the watchdog (a
    // second one fails above and leaves the running one's alone). Both start before the zones
    // and filter lists load.
    let watchdog = (!check).then(|| {
        if let Err(e) = netronym_server::probes::write_token_file(&config.data_dir) {
            tracing::warn!(error = %e, "the probe name could not be written to probe.token");
        }
        netronym_server::watchdog::spawn(&config.watchdog, &config.data_dir)
    });
    let (zones, file_zones) = match config.load_all_zones(store.as_ref()) {
        Ok(z) => z,
        Err(e) => return fail(&e),
    };
    let mut settings = match PipelineSettings::from_config(&config) {
        Ok(s) => s,
        Err(e) => return fail(&e),
    };
    match config.root_trust_anchors() {
        Ok(Some(anchors)) => {
            netronym_resolver::anchors::set_root_trust_anchors(anchors);
        }
        Ok(None) => {}
        Err(e) => return fail(&e),
    }
    // Before the first filter build, so it knows the downloaded services.
    let catalog = netronym_server::catalog::CatalogService::new(&config.data_dir, &config.catalog);
    catalog.install_services();
    let filters = match netronym_server::filterlists::FilterService::new(
        &config.data_dir,
        config.filtering.clone(),
        config.server_domain(),
    ) {
        Ok(f) => Arc::new(f),
        Err(e) => return fail(&format!("filtering: {e}")),
    };
    filters.set_catalog(catalog.clone());
    if check {
        println!("configuration OK");
        return ExitCode::SUCCESS;
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return fail(&e),
    };
    if let Some(w) = &watchdog {
        w.attach(runtime.handle().clone());
    }
    #[cfg(debug_assertions)]
    netronym_server::watchdog::test_wedge(runtime.handle());
    let restart = Arc::new(tokio::sync::Notify::new());
    let restart_requested = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let code = runtime.block_on(async {
        // RFC 8806: a private, verified copy of the root zone on loopback for the resolver.
        let local_root = if config.recursion.local_root
            && config.recursion.mode != netronym_server::recursion::RecursionMode::Deny
        {
            let service = match netronym_server::localroot::LocalRootService::start(
                (std::net::Ipv4Addr::LOCALHOST, 0).into(),
                &config.recursion.local_root_sources,
                settings.refresh.clone(),
                &config.server_domain(),
            )
            .await
            {
                Ok(s) => s,
                Err(e) => return fail(&e),
            };
            match service.local_root() {
                Ok(l) => settings.recursion.resolver.local_root = Some(l),
                Err(e) => return fail(&e),
            }
            tracing::info!(address = %service.address(), "local root (RFC 8806): transferring the root zone");
            Some(service)
        } else {
            None
        };
        let zones = Arc::new(RwLock::new(zones));
        let manager = Arc::new(ZoneManager::new(zones.clone(), store, file_zones));
        let _saver = manager.spawn_saver();
        let _expiry = manager.spawn_record_expiry();
        let _dnssec = manager.spawn_dnssec_timer(std::time::Duration::from_secs(
            config.authoritative.dnssec_timer_interval,
        ));
        let pipeline = Arc::new(Pipeline::with_zones(zones, settings));
        pipeline.spawn_maintenance();
        let cache_file = config.data_dir.join("cache.bin");
        if config.cache.save && cache_file.exists() {
            let cache = pipeline.recursor().cache().clone();
            let file = cache_file.clone();
            tokio::task::spawn_blocking(move || match cache.load_from(&file) {
                Ok(n) => tracing::info!(entries = n, "cache loaded"),
                Err(e) => tracing::warn!(error = %e, file = %file.display(), "cache file not loaded"),
            });
        }
        pipeline.set_filters(filters.clone());
        let stats = match netronym_stats::Stats::open(&config.data_dir, config.stats_settings()) {
            Ok(s) => s,
            Err(e) => return fail(&format!("query log: {e}")),
        };
        pipeline.set_stats(stats.clone());
        let anomalies = netronym_server::anomalies::AnomalyService::open(
            &config.data_dir,
            &config.anomalies,
            &config.stats_settings().query_log,
        );
        pipeline.set_anomalies(anomalies.clone());
        anomalies.set_pipeline(Arc::downgrade(&pipeline));
        let host = config.host_label();
        pipeline.set_log_export(&config.log_export, &config.otlp, &host);
        pipeline.set_dnstap(&config.dnstap, &host);
        let _runtime_clients = pipeline.clients().spawn(Arc::downgrade(&pipeline));
        let _identify = pipeline.identifier().spawn(Arc::downgrade(&pipeline));
        // Read before the folder is renamed: only to tell what has to be entered again.
        let old_apps = netronym_server::recordtypes::read_old_app_settings(&config.data_dir.join("apps"));
        match netronym_server::recordtypes::set_old_apps_aside(
            &config.data_dir,
            jiff::Zoned::now().date(),
        ) {
            Ok(Some(to)) => tracing::warn!(
                "{}",
                netronym_server::recordtypes::old_apps_warning(&config.data_dir, &to, &old_apps)
            ),
            Ok(None) => {}
            Err(e) => tracing::warn!(error = %e, "the old apps folder could not be set aside"),
        }
        // The record types start before the listeners, so the first queries already see them.
        let record_types = Arc::new(netronym_server::recordtypes::RecordTypes::new(
            &config.data_dir,
            netronym_recordtypes::FEATURES,
            &pipeline,
            config.server_domain(),
            netronym_server::recordtypes::FeatureSettings::from_config(&config),
        ));
        record_types.load_all().await;
        let _filter_lists = filters.spawn_updater(
            pipeline.recursor().http_settings(filters.store().max_size()),
        );
        let _pause_expiry = filters.spawn_pause_expiry();
        let _anchors = (config.root_trust_anchor_updates
            && config.dnssec_validation
            && config.recursion.mode != netronym_server::recursion::RecursionMode::Deny)
            .then(|| netronym_server::trustanchors::spawn_updater(pipeline.clone(), &config.data_dir));
        manager.set_notifier(pipeline.notifier().clone());
        manager.set_resolver(pipeline.clone());
        let weak = Arc::downgrade(&pipeline);
        pipeline
            .refresher()
            .set_parent_ds_lookup(Box::new(move |zone| {
                let weak = weak.clone();
                Box::pin(async move {
                    match weak.upgrade() {
                        Some(p) => p.parent_ds(&zone).await,
                        None => netronym_zone::auth::ParentDs::Unknown,
                    }
                })
            }));
        let saver = manager.clone();
        pipeline
            .refresher()
            .set_change_hook(Box::new(move |zone| saver.mark_dirty(zone)));
        let mut listener_settings = ListenerSettings::from(&config);
        let certificates = match &config.tls {
            Some(tls) => {
                let server_name = config.server_domain().to_string();
                match netronym_server::tls::Certificates::load(tls, &server_name) {
                    Ok(c) => Some(c),
                    Err(e) => return fail(&format!("TLS certificate: {e}")),
                }
            }
            None => None,
        };
        listener_settings.certificates = certificates.clone();
        let _certificate_watcher = certificates.as_ref().map(|c| c.spawn_watcher());
        let reloader = Arc::new(netronym_server::reload::Reloader::new(
            &config_path,
            config.clone(),
            pipeline.clone(),
            filters.clone(),
            certificates,
        ));
        reloader.set_record_types(record_types.clone());
        reloader.set_catalog(catalog.clone());
        let _catalog = catalog.spawn(
            {
                let reloader = reloader.clone();
                move || reloader.config().catalog
            },
            {
                let pipeline = pipeline.clone();
                move || {
                    pipeline
                        .recursor()
                        .http_settings(netronym_server::catalog::MAX_SOURCE_BYTES)
                }
            },
            filters.clone(),
        );
        if let Some(a) = &audit {
            // Compares netronym.toml with what the history last saw.
            reloader.set_audit(a.clone());
            manager.set_audit(a.clone());
            pipeline.set_audit(a.clone());
        }
        {
            let rt = tokio::runtime::Handle::current();
            let notifier = reloader.notifier().clone();
            {
                let notifier = notifier.clone();
                anomalies.set_notify_ready(Box::new(move || {
                    notifier.event_deliverable("device_anomaly")
                }));
            }
            anomalies.set_notify(Box::new(move |n| {
                let _g = rt.enter();
                notifier.server_event_fields(
                    "device_anomaly",
                    "warning",
                    &netronym_server::anomalies::note_text(n),
                    netronym_server::anomalies::note_fields(n),
                );
            }));
        }
        let dhcp = if config.dhcp.enabled {
            let service = match netronym_server::dhcp::DhcpService::new(
                &config.dhcp,
                &config.data_dir,
                manager.clone(),
                config.primary_zone_defaults(),
            ) {
                Ok(s) => s,
                Err(e) => return fail(&format!("DHCP: {e}")),
            };
            reloader.set_dhcp(service.clone());
            pipeline.clients().set_dhcp(service.clone());
            match service.start(netronym_server::dhcp::Ports::default()).await {
                Ok(r) => Some(r),
                Err(e) => return fail(&format!("DHCP server: {e} (port 67 needs root or CAP_NET_BIND_SERVICE)")),
            }
        } else {
            None
        };
        #[cfg(unix)]
        let _update_check = {
            let reloader = reloader.clone();
            let pipeline = pipeline.clone();
            netronym_server::updatecheck::spawn(
                move || reloader.config().update_check,
                move || netronym_server::updatecheck::http_settings(pipeline.recursor().http_settings(0)),
            )
        };
        let _reload = match reloader.clone().spawn_on_sighup() {
            Ok(h) => Some(h),
            Err(e) => {
                tracing::warn!(error = %e, "configuration reload on SIGHUP unavailable");
                None
            }
        };
        match reloader.assign_missing_ids() {
            Ok(0) => {}
            Ok(n) => tracing::info!(n, "gave clients and groups their ids"),
            Err(e) => tracing::warn!(error = %e, "ids not assigned"),
        }
        let probes = netronym_server::probes::ProbeService::new();
        let api_server = netronym_api::Server {
            pipeline: pipeline.clone(),
            filters: filters.clone(),
            reloader: reloader.clone(),
            zones: manager.clone(),
            zone_defaults: config.primary_zone_defaults(),
            default_record_ttl: config.authoritative.default_record_ttl,
            data_dir: config.data_dir.clone(),
            record_types: record_types.clone(),
            log_dir: config.log.dir.clone(),
            dhcp: dhcp.as_ref().map(|d| d.service()),
            probes: probes.clone(),
            catalog: catalog.clone(),
        };
        reloader.notifier().set_vendor_lookup(netronym_api::oui::vendor);
        pipeline.identifier().set_vendor_lookup(netronym_api::oui::vendor);
        // Server messages that appear send notifications (when [notifications.events] asks).
        let _message_notifications = netronym_api::notifywatch::spawn(api_server.clone());
        // ... and, while anyone listens to /events, become `message` events.
        let _message_events = netronym_api::streams::messages::spawn(api_server.clone());
        // OpenTelemetry metrics (when [otlp] has an endpoint): the same text as /metrics.
        let _otlp = netronym_server::otlp::spawn(
            {
                let reloader = reloader.clone();
                move || {
                    let c = reloader.config();
                    (c.otlp.clone(), c.host_label())
                }
            },
            {
                let server = api_server.clone();
                move || netronym_api::routes::system::metrics_text(&server)
            },
            pipeline.recursor().http_settings(64 * 1024),
        );
        let running = match netronym_server::start(
            pipeline.clone(),
            &config.listen,
            listener_settings,
        )
        .await
        {
            Ok(r) => r,
            Err(e) => return fail(&e),
        };
        probes.set_listeners(&running);
        let _probes = probes.spawn({
            let reloader = reloader.clone();
            move || reloader.config().probes
        });
        if let (Some(w), Some(a)) = (&watchdog, running.udp.first()) {
            w.set_udp(*a);
        }
        let web = if config.http.listen.is_empty() && config.http.https_listen.is_empty() {
            None
        } else {
            let (listeners, _web_cert_watcher) = match web_listeners(&config) {
                Ok(l) => l,
                Err(e) => return fail(&format!("web service: {e}")),
            };
            let metrics_networks = match config.http.metrics_networks() {
                Ok(n) => n,
                Err(e) => return fail(&e),
            };
            let policy = netronym_api::WebPolicy {
                base_path: config.http.base_path.clone(),
                acl: match config.http.acl() {
                    Ok(a) => a,
                    Err(e) => return fail(&e),
                },
                read_only: config.http.read_only,
                frame_ancestors: config.http.frame_ancestors.clone(),
                headers: config
                    .http
                    .headers
                    .iter()
                    .filter_map(|(k, v)| {
                        Some((
                            k.parse::<netronym_api::HeaderName>().ok()?,
                            netronym_api::HeaderValue::from_str(v).ok()?,
                        ))
                    })
                    .collect(),
            };
            let proxies = match config.http.trusted_proxies() {
                Ok(p) => p,
                Err(e) => return fail(&e),
            };
            let state = match netronym_api::ApiState::open(&config.data_dir) {
                Ok(s) => Arc::new(s.with_restart(restart.clone()).with_tools(Arc::new(Tools)).with_server(api_server.clone()).with_trusted_proxies(proxies, &config.http.real_ip_header).with_metrics_networks(metrics_networks).with_web_policy(
                    policy,
                    config.http.login_attempts,
                    std::time::Duration::from_secs(config.http.login_block_secs),
                ).with_external_auth(
                    config.http.oidc.clone(),
                    config.http.ldap.clone(),
                    pipeline.recursor().http_settings(1024 * 1024),
                )),
                Err(e) => return fail(&e),
            };
            let saver = state.auth.spawn_saver();
            // Secondaries keep in step with the cluster's primary.
            let _cluster_sync = netronym_api::clustersync::spawn(state.clone());
            state.cluster.wake();
            match netronym_api::serve(state.clone(), &listeners).await {
                Ok(r) => {
                    let mdns = netronym_api::listen::advertise(
                        &state,
                        &config.http,
                        &config.data_dir,
                        &config.server_domain().to_string(),
                    );
                    Some((r, state, saver, _web_cert_watcher, mdns))
                }
                Err(e) => return fail(&format!("web service: {e}")),
            }
        };
        let block_page = match netronym_api::blockpage::start(
            &config.block_page,
            &config.data_dir,
            &config.server_domain().to_string(),
            pipeline.clone(),
        )
        .await
        {
            Ok(b) => b,
            Err(e) => return fail(&e),
        };
        // Zones loaded at startup notify their secondaries.
        pipeline.notifier().trigger_all();
        pipeline.refresher().trigger_all();
        netronym_server::sdnotify::notify("READY=1");
        tokio::select! {
            _ = wait_for_signal() => tracing::info!("shutting down"),
            _ = restart.notified() => {
                restart_requested.store(true, std::sync::atomic::Ordering::Relaxed);
                tracing::warn!("restarting");
            }
        }
        // A shutdown that takes a while is never a stall.
        if let Some(w) = &watchdog {
            w.stop();
        }
        netronym_server::sdnotify::notify(&netronym_server::sdnotify::shutdown_notice(
            restart_requested.load(std::sync::atomic::Ordering::Relaxed),
        ));
        running.shutdown().await;
        if let Some(b) = block_page {
            b.shutdown().await;
        }
        if let Some(d) = dhcp {
            d.shutdown();
        }
        if let Some((web, state, saver, cert_watcher, mdns)) = web {
            if let Some(m) = mdns {
                m.shutdown().await;
            }
            state.close_streams();
            web.shutdown().await;
            saver.abort();
            if let Some(w) = cert_watcher {
                w.abort();
            }
            if let Err(e) = state.auth.flush() {
                tracing::warn!(error = %e, "authentication data not saved");
            }
        }
        if let Some(l) = local_root {
            l.shutdown().await;
        }
        manager.flush();
        stats.shutdown();
        anomalies.shutdown();
        if config.cache.save {
            match pipeline.recursor().cache().save_to(&cache_file) {
                Ok(n) => tracing::info!(entries = n, "cache saved"),
                Err(e) => tracing::warn!(error = %e, file = %cache_file.display(), "cache not saved"),
            }
        } else {
            let _ = std::fs::remove_file(&cache_file);
        }
        ExitCode::SUCCESS
    });
    drop(runtime);
    if !restart_requested.load(std::sync::atomic::Ordering::Relaxed) {
        return code;
    }
    drop(_store_lock);
    restart_process()
}

/// Starts this program again in place of this process, with the same arguments.
#[cfg(unix)]
fn restart_process() -> ExitCode {
    use std::os::unix::process::CommandExt;
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => return fail(&format!("cannot restart: {e}")),
    };
    let e = std::process::Command::new(exe)
        .args(std::env::args_os().skip(1))
        .exec();
    fail(&format!("cannot restart: {e}"))
}

#[cfg(not(unix))]
fn restart_process() -> ExitCode {
    // Without exec, exit with a code a service manager restarts on.
    ExitCode::from(75)
}

async fn wait_for_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// The exit status of a command, printing its error.
fn finish(r: Result<(), String>) -> ExitCode {
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("netronymd: {e}");
            ExitCode::FAILURE
        }
    }
}

fn usage_error(msg: &str) -> ExitCode {
    eprintln!("netronymd: {msg}\n\n{USAGE}");
    ExitCode::from(2)
}

fn fail(e: &dyn std::fmt::Display) -> ExitCode {
    tracing::error!("{e}");
    ExitCode::FAILURE
}

/// The web service's listeners, with its HTTPS certificate: `[http]` certificate, else the
/// `[tls]` one, else a generated self-signed one. The certificate is reloaded when it changes.
fn web_listeners(
    config: &Config,
) -> Result<
    (
        netronym_api::WebListeners,
        Option<tokio::task::JoinHandle<()>>,
    ),
    String,
> {
    let http = &config.http;
    let mut listeners = netronym_api::WebListeners {
        http: http.listen.clone(),
        https: http.https_listen.clone(),
        tls: None,
        redirect_to_https: http.redirect_to_https,
    };
    if http.https_listen.is_empty() {
        return Ok((listeners, None));
    }
    let server_name = config.server_domain().to_string();
    let tls = match (&http.certificate, &http.private_key, &config.tls) {
        (Some(c), Some(k), _) => netronym_server::tls::TlsConfig {
            certificate: c.clone(),
            private_key: k.clone(),
            server_name: None,
        },
        (_, _, Some(t)) => t.clone(),
        _ => {
            let (c, k) = netronym_api::listen::self_signed(
                &config.data_dir.join("web-tls"),
                &[server_name.clone(), "localhost".into()],
            )?;
            netronym_server::tls::TlsConfig {
                certificate: c,
                private_key: k,
                server_name: None,
            }
        }
    };
    let certs = netronym_server::tls::Certificates::load(&tls, &server_name)
        .map_err(|e| format!("HTTPS certificate: {e}"))?;
    listeners.tls = Some(certs.server_config(&[b"h2", b"http/1.1"])?);
    Ok((listeners, Some(certs.spawn_watcher())))
}
