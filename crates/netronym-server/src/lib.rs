//! netronym-server: DNS listeners and the request pipeline.

pub mod access;
pub mod anomalies;
pub mod audit;
pub mod catalog;
pub mod clients;
pub mod cluster;
pub mod config;
pub mod cookies;
pub mod dhcp;
pub mod dnstap;
pub mod encrypted;
pub mod events;
pub mod features;
pub mod filtercmd;
pub mod filterlists;
pub mod identify;
pub mod keyring;
pub mod listenaddr;
pub mod listener;
pub mod listhealth;
pub mod localroot;
pub mod logexport;
pub mod logring;
pub mod mdnsadvertise;
pub mod metrics;
pub mod nameservers;
pub mod notifications;
pub mod notify;
pub mod otlp;
pub mod pipeline;
pub mod preview;
pub mod probes;
pub(crate) mod protobuf;
pub mod proxyproto;
pub mod quic;
pub mod ratelimit;
pub mod recordtypes;
pub mod recursion;
pub mod redact;
pub mod refresh;
pub mod reload;
pub mod sdnotify;
pub mod special;
pub mod system;
pub mod tls;
pub mod tomledit;
pub mod trial;
pub mod trustanchors;
pub mod tsigcmd;
pub mod updatecheck;
pub mod upstreamcheck;
pub mod watchdog;
pub mod zonecmd;
pub mod zoneops;
pub mod zones;

pub use config::Config;
pub use listener::{ListenerAddresses, ListenerSettings, Running, start};
pub use pipeline::{ClientId, Pipeline, PipelineSettings, Protocol, RequestContext};

impl From<&Config> for ListenerSettings {
    fn from(c: &Config) -> Self {
        ListenerSettings {
            tcp_receive_timeout: std::time::Duration::from_millis(c.tcp_receive_timeout_ms),
            tcp_send_timeout: std::time::Duration::from_millis(c.tcp_send_timeout_ms),
            max_concurrent_requests: c.max_concurrent_requests,
            max_tcp_connections: c.max_tcp_connections,
            tcp_pipeline_depth: c.tcp_pipeline_depth,
            listen_backlog: c.listen_backlog,
            udp_receive_buffer: (c.udp_receive_buffer_kb > 0)
                .then(|| c.udp_receive_buffer_kb as usize * 1024),
            udp_send_buffer: (c.udp_send_buffer_kb > 0)
                .then(|| c.udp_send_buffer_kb as usize * 1024),
            dot: c.dot_listen.clone(),
            doh: c.doh_listen.clone(),
            doh_plain: c.doh_plain_listen.clone(),
            certificates: None,
            real_ip_header: Some(c.http_real_ip_header.clone()).filter(|h| !h.is_empty()),
            proxy: c.proxy_listen.clone(),
            doq: c.doq_listen.clone(),
            doh3: c.doh3_listen.clone(),
            quic_idle_timeout: std::time::Duration::from_millis(c.quic_idle_timeout_ms),
            quic_max_streams: c.quic_max_inbound_streams,
            alt_svc: None,
        }
    }
}

impl PipelineSettings {
    /// Settings from a configuration.
    pub fn from_config(c: &Config) -> Result<Self, config::ConfigError> {
        Ok(PipelineSettings {
            udp_payload_size: c.udp_payload_size,
            dnssec_validation: c.dnssec_validation,
            recursion: c.recursion_settings()?,
            tsig_keys: std::sync::Arc::new(c.tsig_keys()?),
            zone_transfer_allowed_networks: c.zone_transfer_allowed_networks()?,
            notify_allowed_networks: c.notify_allowed_networks()?,
            notify: notify::NotifySettings {
                min_retry: c.authoritative.min_soa_retry,
                ..notify::NotifySettings::default()
            },
            refresh: refresh::RefreshSettings {
                min_refresh: c.authoritative.min_soa_refresh,
                min_retry: c.authoritative.min_soa_retry,
                tls: c.xfr_tls()?,
                ..refresh::RefreshSettings::default()
            },
            cookies: c.cookie_settings()?,
            locally_served_zones: c.locally_served_zones,
            trusted_proxies: c.trusted_proxies()?,
            rate_limit: {
                ratelimit::RateLimiter::new(&c.rate_limit).map_err(config::ConfigError::Invalid)?;
                c.rate_limit.clone()
            },
            access: features::Access::new(&c.access).map_err(config::ConfigError::Invalid)?,
            default_records: features::DefaultRecords::new(&c.default_records)
                .map_err(config::ConfigError::Invalid)?,
            runtime_clients: c.runtime_clients.clone(),
            ddr: match &c.tls {
                Some(t) => special::ddr_records(
                    t.server_name
                        .as_deref()
                        .unwrap_or(&c.server_domain().to_string()),
                    &c.dot_listen,
                    &c.doh_listen,
                    &c.doq_listen,
                    &c.doh3_listen,
                ),
                None => Vec::new(),
            },
        })
    }
}
