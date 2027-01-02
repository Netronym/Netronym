//! A test client for the API: requests through the router with a chosen source address.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use netronym_api::ApiState;
use serde_json::Value;
use tower::ServiceExt;

pub mod openapi;

pub struct Client {
    pub app: Router,
    pub dir: tempfile::TempDir,
    pub state: Arc<ApiState>,
}

pub struct Reply {
    pub status: StatusCode,
    pub headers: axum::http::HeaderMap,
    pub body: Value,
}

impl Client {
    pub fn new() -> Client {
        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(ApiState::open(dir.path()).unwrap());
        Client {
            app: netronym_api::app(state.clone()),
            dir,
            state,
        }
    }

    pub async fn send(
        &self,
        from: &str,
        method: &str,
        path: &str,
        auth: Option<&str>,
        body: Option<Value>,
    ) -> Reply {
        self.send_with(from, method, path, auth, body, &[]).await
    }

    /// [`Client::send`] with extra request headers.
    pub async fn send_with(
        &self,
        from: &str,
        method: &str,
        path: &str,
        auth: Option<&str>,
        body: Option<Value>,
        extra: &[(&str, &str)],
    ) -> Reply {
        let mut req = Request::builder()
            .method(method)
            .uri(format!("/api/v1{path}"));
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        match auth {
            Some(a) if a.starts_with("netronym_session=") => {
                req = req.header(header::COOKIE, a);
            }
            Some(a) => req = req.header(header::AUTHORIZATION, format!("Bearer {a}")),
            None => {}
        }
        let body = match body {
            Some(b) => {
                let text = b.to_string();
                // As a real client sends it.
                req = req
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::CONTENT_LENGTH, text.len());
                Body::from(text)
            }
            None => Body::empty(),
        };
        let addr: SocketAddr = format!("{from}:40000").parse().unwrap();
        let resp = self
            .app
            .clone()
            .layer(MockConnectInfo(addr))
            .oneshot(req.body(body).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        openapi::check_response(method, path, status, &headers, &bytes);
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or(Value::String(String::from_utf8_lossy(&bytes).into_owned()))
        };
        Reply {
            status,
            headers,
            body,
        }
    }
}

impl Client {
    /// A request with a raw body; returns the raw answer.
    pub async fn raw(
        &self,
        method: &str,
        path: &str,
        token: &str,
        content_type: &str,
        body: Vec<u8>,
    ) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let req = Request::builder()
            .method(method)
            .uri(format!("/api/v1{path}"))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(body))
            .unwrap();
        let addr: SocketAddr = "192.0.2.10:40000".parse().unwrap();
        let resp = self
            .app
            .clone()
            .layer(MockConnectInfo(addr))
            .oneshot(req)
            .await
            .unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        openapi::check_response(method, path, status, &headers, &bytes);
        (status, headers, bytes)
    }

    /// A client around an existing state (and the directory it lives in).
    pub fn with_state(dir: tempfile::TempDir, state: Arc<ApiState>) -> Client {
        Client {
            app: netronym_api::app(state.clone()),
            dir,
            state,
        }
    }

    /// Runs first-run setup from loopback and returns a Bearer token for the administrator.
    pub async fn admin_token(&self) -> String {
        let r = self
            .send(
                "127.0.0.1",
                "POST",
                "/setup",
                None,
                Some(serde_json::json!({"username": "admin", "password": "long enough password"})),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        let r = self
            .send(
                "127.0.0.1",
                "POST",
                "/session",
                None,
                Some(serde_json::json!({"username": "admin", "password": "long enough password", "cookie": false})),
            )
            .await;
        r.body["token"].as_str().unwrap().to_string()
    }
}

// ---------------------------------------------------------------------------------------------
// A running server (pipeline, filters, zones, reloader) behind the API.

pub const ADDR: &str = "192.0.2.10";

pub struct Env {
    pub client: Client,
    pub pipeline: Arc<netronym_server::Pipeline>,
    pub filters: Arc<netronym_server::filterlists::FilterService>,
    pub zones: Arc<netronym_server::zones::ZoneManager>,
    pub token: String,
    /// The server's data folder.
    pub data_dir: std::path::PathBuf,
}

impl Env {
    /// Writes `config` as netronym.toml (with lists/local.txt and lists/second.txt beside it)
    /// and starts everything but the listeners.
    pub async fn new(config: &str) -> Env {
        Self::with_files(config, &[]).await
    }

    pub async fn with_files(config_text: &str, files: &[(&str, &str)]) -> Env {
        use netronym_server::filterlists::FilterService;
        use netronym_server::reload::Reloader;
        use netronym_server::{Config, Pipeline, PipelineSettings};
        // Before the stats writer starts: its flush clock must not run over a lazy first build.
        openapi::warm();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netronym.toml");
        std::fs::write(&path, config_text).unwrap();
        std::fs::create_dir_all(dir.path().join("lists")).unwrap();
        std::fs::write(dir.path().join("lists/local.txt"), "||local-list.test^\n").unwrap();
        std::fs::write(
            dir.path().join("lists/second.txt"),
            "||second.test^\n||more.test^\n",
        )
        .unwrap();
        for (name, text) in files {
            std::fs::create_dir_all(dir.path().join(name).parent().unwrap()).unwrap();
            std::fs::write(dir.path().join(name), text).unwrap();
        }
        let config = Config::from_file(&path).unwrap();
        let store = netronym_zone::store::ZoneStore::open(config.zones_dir()).unwrap();
        let (zones, file_zones) = config.load_all_zones(Some(&store)).unwrap();
        let zones = Arc::new(std::sync::RwLock::new(zones));
        let manager = Arc::new(netronym_server::zones::ZoneManager::new(
            zones.clone(),
            Some(store),
            file_zones,
        ));
        let pipeline = Arc::new(Pipeline::with_zones(
            zones,
            PipelineSettings::from_config(&config).unwrap(),
        ));
        manager.set_notifier(pipeline.notifier().clone());
        let saver = manager.clone();
        pipeline
            .refresher()
            .set_change_hook(Box::new(move |zone| saver.mark_dirty(zone)));
        let filters = Arc::new(
            FilterService::new(
                &config.data_dir,
                config.filtering.clone(),
                netronym_proto::Name::parse("dns.test").unwrap(),
            )
            .unwrap(),
        );
        pipeline.set_filters(filters.clone());
        pipeline.set_stats(
            netronym_stats::Stats::open(&config.data_dir, config.stats_settings()).unwrap(),
        );
        let anomalies = netronym_server::anomalies::AnomalyService::open(
            &config.data_dir,
            &config.anomalies,
            &config.stats_settings().query_log,
        );
        pipeline.set_anomalies(anomalies.clone());
        anomalies.set_pipeline(Arc::downgrade(&pipeline));
        let http = pipeline
            .recursor()
            .http_settings(filters.store().max_size());
        filters.refresh(&http, true).await;
        let reloader = Arc::new(Reloader::new(
            &path,
            config.clone(),
            pipeline.clone(),
            filters.clone(),
            None,
        ));
        let record_types = Arc::new(netronym_server::recordtypes::RecordTypes::new(
            &config.data_dir,
            netronym_recordtypes::FEATURES,
            &pipeline,
            netronym_proto::Name::parse("dns.test").unwrap(),
            netronym_server::recordtypes::FeatureSettings::from_config(&config),
        ));
        record_types.load_all().await;
        reloader.set_record_types(record_types.clone());
        let dhcp = Some(
            netronym_server::dhcp::DhcpService::new(
                &config.dhcp,
                &config.data_dir,
                manager.clone(),
                config.primary_zone_defaults(),
            )
            .unwrap(),
        );
        if let Some(d) = &dhcp {
            reloader.set_dhcp(d.clone());
        }
        let catalog =
            netronym_server::catalog::CatalogService::new(&config.data_dir, &config.catalog);
        catalog.install_services();
        reloader.set_catalog(catalog.clone());
        let state = Arc::new(ApiState::open(&config.data_dir).unwrap().with_server(
            netronym_api::Server {
                pipeline: pipeline.clone(),
                filters: filters.clone(),
                reloader,
                zones: manager.clone(),
                zone_defaults: config.primary_zone_defaults(),
                default_record_ttl: config.authoritative.default_record_ttl,
                data_dir: config.data_dir.clone(),
                record_types,
                log_dir: config.log.dir.clone(),
                dhcp: dhcp.clone(),
                probes: netronym_server::probes::ProbeService::new(),
                catalog,
            },
        ));
        let client = Client::with_state(dir, state);
        let token = client.admin_token().await;
        Env {
            client,
            pipeline,
            filters,
            zones: manager,
            token,
            data_dir: config.data_dir.clone(),
        }
    }

    pub async fn call(&self, method: &str, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let r = self
            .client
            .send(ADDR, method, path, Some(&self.token), body)
            .await;
        (r.status, r.body)
    }

    /// [`Env::call`] with extra request headers; returns the whole reply.
    pub async fn call_with(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        headers: &[(&str, &str)],
    ) -> Reply {
        self.client
            .send_with(ADDR, method, path, Some(&self.token), body, headers)
            .await
    }

    pub fn file(&self) -> String {
        std::fs::read_to_string(self.client.dir.path().join("netronym.toml")).unwrap()
    }

    /// A query through the pipeline from `from`.
    pub async fn query(
        &self,
        name: &str,
        qtype: netronym_proto::Rtype,
        from: &str,
    ) -> netronym_proto::Message {
        self.query_as(name, qtype, from, None).await
    }

    /// A query from `from` over DoT, with the ClientID `client_id`.
    pub async fn query_as(
        &self,
        name: &str,
        qtype: netronym_proto::Rtype,
        from: &str,
        client_id: Option<&str>,
    ) -> netronym_proto::Message {
        use netronym_proto::{Message, Name, Question};
        let ctx = netronym_server::RequestContext {
            remote: format!("{from}:5353").parse().unwrap(),
            local: "127.0.0.1:53".parse().unwrap(),
            protocol: if client_id.is_some() {
                netronym_server::Protocol::Tls
            } else {
                netronym_server::Protocol::Udp
            },
            client_id: client_id.map(|c| netronym_server::ClientId::new(c).unwrap()),
        };
        let mut q = Message::query(1, Question::new(Name::parse(name).unwrap(), qtype));
        q.header.rd = true;
        Message::from_wire(
            &self
                .pipeline
                .handle(&ctx, &q.to_wire().unwrap())
                .await
                .unwrap(),
        )
        .unwrap()
    }

    /// The A answers for `name` asked from `from` (empty for NXDOMAIN or no data).
    pub async fn resolve(&self, name: &str, from: &str) -> Vec<String> {
        self.query(name, netronym_proto::Rtype::A, from)
            .await
            .answers
            .iter()
            .filter_map(|a| match &a.rdata {
                netronym_proto::Rdata::A(ip) => Some(ip.to_string()),
                _ => None,
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------------------------
// Server-sent events.

/// One frame of an event stream: the event name, the id and the data.
pub type Frame = (Option<String>, Option<String>, String);

/// An open event stream: the status and headers of the answer, and the frames as they come.
pub struct SseReader {
    pub status: StatusCode,
    pub headers: axum::http::HeaderMap,
    body: Body,
    buf: String,
    /// Keep-alive comments seen so far.
    pub comments: usize,
    /// The last `retry:` value seen.
    pub retry: Option<u64>,
    pub ended: bool,
}

impl SseReader {
    /// The next frame, or `None` when the stream ended or nothing came within `wait`.
    pub async fn next(&mut self, wait: std::time::Duration) -> Option<Frame> {
        loop {
            if let Some(end) = self.buf.find("\n\n") {
                let block: String = self.buf.drain(..end + 2).collect();
                let (mut event, mut id, mut data) = (None, None, Vec::new());
                let mut any = false;
                for line in block.lines() {
                    if line.starts_with(':') {
                        self.comments += 1;
                    } else if let Some(v) = line.strip_prefix("event:") {
                        event = Some(v.trim().to_string());
                        any = true;
                    } else if let Some(v) = line.strip_prefix("id:") {
                        id = Some(v.trim().to_string());
                        any = true;
                    } else if let Some(v) = line.strip_prefix("data:") {
                        data.push(v.strip_prefix(' ').unwrap_or(v).to_string());
                        any = true;
                    } else if let Some(v) = line.strip_prefix("retry:") {
                        self.retry = v.trim().parse().ok();
                        any = true;
                    }
                }
                if any {
                    return Some((event, id, data.join("\n")));
                }
                continue;
            }
            if self.ended {
                return None;
            }
            match tokio::time::timeout(wait, self.body.frame()).await {
                Err(_) => return None,
                Ok(None) => {
                    self.ended = true;
                }
                Ok(Some(frame)) => {
                    if let Ok(d) = frame.unwrap().into_data() {
                        self.buf.push_str(&String::from_utf8_lossy(&d));
                    }
                }
            }
        }
    }

    /// The next frame as (event name, id, JSON data).
    pub async fn event(
        &mut self,
        wait: std::time::Duration,
    ) -> Option<(String, Option<String>, Value)> {
        let (e, id, data) = self.next(wait).await?;
        Some((
            e.unwrap_or_default(),
            id,
            serde_json::from_str(&data).unwrap(),
        ))
    }

    /// Everything that is left, as an error answer's JSON.
    pub async fn error_body(&mut self) -> Value {
        let mut all = std::mem::take(&mut self.buf).into_bytes();
        while let Some(Ok(f)) = self.body.frame().await {
            if let Ok(d) = f.into_data() {
                all.extend_from_slice(&d);
            }
        }
        serde_json::from_slice(&all).unwrap_or(Value::Null)
    }
}

impl Client {
    /// Opens `GET path` (below `/api/v1`) and keeps the body for reading frames.
    pub async fn stream(
        &self,
        path: &str,
        token: Option<&str>,
        extra: &[(&str, &str)],
    ) -> SseReader {
        let mut req = Request::builder()
            .method("GET")
            .uri(format!("/api/v1{path}"));
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        if let Some(t) = token {
            req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        let addr: SocketAddr = format!("{ADDR}:40000").parse().unwrap();
        let resp = self
            .app
            .clone()
            .layer(MockConnectInfo(addr))
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let json = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                v.split(';')
                    .next()
                    .is_some_and(|m| m.trim() == "application/json")
            });
        // A JSON answer (an error, for a stream) is complete: check it against the document. The
        // body of an event stream is open-ended, so only its status and headers are checked.
        let body = if json {
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            openapi::check_response("GET", path, status, &headers, &bytes);
            Body::from(bytes)
        } else {
            openapi::check_response("GET", path, status, &headers, b"");
            resp.into_body()
        };
        SseReader {
            status,
            headers,
            body,
            buf: String::new(),
            comments: 0,
            retry: None,
            ended: false,
        }
    }
}
