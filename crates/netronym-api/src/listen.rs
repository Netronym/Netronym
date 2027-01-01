//! The web service's listeners: plain HTTP and HTTPS (HTTP/1.1 and HTTP/2), each connection
//! served with the client's address and whether it is encrypted.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderValue, Request, Response, StatusCode, Uri, header};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tower::ServiceExt;

/// Marks a request that arrived over TLS.
#[derive(Debug, Clone, Copy)]
pub struct Encrypted;

/// Where and how to listen.
#[derive(Default)]
pub struct WebListeners {
    pub http: Vec<SocketAddr>,
    pub https: Vec<SocketAddr>,
    /// Needed with `https`.
    pub tls: Option<Arc<rustls::ServerConfig>>,
    /// Plain HTTP redirects to the first HTTPS listener, except for trusted proxies.
    pub redirect_to_https: bool,
}

/// Running HTTP listeners.
pub struct Running {
    pub addrs: Vec<SocketAddr>,
    pub https_addrs: Vec<SocketAddr>,
    stop: watch::Sender<bool>,
    tasks: JoinSet<()>,
}

impl Running {
    /// Stops accepting requests and lets running ones finish (up to five seconds).
    pub async fn shutdown(mut self) {
        let _ = self.stop.send(true);
        let drain = async { while self.tasks.join_next().await.is_some() {} };
        if tokio::time::timeout(std::time::Duration::from_secs(5), drain)
            .await
            .is_err()
        {
            self.tasks.abort_all();
        }
    }
}

/// Binds like the DNS listeners: `[::]` and `0.0.0.0` stay independent.
fn tcp_listener(addr: SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        s.set_only_v6(true)?;
    }
    s.set_reuse_address(true)?;
    s.set_nonblocking(true)?;
    s.bind(&addr.into())
        .map_err(|e| netronym_server::listener::bind_error(addr, e))?;
    s.listen(1024)?;
    tokio::net::TcpListener::from_std(s.into())
}

async fn stopped(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|s| *s).await;
}

/// How long a TLS handshake may take.
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

#[derive(Clone)]
enum Mode {
    Plain,
    /// Redirect to this HTTPS port unless the peer is a trusted proxy.
    Redirect(u16),
    Tls(tokio_rustls::TlsAcceptor),
}

fn redirect(req: &Request<hyper::body::Incoming>, port: u16) -> Response<Body> {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.parse::<axum::http::uri::Authority>().ok())
        .map(|a| a.host().to_string())
        .unwrap_or_else(|| "localhost".into());
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host
    };
    let path = req
        .uri()
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_string();
    let location = if port == 443 {
        format!("https://{host}{path}")
    } else {
        format!("https://{host}:{port}{path}")
    };
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = StatusCode::PERMANENT_REDIRECT;
    if location.parse::<Uri>().is_ok()
        && let Ok(v) = HeaderValue::from_str(&location)
    {
        resp.headers_mut().insert(header::LOCATION, v);
    }
    resp
}

/// Serves `app` on every listener. `trusted` tells whether a peer is a trusted proxy (exempt
/// from the HTTPS redirect).
pub async fn serve(
    app: Router,
    listeners: &WebListeners,
    trusted: Arc<dyn Fn(std::net::IpAddr) -> bool + Send + Sync>,
) -> std::io::Result<Running> {
    let (stop, stop_rx) = watch::channel(false);
    let mut tasks = JoinSet::new();
    let mut addrs = Vec::new();
    let mut https_addrs = Vec::new();
    let mut bound = Vec::new();
    for addr in &listeners.https {
        let tls = listeners.tls.clone().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "HTTPS needs a certificate",
            )
        })?;
        let l = tcp_listener(*addr)?;
        https_addrs.push(l.local_addr()?);
        bound.push((l, Mode::Tls(tokio_rustls::TlsAcceptor::from(tls))));
    }
    let plain_mode = match https_addrs.first() {
        Some(a) if listeners.redirect_to_https => Mode::Redirect(a.port()),
        _ => Mode::Plain,
    };
    for addr in &listeners.http {
        let l = tcp_listener(*addr)?;
        addrs.push(l.local_addr()?);
        bound.push((l, plain_mode.clone()));
    }
    for (listener, mode) in bound {
        let local = listener.local_addr()?;
        let app = app.clone();
        let trusted = trusted.clone();
        let mut rx = stop_rx.clone();
        let scheme = if matches!(mode, Mode::Tls(_)) {
            "https"
        } else {
            "http"
        };
        tasks.spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                let (tcp, peer) = tokio::select! {
                    r = listener.accept() => match r {
                        Ok(c) => c,
                        Err(e) => {
                            tracing::debug!(%local, error = %e, "accept failed");
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                            continue;
                        }
                    },
                    () = stopped(&mut rx) => break,
                };
                let _ = tcp.set_nodelay(true);
                let app = app.clone();
                let mode = mode.clone();
                let trusted = trusted.clone();
                let mut stop = rx.clone();
                conns.spawn(async move {
                    let peer_ip = peer.ip().to_canonical();
                    match mode {
                        Mode::Tls(acceptor) => {
                            let Ok(Ok(tls)) =
                                tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await
                            else {
                                return;
                            };
                            serve_conn(TokioIo::new(tls), app, peer, true, None, &mut stop).await;
                        }
                        Mode::Redirect(port) if !trusted(peer_ip) => {
                            serve_conn(TokioIo::new(tcp), app, peer, false, Some(port), &mut stop)
                                .await;
                        }
                        _ => serve_conn(TokioIo::new(tcp), app, peer, false, None, &mut stop).await,
                    }
                });
                while conns.try_join_next().is_some() {}
            }
            let drain = async { while conns.join_next().await.is_some() {} };
            if tokio::time::timeout(std::time::Duration::from_secs(5), drain)
                .await
                .is_err()
            {
                conns.abort_all();
            }
        });
        tracing::info!(%local, "web service started ({scheme})");
    }
    Ok(Running {
        addrs,
        https_addrs,
        stop,
        tasks,
    })
}

async fn serve_conn<I>(
    io: TokioIo<I>,
    app: Router,
    peer: SocketAddr,
    encrypted: bool,
    redirect_port: Option<u16>,
    stop: &mut watch::Receiver<bool>,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service = hyper::service::service_fn(move |mut req: Request<hyper::body::Incoming>| {
        let app = app.clone();
        async move {
            if let Some(port) = redirect_port {
                return Ok::<_, std::convert::Infallible>(redirect(&req, port));
            }
            req.extensions_mut().insert(ConnectInfo(peer));
            if encrypted {
                req.extensions_mut().insert(Encrypted);
            }
            let resp = app.oneshot(req.map(Body::new)).await;
            Ok(resp.unwrap_or_else(|e| match e {}))
        }
    });
    let builder = Builder::new(TokioExecutor::new());
    let conn = builder.serve_connection_with_upgrades(io, service);
    tokio::pin!(conn);
    tokio::select! {
        _ = conn.as_mut() => {}
        () = stopped(stop) => {
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(5), conn).await;
        }
    }
}

/// A self-signed certificate for the web service in `dir` (`cert.pem`, `key.pem`), generated
/// when missing, naming `names` (host names and addresses).
pub fn self_signed(dir: &Path, names: &[String]) -> Result<(PathBuf, PathBuf), String> {
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    if cert.exists() && key.exists() {
        return Ok((cert, key));
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let generated =
        rcgen::generate_simple_self_signed(names.to_vec()).map_err(|e| e.to_string())?;
    std::fs::write(&cert, generated.cert.pem()).map_err(|e| format!("{}: {e}", cert.display()))?;
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut f = opts
            .open(&key)
            .map_err(|e| format!("{}: {e}", key.display()))?;
        f.write_all(generated.signing_key.serialize_pem().as_bytes())
            .map_err(|e| format!("{}: {e}", key.display()))?;
    }
    tracing::warn!(certificate = %cert.display(), "generated a self-signed certificate for the web service; browsers will warn until it is replaced");
    Ok((cert, key))
}

/// The mDNS advertisement of the web service, kept in step with the cluster (a node that joins
/// or leaves one changes its TXT records) by a task that looks every minute.
pub struct Advertising {
    advertiser: netronym_server::mdnsadvertise::Advertiser,
    watch: tokio::task::JoinHandle<()>,
}

impl Advertising {
    /// Withdraws the advertisement.
    pub async fn shutdown(self) {
        self.watch.abort();
        self.advertiser.shutdown().await;
    }
}

/// What to advertise now: the port of the first HTTPS listener, else of the first HTTP one, with
/// every listener of that scheme on that port; none when there is no listener.
fn advertisement(
    state: &crate::ApiState,
    http: &netronym_server::config::HttpConfig,
    data_dir: &Path,
    domain: &str,
) -> Option<netronym_server::mdnsadvertise::Advertisement> {
    let (listeners, scheme) = if http.https_listen.is_empty() {
        (&http.listen, "http")
    } else {
        (&http.https_listen, "https")
    };
    let port = listeners.first()?.port();
    let name = netronym_server::system::HostInfo::read(data_dir)
        .hostname
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| domain.to_string());
    Some(netronym_server::mdnsadvertise::Advertisement {
        instance_id: state.instance_id.clone(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        path: format!("{}/api/v1", state.policy.base_path),
        scheme,
        port,
        listen_ips: listeners
            .iter()
            .filter(|a| a.port() == port)
            .map(SocketAddr::ip)
            .collect(),
        name,
        cluster_id: state.cluster.state().map(|c| c.id()),
    })
}

/// Starts advertising the web service over mDNS when `[http] mdns_advertise` is on and there is
/// a web listener. `domain` names the server when the host has no name.
pub fn advertise(
    state: &Arc<crate::ApiState>,
    http: &netronym_server::config::HttpConfig,
    data_dir: &Path,
    domain: &str,
) -> Option<Advertising> {
    if !http.mdns_advertise {
        return None;
    }
    let first = advertisement(state, http, data_dir, domain)?;
    let advertiser = netronym_server::mdnsadvertise::Advertiser::spawn(first);
    let (state, http, data_dir, domain, a) = (
        state.clone(),
        http.clone(),
        data_dir.to_path_buf(),
        domain.to_string(),
        advertiser.updater(),
    );
    let watch = tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        tick.tick().await;
        loop {
            tick.tick().await;
            if let Some(ad) = advertisement(&state, &http, &data_dir, &domain) {
                a.update(ad);
            }
        }
    });
    Some(Advertising { advertiser, watch })
}
