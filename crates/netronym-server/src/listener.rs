//! UDP and TCP listeners.
//!
//! Derived from Technitium DNS Server `DnsServer.cs` `ReadUdpRequestAsync` and `ProcessUdpRequestAsync`,
//! and `AcceptConnectionAsync`, `ReadStreamRequestAsync` and `ProcessStreamRequestAsync`:
//!
//! - UDP: one receive loop per socket; each request runs in its own task, bounded by a global
//!   semaphore (requests over the limit are dropped, except the server's own probes). Responses are fitted to the client's EDNS
//!   payload size with the UDP truncation rules.
//! - TCP (RFC 7766): 2-byte length framing, pipelined requests processed concurrently (bounded per
//!   connection), responses written in completion order through one writer, an idle timeout
//!   between requests and a send timeout. A dropped request closes the connection.
//!
//! DNS-over-TLS and DNS-over-HTTPS listeners are in `encrypted.rs`, DNS-over-QUIC and DoH over
//! HTTP/3 in `quic.rs`.
//!
//! PROXY protocol listeners (`proxy_listen`): every UDP datagram, or the start of every TCP
//! connection, carries a header naming the client (`proxyproto.rs`); only trusted proxies are
//! served, and answers go back to the load balancer.
//!
//! Not done: per-source-address UDP sockets on wildcard listeners (replying from
//! the address the query was sent to on multihomed hosts).

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use socket2::{Domain, Protocol as SockProtocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Notify, Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::pipeline::{Pipeline, Protocol, RequestContext};

const UDP_RECV_BUFFER: usize = 4096;

#[derive(Debug, Clone)]
pub struct ListenerSettings {
    pub tcp_receive_timeout: Duration,
    pub tcp_send_timeout: Duration,
    pub max_concurrent_requests: usize,
    pub max_tcp_connections: usize,
    pub tcp_pipeline_depth: usize,
    /// Pending connections per TCP listener.
    pub listen_backlog: u32,
    /// UDP listener socket buffer sizes, bytes; the OS default when `None`.
    pub udp_receive_buffer: Option<usize>,
    pub udp_send_buffer: Option<usize>,
    /// DNS-over-TLS listeners (need `certificates`).
    pub dot: Vec<SocketAddr>,
    /// DNS-over-HTTPS listeners (need `certificates`).
    pub doh: Vec<SocketAddr>,
    /// Plain-HTTP DoH listeners for TLS-terminating reverse proxies.
    pub doh_plain: Vec<SocketAddr>,
    pub certificates: Option<Arc<crate::tls::Certificates>>,
    /// Header naming the client of a trusted reverse proxy.
    pub real_ip_header: Option<String>,
    /// Plain DNS listeners (UDP and TCP) behind a load balancer sending PROXY protocol headers
    /// ; only `trusted_proxies` are served.
    pub proxy: Vec<SocketAddr>,
    /// DNS-over-QUIC listeners (need `certificates`).
    pub doq: Vec<SocketAddr>,
    /// DNS-over-HTTPS over HTTP/3 listeners (need `certificates`).
    pub doh3: Vec<SocketAddr>,
    pub quic_idle_timeout: Duration,
    /// Concurrent queries per QUIC connection.
    pub quic_max_streams: u32,
    /// `Alt-Svc` header of HTTP/1.1 and HTTP/2 DoH answers, advertising HTTP/3 (set by `start`).
    pub alt_svc: Option<String>,
}

impl Default for ListenerSettings {
    fn default() -> Self {
        ListenerSettings {
            tcp_receive_timeout: Duration::from_secs(10),
            tcp_send_timeout: Duration::from_secs(10),
            max_concurrent_requests: 4096,
            max_tcp_connections: 1024,
            tcp_pipeline_depth: 32,
            listen_backlog: 100,
            udp_receive_buffer: None,
            udp_send_buffer: None,
            dot: Vec::new(),
            doh: Vec::new(),
            doh_plain: Vec::new(),
            certificates: None,
            real_ip_header: Some("X-Real-IP".into()),
            proxy: Vec::new(),
            doq: Vec::new(),
            doh3: Vec::new(),
            quic_idle_timeout: Duration::from_secs(60),
            quic_max_streams: 100,
            alt_svc: None,
        }
    }
}

/// Running listeners. Dropping it without [`Running::shutdown`] aborts the tasks.
pub struct Running {
    pub udp: Vec<SocketAddr>,
    pub tcp: Vec<SocketAddr>,
    pub dot: Vec<SocketAddr>,
    pub doh: Vec<SocketAddr>,
    pub doh_plain: Vec<SocketAddr>,
    pub doq: Vec<SocketAddr>,
    pub doh3: Vec<SocketAddr>,
    /// PROXY protocol listeners (UDP and TCP on each).
    pub proxy: Vec<SocketAddr>,
    stop: watch::Sender<bool>,
    tasks: JoinSet<()>,
}

/// The addresses the listeners bound, by transport.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct ListenerAddresses {
    pub udp: Vec<SocketAddr>,
    pub tcp: Vec<SocketAddr>,
    pub dot: Vec<SocketAddr>,
    pub doh: Vec<SocketAddr>,
    pub doh_plain: Vec<SocketAddr>,
    pub doq: Vec<SocketAddr>,
    pub doh3: Vec<SocketAddr>,
    pub proxy: Vec<SocketAddr>,
}

impl Running {
    /// The addresses bound, as a value that outlives the listeners.
    pub fn addresses(&self) -> ListenerAddresses {
        ListenerAddresses {
            udp: self.udp.clone(),
            tcp: self.tcp.clone(),
            dot: self.dot.clone(),
            doh: self.doh.clone(),
            doh_plain: self.doh_plain.clone(),
            doq: self.doq.clone(),
            doh3: self.doh3.clone(),
            proxy: self.proxy.clone(),
        }
    }

    /// Stops accepting new requests and waits briefly for the listener tasks to exit.
    pub async fn shutdown(mut self) {
        let _ = self.stop.send(true);
        let drain = async { while self.tasks.join_next().await.is_some() {} };
        if timeout(Duration::from_secs(5), drain).await.is_err() {
            self.tasks.abort_all();
        }
    }
}

/// A bind error naming the address, and for a refused low port what would allow it.
pub fn bind_error(addr: SocketAddr, e: io::Error) -> io::Error {
    let hint = if e.kind() == io::ErrorKind::PermissionDenied && addr.port() < 1024 {
        " (ports below 1024 need CAP_NET_BIND_SERVICE, or the sysctl \
         net.ipv4.ip_unprivileged_port_start at or below the port; containers started with \
         no-new-privileges or without capabilities need one of them)"
    } else {
        ""
    };
    io::Error::new(e.kind(), format!("binding {addr}: {e}{hint}"))
}

fn udp_socket(
    addr: SocketAddr,
    settings: &ListenerSettings,
    reuse_port: bool,
) -> io::Result<UdpSocket> {
    let s = Socket::new(
        Domain::for_address(addr),
        Type::DGRAM,
        Some(SockProtocol::UDP),
    )?;
    if addr.is_ipv6() {
        // Keep [::] and 0.0.0.0 listeners independent.
        s.set_only_v6(true)?;
    }
    // The OS may cap these (Linux: net.core.rmem_max / wmem_max); a refusal only warns.
    if let Some(n) = settings.udp_receive_buffer
        && let Err(e) = s.set_recv_buffer_size(n)
    {
        tracing::warn!(%addr, error = %e, "UDP receive buffer size not set");
    }
    if let Some(n) = settings.udp_send_buffer
        && let Err(e) = s.set_send_buffer_size(n)
    {
        tracing::warn!(%addr, error = %e, "UDP send buffer size not set");
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if reuse_port {
        s.set_reuse_port(true)?;
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = reuse_port;
    s.set_nonblocking(true)?;
    s.bind(&addr.into()).map_err(|e| bind_error(addr, e))?;
    UdpSocket::from_std(s.into())
}

fn tcp_listener(addr: SocketAddr, backlog: i32) -> io::Result<TcpListener> {
    let s = Socket::new(
        Domain::for_address(addr),
        Type::STREAM,
        Some(SockProtocol::TCP),
    )?;
    if addr.is_ipv6() {
        s.set_only_v6(true)?;
    }
    s.set_reuse_address(true)?;
    s.set_nonblocking(true)?;
    s.bind(&addr.into()).map_err(|e| bind_error(addr, e))?;
    s.listen(backlog)?;
    TcpListener::from_std(s.into())
}

/// UDP sockets per DNS listener address: one per CPU on Linux (up to 16), joined with
/// SO_REUSEPORT so the kernel spreads queries over them. Each has its own receive loop, so a
/// query is received, answered and sent on one worker thread; with a single socket every
/// query had to wake another worker, which is costly in VMs.
fn udp_socket_count() -> usize {
    if cfg!(any(target_os = "linux", target_os = "android")) {
        std::thread::available_parallelism().map_or(1, |n| n.get().min(16))
    } else {
        1
    }
}

/// With port 0, UDP picks the port and TCP must then get the same one, which another TCP
/// socket may already hold: try again with a new port.
fn retry_any_port<T>(addr: SocketAddr, mut bind: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let mut tries = if addr.port() == 0 { 20 } else { 1 };
    loop {
        tries -= 1;
        match bind() {
            Err(e) if tries > 0 && e.kind() == io::ErrorKind::AddrInUse => {}
            other => return other,
        }
    }
}

/// The UDP sockets and the TCP listener for one DNS listener address.
fn bind_pair(
    addr: SocketAddr,
    settings: &ListenerSettings,
    backlog: i32,
) -> io::Result<(Vec<UdpSocket>, TcpListener)> {
    retry_any_port(addr, || bind_pair_once(addr, settings, backlog))
}

fn bind_pair_once(
    addr: SocketAddr,
    settings: &ListenerSettings,
    backlog: i32,
) -> io::Result<(Vec<UdpSocket>, TcpListener)> {
    // Bound without SO_REUSEPORT first, so a port held by any other socket (another
    // netronymd included) still fails with "address in use".
    let first = udp_socket(addr, settings, false)?;
    let port = first.local_addr()?.port();
    let addr = SocketAddr::new(addr.ip(), port);
    let tcp = tcp_listener(addr, backlog)?;
    let n = udp_socket_count();
    if n <= 1 {
        return Ok((vec![first], tcp));
    }
    drop(first);
    let udp = (0..n)
        .map(|_| udp_socket(addr, settings, true))
        .collect::<io::Result<Vec<_>>>()?;
    Ok((udp, tcp))
}

/// The wildcard address is taken on this port, typically by systemd-resolved's stub listener
/// on 127.0.0.53: bind each of the host's addresses instead and leave out the taken ones.
fn bind_each_address(
    wildcard: SocketAddr,
    settings: &ListenerSettings,
    backlog: i32,
    original: io::Error,
) -> io::Result<Vec<(Vec<UdpSocket>, TcpListener)>> {
    let mut pairs = Vec::new();
    let mut taken = Vec::new();
    for ip in crate::listenaddr::local_addresses(wildcard.is_ipv6()) {
        let addr = SocketAddr::new(ip, wildcard.port());
        match bind_pair(addr, settings, backlog) {
            Ok(pair) => pairs.push(pair),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => taken.push(addr),
            Err(e) => return Err(e),
        }
    }
    if pairs.is_empty() {
        return Err(original);
    }
    tracing::warn!(
        %wildcard,
        listening = ?pairs
            .iter()
            .filter_map(|(_, t)| t.local_addr().ok())
            .collect::<Vec<_>>(),
        taken = ?taken,
        "another program (systemd-resolved's stub listener?) holds an address on this port: \
         listening on each of this host's addresses instead; addresses added later need a \
         restart (see \"Port 53 already in use\" in packaging/README.md)"
    );
    Ok(pairs)
}

/// Binds UDP and TCP on every address and starts serving. With port 0 the TCP listener reuses
/// the port the UDP socket received.
pub async fn start(
    pipeline: Arc<Pipeline>,
    listen: &[SocketAddr],
    settings: ListenerSettings,
) -> io::Result<Running> {
    let (stop, stop_rx) = watch::channel(false);
    let requests = Arc::new(Semaphore::new(settings.max_concurrent_requests));
    let connections = Arc::new(Semaphore::new(settings.max_tcp_connections));
    let backlog = i32::try_from(settings.listen_backlog).unwrap_or(i32::MAX);
    let settings = Arc::new(settings);
    let mut tasks = JoinSet::new();
    let mut udp_addrs = Vec::new();
    let mut tcp_addrs = Vec::new();
    let mut pairs = Vec::new();
    for &addr in listen {
        match bind_pair(addr, &settings, backlog) {
            Ok(pair) => pairs.push(pair),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && addr.ip().is_unspecified() => {
                pairs.extend(bind_each_address(addr, &settings, backlog, e)?);
            }
            Err(e) => return Err(e),
        }
    }
    for (udp, tcp) in pairs {
        let tcp_addr = tcp.local_addr()?;
        let udp_addr = SocketAddr::new(tcp_addr.ip(), tcp_addr.port());
        udp_addrs.push(udp_addr);
        tcp_addrs.push(tcp_addr);
        for udp in udp {
            tasks.spawn(udp_loop(
                Arc::new(udp),
                udp_addr,
                pipeline.clone(),
                requests.clone(),
                stop_rx.clone(),
            ));
        }
        tasks.spawn(tcp_loop(
            tcp,
            tcp_addr,
            pipeline.clone(),
            requests.clone(),
            connections.clone(),
            settings.clone(),
            stop_rx.clone(),
        ));
        tracing::info!(%udp_addr, %tcp_addr, "DNS listener started");
    }
    let mut proxy_addrs = Vec::new();
    for &addr in &settings.proxy {
        let (udp, tcp) = retry_any_port(addr, || {
            let udp = udp_socket(addr, &settings, false)?;
            let tcp = tcp_listener(udp.local_addr()?, backlog)?;
            Ok((udp, tcp))
        })?;
        let udp = Arc::new(udp);
        let local = udp.local_addr()?;
        proxy_addrs.push(local);
        tasks.spawn(proxy_udp_loop(
            udp,
            local,
            pipeline.clone(),
            requests.clone(),
            stop_rx.clone(),
        ));
        tasks.spawn(proxy_tcp_loop(
            tcp,
            local,
            pipeline.clone(),
            requests.clone(),
            connections.clone(),
            settings.clone(),
            stop_rx.clone(),
        ));
        tracing::info!(%local, "PROXY protocol DNS listener started");
    }
    let certificates = settings.certificates.clone();
    let need_certs = || {
        certificates
            .clone()
            .ok_or_else(|| io::Error::other("encrypted DNS listeners need a [tls] certificate"))
    };
    let mut dot_addrs = Vec::new();
    for &addr in &settings.dot {
        need_certs()?;
        let l = tcp_listener(addr, backlog)?;
        let local = l.local_addr()?;
        dot_addrs.push(local);
        tasks.spawn(crate::encrypted::dot_loop(
            l,
            local,
            pipeline.clone(),
            requests.clone(),
            connections.clone(),
            settings.clone(),
            stop_rx.clone(),
        ));
        tracing::info!(%local, "DNS-over-TLS listener started");
    }
    let mut doq_addrs = Vec::new();
    let mut doh3_addrs = Vec::new();
    for (addrs, doq, out) in [
        (&settings.doq, true, &mut doq_addrs),
        (&settings.doh3, false, &mut doh3_addrs),
    ] {
        for &addr in addrs {
            let certs = need_certs()?;
            let alpn = if doq {
                crate::tls::ALPN_DOQ
            } else {
                b"h3" as &[u8]
            };
            let ep = crate::quic::endpoint(addr, &certs, alpn, &settings)?;
            let local = ep.local_addr()?;
            out.push(local);
            if doq {
                tasks.spawn(crate::quic::doq_loop(
                    ep,
                    local,
                    pipeline.clone(),
                    settings.clone(),
                    certs,
                    stop_rx.clone(),
                ));
                tracing::info!(%local, "DNS-over-QUIC listener started");
            } else {
                tasks.spawn(crate::quic::doh3_loop(
                    ep,
                    local,
                    pipeline.clone(),
                    settings.clone(),
                    certs,
                    stop_rx.clone(),
                ));
                tracing::info!(%local, "DNS-over-HTTPS (HTTP/3) listener started");
            }
        }
    }
    // HTTP/1.1 and HTTP/2 answers advertise the first HTTP/3 port.
    let settings = match doh3_addrs.first() {
        Some(a) if settings.alt_svc.is_none() => {
            let mut s = (*settings).clone();
            s.alt_svc = Some(format!("h3=\":{}\"; ma=86400", a.port()));
            Arc::new(s)
        }
        _ => settings,
    };
    let mut doh_addrs = Vec::new();
    let mut plain_addrs = Vec::new();
    for (addrs, https, out) in [
        (&settings.doh, true, &mut doh_addrs),
        (&settings.doh_plain, false, &mut plain_addrs),
    ] {
        for &addr in addrs {
            let l = tcp_listener(addr, backlog)?;
            let local = l.local_addr()?;
            out.push(local);
            if https {
                need_certs()?;
            }
            tasks.spawn(crate::encrypted::doh_loop(
                l,
                local,
                pipeline.clone(),
                connections.clone(),
                settings.clone(),
                https,
                stop_rx.clone(),
            ));
            let kind = if https {
                "DNS-over-HTTPS"
            } else {
                "DNS-over-HTTP (reverse proxy)"
            };
            tracing::info!(%local, "{kind} listener started");
        }
    }
    Ok(Running {
        udp: udp_addrs,
        tcp: tcp_addrs,
        dot: dot_addrs,
        doh: doh_addrs,
        doh_plain: plain_addrs,
        doq: doq_addrs,
        doh3: doh3_addrs,
        proxy: proxy_addrs,
        stop,
        tasks,
    })
}

async fn udp_loop(
    sock: Arc<UdpSocket>,
    local: SocketAddr,
    pipeline: Arc<Pipeline>,
    requests: Arc<Semaphore>,
    mut stop: watch::Receiver<bool>,
) {
    let mut buf = vec![0u8; UDP_RECV_BUFFER];
    loop {
        let (len, remote) = tokio::select! {
            _ = stop.changed() => return,
            r = sock.recv_from(&mut buf) => match r {
                Ok(v) => v,
                Err(e) => {
                    // ICMP errors from earlier sends can surface here; keep serving.
                    tracing::debug!(%local, error = %e, "UDP receive error");
                    continue;
                }
            },
        };
        // The probe is cheap and answered at the top of the pipeline: it takes no permit, so a
        // server that is busy but working still passes its own probes.
        let permit = if crate::probes::is_probe_packet(&buf[..len]) {
            None
        } else {
            let Ok(permit) = requests.clone().try_acquire_owned() else {
                tracing::debug!(%remote, "dropping UDP request: concurrency limit reached");
                continue;
            };
            Some(permit)
        };
        let data = buf[..len].to_vec();
        let sock = sock.clone();
        let pipeline = pipeline.clone();
        tokio::spawn(async move {
            let ctx = RequestContext {
                remote,
                local,
                protocol: Protocol::Udp,
                client_id: None,
            };
            if let Some(resp) = pipeline.handle(&ctx, &data).await
                && let Err(e) = sock.send_to(&resp, remote).await
            {
                tracing::debug!(%remote, error = %e, "UDP send failed");
            }
            drop(permit);
        });
    }
}

async fn tcp_loop(
    listener: TcpListener,
    local: SocketAddr,
    pipeline: Arc<Pipeline>,
    requests: Arc<Semaphore>,
    connections: Arc<Semaphore>,
    settings: Arc<ListenerSettings>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        let permit = tokio::select! {
            _ = stop.changed() => return,
            p = connections.clone().acquire_owned() => match p {
                Ok(p) => p,
                Err(_) => return,
            },
        };
        let (stream, remote) = tokio::select! {
            _ = stop.changed() => return,
            r = listener.accept() => match r {
                Ok(v) => v,
                Err(e) => {
                    tracing::debug!(%local, error = %e, "TCP accept error");
                    continue;
                }
            },
        };
        let ctx = RequestContext {
            remote,
            local,
            protocol: Protocol::Tcp,
            client_id: None,
        };
        let pipeline = pipeline.clone();
        let requests = requests.clone();
        let settings = settings.clone();
        let stop = stop.clone();
        let _ = stream.set_nodelay(true);
        tokio::spawn(async move {
            serve_connection(stream, ctx, pipeline, requests, settings, stop).await;
            drop(permit);
        });
    }
}

fn trusted(pipeline: &Pipeline, peer: SocketAddr) -> bool {
    netronym_proto::net::is_address_allowed(peer.ip(), &pipeline.live().trusted_proxies, false)
}

/// UDP behind a load balancer: every datagram starts with a PROXY header naming the client.
async fn proxy_udp_loop(
    sock: Arc<UdpSocket>,
    local: SocketAddr,
    pipeline: Arc<Pipeline>,
    requests: Arc<Semaphore>,
    mut stop: watch::Receiver<bool>,
) {
    let mut buf = vec![0u8; UDP_RECV_BUFFER + 536];
    loop {
        let (len, peer) = tokio::select! {
            _ = stop.changed() => return,
            r = sock.recv_from(&mut buf) => match r { Ok(v) => v, Err(_) => continue },
        };
        if !trusted(&pipeline, peer) {
            tracing::debug!(%peer, "PROXY protocol datagram from an untrusted address dropped");
            continue;
        }
        let header = match crate::proxyproto::parse(&buf[..len]) {
            Ok(Some(h)) => h,
            Ok(None) => continue,
            Err(e) => {
                tracing::debug!(%peer, error = %e, "datagram dropped");
                continue;
            }
        };
        let permit = if crate::probes::is_probe_packet(&buf[header.len..len]) {
            None
        } else {
            let Ok(permit) = requests.clone().try_acquire_owned() else {
                continue;
            };
            Some(permit)
        };
        let data = buf[header.len..len].to_vec();
        let (sock, pipeline) = (sock.clone(), pipeline.clone());
        tokio::spawn(async move {
            let ctx = RequestContext {
                remote: header.source.unwrap_or(peer),
                local,
                protocol: Protocol::Udp,
                client_id: None,
            };
            // The answer goes back to the load balancer, without a header.
            if let Some(resp) = pipeline.handle(&ctx, &data).await {
                let _ = sock.send_to(&resp, peer).await;
            }
            drop(permit);
        });
    }
}

/// TCP behind a load balancer: the connection starts with a PROXY header naming the client.
async fn proxy_tcp_loop(
    listener: TcpListener,
    local: SocketAddr,
    pipeline: Arc<Pipeline>,
    requests: Arc<Semaphore>,
    connections: Arc<Semaphore>,
    settings: Arc<ListenerSettings>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        let permit = tokio::select! {
            _ = stop.changed() => return,
            p = connections.clone().acquire_owned() => match p { Ok(p) => p, Err(_) => return },
        };
        let (mut stream, peer) = tokio::select! {
            _ = stop.changed() => return,
            r = listener.accept() => match r { Ok(v) => v, Err(_) => continue },
        };
        if !trusted(&pipeline, peer) {
            tracing::debug!(%peer, "PROXY protocol connection from an untrusted address closed");
            continue;
        }
        let _ = stream.set_nodelay(true);
        let (pipeline, requests, settings, stop) = (
            pipeline.clone(),
            requests.clone(),
            settings.clone(),
            stop.clone(),
        );
        tokio::spawn(async move {
            let header = match timeout(
                settings.tcp_receive_timeout,
                crate::proxyproto::read_header(&mut stream),
            )
            .await
            {
                Ok(Ok(h)) => h,
                Ok(Err(e)) => {
                    tracing::debug!(%peer, error = %e, "connection closed");
                    return;
                }
                Err(_) => return,
            };
            let ctx = RequestContext {
                remote: header.source.unwrap_or(peer),
                local,
                protocol: Protocol::Tcp,
                client_id: None,
            };
            serve_connection(stream, ctx, pipeline, requests, settings, stop).await;
            drop(permit);
        });
    }
}

/// What the request tasks hand to the connection writer: one response (several messages for a
/// zone transfer, written back to back) or a request to close the connection.
enum Outgoing {
    Response(Vec<Vec<u8>>),
    Close,
}

/// Serves length-framed DNS messages (RFC 7766) on `stream`: plain TCP or DNS-over-TLS.
pub(crate) async fn serve_connection<S>(
    stream: S,
    ctx: RequestContext,
    pipeline: Arc<Pipeline>,
    requests: Arc<Semaphore>,
    settings: Arc<ListenerSettings>,
    mut stop: watch::Receiver<bool>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<Outgoing>(settings.tcp_pipeline_depth);
    let closed = Arc::new(Notify::new());

    let send_timeout = settings.tcp_send_timeout;
    let writer_closed = closed.clone();
    let writer = tokio::spawn(async move {
        'out: while let Some(out) = rx.recv().await {
            let Outgoing::Response(msgs) = out else {
                break;
            };
            for msg in msgs {
                let Ok(len) = u16::try_from(msg.len()) else {
                    continue;
                };
                let mut framed = Vec::with_capacity(msg.len() + 2);
                framed.extend_from_slice(&len.to_be_bytes());
                framed.extend_from_slice(&msg);
                match timeout(send_timeout, wr.write_all(&framed)).await {
                    Ok(Ok(())) => {}
                    _ => break 'out,
                }
            }
        }
        let _ = wr.shutdown().await;
        writer_closed.notify_one();
    });

    let in_flight = Arc::new(Semaphore::new(settings.tcp_pipeline_depth));
    loop {
        let read = async {
            let mut len = [0u8; 2];
            rd.read_exact(&mut len).await?;
            let mut msg = vec![0u8; u16::from_be_bytes(len) as usize];
            rd.read_exact(&mut msg).await?;
            Ok::<_, io::Error>(msg)
        };
        let msg = tokio::select! {
            _ = stop.changed() => break,
            _ = closed.notified() => break,
            r = timeout(settings.tcp_receive_timeout, read) => match r {
                Ok(Ok(m)) => m,
                _ => break,
            },
        };
        if crate::probes::is_probe_packet(&msg) {
            // Answered without waiting for a slot or a permit (see `udp_loop`).
            let pipeline = pipeline.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let out = match pipeline.handle_all(&ctx, &msg).await {
                    Some(resp) => Outgoing::Response(resp),
                    None => Outgoing::Close,
                };
                let _ = tx.send(out).await;
            });
            continue;
        }
        let Ok(slot) = in_flight.clone().acquire_owned().await else {
            break;
        };
        let Ok(permit) = requests.clone().acquire_owned().await else {
            break;
        };
        let pipeline = pipeline.clone();
        let tx = tx.clone();
        tokio::spawn(async move {
            let out = match pipeline.handle_all(&ctx, &msg).await {
                Some(resp) => Outgoing::Response(resp),
                None => Outgoing::Close,
            };
            let _ = tx.send(out).await;
            drop((slot, permit));
        });
    }
    drop(tx);
    let _ = writer.await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_zero_retries_when_tcp_is_taken() {
        let in_use = || io::Error::from(io::ErrorKind::AddrInUse);
        let mut calls = 0;
        let r = retry_any_port("127.0.0.1:0".parse().unwrap(), || {
            calls += 1;
            if calls < 3 { Err(in_use()) } else { Ok(calls) }
        });
        assert_eq!(r.unwrap(), 3);
        let mut calls = 0;
        let r: io::Result<()> = retry_any_port("127.0.0.1:5353".parse().unwrap(), || {
            calls += 1;
            Err(in_use())
        });
        assert_eq!(
            (r.unwrap_err().kind(), calls),
            (io::ErrorKind::AddrInUse, 1)
        );
    }

    #[test]
    fn bind_errors_name_the_address() {
        let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
        let e = bind_error("0.0.0.0:53".parse().unwrap(), denied()).to_string();
        assert!(
            e.starts_with("binding 0.0.0.0:53: ") && e.contains("CAP_NET_BIND_SERVICE"),
            "{e}"
        );
        let e = bind_error("0.0.0.0:5353".parse().unwrap(), denied()).to_string();
        assert!(!e.contains("CAP_NET_BIND_SERVICE"), "{e}");
    }

    #[tokio::test]
    async fn wildcard_taken_falls_back_to_each_address() {
        // Like systemd-resolved's stub: UDP and TCP on 127.0.0.53, which no interface has.
        let settings = ListenerSettings::default();
        let Ok((_stub_udp, stub_tcp)) = bind_pair("127.0.0.53:0".parse().unwrap(), &settings, 8)
        else {
            return; // no 127/8 on loopback here
        };
        let port = stub_tcp.local_addr().unwrap().port();
        let wildcard: SocketAddr = format!("0.0.0.0:{port}").parse().unwrap();
        let e = bind_pair(wildcard, &settings, 8).err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::AddrInUse);
        let pairs = bind_each_address(wildcard, &settings, 8, e).unwrap();
        let bound: Vec<SocketAddr> = pairs.iter().map(|(_, t)| t.local_addr().unwrap()).collect();
        assert!(
            bound.contains(&format!("127.0.0.1:{port}").parse().unwrap()),
            "{bound:?}"
        );
        for (udp, tcp) in &pairs {
            let tcp = tcp.local_addr().unwrap();
            assert!(!udp.is_empty() && udp.iter().all(|u| u.local_addr().unwrap() == tcp));
        }
    }
}
