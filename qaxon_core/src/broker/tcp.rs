//! Optional TLS 1.3 over TCP broker transport.
//!
//! This is deliberately a separate manager from [`crate::broker::link`]'s QUIC
//! path: TCP has no streams or datagrams, so topic frames are length-prefixed
//! and multiplexed on one connection per host. The public surface mirrors the
//! QUIC manager so `qaxon_broker` can select either implementation at startup.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadHalf, WriteHalf,
};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::broker::hello::{
    decode_broker_hello, encode_broker_hello, BrokerHello, GATEWAY_VERSION,
};
use crate::broker::link::{BrokerConfig, DuplicateAction, HostId, TopicSink};
use crate::broker::wire::{TopicFrame, MAX_FRAME_PAYLOAD};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const HELLO_TIMEOUT: Duration = Duration::from_secs(2);
const BROKER_HELLO_CAP: usize = 64 * 1024;
const RETRY_DELAY: Duration = Duration::from_millis(100);
const TOPIC_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// Domain/topic/payload-length header inside the outer TCP length prefix.
const TOPIC_WIRE_HEADER: usize = 4 + 8 + 4;
const KIND_WHOLE: u8 = 0;
const KIND_CHUNK: u8 = 1;
const CHUNK_HEADER: usize = 4 + 8 + 4 + 8 + 2 + 2 + 4;
const BULK_THRESHOLD: usize = 64 * 1024;
// Keep image-sized frames off the control connection. A single TCP stream
// lets one 1 MiB image block service/action traffic for seconds under loss;
// four bulk streams keep those frames separate and are still cheap.
const DEFAULT_BULK_STREAMS: usize = 4;

/// RTT above which a TCP control link is treated as lossy/shaped for large
/// frames. A local wired link stays well below 1 ms; the Wi-Fi profile adds
/// 8 ms each way.
fn tcp_bulk_rtt_threshold() -> Duration {
    static THRESHOLD: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
    *THRESHOLD.get_or_init(|| {
        std::env::var("QAXON_TCP_BULK_RTT_MS")
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .map(Duration::from_millis)
            .unwrap_or_else(|| Duration::from_millis(10))
    })
}

fn same_addr_set(a: &[std::net::SocketAddr], b: &[std::net::SocketAddr]) -> bool {
    let mut left: Vec<_> = a.to_vec();
    let mut right: Vec<_> = b.to_vec();
    left.sort_unstable();
    right.sort_unstable();
    left.dedup();
    right.dedup();
    left == right
}

fn tune_tcp_stream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let socket = socket2::SockRef::from(stream);
    // Large sensor frames benefit from a deeper kernel queue; keep this
    // bounded so one broker cannot pin unbounded kernel memory.
    let _ = socket.set_send_buffer_size(4 * 1024 * 1024);
    let _ = socket.set_recv_buffer_size(4 * 1024 * 1024);
}

trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {
    fn raw_fd(&self) -> RawFd;
}

impl AsyncStream for TcpStream {
    fn raw_fd(&self) -> RawFd {
        AsRawFd::as_raw_fd(self)
    }
}

impl AsyncStream for tokio_rustls::client::TlsStream<TcpStream> {
    fn raw_fd(&self) -> RawFd {
        AsRawFd::as_raw_fd(self.get_ref().0)
    }
}

impl AsyncStream for tokio_rustls::server::TlsStream<TcpStream> {
    fn raw_fd(&self) -> RawFd {
        AsRawFd::as_raw_fd(self.get_ref().0)
    }
}

type BoxedIo = Box<dyn AsyncStream>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TcpOrigin {
    Inbound,
    Outbound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TcpRole {
    Control,
    Bulk,
}

struct TcpConnection {
    id: u64,
    role: TcpRole,
    /// Raw socket descriptor used for TCP_INFO (RTT) sampling. The stream owns
    /// the descriptor for the connection's lifetime.
    fd: RawFd,
    writer: tokio::sync::Mutex<WriteHalf<BoxedIo>>,
    reader: tokio::sync::Mutex<Option<ReadHalf<BoxedIo>>>,
    closed: AtomicBool,
    reader_started: AtomicBool,
}

struct Reassembly {
    data: Vec<u8>,
    seen: Vec<bool>,
    received: usize,
}

impl TcpConnection {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

struct TcpLink {
    addrs: Mutex<Vec<SocketAddr>>,
    conn: Mutex<Option<(Arc<TcpConnection>, TcpOrigin)>>,
    bulk: Mutex<Vec<Arc<TcpConnection>>>,
    next_seq: AtomicU64,
    /// Set once this process has dialed the host, including while a retry
    /// worker is waiting for the first connection.
    outbound: AtomicBool,
    /// Sticky result of the control-link RTT check. Large frames stay on the
    /// bulk link for a hold window after a slow sample so one low RTT reading
    /// cannot flap a 1 MiB stream back onto a collapsing TCP connection.
    control_slow: AtomicBool,
    control_slow_until: Mutex<Option<std::time::Instant>>,
    alive: Arc<AtomicBool>,
    retry_spawned: AtomicBool,
    connect_lock: tokio::sync::Mutex<()>,
    bulk_lock: tokio::sync::Mutex<()>,
}

pub struct TcpLinkManager {
    listener: Arc<TcpListener>,
    tls_server: RwLock<Option<Arc<rustls::ServerConfig>>>,
    tls_client: RwLock<Option<Arc<rustls::ClientConfig>>>,
    last_tls_fingerprint: Mutex<Option<Option<[u8; 32]>>>,
    last_tls_reauth: Mutex<Option<std::time::Instant>>,
    config: BrokerConfig,
    sink: Mutex<Option<TopicSink>>,
    links: Mutex<HashMap<HostId, Arc<TcpLink>>>,
    tombstones: Mutex<HashSet<HostId>>,
    connect_attempts: AtomicUsize,
    next_connection_id: AtomicU64,
    bulk_streams: usize,
    debug: bool,
    reassembly: Mutex<HashMap<(u32, u64, u64), Reassembly>>,
}

impl TcpLinkManager {
    pub async fn bind(bind_port: u16, config: BrokerConfig) -> Result<Arc<Self>, String> {
        crate::quic_transport::install_quic_crypto();
        let (tls_server, tls_client) =
            if config.transport == crate::broker::transport::BrokerTransport::TcpPlain {
                (None, None)
            } else {
                let (cert, key) = crate::quic_transport::generate_self_signed_certs();
                (
                    Some(crate::quic_transport::configure_tcp_server(cert, key)?),
                    Some(crate::quic_transport::configure_tcp_client_for_daemon(
                        Some(0),
                    )?),
                )
            };
        let listener = TcpListener::bind(("0.0.0.0", bind_port))
            .await
            .map_err(|error| format!("bind TCP broker: {error}"))?;
        let initial_fingerprint =
            crate::security_config::tls_source_fingerprint(None).unwrap_or(None);
        Ok(Arc::new(Self {
            listener: Arc::new(listener),
            tls_server: RwLock::new(tls_server),
            tls_client: RwLock::new(tls_client),
            last_tls_fingerprint: Mutex::new(Some(initial_fingerprint)),
            last_tls_reauth: Mutex::new(Some(std::time::Instant::now())),
            config,
            sink: Mutex::new(None),
            links: Mutex::new(HashMap::new()),
            tombstones: Mutex::new(HashSet::new()),
            connect_attempts: AtomicUsize::new(0),
            next_connection_id: AtomicU64::new(1),
            bulk_streams: std::env::var("QAXON_TCP_BULK_STREAMS")
                .ok()
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(DEFAULT_BULK_STREAMS)
                .clamp(1, 16),
            debug: std::env::var("QAXON_TCP_DEBUG").ok().as_deref() == Some("1"),
            reassembly: Mutex::new(HashMap::new()),
        }))
    }

    /// Reload TCP/TLS server and client credentials when trust files change.
    /// Existing connections are closed only when the TLS configuration actually
    /// changes (or a reload is rejected).
    pub fn reload_tls(&self) -> Result<bool, String> {
        if self.config.transport == crate::broker::transport::BrokerTransport::TcpPlain {
            return Ok(false);
        }
        let reauth = if let Some(interval) = crate::security_config::tls_reauth_interval() {
            let mut last = self.last_tls_reauth.lock().unwrap();
            let due = last.is_none_or(|last| last.elapsed() >= interval);
            if due {
                *last = Some(std::time::Instant::now());
            }
            due
        } else {
            false
        };
        let current = crate::security_config::tls_source_fingerprint(None)?;
        let mut guard = self.last_tls_fingerprint.lock().unwrap();
        let previous = *guard;
        if previous == Some(current) {
            if reauth {
                drop(guard);
                self.close_all_links();
            }
            return Ok(false);
        }
        *guard = Some(current);
        let result = match current {
            Some(_) => {
                match crate::quic_transport::configure_tcp_server_from_env().and_then(|server| {
                    crate::quic_transport::configure_tcp_client_for_daemon(Some(0))
                        .map(|client| (server, client))
                }) {
                    Ok((server, client)) => {
                        *self.tls_server.write().unwrap() = Some(server);
                        *self.tls_client.write().unwrap() = Some(client);
                        Ok(true)
                    }
                    Err(error) => {
                        *self.tls_server.write().unwrap() = None;
                        *self.tls_client.write().unwrap() = None;
                        crate::security_config::audit_event("tls_reload_rejected", &error);
                        Err(error)
                    }
                }
            }
            None => {
                if matches!(previous, Some(Some(_))) {
                    *self.tls_server.write().unwrap() = None;
                    *self.tls_client.write().unwrap() = None;
                    let error =
                        "TLS material removed at runtime; new connections disabled".to_string();
                    crate::security_config::audit_event("tls_reload_rejected", &error);
                    Err(error)
                } else {
                    Ok(false)
                }
            }
        };
        if !matches!(result, Ok(false)) || reauth {
            self.close_all_links();
        }
        result
    }

    fn close_all_links(&self) {
        let links: Vec<Arc<TcpLink>> = {
            let links = self.links.lock().unwrap();
            links.values().cloned().collect()
        };
        for link in links {
            let conn = link.conn.lock().unwrap().take();
            if let Some((conn, _)) = conn {
                Self::close_connection(&conn);
            }
            let bulk = std::mem::take(&mut *link.bulk.lock().unwrap());
            for conn in bulk {
                Self::close_connection(&conn);
            }
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn connect_attempts(&self) -> usize {
        self.connect_attempts.load(Ordering::SeqCst)
    }

    fn link(&self, host: HostId) -> Arc<TcpLink> {
        let mut links = self.links.lock().unwrap();
        links
            .entry(host)
            .or_insert_with(|| {
                Arc::new(TcpLink {
                    addrs: Mutex::new(Vec::new()),
                    conn: Mutex::new(None),
                    bulk: Mutex::new(Vec::new()),
                    next_seq: AtomicU64::new(1),
                    outbound: AtomicBool::new(false),
                    control_slow: AtomicBool::new(false),
                    control_slow_until: Mutex::new(None),
                    alive: Arc::new(AtomicBool::new(true)),
                    retry_spawned: AtomicBool::new(false),
                    connect_lock: tokio::sync::Mutex::new(()),
                    bulk_lock: tokio::sync::Mutex::new(()),
                })
            })
            .clone()
    }

    fn healthy(link: &TcpLink) -> Option<Arc<TcpConnection>> {
        let guard = link.conn.lock().unwrap();
        let (conn, _) = guard.as_ref()?;
        (!conn.is_closed()).then(|| conn.clone())
    }

    fn is_tombstoned(&self, host: HostId) -> bool {
        self.tombstones.lock().unwrap().contains(&host)
    }

    /// Return the large-frame TCP path's smoothed RTT and variance.
    ///
    /// Large frames travel on the striped bulk connections, not the control
    /// connection, so sampling the control socket alone can stay at a stale
    /// sub-millisecond RTT while the bulk sockets are collapsing on Wi-Fi.
    fn control_rtt(&self, host: HostId) -> Option<(Duration, Duration)> {
        let link = self.links.lock().unwrap().get(&host).cloned()?;
        let bulk = link
            .bulk
            .lock()
            .unwrap()
            .iter()
            .find(|conn| !conn.is_closed())
            .cloned();
        let conn = bulk.or_else(|| Self::healthy(&link))?;
        let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                conn.fd,
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                &mut info as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        if rc != 0 || info.tcpi_rtt == 0 {
            return None;
        }
        Some((
            Duration::from_micros(u64::from(info.tcpi_rtt)),
            Duration::from_micros(u64::from(info.tcpi_rttvar)),
        ))
    }

    /// Whether large TCP frames should leave the control connection.
    ///
    /// A clean wired link has a sub-millisecond RTT, so the control connection
    /// gives a 1 MiB frame lower latency than the extra QUIC bulk hop. On a
    /// shaped Wi-Fi link the RTT and its variance rise above the threshold and
    /// the bulk link avoids TCP collapse. Unknown RTT (a brand-new link)
    /// prefers bulk so the first large frame on a lossy path cannot stall the
    /// control connection. Once a link is marked slow it stays there for a
    /// hold window; switching back requires an RTT well below the threshold,
    /// so one lucky sample cannot move a 1 MiB stream back onto TCP.
    pub fn control_path_slow(&self, host: HostId) -> bool {
        let threshold = tcp_bulk_rtt_threshold();
        let link = self.links.lock().unwrap().get(&host).cloned();
        let Some(link) = link else {
            return true;
        };
        let Some((rtt, variance)) = self.control_rtt(host) else {
            return true;
        };
        let estimate = rtt + variance;
        let currently_slow = link.control_slow.load(Ordering::Acquire);
        if estimate >= threshold {
            link.control_slow.store(true, Ordering::Release);
            *link.control_slow_until.lock().unwrap() =
                Some(std::time::Instant::now() + Duration::from_secs(10));
            return true;
        }
        if currently_slow {
            let held = link
                .control_slow_until
                .lock()
                .unwrap()
                .is_some_and(|until| std::time::Instant::now() < until);
            if held || estimate * 2 >= threshold {
                return true;
            }
            link.control_slow.store(false, Ordering::Release);
            *link.control_slow_until.lock().unwrap() = None;
        }
        false
    }

    fn close_connection(conn: &Arc<TcpConnection>) {
        if conn.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let conn = conn.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let mut writer = conn.writer.lock().await;
                let _ = writer.shutdown().await;
            });
        } else {
            unsafe {
                libc::shutdown(conn.fd, libc::SHUT_RDWR);
            }
        }
    }

    fn resolve(
        &self,
        link: &Arc<TcpLink>,
        host: HostId,
        candidate: Arc<TcpConnection>,
        origin: TcpOrigin,
    ) -> Result<Arc<TcpConnection>, String> {
        let winner = if DuplicateAction::decide(self.config.local_daemon_id, host)
            == DuplicateAction::KeepExisting
        {
            TcpOrigin::Outbound
        } else {
            TcpOrigin::Inbound
        };
        let tombstoned = self.is_tombstoned(host);
        let mut close: Option<Arc<TcpConnection>> = None;
        let result = {
            let mut slot = link.conn.lock().unwrap();
            if tombstoned || !link.alive.load(Ordering::SeqCst) {
                Err("host removed".to_string())
            } else if let Some((stored, stored_origin)) = slot.as_ref() {
                if *stored_origin == winner && origin != winner && !stored.is_closed() {
                    close = Some(candidate.clone());
                    Ok(stored.clone())
                } else {
                    close = slot
                        .replace((candidate.clone(), origin))
                        .map(|(old, _)| old)
                        .filter(|old| !old.is_closed());
                    Ok(candidate.clone())
                }
            } else {
                *slot = Some((candidate.clone(), origin));
                Ok(candidate.clone())
            }
        };
        if let Some(old) = close {
            Self::close_connection(&old);
        }
        result
    }

    async fn exchange_identity_client(
        &self,
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
        bulk: bool,
    ) -> Result<BrokerHello, String> {
        write_hello(stream, &self.local_hello(bulk)).await?;
        read_hello(stream).await
    }

    async fn exchange_identity_server(
        &self,
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    ) -> Result<BrokerHello, String> {
        let remote = read_hello(stream).await?;
        write_hello(stream, &self.local_hello(false)).await?;
        Ok(remote)
    }

    fn local_hello(&self, bulk: bool) -> BrokerHello {
        BrokerHello {
            gateway_version: GATEWAY_VERSION,
            daemon_id: self.config.local_daemon_id,
            domains: self.config.local_domains.to_vec(),
            security_mode: self.config.security_mode,
            cipher: self.config.cipher,
            transport: self.config.transport,
            bulk,
        }
    }

    fn hello_compatible(&self, remote: &BrokerHello) -> bool {
        remote.transport == self.config.transport
            && remote.security_mode == self.config.security_mode
            && remote.cipher == self.config.cipher
            && remote
                .domains
                .iter()
                .any(|domain| self.config.local_domains.contains(domain))
    }

    async fn dial(
        &self,
        host: HostId,
        addrs: &[SocketAddr],
        bulk: bool,
    ) -> Result<Arc<TcpConnection>, String> {
        let tls_client = self.tls_client.read().unwrap().clone();
        if self.config.transport == crate::broker::transport::BrokerTransport::TcpTls
            && tls_client.is_none()
        {
            return Err("TCP/TLS client configuration unavailable".to_string());
        }
        let connector = tls_client.map(TlsConnector::from);
        let mut last = "no address".to_string();
        for addr in addrs {
            let stream = match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(error)) => {
                    last = format!("connect {addr}: {error}");
                    continue;
                }
                Err(_) => {
                    last = format!("connect timeout {addr}");
                    continue;
                }
            };
            tune_tcp_stream(&stream);
            let mut peer_chain: Vec<Vec<u8>> = Vec::new();
            let mut stream: BoxedIo = if let Some(connector) = connector.as_ref() {
                let server_name = rustls_pki_types::ServerName::try_from(
                    crate::security_config::tls_server_name(),
                )
                .map_err(|_| "invalid TLS server name".to_string())?
                .to_owned();
                match tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, stream))
                    .await
                {
                    Ok(Ok(stream)) => {
                        peer_chain = stream
                            .get_ref()
                            .1
                            .peer_certificates()
                            .map(|certs| certs.iter().map(|cert| cert.as_ref().to_vec()).collect())
                            .unwrap_or_default();
                        Box::new(stream)
                    }
                    Ok(Err(error)) => {
                        last = format!("TLS handshake {addr}: {error}");
                        continue;
                    }
                    Err(_) => {
                        last = format!("TLS handshake timeout {addr}");
                        continue;
                    }
                }
            } else {
                Box::new(stream)
            };
            let remote = match tokio::time::timeout(
                HELLO_TIMEOUT,
                self.exchange_identity_client(&mut stream, bulk),
            )
            .await
            {
                Ok(Ok(hello)) => hello,
                Ok(Err(error)) => {
                    last = format!("hello {addr}: {error}");
                    continue;
                }
                Err(_) => {
                    last = format!("hello timeout {addr}");
                    continue;
                }
            };
            if let Err(error) = crate::security_config::verify_peer_certificate_chain_der(
                peer_chain.first().map(Vec::as_slice),
                peer_chain.get(1..).unwrap_or(&[]),
                remote.daemon_id,
                "TCP broker client identity",
            ) {
                last = error;
                continue;
            }
            if !self.hello_compatible(&remote) {
                last = format!(
                    "profile mismatch on {addr}: remote daemon {} transport {}",
                    remote.daemon_id,
                    remote.transport.as_str()
                );
                continue;
            }
            if remote.daemon_id != host {
                last = format!(
                    "identity mismatch on {addr}: expected {host}, got {}",
                    remote.daemon_id
                );
                continue;
            }
            return Ok(self.connection_from_stream(
                stream,
                if bulk {
                    TcpRole::Bulk
                } else {
                    TcpRole::Control
                },
            ));
        }
        Err(last)
    }

    fn connection_from_stream(&self, stream: BoxedIo, role: TcpRole) -> Arc<TcpConnection> {
        let fd = stream.raw_fd();
        let (reader, writer) = tokio::io::split(stream);
        Arc::new(TcpConnection {
            id: self.next_connection_id.fetch_add(1, Ordering::Relaxed),
            role,
            fd,
            writer: tokio::sync::Mutex::new(writer),
            reader: tokio::sync::Mutex::new(Some(reader)),
            closed: AtomicBool::new(false),
            reader_started: AtomicBool::new(false),
        })
    }

    async fn ensure_connected(
        self: &Arc<Self>,
        host: HostId,
        addrs: Vec<SocketAddr>,
    ) -> Result<Arc<TcpConnection>, String> {
        let link = self.link(host);
        if !link.alive.load(Ordering::SeqCst) || self.is_tombstoned(host) {
            return Err("host removed".to_string());
        }
        {
            *link.addrs.lock().unwrap() = addrs.clone();
            if let Some(conn) = Self::healthy(&link) {
                return Ok(conn);
            }
        }
        let _guard = link.connect_lock.lock().await;
        if !link.alive.load(Ordering::SeqCst) || self.is_tombstoned(host) {
            return Err("host removed".to_string());
        }
        if let Some(conn) = Self::healthy(&link) {
            return Ok(conn);
        }
        self.connect_attempts.fetch_add(1, Ordering::SeqCst);
        let candidate = self.dial(host, &addrs, false).await?;
        link.outbound.store(true, Ordering::Release);
        let resolved = self.resolve(&link, host, candidate, TcpOrigin::Outbound)?;
        if resolved.is_closed() {
            return Err("connection superseded".to_string());
        }
        if let Some(sink) = self.sink.lock().unwrap().clone() {
            self.ensure_reader(host, resolved.clone(), sink);
        }
        Ok(resolved)
    }

    async fn ensure_bulk(self: &Arc<Self>, host: HostId, addrs: Vec<SocketAddr>) {
        if self.bulk_streams <= 1 || self.config.local_daemon_id >= host {
            return;
        }
        let link = self.link(host);
        if !link.alive.load(Ordering::SeqCst) || self.is_tombstoned(host) {
            return;
        }
        let _guard = link.bulk_lock.lock().await;
        let current = link
            .bulk
            .lock()
            .unwrap()
            .iter()
            .filter(|conn| !conn.is_closed())
            .count();
        if current >= self.bulk_streams {
            return;
        }
        for _ in current..self.bulk_streams {
            match self.dial(host, &addrs, true).await {
                Ok(conn) => {
                    if let Some(sink) = self.sink.lock().unwrap().clone() {
                        self.ensure_reader(host, conn.clone(), sink);
                    }
                    if self.debug {
                        eprintln!("qaxon_broker[tcp]: bulk connected host={host}");
                    }
                    link.bulk.lock().unwrap().push(conn);
                }
                Err(_) => break,
            }
        }
    }

    fn ensure_reader(self: &Arc<Self>, host: HostId, conn: Arc<TcpConnection>, sink: TopicSink) {
        if conn.reader_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let manager = Arc::clone(self);
        let link = self.link(host);
        tokio::spawn(async move {
            let reader = conn.reader.lock().await.take();
            if let Some(reader) = reader {
                manager.read_loop(reader, &sink, conn.role).await;
            }
            conn.closed.store(true, Ordering::Release);
            if conn.role == TcpRole::Bulk {
                link.bulk.lock().unwrap().retain(|item| item.id != conn.id);
            } else {
                let mut slot = link.conn.lock().unwrap();
                if slot
                    .as_ref()
                    .is_some_and(|(stored, _)| stored.id == conn.id)
                {
                    *slot = None;
                }
            }
        });
    }

    async fn read_loop(
        self: Arc<Self>,
        reader: ReadHalf<BoxedIo>,
        sink: &TopicSink,
        _role: TcpRole,
    ) {
        // Small control/telemetry frames arrive in one TCP segment. A small
        // buffer lets the fixed prefix and the payload be served from a single
        // kernel read; large payloads still bypass the buffer straight into
        // the destination ring slot.
        let mut reader = BufReader::with_capacity(8 * 1024, reader);
        loop {
            // Length prefix and frame kind are adjacent; read them together.
            let mut frame_header = [0u8; 5];
            match tokio::time::timeout(STREAM_IDLE_TIMEOUT, reader.read_exact(&mut frame_header))
                .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(_)) | Err(_) => break,
            }
            let outer = u32::from_be_bytes(frame_header[0..4].try_into().unwrap()) as usize;
            let kind = [frame_header[4]];
            let body_len = match outer.checked_sub(1) {
                Some(value) => value,
                None => break,
            };
            if kind[0] == KIND_CHUNK {
                if !(CHUNK_HEADER..=CHUNK_HEADER + MAX_FRAME_PAYLOAD).contains(&body_len) {
                    tracing::warn!("TCP chunk length {body_len} out of range");
                    break;
                }
                let mut body = vec![0u8; body_len];
                match tokio::time::timeout(STREAM_IDLE_TIMEOUT, reader.read_exact(&mut body)).await
                {
                    Ok(Ok(_)) => {}
                    Ok(Err(_)) | Err(_) => break,
                }
                let domain = u32::from_be_bytes(body[0..4].try_into().unwrap());
                let topic = u64::from_be_bytes(body[4..12].try_into().unwrap());
                let total = u32::from_be_bytes(body[12..16].try_into().unwrap()) as usize;
                let seq = u64::from_be_bytes(body[16..24].try_into().unwrap());
                let index = u16::from_be_bytes(body[24..26].try_into().unwrap()) as usize;
                let count = u16::from_be_bytes(body[26..28].try_into().unwrap()) as usize;
                let chunk_len = u32::from_be_bytes(body[28..32].try_into().unwrap()) as usize;
                if chunk_len != body.len() - CHUNK_HEADER || count == 0 || index >= count {
                    tracing::warn!("TCP malformed chunk");
                    break;
                }
                self.handle_chunk(
                    domain,
                    topic,
                    total,
                    seq,
                    index,
                    count,
                    &body[CHUNK_HEADER..],
                    sink,
                )
                .await;
                continue;
            }
            if kind[0] != KIND_WHOLE || body_len < TOPIC_WIRE_HEADER + 1 {
                tracing::warn!("TCP unknown frame kind {}", kind[0]);
                break;
            }
            // The domain/topic/length header and the compression tag are
            // adjacent on the wire, so fetch them with one syscall instead of
            // three. Small frames are dominated by this fixed overhead.
            let mut prefix = [0u8; TOPIC_WIRE_HEADER + 1];
            match tokio::time::timeout(STREAM_IDLE_TIMEOUT, reader.read_exact(&mut prefix)).await {
                Ok(Ok(_)) => {}
                Ok(Err(_)) | Err(_) => break,
            }
            let domain = u32::from_be_bytes(prefix[0..4].try_into().unwrap());
            let topic = u64::from_be_bytes(prefix[4..12].try_into().unwrap());
            let wire_len = u32::from_be_bytes(prefix[12..16].try_into().unwrap()) as usize;
            if wire_len == 0
                || wire_len > MAX_FRAME_PAYLOAD
                || body_len != TOPIC_WIRE_HEADER + wire_len
            {
                tracing::warn!("TCP malformed topic frame length");
                break;
            }
            let tag = prefix[TOPIC_WIRE_HEADER];
            let classic_identity = self.config.local_domains.contains(&domain)
                && self.config.security_mode == crate::security_mode::SecurityMode::Classic
                && self.config.qkd_message_crypto.is_none();

            if tag == 0 {
                // Uncompressed classic-mode frames can be read straight into
                // the destination ring slot.
                if classic_identity {
                    use crate::broker::wire::{
                        split_source_meta, SOURCE_META_MAX_HEADER_LEN, SOURCE_QOS_HEADER_LEN,
                    };
                    let payload_len = wire_len - 1;
                    let prefix_len = payload_len.min(SOURCE_META_MAX_HEADER_LEN);
                    let mut prefix = [0u8; SOURCE_META_MAX_HEADER_LEN];
                    if prefix_len > 0 {
                        match tokio::time::timeout(
                            STREAM_IDLE_TIMEOUT,
                            reader.read_exact(&mut prefix[..prefix_len]),
                        )
                        .await
                        {
                            Ok(Ok(_)) => {}
                            Ok(Err(_)) | Err(_) => break,
                        }
                    }
                    let (source_qos, source_gid, _) = split_source_meta(&prefix[..prefix_len]);
                    let header_len = if source_gid.is_some() {
                        SOURCE_META_MAX_HEADER_LEN
                    } else if source_qos.is_some() {
                        SOURCE_QOS_HEADER_LEN
                    } else {
                        0
                    };
                    if let Some(mut write) = sink.begin_with_meta(
                        domain,
                        topic,
                        payload_len - header_len,
                        source_qos,
                        source_gid,
                    ) {
                        let initial = if header_len == 0 {
                            &prefix[..prefix_len]
                        } else {
                            &[]
                        };
                        if write_inject_prefix_and_tcp(
                            &mut write,
                            initial,
                            &mut reader,
                            payload_len - prefix_len,
                        )
                        .await
                        {
                            if write.commit_if_current().is_none() {
                                tracing::warn!(domain, topic, "dropping stale in-place TCP frame");
                            }
                            continue;
                        }
                        break;
                    }
                    let mut wire = Vec::with_capacity(wire_len.min(64 * 1024));
                    wire.push(0);
                    wire.extend_from_slice(&prefix[..prefix_len]);
                    let mut remaining = payload_len - prefix_len;
                    while remaining > 0 {
                        let take = remaining.min(64 * 1024);
                        let start = wire.len();
                        wire.resize(start + take, 0);
                        match tokio::time::timeout(
                            STREAM_IDLE_TIMEOUT,
                            reader.read_exact(&mut wire[start..]),
                        )
                        .await
                        {
                            Ok(Ok(_)) => {}
                            Ok(Err(_)) | Err(_) => break,
                        }
                        remaining -= take;
                    }
                    if remaining != 0 {
                        break;
                    }
                    self.handle_topic_frame(
                        TopicFrame {
                            domain_id: domain,
                            topic_hash: topic,
                            data: wire,
                        },
                        sink,
                    )
                    .await;
                    continue;
                }
                let mut wire = vec![0u8; wire_len];
                wire[0] = 0;
                match tokio::time::timeout(STREAM_IDLE_TIMEOUT, reader.read_exact(&mut wire[1..]))
                    .await
                {
                    Ok(Ok(_)) => {}
                    Ok(Err(_)) | Err(_) => break,
                }
                self.handle_topic_frame(
                    TopicFrame {
                        domain_id: domain,
                        topic_hash: topic,
                        data: wire,
                    },
                    sink,
                )
                .await;
                continue;
            }

            if tag == 1 {
                if wire_len < 5 {
                    tracing::warn!("TCP compressed frame is too short");
                    break;
                }
                let mut original = [0u8; 4];
                match tokio::time::timeout(STREAM_IDLE_TIMEOUT, reader.read_exact(&mut original))
                    .await
                {
                    Ok(Ok(_)) => {}
                    Ok(Err(_)) | Err(_) => break,
                }
                let original_len = u32::from_be_bytes(original) as usize;
                let compressed_len = wire_len - 5;
                let mut compressed = vec![0u8; compressed_len];
                if compressed_len > 0 {
                    match tokio::time::timeout(
                        STREAM_IDLE_TIMEOUT,
                        reader.read_exact(&mut compressed),
                    )
                    .await
                    {
                        Ok(Ok(_)) => {}
                        Ok(Err(_)) | Err(_) => break,
                    }
                }
                if classic_identity
                    && original_len <= MAX_FRAME_PAYLOAD
                    && inject_compressed(sink, domain, topic, original_len, &compressed)
                {
                    continue;
                }
                let mut wire = Vec::with_capacity(wire_len);
                wire.push(1);
                wire.extend_from_slice(&original);
                wire.extend_from_slice(&compressed);
                self.handle_topic_frame(
                    TopicFrame {
                        domain_id: domain,
                        topic_hash: topic,
                        data: wire,
                    },
                    sink,
                )
                .await;
                continue;
            }

            // Unknown tag: preserve the old path so handle_topic_frame can
            // report the decode error and close the stream cleanly.
            let mut wire = vec![0u8; wire_len];
            wire[0] = tag;
            if wire_len > 1 {
                match tokio::time::timeout(STREAM_IDLE_TIMEOUT, reader.read_exact(&mut wire[1..]))
                    .await
                {
                    Ok(Ok(_)) => {}
                    Ok(Err(_)) | Err(_) => break,
                }
            }
            let frame = TopicFrame {
                domain_id: domain,
                topic_hash: topic,
                data: wire,
            };
            self.handle_topic_frame(frame, sink).await;
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_chunk(
        &self,
        domain: u32,
        topic: u64,
        total: usize,
        seq: u64,
        index: usize,
        count: usize,
        chunk: &[u8],
        sink: &TopicSink,
    ) {
        if total == 0 || total > MAX_FRAME_PAYLOAD + 1 || count == 0 || index >= count {
            return;
        }
        let chunk_size = total.div_ceil(count);
        let offset = index.saturating_mul(chunk_size);
        if offset + chunk.len() > total {
            return;
        }
        let complete = {
            let mut map = self.reassembly.lock().unwrap();
            if map.len() > 1024 {
                map.clear();
            }
            let entry = map
                .entry((domain, topic, seq))
                .or_insert_with(|| Reassembly {
                    data: vec![0u8; total],
                    seen: vec![false; count],
                    received: 0,
                });
            if entry.data.len() != total || entry.seen.len() != count || entry.seen[index] {
                return;
            }
            entry.data[offset..offset + chunk.len()].copy_from_slice(chunk);
            entry.seen[index] = true;
            entry.received += 1;
            if entry.received == count {
                map.remove(&(domain, topic, seq))
            } else {
                None
            }
        };
        if let Some(entry) = complete {
            self.handle_topic_frame(
                TopicFrame {
                    domain_id: domain,
                    topic_hash: topic,
                    data: entry.data,
                },
                sink,
            )
            .await;
        }
    }

    async fn handle_topic_frame(&self, frame: TopicFrame, sink: &TopicSink) {
        if !self.config.local_domains.contains(&frame.domain_id) {
            tracing::warn!(
                "broker dropping cross-domain frame for domain {}",
                frame.domain_id
            );
            return;
        }
        let opened = match self
            .open_topic(frame.domain_id, frame.topic_hash, frame.data)
            .await
        {
            Ok(opened) => opened,
            Err(error) => {
                tracing::warn!("broker open failed: {error}");
                return;
            }
        };
        if let Some(size) = crate::compress::decompressed_size(&opened) {
            if size > MAX_FRAME_PAYLOAD {
                tracing::warn!("broker dropping oversized frame: {size} bytes");
                return;
            }
        }
        let data = match crate::compress::decompress_cow(&opened) {
            Ok(data) if data.len() <= MAX_FRAME_PAYLOAD => data,
            Ok(data) => {
                tracing::warn!(
                    "broker dropping oversized decoded frame: {} bytes",
                    data.len()
                );
                return;
            }
            Err(error) => {
                tracing::warn!("broker dropping undecodable frame: {error}");
                return;
            }
        };
        let (source_qos, source_gid, payload) = crate::broker::wire::split_source_meta(&data);
        sink.deliver_with_meta(
            frame.domain_id,
            frame.topic_hash,
            payload,
            source_qos,
            source_gid,
        );
    }

    pub async fn send_topic_mode(
        &self,
        host: HostId,
        frame: &TopicFrame,
        _allow_datagram: bool,
    ) -> Result<(), String> {
        let link = self.link(host);
        let conn = Self::healthy(&link).ok_or_else(|| "not connected".to_string())?;
        if self.config.qkd_message_crypto.is_some() {
            return Err("QKD message encryption is not supported over TCP".to_string());
        }
        // Keep the 0/1 compression tag. Raw payloads stay borrowed on the
        // single-stream path; the striped path materializes one contiguous
        // wire buffer because chunks are sent concurrently.
        let prepared = crate::compress::prepare(&frame.data);
        let (wire_len, tagged_wire, raw_payload): (usize, Option<Vec<u8>>, &[u8]) = match &prepared
        {
            crate::compress::Prepared::Raw(data) => (1 + data.len(), None, data),
            crate::compress::Prepared::Compressed(data) => {
                let mut wire = Vec::with_capacity(5 + data.len());
                wire.push(1);
                wire.extend_from_slice(&(frame.data.len() as u32).to_be_bytes());
                wire.extend_from_slice(data);
                (wire.len(), Some(wire), &[])
            }
        };
        let normal_length = TOPIC_WIRE_HEADER
            .checked_add(wire_len + 1)
            .ok_or_else(|| "TCP broker frame length overflow".to_string())?;
        if wire_len > MAX_FRAME_PAYLOAD || normal_length > u32::MAX as usize {
            return Err("TCP broker frame too large".to_string());
        }

        let bulk: Vec<Arc<TcpConnection>> = link
            .bulk
            .lock()
            .unwrap()
            .iter()
            .filter(|connection| !connection.is_closed())
            .cloned()
            .collect();
        if self.debug {
            eprintln!(
                "qaxon_broker[tcp]: send host={host} wire={wire_len} bulk={} streams={}",
                bulk.len(),
                self.bulk_streams
            );
        }
        if self.bulk_streams > 1 && bulk.len() >= 2 && wire_len >= BULK_THRESHOLD {
            let wire: Vec<u8> = if let Some(wire) = tagged_wire {
                wire
            } else {
                let mut wire = Vec::with_capacity(1 + raw_payload.len());
                wire.push(0);
                wire.extend_from_slice(raw_payload);
                wire
            };
            let count = bulk.len().min(self.bulk_streams);
            let chunk_size = wire.len().div_ceil(count);
            let seq = link.next_seq.fetch_add(1, Ordering::Relaxed);
            let wire = Arc::new(wire);
            let mut writes = Vec::with_capacity(count);
            for (index, connection) in bulk.into_iter().take(count).enumerate() {
                let start = index * chunk_size;
                if start >= wire.len() {
                    break;
                }
                let end = (start + chunk_size).min(wire.len());
                let wire = wire.clone();
                let domain = frame.domain_id;
                let topic = frame.topic_hash;
                let total = wire.len();
                let count_u16 = count as u16;
                let index_u16 = index as u16;
                writes.push(async move {
                    let chunk_len = end - start;
                    let outer = 1 + CHUNK_HEADER + chunk_len;
                    let mut header = vec![0u8; 4 + 1 + CHUNK_HEADER];
                    header[0..4].copy_from_slice(&(outer as u32).to_be_bytes());
                    header[4] = KIND_CHUNK;
                    header[5..9].copy_from_slice(&domain.to_be_bytes());
                    header[9..17].copy_from_slice(&topic.to_be_bytes());
                    header[17..21].copy_from_slice(&(total as u32).to_be_bytes());
                    header[21..29].copy_from_slice(&seq.to_be_bytes());
                    header[29..31].copy_from_slice(&index_u16.to_be_bytes());
                    header[31..33].copy_from_slice(&count_u16.to_be_bytes());
                    header[33..37].copy_from_slice(&(chunk_len as u32).to_be_bytes());
                    let mut writer = connection.writer.lock().await;
                    writer
                        .write_all(&header)
                        .await
                        .map_err(|error| error.to_string())?;
                    writer
                        .write_all(&wire[start..end])
                        .await
                        .map_err(|error| error.to_string())?;
                    writer.flush().await.map_err(|error| error.to_string())?;
                    Ok::<(), String>(())
                });
            }
            let result =
                tokio::time::timeout(TOPIC_WRITE_TIMEOUT, futures_util::future::join_all(writes))
                    .await;
            match result {
                Ok(results) => {
                    if let Some(error) = results.into_iter().filter_map(Result::err).next() {
                        return Err(error);
                    }
                    return Ok(());
                }
                Err(_) => return Err("TCP bulk write timed out".to_string()),
            }
        }

        let length = normal_length;
        let write = async {
            let mut writer = conn.writer.lock().await;
            let mut header = [0u8; TOPIC_WIRE_HEADER + 4 + 1];
            header[0..4].copy_from_slice(&(length as u32).to_be_bytes());
            header[4] = KIND_WHOLE;
            header[5..9].copy_from_slice(&frame.domain_id.to_be_bytes());
            header[9..17].copy_from_slice(&frame.topic_hash.to_be_bytes());
            header[17..21].copy_from_slice(&(wire_len as u32).to_be_bytes());
            writer
                .write_all(&header)
                .await
                .map_err(|error| error.to_string())?;
            if let Some(wire) = tagged_wire.as_ref() {
                writer
                    .write_all(wire)
                    .await
                    .map_err(|error| error.to_string())?;
            } else {
                writer
                    .write_all(&[0])
                    .await
                    .map_err(|error| error.to_string())?;
                writer
                    .write_all(raw_payload)
                    .await
                    .map_err(|error| error.to_string())?;
            }
            writer.flush().await.map_err(|error| error.to_string())
        };
        match tokio::time::timeout(TOPIC_WRITE_TIMEOUT, write).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => {
                Self::close_connection(&conn);
                Err(error)
            }
            Err(_) => {
                Self::close_connection(&conn);
                Err("TCP topic write timed out".to_string())
            }
        }
    }

    pub fn spawn_accept_with_topic_sink(self: &Arc<Self>, sink: TopicSink) {
        *self.sink.lock().unwrap() = Some(sink.clone());
        // A connection can be won by our outbound dial (the lower daemon id
        // keeps it), so attaching readers only in the accept path would leave
        // the dialing side unable to receive. Supervise every stored winner.
        {
            let manager = Arc::clone(self);
            let sink = sink.clone();
            tokio::spawn(async move {
                loop {
                    let hosts: Vec<HostId> =
                        manager.links.lock().unwrap().keys().copied().collect();
                    for host in hosts {
                        let link = manager.link(host);
                        if let Some(conn) = Self::healthy(&link) {
                            manager.ensure_reader(host, conn, sink.clone());
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            });
        }
        let listener = self.listener.clone();
        let manager = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let (stream, _) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(error) => {
                        tracing::warn!("TCP broker accept failed: {error}");
                        continue;
                    }
                };
                let manager = Arc::clone(&manager);
                let sink = sink.clone();
                tokio::spawn(async move {
                    if let Err(error) = manager.accept_one(stream, sink).await {
                        tracing::debug!("TCP broker inbound rejected: {error}");
                    }
                });
            }
        });
    }

    async fn accept_one(
        self: &Arc<Self>,
        stream: TcpStream,
        sink: TopicSink,
    ) -> Result<(), String> {
        tune_tcp_stream(&stream);
        let mut peer_chain: Vec<Vec<u8>> = Vec::new();
        let tls_server = self.tls_server.read().unwrap().clone();
        if self.config.transport == crate::broker::transport::BrokerTransport::TcpTls
            && tls_server.is_none()
        {
            return Err("TCP/TLS server configuration unavailable".to_string());
        }
        let mut stream: BoxedIo = if let Some(server) = tls_server {
            let acceptor = TlsAcceptor::from(server);
            let tls_stream = tokio::time::timeout(CONNECT_TIMEOUT, acceptor.accept(stream))
                .await
                .map_err(|_| "TLS accept timeout".to_string())?
                .map_err(|error| format!("TLS accept: {error}"))?;
            peer_chain = tls_stream
                .get_ref()
                .1
                .peer_certificates()
                .map(|certs| certs.iter().map(|cert| cert.as_ref().to_vec()).collect())
                .unwrap_or_default();
            Box::new(tls_stream)
        } else {
            Box::new(stream)
        };
        let remote =
            tokio::time::timeout(HELLO_TIMEOUT, self.exchange_identity_server(&mut stream))
                .await
                .map_err(|_| "hello timeout".to_string())?
                .map_err(|error| format!("hello: {error}"))?;
        crate::security_config::verify_peer_certificate_chain_der(
            peer_chain.first().map(Vec::as_slice),
            peer_chain.get(1..).unwrap_or(&[]),
            remote.daemon_id,
            "TCP broker server identity",
        )?;
        if !self.hello_compatible(&remote) {
            return Err(format!(
                "profile mismatch from daemon {} transport {}",
                remote.daemon_id,
                remote.transport.as_str()
            ));
        }
        if self.is_tombstoned(remote.daemon_id) {
            return Err("host removed".to_string());
        }
        let role = if remote.bulk {
            TcpRole::Bulk
        } else {
            TcpRole::Control
        };
        let conn = self.connection_from_stream(stream, role);
        let link = self.link(remote.daemon_id);
        if remote.bulk {
            let mut bulk = link.bulk.lock().unwrap();
            if bulk.len() >= self.bulk_streams {
                drop(bulk);
                Self::close_connection(&conn);
                return Err("too many TCP bulk streams".to_string());
            }
            bulk.push(conn.clone());
            drop(bulk);
            self.ensure_reader(remote.daemon_id, conn, sink);
            return Ok(());
        }
        let resolved = self.resolve(&link, remote.daemon_id, conn, TcpOrigin::Inbound)?;
        if !resolved.is_closed() {
            self.ensure_reader(remote.daemon_id, resolved, sink);
        }
        Ok(())
    }

    pub fn spawn_retry(self: &Arc<Self>, host: HostId, addrs: Vec<SocketAddr>) {
        let link = self.link(host);
        let endpoint_changed = {
            let mut current = link.addrs.lock().unwrap();
            let changed = !current.is_empty() && !same_addr_set(&current, &addrs);
            *current = addrs;
            changed
        };
        if endpoint_changed {
            // A restarted peer broker may bind a new ephemeral port while the
            // old control connection is still marked healthy. Drop it so the
            // worker redials the advertised endpoint instead of writing into
            // the previous broker instance.
            let conn = link.conn.lock().unwrap().take();
            if let Some((conn, _)) = conn {
                Self::close_connection(&conn);
            }
            let bulk = std::mem::take(&mut *link.bulk.lock().unwrap());
            for conn in bulk {
                Self::close_connection(&conn);
            }
        }
        if link.retry_spawned.swap(true, Ordering::SeqCst) {
            return;
        }
        let alive = link.alive.clone();
        let manager = Arc::clone(self);
        let worker_link = link;
        tokio::spawn(async move {
            while alive.load(Ordering::SeqCst) {
                let addrs = worker_link.addrs.lock().unwrap().clone();
                if manager.is_connected(host) {
                    manager.ensure_bulk(host, addrs).await;
                    tokio::time::sleep(RETRY_DELAY).await;
                    continue;
                }
                let _ = manager.ensure_connected(host, addrs).await;
                tokio::time::sleep(RETRY_DELAY).await;
            }
        });
    }

    pub fn is_connected(&self, host: HostId) -> bool {
        let link = { self.links.lock().unwrap().get(&host).cloned() };
        link.as_ref()
            .is_some_and(|link| Self::healthy(link).is_some())
    }

    /// Hosts this manager is currently dialing. Inbound connections (including
    /// publisher-session direct links) are excluded so a registry change cannot
    /// tear down a live direct bulk connection.
    pub fn outbound_hosts(&self) -> Vec<HostId> {
        self.links
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(host, link)| link.outbound.load(Ordering::Acquire).then_some(*host))
            .collect()
    }

    /// Drop inbound-only links whose connection has already closed. Publisher
    /// session direct links use this path; without pruning, a fleet that
    /// restarts publisher processes would accumulate dead link entries.
    pub fn prune_closed_inbound(&self) -> usize {
        let mut links = self.links.lock().unwrap();
        let before = links.len();
        links.retain(|_, link| {
            if link.outbound.load(Ordering::Acquire) {
                return true;
            }
            let conn = link.conn.lock().unwrap();
            match conn.as_ref() {
                Some((conn, _)) => !conn.is_closed(),
                None => true,
            }
        });
        before - links.len()
    }

    pub fn remove_host(&self, host: HostId) {
        self.tombstones.lock().unwrap().insert(host);
        let removed = self.links.lock().unwrap().remove(&host);
        if let Some(link) = removed {
            link.alive.store(false, Ordering::SeqCst);
            if let Some((conn, _)) = link.conn.lock().unwrap().take() {
                Self::close_connection(&conn);
            }
            for conn in link.bulk.lock().unwrap().drain(..) {
                Self::close_connection(&conn);
            }
        }
    }

    pub fn reattach_host(&self, host: HostId) {
        self.tombstones.lock().unwrap().remove(&host);
    }

    pub async fn seal_topic(
        &self,
        host: HostId,
        domain_id: u32,
        topic_hash: u64,
        data: &[u8],
    ) -> Result<Vec<u8>, String> {
        match self.config.qkd_message_crypto.as_ref() {
            Some(crypto) => {
                crypto
                    .seal_for_daemon(
                        host,
                        crate::security::WireContext::topic_in_domain(domain_id, topic_hash),
                        data,
                    )
                    .await
            }
            None => crate::security::seal_for_daemon(
                host,
                crate::security::WireContext::topic_in_domain(domain_id, topic_hash),
                data,
            ),
        }
    }

    pub async fn open_topic(
        &self,
        domain_id: u32,
        topic_hash: u64,
        wire: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        let context = crate::security::WireContext::topic_in_domain(domain_id, topic_hash);
        match self.config.qkd_message_crypto.as_ref() {
            Some(crypto) => Ok(crypto.open_wire(wire, context).await?.data),
            None => Ok(crate::security::open_wire(wire, context)?.data),
        }
    }
}

/// Fill a reserved TCP ring span from a buffered prefix followed by the socket.
async fn write_inject_prefix_and_tcp<R: AsyncRead + Unpin>(
    write: &mut crate::broker::bridge::InjectWrite,
    prefix: &[u8],
    reader: &mut R,
    mut remaining: usize,
) -> bool {
    let mut prefix_pos = 0usize;
    for index in 0..write.fragment_count() {
        let Some(fragment) = write.fragment_mut(index) else {
            return false;
        };
        let mut filled = 0usize;
        if prefix_pos < prefix.len() {
            let take = (prefix.len() - prefix_pos).min(fragment.len());
            fragment[..take].copy_from_slice(&prefix[prefix_pos..prefix_pos + take]);
            prefix_pos += take;
            filled += take;
        }
        if filled < fragment.len() {
            let want = (fragment.len() - filled).min(remaining);
            if want > 0 {
                match tokio::time::timeout(
                    STREAM_IDLE_TIMEOUT,
                    reader.read_exact(&mut fragment[filled..filled + want]),
                )
                .await
                {
                    Ok(Ok(_)) => {}
                    Ok(Err(_)) | Err(_) => return false,
                }
                remaining -= want;
                filled += want;
            }
        }
        if filled != fragment.len() {
            return false;
        }
    }
    prefix_pos == prefix.len() && remaining == 0
}

/// Decode a compressed payload straight into a reserved destination ring span.
/// Returns false when the sink cannot reserve the span or the payload is not a
/// valid zstd frame of the declared length; the caller then falls back to the
/// copy-based decode path.
fn inject_compressed(
    sink: &TopicSink,
    domain: u32,
    topic: u64,
    original_len: usize,
    compressed: &[u8],
) -> bool {
    use crate::broker::wire::{
        split_source_meta, SOURCE_META_MAX_HEADER_LEN, SOURCE_QOS_HEADER_LEN,
    };
    let Ok(mut decoder) = zstd::stream::read::Decoder::new(compressed) else {
        return false;
    };
    let probe_len = original_len.min(SOURCE_META_MAX_HEADER_LEN);
    let mut prefix = [0u8; SOURCE_META_MAX_HEADER_LEN];
    let mut filled_prefix = 0usize;
    while filled_prefix < probe_len {
        match std::io::Read::read(&mut decoder, &mut prefix[filled_prefix..probe_len]) {
            Ok(0) => return false,
            Ok(read) => filled_prefix += read,
            Err(_) => return false,
        }
    }
    let (source_qos, source_gid, _) = split_source_meta(&prefix[..filled_prefix]);
    let header_len = if source_gid.is_some() {
        SOURCE_META_MAX_HEADER_LEN
    } else if source_qos.is_some() {
        SOURCE_QOS_HEADER_LEN
    } else {
        0
    };
    let logical_len = original_len - header_len;
    let Some(mut write) = sink.begin_with_meta(domain, topic, logical_len, source_qos, source_gid)
    else {
        return false;
    };
    let mut prefix_pos = header_len;
    let mut total = 0usize;
    for index in 0..write.fragment_count() {
        let Some(fragment) = write.fragment_mut(index) else {
            return false;
        };
        let mut filled = 0usize;
        if prefix_pos < filled_prefix {
            let take = (filled_prefix - prefix_pos).min(fragment.len());
            fragment[..take].copy_from_slice(&prefix[prefix_pos..prefix_pos + take]);
            prefix_pos += take;
            filled += take;
        }
        while filled < fragment.len() {
            match std::io::Read::read(&mut decoder, &mut fragment[filled..]) {
                Ok(0) => break,
                Ok(read) => filled += read,
                Err(_) => return false,
            }
        }
        if filled != fragment.len() {
            return false;
        }
        total += filled;
    }
    if total != logical_len {
        return false;
    }
    let mut trailing = [0u8; 1];
    if !matches!(std::io::Read::read(&mut decoder, &mut trailing), Ok(0)) {
        return false;
    }
    write.commit_if_current().is_some()
}

async fn write_hello(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    hello: &BrokerHello,
) -> Result<(), String> {
    let encoded = encode_broker_hello(hello);
    if encoded.len() > BROKER_HELLO_CAP {
        return Err("broker hello too large".to_string());
    }
    stream
        .write_all(&(encoded.len() as u32).to_be_bytes())
        .await
        .map_err(|error| error.to_string())?;
    stream
        .write_all(&encoded)
        .await
        .map_err(|error| error.to_string())?;
    stream.flush().await.map_err(|error| error.to_string())
}

async fn read_hello(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
) -> Result<BrokerHello, String> {
    let mut length = [0u8; 4];
    stream
        .read_exact(&mut length)
        .await
        .map_err(|error| error.to_string())?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > BROKER_HELLO_CAP {
        return Err("invalid broker hello length".to_string());
    }
    let mut encoded = vec![0u8; length];
    stream
        .read_exact(&mut encoded)
        .await
        .map_err(|error| error.to_string())?;
    decode_broker_hello(&encoded).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::transport::BrokerTransport;

    fn config(id: u64) -> BrokerConfig {
        BrokerConfig {
            local_daemon_id: id,
            local_domains: &[0],
            security_mode: crate::security_mode::SecurityMode::Classic,
            cipher: crate::security_mode::QuicCipher::Aes256Gcm,
            qkd_message_crypto: None,
            transport: BrokerTransport::TcpTls,
            bulk: false,
        }
    }

    #[test]
    fn transport_is_tcp_tls() {
        assert_eq!(config(1).transport, BrokerTransport::TcpTls);
    }

    #[test]
    fn same_addr_set_ignores_order_and_duplicates() {
        let a: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:2".parse().unwrap();
        assert!(same_addr_set(&[a, b], &[b, a]));
        assert!(same_addr_set(&[a, a, b], &[b, a]));
        assert!(!same_addr_set(&[a], &[b]));
        assert!(!same_addr_set(&[], &[a]));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn topic_frame_crosses_plaintext_link() {
        let mut a_config = config(1);
        a_config.transport = BrokerTransport::TcpPlain;
        let mut b_config = config(2);
        b_config.transport = BrokerTransport::TcpPlain;
        let a = TcpLinkManager::bind(0, a_config).await.unwrap();
        let b = TcpLinkManager::bind(0, b_config).await.unwrap();
        let a_addr = a.local_addr().unwrap();
        let b_addr = b.local_addr().unwrap();
        let (tx_b, mut rx_b) = tokio::sync::mpsc::unbounded_channel();
        b.spawn_accept_with_topic_sink(Arc::new(move |domain, topic, data: &[u8]| {
            let _ = tx_b.send(TopicFrame {
                domain_id: domain,
                topic_hash: topic,
                data: data.to_vec(),
            });
        }));
        a.spawn_retry(2, vec![b_addr]);
        b.spawn_retry(1, vec![a_addr]);
        for _ in 0..100 {
            if a.is_connected(2) && b.is_connected(1) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        a.send_topic_mode(
            2,
            &TopicFrame {
                domain_id: 0,
                topic_hash: 0x51,
                data: vec![7u8; 64 * 1024],
            },
            false,
        )
        .await
        .unwrap();
        let frame = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
            .await
            .expect("plaintext frame timeout")
            .expect("plaintext frame channel closed");
        assert_eq!(frame.topic_hash, 0x51);
        assert_eq!(frame.data.len(), 64 * 1024);
    }

    struct DirectReceiver {
        bridge: Arc<Mutex<crate::broker::bridge::RingBridge>>,
    }

    impl crate::broker::link::TopicReceiver for DirectReceiver {
        fn deliver(&self, domain: u32, topic: u64, data: &[u8]) {
            self.deliver_with_meta(domain, topic, data, None, None);
        }

        fn deliver_with_qos(
            &self,
            domain: u32,
            topic: u64,
            data: &[u8],
            source_qos: Option<crate::types::SourceQos>,
        ) {
            self.deliver_with_meta(domain, topic, data, source_qos, None);
        }

        fn deliver_with_meta(
            &self,
            domain: u32,
            topic: u64,
            data: &[u8],
            source_qos: Option<crate::types::SourceQos>,
            source_gid: Option<[u8; 16]>,
        ) {
            crate::broker::bridge::wait_for_ring_space(&self.bridge, domain, topic, data.len());
            self.bridge
                .lock()
                .unwrap()
                .inject_no_wait_with_meta(domain, topic, data, source_qos, source_gid);
        }

        fn begin(
            &self,
            domain: u32,
            topic: u64,
            total: usize,
        ) -> Option<crate::broker::bridge::InjectWrite> {
            self.begin_with_meta(domain, topic, total, None, None)
        }

        fn begin_with_qos(
            &self,
            domain: u32,
            topic: u64,
            total: usize,
            source_qos: Option<crate::types::SourceQos>,
        ) -> Option<crate::broker::bridge::InjectWrite> {
            self.begin_with_meta(domain, topic, total, source_qos, None)
        }

        fn begin_with_meta(
            &self,
            domain: u32,
            topic: u64,
            total: usize,
            source_qos: Option<crate::types::SourceQos>,
            source_gid: Option<[u8; 16]>,
        ) -> Option<crate::broker::bridge::InjectWrite> {
            self.bridge
                .lock()
                .unwrap()
                .begin_inject_with_meta(domain, topic, total, source_qos, source_gid)
        }
    }

    fn incompressible(len: usize) -> Vec<u8> {
        let mut state = 0x9e37_79b9u32;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                (state >> 24) as u8
            })
            .collect()
    }

    async fn managers(transport: BrokerTransport) -> (Arc<TcpLinkManager>, Arc<TcpLinkManager>) {
        let mut a_config = config(1);
        a_config.transport = transport;
        let mut b_config = config(2);
        b_config.transport = transport;
        let a = TcpLinkManager::bind(0, a_config).await.unwrap();
        let b = TcpLinkManager::bind(0, b_config).await.unwrap();
        (a, b)
    }

    async fn connect_managers(a: &Arc<TcpLinkManager>, b: &Arc<TcpLinkManager>) {
        let a_addr = a.local_addr().unwrap();
        let b_addr = b.local_addr().unwrap();
        a.spawn_retry(2, vec![b_addr]);
        b.spawn_retry(1, vec![a_addr]);
        for _ in 0..100 {
            if a.is_connected(2) && b.is_connected(1) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(a.is_connected(2), "a did not connect to b");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn plaintext_frame_is_read_directly_into_ring() {
        use crate::broker::bridge::{RingBridge, TopicKind};

        let mut a_config = config(1);
        a_config.transport = BrokerTransport::TcpPlain;
        let mut b_config = config(2);
        b_config.transport = BrokerTransport::TcpPlain;
        let a = TcpLinkManager::bind(0, a_config).await.unwrap();
        let b = TcpLinkManager::bind(0, b_config).await.unwrap();
        let a_addr = a.local_addr().unwrap();
        let b_addr = b.local_addr().unwrap();

        let name = format!("broker_tcp_direct_{}", std::process::id());
        let ring = Arc::new(crate::local::LocalPubSub::new(&name, 8, 128, false).unwrap());
        let bridge = Arc::new(Mutex::new(RingBridge::new(Box::new(|_, _, _, _, _| {}))));
        bridge.lock().unwrap().reconcile(&[RingBridge::interest(
            0,
            0x71,
            TopicKind::PubSub,
            8,
            128,
            false,
            Some(name),
            Vec::new(),
        )]);
        b.spawn_accept_with_topic_sink(Arc::new(DirectReceiver {
            bridge: bridge.clone(),
        }));
        a.spawn_retry(2, vec![b_addr]);
        b.spawn_retry(1, vec![a_addr]);
        for _ in 0..100 {
            if a.is_connected(2) && b.is_connected(1) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(a.is_connected(2), "a did not connect to b");

        // 200 bytes spans two slots, exercising the in-place fragment path.
        let payload: Vec<u8> = (0..200).map(|i| (i % 251) as u8).collect();
        a.send_topic_mode(
            2,
            &TopicFrame {
                domain_id: 0,
                topic_hash: 0x71,
                data: payload.clone(),
            },
            false,
        )
        .await
        .unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut out = vec![0u8; 256];
        loop {
            match ring.receive(0, &mut out) {
                Ok(len) => {
                    assert_eq!(&out[..len], payload.as_slice());
                    break;
                }
                Err(_) if std::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(error) => panic!("direct ring read timed out: {error}"),
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn plaintext_large_frame_is_read_directly_into_ring() {
        use crate::broker::bridge::{RingBridge, TopicKind};

        let (a, b) = managers(BrokerTransport::TcpPlain).await;
        let name = format!("broker_tcp_direct_large_{}", std::process::id());
        let ring = Arc::new(crate::local::LocalPubSub::new(&name, 16, 8192, false).unwrap());
        let bridge = Arc::new(Mutex::new(RingBridge::new(Box::new(|_, _, _, _, _| {}))));
        bridge.lock().unwrap().reconcile(&[RingBridge::interest(
            0,
            0x75,
            TopicKind::PubSub,
            16,
            8192,
            false,
            Some(name),
            Vec::new(),
        )]);
        b.spawn_accept_with_topic_sink(Arc::new(DirectReceiver {
            bridge: bridge.clone(),
        }));
        connect_managers(&a, &b).await;

        // High-entropy data stays uncompressed and spans eight ring slots,
        // forcing several in-place fragment reads.
        let payload = incompressible(64 * 1024);
        a.send_topic_mode(
            2,
            &TopicFrame {
                domain_id: 0,
                topic_hash: 0x75,
                data: payload.clone(),
            },
            false,
        )
        .await
        .unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut out = vec![0u8; payload.len()];
        loop {
            match ring.receive(0, &mut out) {
                Ok(len) => {
                    assert_eq!(len, payload.len());
                    assert_eq!(&out[..len], payload.as_slice());
                    break;
                }
                Err(_) if std::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(error) => panic!("large direct ring read timed out: {error}"),
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn tls_frame_is_read_directly_into_ring() {
        use crate::broker::bridge::{RingBridge, TopicKind};

        let (a, b) = managers(BrokerTransport::TcpTls).await;
        let name = format!("broker_tcp_tls_direct_{}", std::process::id());
        let ring = Arc::new(crate::local::LocalPubSub::new(&name, 8, 128, false).unwrap());
        let bridge = Arc::new(Mutex::new(RingBridge::new(Box::new(|_, _, _, _, _| {}))));
        bridge.lock().unwrap().reconcile(&[RingBridge::interest(
            0,
            0x72,
            TopicKind::PubSub,
            8,
            128,
            false,
            Some(name),
            Vec::new(),
        )]);
        b.spawn_accept_with_topic_sink(Arc::new(DirectReceiver {
            bridge: bridge.clone(),
        }));
        connect_managers(&a, &b).await;

        let payload: Vec<u8> = (0..200).map(|i| (i % 251) as u8).collect();
        a.send_topic_mode(
            2,
            &TopicFrame {
                domain_id: 0,
                topic_hash: 0x72,
                data: payload.clone(),
            },
            false,
        )
        .await
        .unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut out = vec![0u8; 256];
        loop {
            match ring.receive(0, &mut out) {
                Ok(len) => {
                    assert_eq!(&out[..len], payload.as_slice());
                    break;
                }
                Err(_) if std::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(error) => panic!("TLS direct ring read timed out: {error}"),
            }
        }
    }

    #[derive(Clone, Default)]
    struct CountingReceiver {
        begins: Arc<AtomicUsize>,
        delivers: Arc<AtomicUsize>,
    }

    impl crate::broker::link::TopicReceiver for CountingReceiver {
        fn deliver(&self, _domain: u32, _topic: u64, _data: &[u8]) {
            self.delivers.fetch_add(1, Ordering::Relaxed);
        }

        fn begin(
            &self,
            _domain: u32,
            _topic: u64,
            _total: usize,
        ) -> Option<crate::broker::bridge::InjectWrite> {
            self.begins.fetch_add(1, Ordering::Relaxed);
            None
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn cross_domain_frame_does_not_reach_the_sink() {
        let (a, b) = managers(BrokerTransport::TcpPlain).await;
        let receiver = CountingReceiver::default();
        b.spawn_accept_with_topic_sink(Arc::new(receiver.clone()));
        connect_managers(&a, &b).await;

        a.send_topic_mode(
            2,
            &TopicFrame {
                domain_id: 9,
                topic_hash: 0x76,
                data: b"dropped".to_vec(),
            },
            false,
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(receiver.begins.load(Ordering::Relaxed), 0);
        assert_eq!(receiver.delivers.load(Ordering::Relaxed), 0);

        a.send_topic_mode(
            2,
            &TopicFrame {
                domain_id: 0,
                topic_hash: 0x76,
                data: b"kept".to_vec(),
            },
            false,
        )
        .await
        .unwrap();
        for _ in 0..100 {
            if receiver.delivers.load(Ordering::Relaxed) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(receiver.delivers.load(Ordering::Relaxed), 1);
        assert_eq!(
            receiver.begins.load(Ordering::Relaxed),
            1,
            "sink begin is attempted once for an allowed frame"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn compressed_frame_is_decompressed_and_injected() {
        use crate::broker::bridge::{RingBridge, TopicKind};

        let mut manager_config = config(2);
        manager_config.transport = BrokerTransport::TcpPlain;
        let manager = TcpLinkManager::bind(0, manager_config).await.unwrap();
        let name = format!("broker_tcp_compressed_{}", std::process::id());
        let ring = Arc::new(crate::local::LocalPubSub::new(&name, 16, 8192, false).unwrap());
        let bridge = Arc::new(Mutex::new(RingBridge::new(Box::new(|_, _, _, _, _| {}))));
        bridge.lock().unwrap().reconcile(&[RingBridge::interest(
            0,
            0x78,
            TopicKind::PubSub,
            16,
            8192,
            false,
            Some(name),
            Vec::new(),
        )]);
        let sink: TopicSink = Arc::new(DirectReceiver {
            bridge: bridge.clone(),
        });

        // Build a compressed wire payload directly so the test does not depend
        // on the process-wide QAXON_COMPRESSION setting.
        let payload = vec![0u8; 64 * 1024];
        let compressed = zstd::bulk::compress(&payload, 1).unwrap();
        let mut wire = Vec::with_capacity(5 + compressed.len());
        wire.push(1);
        wire.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        wire.extend_from_slice(&compressed);

        manager
            .handle_topic_frame(
                TopicFrame {
                    domain_id: 0,
                    topic_hash: 0x78,
                    data: wire,
                },
                &sink,
            )
            .await;

        let mut out = vec![0u8; payload.len()];
        let n = ring.receive(0, &mut out).unwrap();
        assert_eq!(n, payload.len());
        assert_eq!(out, payload);
    }

    #[test]
    fn compressed_payload_is_injected_directly_into_ring() {
        use crate::broker::bridge::{RingBridge, TopicKind};

        let name = format!("broker_tcp_compressed_direct_{}", std::process::id());
        let ring = Arc::new(crate::local::LocalPubSub::new(&name, 16, 8192, false).unwrap());
        let bridge = Arc::new(Mutex::new(RingBridge::new(Box::new(|_, _, _, _, _| {}))));
        bridge.lock().unwrap().reconcile(&[RingBridge::interest(
            0,
            0x79,
            TopicKind::PubSub,
            16,
            8192,
            false,
            Some(name),
            Vec::new(),
        )]);
        let sink: TopicSink = Arc::new(DirectReceiver {
            bridge: bridge.clone(),
        });

        let payload = vec![0u8; 64 * 1024];
        let compressed = zstd::bulk::compress(&payload, 1).unwrap();
        assert!(inject_compressed(
            &sink,
            0,
            0x79,
            payload.len(),
            &compressed
        ));

        let mut out = vec![0u8; payload.len()];
        let n = ring.receive(0, &mut out).unwrap();
        assert_eq!(n, payload.len());
        assert_eq!(out, payload);
    }

    #[test]
    fn compressed_payload_strips_and_applies_source_qos() {
        use crate::broker::bridge::{RingBridge, TopicKind};

        let name = format!("broker_tcp_compressed_qos_{}", std::process::id());
        let ring = Arc::new(crate::local::LocalPubSub::new(&name, 16, 8192, false).unwrap());
        let bridge = Arc::new(Mutex::new(RingBridge::new(Box::new(|_, _, _, _, _| {}))));
        bridge.lock().unwrap().reconcile(&[RingBridge::interest(
            0,
            0x7b,
            TopicKind::PubSub,
            16,
            8192,
            false,
            Some(name),
            Vec::new(),
        )]);
        let sink: TopicSink = Arc::new(DirectReceiver {
            bridge: bridge.clone(),
        });

        let qos = crate::types::SourceQos {
            tag: crate::types::SOURCE_QOS_VALID
                | crate::types::SOURCE_QOS_RELIABLE
                | crate::types::SOURCE_QOS_TRANSIENT_LOCAL,
            deadline_ns: 250_000_000,
            lifespan_ns: 5_000_000_000,
            lease_ns: 750_000_000,
        };
        let gid = [0x2bu8; 16];
        let payload = vec![0u8; 2048];
        let wrapped = crate::broker::wire::wrap_source_meta(&payload, Some(qos), Some(gid));
        let compressed = zstd::bulk::compress(&wrapped, 1).unwrap();
        assert!(inject_compressed(
            &sink,
            0,
            0x7b,
            wrapped.len(),
            &compressed
        ));

        let mut out = vec![0u8; payload.len()];
        let n = ring.receive(0, &mut out).unwrap();
        assert_eq!(n, payload.len());
        assert_eq!(out, payload);
        assert_eq!(ring.source_qos_at(0), Some(qos));
        assert_eq!(ring.source_gid_at(0), Some(gid));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn plaintext_link_preserves_source_qos_for_raw_and_compressed_frames() {
        use crate::broker::bridge::{RingBridge, TopicKind};

        let mut a_config = config(1);
        a_config.transport = BrokerTransport::TcpPlain;
        let mut b_config = config(2);
        b_config.transport = BrokerTransport::TcpPlain;
        let a = TcpLinkManager::bind(0, a_config).await.unwrap();
        let b = TcpLinkManager::bind(0, b_config).await.unwrap();
        let name = format!("broker_tcp_link_qos_{}", std::process::id());
        let ring = Arc::new(crate::local::LocalPubSub::new(&name, 8, 8192, false).unwrap());
        let bridge = Arc::new(Mutex::new(RingBridge::new(Box::new(|_, _, _, _, _| {}))));
        bridge.lock().unwrap().reconcile(&[RingBridge::interest(
            0,
            0x7c,
            TopicKind::PubSub,
            8,
            8192,
            false,
            Some(name),
            Vec::new(),
        )]);
        b.spawn_accept_with_topic_sink(Arc::new(DirectReceiver {
            bridge: bridge.clone(),
        }));
        connect_managers(&a, &b).await;

        let qos = crate::types::SourceQos {
            tag: crate::types::SOURCE_QOS_VALID | crate::types::SOURCE_QOS_RELIABLE,
            deadline_ns: u64::MAX,
            lifespan_ns: 1_000_000_000,
            lease_ns: u64::MAX,
        };
        let gid = [0x4du8; 16];
        let frames = [b"raw qos payload".to_vec(), vec![0u8; 2048]];
        for payload in &frames {
            let data =
                crate::broker::wire::wrap_source_meta(payload, Some(qos), Some(gid)).into_owned();
            a.send_topic_mode(
                2,
                &TopicFrame {
                    domain_id: 0,
                    topic_hash: 0x7c,
                    data,
                },
                false,
            )
            .await
            .unwrap();
        }

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut out = vec![0u8; 8192];
        for (seq, payload) in frames.iter().enumerate() {
            loop {
                match ring.receive(seq as u64, &mut out) {
                    Ok(len) => {
                        assert_eq!(&out[..len], payload.as_slice());
                        assert_eq!(ring.source_qos_at(seq as u64), Some(qos));
                        assert_eq!(ring.source_gid_at(seq as u64), Some(gid));
                        break;
                    }
                    Err(_) if std::time::Instant::now() < deadline => {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    Err(error) => panic!("QoS frame timed out: {error}"),
                }
            }
        }
    }

    #[test]
    fn malformed_compressed_payload_falls_back_without_publishing() {
        use crate::broker::bridge::{RingBridge, TopicKind};

        let name = format!("broker_tcp_compressed_bad_{}", std::process::id());
        let ring = Arc::new(crate::local::LocalPubSub::new(&name, 8, 128, false).unwrap());
        let bridge = Arc::new(Mutex::new(RingBridge::new(Box::new(|_, _, _, _, _| {}))));
        bridge.lock().unwrap().reconcile(&[RingBridge::interest(
            0,
            0x7a,
            TopicKind::PubSub,
            8,
            128,
            false,
            Some(name),
            Vec::new(),
        )]);
        let sink: TopicSink = Arc::new(DirectReceiver {
            bridge: bridge.clone(),
        });

        assert!(!inject_compressed(&sink, 0, 0x7a, 128, b"not a zstd frame"));
        let mut out = vec![0u8; 128];
        assert!(
            ring.receive(0, &mut out).is_err(),
            "a failed decode must not publish a partial span"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn empty_frame_does_not_desynchronize_the_stream() {
        use crate::broker::bridge::{RingBridge, TopicKind};

        let (a, b) = managers(BrokerTransport::TcpPlain).await;
        let name = format!("broker_tcp_empty_direct_{}", std::process::id());
        let ring = Arc::new(crate::local::LocalPubSub::new(&name, 8, 64, false).unwrap());
        let bridge = Arc::new(Mutex::new(RingBridge::new(Box::new(|_, _, _, _, _| {}))));
        bridge.lock().unwrap().reconcile(&[RingBridge::interest(
            0,
            0x74,
            TopicKind::PubSub,
            8,
            64,
            false,
            Some(name),
            Vec::new(),
        )]);
        b.spawn_accept_with_topic_sink(Arc::new(DirectReceiver {
            bridge: bridge.clone(),
        }));
        connect_managers(&a, &b).await;

        a.send_topic_mode(
            2,
            &TopicFrame {
                domain_id: 0,
                topic_hash: 0x74,
                data: Vec::new(),
            },
            false,
        )
        .await
        .unwrap();
        a.send_topic_mode(
            2,
            &TopicFrame {
                domain_id: 0,
                topic_hash: 0x74,
                data: b"after".to_vec(),
            },
            false,
        )
        .await
        .unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut out = vec![0u8; 64];
        loop {
            match ring.receive(1, &mut out) {
                Ok(len) => {
                    assert_eq!(&out[..len], b"after");
                    break;
                }
                Err(_) if std::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(error) => panic!("frame after empty payload timed out: {error}"),
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn large_frame_crosses_striped_bulk_connections() {
        // The production default is one bulk stream; this test specifically
        // exercises the opt-in striped path.
        std::env::set_var("QAXON_TCP_BULK_STREAMS", "4");
        let a = TcpLinkManager::bind(0, config(1)).await.unwrap();
        let b = TcpLinkManager::bind(0, config(2)).await.unwrap();
        std::env::remove_var("QAXON_TCP_BULK_STREAMS");
        let a_addr = a.local_addr().unwrap();
        let b_addr = b.local_addr().unwrap();
        let (tx_b, mut rx_b) = tokio::sync::mpsc::unbounded_channel();
        b.spawn_accept_with_topic_sink(Arc::new(move |domain, topic, data: &[u8]| {
            let _ = tx_b.send(TopicFrame {
                domain_id: domain,
                topic_hash: topic,
                data: data.to_vec(),
            });
        }));
        a.spawn_retry(2, vec![b_addr]);
        b.spawn_retry(1, vec![a_addr]);
        for _ in 0..200 {
            if a.is_connected(2)
                && a.link(2)
                    .bulk
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|conn| !conn.is_closed())
                    .count()
                    >= 2
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let count = a
            .link(2)
            .bulk
            .lock()
            .unwrap()
            .iter()
            .filter(|conn| !conn.is_closed())
            .count();
        assert!(count >= 2, "bulk connections not established: {count}");
        let payload: Vec<u8> = (0..1024 * 1024).map(|i| (i % 251) as u8).collect();
        a.send_topic_mode(
            2,
            &TopicFrame {
                domain_id: 0,
                topic_hash: 0x61,
                data: payload.clone(),
            },
            false,
        )
        .await
        .unwrap();
        let frame = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
            .await
            .expect("striped frame timeout")
            .expect("striped frame channel closed");
        assert_eq!(frame.topic_hash, 0x61);
        assert_eq!(frame.data, payload);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn topic_frame_crosses_tcp_tls_link() {
        let a = TcpLinkManager::bind(0, config(1)).await.unwrap();
        let b = TcpLinkManager::bind(0, config(2)).await.unwrap();
        let a_addr = a.local_addr().unwrap();
        let b_addr = b.local_addr().unwrap();
        let (tx_a, mut rx_a) = tokio::sync::mpsc::unbounded_channel();
        let (tx_b, mut rx_b) = tokio::sync::mpsc::unbounded_channel();
        a.spawn_accept_with_topic_sink(Arc::new(move |domain, topic, data: &[u8]| {
            let _ = tx_a.send(TopicFrame {
                domain_id: domain,
                topic_hash: topic,
                data: data.to_vec(),
            });
        }));
        b.spawn_accept_with_topic_sink(Arc::new(move |domain, topic, data: &[u8]| {
            let _ = tx_b.send(TopicFrame {
                domain_id: domain,
                topic_hash: topic,
                data: data.to_vec(),
            });
        }));
        a.spawn_retry(2, vec![b_addr]);
        b.spawn_retry(1, vec![a_addr]);
        for _ in 0..100 {
            if a.is_connected(2) && b.is_connected(1) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(a.is_connected(2), "a did not connect to b");
        assert!(b.is_connected(1), "b did not connect to a");

        a.send_topic_mode(
            2,
            &TopicFrame {
                domain_id: 0,
                topic_hash: 0x42,
                data: b"tcp tls payload".to_vec(),
            },
            false,
        )
        .await
        .unwrap();
        let frame = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
            .await
            .expect("tcp frame timeout")
            .expect("tcp frame channel closed");
        assert_eq!(frame.domain_id, 0);
        assert_eq!(frame.topic_hash, 0x42);
        assert_eq!(frame.data, b"tcp tls payload");

        b.send_topic_mode(
            1,
            &TopicFrame {
                domain_id: 0,
                topic_hash: 0x43,
                data: b"reverse payload".to_vec(),
            },
            false,
        )
        .await
        .unwrap();
        let frame = tokio::time::timeout(Duration::from_secs(2), rx_a.recv())
            .await
            .expect("reverse tcp frame timeout")
            .expect("reverse tcp frame channel closed");
        assert_eq!(frame.topic_hash, 0x43);
        assert_eq!(frame.data, b"reverse payload");
    }
}
