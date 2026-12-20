//! Direct session paths that bypass the local broker hop.
//!
//! The legacy large-frame path sends from a publisher session to a remote
//! broker, which still owns injection into the subscriber ring. The opt-in
//! session listener additionally accepts direct topic frames and service
//! request/response envelopes from a remote publisher or client and writes
//! them into the existing local rings. TCP/TLS and QUIC are supported; QUIC
//! keeps one unidirectional stream per peer and direction for successive
//! frames. Any failure falls back to the normal SHM/broker path.

use std::collections::HashMap;
use std::io::{IoSlice, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use quinn::{Endpoint, TokioRuntime};
use rustls::StreamOwned;
use tokio::runtime::Runtime;

use crate::broker::hello::{
    decode_broker_hello, encode_broker_hello, BrokerHello, GATEWAY_VERSION,
};
use crate::broker::link::usable_addrs;
use crate::broker::registry::{broker_hosts_shm_name, ShmBrokerHosts};
use crate::broker::transport::BrokerTransport;
use crate::broker::wire::{
    split_source_meta, wrap_source_meta, MAX_FRAME_PAYLOAD, SOURCE_META_MAX_HEADER_LEN,
    SOURCE_QOS_HEADER_LEN,
};
use crate::local::LocalPubSub;
use crate::security_mode::{QuicCipher, SecurityMode};
use crate::types::{SourceQos, TopicHash};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const FRAME_READ_TIMEOUT: Duration = Duration::from_secs(30);
const HELLO_CAP: usize = 64 * 1024;

trait DirectStream: Read + Write + Send {
    fn peer_chain(&self) -> Vec<Vec<u8>> {
        Vec::new()
    }
}
impl DirectStream for TcpStream {}

struct TlsClientDirectStream(StreamOwned<rustls::ClientConnection, TcpStream>);

impl Read for TlsClientDirectStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for TlsClientDirectStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

impl DirectStream for TlsClientDirectStream {
    fn peer_chain(&self) -> Vec<Vec<u8>> {
        self.0
            .conn
            .peer_certificates()
            .map(|certs| certs.iter().map(|cert| cert.as_ref().to_vec()).collect())
            .unwrap_or_default()
    }
}

struct TlsServerDirectStream(StreamOwned<rustls::ServerConnection, TcpStream>);

impl Read for TlsServerDirectStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for TlsServerDirectStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

impl DirectStream for TlsServerDirectStream {
    fn peer_chain(&self) -> Vec<Vec<u8>> {
        self.0
            .conn
            .peer_certificates()
            .map(|certs| certs.iter().map(|cert| cert.as_ref().to_vec()).collect())
            .unwrap_or_default()
    }
}

/// What kind of direct delivery the caller is attempting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DirectKind {
    Topic,
    ServiceRequest,
    ServiceResponse,
}

impl DirectKind {
    pub(crate) fn is_service(self) -> bool {
        self != Self::Topic
    }
}

/// Parse `QAXON_DIRECT_SERVICE`, treating an empty value (as passed by
/// container templates) as unset.
fn direct_service_env() -> Option<bool> {
    std::env::var("QAXON_DIRECT_SERVICE")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .map(|value| value != "0")
}

/// Per-process direct-path configuration. The environment is read once so the
/// publish hot path never parses strings or locks `environ`.
pub(crate) struct DirectConfig {
    pub threshold: usize,
    pub transport: BrokerTransport,
    /// Direct delivery has no acknowledgment/retry; keep reliable topics on
    /// the broker path unless the operator explicitly accepts that risk.
    pub allow_reliable: bool,
    /// Whether remote subscriber sessions advertise and accept direct frames.
    pub session_direct: bool,
    /// Legacy large-frame direct path (requires the broker bulk link off).
    pub bulk_direct: bool,
    /// Direct service request/response path. TCP/TLS/QUIC direct streams are
    /// reliable, so this is allowed while the broker bulk link is enabled.
    pub service_direct: bool,
}

impl DirectConfig {
    pub fn from_env() -> Option<Self> {
        // QKD stays on the broker path; classic mode can opt into direct paths
        // and still uses mTLS credentials when configured.
        if SecurityMode::from_env().ok()? != SecurityMode::Classic {
            return None;
        }
        let transport = BrokerTransport::from_env().ok()?;
        let service = direct_service_env();
        let session_direct = std::env::var("QAXON_DIRECT_SESSION").ok().as_deref() == Some("1")
            || service == Some(true);
        let bulk_direct = transport != BrokerTransport::Quic
            && std::env::var("QAXON_BROKER_QUIC_BULK").ok().as_deref() == Some("0")
            && std::env::var("QAXON_DIRECT_BULK").ok().as_deref() != Some("0");
        let service_direct = service.unwrap_or(session_direct);
        if !bulk_direct && !service_direct {
            return None;
        }
        let threshold = std::env::var("QAXON_DIRECT_BULK_THRESHOLD")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(256 * 1024);
        let allow_reliable =
            std::env::var("QAXON_DIRECT_BULK_RELIABLE").ok().as_deref() == Some("1");
        Some(Self {
            threshold,
            transport,
            allow_reliable,
            session_direct,
            bulk_direct,
            service_direct,
        })
    }

    /// Whether a direct route may bypass the broker for this topic.
    pub fn allows(&self, route: &DirectRoute, service: bool) -> bool {
        service || !route.reliable || self.allow_reliable
    }
}

/// Cached remote route for a direct-capable topic, invalidated by the discovery
/// graph generation.
#[derive(Clone)]
pub(crate) struct DirectRoute {
    pub generation: u64,
    pub has_local: bool,
    pub hosts: Arc<[u64]>,
    pub peers: Arc<[DirectPeer]>,
    /// At least one compatible remote subscription requested RELIABLE QoS.
    /// Direct delivery has no acknowledgment, so this route is disabled unless
    /// the operator explicitly allows reliable direct traffic.
    pub reliable: bool,
}

/// Transport/security settings shared by the session-direct listener and
/// sender. `QAXON_DIRECT_SESSION=1` opts in; the default keeps every session
/// off the open-listener path.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DirectSessionConfig {
    pub transport: BrokerTransport,
    pub security_mode: SecurityMode,
    pub cipher: QuicCipher,
}

impl DirectSessionConfig {
    pub fn from_env() -> Option<Self> {
        if std::env::var("QAXON_DIRECT_SESSION").ok().as_deref() != Some("1")
            && direct_service_env() != Some(true)
        {
            return None;
        }
        let transport = BrokerTransport::from_env().ok()?;
        if transport.ensure_allowed().is_err() {
            return None;
        }
        let security_mode = SecurityMode::from_env().ok()?;
        if security_mode != SecurityMode::Classic {
            return None;
        }
        let cipher = QuicCipher::from_env().ok()?;
        Some(Self {
            transport,
            security_mode,
            cipher,
        })
    }

    fn tls_client(self) -> Result<Option<Arc<rustls::ClientConfig>>, String> {
        if self.transport != BrokerTransport::TcpTls {
            return Ok(None);
        }
        crate::quic_transport::configure_tcp_client_for_daemon(None).map(Some)
    }

    fn tls_server(self) -> Result<Option<Arc<rustls::ServerConfig>>, String> {
        if self.transport != BrokerTransport::TcpTls {
            return Ok(None);
        }
        let (cert, key) = crate::quic_transport::generate_self_signed_certs();
        crate::quic_transport::configure_tcp_server(cert, key).map(Some)
    }

    fn quic_client(self) -> Result<quinn::ClientConfig, String> {
        if self.transport != BrokerTransport::Quic {
            return Err("session direct QUIC requires the QUIC transport".to_string());
        }
        crate::quic_transport::configure_client_for_daemon(None)
    }

    fn quic_server(self) -> Result<quinn::ServerConfig, String> {
        if self.transport != BrokerTransport::Quic {
            return Err("session direct QUIC requires the QUIC transport".to_string());
        }
        let (cert, key) = crate::quic_transport::generate_self_signed_certs();
        crate::quic_transport::configure_server(cert, key)
    }
}

fn tls_source_fingerprint() -> Result<Option<[u8; 32]>, String> {
    crate::security_config::tls_source_fingerprint(None)
}

fn direct_tls_reauth_due(last: &Mutex<Option<Instant>>) -> bool {
    let Some(interval) = crate::security_config::tls_reauth_interval() else {
        return false;
    };
    let mut last = last.lock().unwrap();
    let due = last.is_none_or(|time| time.elapsed() >= interval);
    if due {
        *last = Some(Instant::now());
    }
    due
}

type PublisherCache = Mutex<HashMap<TopicHash, (u64, bool)>>;

/// One remote subscriber session that can receive a topic directly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DirectPeer {
    /// Host daemon id, used to avoid double-sending through the broker path.
    pub host: u64,
    /// Remote session node id; also the connection key.
    pub node_id: u64,
    /// Authenticated discovery enclave path for this node (empty/unknown = "/").
    pub enclave: String,
    pub addrs: Vec<[u8; 4]>,
    pub port: u16,
}

/// Select at most one direct peer per host. Hosts with several matching
/// subscriber sessions stay on the broker path, which fans out once per host
/// instead of duplicating the frame across connections.
pub(crate) fn select_direct_targets(
    peers: Vec<DirectPeer>,
    broker_hosts: Vec<u64>,
) -> (Vec<DirectPeer>, Vec<u64>) {
    use std::collections::{HashMap, HashSet};

    let mut per_host: HashMap<u64, usize> = HashMap::new();
    let mut with_endpoint: HashSet<u64> = HashSet::new();
    for peer in &peers {
        *per_host.entry(peer.host).or_default() += 1;
        if peer.port != 0 && !peer.addrs.is_empty() {
            with_endpoint.insert(peer.host);
        }
    }
    let direct_hosts: HashSet<u64> = per_host
        .into_iter()
        .filter_map(|(host, count)| (count == 1 && with_endpoint.contains(&host)).then_some(host))
        .collect();
    let peers = peers
        .into_iter()
        .filter(|peer| direct_hosts.contains(&peer.host))
        .collect();
    let hosts = broker_hosts
        .into_iter()
        .filter(|host| !direct_hosts.contains(host))
        .collect();
    (peers, hosts)
}

/// Select direct peers for a service request or response.
///
/// A service request must execute on exactly one host, and a response must
/// reach every matching client host. Sessions on the same host share the
/// service ring, so one injection per host reaches every local server or
/// client. Direct delivery is still all-or-nothing: if any required host has
/// no direct-capable session, the caller falls back to the SHM/broker path for
/// every host. Sending to a subset would silently starve a client or execute a
/// request twice.
pub(crate) fn select_service_direct_targets(
    peers: Vec<DirectPeer>,
    target_hosts: Vec<u64>,
    request: bool,
) -> Vec<DirectPeer> {
    let targets: Vec<u64> = if request {
        target_hosts.into_iter().min().into_iter().collect()
    } else {
        target_hosts
    };
    if targets.is_empty() {
        return Vec::new();
    }
    let mut per_host: HashMap<u64, Vec<DirectPeer>> = HashMap::new();
    for peer in peers {
        per_host.entry(peer.host).or_default().push(peer);
    }
    let mut selected = Vec::with_capacity(targets.len());
    for host in targets {
        let Some(mut host_peers) = per_host.remove(&host) else {
            return Vec::new();
        };
        let Some(index) = host_peers
            .iter()
            .position(|peer| peer.port != 0 && !peer.addrs.is_empty())
        else {
            return Vec::new();
        };
        selected.push(host_peers.remove(index));
    }
    selected
}

pub struct DirectBulk {
    local_node_id: u64,
    domain_id: u32,
    transport: BrokerTransport,
    security_mode: SecurityMode,
    cipher: QuicCipher,
    registry: Arc<ShmBrokerHosts>,
    tls_client: Mutex<Option<Arc<rustls::ClientConfig>>>,
    tls_fingerprint: Mutex<Option<Option<[u8; 32]>>>,
    tls_disabled: AtomicBool,
    last_tls_reauth: Mutex<Option<Instant>>,
    connections: Mutex<HashMap<u64, Box<dyn DirectStream>>>,
    debug: bool,
}

impl DirectBulk {
    pub fn new(
        local_node_id: u64,
        domain_id: u32,
        transport: BrokerTransport,
    ) -> Result<Self, String> {
        if transport == BrokerTransport::Quic {
            return Err("direct bulk requires a TCP transport".to_string());
        }
        transport.ensure_allowed()?;
        let security_mode = SecurityMode::from_env()?;
        if security_mode == SecurityMode::Qkd {
            return Err("QKD is not supported on the direct TCP path".to_string());
        }
        let cipher = QuicCipher::from_env()?;
        let registry = Arc::new(
            ShmBrokerHosts::open_or_create(&broker_hosts_shm_name(), 256)
                .map_err(|error| format!("open broker registry: {error}"))?,
        );
        let initial_fingerprint = if transport == BrokerTransport::TcpTls {
            Some(tls_source_fingerprint()?)
        } else {
            None
        };
        let tls_client = if transport == BrokerTransport::TcpTls {
            Some(crate::quic_transport::configure_tcp_client_for_daemon(
                None,
            )?)
        } else {
            None
        };
        Ok(Self {
            local_node_id,
            domain_id,
            transport,
            security_mode,
            cipher,
            registry,
            tls_client: Mutex::new(tls_client),
            tls_fingerprint: Mutex::new(initial_fingerprint),
            tls_disabled: AtomicBool::new(false),
            last_tls_reauth: Mutex::new(Some(Instant::now())),
            connections: Mutex::new(HashMap::new()),
            debug: std::env::var("QAXON_TCP_DEBUG").ok().as_deref() == Some("1"),
        })
    }

    fn refresh_tls(&self) -> Result<(), String> {
        if self.transport != BrokerTransport::TcpTls {
            return Ok(());
        }
        if direct_tls_reauth_due(&self.last_tls_reauth) {
            self.connections.lock().unwrap().clear();
        }
        let current = tls_source_fingerprint()?;
        let mut state = self.tls_fingerprint.lock().unwrap();
        if *state == Some(current) {
            if self.tls_disabled.load(Ordering::Acquire) {
                return Err("direct TCP/TLS client configuration unavailable".into());
            }
            return Ok(());
        }
        let previous = *state;
        *state = Some(current);
        self.connections.lock().unwrap().clear();
        match current {
            Some(_) => match crate::quic_transport::configure_tcp_client_for_daemon(None) {
                Ok(client) => {
                    *self.tls_client.lock().unwrap() = Some(client);
                    self.tls_disabled.store(false, Ordering::Release);
                    Ok(())
                }
                Err(error) => {
                    *self.tls_client.lock().unwrap() = None;
                    self.tls_disabled.store(true, Ordering::Release);
                    crate::security_config::audit_event("tls_reload_rejected", &error);
                    Err(error)
                }
            },
            None => {
                if matches!(previous, Some(Some(_))) {
                    *self.tls_client.lock().unwrap() = None;
                    self.tls_disabled.store(true, Ordering::Release);
                    let error = "TLS material removed at runtime; direct TCP connections disabled"
                        .to_string();
                    crate::security_config::audit_event("tls_reload_rejected", &error);
                    Err(error)
                } else {
                    Ok(())
                }
            }
        }
    }

    pub fn send(
        &self,
        hosts: &[u64],
        domain_id: u32,
        topic_hash: u64,
        data: &[u8],
    ) -> Result<(), String> {
        self.send_with_qos(hosts, domain_id, topic_hash, data, None, None)
    }

    pub fn send_with_qos(
        &self,
        hosts: &[u64],
        domain_id: u32,
        topic_hash: u64,
        data: &[u8],
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) -> Result<(), String> {
        self.refresh_tls()?;
        let wrapped = wrap_source_meta(data, source_qos, source_gid);
        let data: &[u8] = &wrapped;
        let debug = self.debug;
        let mut delivered = 0usize;
        let mut last_error = "no direct bulk host".to_string();
        for host in hosts {
            match self.send_one(*host, domain_id, topic_hash, data) {
                Ok(()) => {
                    delivered += 1;
                    if debug {
                        eprintln!("qaxon_broker[tcp]: direct host={host} sent");
                    }
                }
                Err(error) => {
                    // One stale host (for example the old daemon after a
                    // restart) must not hide the replacement host. Drop the
                    // broken connection and keep trying the remaining hosts.
                    if debug {
                        eprintln!("qaxon_broker[tcp]: direct host={host} failed: {error}");
                    }
                    self.connections.lock().unwrap().remove(host);
                    last_error = error;
                }
            }
        }
        if delivered > 0 {
            Ok(())
        } else {
            Err(last_error)
        }
    }

    fn send_one(
        &self,
        host: u64,
        domain_id: u32,
        topic_hash: u64,
        data: &[u8],
    ) -> Result<(), String> {
        let mut connections = self.connections.lock().unwrap();
        if let std::collections::hash_map::Entry::Vacant(entry) = connections.entry(host) {
            entry.insert(self.connect(host)?);
        }
        let stream = connections
            .get_mut(&host)
            .ok_or_else(|| "direct connection missing".to_string())?;
        if let Err(error) = write_topic_frame(&mut **stream, domain_id, topic_hash, data) {
            connections.remove(&host);
            return Err(error);
        }
        Ok(())
    }

    fn connect(&self, host: u64) -> Result<Box<dyn DirectStream>, String> {
        let record = self
            .registry
            .find(host)
            .ok_or_else(|| format!("no broker record for host {host}"))?;
        if record.transport != self.transport {
            return Err(format!(
                "broker transport mismatch for host {host}: {} vs {}",
                record.transport.as_str(),
                self.transport.as_str()
            ));
        }
        let addrs = usable_addrs(&record.addrs, record.broker_port);
        let mut stream: Box<dyn DirectStream> = self.connect_addr(&addrs)?;
        let hello = BrokerHello {
            gateway_version: GATEWAY_VERSION,
            daemon_id: self.local_node_id,
            domains: vec![self.domain_id],
            security_mode: self.security_mode,
            cipher: self.cipher,
            transport: self.transport,
            bulk: false,
        };
        write_hello(&mut *stream, &hello)?;
        let remote = read_hello(&mut *stream)?;
        if remote.gateway_version != GATEWAY_VERSION
            || remote.daemon_id != host
            || remote.transport != self.transport
            || remote.security_mode != self.security_mode
            || remote.cipher != self.cipher
        {
            return Err("direct broker profile mismatch".to_string());
        }
        let peer_chain = stream.peer_chain();
        crate::security_config::verify_peer_certificate_chain_der(
            peer_chain.first().map(Vec::as_slice),
            peer_chain.get(1..).unwrap_or(&[]),
            host,
            "direct bulk server identity",
        )?;
        Ok(stream)
    }

    fn connect_addr(&self, addrs: &[SocketAddr]) -> Result<Box<dyn DirectStream>, String> {
        let mut last = "no broker address".to_string();
        for addr in addrs {
            let stream = match TcpStream::connect_timeout(addr, CONNECT_TIMEOUT) {
                Ok(stream) => stream,
                Err(error) => {
                    last = format!("connect {addr}: {error}");
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
            let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
            let socket = socket2::SockRef::from(&stream);
            let _ = socket.set_send_buffer_size(4 * 1024 * 1024);
            let _ = socket.set_recv_buffer_size(4 * 1024 * 1024);
            let tls_client = self.tls_client.lock().unwrap().clone();
            if self.transport == BrokerTransport::TcpTls && tls_client.is_none() {
                return Err("direct TCP/TLS client configuration unavailable".into());
            }
            if let Some(client) = tls_client.as_ref() {
                let server_name = rustls_pki_types::ServerName::try_from(
                    crate::security_config::tls_server_name(),
                )
                .map_err(|_| "invalid TLS server name".to_string())?
                .to_owned();
                let connection = match rustls::ClientConnection::new(client.clone(), server_name) {
                    Ok(connection) => connection,
                    Err(error) => return Err(format!("TLS client setup: {error}")),
                };
                return Ok(Box::new(TlsClientDirectStream(StreamOwned::new(
                    connection, stream,
                ))));
            }
            return Ok(Box::new(stream));
        }
        Err(last)
    }
}

/// Persistent direct connections to remote subscriber sessions.
pub(crate) struct TcpDirectSessionSender {
    local_node_id: u64,
    domain_id: u32,
    config: DirectSessionConfig,
    tls_client: Mutex<Option<Arc<rustls::ClientConfig>>>,
    tls_fingerprint: Mutex<Option<Option<[u8; 32]>>>,
    tls_disabled: AtomicBool,
    last_tls_reauth: Mutex<Option<Instant>>,
    connections: Mutex<HashMap<u64, Box<dyn DirectStream>>>,
}

impl TcpDirectSessionSender {
    pub fn new(
        local_node_id: u64,
        domain_id: u32,
        config: DirectSessionConfig,
    ) -> Result<Self, String> {
        if config.transport == BrokerTransport::Quic {
            return Err("session direct requires a TCP transport".to_string());
        }
        config.transport.ensure_allowed()?;
        if config.security_mode != SecurityMode::Classic {
            return Err("session direct requires classic security".to_string());
        }
        crate::quic_transport::install_quic_crypto();
        let initial_fingerprint = if config.transport == BrokerTransport::TcpTls {
            Some(tls_source_fingerprint()?)
        } else {
            None
        };
        Ok(Self {
            local_node_id,
            domain_id,
            config,
            tls_client: Mutex::new(config.tls_client()?),
            tls_fingerprint: Mutex::new(initial_fingerprint),
            tls_disabled: AtomicBool::new(false),
            last_tls_reauth: Mutex::new(Some(Instant::now())),
            connections: Mutex::new(HashMap::new()),
        })
    }

    fn refresh_tls(&self) -> Result<(), String> {
        if self.config.transport != BrokerTransport::TcpTls {
            return Ok(());
        }
        if direct_tls_reauth_due(&self.last_tls_reauth) {
            self.connections.lock().unwrap().clear();
        }
        let current = tls_source_fingerprint()?;
        let mut state = self.tls_fingerprint.lock().unwrap();
        if *state == Some(current) {
            if self.tls_disabled.load(Ordering::Acquire) {
                return Err("direct TCP/TLS client configuration unavailable".into());
            }
            return Ok(());
        }
        let previous = *state;
        *state = Some(current);
        self.connections.lock().unwrap().clear();
        match current {
            Some(_) => match crate::quic_transport::configure_tcp_client_for_daemon(None) {
                Ok(client) => {
                    *self.tls_client.lock().unwrap() = Some(client);
                    self.tls_disabled.store(false, Ordering::Release);
                    Ok(())
                }
                Err(error) => {
                    *self.tls_client.lock().unwrap() = None;
                    self.tls_disabled.store(true, Ordering::Release);
                    crate::security_config::audit_event("tls_reload_rejected", &error);
                    Err(error)
                }
            },
            None => {
                if matches!(previous, Some(Some(_))) {
                    *self.tls_client.lock().unwrap() = None;
                    self.tls_disabled.store(true, Ordering::Release);
                    let error = "TLS material removed at runtime; direct TCP connections disabled"
                        .to_string();
                    crate::security_config::audit_event("tls_reload_rejected", &error);
                    Err(error)
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Deliver one frame to every peer. Returns `Ok` when at least one peer
    /// accepted it; failing peers are dropped from the connection cache and
    /// retried on the next publish.
    pub fn send_with_qos(
        &self,
        peers: &[DirectPeer],
        topic_hash: u64,
        data: &[u8],
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) -> Result<(), String> {
        self.refresh_tls()?;
        let wrapped = wrap_source_meta(data, source_qos, source_gid);
        let data: &[u8] = &wrapped;
        let mut delivered = 0usize;
        let mut last_error = "no direct session peer".to_string();
        for peer in peers {
            match self.send_one(peer, topic_hash, data) {
                Ok(()) => delivered += 1,
                Err(error) => {
                    self.connections.lock().unwrap().remove(&peer.node_id);
                    last_error = error;
                }
            }
        }
        if delivered > 0 {
            Ok(())
        } else {
            Err(last_error)
        }
    }

    /// Deliver to all peers or report failure. Connections are established
    /// before the first write so a connect failure falls back before any host
    /// sees a partial service frame.
    pub fn send_all_with_qos(
        &self,
        peers: &[DirectPeer],
        topic_hash: u64,
        data: &[u8],
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) -> Result<(), String> {
        self.refresh_tls()?;
        let wrapped = wrap_source_meta(data, source_qos, source_gid);
        let data: &[u8] = &wrapped;
        for peer in peers {
            let mut connections = self.connections.lock().unwrap();
            if let std::collections::hash_map::Entry::Vacant(entry) =
                connections.entry(peer.node_id)
            {
                entry.insert(self.connect(peer)?);
            }
        }
        for peer in peers {
            let mut connections = self.connections.lock().unwrap();
            let stream = connections
                .get_mut(&peer.node_id)
                .ok_or_else(|| "direct session connection missing".to_string())?;
            if let Err(error) = write_topic_frame(&mut **stream, self.domain_id, topic_hash, data) {
                connections.remove(&peer.node_id);
                return Err(error);
            }
        }
        Ok(())
    }

    fn send_one(&self, peer: &DirectPeer, topic_hash: u64, data: &[u8]) -> Result<(), String> {
        let mut connections = self.connections.lock().unwrap();
        if let std::collections::hash_map::Entry::Vacant(entry) = connections.entry(peer.node_id) {
            entry.insert(self.connect(peer)?);
        }
        let stream = connections
            .get_mut(&peer.node_id)
            .ok_or_else(|| "direct session connection missing".to_string())?;
        write_topic_frame(&mut **stream, self.domain_id, topic_hash, data)
    }

    fn connect(&self, peer: &DirectPeer) -> Result<Box<dyn DirectStream>, String> {
        if peer.port == 0 || peer.addrs.is_empty() {
            return Err(format!("session {} has no direct endpoint", peer.node_id));
        }
        let addrs: Vec<SocketAddr> = peer
            .addrs
            .iter()
            .filter(|addr| **addr != [0u8; 4])
            .map(|addr| SocketAddr::new(IpAddr::V4(Ipv4Addr::from(*addr)), peer.port))
            .collect();
        let mut last = "no session address".to_string();
        for addr in addrs {
            let stream = match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
                Ok(stream) => stream,
                Err(error) => {
                    last = format!("connect {addr}: {error}");
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
            let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
            let socket = socket2::SockRef::from(&stream);
            let _ = socket.set_send_buffer_size(4 * 1024 * 1024);
            let _ = socket.set_recv_buffer_size(4 * 1024 * 1024);
            let tls_client = self.tls_client.lock().unwrap().clone();
            if self.config.transport == BrokerTransport::TcpTls && tls_client.is_none() {
                return Err("direct TCP/TLS client configuration unavailable".into());
            }
            let mut stream: Box<dyn DirectStream> = if let Some(client) = tls_client.as_ref() {
                let server_name = rustls_pki_types::ServerName::try_from(
                    crate::security_config::tls_server_name(),
                )
                .map_err(|_| "invalid TLS server name".to_string())?
                .to_owned();
                let connection = rustls::ClientConnection::new(client.clone(), server_name)
                    .map_err(|error| format!("TLS client setup: {error}"))?;
                Box::new(TlsClientDirectStream(StreamOwned::new(connection, stream)))
            } else {
                Box::new(stream)
            };
            let hello = BrokerHello {
                gateway_version: GATEWAY_VERSION,
                daemon_id: self.local_node_id,
                domains: vec![self.domain_id],
                security_mode: self.config.security_mode,
                cipher: self.config.cipher,
                transport: self.config.transport,
                bulk: false,
            };
            write_hello(&mut *stream, &hello)?;
            let remote = read_hello(&mut *stream)?;
            if remote.gateway_version != GATEWAY_VERSION
                || remote.daemon_id != peer.node_id
                || remote.transport != self.config.transport
                || remote.security_mode != self.config.security_mode
                || remote.cipher != self.config.cipher
                || !remote.domains.contains(&self.domain_id)
            {
                return Err(format!("direct session {} profile mismatch", peer.node_id));
            }
            let peer_chain = stream.peer_chain();
            crate::security_config::verify_direct_peer_certificate_chain_der(
                peer_chain.first().map(Vec::as_slice),
                peer_chain.get(1..).unwrap_or(&[]),
                peer.host,
                Some(&peer.enclave),
                "direct session server identity",
            )?;
            return Ok(stream);
        }
        Err(last)
    }
}

/// Persistent direct connections to remote subscriber sessions over QUIC.
///
/// One bidirectional stream carries the HELLO exchange. Each peer then keeps
/// one unidirectional stream for successive frames; reusing it avoids a stream
/// setup per service call while preserving frame order, and a write error on
/// the stream is what triggers broker fallback.
pub(crate) struct QuicDirectSessionSender {
    local_node_id: u64,
    domain_id: u32,
    config: DirectSessionConfig,
    endpoint: Endpoint,
    runtime: Option<Runtime>,
    client_config: Mutex<quinn::ClientConfig>,
    tls_fingerprint: Mutex<Option<Option<[u8; 32]>>>,
    tls_disabled: AtomicBool,
    last_tls_reauth: Mutex<Option<Instant>>,
    connections: Mutex<HashMap<u64, quinn::Connection>>,
    streams: Mutex<HashMap<u64, quinn::SendStream>>,
    connect_lock: Mutex<()>,
    send_lock: Mutex<()>,
}

impl QuicDirectSessionSender {
    pub fn new(
        local_node_id: u64,
        domain_id: u32,
        config: DirectSessionConfig,
    ) -> Result<Self, String> {
        if config.transport != BrokerTransport::Quic {
            return Err("session direct QUIC requires the QUIC transport".to_string());
        }
        if config.security_mode != SecurityMode::Classic {
            return Err("session direct requires classic security".to_string());
        }
        crate::quic_transport::install_quic_crypto();
        let socket = UdpSocket::bind(("0.0.0.0", 0))
            .map_err(|error| format!("bind session direct QUIC socket: {error}"))?;
        // One worker keeps the endpoint driver alive for keep-alives and ACKs
        // between blocking sends. The caller still drives the send future.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|error| error.to_string())?;
        let client_config = config.quic_client()?;
        let initial_fingerprint = Some(tls_source_fingerprint()?);
        let endpoint = {
            let _guard = runtime.enter();
            Endpoint::new(
                crate::quic_transport::endpoint_config(),
                None,
                socket,
                Arc::new(TokioRuntime),
            )
            .map_err(|error| format!("create session direct QUIC endpoint: {error}"))?
        };
        Ok(Self {
            local_node_id,
            domain_id,
            config,
            endpoint,
            runtime: Some(runtime),
            client_config: Mutex::new(client_config),
            tls_fingerprint: Mutex::new(initial_fingerprint),
            tls_disabled: AtomicBool::new(false),
            last_tls_reauth: Mutex::new(Some(Instant::now())),
            connections: Mutex::new(HashMap::new()),
            streams: Mutex::new(HashMap::new()),
            connect_lock: Mutex::new(()),
            send_lock: Mutex::new(()),
        })
    }

    fn refresh_tls(&self) -> Result<(), String> {
        if direct_tls_reauth_due(&self.last_tls_reauth) {
            self.streams.lock().unwrap().clear();
            let connections = std::mem::take(&mut *self.connections.lock().unwrap());
            for (_, connection) in connections {
                connection.close(0u32.into(), b"TLS periodic reauthentication");
            }
        }
        let current = tls_source_fingerprint()?;
        let mut state = self.tls_fingerprint.lock().unwrap();
        if *state == Some(current) {
            if self.tls_disabled.load(Ordering::Acquire) {
                return Err("direct QUIC client configuration unavailable".into());
            }
            return Ok(());
        }
        let previous = *state;
        *state = Some(current);
        self.streams.lock().unwrap().clear();
        let connections = std::mem::take(&mut *self.connections.lock().unwrap());
        for (_, connection) in connections {
            connection.close(0u32.into(), b"TLS credentials changed");
        }
        match current {
            Some(_) => match self.config.quic_client() {
                Ok(client) => {
                    *self.client_config.lock().unwrap() = client;
                    self.tls_disabled.store(false, Ordering::Release);
                    Ok(())
                }
                Err(error) => {
                    self.tls_disabled.store(true, Ordering::Release);
                    crate::security_config::audit_event("tls_reload_rejected", &error);
                    Err(error)
                }
            },
            None => {
                if matches!(previous, Some(Some(_))) {
                    self.tls_disabled.store(true, Ordering::Release);
                    let error = "TLS material removed at runtime; direct QUIC connections disabled"
                        .to_string();
                    crate::security_config::audit_event("tls_reload_rejected", &error);
                    Err(error)
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Deliver one frame to every peer. Returns `Ok` when at least one peer
    /// accepted it; failing peers are dropped from the connection cache and
    /// retried on the next publish.
    pub fn send_with_qos(
        &self,
        peers: &[DirectPeer],
        topic_hash: u64,
        data: &[u8],
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) -> Result<(), String> {
        let wrapped = wrap_source_meta(data, source_qos, source_gid);
        let data: &[u8] = &wrapped;
        // Sends on one session are serialized so the caller can drive the
        // current connection state and the stream map without interleaving.
        let _guard = self.send_lock.lock().unwrap();
        self.refresh_tls()?;
        let mut delivered = 0usize;
        let mut last_error = "no direct session peer".to_string();
        for peer in peers {
            match self.send_one(peer, topic_hash, data) {
                Ok(()) => delivered += 1,
                Err(error) => {
                    self.drop_peer(peer.node_id);
                    last_error = error;
                }
            }
        }
        if delivered > 0 {
            Ok(())
        } else {
            Err(last_error)
        }
    }

    /// Deliver to all peers or report failure. Connections and streams are
    /// established before the first write so a connect failure falls back
    /// before any host sees a partial service frame.
    pub fn send_all_with_qos(
        &self,
        peers: &[DirectPeer],
        topic_hash: u64,
        data: &[u8],
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) -> Result<(), String> {
        let wrapped = wrap_source_meta(data, source_qos, source_gid);
        let data: &[u8] = &wrapped;
        let _guard = self.send_lock.lock().unwrap();
        self.refresh_tls()?;
        let mut prepared = Vec::with_capacity(peers.len());
        for peer in peers {
            match self.connection(peer) {
                Ok(connection) => {
                    if let Err(error) = self.open_stream(peer, &connection) {
                        self.drop_peer(peer.node_id);
                        return Err(error);
                    }
                    prepared.push((peer, connection));
                }
                Err(error) => {
                    self.drop_peer(peer.node_id);
                    return Err(error);
                }
            }
        }
        for (peer, connection) in prepared {
            if let Err(error) = self.write_one(peer, &connection, topic_hash, data) {
                self.drop_peer(peer.node_id);
                return Err(error);
            }
        }
        Ok(())
    }

    fn send_one(&self, peer: &DirectPeer, topic_hash: u64, data: &[u8]) -> Result<(), String> {
        let connection = self.connection(peer)?;
        self.write_one(peer, &connection, topic_hash, data)
    }

    fn drop_peer(&self, node_id: u64) {
        self.streams.lock().unwrap().remove(&node_id);
        self.connections.lock().unwrap().remove(&node_id);
    }

    fn open_stream(&self, peer: &DirectPeer, connection: &quinn::Connection) -> Result<(), String> {
        if self.streams.lock().unwrap().contains_key(&peer.node_id) {
            return Ok(());
        }
        let runtime = self
            .runtime
            .as_ref()
            .ok_or_else(|| "session direct QUIC runtime is shut down".to_string())?;
        let stream = runtime.block_on(async {
            tokio::time::timeout(IO_TIMEOUT, connection.open_uni())
                .await
                .map_err(|_| "session direct stream open timed out".to_string())?
                .map_err(|error| format!("session direct stream open: {error}"))
        })?;
        self.streams.lock().unwrap().insert(peer.node_id, stream);
        Ok(())
    }

    fn write_one(
        &self,
        peer: &DirectPeer,
        connection: &quinn::Connection,
        topic_hash: u64,
        data: &[u8],
    ) -> Result<(), String> {
        self.open_stream(peer, connection)?;
        let runtime = self
            .runtime
            .as_ref()
            .ok_or_else(|| "session direct QUIC runtime is shut down".to_string())?;
        let mut streams = self.streams.lock().unwrap();
        let stream = streams
            .get_mut(&peer.node_id)
            .ok_or_else(|| "session direct stream missing".to_string())?;
        let write = runtime.block_on(async {
            tokio::time::timeout(
                IO_TIMEOUT,
                write_topic_frame_stream(stream, self.domain_id, topic_hash, data),
            )
            .await
            .map_err(|_| "session direct frame write timed out".to_string())?
        });
        if let Err(error) = write {
            streams.remove(&peer.node_id);
            return Err(error);
        }
        Ok(())
    }

    fn connection(&self, peer: &DirectPeer) -> Result<quinn::Connection, String> {
        if let Some(connection) = self.connections.lock().unwrap().get(&peer.node_id).cloned() {
            if connection.close_reason().is_none() {
                return Ok(connection);
            }
            self.connections.lock().unwrap().remove(&peer.node_id);
            self.streams.lock().unwrap().remove(&peer.node_id);
        }
        // Serialize connection setup so a burst of service calls to the same
        // peer does not open several handshakes that immediately go idle.
        let _guard = self.connect_lock.lock().unwrap();
        if let Some(connection) = self.connections.lock().unwrap().get(&peer.node_id).cloned() {
            if connection.close_reason().is_none() {
                return Ok(connection);
            }
            self.connections.lock().unwrap().remove(&peer.node_id);
            self.streams.lock().unwrap().remove(&peer.node_id);
        }
        let connection = self.connect(peer)?;
        self.connections
            .lock()
            .unwrap()
            .insert(peer.node_id, connection.clone());
        Ok(connection)
    }

    fn connect(&self, peer: &DirectPeer) -> Result<quinn::Connection, String> {
        if peer.port == 0 || peer.addrs.is_empty() {
            return Err(format!("session {} has no direct endpoint", peer.node_id));
        }
        let addrs: Vec<SocketAddr> = peer
            .addrs
            .iter()
            .filter(|addr| **addr != [0u8; 4])
            .map(|addr| SocketAddr::new(IpAddr::V4(Ipv4Addr::from(*addr)), peer.port))
            .collect();
        if addrs.is_empty() {
            return Err(format!("session {} has no usable address", peer.node_id));
        }
        let runtime = self
            .runtime
            .as_ref()
            .ok_or_else(|| "session direct QUIC runtime is shut down".to_string())?;
        let hello = BrokerHello {
            gateway_version: GATEWAY_VERSION,
            daemon_id: self.local_node_id,
            domains: vec![self.domain_id],
            security_mode: self.config.security_mode,
            cipher: self.config.cipher,
            transport: self.config.transport,
            bulk: false,
        };
        let client_config = self.client_config.lock().unwrap().clone();
        if self.tls_disabled.load(Ordering::Acquire) {
            return Err("direct QUIC client configuration unavailable".into());
        }
        let mut last = "no session address".to_string();
        for addr in addrs {
            let result =
                runtime.block_on(async {
                    let connecting = self
                        .endpoint
                        .connect_with(
                            client_config.clone(),
                            addr,
                            &crate::security_config::tls_server_name(),
                        )
                        .map_err(|error| format!("connect {addr}: {error}"))?;
                    let connection = tokio::time::timeout(CONNECT_TIMEOUT, connecting)
                        .await
                        .map_err(|_| format!("connect {addr}: timed out"))?
                        .map_err(|error| format!("connect {addr}: {error}"))?;
                    let handshake = async {
                        let (mut send, mut recv) = connection
                            .open_bi()
                            .await
                            .map_err(|error| format!("session direct handshake: {error}"))?;
                        write_hello_async(&mut send, &hello).await?;
                        send.finish()
                            .map_err(|error| format!("session direct handshake: {error}"))?;
                        let remote = read_hello_async(&mut recv).await?;
                        if remote.gateway_version != GATEWAY_VERSION
                            || remote.daemon_id != peer.node_id
                            || remote.transport != self.config.transport
                            || remote.security_mode != self.config.security_mode
                            || remote.cipher != self.config.cipher
                            || !remote.domains.contains(&self.domain_id)
                        {
                            return Err(format!(
                                "direct session {} profile mismatch",
                                peer.node_id
                            ));
                        }
                        Ok(())
                    };
                    match tokio::time::timeout(CONNECT_TIMEOUT, handshake).await {
                        Ok(Ok(())) => {
                            if let Err(error) =
                                crate::security_config::verify_direct_quic_peer_identity(
                                    &connection,
                                    peer.host,
                                    Some(&peer.enclave),
                                    "direct session server identity",
                                )
                            {
                                connection.close(0u32.into(), b"peer identity mismatch");
                                Err(error)
                            } else {
                                Ok(connection)
                            }
                        }
                        Ok(Err(error)) => {
                            connection.close(0u32.into(), b"handshake rejected");
                            Err(error)
                        }
                        Err(_) => {
                            connection.close(0u32.into(), b"handshake timeout");
                            Err(format!("session direct handshake to {addr} timed out"))
                        }
                    }
                });
            match result {
                Ok(connection) => return Ok(connection),
                Err(error) => last = error,
            }
        }
        Err(last)
    }
}

impl Drop for QuicDirectSessionSender {
    fn drop(&mut self) {
        self.endpoint.close(0u32.into(), b"session sender shutdown");
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_timeout(Duration::from_millis(200));
        }
    }
}

/// Transport-selected direct session sender.
pub(crate) enum DirectSessionSender {
    Tcp(TcpDirectSessionSender),
    Quic(Box<QuicDirectSessionSender>),
}

impl DirectSessionSender {
    pub fn new(
        local_node_id: u64,
        domain_id: u32,
        config: DirectSessionConfig,
    ) -> Result<Self, String> {
        match config.transport {
            BrokerTransport::Quic => Ok(Self::Quic(Box::new(QuicDirectSessionSender::new(
                local_node_id,
                domain_id,
                config,
            )?))),
            BrokerTransport::TcpTls | BrokerTransport::TcpPlain => Ok(Self::Tcp(
                TcpDirectSessionSender::new(local_node_id, domain_id, config)?,
            )),
        }
    }

    /// Deliver one frame to every peer.
    pub fn send_with_qos(
        &self,
        peers: &[DirectPeer],
        topic_hash: u64,
        data: &[u8],
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) -> Result<(), String> {
        match self {
            Self::Tcp(sender) => {
                sender.send_with_qos(peers, topic_hash, data, source_qos, source_gid)
            }
            Self::Quic(sender) => {
                sender.send_with_qos(peers, topic_hash, data, source_qos, source_gid)
            }
        }
    }

    /// Deliver to all peers or report failure.
    pub fn send_all_with_qos(
        &self,
        peers: &[DirectPeer],
        topic_hash: u64,
        data: &[u8],
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) -> Result<(), String> {
        match self {
            Self::Tcp(sender) => {
                sender.send_all_with_qos(peers, topic_hash, data, source_qos, source_gid)
            }
            Self::Quic(sender) => {
                sender.send_all_with_qos(peers, topic_hash, data, source_qos, source_gid)
            }
        }
    }
}

pub(crate) struct TcpDirectListener {
    port: u16,
    stop: Arc<AtomicBool>,
    sockets: Arc<Mutex<HashMap<u64, TcpStream>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl TcpDirectListener {
    pub fn start_with_config(
        local_node_id: u64,
        domain_id: u32,
        subscriptions: Arc<Mutex<HashMap<TopicHash, Arc<LocalPubSub>>>>,
        config: DirectSessionConfig,
        shm: Option<Arc<crate::daemon::discovery_shm::ShmDiscovery>>,
    ) -> Result<Self, String> {
        crate::quic_transport::install_quic_crypto();
        let listener = TcpListener::bind(("0.0.0.0", 0))
            .map_err(|error| format!("bind session direct listener: {error}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|error| error.to_string())?;
        let port = listener
            .local_addr()
            .map_err(|error| error.to_string())?
            .port();
        let tls_server = config.tls_server()?;
        let initial_tls_fingerprint = if config.transport == BrokerTransport::TcpTls {
            Some(tls_source_fingerprint()?)
        } else {
            None
        };
        let local_hello = BrokerHello {
            gateway_version: GATEWAY_VERSION,
            daemon_id: local_node_id,
            domains: vec![domain_id],
            security_mode: config.security_mode,
            cipher: config.cipher,
            transport: config.transport,
            bulk: false,
        };
        let stop = Arc::new(AtomicBool::new(false));
        let sockets = Arc::new(Mutex::new(HashMap::new()));
        let next_id = Arc::new(AtomicU64::new(1));
        let publisher_cache = shm.as_ref().map(|_| Arc::new(Mutex::new(HashMap::new())));
        let thread = {
            let stop = stop.clone();
            let sockets = sockets.clone();
            let next_id = next_id.clone();
            let publisher_cache = publisher_cache.clone();
            std::thread::Builder::new()
                .name("qaxon-session-direct".into())
                .spawn(move || {
                    direct_accept_loop(
                        listener,
                        config,
                        tls_server,
                        initial_tls_fingerprint,
                        local_hello,
                        domain_id,
                        subscriptions,
                        stop,
                        sockets,
                        next_id,
                        shm,
                        publisher_cache,
                    )
                })
                .map_err(|error| error.to_string())?
        };
        Ok(Self {
            port,
            stop,
            sockets,
            thread: Some(thread),
        })
    }
}

impl Drop for TcpDirectListener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        for (_, socket) in self.sockets.lock().unwrap().drain() {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Transport-selected per-session direct receiver.
pub(crate) enum DirectListener {
    Tcp(TcpDirectListener),
    Quic(QuicDirectListener),
}

impl DirectListener {
    pub fn start(
        local_node_id: u64,
        domain_id: u32,
        subscriptions: Arc<Mutex<HashMap<TopicHash, Arc<LocalPubSub>>>>,
    ) -> Option<Self> {
        let config = DirectSessionConfig::from_env()?;
        let shm = crate::daemon::discovery_shm::ShmDiscovery::open(
            &crate::daemon::discovery_shm::shm_name(),
        )
        .ok()
        .map(Arc::new);
        Self::start_with_config(local_node_id, domain_id, subscriptions, config, shm).ok()
    }

    pub fn start_with_config(
        local_node_id: u64,
        domain_id: u32,
        subscriptions: Arc<Mutex<HashMap<TopicHash, Arc<LocalPubSub>>>>,
        config: DirectSessionConfig,
        shm: Option<Arc<crate::daemon::discovery_shm::ShmDiscovery>>,
    ) -> Result<Self, String> {
        match config.transport {
            BrokerTransport::Quic => Ok(Self::Quic(QuicDirectListener::start_with_config(
                local_node_id,
                domain_id,
                subscriptions,
                config,
                shm,
            )?)),
            BrokerTransport::TcpTls | BrokerTransport::TcpPlain => {
                Ok(Self::Tcp(TcpDirectListener::start_with_config(
                    local_node_id,
                    domain_id,
                    subscriptions,
                    config,
                    shm,
                )?))
            }
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Tcp(listener) => listener.port,
            Self::Quic(listener) => listener.port,
        }
    }
}

/// Per-session QUIC receiver. A bidirectional stream carries the same HELLO
/// profile as the broker, and each subsequent unidirectional stream carries a
/// sequence of topic frames.
pub(crate) struct QuicDirectListener {
    port: u16,
    endpoint: Endpoint,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl QuicDirectListener {
    fn start_with_config(
        local_node_id: u64,
        domain_id: u32,
        subscriptions: Arc<Mutex<HashMap<TopicHash, Arc<LocalPubSub>>>>,
        config: DirectSessionConfig,
        shm: Option<Arc<crate::daemon::discovery_shm::ShmDiscovery>>,
    ) -> Result<Self, String> {
        if config.transport != BrokerTransport::Quic {
            return Err("session direct QUIC requires the QUIC transport".to_string());
        }
        if config.security_mode != SecurityMode::Classic {
            return Err("session direct requires classic security".to_string());
        }
        crate::quic_transport::install_quic_crypto();
        let server_config = config.quic_server()?;
        let socket = UdpSocket::bind(("0.0.0.0", 0))
            .map_err(|error| format!("bind session direct QUIC listener: {error}"))?;
        let port = socket
            .local_addr()
            .map_err(|error| error.to_string())?
            .port();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| error.to_string())?;
        let endpoint = {
            let _guard = runtime.enter();
            Endpoint::new(
                crate::quic_transport::endpoint_config(),
                Some(server_config),
                socket,
                Arc::new(TokioRuntime),
            )
            .map_err(|error| format!("create session direct QUIC listener: {error}"))?
        };
        let local_hello = BrokerHello {
            gateway_version: GATEWAY_VERSION,
            daemon_id: local_node_id,
            domains: vec![domain_id],
            security_mode: config.security_mode,
            cipher: config.cipher,
            transport: config.transport,
            bulk: false,
        };
        let stop = Arc::new(AtomicBool::new(false));
        let publisher_cache = shm.as_ref().map(|_| Arc::new(Mutex::new(HashMap::new())));
        let thread = {
            let endpoint = endpoint.clone();
            let stop = stop.clone();
            let publisher_cache = publisher_cache.clone();
            std::thread::Builder::new()
                .name("qaxon-session-direct-quic".into())
                .spawn(move || {
                    runtime.block_on(quic_direct_accept_loop(
                        endpoint,
                        config,
                        local_hello,
                        domain_id,
                        subscriptions,
                        stop,
                        shm,
                        publisher_cache,
                    ));
                    runtime.shutdown_timeout(Duration::from_millis(200));
                })
                .map_err(|error| error.to_string())?
        };
        Ok(Self {
            port,
            endpoint,
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for QuicDirectListener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.endpoint
            .close(0u32.into(), b"session listener shutdown");
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct DirectQuicConnectionGuard {
    id: u64,
    connections: Arc<Mutex<HashMap<u64, quinn::Connection>>>,
}

impl Drop for DirectQuicConnectionGuard {
    fn drop(&mut self) {
        self.connections.lock().unwrap().remove(&self.id);
    }
}

fn close_direct_quic_connections(
    connections: &Arc<Mutex<HashMap<u64, quinn::Connection>>>,
    reason: &'static [u8],
) {
    let snapshot: Vec<quinn::Connection> = {
        let connections = connections.lock().unwrap();
        connections.values().cloned().collect()
    };
    for connection in snapshot {
        connection.close((0u32).into(), reason);
    }
}

#[allow(clippy::too_many_arguments)]
async fn quic_direct_accept_loop(
    endpoint: Endpoint,
    config: DirectSessionConfig,
    local_hello: BrokerHello,
    domain_id: u32,
    subscriptions: Arc<Mutex<HashMap<TopicHash, Arc<LocalPubSub>>>>,
    stop: Arc<AtomicBool>,
    shm: Option<Arc<crate::daemon::discovery_shm::ShmDiscovery>>,
    publisher_cache: Option<Arc<PublisherCache>>,
) {
    let active_connections: Arc<Mutex<HashMap<u64, quinn::Connection>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut tls_fingerprint = Some(tls_source_fingerprint().unwrap_or(None));
    let mut last_tls_check = Instant::now();
    let mut last_tls_reauth = Instant::now();
    let mut last_tls_generation = crate::security_config::tls_file_change_generation();
    while !stop.load(Ordering::Acquire) {
        let tls_generation = crate::security_config::tls_file_change_generation();
        if last_tls_check.elapsed() >= Duration::from_secs(1)
            || tls_generation != last_tls_generation
        {
            last_tls_generation = tls_generation;
            last_tls_check = Instant::now();
            if crate::security_config::tls_reauth_interval()
                .is_some_and(|interval| last_tls_reauth.elapsed() >= interval)
            {
                last_tls_reauth = Instant::now();
                close_direct_quic_connections(
                    &active_connections,
                    b"TLS periodic reauthentication",
                );
            }
            match crate::security_config::reload_quic_server_tls(&endpoint, &mut tls_fingerprint) {
                Ok(false) => {}
                Ok(true) => {
                    close_direct_quic_connections(&active_connections, b"TLS credentials reloaded")
                }
                Err(error) => {
                    tracing::warn!("session direct QUIC TLS reload rejected: {error}");
                    close_direct_quic_connections(&active_connections, b"TLS credentials rejected");
                }
            }
        }
        let incoming = tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(20)) => continue,
            incoming = endpoint.accept() => incoming,
        };
        let Some(incoming) = incoming else {
            break;
        };
        let local_hello = local_hello.clone();
        let subscriptions = subscriptions.clone();
        let shm = shm.clone();
        let publisher_cache = publisher_cache.clone();
        let active_connections = active_connections.clone();
        tokio::spawn(async move {
            let connection = match tokio::time::timeout(CONNECT_TIMEOUT, incoming).await {
                Ok(Ok(connection)) => connection,
                _ => return,
            };
            let connection_id = connection.stable_id() as u64;
            active_connections
                .lock()
                .unwrap()
                .insert(connection_id, connection.clone());
            let _connection_guard = DirectQuicConnectionGuard {
                id: connection_id,
                connections: active_connections,
            };
            handle_quic_direct_connection(
                connection,
                config,
                local_hello,
                domain_id,
                subscriptions,
                shm,
                publisher_cache,
            )
            .await;
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_quic_direct_connection(
    connection: quinn::Connection,
    config: DirectSessionConfig,
    local_hello: BrokerHello,
    domain_id: u32,
    subscriptions: Arc<Mutex<HashMap<TopicHash, Arc<LocalPubSub>>>>,
    shm: Option<Arc<crate::daemon::discovery_shm::ShmDiscovery>>,
    publisher_cache: Option<Arc<PublisherCache>>,
) {
    let handshake = async {
        let (mut send, mut recv) = connection
            .accept_bi()
            .await
            .map_err(|error| format!("session direct handshake: {error}"))?;
        let remote = read_hello_async(&mut recv).await?;
        if remote.gateway_version != GATEWAY_VERSION
            || remote.transport != config.transport
            || remote.security_mode != config.security_mode
            || remote.cipher != config.cipher
            || !remote.domains.contains(&domain_id)
        {
            return Err("direct session profile mismatch".to_string());
        }
        if crate::security_config::tls_configured() {
            let expected = shm.as_deref().and_then(|shm| {
                shm.node_table()
                    .iter()
                    .find(|entry| {
                        entry.state.load(Ordering::Acquire) == 2
                            && entry.node_id == remote.daemon_id
                            && entry.domain_id == domain_id
                            && entry.daemon_origin != 0
                    })
                    .map(|entry| {
                        let end = entry
                            .node_enclave
                            .iter()
                            .position(|byte| *byte == 0)
                            .unwrap_or(entry.node_enclave.len());
                        let enclave = std::str::from_utf8(&entry.node_enclave[..end])
                            .unwrap_or("/")
                            .to_string();
                        (entry.daemon_origin, enclave)
                    })
            });
            let (expected_host, expected_enclave) = expected
                .ok_or_else(|| "direct session peer host identity is unknown".to_string())?;
            crate::security_config::verify_direct_quic_peer_identity(
                &connection,
                expected_host,
                Some(&expected_enclave),
                "direct session client identity",
            )?;
        }
        write_hello_async(&mut send, &local_hello).await?;
        send.finish()
            .map_err(|error| format!("session direct handshake: {error}"))?;
        Ok(())
    };
    match tokio::time::timeout(CONNECT_TIMEOUT, handshake).await {
        Ok(Ok(())) => {}
        _ => {
            connection.close(0u32.into(), b"handshake rejected");
            return;
        }
    }

    // One stream per peer carries a sequence of frames. A reader per stream
    // keeps a busy peer from blocking another while preserving frame order on
    // each stream.
    while let Ok(stream) = connection.accept_uni().await {
        tokio::spawn(handle_quic_direct_stream(
            stream,
            domain_id,
            Arc::clone(&subscriptions),
            shm.clone(),
            publisher_cache.clone(),
        ));
    }
}

async fn handle_quic_direct_stream(
    mut stream: quinn::RecvStream,
    domain_id: u32,
    subscriptions: Arc<Mutex<HashMap<TopicHash, Arc<LocalPubSub>>>>,
    shm: Option<Arc<crate::daemon::discovery_shm::ShmDiscovery>>,
    publisher_cache: Option<Arc<PublisherCache>>,
) {
    while handle_quic_direct_frame(
        &mut stream,
        domain_id,
        Arc::clone(&subscriptions),
        shm.clone(),
        publisher_cache.clone(),
    )
    .await
    {}
}

async fn handle_quic_direct_frame(
    stream: &mut quinn::RecvStream,
    domain_id: u32,
    subscriptions: Arc<Mutex<HashMap<TopicHash, Arc<LocalPubSub>>>>,
    shm: Option<Arc<crate::daemon::discovery_shm::ShmDiscovery>>,
    publisher_cache: Option<Arc<PublisherCache>>,
) -> bool {
    let mut frame_header = [0u8; 5];
    if read_exact_timeout(stream, &mut frame_header).await.is_err() {
        return false;
    }
    let outer = u32::from_be_bytes(frame_header[0..4].try_into().unwrap()) as usize;
    let kind = frame_header[4];
    let Some(body_len) = outer.checked_sub(1) else {
        return false;
    };
    if kind != 0 || body_len < 16 {
        return false;
    }
    let mut header = [0u8; 16];
    if read_exact_timeout(stream, &mut header).await.is_err() {
        return false;
    }
    let domain = u32::from_be_bytes(header[0..4].try_into().unwrap());
    let topic = u64::from_be_bytes(header[4..12].try_into().unwrap());
    let wire_len = u32::from_be_bytes(header[12..16].try_into().unwrap()) as usize;
    if wire_len == 0 || wire_len > MAX_FRAME_PAYLOAD || body_len != 16 + wire_len {
        return false;
    }
    let mut tag = [0u8; 1];
    if read_exact_timeout(stream, &mut tag).await.is_err() {
        return false;
    }
    // Same loop guard as the TCP listener: never inject a sample on a host
    // that now has its own publisher for the topic.
    if domain != domain_id
        || tag[0] > 1
        || local_publisher_blocks(shm.as_deref(), domain_id, topic, publisher_cache.as_deref())
    {
        let _ = stream.stop(0u32.into());
        return false;
    }
    let subscription = subscriptions.lock().unwrap().get(&topic).cloned();
    if tag[0] == 0 {
        let payload_len = wire_len - 1;
        let prefix_len = payload_len.min(SOURCE_META_MAX_HEADER_LEN);
        let mut prefix = [0u8; SOURCE_META_MAX_HEADER_LEN];
        if prefix_len > 0
            && read_exact_timeout(stream, &mut prefix[..prefix_len])
                .await
                .is_err()
        {
            return false;
        }
        let (source_qos, source_gid, header_len) = detect_source_qos(&prefix[..prefix_len]);
        if let Some(subscription) = subscription {
            if let Ok(mut write) = subscription.begin_write_with_source_and_gid(
                payload_len - header_len,
                source_qos,
                source_gid,
            ) {
                let initial = if header_len == 0 {
                    &prefix[..prefix_len]
                } else {
                    &[]
                };
                if fill_ring_write_quic(&mut write, initial, stream, payload_len - prefix_len)
                    .await
                    .is_err()
                {
                    return false;
                }
                if write.commit_shared_if_current().is_none() {
                    tracing::warn!(topic, "session direct frame was overwritten");
                }
                return true;
            }
        }
        let _ = stream.stop(0u32.into());
        return false;
    }

    let mut wire = vec![0u8; wire_len];
    wire[0] = tag[0];
    if wire_len > 1 && read_exact_timeout(stream, &mut wire[1..]).await.is_err() {
        return false;
    }
    let data = match crate::compress::decompress_cow(&wire) {
        Ok(data) => data,
        Err(_) => return false,
    };
    let (source_qos, source_gid, payload) = split_source_meta(&data);
    if let Some(subscription) = subscription {
        if subscription
            .publish_shared_with_source_and_gid(payload, source_qos, source_gid)
            .is_err()
        {
            tracing::warn!(
                topic,
                bytes = payload.len(),
                "session direct publish failed"
            );
        }
    }
    true
}

fn detect_source_qos(prefix: &[u8]) -> (Option<SourceQos>, Option<[u8; 16]>, usize) {
    let (qos, gid, _) = split_source_meta(prefix);
    let header_len = if gid.is_some() {
        SOURCE_META_MAX_HEADER_LEN
    } else if qos.is_some() {
        SOURCE_QOS_HEADER_LEN
    } else {
        0
    };
    (qos, gid, header_len)
}

async fn fill_ring_write_quic(
    write: &mut crate::local::RingWrite,
    prefix: &[u8],
    stream: &mut quinn::RecvStream,
    mut remaining: usize,
) -> Result<(), String> {
    let mut prefix_pos = 0usize;
    for index in 0..write.fragment_count() {
        let Some(fragment) = write.fragment_mut(index) else {
            return Err("session direct ring span disappeared".to_string());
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
                read_exact_timeout(stream, &mut fragment[filled..filled + want]).await?;
                remaining -= want;
                filled += want;
            }
        }
        if filled != fragment.len() {
            return Err("session direct frame shorter than reserved span".to_string());
        }
    }
    if prefix_pos != prefix.len() || remaining != 0 {
        return Err("session direct frame length mismatch".to_string());
    }
    Ok(())
}

async fn read_exact_timeout(
    stream: &mut quinn::RecvStream,
    buffer: &mut [u8],
) -> Result<(), String> {
    tokio::time::timeout(FRAME_READ_TIMEOUT, stream.read_exact(buffer))
        .await
        .map_err(|_| "session direct frame read timed out".to_string())?
        .map_err(|error| format!("session direct frame read: {error}"))
}

async fn write_hello_async(
    stream: &mut quinn::SendStream,
    hello: &BrokerHello,
) -> Result<(), String> {
    let encoded = encode_broker_hello(hello);
    stream
        .write_all(&(encoded.len() as u32).to_be_bytes())
        .await
        .map_err(|error| format!("session direct hello write: {error}"))?;
    stream
        .write_all(&encoded)
        .await
        .map_err(|error| format!("session direct hello write: {error}"))
}

async fn read_hello_async(stream: &mut quinn::RecvStream) -> Result<BrokerHello, String> {
    let mut length = [0u8; 4];
    stream
        .read_exact(&mut length)
        .await
        .map_err(|error| format!("session direct hello read: {error}"))?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > HELLO_CAP {
        return Err("invalid session direct hello length".to_string());
    }
    let mut encoded = vec![0u8; length];
    stream
        .read_exact(&mut encoded)
        .await
        .map_err(|error| format!("session direct hello read: {error}"))?;
    decode_broker_hello(&encoded).map_err(|error| error.to_string())
}

#[allow(clippy::too_many_arguments)]
fn direct_accept_loop(
    listener: TcpListener,
    config: DirectSessionConfig,
    mut tls_server: Option<Arc<rustls::ServerConfig>>,
    mut tls_fingerprint: Option<Option<[u8; 32]>>,
    local_hello: BrokerHello,
    domain_id: u32,
    subscriptions: Arc<Mutex<HashMap<TopicHash, Arc<LocalPubSub>>>>,
    stop: Arc<AtomicBool>,
    sockets: Arc<Mutex<HashMap<u64, TcpStream>>>,
    next_id: Arc<AtomicU64>,
    shm: Option<Arc<crate::daemon::discovery_shm::ShmDiscovery>>,
    publisher_cache: Option<Arc<PublisherCache>>,
) {
    let mut last_tls_check = Instant::now();
    let mut last_tls_reauth = Instant::now();
    let mut last_tls_generation = crate::security_config::tls_file_change_generation();
    while !stop.load(Ordering::Acquire) {
        let tls_generation = crate::security_config::tls_file_change_generation();
        if config.transport == BrokerTransport::TcpTls
            && (last_tls_check.elapsed() >= Duration::from_secs(1)
                || tls_generation != last_tls_generation)
        {
            last_tls_generation = tls_generation;
            last_tls_check = Instant::now();
            if crate::security_config::tls_reauth_interval()
                .is_some_and(|interval| last_tls_reauth.elapsed() >= interval)
            {
                last_tls_reauth = Instant::now();
                for (_, socket) in sockets.lock().unwrap().drain() {
                    let _ = socket.shutdown(std::net::Shutdown::Both);
                }
            }
            let current = tls_source_fingerprint().unwrap_or(None);
            if tls_fingerprint != Some(current) {
                let previous = tls_fingerprint;
                tls_fingerprint = Some(current);
                match current {
                    Some(_) => match crate::quic_transport::configure_tcp_server_from_env() {
                        Ok(server) => tls_server = Some(server),
                        Err(error) => {
                            tls_server = None;
                            crate::security_config::audit_event("tls_reload_rejected", &error);
                        }
                    },
                    None => {
                        if matches!(previous, Some(Some(_))) {
                            tls_server = None;
                            crate::security_config::audit_event(
                                "tls_reload_rejected",
                                "TLS material removed at runtime; direct session listener disabled",
                            );
                        }
                    }
                }
                for (_, socket) in sockets.lock().unwrap().drain() {
                    let _ = socket.shutdown(std::net::Shutdown::Both);
                }
            }
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nodelay(true);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(300)));
                let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
                let id = next_id.fetch_add(1, Ordering::Relaxed);
                if let Ok(socket) = stream.try_clone() {
                    sockets.lock().unwrap().insert(id, socket);
                }
                let tls_server = tls_server.clone();
                let local_hello = local_hello.clone();
                let subscriptions = subscriptions.clone();
                let stop = stop.clone();
                let sockets = sockets.clone();
                let shm = shm.clone();
                let publisher_cache = publisher_cache.clone();
                std::thread::spawn(move || {
                    handle_direct_connection(
                        stream,
                        config,
                        tls_server,
                        local_hello,
                        domain_id,
                        subscriptions,
                        stop,
                        id,
                        sockets,
                        shm,
                        publisher_cache,
                    );
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break,
        }
    }
}

fn local_publisher_blocks(
    shm: Option<&crate::daemon::discovery_shm::ShmDiscovery>,
    domain_id: u32,
    topic: TopicHash,
    cache: Option<&PublisherCache>,
) -> bool {
    let Some(shm) = shm else {
        return false;
    };
    let generation = shm.header().generation.load(Ordering::Acquire);
    if let Some(cache) = cache {
        let cache = cache.lock().unwrap();
        if let Some((cached_generation, blocked)) = cache.get(&topic) {
            if *cached_generation == generation {
                return *blocked;
            }
        }
    }
    let blocked = shm.node_table().iter().any(|node| {
        node.state.load(Ordering::Acquire) == 2
            && node.daemon_origin == 0
            && node.domain_id == domain_id
            && node.published_topics[..(node.pub_count as usize).min(node.published_topics.len())]
                .iter()
                .any(|entry| entry.hash == topic)
    });
    if let Some(cache) = cache {
        cache.lock().unwrap().insert(topic, (generation, blocked));
    }
    blocked
}

struct DirectSocketGuard {
    id: u64,
    sockets: Arc<Mutex<HashMap<u64, TcpStream>>>,
}

impl Drop for DirectSocketGuard {
    fn drop(&mut self) {
        self.sockets.lock().unwrap().remove(&self.id);
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_direct_connection(
    stream: TcpStream,
    config: DirectSessionConfig,
    tls_server: Option<Arc<rustls::ServerConfig>>,
    local_hello: BrokerHello,
    domain_id: u32,
    subscriptions: Arc<Mutex<HashMap<TopicHash, Arc<LocalPubSub>>>>,
    stop: Arc<AtomicBool>,
    id: u64,
    sockets: Arc<Mutex<HashMap<u64, TcpStream>>>,
    shm: Option<Arc<crate::daemon::discovery_shm::ShmDiscovery>>,
    publisher_cache: Option<Arc<PublisherCache>>,
) {
    let _socket_guard = DirectSocketGuard { id, sockets };
    if config.transport == BrokerTransport::TcpTls && tls_server.is_none() {
        return;
    }
    let mut stream: Box<dyn DirectStream> = if let Some(server) = tls_server {
        let connection = match rustls::ServerConnection::new(server) {
            Ok(connection) => connection,
            Err(_) => return,
        };
        Box::new(TlsServerDirectStream(StreamOwned::new(connection, stream)))
    } else {
        Box::new(stream)
    };
    let remote = match read_hello(&mut *stream) {
        Ok(remote) => remote,
        Err(_) => return,
    };
    if remote.gateway_version != GATEWAY_VERSION
        || remote.transport != config.transport
        || remote.security_mode != config.security_mode
        || remote.cipher != config.cipher
        || !remote.domains.contains(&domain_id)
    {
        return;
    }
    if crate::security_config::tls_configured() {
        let expected = shm.as_deref().and_then(|shm| {
            shm.node_table()
                .iter()
                .find(|entry| {
                    entry.state.load(Ordering::Acquire) == 2
                        && entry.node_id == remote.daemon_id
                        && entry.domain_id == domain_id
                        && entry.daemon_origin != 0
                })
                .map(|entry| {
                    let end = entry
                        .node_enclave
                        .iter()
                        .position(|byte| *byte == 0)
                        .unwrap_or(entry.node_enclave.len());
                    let enclave = std::str::from_utf8(&entry.node_enclave[..end])
                        .unwrap_or("/")
                        .to_string();
                    (entry.daemon_origin, enclave)
                })
        });
        let Some((expected_host, expected_enclave)) = expected else {
            return;
        };
        let peer_chain = stream.peer_chain();
        if crate::security_config::verify_direct_peer_certificate_chain_der(
            peer_chain.first().map(Vec::as_slice),
            peer_chain.get(1..).unwrap_or(&[]),
            expected_host,
            Some(&expected_enclave),
            "direct session client identity",
        )
        .is_err()
        {
            return;
        }
    }
    if write_hello(&mut *stream, &local_hello).is_err() {
        return;
    }

    // Small telemetry frames arrive in one segment; buffering keeps the fixed
    // prefix reads out of the kernel and large frames bypass the buffer.
    let mut stream = std::io::BufReader::with_capacity(8 * 1024, stream);
    while !stop.load(Ordering::Acquire) {
        let mut frame_header = [0u8; 5];
        if stream.read_exact(&mut frame_header).is_err() {
            return;
        }
        let outer = u32::from_be_bytes(frame_header[0..4].try_into().unwrap()) as usize;
        let kind = frame_header[4];
        let body_len = match outer.checked_sub(1) {
            Some(body_len) => body_len,
            None => return,
        };
        if kind != 0 || body_len < 16 {
            return;
        }
        let mut header = [0u8; 16];
        if stream.read_exact(&mut header).is_err() {
            return;
        }
        let domain = u32::from_be_bytes(header[0..4].try_into().unwrap());
        let topic = u64::from_be_bytes(header[4..12].try_into().unwrap());
        let wire_len = u32::from_be_bytes(header[12..16].try_into().unwrap()) as usize;
        if wire_len == 0 || wire_len > MAX_FRAME_PAYLOAD || body_len != 16 + wire_len {
            return;
        }
        let mut tag = [0u8; 1];
        if stream.read_exact(&mut tag).is_err() {
            return;
        }
        // Do not inject a frame on a host that now has a local publisher for
        // the topic: the host broker would see the sample as local and relay it
        // back out. The publisher switches to the broker path on the next graph
        // generation; dropping a late direct frame is safer than a loop.
        if local_publisher_blocks(shm.as_deref(), domain_id, topic, publisher_cache.as_deref()) {
            let mut discard = vec![0u8; wire_len - 1];
            if wire_len > 1 && stream.read_exact(&mut discard).is_err() {
                return;
            }
            continue;
        }
        let mut wire = vec![0u8; wire_len];
        wire[0] = tag[0];
        if domain == domain_id && tag[0] == 0 {
            let payload_len = wire_len - 1;
            let prefix_len = payload_len.min(SOURCE_META_MAX_HEADER_LEN);
            let mut prefix = [0u8; SOURCE_META_MAX_HEADER_LEN];
            if prefix_len > 0 && stream.read_exact(&mut prefix[..prefix_len]).is_err() {
                return;
            }
            let (source_qos, source_gid, header_len) = detect_source_qos(&prefix[..prefix_len]);
            let subscription = subscriptions.lock().unwrap().get(&topic).cloned();
            if let Some(subscription) = subscription {
                if let Ok(mut write) = subscription.begin_write_with_source_and_gid(
                    payload_len - header_len,
                    source_qos,
                    source_gid,
                ) {
                    let initial = if header_len == 0 {
                        &prefix[..prefix_len]
                    } else {
                        &[]
                    };
                    if read_into_ring_write(
                        &mut write,
                        initial,
                        &mut stream,
                        payload_len - prefix_len,
                    ) {
                        if write.commit_shared_if_current().is_none() {
                            tracing::warn!(topic, "session direct frame was overwritten");
                        }
                        continue;
                    }
                    return;
                }
            }
            wire.extend_from_slice(&prefix[..prefix_len]);
            let mut remaining = payload_len - prefix_len;
            while remaining > 0 {
                let take = remaining.min(64 * 1024);
                let start = wire.len();
                wire.resize(start + take, 0);
                if stream.read_exact(&mut wire[start..]).is_err() {
                    return;
                }
                remaining -= take;
            }
        } else if wire_len > 1 && stream.read_exact(&mut wire[1..]).is_err() {
            return;
        }
        if domain != domain_id {
            continue;
        }
        let data = match crate::compress::decompress_cow(&wire) {
            Ok(data) => data,
            Err(_) => continue,
        };
        let (source_qos, source_gid, payload) = split_source_meta(&data);
        let subscription = subscriptions.lock().unwrap().get(&topic).cloned();
        if let Some(subscription) = subscription {
            if subscription
                .publish_shared_with_source_and_gid(payload, source_qos, source_gid)
                .is_err()
            {
                tracing::warn!(
                    topic,
                    bytes = payload.len(),
                    "session direct publish failed"
                );
            }
        }
    }
}

fn read_into_ring_write<R: Read + ?Sized>(
    write: &mut crate::local::RingWrite,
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
                if reader
                    .read_exact(&mut fragment[filled..filled + want])
                    .is_err()
                {
                    return false;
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

fn write_hello<S: Read + Write + ?Sized>(
    stream: &mut S,
    hello: &BrokerHello,
) -> Result<(), String> {
    let encoded = encode_broker_hello(hello);
    stream
        .write_all(&(encoded.len() as u32).to_be_bytes())
        .map_err(|error| error.to_string())?;
    stream
        .write_all(&encoded)
        .map_err(|error| error.to_string())?;
    stream.flush().map_err(|error| error.to_string())
}

fn read_hello<S: Read + Write + ?Sized>(stream: &mut S) -> Result<BrokerHello, String> {
    let mut length = [0u8; 4];
    stream
        .read_exact(&mut length)
        .map_err(|error| error.to_string())?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > HELLO_CAP {
        return Err("invalid broker hello length".to_string());
    }
    let mut encoded = vec![0u8; length];
    stream
        .read_exact(&mut encoded)
        .map_err(|error| error.to_string())?;
    decode_broker_hello(&encoded).map_err(|error| error.to_string())
}

fn write_topic_frame<W: Write + ?Sized>(
    stream: &mut W,
    domain_id: u32,
    topic_hash: u64,
    data: &[u8],
) -> Result<(), String> {
    let original_len = data.len();
    let prepared = crate::compress::prepare(data);
    let (tag, payload): (u8, &[u8]) = match &prepared {
        crate::compress::Prepared::Raw(data) => (0, data),
        crate::compress::Prepared::Compressed(data) => (1, data),
    };
    let wire_len = if tag == 0 {
        1 + payload.len()
    } else {
        1 + 4 + payload.len()
    };
    let outer = 1 + 16 + wire_len;
    if outer > u32::MAX as usize {
        return Err("direct frame too large".to_string());
    }
    let header = frame_prefix(domain_id, topic_hash, wire_len, tag);
    if header.len() + 4 + payload.len() <= 4096 {
        let mut small = Vec::with_capacity(header.len() + 4 + payload.len());
        small.extend_from_slice(&header);
        if tag == 1 {
            small.extend_from_slice(&(original_len as u32).to_be_bytes());
        }
        small.extend_from_slice(payload);
        stream
            .write_all(&small)
            .map_err(|error| error.to_string())?;
        return stream.flush().map_err(|error| error.to_string());
    }
    let original = (original_len as u32).to_be_bytes();
    let mut slices: [IoSlice<'_>; 3] = if tag == 1 {
        [
            IoSlice::new(&header),
            IoSlice::new(&original),
            IoSlice::new(payload),
        ]
    } else {
        [
            IoSlice::new(&header),
            IoSlice::new(payload),
            IoSlice::new(&[]),
        ]
    };
    let count = if tag == 1 { 3 } else { 2 };
    write_all_vectored(stream, &mut slices[..count]).map_err(|error| error.to_string())?;
    stream.flush().map_err(|error| error.to_string())
}

fn frame_prefix(domain_id: u32, topic_hash: u64, wire_len: usize, tag: u8) -> [u8; 22] {
    let outer = 1 + 16 + wire_len;
    let mut header = [0u8; 22];
    header[0..4].copy_from_slice(&(outer as u32).to_be_bytes());
    header[4] = 0;
    header[5..9].copy_from_slice(&domain_id.to_be_bytes());
    header[9..17].copy_from_slice(&topic_hash.to_be_bytes());
    header[17..21].copy_from_slice(&(wire_len as u32).to_be_bytes());
    header[21] = tag;
    header
}

async fn write_topic_frame_stream(
    stream: &mut quinn::SendStream,
    domain_id: u32,
    topic_hash: u64,
    data: &[u8],
) -> Result<(), String> {
    let original_len = data.len();
    let prepared = crate::compress::prepare(data);
    let (tag, payload): (u8, &[u8]) = match &prepared {
        crate::compress::Prepared::Raw(data) => (0, data),
        crate::compress::Prepared::Compressed(data) => (1, data),
    };
    let wire_len = if tag == 0 {
        1 + payload.len()
    } else {
        1 + 4 + payload.len()
    };
    if 1 + 16 + wire_len > u32::MAX as usize {
        return Err("direct frame too large".to_string());
    }
    let header = frame_prefix(domain_id, topic_hash, wire_len, tag);
    stream
        .write_all(&header)
        .await
        .map_err(|error| format!("session direct frame write: {error}"))?;
    if tag == 1 {
        stream
            .write_all(&(original_len as u32).to_be_bytes())
            .await
            .map_err(|error| format!("session direct frame write: {error}"))?;
    }
    if !payload.is_empty() {
        stream
            .write_all(payload)
            .await
            .map_err(|error| format!("session direct frame write: {error}"))?;
    }
    // The stream stays open for the next frame. The endpoint driver on the
    // sender runtime flushes this frame while the caller returns to the ROS
    // layer; an explicit FIN would force a new stream for every service call.
    tokio::task::yield_now().await;
    Ok(())
}

/// Write every byte of a vectored buffer, advancing across partial writes.
fn write_all_vectored<W: Write + ?Sized>(
    stream: &mut W,
    mut slices: &mut [IoSlice<'_>],
) -> std::io::Result<()> {
    while !slices.is_empty() {
        match stream.write_vectored(slices) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write frame",
                ));
            }
            Ok(written) => IoSlice::advance_slices(&mut slices, written),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    struct ChunkWriter {
        out: Arc<Mutex<Vec<u8>>>,
        max_per_write: usize,
        interruptions: usize,
    }

    impl DirectStream for ChunkWriter {}

    impl Read for ChunkWriter {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Ok(0)
        }
    }

    impl Write for ChunkWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.write_vectored(&[IoSlice::new(buf)])
        }

        fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> std::io::Result<usize> {
            if self.interruptions > 0 {
                self.interruptions -= 1;
                return Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
            }
            let mut written = 0usize;
            let mut out = self.out.lock().unwrap();
            for buf in bufs {
                if written >= self.max_per_write {
                    break;
                }
                let take = buf.len().min(self.max_per_write - written);
                out.extend_from_slice(&buf[..take]);
                written += take;
            }
            Ok(written)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct ZeroWriter;

    impl Write for ZeroWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Ok(0)
        }

        fn write_vectored(&mut self, _bufs: &[IoSlice<'_>]) -> std::io::Result<usize> {
            Ok(0)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct FailingWriter;

    impl Read for FailingWriter {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }
    }

    impl DirectStream for FailingWriter {}

    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }

        fn write_vectored(&mut self, _bufs: &[IoSlice<'_>]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn write_all_vectored_handles_partial_writes_and_interrupts() {
        let out = Arc::new(Mutex::new(Vec::new()));
        let mut writer = ChunkWriter {
            out: Arc::clone(&out),
            max_per_write: 2,
            interruptions: 1,
        };
        let mut slices = [
            IoSlice::new(b"hello"),
            IoSlice::new(b" "),
            IoSlice::new(b"world"),
        ];
        write_all_vectored(&mut writer, &mut slices).unwrap();
        assert_eq!(&*out.lock().unwrap(), b"hello world");
    }

    #[test]
    fn write_all_vectored_reports_write_zero() {
        let mut slices = [IoSlice::new(b"data")];
        let error = write_all_vectored(&mut ZeroWriter, &mut slices).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::WriteZero);
    }

    #[test]
    fn direct_bulk_send_continues_after_a_stale_host() {
        let out = Arc::new(Mutex::new(Vec::new()));
        let mut connections: HashMap<u64, Box<dyn DirectStream>> = HashMap::new();
        connections.insert(1, Box::new(FailingWriter));
        connections.insert(
            2,
            Box::new(ChunkWriter {
                out: Arc::clone(&out),
                max_per_write: usize::MAX,
                interruptions: 0,
            }),
        );
        let name = format!("/qaxon_direct_bulk_send_test_{}", std::process::id());
        let _ = ShmBrokerHosts::destroy(&name);
        let registry = Arc::new(ShmBrokerHosts::open_or_create(&name, 4).unwrap());
        let bulk = DirectBulk {
            local_node_id: 9,
            domain_id: 3,
            transport: BrokerTransport::TcpPlain,
            security_mode: SecurityMode::Classic,
            cipher: QuicCipher::Aes256Gcm,
            registry,
            tls_client: Mutex::new(None),
            tls_fingerprint: Mutex::new(None),
            tls_disabled: AtomicBool::new(false),
            last_tls_reauth: Mutex::new(None),
            connections: Mutex::new(connections),
            debug: false,
        };

        bulk.send(&[1, 2], 3, 0x91, b"frame").unwrap();
        assert!(
            out.lock().unwrap().ends_with(b"frame"),
            "the healthy host must still receive the frame"
        );

        drop(bulk);
        let _ = ShmBrokerHosts::destroy(&name);
    }

    fn session_config(transport: BrokerTransport) -> DirectSessionConfig {
        DirectSessionConfig {
            transport,
            security_mode: SecurityMode::Classic,
            cipher: QuicCipher::Aes256Gcm,
        }
    }

    fn peer(host: u64, node_id: u64) -> DirectPeer {
        DirectPeer {
            host,
            node_id,
            enclave: "/".into(),
            addrs: vec![[127, 0, 0, 1]],
            port: 4000,
        }
    }

    #[test]
    fn session_direct_sender_fills_the_receiver_ring() {
        let topic = 0x91;
        let name = format!("session_direct_ring_{}", std::process::id());
        let ring = Arc::new(LocalPubSub::new(&name, 8, 4096, false).unwrap());
        let mut subscriptions = HashMap::new();
        subscriptions.insert(topic, ring.clone());
        let subscriptions = Arc::new(Mutex::new(subscriptions));

        let config = session_config(BrokerTransport::TcpTls);
        let listener =
            DirectListener::start_with_config(7, 3, subscriptions, config, None).unwrap();
        let sender = DirectSessionSender::new(9, 3, config).unwrap();
        let peer = DirectPeer {
            host: 42,
            node_id: 7,
            enclave: "/".into(),
            addrs: vec![[127, 0, 0, 1]],
            port: listener.port(),
        };
        // First frame: compressible data exercises the decode-into-ring path.
        let path_qos = crate::types::SourceQos {
            tag: crate::types::SOURCE_QOS_VALID | crate::types::SOURCE_QOS_RELIABLE,
            deadline_ns: u64::MAX,
            lifespan_ns: 2_000_000_000,
            lease_ns: u64::MAX,
        };
        let path_gid = [0x5au8; 16];
        let compressed_payload = vec![7u8; 4096];
        sender
            .send_with_qos(
                std::slice::from_ref(&peer),
                topic,
                &compressed_payload,
                Some(path_qos),
                Some(path_gid),
            )
            .unwrap();

        // Second frame: high-entropy data stays raw and exercises the direct
        // socket-to-ring read.
        let mut state = 0x9e37_79b9u32;
        let raw_payload: Vec<u8> = (0..4096)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                (state >> 24) as u8
            })
            .collect();
        sender
            .send_with_qos(
                std::slice::from_ref(&peer),
                topic,
                &raw_payload,
                Some(path_qos),
                Some(path_gid),
            )
            .unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut out = vec![0u8; 4096];
        let mut seq = 0u64;
        for expected in [&compressed_payload, &raw_payload] {
            loop {
                match ring.receive(seq, &mut out) {
                    Ok(len) => {
                        assert_eq!(len, expected.len());
                        assert_eq!(&out[..len], expected.as_slice());
                        assert_eq!(ring.source_qos_at(seq), Some(path_qos));
                        assert_eq!(ring.source_gid_at(seq), Some(path_gid));
                        seq += 1;
                        break;
                    }
                    Err(_) if std::time::Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("session direct ring read timed out: {error}"),
                }
            }
        }
    }

    #[test]
    fn quic_session_direct_sender_fills_the_receiver_ring() {
        let topic = 0x92;
        let name = format!("quic_session_direct_ring_{}", std::process::id());
        let ring = Arc::new(LocalPubSub::new(&name, 8, 4096, false).unwrap());
        let mut subscriptions = HashMap::new();
        subscriptions.insert(topic, ring.clone());
        let subscriptions = Arc::new(Mutex::new(subscriptions));

        let config = session_config(BrokerTransport::Quic);
        let listener =
            DirectListener::start_with_config(7, 3, subscriptions, config, None).unwrap();
        let sender = DirectSessionSender::new(9, 3, config).unwrap();
        let peer = DirectPeer {
            host: 42,
            node_id: 7,
            enclave: "/".into(),
            addrs: vec![[127, 0, 0, 1]],
            port: listener.port(),
        };
        let path_qos = crate::types::SourceQos {
            tag: crate::types::SOURCE_QOS_VALID | crate::types::SOURCE_QOS_RELIABLE,
            deadline_ns: 100_000_000,
            lifespan_ns: u64::MAX,
            lease_ns: u64::MAX,
        };
        let path_gid = [0x3cu8; 16];
        let compressed_payload = vec![9u8; 4096];
        sender
            .send_with_qos(
                std::slice::from_ref(&peer),
                topic,
                &compressed_payload,
                Some(path_qos),
                Some(path_gid),
            )
            .unwrap();

        let mut state = 0x85eb_ca6bu32;
        let raw_payload: Vec<u8> = (0..4096)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                (state >> 24) as u8
            })
            .collect();
        sender
            .send_all_with_qos(
                std::slice::from_ref(&peer),
                topic,
                &raw_payload,
                Some(path_qos),
                Some(path_gid),
            )
            .unwrap();
        if let DirectSessionSender::Quic(sender) = &sender {
            assert_eq!(
                sender.streams.lock().unwrap().len(),
                1,
                "successive frames must reuse one QUIC stream"
            );
        } else {
            panic!("expected a QUIC direct sender");
        }

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut out = vec![0u8; 4096];
        let mut seq = 0u64;
        for expected in [&compressed_payload, &raw_payload] {
            loop {
                match ring.receive(seq, &mut out) {
                    Ok(len) => {
                        assert_eq!(len, expected.len());
                        assert_eq!(&out[..len], expected.as_slice());
                        assert_eq!(ring.source_qos_at(seq), Some(path_qos));
                        assert_eq!(ring.source_gid_at(seq), Some(path_gid));
                        seq += 1;
                        break;
                    }
                    Err(_) if std::time::Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("QUIC session direct ring read timed out: {error}"),
                }
            }
        }
    }

    #[test]
    fn service_request_targets_only_the_lowest_host() {
        let peers = vec![peer(9, 1), peer(3, 2), peer(7, 3)];
        let targets = vec![3, 7, 9];
        let selected = select_service_direct_targets(peers, targets, true);
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].host, 3);
    }

    #[test]
    fn service_request_picks_one_session_on_the_lowest_host() {
        let peers = vec![peer(3, 1), peer(3, 2), peer(7, 3)];
        let selected = select_service_direct_targets(peers, vec![3, 7], true);
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].host, 3);

        let mut no_endpoint = peer(3, 1);
        no_endpoint.port = 0;
        assert!(
            select_service_direct_targets(vec![no_endpoint, peer(7, 3)], vec![3, 7], true)
                .is_empty()
        );
    }

    #[test]
    fn service_response_requires_every_client_host() {
        let peers = vec![peer(3, 1), peer(7, 2)];
        let selected = select_service_direct_targets(peers, vec![3, 7], false);
        assert_eq!(selected.len(), 2);
        assert_eq!(
            selected.iter().map(|peer| peer.host).collect::<Vec<_>>(),
            vec![3, 7]
        );

        // Several client sessions on one host share the response ring, so one
        // injection per host is enough and must not fall back.
        let peers = vec![peer(3, 1), peer(3, 2), peer(7, 3)];
        let selected = select_service_direct_targets(peers, vec![3, 7], false);
        assert_eq!(selected.len(), 2);
        assert_eq!(
            selected.iter().map(|peer| peer.host).collect::<Vec<_>>(),
            vec![3, 7]
        );

        // A target host without a direct listener stays on the broker path.
        let peers = vec![peer(3, 1), peer(7, 3)];
        assert!(select_service_direct_targets(peers, vec![3, 7, 9], false).is_empty());
    }

    #[test]
    fn session_direct_drops_frames_when_a_local_publisher_exists() {
        use crate::daemon::discovery_shm::{ShmDiscovery, TopicEntry};
        use std::sync::atomic::Ordering;

        let shm_name = format!("/qaxon_direct_drop_gate_{}", std::process::id());
        let _ = ShmDiscovery::destroy(&shm_name);
        let shm = ShmDiscovery::create(&shm_name, 2, 0).unwrap();
        {
            let table = shm.node_table_mut();
            table[0].state.store(2, Ordering::Release);
            table[0].domain_id = 3;
            table[0].daemon_origin = 0;
            table[0].pub_count = 1;
            table[0].published_topics[0] = TopicEntry {
                hash: 0x93,
                ..Default::default()
            };
        }

        let topic = 0x93;
        let ring_name = format!("session_direct_drop_ring_{}", std::process::id());
        let ring = Arc::new(LocalPubSub::new(&ring_name, 8, 256, false).unwrap());
        let mut subscriptions = HashMap::new();
        subscriptions.insert(topic, ring.clone());
        let subscriptions = Arc::new(Mutex::new(subscriptions));

        let config = session_config(BrokerTransport::TcpTls);
        let listener =
            DirectListener::start_with_config(7, 3, subscriptions, config, Some(Arc::new(shm)))
                .unwrap();
        let sender = DirectSessionSender::new(9, 3, config).unwrap();
        let peer = DirectPeer {
            host: 42,
            node_id: 7,
            enclave: "/".into(),
            addrs: vec![[127, 0, 0, 1]],
            port: listener.port(),
        };
        sender
            .send_with_qos(
                std::slice::from_ref(&peer),
                topic,
                b"must not be injected",
                None,
                None,
            )
            .unwrap();
        std::thread::sleep(Duration::from_millis(100));

        let mut out = vec![0u8; 256];
        assert!(
            ring.receive(0, &mut out).is_err(),
            "the listener must drop frames when a local publisher exists"
        );
        let _ = ShmDiscovery::destroy(&shm_name);
    }

    #[test]
    fn local_publisher_blocks_direct_injection() {
        use crate::daemon::discovery_shm::{ShmDiscovery, TopicEntry};
        use std::sync::atomic::Ordering;

        let name = format!("/qaxon_direct_publisher_gate_{}", std::process::id());
        let _ = ShmDiscovery::destroy(&name);
        let shm = ShmDiscovery::create(&name, 2, 0).unwrap();
        {
            let table = shm.node_table_mut();
            table[0].state.store(2, Ordering::Release);
            table[0].domain_id = 3;
            table[0].daemon_origin = 0;
            table[0].pub_count = 1;
            table[0].published_topics[0] = TopicEntry {
                hash: 0x91,
                ..Default::default()
            };
        }

        assert!(local_publisher_blocks(Some(&shm), 3, 0x91, None));
        assert!(!local_publisher_blocks(Some(&shm), 3, 0x92, None));
        assert!(!local_publisher_blocks(Some(&shm), 4, 0x91, None));
        assert!(!local_publisher_blocks(None, 3, 0x91, None));

        let _ = ShmDiscovery::destroy(&name);
    }

    #[test]
    fn select_direct_targets_keeps_one_peer_per_host() {
        let peer = |host: u64, node_id: u64| DirectPeer {
            host,
            node_id,
            enclave: "/".into(),
            addrs: vec![[127, 0, 0, 1]],
            port: 4000,
        };

        let (peers, hosts) = select_direct_targets(vec![peer(42, 1)], vec![42, 60]);
        assert_eq!(peers.len(), 1);
        assert_eq!(hosts, vec![60]);

        let (peers, hosts) = select_direct_targets(vec![peer(42, 1), peer(42, 2)], vec![42]);
        assert!(peers.is_empty(), "multiple sessions stay on broker fanout");
        assert_eq!(hosts, vec![42]);

        let mut without_listener = peer(42, 2);
        without_listener.port = 0;
        without_listener.addrs.clear();
        let (peers, hosts) = select_direct_targets(vec![peer(42, 1), without_listener], vec![42]);
        assert!(
            peers.is_empty(),
            "a host with a non-direct subscriber must use broker fanout"
        );
        assert_eq!(hosts, vec![42]);
    }

    #[test]
    fn reliable_routes_remain_on_the_broker_path_by_default() {
        let route = DirectRoute {
            generation: 1,
            has_local: false,
            hosts: vec![1].into(),
            peers: Vec::new().into(),
            reliable: true,
        };
        let best_effort = DirectRoute {
            reliable: false,
            ..route.clone()
        };
        let conservative = DirectConfig {
            threshold: 0,
            transport: BrokerTransport::TcpTls,
            allow_reliable: false,
            session_direct: true,
            bulk_direct: true,
            service_direct: false,
        };
        assert!(conservative.allows(&best_effort, false));
        assert!(!conservative.allows(&route, false));

        let opt_in = DirectConfig {
            allow_reliable: true,
            ..conservative
        };
        assert!(opt_in.allows(&route, false));
        assert!(opt_in.allows(&route, true));
    }

    #[test]
    fn small_frame_has_the_expected_raw_wire_layout() {
        let out = Arc::new(Mutex::new(Vec::new()));
        let mut stream: Box<dyn DirectStream> = Box::new(ChunkWriter {
            out: Arc::clone(&out),
            max_per_write: 3,
            interruptions: 0,
        });
        write_topic_frame(&mut stream, 7, 0x0102_0304_0506_0708, b"hello").unwrap();
        let bytes = out.lock().unwrap();

        assert_eq!(
            u32::from_be_bytes(bytes[0..4].try_into().unwrap()) as usize,
            bytes.len() - 4,
            "outer length covers the frame kind and body"
        );
        assert_eq!(bytes[4], 0, "whole-frame kind");
        assert_eq!(u32::from_be_bytes(bytes[5..9].try_into().unwrap()), 7);
        assert_eq!(
            u64::from_be_bytes(bytes[9..17].try_into().unwrap()),
            0x0102_0304_0506_0708
        );
        assert_eq!(u32::from_be_bytes(bytes[17..21].try_into().unwrap()), 6);
        assert_eq!(bytes[21], 0, "raw compression tag");
        assert_eq!(&bytes[22..], b"hello");
    }
}
