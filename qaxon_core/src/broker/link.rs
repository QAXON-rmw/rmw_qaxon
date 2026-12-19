//! One QUIC connection per remote host.
//!
//! Host identity is the remote daemon id. Concurrent callers for the same host
//! are serialized behind a per-host async mutex so exactly one handshake is
//! performed; the rest reuse the established connection.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use quinn::Endpoint;

use crate::broker::bridge::InjectWrite;
use crate::broker::hello::{encode_broker_hello, BrokerHello, GATEWAY_VERSION};
use crate::broker::transport::BrokerTransport;
use crate::security_mode::{QuicCipher, SecurityMode};

pub type HostId = u64;

/// Best-effort frames at or above this size are split across several QUIC uni
/// streams. Independent streams avoid one lost packet blocking the whole frame
/// behind stream-level head-of-line recovery.
const QUIC_BULK_THRESHOLD: usize = 256 * 1024;
const QUIC_BULK_STREAMS: usize = 4;
const QUIC_BULK_CHUNK_MIN: usize = 64 * 1024;

/// Persistent stripes used for large best-effort frames.
///
/// A single QUIC stream serializes whole frames: one lost packet delays every
/// later frame on that stream. Splitting whole frames across independent
/// persistent streams keeps a 1 MiB sensor stream moving under loss without
/// opening fresh streams per frame.
fn best_effort_stripes() -> usize {
    static STRIPES: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *STRIPES.get_or_init(|| {
        std::env::var("QAXON_QUIC_BEST_EFFORT_STRIPES")
            .ok()
            .and_then(|value| value.trim().parse::<usize>().ok())
            .unwrap_or(4)
            .clamp(1, 16)
    })
}

/// High bit of the domain field marks an internal bulk chunk frame.
const QUIC_BULK_FLAG: u32 = 0x8000_0000;
const QUIC_BULK_HEADER: usize = 8 + 2 + 2 + 4;
const QUIC_BULK_REASSEMBLY_MAX: usize = 64;
const QUIC_BULK_REASSEMBLY_TTL: Duration = Duration::from_secs(5);

struct BulkAssembly {
    total: usize,
    count: u16,
    chunks: Vec<Option<Vec<u8>>>,
    received: usize,
    created: Instant,
}

/// Inbound topic delivery for the broker data plane.
///
/// The default [`begin`](Self::begin) returns `None`, so a plain closure sink
/// keeps the copy-based path. Transports may use a sink that reserves a
/// destination ring span and fills it while reading from the wire, removing the
/// intermediate payload copy.
pub trait TopicReceiver: Send + Sync {
    /// Deliver a complete decoded payload.
    fn deliver(&self, domain: u32, topic: u64, data: &[u8]);

    /// Deliver a payload with optional offered-QoS metadata.
    fn deliver_with_qos(
        &self,
        domain: u32,
        topic: u64,
        data: &[u8],
        _source_qos: Option<crate::types::SourceQos>,
    ) {
        self.deliver(domain, topic, data);
    }

    /// Optionally reserve a destination ring span of `total` bytes for an
    /// in-place read. The caller must fall back to [`deliver`](Self::deliver)
    /// when this returns `None`.
    fn begin(&self, _domain: u32, _topic: u64, _total: usize) -> Option<InjectWrite> {
        None
    }

    /// Reserve a destination span while preserving offered-QoS metadata.
    fn begin_with_qos(
        &self,
        domain: u32,
        topic: u64,
        total: usize,
        _source_qos: Option<crate::types::SourceQos>,
    ) -> Option<InjectWrite> {
        self.begin(domain, topic, total)
    }

    /// Deliver a payload with offered-QoS and originating publisher-GID
    /// metadata.
    fn deliver_with_meta(
        &self,
        domain: u32,
        topic: u64,
        data: &[u8],
        source_qos: Option<crate::types::SourceQos>,
        _source_gid: Option<[u8; 16]>,
    ) {
        self.deliver_with_qos(domain, topic, data, source_qos);
    }

    /// Reserve a destination span while preserving offered-QoS and publisher
    /// GID metadata.
    fn begin_with_meta(
        &self,
        domain: u32,
        topic: u64,
        total: usize,
        source_qos: Option<crate::types::SourceQos>,
        _source_gid: Option<[u8; 16]>,
    ) -> Option<InjectWrite> {
        self.begin_with_qos(domain, topic, total, source_qos)
    }
}

pub type TopicSink = std::sync::Arc<dyn TopicReceiver>;

impl<F> TopicReceiver for F
where
    F: Fn(u32, u64, &[u8]) + Send + Sync,
{
    fn deliver(&self, domain: u32, topic: u64, data: &[u8]) {
        self(domain, topic, data);
    }
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const HELLO_TIMEOUT: Duration = Duration::from_secs(2);
/// How long a locally dialed connection waits for the winning inbound that a
/// concurrently-dialing peer may be delivering. Bounds the handoff delay; a
/// late inbound may still supersede the returned handle, so callers and the
/// retry layer must tolerate reconnection.
const HANDOFF_GRACE: Duration = Duration::from_millis(250);
/// Upper bound on how long a displaced inbound connection is kept alive for its
/// initiator to finish; it is released as soon as the initiator closes it.
const RETAIN_TIMEOUT: Duration = Duration::from_secs(5);
const BROKER_HELLO_CAP: usize = 64 * 1024;
/// Fixed placeholder retry interval for this phase; one retry worker per host.
const RETRY_DELAY: Duration = Duration::from_millis(100);
/// Bound on opening a uni stream and flushing one outbound topic frame.
const TOPIC_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Idle bound for a persistent per-topic stream. A stream that stays idle this
/// long is dropped; the next publish recreates it. This bounds the damage from
/// a peer that stops draining without penalizing slowly published topics.
const PERSISTENT_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// Safety cap for the per-host persistent stream table. QUIC itself allows
/// 4096 concurrent uni streams; evicting an old entry keeps a long-lived
/// broker from blocking on a graph that churns through more topics than that.
const MAX_SEND_STREAMS: usize = 4096;
/// Incremental payload read size for the copy-based QUIC fallback.
const READ_CHUNK: usize = 64 * 1024;
const PREALLOCATE_LIMIT: usize = 16 * 1024 * 1024;

type TopicSendStream = Arc<tokio::sync::Mutex<quinn::SendStream>>;
type SendStreams = HashMap<(u32, u64), (u64, TopicSendStream)>;
type StripeStreams = HashMap<(u32, u64, usize), (u64, TopicSendStream)>;

#[derive(Clone)]
pub struct BrokerConfig {
    pub local_daemon_id: u64,
    pub local_domains: &'static [u32],
    pub security_mode: SecurityMode,
    pub cipher: QuicCipher,
    pub transport: BrokerTransport,
    /// This manager owns the separate large-frame QUIC link rather than the
    /// control link. Both roles use the same daemon identity and domain set.
    pub bulk: bool,
    /// Per-message QKD envelope selected exactly like `QuicTransport::new`:
    /// `Some` only in QKD mode with `QAXON_QKD_KEY_MODE=messages10`, `None`
    /// otherwise (classic, or QKD with session-level keys).
    pub qkd_message_crypto: Option<Arc<crate::security::QkdMessageCrypto>>,
}

/// The connection dialed by the lower daemon id wins.
///
/// So the lower-id side keeps the connection it initiated and closes an
/// unexpected inbound duplicate; the higher-id side discards its outbound
/// attempt and adopts the inbound connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DuplicateAction {
    KeepExisting,
    AdoptInbound,
}

impl DuplicateAction {
    pub fn decide(local_daemon_id: u64, remote_daemon_id: u64) -> Self {
        if local_daemon_id < remote_daemon_id {
            DuplicateAction::KeepExisting
        } else {
            DuplicateAction::AdoptInbound
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Origin {
    Inbound,
    Outbound,
}

struct HostLink {
    addrs: Mutex<Vec<SocketAddr>>,
    conn: Mutex<Option<(quinn::Connection, Origin)>>,
    /// Set once this process has dialed the host, including before the first
    /// connection completes. Inbound-only peer/direct links stay false.
    outbound: AtomicBool,
    /// Number of displaced inbound connections currently retained alive.
    retained_inbound: Arc<AtomicUsize>,
    /// Cleared when the host is removed so its retry worker exits.
    alive: Arc<AtomicBool>,
    /// Set once a retry worker has been spawned for this host.
    retry_spawned: AtomicBool,
    /// Stable id of the winning connection currently being read, so a reader is
    /// attached exactly once per winner regardless of which side dialed it.
    reader_attached: Mutex<Option<u64>>,
    /// Persistent outbound stream per `(domain, topic)`, tagged with the
    /// connection stable id so a reconnect cannot reuse a dead stream. A
    /// per-topic mutex keeps one blocked topic from stalling the others.
    send_streams: tokio::sync::Mutex<SendStreams>,
    /// Persistent striped streams for large best-effort topics. Unlike
    /// `send_streams`, the key includes a stripe index so whole frames can be
    /// distributed across independent QUIC streams.
    stripe_streams: tokio::sync::Mutex<StripeStreams>,
    /// Serializes dials for this host; held across the handshake.
    connect_lock: tokio::sync::Mutex<()>,
    /// Monotonic id for large best-effort frames split across streams.
    bulk_seq: AtomicU64,
    /// Round-robin cursor for persistent best-effort stripes.
    stripe_seq: AtomicU64,
    /// Per-topic last bulk send. Used only when striped streams are disabled:
    /// it keeps a high-rate best-effort stream on the single persistent stream
    /// instead of opening four chunk streams per frame.
    bulk_last: Mutex<HashMap<(u32, u64), Instant>>,
}

pub struct HostLinkManager {
    endpoint: Endpoint,
    config: BrokerConfig,
    links: Mutex<HashMap<HostId, Arc<HostLink>>>,
    /// Hosts removed explicitly; they stay removed until reattached so inbound
    /// or outbound races cannot silently resurrect a link.
    tombstones: Mutex<HashSet<HostId>>,
    connect_attempts: AtomicUsize,
    /// Partially received large frames, keyed by (host, domain, topic, seq).
    bulk_reassembly: Mutex<HashMap<(HostId, u32, u64, u64), BulkAssembly>>,
    /// Last TLS source fingerprint applied to the endpoint server config.
    last_tls_fingerprint: Mutex<Option<Option<[u8; 32]>>>,
    /// Last periodic forced TLS reauthentication sweep.
    last_tls_reauth: Mutex<Option<Instant>>,
}

/// Fill a reserved ring span from a buffered prefix followed by a QUIC stream.
async fn write_inject_prefix_and_quic(
    write: &mut crate::broker::bridge::InjectWrite,
    prefix: &[u8],
    recv: &mut quinn::RecvStream,
    mut remaining: usize,
) -> Result<(), String> {
    let mut prefix_pos = 0usize;
    for index in 0..write.fragment_count() {
        let Some(fragment) = write.fragment_mut(index) else {
            return Err("frame span disappeared".to_string());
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
                recv.read_exact(&mut fragment[filled..filled + want])
                    .await
                    .map_err(|error| format!("read frame payload: {error}"))?;
                remaining -= want;
                filled += want;
            }
        }
        if filled != fragment.len() {
            return Err("frame payload shorter than reserved span".to_string());
        }
    }
    if prefix_pos != prefix.len() || remaining != 0 {
        return Err("frame payload length mismatch".to_string());
    }
    Ok(())
}

impl HostLinkManager {
    pub fn new(endpoint: Endpoint, config: BrokerConfig) -> Arc<Self> {
        let initial_fingerprint =
            crate::security_config::tls_source_fingerprint(None).unwrap_or(None);
        Arc::new(Self {
            endpoint,
            config,
            links: Mutex::new(HashMap::new()),
            tombstones: Mutex::new(HashSet::new()),
            connect_attempts: AtomicUsize::new(0),
            bulk_reassembly: Mutex::new(HashMap::new()),
            last_tls_fingerprint: Mutex::new(Some(initial_fingerprint)),
            last_tls_reauth: Mutex::new(Some(Instant::now())),
        })
    }

    /// Reload the server TLS configuration when trust material files change.
    /// Existing links are closed when the trust material changes (or a reload
    /// is rejected) so peers must re-authenticate under the new credentials.
    pub fn reload_server_tls(&self) -> Result<bool, String> {
        let mut guard = self.last_tls_fingerprint.lock().unwrap();
        let mut state = *guard;
        let result = crate::security_config::reload_quic_server_tls(&self.endpoint, &mut state);
        *guard = state;
        let changed = !matches!(result, Ok(false));
        let reauth = if let Some(interval) = crate::security_config::tls_reauth_interval() {
            let mut last = self.last_tls_reauth.lock().unwrap();
            let due = last.is_none_or(|last| last.elapsed() >= interval);
            if due {
                *last = Some(Instant::now());
            }
            due
        } else {
            false
        };
        if changed || reauth {
            self.close_all_links(if changed {
                b"TLS credentials changed"
            } else {
                b"TLS periodic reauthentication"
            });
        }
        result
    }

    fn close_all_links(&self, reason: &'static [u8]) {
        let links: Vec<Arc<HostLink>> = {
            let links = self.links.lock().unwrap();
            links.values().cloned().collect()
        };
        for link in links {
            let stored = link.conn.lock().unwrap().take();
            if let Some((conn, _)) = stored {
                conn.close((0u32).into(), reason);
            }
            *link.reader_attached.lock().unwrap() = None;
        }
    }

    fn link(&self, host: HostId) -> Arc<HostLink> {
        let mut links = self.links.lock().unwrap();
        links
            .entry(host)
            .or_insert_with(|| {
                Arc::new(HostLink {
                    addrs: Mutex::new(Vec::new()),
                    conn: Mutex::new(None),
                    outbound: AtomicBool::new(false),
                    retained_inbound: Arc::new(AtomicUsize::new(0)),
                    alive: Arc::new(AtomicBool::new(true)),
                    retry_spawned: AtomicBool::new(false),
                    reader_attached: Mutex::new(None),
                    send_streams: tokio::sync::Mutex::new(HashMap::new()),
                    stripe_streams: tokio::sync::Mutex::new(HashMap::new()),
                    connect_lock: tokio::sync::Mutex::new(()),
                    bulk_seq: AtomicU64::new(1),
                    stripe_seq: AtomicU64::new(0),
                    bulk_last: Mutex::new(HashMap::new()),
                })
            })
            .clone()
    }

    fn healthy(link: &HostLink) -> Option<quinn::Connection> {
        let guard = link.conn.lock().unwrap();
        let (conn, _) = guard.as_ref()?;
        if conn.close_reason().is_none() {
            Some(conn.clone())
        } else {
            None
        }
    }

    fn stored_any(link: &Arc<HostLink>) -> Option<(quinn::Connection, Origin)> {
        let guard = link.conn.lock().unwrap();
        guard.clone()
    }

    /// Whether the connection we should keep for `host` is the one the peer
    /// dialed to us; when true, a locally dialed connection may be superseded.
    fn winner_is_inbound(&self, host: HostId) -> bool {
        DuplicateAction::decide(self.config.local_daemon_id, host) == DuplicateAction::AdoptInbound
    }

    /// Retain a displaced inbound connection so its initiator, whose dial may
    /// still be completing, is not aborted by the implicit close-on-drop of a
    /// `quinn::Connection`. At most one is retained per host; the connection is
    /// released as soon as the initiator closes it (or after `RETAIN_TIMEOUT`).
    fn retain_inbound(&self, link: &Arc<HostLink>, conn: quinn::Connection) {
        if link.retained_inbound.fetch_add(1, Ordering::SeqCst) >= 1 {
            link.retained_inbound.fetch_sub(1, Ordering::SeqCst);
            conn.close((0u32).into(), b"retention cap");
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            conn.close((0u32).into(), b"retention unavailable");
            link.retained_inbound.fetch_sub(1, Ordering::SeqCst);
            return;
        };
        let counter = link.retained_inbound.clone();
        handle.spawn(async move {
            let _ = tokio::time::timeout(RETAIN_TIMEOUT, conn.closed()).await;
            counter.fetch_sub(1, Ordering::SeqCst);
        });
    }

    /// Arbitrate between a candidate connection and any stored one.
    ///
    /// The connection dialed by the lower daemon id wins. A winning candidate
    /// replaces whatever is stored; a dead stored winner does not block a fresh
    /// candidate. A losing or displaced connection is disposed of by origin: if
    /// we dialed it (`Outbound`) it is closed, and if it was inbound it is
    /// retained until its owner closes it so we never abort the peer's in-flight
    /// dial.
    fn resolve(
        &self,
        link: &Arc<HostLink>,
        host: HostId,
        candidate: quinn::Connection,
        origin: Origin,
    ) -> Result<quinn::Connection, String> {
        let winner = if DuplicateAction::decide(self.config.local_daemon_id, host)
            == DuplicateAction::KeepExisting
        {
            Origin::Outbound
        } else {
            Origin::Inbound
        };
        enum Disposition {
            Close(quinn::Connection),
            Retain(quinn::Connection),
            None,
        }
        let tombstoned = self.is_tombstoned(host);
        let (disposition, result) = {
            let mut slot = link.conn.lock().unwrap();
            if tombstoned || !link.alive.load(Ordering::SeqCst) {
                (
                    Disposition::Close(candidate),
                    Err("host removed".to_string()),
                )
            } else if let Some((stored, stored_origin)) = slot.as_ref() {
                if *stored_origin == winner && origin != winner && stored.close_reason().is_none() {
                    let result = Ok(stored.clone());
                    let disposition = if origin == Origin::Outbound {
                        Disposition::Close(candidate)
                    } else {
                        Disposition::Retain(candidate)
                    };
                    (disposition, result)
                } else {
                    let displaced = slot.take();
                    *slot = Some((candidate, origin));
                    let result = Ok(slot.as_ref().unwrap().0.clone());
                    let disposition = match displaced {
                        Some((old, old_origin)) if old.close_reason().is_none() => match old_origin
                        {
                            Origin::Outbound => Disposition::Close(old),
                            Origin::Inbound => Disposition::Retain(old),
                        },
                        _ => Disposition::None,
                    };
                    (disposition, result)
                }
            } else {
                *slot = Some((candidate, origin));
                (Disposition::None, Ok(slot.as_ref().unwrap().0.clone()))
            }
        };
        match disposition {
            Disposition::None => {}
            Disposition::Close(conn) => conn.close((0u32).into(), b"superseded duplicate"),
            Disposition::Retain(conn) => self.retain_inbound(link, conn),
        }
        result
    }

    /// Return a healthy connection to `host`, dialing at most once.
    pub async fn ensure_connected(
        &self,
        host: HostId,
        addrs: Vec<SocketAddr>,
    ) -> Result<quinn::Connection, String> {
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
        match self.dial(host, &addrs).await {
            Ok(conn) => {
                link.outbound.store(true, Ordering::Release);
                let mut resolved = self.resolve(&link, host, conn, Origin::Outbound)?;
                if self.winner_is_inbound(host) {
                    // Our outbound may be superseded by the winning inbound the
                    // peer is dialing concurrently; wait for it so callers never
                    // receive a handle that is about to be closed.
                    let deadline = Instant::now() + HANDOFF_GRACE;
                    while Instant::now() < deadline {
                        if let Some((stored, Origin::Inbound)) = Self::stored_any(&link) {
                            if stored.close_reason().is_none() {
                                resolved = stored;
                                break;
                            }
                        }
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
                if resolved.close_reason().is_none() {
                    Ok(resolved)
                } else {
                    Err("connection superseded".to_string())
                }
            }
            Err(error) => {
                if let Some(conn) = Self::healthy(&link) {
                    Ok(conn)
                } else {
                    Err(error)
                }
            }
        }
    }

    async fn dial(&self, host: HostId, addrs: &[SocketAddr]) -> Result<quinn::Connection, String> {
        let client = crate::quic_transport::configure_client_for_daemon(Some(host))?;
        let mut last = String::from("no address");
        for addr in addrs {
            let server_name = crate::security_config::tls_server_name();
            let connecting = match self
                .endpoint
                .connect_with(client.clone(), *addr, &server_name)
            {
                Ok(c) => c,
                Err(e) => {
                    last = format!("connect {addr}: {e}");
                    continue;
                }
            };
            match tokio::time::timeout(CONNECT_TIMEOUT, connecting).await {
                Ok(Ok(conn)) => match self.exchange_identity(&conn).await {
                    Ok(remote) => {
                        if !self.hello_compatible(&remote) {
                            conn.close((0u32).into(), b"broker profile mismatch");
                            last = format!(
                                "profile mismatch on {addr}: remote daemon {}",
                                remote.daemon_id
                            );
                            continue;
                        }
                        if remote.daemon_id != host {
                            conn.close((0u32).into(), b"peer identity mismatch");
                            last = format!(
                                "identity mismatch on {addr}: expected {host}, got {}",
                                remote.daemon_id
                            );
                            continue;
                        }
                        return Ok(conn);
                    }
                    Err(e) => {
                        last = format!("identity exchange {addr}: {e}");
                    }
                },
                Ok(Err(e)) => last = format!("handshake {addr}: {e}"),
                Err(_) => last = format!("handshake timeout {addr}"),
            }
        }
        Err(last)
    }

    /// Whether a peer's advertised security/domain profile is compatible with
    /// ours. A non-empty domain intersection is always required; an empty local
    /// domain set matches nothing.
    fn hello_compatible(&self, remote: &BrokerHello) -> bool {
        if remote.security_mode != self.config.security_mode
            || remote.cipher != self.config.cipher
            || remote.transport != self.config.transport
            || remote.bulk != self.config.bulk
        {
            return false;
        }
        remote
            .domains
            .iter()
            .any(|d| self.config.local_domains.contains(d))
    }

    fn local_hello(&self) -> BrokerHello {
        BrokerHello {
            gateway_version: GATEWAY_VERSION,
            daemon_id: self.config.local_daemon_id,
            domains: self.config.local_domains.to_vec(),
            security_mode: self.config.security_mode,
            cipher: self.config.cipher,
            transport: self.config.transport,
            bulk: self.config.bulk,
        }
    }

    /// Initiator side: open the first bi-stream, send our hello, read theirs.
    async fn exchange_identity(&self, conn: &quinn::Connection) -> Result<BrokerHello, String> {
        let exchange = async {
            let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
            let encoded = encode_broker_hello(&self.local_hello());
            send.write_all(&encoded).await.map_err(|e| e.to_string())?;
            send.finish().map_err(|e| e.to_string())?;
            let reply = recv
                .read_to_end(BROKER_HELLO_CAP)
                .await
                .map_err(|e| e.to_string())?;
            let remote =
                crate::broker::hello::decode_broker_hello(&reply).map_err(|e| e.to_string())?;
            crate::security_config::verify_quic_peer_identity(
                conn,
                remote.daemon_id,
                "broker client identity",
            )?;
            Ok(remote)
        };
        tokio::time::timeout(HELLO_TIMEOUT, exchange)
            .await
            .map_err(|_| "broker hello timeout".to_string())?
    }

    /// Responder side: accept the first bi-stream, read their hello, reply
    /// with our own hello so the initiator can key the connection by host id.
    async fn respond_identity(&self, conn: &quinn::Connection) -> Result<BrokerHello, String> {
        let exchange = async {
            let (mut send, mut recv) = conn.accept_bi().await.map_err(|e| e.to_string())?;
            let data = recv
                .read_to_end(BROKER_HELLO_CAP)
                .await
                .map_err(|e| e.to_string())?;
            let remote =
                crate::broker::hello::decode_broker_hello(&data).map_err(|e| e.to_string())?;
            crate::security_config::verify_quic_peer_identity(
                conn,
                remote.daemon_id,
                "broker server identity",
            )?;
            let encoded = encode_broker_hello(&self.local_hello());
            send.write_all(&encoded).await.map_err(|e| e.to_string())?;
            send.finish().map_err(|e| e.to_string())?;
            Ok(remote)
        };
        tokio::time::timeout(HELLO_TIMEOUT, exchange)
            .await
            .map_err(|_| "broker hello timeout".to_string())?
    }

    /// Number of dials performed. Tests use this to assert coalescing.
    pub fn connect_attempts(&self) -> usize {
        self.connect_attempts.load(Ordering::SeqCst)
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    pub fn is_connected(&self, host: HostId) -> bool {
        let link = { self.links.lock().unwrap().get(&host).cloned() };
        link.map(|l| Self::healthy(&l).is_some()).unwrap_or(false)
    }

    /// Seal a topic payload for the host.
    ///
    /// Classic mode is a pass-through (QUIC already protects the link). QKD
    /// mode wraps the payload in the per-message AEAD envelope. The broker has
    /// no publication id, so it must use the uncached `seal_for_daemon`; the
    /// cached `seal_topic_for_daemon` would alias every later payload on the
    /// same `(daemon, topic)` to the first sealed envelope.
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

    /// Open a topic payload received from the host.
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

    /// Write one topic frame on the persistent stream for its `(domain, topic)`.
    ///
    /// The payload is compressed first (the 0/1 tag is mandatory for
    /// `decompress`) and then sealed; the receive path opens before it
    /// decompresses. One long-lived unidirectional stream per topic avoids the
    /// stream-open/accept syscall and scheduler overhead of the previous
    /// one-stream-per-frame protocol, which dominated small-message latency.
    /// Requires an established link; callers call `ensure_connected` before
    /// flushing. Returns `Err` when the host is not connected or the stream
    /// failed (the entry is removed so the next call recreates it).
    pub async fn send_topic(
        &self,
        host: HostId,
        frame: &crate::broker::wire::TopicFrame,
    ) -> Result<(), String> {
        self.send_topic_mode(host, frame, false).await
    }

    /// Send a whole large best-effort frame on one of the persistent stripes.
    ///
    /// Frames are distributed round-robin across independent QUIC streams so a
    /// lost packet on one stream cannot head-of-line block the next frame.
    /// Best-effort consumers must tolerate cross-stripe reordering; reliable
    /// topics never take this path.
    async fn send_striped(
        &self,
        link: &HostLink,
        conn: &quinn::Connection,
        conn_id: u64,
        frame: &crate::broker::wire::WireFrame<'_>,
        stripes: usize,
    ) -> Result<(), String> {
        let stripe = (link.stripe_seq.fetch_add(1, Ordering::Relaxed) as usize) % stripes;
        let key = (frame.domain_id, frame.topic_hash, stripe);
        let stream = {
            let mut streams = link.stripe_streams.lock().await;
            if streams
                .get(&key)
                .is_none_or(|(stored_conn, _)| *stored_conn != conn_id)
            {
                if streams.len() >= MAX_SEND_STREAMS {
                    if let Some(oldest) = streams.keys().next().copied() {
                        streams.remove(&oldest);
                    }
                }
                let send = conn.open_uni().await.map_err(|e| e.to_string())?;
                streams.insert(key, (conn_id, Arc::new(tokio::sync::Mutex::new(send))));
            }
            streams.get(&key).expect("stripe inserted above").1.clone()
        };

        let write = async {
            let mut send = stream.lock().await;
            crate::broker::wire::write_wire_frame(&mut send, frame).await
        };
        let result = tokio::time::timeout(TOPIC_WRITE_TIMEOUT, write).await;
        let error = match result {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(error)) => error,
            Err(_) => "topic write timed out".to_string(),
        };
        let mut streams = link.stripe_streams.lock().await;
        if streams
            .get(&key)
            .is_some_and(|(_, current)| Arc::ptr_eq(current, &stream))
        {
            streams.remove(&key);
        }
        Err(error)
    }

    /// Split a large best-effort frame into independent QUIC uni streams.
    /// Each stream carries an internal chunk frame; the receiver reassembles
    /// them before decompression/injection. Fallback when striped streams are
    /// disabled (`QAXON_QUIC_BEST_EFFORT_STRIPES<=1`).
    async fn send_bulk(
        &self,
        conn: &quinn::Connection,
        frame: crate::broker::wire::WireFrame<'_>,
        seq: u64,
    ) -> Result<(), String> {
        let domain_id = frame.domain_id;
        let topic_hash = frame.topic_hash;
        let data = frame.payload.into_tagged();
        let total = data.len();
        if total > crate::broker::wire::MAX_FRAME_PAYLOAD {
            return Err("bulk frame exceeds maximum".to_string());
        }
        let count = QUIC_BULK_STREAMS
            .min(total.div_ceil(QUIC_BULK_CHUNK_MIN))
            .max(1);
        let count_u16 = count as u16;
        let chunk_size = total.div_ceil(count);
        for index in 0..count {
            let start = index * chunk_size;
            if start >= total {
                break;
            }
            let end = (start + chunk_size).min(total);
            let mut chunk_data = Vec::with_capacity(1 + QUIC_BULK_HEADER + (end - start));
            // The generic topic reader consumes one tag byte before the
            // payload; keep it zero for the chunk envelope.
            chunk_data.push(0);
            chunk_data.extend_from_slice(&seq.to_be_bytes());
            chunk_data.extend_from_slice(&(index as u16).to_be_bytes());
            chunk_data.extend_from_slice(&count_u16.to_be_bytes());
            chunk_data.extend_from_slice(&(total as u32).to_be_bytes());
            chunk_data.extend_from_slice(&data[start..end]);
            let chunk = crate::broker::wire::TopicFrame {
                domain_id: domain_id | QUIC_BULK_FLAG,
                topic_hash,
                data: chunk_data,
            };
            let mut send = conn.open_uni().await.map_err(|e| e.to_string())?;
            crate::broker::wire::write_topic_frame(&mut send, &chunk).await?;
            let _ = send.finish();
        }
        Ok(())
    }

    /// Send a topic frame, optionally using a QUIC datagram for small
    /// best-effort payloads. Datagrams avoid stream state/ACK latency but are
    /// unreliable, so reliable topics always use the persistent stream path.
    /// Large best-effort frames are striped across persistent streams unless
    /// `QAXON_QUIC_BEST_EFFORT_STRIPES<=1`.
    pub async fn send_topic_mode(
        &self,
        host: HostId,
        frame: &crate::broker::wire::TopicFrame,
        allow_datagram: bool,
    ) -> Result<(), String> {
        let link = self.link(host);
        let conn = Self::healthy(&link).ok_or_else(|| "not connected".to_string())?;
        let conn_id = conn.stable_id() as u64;
        let key = (frame.domain_id, frame.topic_hash);
        // Classic mode keeps an uncompressed payload borrowed. QKD still needs
        // a contiguous plaintext to seal, and compressed frames are already
        // owned by the encoder.
        let payload = match self.config.qkd_message_crypto.as_ref() {
            Some(crypto) => {
                let compressed = crate::compress::compress(&frame.data);
                crate::broker::wire::WirePayload::Tagged(
                    crypto
                        .seal_for_daemon(
                            host,
                            crate::security::WireContext::topic_in_domain(
                                frame.domain_id,
                                frame.topic_hash,
                            ),
                            &compressed,
                        )
                        .await?,
                )
            }
            None => match crate::compress::prepare(&frame.data) {
                crate::compress::Prepared::Raw(data) => crate::broker::wire::WirePayload::Raw(data),
                crate::compress::Prepared::Compressed(data) => {
                    let mut tagged = Vec::with_capacity(5 + data.len());
                    tagged.push(1);
                    tagged.extend_from_slice(&(frame.data.len() as u32).to_be_bytes());
                    tagged.extend_from_slice(&data);
                    crate::broker::wire::WirePayload::Tagged(tagged)
                }
            },
        };
        let wire_frame = crate::broker::wire::WireFrame {
            domain_id: frame.domain_id,
            topic_hash: frame.topic_hash,
            payload,
        };
        let wire_len = wire_frame.payload.wire_len();

        let stripes = best_effort_stripes();
        if allow_datagram && stripes > 1 && wire_len >= QUIC_BULK_THRESHOLD {
            return self
                .send_striped(&link, &conn, conn_id, &wire_frame, stripes)
                .await;
        }

        if allow_datagram && wire_len >= QUIC_BULK_THRESHOLD {
            let now = Instant::now();
            let key = (frame.domain_id, frame.topic_hash);
            let use_bulk = {
                let mut last = link.bulk_last.lock().unwrap();
                let due = last.get(&key).is_none_or(|previous| {
                    now.duration_since(*previous) >= Duration::from_millis(100)
                });
                if due {
                    last.insert(key, now);
                }
                due
            };
            if use_bulk {
                let seq = link.bulk_seq.fetch_add(1, Ordering::Relaxed);
                return self.send_bulk(&conn, wire_frame, seq).await;
            }
        }

        if allow_datagram && wire_len <= 1000 {
            if let Ok(encoded) = crate::broker::wire::encode_wire_frame(&wire_frame) {
                if conn.send_datagram(encoded.into()).is_ok() {
                    return Ok(());
                }
            }
        }

        let stream = {
            let mut streams = link.send_streams.lock().await;
            if streams
                .get(&key)
                .is_none_or(|(stored_conn, _)| *stored_conn != conn_id)
            {
                if streams.len() >= MAX_SEND_STREAMS {
                    if let Some(oldest) = streams.keys().next().copied() {
                        streams.remove(&oldest);
                    }
                }
                let send = conn.open_uni().await.map_err(|e| e.to_string())?;
                streams.insert(key, (conn_id, Arc::new(tokio::sync::Mutex::new(send))));
            }
            streams.get(&key).expect("stream inserted above").1.clone()
        };

        let write = async {
            let mut send = stream.lock().await;
            crate::broker::wire::write_wire_frame(&mut send, &wire_frame).await
        };
        let result = tokio::time::timeout(TOPIC_WRITE_TIMEOUT, write).await;
        let error = match result {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(error)) => error,
            Err(_) => "topic write timed out".to_string(),
        };
        let mut streams = link.send_streams.lock().await;
        if streams
            .get(&key)
            .is_some_and(|(_, current)| Arc::ptr_eq(current, &stream))
        {
            streams.remove(&key);
        }
        Err(error)
    }

    /// Accept inbound connections and answer the identity exchange.
    pub fn spawn_accept(self: &Arc<Self>) {
        let endpoint = self.endpoint.clone();
        let manager = Arc::clone(self);
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let manager = Arc::clone(&manager);
                tokio::spawn(async move {
                    let conn = match incoming.await {
                        Ok(conn) => conn,
                        Err(_) => return,
                    };
                    match manager.respond_identity(&conn).await {
                        Ok(remote) => {
                            if manager.hello_compatible(&remote) {
                                let _ = manager.register_inbound(remote.daemon_id, conn);
                            } else {
                                tracing::warn!(
                                    "broker inbound profile mismatch from daemon {}",
                                    remote.daemon_id
                                );
                                conn.close((0u32).into(), b"broker profile mismatch");
                            }
                        }
                        Err(error) => tracing::warn!("broker inbound identity failed: {error}"),
                    }
                });
            }
        });
    }

    /// Accept loop that answers the identity exchange, arbitrates duplicates,
    /// and dispatches inbound uni topic streams to `sink`.
    ///
    /// Reading is done by a supervisor that attaches exactly one reader to each
    /// host's current winning connection. The winner can be the connection WE
    /// dialed (when we hold the lower daemon id), which this accept loop never
    /// sees, so reading must not depend on which side initiated the connection.
    pub fn spawn_accept_with_topic_sink(self: &Arc<Self>, sink: TopicSink) {
        {
            let manager = Arc::clone(self);
            let sink = sink.clone();
            tokio::spawn(async move {
                loop {
                    let hosts: Vec<HostId> =
                        manager.links.lock().unwrap().keys().copied().collect();
                    for host in hosts {
                        manager.ensure_winner_reader(host, &sink);
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            });
        }
        let endpoint = self.endpoint.clone();
        let manager = Arc::clone(self);
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let manager = Arc::clone(&manager);
                tokio::spawn(async move {
                    let conn = match incoming.await {
                        Ok(conn) => conn,
                        Err(_) => return,
                    };
                    let remote = match manager.respond_identity(&conn).await {
                        Ok(remote) => remote,
                        Err(error) => {
                            tracing::warn!("broker inbound identity failed: {error}");
                            return;
                        }
                    };
                    if !manager.hello_compatible(&remote) {
                        tracing::warn!(
                            "broker inbound profile mismatch from daemon {}",
                            remote.daemon_id
                        );
                        conn.close((0u32).into(), b"profile mismatch");
                        return;
                    }
                    // The reader supervisor reads whichever connection wins.
                    manager.register_inbound(remote.daemon_id, conn);
                });
            }
        });
    }

    /// Attach a reader to `host`'s current winning connection unless one is
    /// already attached to it.
    fn ensure_winner_reader(self: &Arc<Self>, host: HostId, sink: &TopicSink) {
        let link = self.link(host);
        let Some((conn, _)) = Self::stored_any(&link) else {
            return;
        };
        if conn.close_reason().is_some() {
            return;
        }
        let id = conn.stable_id() as u64;
        {
            let mut attached = link.reader_attached.lock().unwrap();
            if *attached == Some(id) {
                return;
            }
            *attached = Some(id);
        }
        let manager = Arc::clone(self);
        let sink = sink.clone();
        let reader_link = link.clone();
        tokio::spawn(async move {
            manager.read_topic_streams(host, conn, sink).await;
            let mut attached = reader_link.reader_attached.lock().unwrap();
            if *attached == Some(id) {
                *attached = None;
            }
        });
    }

    /// Read and dispatch inbound uni topic streams from a winner connection.
    ///
    /// Each accepted stream is a persistent per-topic stream, so it gets its
    /// own reader task. A slow KME lookup or decompression for one topic must
    /// not head-of-line block the other topics on the same host link.
    async fn read_topic_streams(
        self: Arc<Self>,
        host: HostId,
        conn: quinn::Connection,
        sink: TopicSink,
    ) {
        {
            let manager = Arc::clone(&self);
            let sink = sink.clone();
            let datagram_conn = conn.clone();
            tokio::spawn(async move {
                while let Ok(data) = datagram_conn.read_datagram().await {
                    match crate::broker::wire::decode_topic_frame(&data) {
                        Ok(frame) => manager.handle_topic_frame(frame, &sink).await,
                        Err(error) => tracing::debug!("broker dropping datagram: {error}"),
                    }
                }
            });
        }
        while let Ok(recv) = conn.accept_uni().await {
            let manager = Arc::clone(&self);
            let sink = sink.clone();
            tokio::spawn(async move {
                manager.read_one_topic_stream(host, recv, sink).await;
            });
        }
    }

    /// Read every frame carried by one persistent topic stream.
    async fn read_one_topic_stream(
        self: Arc<Self>,
        host: HostId,
        mut recv: quinn::RecvStream,
        sink: TopicSink,
    ) {
        loop {
            match tokio::time::timeout(
                PERSISTENT_STREAM_IDLE_TIMEOUT,
                self.read_topic_frame_into(host, &mut recv, &sink),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    tracing::debug!("broker topic stream ended: {error}");
                    break;
                }
                Err(_) => {
                    tracing::debug!("broker topic stream idle timeout");
                    break;
                }
            }
        }
    }

    /// Read one stream frame, filling a reserved ring span in place when the
    /// frame is an uncompressed classic-mode payload.
    async fn read_topic_frame_into(
        &self,
        host: HostId,
        recv: &mut quinn::RecvStream,
        sink: &TopicSink,
    ) -> Result<(), String> {
        use crate::broker::wire::{TopicFrame, MAX_FRAME_PAYLOAD, TOPIC_FRAME_HEADER};

        let mut header = [0u8; TOPIC_FRAME_HEADER];
        recv.read_exact(&mut header)
            .await
            .map_err(|error| format!("read frame header: {error}"))?;
        let domain = u32::from_be_bytes(header[0..4].try_into().unwrap());
        let topic = u64::from_be_bytes(header[4..12].try_into().unwrap());
        let wire_len = u32::from_be_bytes(header[12..16].try_into().unwrap()) as usize;
        if wire_len == 0 || wire_len > MAX_FRAME_PAYLOAD {
            return Err("frame payload exceeds maximum".to_string());
        }

        let mut tag = [0u8; 1];
        recv.read_exact(&mut tag)
            .await
            .map_err(|error| format!("read frame tag: {error}"))?;
        let classic_identity = self.config.security_mode == SecurityMode::Classic
            && self.config.qkd_message_crypto.is_none();
        if tag[0] == 0 && classic_identity && self.domain_allowed(domain) {
            use crate::broker::wire::{
                split_source_meta, SOURCE_META_MAX_HEADER_LEN, SOURCE_QOS_HEADER_LEN,
            };
            let payload_len = wire_len - 1;
            let prefix_len = payload_len.min(SOURCE_META_MAX_HEADER_LEN);
            let mut prefix = [0u8; SOURCE_META_MAX_HEADER_LEN];
            if prefix_len > 0 {
                recv.read_exact(&mut prefix[..prefix_len])
                    .await
                    .map_err(|error| format!("read frame payload: {error}"))?;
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
                write_inject_prefix_and_quic(&mut write, initial, recv, payload_len - prefix_len)
                    .await?;
                if write.commit_if_current().is_none() {
                    tracing::warn!(domain, topic, "dropping stale in-place QUIC frame");
                }
                return Ok(());
            }
            // Fallback path: keep the raw frame bytes (including any QoS
            // header) and let handle_topic_frame strip/inject it.
            let mut data = Vec::with_capacity(wire_len.min(PREALLOCATE_LIMIT));
            data.push(tag[0]);
            data.extend_from_slice(&prefix[..prefix_len]);
            let mut remaining = payload_len - prefix_len;
            while remaining > 0 {
                let take = remaining.min(READ_CHUNK);
                let start = data.len();
                data.resize(start + take, 0);
                recv.read_exact(&mut data[start..])
                    .await
                    .map_err(|error| format!("read frame payload: {error}"))?;
                remaining -= take;
            }
            self.handle_topic_frame(
                TopicFrame {
                    domain_id: domain,
                    topic_hash: topic,
                    data,
                },
                sink,
            )
            .await;
            return Ok(());
        }

        let mut data = Vec::with_capacity(wire_len.min(PREALLOCATE_LIMIT));
        data.push(tag[0]);
        let mut remaining = wire_len - 1;
        while remaining > 0 {
            let take = remaining.min(READ_CHUNK);
            let start = data.len();
            data.resize(start + take, 0);
            recv.read_exact(&mut data[start..])
                .await
                .map_err(|error| format!("read frame payload: {error}"))?;
            remaining -= take;
        }
        if domain & QUIC_BULK_FLAG != 0 {
            if data.len() <= 1 {
                return Err("truncated bulk chunk".to_string());
            }
            self.handle_bulk_chunk(host, domain & !QUIC_BULK_FLAG, topic, &data[1..], sink)
                .await?;
            return Ok(());
        }
        self.handle_topic_frame(
            TopicFrame {
                domain_id: domain,
                topic_hash: topic,
                data,
            },
            sink,
        )
        .await;
        Ok(())
    }

    /// Reassemble one chunk of a large best-effort frame and deliver the frame
    /// once every chunk has arrived.
    async fn handle_bulk_chunk(
        &self,
        host: HostId,
        domain: u32,
        topic: u64,
        data: &[u8],
        sink: &TopicSink,
    ) -> Result<(), String> {
        if data.len() < QUIC_BULK_HEADER {
            return Err("truncated bulk header".to_string());
        }
        let seq = u64::from_be_bytes(data[0..8].try_into().unwrap());
        let index = u16::from_be_bytes(data[8..10].try_into().unwrap());
        let count = u16::from_be_bytes(data[10..12].try_into().unwrap());
        let total = u32::from_be_bytes(data[12..16].try_into().unwrap()) as usize;
        if count == 0 || count as usize > 16 || index >= count {
            return Err("invalid bulk chunk index/count".to_string());
        }
        if total == 0 || total > crate::broker::wire::MAX_FRAME_PAYLOAD {
            return Err("invalid bulk frame size".to_string());
        }
        let chunk = &data[QUIC_BULK_HEADER..];
        if chunk.is_empty() {
            return Err("empty bulk chunk".to_string());
        }
        let key = (host, domain, topic, seq);
        let assembled = {
            let mut map = self.bulk_reassembly.lock().unwrap();
            let now = Instant::now();
            map.retain(|_, assembly| {
                now.duration_since(assembly.created) < QUIC_BULK_REASSEMBLY_TTL
            });
            if map.len() >= QUIC_BULK_REASSEMBLY_MAX && !map.contains_key(&key) {
                if let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, assembly)| assembly.created)
                    .map(|(key, _)| *key)
                {
                    map.remove(&oldest);
                }
            }
            let assembly = map.entry(key).or_insert_with(|| BulkAssembly {
                total,
                count,
                chunks: vec![None; count as usize],
                received: 0,
                created: now,
            });
            if assembly.total != total || assembly.count != count {
                map.remove(&key);
                return Err("bulk chunk metadata mismatch".to_string());
            }
            if assembly.chunks[index as usize].is_some() {
                return Err("duplicate bulk chunk".to_string());
            }
            assembly.chunks[index as usize] = Some(chunk.to_vec());
            assembly.received += 1;
            if assembly.received == assembly.count as usize {
                let assembly = map.remove(&key).expect("assembly present");
                let mut out = Vec::with_capacity(assembly.total);
                for chunk in assembly.chunks {
                    let chunk = chunk.ok_or("missing bulk chunk")?;
                    out.extend_from_slice(&chunk);
                }
                if out.len() != assembly.total {
                    return Err("bulk frame length mismatch".to_string());
                }
                Some(out)
            } else {
                None
            }
        };
        if let Some(data) = assembled {
            self.handle_topic_frame(
                crate::broker::wire::TopicFrame {
                    domain_id: domain,
                    topic_hash: topic,
                    data,
                },
                sink,
            )
            .await;
        }
        Ok(())
    }

    /// Open, decompress, and deliver one received topic frame.
    async fn handle_topic_frame(&self, frame: crate::broker::wire::TopicFrame, sink: &TopicSink) {
        if !self.domain_allowed(frame.domain_id) {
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
            if size > crate::broker::wire::MAX_FRAME_PAYLOAD {
                tracing::warn!("broker dropping oversized frame: {size} bytes");
                return;
            }
        }
        let data = match crate::compress::decompress_cow(&opened) {
            Ok(data) if data.len() <= crate::broker::wire::MAX_FRAME_PAYLOAD => data,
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

    /// Register an accepted connection and arbitrate duplicates, returning
    /// whether the accepted connection is the stored winner.
    pub fn register_inbound(&self, remote: HostId, conn: quinn::Connection) -> bool {
        if self.is_tombstoned(remote) {
            conn.close((0u32).into(), b"host removed");
            return false;
        }
        let candidate_id = conn.stable_id();
        let link = self.link(remote);
        match self.resolve(&link, remote, conn, Origin::Inbound) {
            Ok(winner) => winner.stable_id() == candidate_id,
            Err(_) => false,
        }
    }

    /// Whether a topic frame's domain is one this daemon serves. Matches
    /// `hello_compatible`: an empty local set matches nothing.
    fn domain_allowed(&self, domain: u32) -> bool {
        self.config.local_domains.contains(&domain)
    }

    /// Close the stored connection without clearing the slot. Tests use this to
    /// simulate a link failure while the arbitration state stays in place.
    #[doc(hidden)]
    pub fn close_stored_for_test(&self, host: HostId) {
        let link = self.link(host);
        let guard = link.conn.lock().unwrap();
        if let Some((conn, _)) = guard.as_ref() {
            conn.close((0u32).into(), b"test drop");
        }
    }

    /// Retry a host's connection until it succeeds or the host is removed.
    /// At most one worker is spawned per host.
    pub fn spawn_retry(self: &Arc<Self>, host: HostId, addrs: Vec<SocketAddr>) {
        let link = self.link(host);
        // Refresh the address set on every call, even when the worker already
        // exists: a peer that restarts on a new ephemeral port must be dialed
        // at its new address, not the one captured when the worker was spawned.
        let endpoint_changed = {
            let mut current = link.addrs.lock().unwrap();
            let changed = !current.is_empty() && !same_addr_set(&current, &addrs);
            *current = addrs;
            changed
        };
        if endpoint_changed {
            // The peer moved to a new broker endpoint. A still-open connection
            // to the previous broker instance would keep `is_connected` true
            // and prevent the worker from dialing the replacement.
            let conn = link.conn.lock().unwrap().take();
            if let Some((conn, _)) = conn {
                conn.close((0u32).into(), b"endpoint changed");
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
                if manager.is_connected(host) {
                    tokio::time::sleep(RETRY_DELAY).await;
                    continue;
                }
                let addrs = worker_link.addrs.lock().unwrap().clone();
                let _ = manager.ensure_connected(host, addrs).await;
                tokio::time::sleep(RETRY_DELAY).await;
            }
        });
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
                Some((conn, _)) => conn.close_reason().is_none(),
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
                conn.close((0u32).into(), b"host removed");
            }
        }
    }

    /// Clear a removal tombstone so the host may be linked again. Discovery
    /// must call this when a removed host re-appears and then call
    /// `spawn_retry` again, because the previous retry worker exited when the
    /// link was removed.
    pub fn reattach_host(&self, host: HostId) {
        self.tombstones.lock().unwrap().remove(&host);
    }

    fn is_tombstoned(&self, host: HostId) -> bool {
        self.tombstones.lock().unwrap().contains(&host)
    }
}

fn same_addr_set(a: &[SocketAddr], b: &[SocketAddr]) -> bool {
    let mut left = a.to_vec();
    let mut right = b.to_vec();
    left.sort_unstable();
    right.sort_unstable();
    left.dedup();
    right.dedup();
    left == right
}

/// Convert a host's advertised IPv4 candidates and port into socket addresses,
/// dropping a zero port and unspecified addresses.
pub fn usable_addrs(addrs: &[[u8; 4]], port: u16) -> Vec<std::net::SocketAddr> {
    use std::net::{IpAddr, Ipv4Addr};
    if port == 0 {
        return Vec::new();
    }
    addrs
        .iter()
        .map(|a| std::net::SocketAddr::new(IpAddr::V4(Ipv4Addr::from(*a)), port))
        .filter(|a| !a.ip().is_unspecified())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lower_id_keeps_its_outbound_and_closes_inbound() {
        // We are daemon 1, peer is daemon 2 => we are the designated dialer.
        assert_eq!(DuplicateAction::decide(1, 2), DuplicateAction::KeepExisting);
    }

    #[test]
    fn higher_id_adopts_inbound_and_closes_outbound() {
        assert_eq!(DuplicateAction::decide(2, 1), DuplicateAction::AdoptInbound);
    }

    #[test]
    fn closure_topic_receiver_has_no_direct_begin_hook() {
        let sink: TopicSink = Arc::new(|_domain, _topic, _data: &[u8]| {});
        assert!(sink.begin(0, 0, 16).is_none());
    }

    #[test]
    fn usable_addrs_filters_unspecified_and_zero_port() {
        assert!(usable_addrs(&[[10, 0, 0, 1]], 0).is_empty());
        assert!(usable_addrs(&[[0, 0, 0, 0]], 5000).is_empty());
        assert_eq!(usable_addrs(&[[10, 0, 0, 1]], 5000).len(), 1);
    }

    fn manager_with(
        domains: &'static [u32],
        mode: SecurityMode,
        cipher: QuicCipher,
    ) -> Arc<HostLinkManager> {
        use quinn::{Endpoint, EndpointConfig, TokioRuntime};
        crate::quic_transport::install_quic_crypto();
        let (cert, key) = crate::quic_transport::generate_self_signed_certs();
        let server = crate::quic_transport::configure_server(cert, key).unwrap();
        let socket = std::net::UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        let endpoint = Endpoint::new(
            EndpointConfig::default(),
            Some(server),
            socket,
            Arc::new(TokioRuntime),
        )
        .unwrap();
        HostLinkManager::new(
            endpoint,
            BrokerConfig {
                local_daemon_id: 1,
                local_domains: domains,
                security_mode: mode,
                cipher,
                transport: BrokerTransport::Quic,
                qkd_message_crypto: None,
                bulk: false,
            },
        )
    }

    fn hello(domains: Vec<u32>, mode: SecurityMode, cipher: QuicCipher) -> BrokerHello {
        BrokerHello {
            gateway_version: GATEWAY_VERSION,
            daemon_id: 2,
            domains,
            security_mode: mode,
            cipher,
            transport: BrokerTransport::Quic,
            bulk: false,
        }
    }

    struct CaptureSink {
        payload: Arc<Mutex<Vec<u8>>>,
        source_qos: Arc<Mutex<Option<crate::types::SourceQos>>>,
        source_gid: Arc<Mutex<Option<[u8; 16]>>>,
    }

    impl TopicReceiver for CaptureSink {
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
            _domain: u32,
            _topic: u64,
            data: &[u8],
            source_qos: Option<crate::types::SourceQos>,
            source_gid: Option<[u8; 16]>,
        ) {
            *self.payload.lock().unwrap() = data.to_vec();
            *self.source_qos.lock().unwrap() = source_qos;
            *self.source_gid.lock().unwrap() = source_gid;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bulk_chunks_reassemble_into_one_topic_frame() {
        let manager = manager_with(&[0], SecurityMode::Classic, QuicCipher::ChaCha20Poly1305);
        let capture = Arc::new(Mutex::new(Vec::new()));
        let qos_capture = Arc::new(Mutex::new(None));
        let gid_capture = Arc::new(Mutex::new(None));
        let sink: TopicSink = Arc::new(CaptureSink {
            payload: capture.clone(),
            source_qos: qos_capture.clone(),
            source_gid: gid_capture.clone(),
        });
        let payload: Vec<u8> = (0..300 * 1024).map(|i| (i % 251) as u8).collect();
        let qos = crate::types::SourceQos {
            tag: crate::types::SOURCE_QOS_VALID | crate::types::SOURCE_QOS_RELIABLE,
            deadline_ns: 500_000_000,
            lifespan_ns: u64::MAX,
            lease_ns: u64::MAX,
        };
        let gid = [0x6eu8; 16];
        let wrapped = crate::broker::wire::wrap_source_meta(&payload, Some(qos), Some(gid));
        let wire = crate::compress::compress(&wrapped);
        let total = wire.len();
        let count = 4usize;
        let chunk_size = total.div_ceil(count);
        let seq = 7u64;
        for index in 0..count {
            let start = index * chunk_size;
            let end = (start + chunk_size).min(total);
            if start >= end {
                continue;
            }
            let mut chunk = Vec::with_capacity(QUIC_BULK_HEADER + (end - start));
            chunk.extend_from_slice(&seq.to_be_bytes());
            chunk.extend_from_slice(&(index as u16).to_be_bytes());
            chunk.extend_from_slice(&(count as u16).to_be_bytes());
            chunk.extend_from_slice(&(total as u32).to_be_bytes());
            chunk.extend_from_slice(&wire[start..end]);
            manager
                .handle_bulk_chunk(2, 0, 0x42, &chunk, &sink)
                .await
                .unwrap();
        }
        assert_eq!(&*capture.lock().unwrap(), &payload);
        assert_eq!(*qos_capture.lock().unwrap(), Some(qos));
        assert_eq!(*gid_capture.lock().unwrap(), Some(gid));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn classic_topic_frames_preserve_compression_and_distinct_payloads() {
        let m = manager_with(&[0], SecurityMode::Classic, QuicCipher::ChaCha20Poly1305);
        let payloads: [&[u8]; 2] = [
            b"alpha alpha alpha alpha alpha",
            b"beta beta beta beta beta beta",
        ];
        let mut opened = Vec::new();
        for payload in payloads {
            let compressed = crate::compress::compress(payload);
            let wire = m.seal_topic(2, 0, 0x42, &compressed).await.unwrap();
            let data = m.open_topic(0, 0x42, wire).await.unwrap();
            opened.push(crate::compress::decompress(&data).unwrap());
        }
        // Two payloads on the same (host, topic) must round-trip distinctly;
        // no cached seal envelope may alias the second payload to the first.
        assert_eq!(
            opened,
            payloads.iter().map(|p| p.to_vec()).collect::<Vec<_>>()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hello_compatible_requires_matching_profile_and_domain() {
        let m = manager_with(&[0], SecurityMode::Classic, QuicCipher::ChaCha20Poly1305);
        assert!(m.hello_compatible(&hello(
            vec![0],
            SecurityMode::Classic,
            QuicCipher::ChaCha20Poly1305
        )));
        assert!(!m.hello_compatible(&hello(
            vec![0],
            SecurityMode::Qkd,
            QuicCipher::ChaCha20Poly1305
        )));
        assert!(!m.hello_compatible(&hello(
            vec![0],
            SecurityMode::Classic,
            QuicCipher::Aes256Gcm
        )));
        assert!(!m.hello_compatible(&hello(
            vec![9],
            SecurityMode::Classic,
            QuicCipher::ChaCha20Poly1305
        )));
        assert!(!m.hello_compatible(&hello(
            vec![],
            SecurityMode::Classic,
            QuicCipher::ChaCha20Poly1305
        )));

        let empty = manager_with(&[], SecurityMode::Classic, QuicCipher::ChaCha20Poly1305);
        assert!(!empty.hello_compatible(&hello(
            vec![0],
            SecurityMode::Classic,
            QuicCipher::ChaCha20Poly1305
        )));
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

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spawn_retry_refreshes_addresses_for_an_existing_worker() {
        let m = manager_with(&[0], SecurityMode::Classic, QuicCipher::ChaCha20Poly1305);
        let host = 2;
        // Ports 1 and 2 on loopback are unreachable, so no dial can succeed.
        let addr_a: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let addr_b: SocketAddr = "127.0.0.1:2".parse().unwrap();
        m.spawn_retry(host, vec![addr_a]);
        // Same host with the worker already running: the address set must still
        // be refreshed so a peer that restarted on a new port stays reachable.
        m.spawn_retry(host, vec![addr_b]);
        assert_eq!(*m.link(host).addrs.lock().unwrap(), vec![addr_b]);
    }
}
