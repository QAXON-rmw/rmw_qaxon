use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use qaxon_core::broker::bridge::{InjectWrite, RingBridge};
use qaxon_core::broker::link::{
    usable_addrs, BrokerConfig, HostLinkManager, TopicReceiver, TopicSink,
};
use qaxon_core::broker::outbound::{RelayPolicy, RelayQueue};
use qaxon_core::broker::planner::{
    derive_interests_authorized, derive_remote_hosts, derive_remote_publishers,
};
use qaxon_core::broker::registry::{broker_hosts_shm_name, HostRecord, ShmBrokerHosts};
use qaxon_core::broker::tcp::TcpLinkManager;
use qaxon_core::broker::transport::BrokerTransport;
use qaxon_core::broker::wire::TopicFrame;
use qaxon_core::daemon::discovery_shm::{shm_name, ShmDiscovery};
use qaxon_core::security_mode::{QuicCipher, SecurityMode};
use quinn::{Endpoint, TokioRuntime};

/// How often the flush loop scans the host registry to start background retry
/// workers for newly discovered peers. The dials themselves run off the flush
/// loop in `HostLinkManager::spawn_retry`, so this throttle only bounds how
/// often the peer address list is rebuilt.
const RECONNECT_INTERVAL: Duration = Duration::from_secs(1);

/// How often the attached-topic set is rebuilt while the relay loop runs. A new
/// topic or peer is picked up within this bound even if no sample is published.
const RECONCILE_INTERVAL: Duration = Duration::from_millis(100);

/// Idle wait bound for the relay loop. The loop is woken by publisher signals;
/// this timeout only keeps reconcile/reconnect alive when traffic stops and
/// covers the case where signalling is unavailable.
const IDLE_FALLBACK: Duration = Duration::from_millis(100);
/// Backoff before retrying a host flush that could not send its batch.
const HOST_RETRY_BACKOFF: Duration = Duration::from_millis(25);

type TopicLastSent = Arc<Mutex<HashMap<(u64, u32, u64), Instant>>>;

/// Pending outbound payloads keyed by `(host, domain, topic)`.
type Queues = Arc<Mutex<HashMap<(u64, u32, u64), RelayQueue>>>;

/// Maximum frames drained from one topic queue per relay iteration. This keeps
/// a single busy topic from starving the wake/reconnect/reconcile loop.
const MAX_FLUSH_BATCH: usize = 16;

/// Frames ready to flush, grouped by `(host, domain, topic)`.
type PendingBatches = Vec<((u64, u32, u64), bool, bool, Vec<Vec<u8>>)>;

fn publish_self(
    daemon_id: u64,
    port: u16,
    bulk_port: u16,
    transport: BrokerTransport,
) -> Result<(), String> {
    let shm =
        ShmBrokerHosts::open_or_create(&broker_hosts_shm_name(), 256).map_err(|e| e.to_string())?;
    shm.upsert(HostRecord {
        daemon_id,
        gateway_version: qaxon_core::broker::GATEWAY_VERSION,
        transport,
        broker_port: port,
        bulk_port,
        addrs: qaxon_core::session::advertised_ipv4s(),
        state: 2,
    });
    Ok(())
}

/// Select the per-message QKD envelope exactly like `QuicTransport::new`:
/// classic mode and QKD with session-level keys carry no per-message crypto;
/// QKD with `QAXON_QKD_KEY_MODE=messages10` builds it from the environment.
fn qkd_message_crypto_from_env(
    security_mode: SecurityMode,
) -> Result<Option<Arc<qaxon_core::security::QkdMessageCrypto>>, String> {
    if security_mode != SecurityMode::Qkd {
        return Ok(None);
    }
    let mode = std::env::var("QAXON_QKD_KEY_MODE").unwrap_or_else(|_| "messages10".to_string());
    match mode.trim().to_ascii_lowercase().as_str() {
        "session" => Ok(None),
        "messages10" => Ok(Some(Arc::new(
            qaxon_core::security::QkdMessageCrypto::from_env()?,
        ))),
        value => Err(format!(
            "invalid QAXON_QKD_KEY_MODE '{value}'; expected session or messages10"
        )),
    }
}

/// Runtime-selected broker data plane.
enum BrokerLinks {
    Quic(Arc<HostLinkManager>),
    Tcp(Arc<TcpLinkManager>),
}

impl BrokerLinks {
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        match self {
            Self::Quic(manager) => manager.local_addr(),
            Self::Tcp(manager) => manager.local_addr(),
        }
    }

    fn spawn_accept_with_topic_sink(self: &Arc<Self>, sink: TopicSink) {
        match self.as_ref() {
            Self::Quic(manager) => manager.spawn_accept_with_topic_sink(sink),
            Self::Tcp(manager) => manager.spawn_accept_with_topic_sink(sink),
        }
    }

    fn spawn_retry(self: &Arc<Self>, host: u64, addrs: Vec<SocketAddr>) {
        match self.as_ref() {
            Self::Quic(manager) => manager.spawn_retry(host, addrs),
            Self::Tcp(manager) => manager.spawn_retry(host, addrs),
        }
    }

    fn is_connected(&self, host: u64) -> bool {
        match self {
            Self::Quic(manager) => manager.is_connected(host),
            Self::Tcp(manager) => manager.is_connected(host),
        }
    }

    /// TCP control links use their measured RTT to decide whether a large
    /// frame should stay on the lower-latency control path or use QUIC bulk.
    fn control_path_slow(&self, host: u64) -> bool {
        match self {
            Self::Quic(_) => false,
            Self::Tcp(manager) => manager.control_path_slow(host),
        }
    }

    fn outbound_hosts(&self) -> Vec<u64> {
        match self {
            Self::Quic(manager) => manager.outbound_hosts(),
            Self::Tcp(manager) => manager.outbound_hosts(),
        }
    }

    fn remove_host(&self, host: u64) {
        match self {
            Self::Quic(manager) => manager.remove_host(host),
            Self::Tcp(manager) => manager.remove_host(host),
        }
    }

    fn reattach_host(&self, host: u64) {
        match self {
            Self::Quic(manager) => manager.reattach_host(host),
            Self::Tcp(manager) => manager.reattach_host(host),
        }
    }

    fn prune_closed_inbound(&self) -> usize {
        match self {
            Self::Quic(manager) => manager.prune_closed_inbound(),
            Self::Tcp(manager) => manager.prune_closed_inbound(),
        }
    }

    fn reload_server_tls(&self) -> Result<bool, String> {
        match self {
            Self::Quic(manager) => manager.reload_server_tls(),
            Self::Tcp(manager) => manager.reload_tls(),
        }
    }

    async fn send_topic_mode(
        &self,
        host: u64,
        frame: &TopicFrame,
        allow_datagram: bool,
    ) -> Result<(), String> {
        match self {
            Self::Quic(manager) => manager.send_topic_mode(host, frame, allow_datagram).await,
            Self::Tcp(manager) => manager.send_topic_mode(host, frame, allow_datagram).await,
        }
    }
}

fn parse_peers(value: &str) -> Result<Vec<(u64, SocketAddr)>, String> {
    let mut out = Vec::new();
    for entry in value.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let (host, addr) = entry
            .split_once('=')
            .ok_or_else(|| format!("bad peer entry '{entry}'"))?;
        let host: u64 = host.parse().map_err(|_| format!("bad host id '{host}'"))?;
        let addr: SocketAddr = addr.parse().map_err(|_| format!("bad addr '{addr}'"))?;
        out.push((host, addr));
    }
    Ok(out)
}

/// Bridges inbound transport delivery into the local rings. The `begin`
/// override lets a transport reader fill a reserved ring span in place instead
/// of staging the payload in a `Vec` first.
struct BrokerReceiver {
    bridge: Arc<Mutex<RingBridge>>,
    shm: Arc<ShmDiscovery>,
    inject_ok: Arc<AtomicU64>,
    inject_fail: Arc<AtomicU64>,
    debug: bool,
}

impl TopicReceiver for BrokerReceiver {
    fn deliver(&self, domain: u32, topic: u64, data: &[u8]) {
        self.deliver_with_meta(domain, topic, data, None, None);
    }

    fn deliver_with_meta(
        &self,
        domain: u32,
        topic: u64,
        data: &[u8],
        source_qos: Option<qaxon_core::types::SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) {
        // Wait for a slow reliable reader without the bridge-wide lock. The
        // old path slept up to 100 ms while holding it, stalling every topic.
        qaxon_core::broker::bridge::wait_for_ring_space(&self.bridge, domain, topic, data.len());
        let ok = {
            let mut bridge = self.bridge.lock().unwrap();
            bridge.inject_or_reconcile_no_wait_with_meta(
                &self.shm, domain, topic, data, source_qos, source_gid,
            )
        };
        if ok {
            self.inject_ok.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.inject_fail.fetch_add(1, Ordering::Relaxed);
        if self.debug {
            let attached = self.bridge.lock().unwrap().has_topic(domain, topic);
            eprintln!(
                "qaxon_broker[dbg]: inject failed domain={} topic={} bytes={} attached={}",
                domain,
                topic,
                data.len(),
                attached
            );
        }
    }

    fn begin(&self, domain: u32, topic: u64, total: usize) -> Option<InjectWrite> {
        self.begin_with_meta(domain, topic, total, None, None)
    }

    fn begin_with_meta(
        &self,
        domain: u32,
        topic: u64,
        total: usize,
        source_qos: Option<qaxon_core::types::SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) -> Option<InjectWrite> {
        qaxon_core::broker::bridge::wait_for_ring_space(&self.bridge, domain, topic, total);
        self.bridge
            .lock()
            .unwrap()
            .begin_inject_no_wait_with_meta(domain, topic, total, source_qos, source_gid)
    }
}

fn main() -> Result<(), String> {
    // The daemon blocks SIGTERM/SIGINT process-wide, and this binary is
    // spawned by it: the mask survives `exec`. Clear it so ordinary process
    // management (pkill, systemd) can stop the broker.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
    }
    qaxon_core::quic_transport::install_quic_crypto();
    if let Err(error) = qaxon_core::hardening::harden_process_from_env() {
        return Err(format!("process hardening failed: {error}"));
    }
    qaxon_core::security_config::warn_if_unauthenticated();
    let _ocsp_responder = match qaxon_core::ocsp_responder::spawn_from_env() {
        Ok(Some((addr, handle))) => {
            eprintln!("qaxon_broker: OCSP responder listening on {addr}");
            Some(handle)
        }
        Ok(None) => None,
        Err(error) => return Err(format!("invalid OCSP responder configuration: {error}")),
    };
    if !qaxon_core::session::gateway_enabled() {
        eprintln!("qaxon_broker: QAXON_GATEWAY=0; broker disabled");
        return Ok(());
    }
    match qaxon_core::pki::maybe_enroll_or_renew_from_env() {
        Ok(true) => eprintln!("qaxon_broker: PKI certificate enrolled/renewed"),
        Ok(false) => {}
        Err(error) => return Err(format!("PKI enrollment failed: {error}")),
    }
    let security_mode = SecurityMode::from_env().map_err(|e| e.to_string())?;
    let cipher = QuicCipher::from_env().map_err(|e| e.to_string())?;
    let qkd_message_crypto = qkd_message_crypto_from_env(security_mode)?;
    let local_daemon_id: u64 = std::env::var("QAXON_BROKER_DAEMON_ID")
        .map_err(|_| "QAXON_BROKER_DAEMON_ID is required".to_string())?
        .parse()
        .map_err(|_| "QAXON_BROKER_DAEMON_ID must be a u64".to_string())?;
    if let Some(expected_id) = qaxon_core::security_config::local_daemon_id_from_tls(None)? {
        if expected_id != local_daemon_id {
            return Err(format!(
                "broker daemon id {local_daemon_id} does not match TLS certificate identity {expected_id}"
            ));
        }
    }
    let bind_port: u16 = std::env::var("QAXON_BROKER_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let domains: Vec<u32> = std::env::var("QAXON_BROKER_DOMAINS")
        .unwrap_or_default()
        .split(',')
        .filter_map(|d| d.trim().parse().ok())
        .collect();
    let peers = parse_peers(&std::env::var("QAXON_BROKER_PEERS").unwrap_or_default())?;
    let transport = BrokerTransport::from_env()?;
    transport.ensure_allowed()?;
    let keystore = qaxon_core::security_config::Keystore::from_env()?;
    if let Some(keystore) = keystore.as_ref() {
        let enclave = std::env::var("QAXON_TLS_ENCLAVE")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .or_else(|| {
                std::env::var("ROS_SECURITY_ENCLAVE_OVERRIDE")
                    .ok()
                    .filter(|value| !value.trim().is_empty())
            })
            .unwrap_or_else(|| "/".to_string());
        let check_domains: Vec<u32> = if domains.is_empty() {
            vec![std::env::var("ROS_DOMAIN_ID")
                .ok()
                .and_then(|value| value.trim().parse::<u32>().ok())
                .unwrap_or(0)]
        } else {
            domains.clone()
        };
        for domain in check_domains {
            keystore.load_enclave(&enclave, domain).map_err(|error| {
                format!(
                    "broker keystore validation failed for enclave '{enclave}' domain {domain}: {error}"
                )
            })?;
        }
    }

    // `local_domains` is borrowed for the manager's lifetime; leak the parsed
    // set so the config can hold a `&'static [u32]`.
    let domains: &'static [u32] = Box::leak(domains.into_boxed_slice());

    let runtime = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    runtime.block_on(async move {
        let bulk_crypto = qkd_message_crypto.clone();
        let config = BrokerConfig {
            local_daemon_id,
            local_domains: domains,
            security_mode,
            cipher,
            qkd_message_crypto,
            transport,
            bulk: false,
        };
        let manager: Arc<BrokerLinks> = match transport {
            BrokerTransport::Quic => {
                let (cert, key) = qaxon_core::quic_transport::generate_self_signed_certs();
                let server = qaxon_core::quic_transport::configure_server(cert, key)?;
                let socket = std::net::UdpSocket::bind(("0.0.0.0", bind_port))
                    .map_err(|e| e.to_string())?;
                let endpoint = Endpoint::new(
                    qaxon_core::quic_transport::endpoint_config(),
                    Some(server),
                    socket,
                    Arc::new(TokioRuntime),
                )
                .map_err(|e| e.to_string())?;
                Arc::new(BrokerLinks::Quic(HostLinkManager::new(endpoint, config)))
            }
            BrokerTransport::TcpTls | BrokerTransport::TcpPlain => {
                let manager = TcpLinkManager::bind(bind_port, config).await?;
                Arc::new(BrokerLinks::Tcp(manager))
            }
        };
        let bulk_enabled =
            std::env::var("QAXON_BROKER_QUIC_BULK").ok().as_deref() != Some("0");
        let bulk_bind_port: u16 = std::env::var("QAXON_BROKER_BULK_PORT")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        let bulk_manager: Option<Arc<HostLinkManager>> = if bulk_enabled {
            let (cert, key) = qaxon_core::quic_transport::generate_self_signed_certs();
            let server = qaxon_core::quic_transport::configure_server(cert, key)?;
            let socket = std::net::UdpSocket::bind(("0.0.0.0", bulk_bind_port))
                .map_err(|e| e.to_string())?;
            let endpoint = Endpoint::new(
                qaxon_core::quic_transport::endpoint_config(),
                Some(server),
                socket,
                Arc::new(TokioRuntime),
            )
            .map_err(|e| e.to_string())?;
            let bulk_config = BrokerConfig {
                local_daemon_id,
                local_domains: domains,
                security_mode,
                cipher,
                qkd_message_crypto: bulk_crypto,
                transport: BrokerTransport::Quic,
                bulk: true,
            };
            Some(HostLinkManager::new(endpoint, bulk_config))
        } else {
            None
        };
        eprintln!(
            "qaxon_broker: transport={} daemon {local_daemon_id} bulk={}",
            transport.as_str(),
            if bulk_manager.is_some() { "quic" } else { "off" }
        );

        // Per-`(host, domain, topic)` newest-wins queues, filled by the bridge
        // sink for the hosts `TopicKind::select_hosts` selected and drained by
        // the loop below onto the host links.
        let queues: Queues = Arc::new(Mutex::new(HashMap::new()));
        let queues_for_admit = queues.clone();
        let queues_for_sink = queues.clone();
        let bridge = Arc::new(Mutex::new(RingBridge::with_qos_admission(
            Box::new(
                move |domain: u32, topic: u64, hosts: &[u64], policy: RelayPolicy, data: &[u8]| {
                    let mut queues = queues_for_admit.lock().unwrap();
                    for host in hosts {
                        let queue = queues
                            .entry((*host, domain, topic))
                            .or_insert_with(|| RelayQueue::new(policy));
                        queue.set_policy(policy);
                        if !queue.can_accept(data.len()) {
                            return false;
                        }
                    }
                    true
                },
            ),
            Box::new(
                move |domain: u32,
                      topic: u64,
                      hosts: &[u64],
                      policy: RelayPolicy,
                      data: Vec<u8>,
                      source_qos: Option<qaxon_core::types::SourceQos>,
                      source_gid: Option<[u8; 16]>| {
                    // Carry the original publisher's offered QoS and endpoint
                    // GID across the host link inside the opaque topic
                    // payload. Receivers strip them after decompression and
                    // tag the destination ring slot with them.
                    let data = qaxon_core::broker::wire::wrap_source_meta(
                        &data,
                        source_qos,
                        source_gid,
                    );
                    let mut queues = queues_for_sink.lock().unwrap();
                    let mut data = Some(data.into_owned());
                    for (index, host) in hosts.iter().enumerate() {
                        let queue = queues
                            .entry((*host, domain, topic))
                            .or_insert_with(|| RelayQueue::new(policy));
                        queue.set_policy(policy);
                        // Move the drained buffer into the last host's queue
                        // and clone only for the extra fanout targets.
                        let payload = if index + 1 == hosts.len() {
                            data.take().unwrap()
                        } else {
                            data.as_ref().unwrap().clone()
                        };
                        queue.push(payload);
                    }
                },
            ),
        )));

        // The discovery mapping is opened once for the process lifetime. A
        // daemon restart recreates the SHM object, so the broker must be
        // restarted after a daemon restart to observe it (acceptable for now).
        let shm = Arc::new(
            ShmDiscovery::open(&shm_name()).map_err(|e| format!("open discovery shm: {e}"))?,
        );
        if qaxon_core::hardening::uid_isolation_required() && shm.header().daemon_pid != 0 {
            qaxon_core::hardening::verify_peer_uid_isolation(
                shm.header().daemon_pid,
                "broker local daemon",
            )?;
        }

        // Inbound remote frames are injected into the matching local ring.
        let debug_inject = std::env::var("QAXON_BROKER_DEBUG").is_ok_and(|v| v == "1");
        let inject_ok = Arc::new(AtomicU64::new(0));
        let inject_fail = Arc::new(AtomicU64::new(0));
        manager.spawn_accept_with_topic_sink(Arc::new(BrokerReceiver {
            bridge: bridge.clone(),
            shm: shm.clone(),
            inject_ok: inject_ok.clone(),
            inject_fail: inject_fail.clone(),
            debug: debug_inject,
        }));
        if let Some(bulk) = bulk_manager.as_ref() {
            bulk.spawn_accept_with_topic_sink(Arc::new(BrokerReceiver {
                bridge: bridge.clone(),
                shm: shm.clone(),
                inject_ok: inject_ok.clone(),
                inject_fail: inject_fail.clone(),
                debug: debug_inject,
            }));
        }

        let port = manager.local_addr().map_err(|e| e.to_string())?.port();
        let bulk_port = bulk_manager
            .as_ref()
            .map(|bulk| bulk.local_addr().map(|addr| addr.port()))
            .transpose()
            .map_err(|e| e.to_string())?
            .unwrap_or(0);
        publish_self(local_daemon_id, port, bulk_port, transport)?;

        let registry = Arc::new(
            ShmBrokerHosts::open_or_create(&broker_hosts_shm_name(), 256)
                .map_err(|e| e.to_string())?,
        );
        // Keep the self record fresh while the broker runs. Re-upsert rather
        // than touch so a record dropped by a daemon's reap is restored.
        {
            let heartbeat_registry = registry.clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_secs(10));
                heartbeat_registry.upsert(HostRecord {
                    daemon_id: local_daemon_id,
                    gateway_version: qaxon_core::broker::GATEWAY_VERSION,
                    transport,
                    broker_port: port,
                    bulk_port,
                    addrs: qaxon_core::session::advertised_ipv4s(),
                    state: 2,
                });
            });
        }
        eprintln!(
            "qaxon_broker: daemon {local_daemon_id} listening on {}",
            manager.local_addr().map_err(|e| e.to_string())?
        );
        if std::env::var("QAXON_BROKER_DEBUG").is_ok_and(|v| v == "1") {
            eprintln!("qaxon_broker[dbg]: local_daemon_id={local_daemon_id} domains={domains:?}");
        }
        for (host, addr) in peers {
            manager.spawn_retry(host, vec![addr]);
        }

        // Planner + pump + flush loop, running for the process lifetime.
        let loop_manager = manager.clone();
        let loop_bulk = bulk_manager.clone();
        let bulk_threshold: usize = std::env::var("QAXON_QUIC_BULK_THRESHOLD")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(256 * 1024);
        let bulk_min_interval = Duration::from_millis(
            std::env::var("QAXON_QUIC_BULK_MIN_INTERVAL_MS")
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(100),
        );
        let bulk_min_bytes: usize = std::env::var("QAXON_QUIC_BULK_MIN_BYTES")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(800 * 1024);
        let loop_bridge = bridge.clone();
        let loop_queues = queues.clone();
        let loop_registry = registry.clone();
        let loop_keystore = keystore.clone();
        let debug = std::env::var("QAXON_BROKER_DEBUG").is_ok_and(|v| v == "1");
        let dbg_inject_ok = inject_ok.clone();
        let dbg_inject_fail = inject_fail.clone();
        // Event-driven relay: gateway publishers signal this word, so the loop
        // reacts to a publish immediately instead of polling every 5 ms.
        let wake = Arc::new(
            qaxon_core::broker::wake::BrokerWake::open_or_create(
                &qaxon_core::broker::wake::broker_wake_shm_name(),
            )
            .map_err(|e| format!("open broker wake: {e}"))?,
        );
        wake.set_active(true);

        // One dedicated blocking thread owns the futex wait. Calling
        // `spawn_blocking` from the relay loop for every idle iteration adds a
        // task-scheduler hop to the publish-to-relay path (visible as ~tens of
        // microseconds of small-message latency).
        let (wake_tx, mut wake_rx) = tokio::sync::mpsc::channel::<()>(1);
        {
            let wake_thread = wake.clone();
            std::thread::Builder::new()
                .name("qaxon-broker-wake".into())
                .spawn(move || loop {
                    let expected = wake_thread.counter();
                    wake_thread.wait(expected, IDLE_FALLBACK);
                    match wake_tx.try_send(()) {
                        Ok(()) => {}
                        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {}
                        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => break,
                    }
                })
                .ok();
        }

        tokio::spawn(async move {
            let mut last_reconnect = Instant::now()
                .checked_sub(RECONNECT_INTERVAL)
                .unwrap_or_else(Instant::now);
            let mut last_tls_generation = qaxon_core::security_config::tls_file_change_generation();
            let mut last_reconcile = Instant::now()
                .checked_sub(RECONCILE_INTERVAL)
                .unwrap_or_else(Instant::now);
            let mut last_debug = Instant::now()
                .checked_sub(Duration::from_secs(1))
                .unwrap_or_else(Instant::now);
            let topic_last_sent: TopicLastSent = Arc::new(Mutex::new(HashMap::new()));
            let mut sent_since_debug: u64 = 0;
            let mut last_reconcile_gen = u64::MAX;
            let busy_hosts: Arc<Mutex<std::collections::HashSet<u64>>> =
                Arc::new(Mutex::new(std::collections::HashSet::new()));
            let mut retry_after: HashMap<u64, Instant> = HashMap::new();
            let (done_tx, mut done_rx) =
                tokio::sync::mpsc::unbounded_channel::<(u64, u64, bool)>();
            loop {
                while let Ok((host, count, requeued)) = done_rx.try_recv() {
                    busy_hosts.lock().unwrap().remove(&host);
                    sent_since_debug += count;
                    if requeued {
                        retry_after.insert(host, Instant::now() + HOST_RETRY_BACKOFF);
                    } else {
                        retry_after.remove(&host);
                    }
                }
                // Read the wake counter *before* draining. A publish that lands
                // during this iteration either becomes visible to `pump` below
                // or makes the futex wait return on a counter mismatch, so no
                // wakeup can be lost.
                let expected = wake.counter();

                // Reconcile on graph generation changes. The periodic fallback
                // covers a ring that was not created yet when the generation
                // last changed, without rescanning the whole node table every
                // 100 ms during steady-state traffic.
                let topology_gen = shm
                    .header()
                    .generation
                    .load(Ordering::Acquire);
                if topology_gen != last_reconcile_gen
                    || last_reconcile.elapsed() >= RECONCILE_INTERVAL
                {
                    last_reconcile = Instant::now();
                    last_reconcile_gen = topology_gen;
                    let mut active_topics = std::collections::HashSet::new();
                    for domain in domains {
                        let interests = derive_interests_authorized(
                            &shm,
                            *domain,
                            loop_keystore.as_deref(),
                        );
                        for interest in &interests {
                            active_topics.insert((interest.domain_id, interest.topic_hash));
                        }
                        loop_bridge.lock().unwrap().reconcile(&interests);
                    }
                    // Drop queues for topics that no longer have a local
                    // endpoint; otherwise a stale sample could be delivered
                    // after the publisher or subscriber disappeared.
                    loop_queues
                        .lock()
                        .unwrap()
                        .retain(|(_, domain, topic), _| active_topics.contains(&(*domain, *topic)));
                }
                let forwarded = loop_bridge.lock().unwrap().pump();

                // Start background retry workers for registry-discovered
                // peers. `spawn_retry` is idempotent per host and dials off
                // this loop, so one unreachable host can never stall pump or
                // flush; the throttle only avoids rebuilding the address list
                // every 5 ms flush tick.
                let tls_generation = qaxon_core::security_config::tls_file_change_generation();
                if last_reconnect.elapsed() >= RECONNECT_INTERVAL
                    || tls_generation != last_tls_generation
                {
                    last_tls_generation = tls_generation;
                    last_reconnect = Instant::now();
                    if let Err(error) = loop_manager.reload_server_tls() {
                        eprintln!("qaxon_broker: TLS reload rejected: {error}");
                    }
                    if let Some(bulk) = loop_bulk.as_ref() {
                        if let Err(error) = bulk.reload_server_tls() {
                            eprintln!("qaxon_broker: bulk TLS reload rejected: {error}");
                        }
                    }
                    let mut active = std::collections::HashSet::new();
                    for record in loop_registry.all() {
                        if record.daemon_id == local_daemon_id
                            || record.transport != transport
                        {
                            continue;
                        }
                        let addrs = usable_addrs(&record.addrs, record.broker_port);
                        if !addrs.is_empty() {
                            active.insert(record.daemon_id);
                            // A host that reappears must clear its removal
                            // tombstone before a retry worker can succeed.
                            loop_manager.reattach_host(record.daemon_id);
                            loop_manager.spawn_retry(record.daemon_id, addrs);
                        }
                        if let Some(bulk) = loop_bulk.as_ref() {
                            if record.bulk_port != 0 {
                                let bulk_addrs = usable_addrs(&record.addrs, record.bulk_port);
                                if !bulk_addrs.is_empty() {
                                    bulk.reattach_host(record.daemon_id);
                                    bulk.spawn_retry(record.daemon_id, bulk_addrs);
                                }
                            }
                        }
                    }
                    // Registry records are the source of truth for dialed
                    // peers. Drop outbound links and queues for hosts the
                    // daemon has reaped; inbound direct-session links are not
                    // in `outbound_hosts` and stay untouched.
                    if let Some(bulk) = loop_bulk.as_ref() {
                        for host in bulk.outbound_hosts() {
                            if !active.contains(&host) {
                                bulk.remove_host(host);
                            }
                        }
                    }
                    for host in loop_manager.outbound_hosts() {
                        if active.contains(&host) {
                            continue;
                        }
                        loop_manager.remove_host(host);
                        loop_queues
                            .lock()
                            .unwrap()
                            .retain(|(queued_host, _, _), _| *queued_host != host);
                        if debug {
                            eprintln!("qaxon_broker[dbg]: removed departed host {host}");
                        }
                    }
                    let pruned = loop_manager.prune_closed_inbound();
                    if debug && pruned > 0 {
                        eprintln!("qaxon_broker[dbg]: pruned {pruned} closed inbound links");
                    }
                    // Keep the per-host send bookkeeping bounded as topics and
                    // hosts come and go.
                    {
                        let busy = busy_hosts.lock().unwrap();
                        retry_after
                            .retain(|host, _| active.contains(host) || busy.contains(host));
                    }
                    topic_last_sent
                        .lock()
                        .unwrap()
                        .retain(|_, last| last.elapsed() < Duration::from_secs(60));
                }

                // Collect pending payloads under the lock, then release it
                // before awaiting each send.
                if debug && last_debug.elapsed() >= Duration::from_secs(1) {
                    last_debug = Instant::now();
                    let peers: Vec<String> = loop_registry
                        .all()
                        .into_iter()
                        .filter(|record| record.daemon_id != local_daemon_id)
                        .map(|record| {
                            format!(
                                "{}(port={},addrs={},connected={})",
                                record.daemon_id,
                                record.broker_port,
                                record.addrs.len(),
                                loop_manager.is_connected(record.daemon_id)
                            )
                        })
                        .collect();
                    match domains.first().copied() {
                        Some(domain) => {
                            let with_hosts: Vec<String> =
                                derive_interests_authorized(&shm, domain, loop_keystore.as_deref())
                                    .into_iter()
                                    .filter(|interest| !interest.hosts.is_empty())
                                    .map(|interest| {
                                        format!("{:?}->{:?}", interest.topic_hash, interest.hosts)
                                    })
                                    .collect();
                            eprintln!(
                                "qaxon_broker[dbg]: domain={domain} peers={peers:?} forwarding={with_hosts:?}"
                            );
                        }
                        None => eprintln!(
                            "qaxon_broker[dbg]: no local domains; peers={peers:?}"
                        ),
                    }
                    if sent_since_debug > 0 {
                        eprintln!("qaxon_broker[dbg]: sent {sent_since_debug} frames in the last second");
                    }
                    eprintln!(
                        "qaxon_broker[dbg]: injected_ok={} injected_fail={}",
                        dbg_inject_ok.load(Ordering::Relaxed),
                        dbg_inject_fail.load(Ordering::Relaxed)
                    );
                    sent_since_debug = 0;
                    if let (Some(domain), Ok(probe)) =
                        (domains.first().copied(), std::env::var("QAXON_BROKER_DEBUG_TOPIC"))
                    {
                        if let Ok(topic) = probe.parse::<u64>() {
                            eprintln!(
                                "qaxon_broker[dbg]: probe topic={topic} remote_subs={:?} remote_pubs={:?}",
                                derive_remote_hosts(&shm, topic, domain),
                                derive_remote_publishers(&shm, topic, domain)
                            );
                            for (index, entry) in shm.node_table().iter().enumerate() {
                                let pub_count =
                                    (entry.pub_count as usize).min(entry.published_topics.len());
                                let sub_count =
                                    (entry.sub_count as usize).min(entry.subscribed_topics.len());
                                let has_pub = entry.published_topics[..pub_count]
                                    .iter()
                                    .any(|item| item.hash == topic);
                                let has_sub = entry.subscribed_topics[..sub_count]
                                    .iter()
                                    .any(|item| item.hash == topic);
                                if has_pub || has_sub {
                                    eprintln!(
                                        "qaxon_broker[dbg]: node[{index}] origin={} state={} node_id={} pub_count={pub_count} sub_count={sub_count} has_pub={has_pub} has_sub={has_sub}",
                                        entry.daemon_origin,
                                        entry.state.load(Ordering::Acquire),
                                        entry.node_id
                                    );
                                }
                            }
                        }
                    }
                }
                // Drain ready queues for hosts that are not already flushing.
                // Each host is then sent independently so a stalled peer cannot
                // hold the relay loop or another host's traffic for its write
                // timeout. Wanting only one in-flight task per host preserves
                // per-topic ordering.
                let mut pending: PendingBatches = Vec::new();
                let now = Instant::now();
                {
                    let busy = busy_hosts.lock().unwrap();
                    let mut queues = loop_queues.lock().unwrap();
                    for (key, queue) in queues.iter_mut() {
                        if busy.contains(&key.0)
                            || retry_after
                                .get(&key.0)
                                .is_some_and(|retry_at| *retry_at > now)
                        {
                            continue;
                        }
                        let best_effort = queue.is_best_effort();
                        let pubsub = queue.is_pubsub();
                        let batch = queue.take_batch(MAX_FLUSH_BATCH);
                        if !batch.is_empty() {
                            pending.push((*key, best_effort, pubsub, batch));
                        }
                    }
                }
                let mut per_host: HashMap<u64, PendingBatches> = HashMap::new();
                for item in pending.drain(..) {
                    per_host.entry(item.0 .0).or_default().push(item);
                }
                for (host, mut batches) in per_host {
                    {
                        let mut busy = busy_hosts.lock().unwrap();
                        if !busy.insert(host) {
                            for item in batches {
                                if let Some(queue) = loop_queues.lock().unwrap().get_mut(&item.0) {
                                    queue.push_front_batch(item.3);
                                }
                            }
                            continue;
                        }
                    }
                    // A large sensor stream must not starve small
                    // control/telemetry streams sharing this host link.
                    batches.sort_by_key(|(_, _, _, batch)| {
                        batch.first().map(|frame| frame.len()).unwrap_or(0)
                    });
                    let manager = loop_manager.clone();
                    let bulk = loop_bulk.clone();
                    let queues = loop_queues.clone();
                    let last_sent_map = topic_last_sent.clone();
                    let done = done_tx.clone();
                    tokio::spawn(async move {
                        let mut sent_count = 0u64;
                        let mut requeued = false;
                        let mut iter_batches = batches.into_iter();
                        'host_batches: for ((_, domain, topic), best_effort, pubsub, batch) in
                            iter_batches.by_ref()
                        {
                            let key = (host, domain, topic);
                            let mut iter = batch.into_iter();
                            while let Some(data) = iter.next() {
                                let frame = TopicFrame {
                                    domain_id: domain,
                                    topic_hash: topic,
                                    data,
                                };
                                let last_sent = last_sent_map.lock().unwrap().get(&key).copied();
                                let allow_bulk = last_sent
                                    .is_none_or(|last| last.elapsed() >= bulk_min_interval);
                                let large = allow_bulk && frame.data.len() >= bulk_threshold;
                                let control_slow = large && manager.control_path_slow(host);
                                let compressible =
                                    large && qaxon_core::compress::is_compressible(&frame.data);
                                let use_bulk = qaxon_core::broker::transport::use_bulk_link(
                                    transport,
                                    pubsub,
                                    frame.data.len(),
                                    allow_bulk,
                                    compressible,
                                    control_slow,
                                    bulk_threshold,
                                    bulk_min_bytes,
                                );
                                let mut sent = false;
                                if use_bulk {
                                    if let Some(bulk) = bulk.as_ref() {
                                        if bulk.is_connected(host) {
                                            let allow_datagram = best_effort;
                                            sent = bulk
                                                .send_topic_mode(host, &frame, allow_datagram)
                                                .await
                                                .is_ok();
                                        }
                                    }
                                }
                                if !sent {
                                    sent = manager.is_connected(host)
                                        && manager
                                            .send_topic_mode(host, &frame, best_effort)
                                            .await
                                            .is_ok();
                                }
                                if sent {
                                    last_sent_map.lock().unwrap().insert(key, Instant::now());
                                    sent_count += 1;
                                    continue;
                                }
                                if debug {
                                    eprintln!(
                                        "qaxon_broker[dbg]: deferring topic {topic} for host {host} (connected={})",
                                        manager.is_connected(host)
                                    );
                                }
                                let mut rest = vec![frame.data];
                                rest.extend(iter);
                                if let Some(queue) = queues.lock().unwrap().get_mut(&key) {
                                    queue.push_front_batch(rest);
                                }
                                for ((_, domain, topic), _, _, batch) in iter_batches {
                                    if let Some(queue) = queues.lock().unwrap().get_mut(&(host, domain, topic)) {
                                        queue.push_front_batch(batch);
                                    }
                                }
                                requeued = true;
                                break 'host_batches;
                            }
                        }
                        let _ = done.send((host, sent_count, requeued));
                    });
                }

                // Idle until new work or a detached host flush completes. The
                // timeout keeps reconcile/reconnect alive and retries a host
                // whose previous flush failed after a short backoff instead of
                // spinning on a disconnected link.
                if forwarded == 0 && wake.counter() == expected {
                    let now = Instant::now();
                    let retry_wait = retry_after
                        .values()
                        .filter_map(|retry_at| retry_at.checked_duration_since(now))
                        .min()
                        .unwrap_or(IDLE_FALLBACK)
                        .min(IDLE_FALLBACK);
                    tokio::select! {
                        _ = wake_rx.recv() => {}
                        done = done_rx.recv() => {
                            if let Some((host, count, requeued)) = done {
                                busy_hosts.lock().unwrap().remove(&host);
                                sent_since_debug += count;
                                if requeued {
                                    retry_after.insert(host, Instant::now() + HOST_RETRY_BACKOFF);
                                } else {
                                    retry_after.remove(&host);
                                }
                            }
                        }
                        _ = tokio::time::sleep(retry_wait) => {}
                    }
                }
            }
        });
        futures_util::future::pending::<()>().await;
        Ok::<(), String>(())
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn parse_peers_reads_host_id_and_addr() {
        let peers = super::parse_peers("2=127.0.0.1:5000,3=127.0.0.1:5001").unwrap();
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0].0, 2);
    }

    #[test]
    fn parse_peers_rejects_malformed_entries() {
        assert!(super::parse_peers("nope").is_err());
        assert!(super::parse_peers("2=not-an-addr").is_err());
        assert!(super::parse_peers("not-a-host=127.0.0.1:5").is_err());
    }
}
