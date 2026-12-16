use std::env;
use std::ffi::CString;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use quinn::{Endpoint, TokioRuntime};
use ring::rand::{SecureRandom, SystemRandom};

use qaxon_core::broker::transport::BrokerTransport;
use qaxon_core::daemon::discovery_shm::topic_entry_qos_compatible;
use qaxon_core::daemon::discovery_shm::{futex_wake, MatchEntry};
use qaxon_core::daemon::discovery_shm::{
    shm_name, ShmDiscovery, MAX_MATCHES, MAX_NODES, MAX_NODE_NAME_LEN, MAX_NODE_NS_LEN,
    MAX_QUIC_ADDRS, MAX_TOPICS_PER_NODE, MAX_TOPIC_NAME_LEN, MAX_TOPIC_TYPE_LEN,
};
use qaxon_core::daemon::handler::handle_call;
use qaxon_core::daemon::peer_discovery::{
    bind_per_interface_sockets, daemon_multicast_port, encode_hello_daemon, send_hello_multicast,
    send_hello_multicast_all_interfaces, start_daemon_multicast_listener, HelloDaemon,
    HelloDaemonMessage, QkdControlMessage, DAEMON_HELLO_INTERVAL_MS,
};
use qaxon_core::daemon::rpc::parse_request;
use qaxon_core::qkd::{QkdDaemonManager, QkdKeyStore};
use qaxon_core::quic_transport::{
    configure_client_for_daemon, configure_server, generate_self_signed_certs, install_quic_crypto,
};
use qaxon_core::security_mode::SecurityMode;
use qaxon_core::session::Session;

const DEFAULT_BASE_PORT: u16 = 7402;
const DEFAULT_FALLBACK_PORT_END: u16 = 7420;
const BROKER_IDLE_TTL_SECS: u64 = 30;
const BROKER_RESTART_BACKOFF_MS: u64 = 500;
type KnownPeers = std::collections::HashMap<u64, (SocketAddr, u64, Vec<u32>, Instant)>;

fn find_broker_binary() -> Option<String> {
    if let Ok(path) = std::env::var("QAXON_BROKER_PATH") {
        if std::path::Path::new(&path).exists() {
            return Some(path);
        }
    }
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let candidate = dir.join("qaxon_broker");
    candidate
        .exists()
        .then(|| candidate.to_string_lossy().into_owned())
}

fn spawn_broker(
    daemon_id: u64,
    domains: &[u32],
    transport: BrokerTransport,
) -> std::io::Result<std::process::Child> {
    use std::os::unix::process::CommandExt;
    let path = find_broker_binary().ok_or_else(|| {
        std::io::Error::other("qaxon_broker binary not found; set QAXON_BROKER_PATH")
    })?;
    let parent_pid = std::process::id() as libc::pid_t;
    let mut cmd = std::process::Command::new(path);
    cmd.env("QAXON_BROKER_DAEMON_ID", daemon_id.to_string());
    cmd.env(
        "QAXON_BROKER_DOMAINS",
        domains
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(","),
    );
    // Make the child's transport explicit even when the daemon inherited an
    // unset/default value, so it can never disagree with this daemon's HELLO.
    cmd.env("QAXON_BROKER_TRANSPORT", transport.as_str());
    cmd.stdout(std::process::Stdio::null());
    cmd.stderr(std::process::Stdio::inherit());
    unsafe {
        cmd.pre_exec(move || {
            // Ask the kernel to SIGKILL us if the daemon dies.
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // The daemon may have died between fork and prctl.
            if libc::getppid() != parent_pid {
                libc::_exit(1);
            }
            Ok(())
        });
    }
    cmd.spawn()
}

fn hosts_has_compatible_peer(
    hosts: &qaxon_core::broker::registry::ShmBrokerHosts,
    local_daemon_id: u64,
    local_gateway_version: u8,
    transport: BrokerTransport,
) -> bool {
    local_gateway_version != 0 && hosts.has_peer(local_daemon_id, local_gateway_version, transport)
}

fn record_peer_hello(
    known_peers: &mut KnownPeers,
    daemon_id: u64,
    peer_addr: SocketAddr,
    generation: u64,
    local_domains: &[u32],
    now: Instant,
) -> bool {
    use std::collections::hash_map::Entry;

    match known_peers.entry(daemon_id) {
        Entry::Vacant(entry) => {
            entry.insert((peer_addr, generation, local_domains.to_vec(), now));
            true
        }
        Entry::Occupied(mut entry) => {
            let known = entry.get_mut();
            if generation < known.1 {
                // Stale HELLO (delayed, reordered, or replayed): never refresh
                // the peer address or liveness from it, and never regress the
                // domain set. Only newer generations describe the current peer.
                return false;
            }
            known.0 = peer_addr;
            known.3 = now;
            if generation > known.1 {
                known.1 = generation;
                known.2 = local_domains.to_vec();
                true
            } else if known.2 != local_domains {
                known.2 = local_domains.to_vec();
                true
            } else {
                false
            }
        }
    }
}

fn sync_broker_host_record(
    hosts: &qaxon_core::broker::registry::ShmBrokerHosts,
    hello: &HelloDaemon,
    src: SocketAddr,
) {
    use std::net::IpAddr;
    let addr = match src.ip() {
        IpAddr::V4(v4) => v4.octets(),
        IpAddr::V6(_) => return,
    };
    let mut record =
        hosts
            .find(hello.daemon_id)
            .unwrap_or(qaxon_core::broker::registry::HostRecord {
                daemon_id: hello.daemon_id,
                gateway_version: hello.gateway_version,
                transport: hello.transport,
                broker_port: hello.broker_port,
                bulk_port: hello.bulk_port,
                addrs: Vec::new(),
                state: 2,
            });
    // A restarted daemon sends its first HELLO before the replacement broker
    // has published its port. Do not overwrite a known port with that
    // transient zero; peers keep the advertised endpoint until the new broker
    // upserts its record.
    let effective_port = if hello.broker_port == 0 && record.broker_port != 0 {
        record.broker_port
    } else {
        hello.broker_port
    };
    let effective_bulk_port = if hello.bulk_port == 0 && record.bulk_port != 0 {
        record.bulk_port
    } else {
        hello.bulk_port
    };
    let unchanged = record.broker_port == effective_port
        && record.bulk_port == effective_bulk_port
        && record.gateway_version == hello.gateway_version
        && record.transport == hello.transport
        && record.addrs.contains(&addr);
    if unchanged {
        hosts.touch(hello.daemon_id);
        return;
    }
    if record.broker_port != effective_port {
        eprintln!(
            "qaxon_daemon: peer {} broker port {} -> {}",
            hello.daemon_id, record.broker_port, effective_port
        );
    }
    record.broker_port = effective_port;
    record.bulk_port = effective_bulk_port;
    record.gateway_version = hello.gateway_version;
    record.transport = hello.transport;
    if !record.addrs.contains(&addr) {
        // Host records keep a bounded address list. Make room for the newest
        // source address instead of appending it and letting `upsert` truncate
        // it away, which would make a peer that changed IP unreachable.
        if record.addrs.len() >= qaxon_core::broker::registry::MAX_HOST_ADDRS {
            record.addrs.remove(0);
        }
        record.addrs.push(addr);
    }
    hosts.upsert(record);
}

struct Config {
    port: u16,
    port_candidates: Vec<u16>,
    pid_file: String,
    foreground: bool,
}

fn parse_args() -> Config {
    let args: Vec<String> = env::args().collect();

    let port_candidates = daemon_port_candidates_from_env();
    let default_port = port_candidates
        .first()
        .copied()
        .unwrap_or(DEFAULT_BASE_PORT);

    let mut cfg = Config {
        port: default_port,
        port_candidates,
        pid_file: env::var("QAXON_DAEMON_PID_FILE")
            .unwrap_or_else(|_| "/tmp/qaxon_daemon.pid".to_string()),
        foreground: false,
    };

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--foreground" => {
                cfg.foreground = true;
            }
            "--port" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|v| v.parse().ok()) {
                    cfg.port = v;
                    cfg.port_candidates = vec![v];
                }
            }
            "--port-range" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|v| parse_port_range(v)) {
                    cfg.port = v[0];
                    cfg.port_candidates = v;
                }
            }
            "--pid-file" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.pid_file = v.clone();
                }
            }
            "--status" => match fs::read_to_string(&cfg.pid_file) {
                Ok(s) => {
                    let pid: u32 = s.trim().parse().unwrap_or(0);
                    if pid > 0 && std::path::Path::new(&format!("/proc/{}", pid)).exists() {
                        println!("qaxon_daemon is running (PID {})", pid);
                        process::exit(0);
                    } else {
                        println!("qaxon_daemon is not running (stale PID file)");
                        fs::remove_file(&cfg.pid_file).ok();
                        process::exit(1);
                    }
                }
                Err(_) => {
                    println!("qaxon_daemon is not running");
                    process::exit(1);
                }
            },
            "--help" => {
                println!("QAXON Daemon - persistent graph cache for ros2 CLI");
                println!();
                println!("USAGE:");
                println!("  qaxon_daemon [FLAGS] [OPTIONS]");
                println!();
                println!("FLAGS:");
                println!("  --foreground    Run in foreground (don't daemonize)");
                println!("  --status        Check if daemon is running");
                println!("  --help          Print this help");
                println!();
                println!("OPTIONS:");
                println!(
                    "  --port PORT     TCP/UDP daemon port (default: 7402, with automatic fallback)"
                );
                println!("  --port-range A-B TCP/UDP daemon ports to try in order");
                println!("  --pid-file PATH PID file path (default: $QAXON_DAEMON_PID_FILE or /tmp/qaxon_daemon.pid)");
                println!();
                println!("The daemon handles all ROS domain IDs automatically via SHM.");
                process::exit(0);
            }
            _ => {
                eprintln!("Unknown flag: {}", args[i]);
                process::exit(1);
            }
        }
        i += 1;
    }
    cfg
}

fn default_daemon_port_candidates() -> Vec<u16> {
    let mut ports = vec![DEFAULT_BASE_PORT];
    for port in DEFAULT_BASE_PORT + 1..=DEFAULT_FALLBACK_PORT_END {
        if port != daemon_multicast_port() {
            ports.push(port);
        }
    }
    ports
}

fn parse_port_range(value: &str) -> Option<Vec<u16>> {
    let (start, end) = value.split_once('-')?;
    let start = start.trim().parse::<u16>().ok()?;
    let end = end.trim().parse::<u16>().ok()?;
    if start == 0 || end < start {
        return None;
    }
    let ports: Vec<u16> = (start..=end)
        .filter(|port| *port != daemon_multicast_port())
        .take(1024)
        .collect();
    (!ports.is_empty()).then_some(ports)
}

fn daemon_port_candidates_from_env() -> Vec<u16> {
    if let Ok(value) = env::var("QAXON_DAEMON_PORT") {
        if let Ok(port) = value.trim().parse::<u16>() {
            if port != 0 {
                return vec![port];
            }
        }
        eprintln!("qaxon_daemon: ignoring invalid QAXON_DAEMON_PORT={value}");
    }

    if let Ok(value) = env::var("QAXON_DAEMON_PORT_RANGE") {
        if let Some(ports) = parse_port_range(&value) {
            return ports;
        }
        eprintln!("qaxon_daemon: ignoring invalid QAXON_DAEMON_PORT_RANGE={value}");
    }

    default_daemon_port_candidates()
}

fn bind_daemon_endpoints(ports: &[u16]) -> Result<(u16, UdpSocket, TcpListener), String> {
    let mut last_err = String::new();
    for &port in ports {
        let udp_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
        let udp = match UdpSocket::bind(udp_addr) {
            Ok(socket) => socket,
            Err(e) => {
                last_err = format!("UDP {udp_addr}: {e}");
                continue;
            }
        };

        let selected_port = match udp.local_addr() {
            Ok(addr) => addr.port(),
            Err(e) => {
                last_err = format!("UDP {udp_addr} local_addr: {e}");
                continue;
            }
        };
        let tcp_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), selected_port);
        match TcpListener::bind(tcp_addr) {
            Ok(listener) => {
                return Ok((selected_port, udp, listener));
            }
            Err(e) => {
                last_err = format!("TCP {tcp_addr}: {e}");
                drop(udp);
            }
        }
    }

    Err(format!(
        "no daemon port available in {:?}: {}",
        ports, last_err
    ))
}

fn parse_static_daemon_peers() -> Vec<SocketAddr> {
    let mut tokens: Vec<String> = Vec::new();
    if let Ok(value) = env::var("QAXON_DAEMON_PEERS") {
        tokens.extend(
            value
                .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
                .map(str::trim)
                .filter(|token| !token.is_empty())
                .map(str::to_string),
        );
    }
    if let Ok(path) = env::var("QAXON_DAEMON_PEERS_FILE") {
        match std::fs::read_to_string(&path) {
            Ok(text) => tokens.extend(
                text.lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty() && !line.starts_with('#'))
                    .map(str::to_string),
            ),
            Err(error) => {
                eprintln!("qaxon_daemon: cannot read QAXON_DAEMON_PEERS_FILE {path}: {error}");
            }
        }
    }

    let mut peers = Vec::new();
    for token in tokens {
        match token.to_socket_addrs() {
            Ok(addrs) => {
                for addr in addrs {
                    if addr.is_ipv4() && !peers.contains(&addr) {
                        peers.push(addr);
                    }
                }
            }
            Err(e) => eprintln!("qaxon_daemon: ignoring peer entry '{token}': {e}"),
        }
    }
    peers
}

/// Advertise and browse QAXON daemons through mDNS/DNS-SD.
///
/// The daemon already sends multicast and broadcast HELLOs. Some networks
/// filter those custom UDP ports but still forward Bonjour/mDNS (5353), so
/// this is a zero-config fallback: discovered peers are fed into the same
/// unicast HELLO list as `QAXON_DAEMON_PEERS`. Set `QAXON_MDNS=0` to disable.
fn start_mdns_discovery(
    daemon_id: u64,
    hello_port: u16,
    peers: Arc<Mutex<Vec<SocketAddr>>>,
    security: SecurityMode,
    transport: BrokerTransport,
) {
    if env::var("QAXON_MDNS")
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "no" | "off"
            )
        })
        .unwrap_or(false)
    {
        return;
    }
    let mdns = match ServiceDaemon::new() {
        Ok(mdns) => mdns,
        Err(error) => {
            eprintln!("qaxon_daemon: mDNS unavailable: {error}");
            return;
        }
    };
    let service_type = "_qaxon._udp.local.";
    let ip = qaxon_core::session::advertised_ipv4s()
        .first()
        .map(|octets| Ipv4Addr::from(*octets))
        .unwrap_or(Ipv4Addr::LOCALHOST);
    let instance = format!("qaxon-{:x}", daemon_id & 0xffff);
    let host = format!("qaxon-{daemon_id:x}.local.");
    let props = [
        ("id", daemon_id.to_string()),
        ("transport", transport.as_str().to_string()),
        ("security", security.name().to_string()),
    ];
    let info = match ServiceInfo::new(
        service_type,
        &instance,
        &host,
        ip.to_string(),
        hello_port,
        &props[..],
    ) {
        Ok(info) => info,
        Err(error) => {
            eprintln!("qaxon_daemon: mDNS service info failed: {error}");
            return;
        }
    };
    if let Err(error) = mdns.register(info) {
        eprintln!("qaxon_daemon: mDNS register failed: {error}");
    }
    let receiver = match mdns.browse(service_type) {
        Ok(receiver) => receiver,
        Err(error) => {
            eprintln!("qaxon_daemon: mDNS browse failed: {error}");
            return;
        }
    };
    std::thread::spawn(move || {
        while let Ok(event) = receiver.recv() {
            let ServiceEvent::ServiceResolved(info) = event else {
                continue;
            };
            if info
                .get_property_val_str("id")
                .and_then(|value| value.parse::<u64>().ok())
                == Some(daemon_id)
            {
                continue;
            }
            for ip in info.get_addresses_v4() {
                let target = SocketAddr::new(IpAddr::V4(ip), hello_port);
                let mut peers = peers.lock().unwrap();
                if !peers.contains(&target) {
                    eprintln!("qaxon_daemon: mDNS discovered peer at {target}");
                    peers.push(target);
                }
            }
        }
    });
    // Keep the daemon alive for the process lifetime. The browse thread owns
    // the receiver; the ServiceDaemon itself must stay reachable.
    std::mem::forget(mdns);
}

fn peer_cache_path() -> Option<std::path::PathBuf> {
    if let Ok(value) = env::var("QAXON_DAEMON_PEER_CACHE") {
        let value = value.trim();
        if value.eq_ignore_ascii_case("off") || value == "0" {
            return None;
        }
        if !value.is_empty() {
            return Some(std::path::PathBuf::from(value));
        }
    }
    let uid = unsafe { libc::geteuid() };
    Some(std::path::PathBuf::from(format!(
        "/tmp/qaxon_daemon-{uid}.peers"
    )))
}

fn load_cached_peers() -> Vec<SocketAddr> {
    let Some(path) = peer_cache_path() else {
        return Vec::new();
    };
    let Ok(text) = std::fs::read_to_string(&path) else {
        return Vec::new();
    };
    let mut peers = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match line.to_socket_addrs() {
            Ok(addrs) => {
                for addr in addrs {
                    if addr.is_ipv4() && !peers.contains(&addr) {
                        peers.push(addr);
                    }
                }
            }
            Err(error) => {
                eprintln!("qaxon_daemon: ignoring cached peer '{line}': {error}");
            }
        }
    }
    peers
}

fn remember_peer(peer: SocketAddr) {
    let Some(path) = peer_cache_path() else {
        return;
    };
    let mut lines: Vec<String> = std::fs::read_to_string(&path)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .collect();
    let text = peer.to_string();
    if lines.iter().any(|line| line == &text) {
        return;
    }
    lines.push(text);
    if lines.len() > 64 {
        let excess = lines.len() - 64;
        lines.drain(0..excess);
    }
    let body = format!("# qaxon daemon peer cache\n{}\n", lines.join("\n"));
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(&path, body);
}

/// Daemon identities cross host and container boundaries, where PID and port
/// pairs routinely collide. Generate a fresh non-zero identity per daemon
/// lifetime instead of deriving one from local process metadata.
fn daemon_node_id() -> u64 {
    let rng = SystemRandom::new();
    loop {
        let mut bytes = [0u8; 8];
        rng.fill(&mut bytes)
            .expect("generate QAXON daemon identity");
        let id = u64::from_le_bytes(bytes);
        if id != 0 {
            return id;
        }
    }
}

/// Exclusive ownership of the daemon PID file.
///
/// The file is created with `O_CREAT|O_EXCL` so two concurrently launched
/// daemons cannot both pass a liveness check and clobber each other's SHM
/// segment: exactly one process ever owns the file. Ownership is released by
/// removing the file on drop, but only when the file still records our PID —
/// a stale file left by an unclean shutdown is never deleted over a newer
/// daemon that has taken the path over.
struct PidFileLock {
    path: String,
    pid: u32,
}

/// RAII counter guard for the bounded QUIC connection acceptor: decrements
/// the active-connection count when the per-connection task finishes.
struct ActiveConnectionGuard(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

impl PidFileLock {
    fn acquire(path: &str) -> Result<Self, String> {
        use std::io::Write;
        for _ in 0..3 {
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
            {
                Ok(mut file) => {
                    let pid = process::id();
                    writeln!(file, "{}", pid).map_err(|e| format!("write PID: {}", e))?;
                    file.sync_all().ok();
                    return Ok(Self {
                        path: path.to_string(),
                        pid,
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let recorded = match fs::read_to_string(path) {
                        Ok(s) => s.trim().parse::<u32>().unwrap_or(0),
                        Err(_) => 0,
                    };
                    if recorded > 0 {
                        // A PID can be recycled after a crash. Only a live
                        // `qaxon_daemon` started with this exact PID-file path
                        // owns the lock; a bare /proc existence check would
                        // mistake an unrelated process for the old daemon and
                        // permanently block the replacement.
                        if qaxon_core::daemon::discovery_shm::pid_file_owner(path).is_some() {
                            return Err(format!("daemon already running (PID {})", recorded));
                        }
                        // Stale PID from a crashed daemon: remove and retry.
                        fs::remove_file(path)
                            .map_err(|e| format!("remove stale PID file: {}", e))?;
                    } else {
                        // A lock file without a parseable PID means another
                        // daemon is mid-startup (file created, contents not
                        // yet written). Fail closed rather than unlink it.
                        return Err("another daemon is starting (PID file is locked)".into());
                    }
                }
                Err(e) => {
                    return Err(format!("create PID file {}: {}", path, e));
                }
            }
        }
        Err(format!("could not acquire PID file lock {}", path))
    }

    /// The daemonization fork changes our PID; rewrite the file with the
    /// child PID. Fails if the file no longer records the PID we created it
    /// with — that means another daemon reclaimed the path while we forked,
    /// and this process must not start.
    fn rewrite_after_fork(&mut self) -> Result<(), String> {
        let recorded = match fs::read_to_string(&self.path) {
            Ok(s) => s.trim().parse::<u32>().unwrap_or(0),
            Err(_) => 0,
        };
        if recorded != self.pid {
            return Err("PID file was taken over by another daemon during fork".into());
        }
        fs::write(&self.path, format!("{}\n", process::id()))
            .map_err(|e| format!("write PID after fork: {}", e))?;
        self.pid = process::id();
        Ok(())
    }
}

impl Drop for PidFileLock {
    fn drop(&mut self) {
        if let Ok(s) = fs::read_to_string(&self.path) {
            if s.trim().parse::<u32>().ok() == Some(self.pid) {
                fs::remove_file(&self.path).ok();
            }
        }
    }
}

fn daemonize() -> Result<(), String> {
    match unsafe { libc::fork() } {
        -1 => Err("fork failed".into()),
        0 => {
            unsafe {
                libc::setsid();
                let devnull = CString::new("/dev/null").unwrap();
                let fd = libc::open(devnull.as_ptr(), libc::O_RDWR);
                if fd >= 0 {
                    libc::dup2(fd, 0);
                    libc::dup2(fd, 1);
                    libc::dup2(fd, 2);
                    libc::close(fd);
                }
            }
            Ok(())
        }
        _ => {
            process::exit(0);
        }
    }
}

const MAX_HTTP_REQUEST: usize = 1024 * 1024;

fn handle_client(session: &Session, mut stream: TcpStream) {
    // A single read() can return a partial request (headers split across TCP
    // segments) which used to truncate the XML body and produce a spurious
    // fault. Accumulate until the header terminator plus the Content-Length
    // body are complete, bounded by MAX_HTTP_REQUEST; the existing 5 s
    // timeout is kept and applied per read within this loop.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    let body = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return; // timed out waiting for a complete request: close
        }
        stream.set_read_timeout(Some(remaining)).ok();
        match stream.read(&mut chunk) {
            Ok(0) => {
                // EOF without a complete request (e.g. a client without a
                // Content-Length header that closes after sending): fall back
                // to treating everything received as the body.
                break http_request_body_at_eof(&buf);
            }
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > MAX_HTTP_REQUEST {
                    return; // unbounded request: close
                }
                if let Some(body) = http_request_body(&buf) {
                    break body;
                }
            }
            Err(_) => {
                return;
            } // timeout or I/O error: close
        }
    };

    let response = match parse_request(&body) {
        Ok(call) => match handle_call(session, &call) {
            Ok(xml) => xml,
            Err(e) => fault_xml(-1, &e),
        },
        Err(e) => fault_xml(-1, &format!("parse error: {}", e)),
    };

    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response.len()
    );
    let mut out = header.into_bytes();
    out.extend_from_slice(&response);
    stream.write_all(&out).ok();
}

/// Return the request body once the buffered request is complete: the header
/// terminator was seen and, when the header declares a Content-Length, that
/// many body bytes have arrived. Clients without a Content-Length (raw
/// sockets) are handled by the NUL/EOF fallback. Returns None while more
/// bytes are needed; the returned body keeps the NUL-trimming convention of
/// the original single-read parser.
fn http_request_body(buf: &[u8]) -> Option<Vec<u8>> {
    let header_end = buf.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let body_available = &buf[header_end..];
    let content_length = content_length_header(&buf[..header_end]);
    let complete = match content_length {
        Some(length) => body_available.len() >= length,
        // No declared length: a NUL byte marks the end of the body; otherwise
        // wait for EOF (or the deadline) rather than parsing a truncated body.
        None => body_available.contains(&0),
    };
    if !complete {
        return None;
    }
    let body_end = match content_length {
        Some(length) => length.min(body_available.len()),
        None => body_available
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(body_available.len()),
    };
    let body = &body_available[..body_end];
    let trim = body.iter().position(|&b| b == 0).unwrap_or(body.len());
    Some(body[..trim].to_vec())
}

fn http_request_body_at_eof(buf: &[u8]) -> Vec<u8> {
    let header_end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len())
        + 4;
    if header_end > buf.len() {
        return Vec::new();
    }
    let body = &buf[header_end..];
    let trim = body.iter().position(|&b| b == 0).unwrap_or(body.len());
    body[..trim].to_vec()
}

/// Parse the Content-Length header value, if present.
fn content_length_header(header: &[u8]) -> Option<usize> {
    let needle = b"content-length:";
    let pos = header
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))?;
    let mut value = header[pos + needle.len()..].split(|&b| b == b'\r').next()?;
    while value.first().is_some_and(|b| b.is_ascii_whitespace()) {
        value = &value[1..];
    }
    while value.last().is_some_and(|b| b.is_ascii_whitespace()) {
        value = &value[..value.len() - 1];
    }
    std::str::from_utf8(value)
        .ok()?
        .trim()
        .parse::<usize>()
        .ok()
}

fn fault_xml(code: i32, msg: &str) -> Vec<u8> {
    use qaxon_core::daemon::rpc::serialize_fault;
    serialize_fault(code, msg).unwrap_or_else(|_| {
        format!(
            r#"<?xml version="1.0"?><methodResponse><fault><value><struct><member><name>faultCode</name><value><int>{}</int></value></member><member><name>faultString</name><value><string>{}</string></value></member></struct></value></fault></methodResponse>"#,
            code,
            msg
        ).into_bytes()
    })
}

fn push_matches_for_all_addrs(
    matches: &mut Vec<MatchEntry>,
    node_id: u64,
    topic_hash: u64,
    port: u16,
    addrs: &[[u8; 4]],
    addr_count: usize,
) {
    let limit = std::cmp::min(addr_count, MAX_QUIC_ADDRS);
    let space = MAX_MATCHES.saturating_sub(matches.len());
    let to_add = std::cmp::min(limit, space);
    for &addr in addrs.iter().take(to_add) {
        matches.push(MatchEntry {
            node_id,
            topic_hash,
            port,
            addr,
        });
    }
}

fn active_domains(shm: &ShmDiscovery) -> Vec<u32> {
    let mut domains = Vec::new();
    for entry in shm.node_table() {
        let state = entry.state.load(Ordering::Acquire);
        if state != 0 && state != 3 && entry.daemon_origin == 0 {
            let domain_id = entry.domain_id;
            if !domains.contains(&domain_id) {
                domains.push(domain_id);
            }
        }
    }
    // Node table slot order is not stable, so sort for an order-independent
    // domain set: a pure slot reordering must not look like a domain change and
    // trigger a needless broker restart.
    domains.sort_unstable();
    domains
}

/// Domain set used to spawn the local broker.
///
/// The broker must be ready *before* the first publisher creates its ring;
/// otherwise the first samples are published while no remote link exists and
/// they are lost (visible as a fixed missing prefix in the 16-host fanout
/// test). ROS puts the domain in `ROS_DOMAIN_ID` (default 0), so seed the
/// broker domain set from it even before the daemon has seen a local node.
/// Local node domains are added on top; if a process overrides the domain, the
/// live set changes and the supervisor restarts the broker as usual.
fn broker_domains(shm: &ShmDiscovery) -> Vec<u32> {
    let seed = std::env::var("ROS_DOMAIN_ID")
        .ok()
        .and_then(|value| value.trim().parse::<u32>().ok())
        .unwrap_or(0);
    with_domain_seed(active_domains(shm), seed)
}

fn with_domain_seed(mut domains: Vec<u32>, seed: u32) -> Vec<u32> {
    if !domains.contains(&seed) {
        domains.push(seed);
    }
    domains.sort_unstable();
    domains
}

fn push_match_for_all_addrs_dedup(
    matches: &mut Vec<MatchEntry>,
    node_id: u64,
    topic_hash: u64,
    port: u16,
    addrs: &[[u8; 4]],
    addr_count: usize,
) {
    let limit = std::cmp::min(addr_count, MAX_QUIC_ADDRS);
    for &addr in addrs.iter().take(limit) {
        let entry = MatchEntry {
            node_id,
            topic_hash,
            port,
            addr,
        };
        if !matches.iter().any(|m| {
            m.node_id == entry.node_id && m.topic_hash == entry.topic_hash && m.addr == entry.addr
        }) && matches.len() < MAX_MATCHES
        {
            matches.push(entry);
        }
    }
}

fn process_pending_registrations(
    shm: &ShmDiscovery,
    topology_changed: &std::sync::atomic::AtomicBool,
) -> bool {
    let node_table = shm.node_table_mut();
    let mut activated = false;
    for i in 0..node_table.len() {
        let state = node_table[i].state.load(Ordering::Acquire);
        if state == 1 {
            // Pending -> Active
            node_table[i].state.store(2, Ordering::Release);
            topology_changed.store(true, Ordering::Release);
            activated = true;

            let domain_id = node_table[i].domain_id;
            let sub_count = node_table[i].sub_count;
            let pub_count = node_table[i].pub_count;
            let sub_entries: Vec<qaxon_core::daemon::discovery_shm::TopicEntry> =
                node_table[i].subscribed_topics[..sub_count as usize].to_vec();

            let mut my_matches: Vec<MatchEntry> = Vec::new();

            for j in 0..node_table.len() {
                if i == j {
                    continue;
                }
                if node_table[j].state.load(Ordering::Acquire) != 2 {
                    continue;
                }
                if node_table[j].domain_id != domain_id {
                    continue;
                }

                let j_pub_count = node_table[j].pub_count;
                let j_sub_count = node_table[j].sub_count;

                // i subscribes to j's published topics → add match to i (pointing to j)
                for pub_entry in &node_table[j].published_topics[..j_pub_count as usize] {
                    if sub_entries.iter().any(|s| {
                        s.hash == pub_entry.hash && topic_entry_qos_compatible(pub_entry, s)
                    }) {
                        let port = node_table[j].quic_port;
                        let count = node_table[j].quic_addr_count;
                        let addrs = &node_table[j].quic_addrs;
                        push_matches_for_all_addrs(
                            &mut my_matches,
                            node_table[j].node_id,
                            pub_entry.hash,
                            port,
                            addrs,
                            count as usize,
                        );
                    }
                }

                // j subscribes to i's published topics → add match to j (pointing to i)
                // AND add match to i (pointing to j)
                // Only the hashes are needed for the common miss. Copying full
                // 288-byte TopicEntry values per (i, j) pair was a large
                // discovery cost; look up the matching entry only on a hit.
                let j_sub_hashes: std::collections::HashSet<u64> = node_table[j].subscribed_topics
                    [..j_sub_count as usize]
                    .iter()
                    .map(|entry| entry.hash)
                    .collect();
                for pub_entry in &node_table[i].published_topics[..pub_count as usize] {
                    if j_sub_hashes.contains(&pub_entry.hash)
                        && node_table[j].subscribed_topics[..j_sub_count as usize]
                            .iter()
                            .any(|s| {
                                s.hash == pub_entry.hash && topic_entry_qos_compatible(pub_entry, s)
                            })
                    {
                        // Add match to j pointing to i (all IPs of i)
                        {
                            let i_port = node_table[i].quic_port;
                            let i_count = node_table[i].quic_addr_count;
                            let i_addrs = &node_table[i].quic_addrs;
                            let limit = std::cmp::min(i_count as usize, MAX_QUIC_ADDRS);
                            let j_cur = node_table[j].match_count as usize;
                            let j_space = MAX_MATCHES.saturating_sub(j_cur);
                            let to_add = std::cmp::min(limit, j_space);
                            let mut added = 0usize;
                            for &addr in i_addrs.iter().take(to_add) {
                                let entry = MatchEntry {
                                    node_id: node_table[i].node_id,
                                    topic_hash: pub_entry.hash,
                                    port: i_port,
                                    addr,
                                };
                                if !node_table[j].remote_matches[..j_cur].iter().any(|m| {
                                    m.node_id == entry.node_id
                                        && m.topic_hash == entry.topic_hash
                                        && m.addr == entry.addr
                                }) {
                                    node_table[j].remote_matches[j_cur + added] = entry;
                                    added += 1;
                                }
                            }
                            if added > 0 {
                                node_table[j].match_count += added as u32;
                                node_table[j].response_gen.fetch_add(1, Ordering::Release);
                                futex_wake(&node_table[j].response_gen);
                            }
                        }
                        // Add match to i (my_matches) pointing to j
                        let j_port = node_table[j].quic_port;
                        let j_count = node_table[j].quic_addr_count;
                        let j_addrs = &node_table[j].quic_addrs;
                        push_match_for_all_addrs_dedup(
                            &mut my_matches,
                            node_table[j].node_id,
                            pub_entry.hash,
                            j_port,
                            j_addrs,
                            j_count as usize,
                        );
                    }
                }
            }

            let validated_matches: Vec<MatchEntry> = my_matches
                .into_iter()
                .filter(|m| {
                    shm.find_slot_by_node_id(m.node_id)
                        .is_some_and(|idx| node_table[idx].state.load(Ordering::Acquire) == 2)
                })
                .collect();

            for (k, m) in validated_matches.iter().enumerate() {
                node_table[i].remote_matches[k] = *m;
            }
            node_table[i].match_count = validated_matches.len() as u32;

            // Wake the node
            node_table[i].response_gen.fetch_add(1, Ordering::Release);
            futex_wake(&node_table[i].response_gen);
        }
    }
    activated
}

fn process_topic_updates(shm: &ShmDiscovery, topology_changed: &std::sync::atomic::AtomicBool) {
    let node_table = shm.node_table_mut();
    for i in 0..node_table.len() {
        if node_table[i].state.load(Ordering::Acquire) != 2 {
            continue;
        }
        let domain_id = node_table[i].domain_id;
        let pub_count = node_table[i].pub_count;
        if pub_count == 0 {
            continue;
        }

        for j in 0..node_table.len() {
            if i == j {
                continue;
            }
            if node_table[j].state.load(Ordering::Acquire) != 2 {
                continue;
            }
            if node_table[j].domain_id != domain_id {
                continue;
            }

            let sub_count = node_table[j].sub_count;
            if sub_count == 0 {
                continue;
            }

            let mut j_changed = false;
            let mut i_changed = false;
            for pub_entry in &node_table[i].published_topics[..pub_count as usize] {
                let subscribed = node_table[j].subscribed_topics[..sub_count as usize]
                    .iter()
                    .any(|s| s.hash == pub_entry.hash && topic_entry_qos_compatible(pub_entry, s));
                if !subscribed {
                    continue;
                }

                // Add matches to j (pointing to i) for all IPs of i
                {
                    let i_port = node_table[i].quic_port;
                    let i_count = node_table[i].quic_addr_count;
                    let i_addrs = &node_table[i].quic_addrs;
                    let limit = std::cmp::min(i_count as usize, MAX_QUIC_ADDRS);
                    let j_cur = node_table[j].match_count as usize;
                    let j_space = MAX_MATCHES.saturating_sub(j_cur);
                    let to_add = std::cmp::min(limit, j_space);
                    let mut added = 0usize;
                    for &addr in i_addrs.iter().take(to_add) {
                        let entry = MatchEntry {
                            node_id: node_table[i].node_id,
                            topic_hash: pub_entry.hash,
                            port: i_port,
                            addr,
                        };
                        if !node_table[j].remote_matches[..j_cur].iter().any(|m| {
                            m.node_id == entry.node_id
                                && m.topic_hash == entry.topic_hash
                                && m.addr == entry.addr
                        }) {
                            node_table[j].remote_matches[j_cur + added] = entry;
                            added += 1;
                        }
                    }
                    if added > 0 {
                        node_table[j].match_count += added as u32;
                        j_changed = true;
                    }
                }

                // Add matches to i (pointing to j) for all IPs of j
                {
                    let j_port = node_table[j].quic_port;
                    let j_count = node_table[j].quic_addr_count;
                    let j_addrs = &node_table[j].quic_addrs;
                    let limit = std::cmp::min(j_count as usize, MAX_QUIC_ADDRS);
                    let i_cur = node_table[i].match_count as usize;
                    let i_space = MAX_MATCHES.saturating_sub(i_cur);
                    let to_add = std::cmp::min(limit, i_space);
                    let mut added = 0usize;
                    for &addr in j_addrs.iter().take(to_add) {
                        let entry = MatchEntry {
                            node_id: node_table[j].node_id,
                            topic_hash: pub_entry.hash,
                            port: j_port,
                            addr,
                        };
                        if !node_table[i].remote_matches[..i_cur].iter().any(|m| {
                            m.node_id == entry.node_id
                                && m.topic_hash == entry.topic_hash
                                && m.addr == entry.addr
                        }) {
                            node_table[i].remote_matches[i_cur + added] = entry;
                            added += 1;
                        }
                    }
                    if added > 0 {
                        node_table[i].match_count += added as u32;
                        i_changed = true;
                    }
                }
            }

            if j_changed {
                node_table[j].response_gen.fetch_add(1, Ordering::Release);
                futex_wake(&node_table[j].response_gen);
                topology_changed.store(true, Ordering::Release);
            }
            if i_changed {
                node_table[i].response_gen.fetch_add(1, Ordering::Release);
                futex_wake(&node_table[i].response_gen);
                topology_changed.store(true, Ordering::Release);
            }
        }
    }

    // Remove any match entries that point to inactive (state != 2) nodes
    let mut active_node_ids: Vec<u64> = Vec::new();
    for entry in node_table.iter() {
        if entry.state.load(Ordering::Acquire) == 2 && entry.node_id != 0 {
            active_node_ids.push(entry.node_id);
        }
    }
    for entry in node_table.iter_mut() {
        if entry.state.load(Ordering::Acquire) != 2 {
            continue;
        }
        let count = entry.match_count as usize;
        if count == 0 {
            continue;
        }
        let limit = std::cmp::min(count, MAX_MATCHES);
        let mut write_idx = 0usize;
        for read_idx in 0..limit {
            let m = &entry.remote_matches[read_idx];
            if active_node_ids.contains(&m.node_id) {
                if write_idx != read_idx {
                    entry.remote_matches[write_idx] = *m;
                }
                write_idx += 1;
            }
        }
        if write_idx < count {
            for i in write_idx..limit {
                entry.remote_matches[i] = MatchEntry {
                    node_id: 0,
                    topic_hash: 0,
                    port: 0,
                    addr: [0u8; 4],
                };
            }
            entry.match_count = write_idx as u32;
            entry.response_gen.fetch_add(1, Ordering::Release);
            futex_wake(&entry.response_gen);
            topology_changed.store(true, Ordering::Release);
        }
    }
}

fn remove_matches_for_node(
    node_table: &mut [qaxon_core::daemon::discovery_shm::NodeTableEntry],
    dead_node_id: u64,
) {
    use std::sync::atomic::Ordering;

    for entry in node_table.iter_mut() {
        if entry.state.load(Ordering::Acquire) != 2 {
            continue;
        }
        let count = entry.match_count as usize;
        if count == 0 {
            continue;
        }
        let limit = std::cmp::min(count, MAX_MATCHES);
        let mut write_idx = 0usize;
        for read_idx in 0..limit {
            let m = &entry.remote_matches[read_idx];
            if m.node_id != dead_node_id {
                if write_idx != read_idx {
                    entry.remote_matches[write_idx] = *m;
                }
                write_idx += 1;
            }
        }
        if write_idx < count {
            for i in write_idx..limit {
                entry.remote_matches[i] = MatchEntry {
                    node_id: 0,
                    topic_hash: 0,
                    port: 0,
                    addr: [0u8; 4],
                };
            }
            entry.match_count = write_idx as u32;
            entry.response_gen.fetch_add(1, Ordering::Release);
            futex_wake(&entry.response_gen);
        }
    }
}

fn clear_node_table_slot(
    entry: &mut qaxon_core::daemon::discovery_shm::NodeTableEntry,
) -> Option<u64> {
    let nid = entry.node_id;
    entry.state.store(0, Ordering::Release);
    entry.node_id = 0;
    entry.domain_id = 0;
    entry.pub_count = 0;
    entry.sub_count = 0;
    entry.match_count = 0;
    entry.pid = 0;
    entry.proc_starttime = 0;
    entry.daemon_origin = 0;
    entry.last_seen_secs = 0;
    entry.quic_addr_count = 0;
    entry.response_gen.store(0, Ordering::Release);
    entry.node_name = [0u8; MAX_NODE_NAME_LEN];
    entry.node_namespace = [0u8; MAX_NODE_NS_LEN];
    for t in entry.published_topics.iter_mut() {
        *t = qaxon_core::daemon::discovery_shm::TopicEntry::default();
    }
    for t in entry.subscribed_topics.iter_mut() {
        *t = qaxon_core::daemon::discovery_shm::TopicEntry::default();
    }
    for m in entry.remote_matches.iter_mut() {
        *m = MatchEntry {
            node_id: 0,
            topic_hash: 0,
            port: 0,
            addr: [0u8; 4],
        };
    }
    if nid != 0 {
        Some(nid)
    } else {
        None
    }
}

fn process_departed_nodes_with_claim_reclaim(
    shm: &ShmDiscovery,
    topo_flag: &AtomicBool,
    stuck_claims: &mut std::collections::HashMap<usize, std::time::Instant>,
) {
    use qaxon_core::daemon::discovery_shm::is_process_alive;
    let node_table = shm.node_table_mut();
    let mut local_channels_before = std::collections::HashSet::new();
    for entry in node_table.iter() {
        if entry.state.load(Ordering::Acquire) == 0 || entry.daemon_origin != 0 {
            continue;
        }
        let domain_id = entry.domain_id;
        for topic in entry
            .published_topics
            .iter()
            .take((entry.pub_count as usize).min(entry.published_topics.len()))
            .chain(
                entry
                    .subscribed_topics
                    .iter()
                    .take((entry.sub_count as usize).min(entry.subscribed_topics.len())),
            )
        {
            if topic.hash != 0 {
                local_channels_before.insert((domain_id, topic.hash));
            }
        }
    }
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut changed = false;
    let mut cleared_node_ids: Vec<u64> = Vec::new();
    for (idx, entry) in node_table.iter_mut().enumerate() {
        let state = entry.state.load(Ordering::Acquire);
        if state == 3 {
            let nid = entry.node_id;
            entry.state.store(0, Ordering::Release);
            entry.node_id = 0;
            entry.domain_id = 0;
            entry.pub_count = 0;
            entry.sub_count = 0;
            entry.match_count = 0;
            entry.pid = 0;
            entry.proc_starttime = 0;
            entry.daemon_origin = 0;
            entry.last_seen_secs = 0;
            entry.quic_addr_count = 0;
            entry.response_gen.store(0, Ordering::Release);
            entry.node_name = [0u8; MAX_NODE_NAME_LEN];
            entry.node_namespace = [0u8; MAX_NODE_NS_LEN];
            for t in entry.published_topics.iter_mut() {
                *t = qaxon_core::daemon::discovery_shm::TopicEntry {
                    hash: 0,
                    type_hash: 0,
                    qos_reliability: 0,
                    qos_durability: 0,
                    qos_history_kind: 0,
                    qos_history_depth: 0,
                    qos_deadline_sec: 0,
                    qos_deadline_nsec: 0,
                    qos_lifespan_sec: 0,
                    qos_lifespan_nsec: 0,
                    qos_liveliness: 0,
                    qos_liveliness_lease_sec: 0,
                    qos_liveliness_lease_nsec: 0,
                    topic_name: [0u8; MAX_TOPIC_NAME_LEN],
                    topic_type: [0u8; MAX_TOPIC_TYPE_LEN],
                    ..Default::default()
                };
            }
            for t in entry.subscribed_topics.iter_mut() {
                *t = qaxon_core::daemon::discovery_shm::TopicEntry {
                    hash: 0,
                    type_hash: 0,
                    qos_reliability: 0,
                    qos_durability: 0,
                    qos_history_kind: 0,
                    qos_history_depth: 0,
                    qos_deadline_sec: 0,
                    qos_deadline_nsec: 0,
                    qos_lifespan_sec: 0,
                    qos_lifespan_nsec: 0,
                    qos_liveliness: 0,
                    qos_liveliness_lease_sec: 0,
                    qos_liveliness_lease_nsec: 0,
                    topic_name: [0u8; MAX_TOPIC_NAME_LEN],
                    topic_type: [0u8; MAX_TOPIC_TYPE_LEN],
                    ..Default::default()
                };
            }
            for m in entry.remote_matches.iter_mut() {
                *m = MatchEntry {
                    node_id: 0,
                    topic_hash: 0,
                    port: 0,
                    addr: [0u8; 4],
                };
            }
            if nid != 0 {
                cleared_node_ids.push(nid);
            }
            changed = true;
        } else if state == 4 || (state == 1 && entry.last_seen_secs == 0) {
            // A session died between claiming its slot (state 4 = Claiming)
            // and publishing a heartbeat (Pending with last_seen == 0), or
            // right after Pending before writing last_seen. Such slots never
            // leave Claiming/Pending and would exhaust the table after ~256
            // crash windows. Reclaim conservatively:
            //  * when a PID is recorded, only if that process is dead;
            //  * when no PID was recorded (crash between the claim CAS and
            //    the pid store), only after the slot stays half-registered
            //    for a grace period, so a live claimant is never stolen from.
            let pid = entry.pid;
            let proc_starttime = entry.proc_starttime;
            let reclaim = if pid > 0 {
                !is_process_alive(pid, proc_starttime)
            } else {
                match stuck_claims.entry(idx) {
                    std::collections::hash_map::Entry::Vacant(vacant) => {
                        vacant.insert(std::time::Instant::now());
                        false
                    }
                    std::collections::hash_map::Entry::Occupied(occupied) => {
                        if occupied.get().elapsed() >= std::time::Duration::from_secs(2) {
                            occupied.remove();
                            true
                        } else {
                            false
                        }
                    }
                }
            };
            if reclaim {
                if let Some(nid) = clear_node_table_slot(entry) {
                    cleared_node_ids.push(nid);
                }
                changed = true;
            } else if pid > 0 {
                stuck_claims.remove(&idx);
            }
        } else if state == 1 && entry.last_seen_secs > 0 {
            let claimant_alive = entry.pid > 0
                && qaxon_core::daemon::discovery_shm::is_process_alive(
                    entry.pid,
                    entry.proc_starttime,
                );
            if !claimant_alive && now_secs.saturating_sub(entry.last_seen_secs) > 2 {
                let nid = entry.node_id;
                entry.state.store(0, Ordering::Release);
                entry.node_id = 0;
                entry.domain_id = 0;
                entry.pub_count = 0;
                entry.sub_count = 0;
                entry.match_count = 0;
                entry.pid = 0;
                entry.proc_starttime = 0;
                entry.daemon_origin = 0;
                entry.last_seen_secs = 0;
                entry.quic_addr_count = 0;
                entry.response_gen.store(0, Ordering::Release);
                entry.node_name = [0u8; MAX_NODE_NAME_LEN];
                entry.node_namespace = [0u8; MAX_NODE_NS_LEN];
                for t in entry.published_topics.iter_mut() {
                    *t = qaxon_core::daemon::discovery_shm::TopicEntry {
                        hash: 0,
                        type_hash: 0,
                        qos_reliability: 0,
                        qos_durability: 0,
                        qos_history_kind: 0,
                        qos_history_depth: 0,
                        qos_deadline_sec: 0,
                        qos_deadline_nsec: 0,
                        qos_lifespan_sec: 0,
                        qos_lifespan_nsec: 0,
                        qos_liveliness: 0,
                        qos_liveliness_lease_sec: 0,
                        qos_liveliness_lease_nsec: 0,
                        topic_name: [0u8; MAX_TOPIC_NAME_LEN],
                        topic_type: [0u8; MAX_TOPIC_TYPE_LEN],
                        ..Default::default()
                    };
                }
                for t in entry.subscribed_topics.iter_mut() {
                    *t = qaxon_core::daemon::discovery_shm::TopicEntry {
                        hash: 0,
                        type_hash: 0,
                        qos_reliability: 0,
                        qos_durability: 0,
                        qos_history_kind: 0,
                        qos_history_depth: 0,
                        qos_deadline_sec: 0,
                        qos_deadline_nsec: 0,
                        qos_lifespan_sec: 0,
                        qos_lifespan_nsec: 0,
                        qos_liveliness: 0,
                        qos_liveliness_lease_sec: 0,
                        qos_liveliness_lease_nsec: 0,
                        topic_name: [0u8; MAX_TOPIC_NAME_LEN],
                        topic_type: [0u8; MAX_TOPIC_TYPE_LEN],
                        ..Default::default()
                    };
                }
                for m in entry.remote_matches.iter_mut() {
                    *m = MatchEntry {
                        node_id: 0,
                        topic_hash: 0,
                        port: 0,
                        addr: [0u8; 4],
                    };
                }
                if nid != 0 {
                    cleared_node_ids.push(nid);
                }
                changed = true;
            }
        } else if state == 2 && entry.pid > 0 {
            if !is_process_alive(entry.pid, entry.proc_starttime) {
                let nid = entry.node_id;
                entry.state.store(0, Ordering::Release);
                entry.node_id = 0;
                entry.domain_id = 0;
                entry.pub_count = 0;
                entry.sub_count = 0;
                entry.match_count = 0;
                entry.pid = 0;
                entry.proc_starttime = 0;
                entry.daemon_origin = 0;
                entry.last_seen_secs = 0;
                entry.quic_addr_count = 0;
                entry.response_gen.store(0, Ordering::Release);
                entry.node_name = [0u8; MAX_NODE_NAME_LEN];
                entry.node_namespace = [0u8; MAX_NODE_NS_LEN];
                for t in entry.published_topics.iter_mut() {
                    *t = qaxon_core::daemon::discovery_shm::TopicEntry {
                        hash: 0,
                        type_hash: 0,
                        qos_reliability: 0,
                        qos_durability: 0,
                        qos_history_kind: 0,
                        qos_history_depth: 0,
                        qos_deadline_sec: 0,
                        qos_deadline_nsec: 0,
                        qos_lifespan_sec: 0,
                        qos_lifespan_nsec: 0,
                        qos_liveliness: 0,
                        qos_liveliness_lease_sec: 0,
                        qos_liveliness_lease_nsec: 0,
                        topic_name: [0u8; MAX_TOPIC_NAME_LEN],
                        topic_type: [0u8; MAX_TOPIC_TYPE_LEN],
                        ..Default::default()
                    };
                }
                for t in entry.subscribed_topics.iter_mut() {
                    *t = qaxon_core::daemon::discovery_shm::TopicEntry {
                        hash: 0,
                        type_hash: 0,
                        qos_reliability: 0,
                        qos_durability: 0,
                        qos_history_kind: 0,
                        qos_history_depth: 0,
                        qos_deadline_sec: 0,
                        qos_deadline_nsec: 0,
                        qos_lifespan_sec: 0,
                        qos_lifespan_nsec: 0,
                        qos_liveliness: 0,
                        qos_liveliness_lease_sec: 0,
                        qos_liveliness_lease_nsec: 0,
                        topic_name: [0u8; MAX_TOPIC_NAME_LEN],
                        topic_type: [0u8; MAX_TOPIC_TYPE_LEN],
                        ..Default::default()
                    };
                }
                for m in entry.remote_matches.iter_mut() {
                    *m = MatchEntry {
                        node_id: 0,
                        topic_hash: 0,
                        port: 0,
                        addr: [0u8; 4],
                    };
                }
                if nid != 0 {
                    cleared_node_ids.push(nid);
                }
                changed = true;
            } else {
                entry.last_seen_secs = now_secs;
            }
        } else if state == 2
            && entry.daemon_origin != 0
            && entry.last_seen_secs > 0
            && now_secs.saturating_sub(entry.last_seen_secs) > 30
        {
            let nid = entry.node_id;
            entry.state.store(0, Ordering::Release);
            entry.node_id = 0;
            entry.domain_id = 0;
            entry.pub_count = 0;
            entry.sub_count = 0;
            entry.match_count = 0;
            entry.pid = 0;
            entry.proc_starttime = 0;
            entry.daemon_origin = 0;
            entry.last_seen_secs = 0;
            entry.quic_addr_count = 0;
            entry.response_gen.store(0, Ordering::Release);
            entry.node_name = [0u8; MAX_NODE_NAME_LEN];
            entry.node_namespace = [0u8; MAX_NODE_NS_LEN];
            for t in entry.published_topics.iter_mut() {
                *t = qaxon_core::daemon::discovery_shm::TopicEntry {
                    hash: 0,
                    type_hash: 0,
                    qos_reliability: 0,
                    qos_durability: 0,
                    qos_history_kind: 0,
                    qos_history_depth: 0,
                    qos_deadline_sec: 0,
                    qos_deadline_nsec: 0,
                    qos_lifespan_sec: 0,
                    qos_lifespan_nsec: 0,
                    qos_liveliness: 0,
                    qos_liveliness_lease_sec: 0,
                    qos_liveliness_lease_nsec: 0,
                    topic_name: [0u8; MAX_TOPIC_NAME_LEN],
                    topic_type: [0u8; MAX_TOPIC_TYPE_LEN],
                    ..Default::default()
                };
            }
            for t in entry.subscribed_topics.iter_mut() {
                *t = qaxon_core::daemon::discovery_shm::TopicEntry {
                    hash: 0,
                    type_hash: 0,
                    qos_reliability: 0,
                    qos_durability: 0,
                    qos_history_kind: 0,
                    qos_history_depth: 0,
                    qos_deadline_sec: 0,
                    qos_deadline_nsec: 0,
                    qos_lifespan_sec: 0,
                    qos_lifespan_nsec: 0,
                    qos_liveliness: 0,
                    qos_liveliness_lease_sec: 0,
                    qos_liveliness_lease_nsec: 0,
                    topic_name: [0u8; MAX_TOPIC_NAME_LEN],
                    topic_type: [0u8; MAX_TOPIC_TYPE_LEN],
                    ..Default::default()
                };
            }
            for m in entry.remote_matches.iter_mut() {
                *m = MatchEntry {
                    node_id: 0,
                    topic_hash: 0,
                    port: 0,
                    addr: [0u8; 4],
                };
            }
            if nid != 0 {
                cleared_node_ids.push(nid);
            }
            changed = true;
        }
        let state = entry.state.load(Ordering::Acquire);
        if state == 2
            && entry.daemon_origin == 0
            && entry.node_id != 0
            && entry.last_seen_secs > 0
            && now_secs.saturating_sub(entry.last_seen_secs) > 10
        {
            let nid = entry.node_id;
            entry.state.store(0, Ordering::Release);
            entry.node_id = 0;
            entry.domain_id = 0;
            entry.pub_count = 0;
            entry.sub_count = 0;
            entry.match_count = 0;
            entry.pid = 0;
            entry.proc_starttime = 0;
            entry.daemon_origin = 0;
            entry.last_seen_secs = 0;
            entry.quic_addr_count = 0;
            entry.response_gen.store(0, Ordering::Release);
            entry.node_name = [0u8; MAX_NODE_NAME_LEN];
            entry.node_namespace = [0u8; MAX_NODE_NS_LEN];
            for t in entry.published_topics.iter_mut() {
                *t = qaxon_core::daemon::discovery_shm::TopicEntry {
                    hash: 0,
                    type_hash: 0,
                    qos_reliability: 0,
                    qos_durability: 0,
                    qos_history_kind: 0,
                    qos_history_depth: 0,
                    qos_deadline_sec: 0,
                    qos_deadline_nsec: 0,
                    qos_lifespan_sec: 0,
                    qos_lifespan_nsec: 0,
                    qos_liveliness: 0,
                    qos_liveliness_lease_sec: 0,
                    qos_liveliness_lease_nsec: 0,
                    topic_name: [0u8; MAX_TOPIC_NAME_LEN],
                    topic_type: [0u8; MAX_TOPIC_TYPE_LEN],
                    ..Default::default()
                };
            }
            for t in entry.subscribed_topics.iter_mut() {
                *t = qaxon_core::daemon::discovery_shm::TopicEntry {
                    hash: 0,
                    type_hash: 0,
                    qos_reliability: 0,
                    qos_durability: 0,
                    qos_history_kind: 0,
                    qos_history_depth: 0,
                    qos_deadline_sec: 0,
                    qos_deadline_nsec: 0,
                    qos_lifespan_sec: 0,
                    qos_lifespan_nsec: 0,
                    qos_liveliness: 0,
                    qos_liveliness_lease_sec: 0,
                    qos_liveliness_lease_nsec: 0,
                    topic_name: [0u8; MAX_TOPIC_NAME_LEN],
                    topic_type: [0u8; MAX_TOPIC_TYPE_LEN],
                    ..Default::default()
                };
            }
            for m in entry.remote_matches.iter_mut() {
                *m = MatchEntry {
                    node_id: 0,
                    topic_hash: 0,
                    port: 0,
                    addr: [0u8; 4],
                };
            }
            if nid != 0 {
                cleared_node_ids.push(nid);
            }
            changed = true;
        }
    }
    // Drop grace observations for slots that were registered or reclaimed in
    // the meantime, so the map stays bounded by the node-table size.
    stuck_claims.retain(|idx, _| {
        let entry = &node_table[*idx];
        let state = entry.state.load(Ordering::Acquire);
        (state == 4 || (state == 1 && entry.last_seen_secs == 0)) && entry.pid == 0
    });
    for nid in &cleared_node_ids {
        remove_matches_for_node(node_table, *nid);
    }
    if changed {
        let mut local_channels_after = std::collections::HashSet::new();
        for entry in node_table.iter() {
            if entry.state.load(Ordering::Acquire) == 0 || entry.daemon_origin != 0 {
                continue;
            }
            let domain_id = entry.domain_id;
            for topic in entry
                .published_topics
                .iter()
                .take((entry.pub_count as usize).min(entry.published_topics.len()))
                .chain(
                    entry
                        .subscribed_topics
                        .iter()
                        .take((entry.sub_count as usize).min(entry.subscribed_topics.len())),
                )
            {
                if topic.hash != 0 {
                    local_channels_after.insert((domain_id, topic.hash));
                }
            }
        }
        for (domain_id, topic_hash) in local_channels_before.difference(&local_channels_after) {
            let name = format!("domain_{domain_id}_topic_{topic_hash}");
            qaxon_core::local::remove_ring_storage(&name);
        }
    }
    if changed {
        topo_flag.store(true, Ordering::Release);
        shm.header().generation.fetch_add(1, Ordering::Release);
        futex_wake(&shm.header().generation);
    }
}

/// Remove topic/service ring segments left by a previous daemon run.
///
/// Used only when no reusable discovery segment exists, so old sessions are
/// already disconnected and their rings are orphaned. Leaving them in
/// `/dev/shm` or the file-backed fallback directory is a common cause of
/// ENOSPC on the next large launch. Only the default discovery name is
/// cleared, so tests
/// using a private `QAXON_DAEMON_SHM` do not disturb another daemon.
fn cleanup_stale_topic_rings() {
    if shm_name() != qaxon_core::daemon::discovery_shm::SHM_NAME {
        return;
    }
    let mut removed = 0usize;
    for dir in qaxon_core::local::ring_storage_dirs() {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if (name.starts_with("qaxon_domain_") || name.starts_with("qaxon_topic_"))
                && fs::remove_file(entry.path()).is_ok()
            {
                removed += 1;
            }
        }
    }
    if removed > 0 {
        eprintln!("qaxon_daemon: removed {removed} stale topic/service ring segment(s)");
    }
}

/// Remove ring segments that no live local node references.
///
/// Unlike the startup sweep this runs while the daemon is alive, so repeated
/// crashed launches cannot accumulate ring files until the next daemon
/// restart. A newly created ring is protected by an age grace period and by
/// refusing to sweep while any session is still registering.
fn sweep_stale_topic_rings(shm: &ShmDiscovery) {
    use std::collections::HashSet;
    use std::time::{Duration, SystemTime};

    let table = shm.node_table();
    if table
        .iter()
        .any(|entry| entry.state.load(Ordering::Acquire) == 1)
    {
        return;
    }
    let mut active = HashSet::new();
    for entry in table {
        if entry.state.load(Ordering::Acquire) != 2 || entry.daemon_origin != 0 {
            continue;
        }
        let pc = (entry.pub_count as usize).min(MAX_TOPICS_PER_NODE);
        for topic in &entry.published_topics[..pc] {
            active.insert((entry.domain_id, topic.hash));
        }
        let sc = (entry.sub_count as usize).min(MAX_TOPICS_PER_NODE);
        for topic in &entry.subscribed_topics[..sc] {
            active.insert((entry.domain_id, topic.hash));
        }
    }

    let now = SystemTime::now();
    let mut removed = 0usize;
    for dir in qaxon_core::local::ring_storage_dirs() {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let Some(rest) = name.strip_prefix("qaxon_domain_") else {
                continue;
            };
            let Some((domain, hash)) = rest.split_once("_topic_") else {
                continue;
            };
            let (Ok(domain), Ok(hash)) = (domain.parse::<u32>(), hash.parse::<u64>()) else {
                continue;
            };
            if active.contains(&(domain, hash)) {
                continue;
            }
            let old_enough = entry
                .metadata()
                .and_then(|meta| meta.modified())
                .ok()
                .and_then(|modified| now.duration_since(modified).ok())
                .is_some_and(|age| age > Duration::from_secs(30));
            if old_enough && fs::remove_file(entry.path()).is_ok() {
                removed += 1;
            }
        }
    }
    if removed > 0 {
        eprintln!("qaxon_daemon: removed {removed} orphaned topic/service ring segment(s)");
    }
}

fn main() {
    let mut cfg = parse_args();

    let broker_idle_ttl = std::env::var("QAXON_BROKER_IDLE_TTL_SECS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(BROKER_IDLE_TTL_SECS);

    // Exclusive PID file lock: acquired before any socket bind or SHM
    // destroy/create so a second daemon can never observe the first one's
    // SHM segment as stale and unlink it while sessions still use it.
    let mut pid_lock = match PidFileLock::acquire(&cfg.pid_file) {
        Ok(lock) => lock,
        Err(e) => {
            eprintln!("qaxon_daemon: {}", e);
            process::exit(1);
        }
    };

    let (selected_port, quic_socket, listener) = match bind_daemon_endpoints(&cfg.port_candidates) {
        Ok(bound) => bound,
        Err(e) => {
            eprintln!("qaxon_daemon: {}", e);
            process::exit(1);
        }
    };
    cfg.port = selected_port;

    // Daemonize BEFORE creating the Session to avoid duplicating
    // file descriptors (UDP sockets, eventfds, SHM) across fork.
    if !cfg.foreground {
        if let Err(e) = daemonize() {
            eprintln!("qaxon_daemon: daemonize failed: {}", e);
            process::exit(1);
        }
        // The fork changed our PID: the file must record the child PID, and
        // if the lock was lost to a concurrent launch we must not start.
        if let Err(e) = pid_lock.rewrite_after_fork() {
            eprintln!("qaxon_daemon: {}", e);
            process::exit(1);
        }
    }

    // Block SIGTERM/SIGINT before any thread is created: spawned threads
    // inherit the mask, so a thread that starts early would otherwise keep
    // the signals unblocked and be terminated by the default action instead of
    // letting the sigwait thread set `running` false in an orderly shutdown.
    let mut sigset: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut sigset);
        libc::sigaddset(&mut sigset, libc::SIGTERM);
        libc::sigaddset(&mut sigset, libc::SIGINT);
        libc::pthread_sigmask(libc::SIG_BLOCK, &sigset, std::ptr::null_mut());
    }

    let running = Arc::new(AtomicBool::new(true));
    let r = running.clone();
    std::thread::spawn(move || {
        unsafe {
            let mut sig = 0i32;
            libc::sigwait(&sigset, &mut sig);
        }
        r.store(false, Ordering::SeqCst);
    });

    let mut node_id = daemon_node_id();
    qaxon_core::trace::init();
    let security_mode = match SecurityMode::from_env() {
        Ok(mode) => mode,
        Err(error) => {
            eprintln!("qaxon_daemon: {error}");
            process::exit(1);
        }
    };
    let broker_transport = match BrokerTransport::from_env() {
        Ok(transport) => {
            if let Err(error) = transport.ensure_allowed() {
                eprintln!("qaxon_daemon: {error}");
                process::exit(1);
            }
            transport
        }
        Err(error) => {
            eprintln!("qaxon_daemon: {error}");
            process::exit(1);
        }
    };
    eprintln!(
        "qaxon_daemon: broker transport {}",
        broker_transport.as_str()
    );
    let qkd_manager = if security_mode == SecurityMode::Qkd {
        match QkdDaemonManager::from_env() {
            Ok(manager) => {
                eprintln!(
                    "qaxon_daemon: QKD mode enabled for SAE {}",
                    manager.local_sae_id()
                );
                Some(Arc::new(manager))
            }
            Err(error) => {
                eprintln!("qaxon_daemon: QKD initialization failed: {error}");
                process::exit(1);
            }
        }
    } else {
        let _ = QkdKeyStore::purge();
        None
    };
    if let Err(error) = qaxon_core::security::validate_runtime() {
        eprintln!("qaxon_daemon: invalid security configuration: {error}");
        process::exit(1);
    }
    eprintln!("qaxon_daemon: security mode {}", security_mode.name());
    let local_gateway_version = if qaxon_core::session::gateway_enabled() {
        qaxon_core::broker::GATEWAY_VERSION
    } else {
        0
    };
    // Reuse the existing discovery segment when a previous daemon died. The
    // live sessions still hold that mapping and their rings are valid; creating
    // a new segment would orphan them and force every node to restart. Only a
    // fresh/incompatible segment starts with a clean topic-ring sweep.
    let mut reused_segment = false;
    let shm = match ShmDiscovery::open(&shm_name()) {
        Ok(mut existing) => {
            reused_segment = true;
            use qaxon_core::daemon::discovery_shm::is_process_alive;
            let old_pid = existing.header().daemon_pid;
            let old_start = existing.header().daemon_proc_starttime;
            if old_pid != 0 && old_pid != std::process::id() && is_process_alive(old_pid, old_start)
            {
                eprintln!(
                    "qaxon_daemon: another daemon (pid {old_pid}) owns the discovery segment"
                );
                std::process::exit(1);
            }
            let old_id = existing.header().daemon_id;
            if old_id != 0 {
                // Keep the host identity across a crash. Peers and brokers
                // can then update the endpoint for the same host instead of
                // waiting for a fresh daemon id to propagate.
                node_id = old_id;
            }
            let mut kept = 0usize;
            let mut cleared = 0usize;
            for entry in existing.node_table_mut() {
                let state = entry.state.load(std::sync::atomic::Ordering::Acquire);
                // Preserve live local sessions, including one that was still
                // mid-registration when the previous daemon died. Drop remote
                // imports (the new daemon resyncs them), leaving slots, and
                // dead processes. Leave empty slots clearable by the next
                // claimant.
                let keep = entry.daemon_origin == 0
                    && state != 0
                    && state != 3
                    && is_process_alive(entry.pid, entry.proc_starttime);
                if keep {
                    // Force each session to re-read matches after the restart;
                    // remote entries are about to be re-imported.
                    entry
                        .response_gen
                        .fetch_add(1, std::sync::atomic::Ordering::Release);
                    if state == 2 {
                        kept += 1;
                    }
                } else {
                    entry.clear();
                    cleared += 1;
                }
            }
            let pid = std::process::id();
            let start = qaxon_core::daemon::discovery_shm::read_proc_starttime(pid).unwrap_or(0);
            {
                let header = existing.header_mut();
                header.daemon_pid = pid;
                header.daemon_proc_starttime = start;
                header.daemon_id = node_id;
                header
                    .generation
                    .fetch_add(1, std::sync::atomic::Ordering::Release);
            }
            futex_wake(&existing.header().generation);
            eprintln!(
                "qaxon_daemon: reused discovery segment (kept {kept} live local node(s), cleared {cleared})"
            );
            Arc::new(existing)
        }
        Err(_) => {
            cleanup_stale_topic_rings();
            ShmDiscovery::destroy(&shm_name()).ok();
            let mut created =
                ShmDiscovery::create(&shm_name(), MAX_NODES as u32, MAX_TOPICS_PER_NODE as u32)
                    .expect("failed to create discovery SHM");
            created.header_mut().daemon_id = node_id;
            Arc::new(created)
        }
    };

    qaxon_core::qaxon_trace!(
        "event=daemon_identity daemon_id={} pid={} port={} security={:?}",
        node_id,
        process::id(),
        cfg.port,
        SecurityMode::from_env().unwrap_or(SecurityMode::Classic)
    );
    let mut session = Session::new(node_id, 0);

    // Warm up the graph cache: trigger wait_for_discovery so the first
    // XML-RPC request doesn't return an empty graph. This is especially
    // important in Docker where discovery can be slower.
    let _ = session.get_node_names();
    let _ = session.get_topic_names_and_types();

    session.set_daemon_shm_observer(
        ShmDiscovery::open(&shm_name()).expect("open SHM for session"),
        0,
        true,
    );

    let topology_changed = Arc::new(AtomicBool::new(false));
    let topo_changed_monitor = topology_changed.clone();
    let topo_changed_sync = topology_changed.clone();

    // Run discovery monitoring in a background thread
    let r = running.clone();
    let shm_monitor = shm.clone();
    std::thread::spawn(move || {
        // Persistent first-observed times for half-registered slots whose
        // claimant died before recording its PID; see process_departed_nodes.
        let mut stuck_claims = std::collections::HashMap::new();
        let sweep_enabled = shm_name() == qaxon_core::daemon::discovery_shm::SHM_NAME;
        let mut last_sweep = std::time::Instant::now();
        // The match pass is O(nodes^2 x topics^2); run it only after a
        // topology generation change, not on every 10 ms tick. Local endpoint
        // changes and remote merges both bump the segment generation.
        let mut last_topology_generation = u64::MAX;
        while r.load(Ordering::SeqCst) {
            {
                let generation = shm_monitor.header().generation.load(Ordering::Acquire);
                let _guard = qaxon_core::daemon::discovery_shm::lock_node_table();
                let activated = process_pending_registrations(&shm_monitor, &topo_changed_monitor);
                process_departed_nodes_with_claim_reclaim(
                    &shm_monitor,
                    &topo_changed_monitor,
                    &mut stuck_claims,
                );
                let generation_after = shm_monitor.header().generation.load(Ordering::Acquire);
                if activated
                    || generation != last_topology_generation
                    || generation_after != last_topology_generation
                {
                    process_topic_updates(&shm_monitor, &topo_changed_monitor);
                    last_topology_generation = generation_after;
                }
            }
            if sweep_enabled && last_sweep.elapsed() >= Duration::from_secs(5) {
                last_sweep = std::time::Instant::now();
                sweep_stale_topic_rings(&shm_monitor);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    // Create QUIC endpoint for daemon↔daemon sync
    install_quic_crypto();
    let (cert, key) = generate_self_signed_certs();
    let server_config = match configure_server(cert, key) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("qaxon_daemon: {}", e);
            process::exit(1);
        }
    };

    // Spawn QUIC connection acceptor (create endpoint inside tokio runtime)
    let r4 = running.clone();
    let shm_quic = shm.clone();
    let qkd_accept = qkd_manager.clone();
    let security_mode_accept = security_mode;
    // Bound the number of concurrently served peer connections so a flood of
    // QUIC connections cannot pin unbounded tasks/streams in the daemon.
    let active_connections = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime for daemon QUIC");
        let _guard = rt.enter();
        let daemon_endpoint = Endpoint::new(
            qaxon_core::quic_transport::endpoint_config(),
            Some(server_config),
            quic_socket,
            Arc::new(TokioRuntime),
        )
        .expect("create QUIC daemon endpoint");
        drop(_guard);
        rt.block_on(async {
            while r4.load(Ordering::SeqCst) {
                match tokio::time::timeout(Duration::from_secs(1), daemon_endpoint.accept()).await {
                    Ok(Some(incoming)) => {
                        let shm = shm_quic.clone();
                        let qkd = qkd_accept.clone();
                        let mode = security_mode_accept;
                        let active = active_connections.clone();
                        tokio::spawn(async move {
                            let prev = active.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if prev >= 64 {
                                active.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                                return;
                            }
                            let _guard = ActiveConnectionGuard(active);
                            match incoming.await {
                                Ok(connection) => {
                                    eprintln!("qaxon_daemon: peer QUIC connection accepted");
                                    while let Ok(stream) = connection.accept_bi().await {
                                        let (mut send, mut recv) = stream;
                                        match recv.read_to_end(1048576).await {
                                            Ok(data) => {
                                                let sync_allowed = if mode == SecurityMode::Qkd {
                                                    match
                                                        (
                                                            qkd.as_ref(),
                                                            qaxon_core::daemon::peer_sync::sync_request_daemon_id(
                                                                &data
                                                            ),
                                                        )
                                                    {
                                                        (
                                                            Some(manager),
                                                            Ok(Some(remote_daemon_id)),
                                                        ) =>
                                                            manager.has_active_session(
                                                                remote_daemon_id
                                                            ),
                                                        _ => false,
                                                    }
                                                } else {
                                                    true
                                                };
                                                if sync_allowed {
                                                    if
                                                        let Err(error) =
                                                            qaxon_core::daemon::peer_sync::handle_sync_message(
                                                                &shm,
                                                                0,
                                                                &data,
                                                                &mut send
                                                            ).await
                                                    {
                                                        eprintln!("qaxon_daemon: sync handler error: {}", error);
                                                    }
                                                } else {
                                                    eprintln!(
                                                        "qaxon_daemon: rejected graph sync without an active QKD TLS session"
                                                    );
                                                }
                                                let _ = send.finish();
                                            }
                                            Err(e) => {
                                                eprintln!("qaxon_daemon: stream read error: {}", e);
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    eprintln!("qaxon_daemon: QUIC handshake failed: {}", e);
                                }
                            }
                        });
                    }
                    Ok(None) => {
                        break;
                    }
                    Err(_) => {
                        continue;
                    } // timeout, check running
                }
            }
        });
    });

    // Start daemon-to-daemon UDP multicast discovery
    let (hello_tx, hello_rx) = std::sync::mpsc::sync_channel::<HelloDaemonMessage>(64);
    let (qkd_control_tx, qkd_control_rx) = std::sync::mpsc::sync_channel::<QkdControlMessage>(64);
    if let Err(e) =
        start_daemon_multicast_listener(daemon_multicast_port(), hello_tx, qkd_control_tx)
    {
        eprintln!("qaxon_daemon: multicast listener: {}", e);
    }

    let hello_socket = UdpSocket::bind("0.0.0.0:0").expect("hello socket");
    let hello_sockets = bind_per_interface_sockets();
    let mut static_daemon_peers = parse_static_daemon_peers();
    if static_daemon_peers.is_empty() {
        let cached = load_cached_peers();
        if !cached.is_empty() {
            eprintln!("qaxon_daemon: using cached daemon peers: {:?}", cached);
            static_daemon_peers = cached;
        }
    }
    let configured_peer_sae = env::var("QAXON_QKD_PEER_SAE_ID")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    if !static_daemon_peers.is_empty() {
        eprintln!(
            "qaxon_daemon: static daemon peers: {:?}",
            static_daemon_peers
        );
    }

    // Periodic HelloDaemon sender
    let daemon_id = node_id;
    let local_qkd_sae = qkd_manager
        .as_ref()
        .map(|manager| manager.local_sae_id().to_string());
    let r2 = running.clone();
    let shm_hello = shm.clone();
    let unicast_hello_peers = Arc::new(Mutex::new(static_daemon_peers.clone()));
    start_mdns_discovery(
        daemon_id,
        daemon_multicast_port(),
        unicast_hello_peers.clone(),
        security_mode,
        broker_transport,
    );
    let hello_reused = reused_segment;
    std::thread::spawn(move || {
        let broker_hosts = qaxon_core::broker::registry::ShmBrokerHosts::open_or_create(
            &qaxon_core::broker::registry::broker_hosts_shm_name(),
            256,
        )
        .expect("broker host registry");
        // A fresh segment starts a new run, so drop records from previous
        // runs. A takeover keeps them: the peer daemons and brokers are still
        // live, and the supervisor reaps genuinely stale records later.
        if !hello_reused {
            let _ = broker_hosts.reap_stale(0, daemon_id);
        }
        // The generation identifies topology revisions, not heartbeats. Peers
        // still receive periodic HELLOs for liveness, but only a changed
        // generation triggers an expensive daemon-to-daemon graph sync. Use
        // the segment generation directly so a replacement daemon with the
        // same id can never send an older generation than its predecessor.
        let mut last_sent = std::time::Instant::now();
        while r2.load(Ordering::SeqCst) {
            let changed = topology_changed.swap(false, Ordering::Acquire);
            let should_send =
                last_sent.elapsed() >= Duration::from_millis(DAEMON_HELLO_INTERVAL_MS) || changed;
            if should_send {
                let hello_gen = shm_hello.header().generation.load(Ordering::Acquire).max(1);
                let domains = active_domains(&shm_hello);
                let local_broker = if local_gateway_version == 0 {
                    None
                } else {
                    broker_hosts.find(daemon_id)
                };
                let local_broker_port = local_broker
                    .as_ref()
                    .map(|record| record.broker_port)
                    .unwrap_or(0);
                let local_bulk_port = local_broker
                    .as_ref()
                    .map(|record| record.bulk_port)
                    .unwrap_or(0);
                let hello = HelloDaemon {
                    daemon_id,
                    quic_port: cfg.port,
                    domains,
                    generation: hello_gen,
                    qkd_sae_id: local_qkd_sae.clone(),
                    security_mode,
                    gateway_version: local_gateway_version,
                    broker_port: local_broker_port,
                    bulk_port: local_bulk_port,
                    transport: broker_transport,
                };
                if hello_sockets.is_empty() {
                    send_hello_multicast(&hello_socket, &hello, daemon_multicast_port());
                } else {
                    send_hello_multicast_all_interfaces(
                        &hello_sockets,
                        &hello,
                        daemon_multicast_port(),
                    );
                }
                // Docker and some routed networks do not forward multicast.
                // Send the same real HELLO directly to configured peers so
                // both ends agree on daemon identity and QKD initiator order.
                let peers = unicast_hello_peers.lock().unwrap().clone();
                if !peers.is_empty() {
                    let encoded = encode_hello_daemon(&hello);
                    for peer in &peers {
                        let target = SocketAddr::new(peer.ip(), daemon_multicast_port());
                        if let Err(error) = hello_socket.send_to(&encoded, target) {
                            eprintln!(
                                "qaxon_daemon: HELLO unicast to {} failed: {}",
                                target, error
                            );
                        }
                    }
                }
                last_sent = std::time::Instant::now();
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    // Process incoming HelloDaemon messages — connect to peer daemons, sync topology
    let r3 = running.clone();
    let shm_sync = shm.clone();
    let daemon_id_sync = daemon_id;
    let shm_sync2 = shm.clone();
    let qkd_sync = qkd_manager.clone();
    let fallback_peer_sae = configured_peer_sae.clone();
    std::thread::spawn(move || {
        let broker_hosts = qaxon_core::broker::registry::ShmBrokerHosts::open_or_create(
            &qaxon_core::broker::registry::broker_hosts_shm_name(),
            256,
        )
        .expect("broker host registry");
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime for daemon sync");
        let _guard = rt.enter();
        let sync_socket = match UdpSocket::bind("0.0.0.0:0") {
            Ok(s) => s,
            Err(e) => {
                eprintln!("qaxon_daemon: cannot bind sync socket: {}", e);
                return;
            }
        };
        let sync_endpoint = match quinn::Endpoint::new(
            qaxon_core::quic_transport::endpoint_config(),
            None,
            sync_socket,
            Arc::new(TokioRuntime),
        ) {
            Ok(mut ep) => {
                if security_mode == SecurityMode::Classic {
                    ep.set_default_client_config(
                        configure_client_for_daemon(None)
                            .expect("classic daemon QUIC client config"),
                    );
                }
                ep
            }
            Err(e) => {
                eprintln!("qaxon_daemon: cannot create sync endpoint: {}", e);
                return;
            }
        };
        drop(_guard);
        let qkd_control_socket =
            Arc::new(UdpSocket::bind("0.0.0.0:0").expect("QKD control socket"));

        let mut known_peers = KnownPeers::new();
        let mut broker_sync_gen: std::collections::HashMap<u64, u64> =
            std::collections::HashMap::new();
        let mut peer_resync: std::collections::HashMap<u64, Instant> =
            std::collections::HashMap::new();

        while r3.load(Ordering::SeqCst) {
            while let Ok(control) = qkd_control_rx.try_recv() {
                let Some(manager) = qkd_sync.as_ref() else {
                    continue;
                };
                match control.data.first().copied() {
                    Some(qaxon_core::qkd::MSG_QKD_KEY_ANNOUNCE) => {
                        let response = match qaxon_core::qkd::decode_key_announcement(&control.data)
                        {
                            Ok(announcement) => {
                                // Multicast is looped back to the sender. Do
                                // not ask our own KME for a dec_keys copy of
                                // an announcement we just emitted: QuKayDee
                                // correctly rejects self-keys with 403.
                                if announcement.sae_id == manager.local_sae_id() {
                                    continue;
                                }
                                match rt.block_on(manager.accept_inbound(
                                    announcement.daemon_id,
                                    &announcement.sae_id,
                                    &announcement.key_id,
                                )) {
                                    Ok(()) => {
                                        eprintln!(
                                            "qaxon_daemon: imported QKD key {} for daemon {}",
                                            announcement.key_id, announcement.daemon_id
                                        );
                                        // Force one fresh graph synchronization now
                                        // that the QKD session can authenticate QUIC.
                                        known_peers.remove(&announcement.daemon_id);
                                        qaxon_core::qkd::encode_key_ack(&announcement.key_id)
                                            .unwrap_or_else(|error| {
                                                qaxon_core::qkd::encode_key_error(&error)
                                            })
                                    }
                                    Err(error) => qaxon_core::qkd::encode_key_error(&error),
                                }
                            }
                            Err(error) => qaxon_core::qkd::encode_key_error(&error),
                        };
                        let target =
                            SocketAddr::new(control.src_addr.ip(), daemon_multicast_port());
                        let _ = qkd_control_socket.send_to(&response, target);
                    }
                    Some(qaxon_core::qkd::MSG_QKD_KEY_ACK) => {
                        match qaxon_core::qkd::decode_key_ack(&control.data) {
                            Ok(key_id) => {
                                if let Some(remote_daemon_id) =
                                    manager.activate_outbound_by_key_id(&key_id)
                                {
                                    eprintln!(
                                        "qaxon_daemon: QKD session {} established with daemon {}",
                                        key_id, remote_daemon_id
                                    );
                                    known_peers.remove(&remote_daemon_id);
                                }
                            }
                            Err(error) => eprintln!("qaxon_daemon: QKD ACK rejected: {error}"),
                        }
                    }
                    Some(qaxon_core::qkd::MSG_QKD_KEY_ERROR) => {
                        if let Err(error) = qaxon_core::qkd::decode_key_ack(&control.data) {
                            eprintln!("qaxon_daemon: {error}");
                        }
                    }
                    _ => {}
                }
            }
            while let Ok(msg) = hello_rx.try_recv() {
                let HelloDaemonMessage { hello, src_addr } = msg;
                if hello.daemon_id == daemon_id_sync {
                    continue;
                }
                if hello.security_mode != security_mode {
                    eprintln!(
                        "qaxon_daemon: ignoring daemon {} with incompatible security profile {} (local {})",
                        hello.daemon_id,
                        hello.security_mode.name(),
                        security_mode.name()
                    );
                    continue;
                }
                if hello.gateway_version != local_gateway_version {
                    eprintln!(
                        "qaxon_daemon: ignoring daemon {} with gateway version {} (local {})",
                        hello.daemon_id, hello.gateway_version, local_gateway_version
                    );
                    continue;
                }
                if hello.transport != broker_transport {
                    eprintln!(
                        "qaxon_daemon: ignoring daemon {} with broker transport {} (local {})",
                        hello.daemon_id,
                        hello.transport.as_str(),
                        broker_transport.as_str()
                    );
                    continue;
                }
                let peer_addr = SocketAddr::new(src_addr.ip(), hello.quic_port);
                let now = std::time::Instant::now();
                let local_domains = active_domains(&shm_sync);
                qaxon_core::qaxon_trace!(
                    "event=daemon_hello daemon_id={} generation={} peer_domains={:?} local_domains={:?} broker_port={}",
                    hello.daemon_id,
                    hello.generation,
                    hello.domains,
                    local_domains,
                    hello.broker_port
                );
                // A peer sends the same HELLO generation on every usable
                // interface and on every heartbeat. Process a topology
                // revision once, but re-evaluate an unchanged peer when this
                // daemon joins or leaves a domain. That second condition is
                // required when the lower-ID QKD initiator joins after it
                // already observed the peer's HELLO.
                let cache_addr = SocketAddr::new(src_addr.ip(), daemon_multicast_port());
                let should_cache = known_peers
                    .get(&hello.daemon_id)
                    .map(|entry| entry.0.ip() != cache_addr.ip())
                    .unwrap_or(true);
                let topology_changed = record_peer_hello(
                    &mut known_peers,
                    hello.daemon_id,
                    peer_addr,
                    hello.generation,
                    &local_domains,
                    now,
                );
                if should_cache {
                    remember_peer(cache_addr);
                }
                let last_gen = broker_sync_gen.get(&hello.daemon_id).copied().unwrap_or(0);
                if hello.generation >= last_gen {
                    sync_broker_host_record(&broker_hosts, &hello, src_addr);
                    broker_sync_gen.insert(hello.daemon_id, hello.generation);
                }
                let qkd_bootstrap_pending = qkd_sync
                    .as_ref()
                    .is_some_and(|manager| !manager.has_active_session(hello.daemon_id));
                // A missed initial sync (for example a HELLO that arrived
                // while the peer was still registering its endpoints) used to
                // leave that peer's nodes missing forever because an unchanged
                // generation no longer triggered a sync. Re-sync each peer on
                // its own timer so zero-config discovery converges even when
                // one early snapshot was incomplete.
                let should_resync = peer_resync
                    .get(&hello.daemon_id)
                    .is_none_or(|last| now.duration_since(*last) >= Duration::from_secs(5));
                if should_resync {
                    peer_resync.insert(hello.daemon_id, now);
                }
                // A HELLO heartbeat—even one whose topology generation did not
                // change—still proves the peer and all its remote nodes are
                // alive. Refresh their last_seen so a stable topology is not
                // evicted by the 30 s stale-node monitor.
                {
                    let _guard = qaxon_core::daemon::discovery_shm::lock_node_table();
                    let now_secs = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    let node_table = shm_sync.node_table_mut();
                    for entry in node_table.iter_mut() {
                        if entry.state.load(Ordering::Acquire) == 2
                            && entry.daemon_origin == hello.daemon_id
                        {
                            entry.last_seen_secs = now_secs;
                        }
                    }
                }
                if !topology_changed && !qkd_bootstrap_pending && !should_resync {
                    continue;
                }
                eprintln!(
                    "qaxon_daemon: discovered peer daemon {} at {}:{}",
                    hello.daemon_id,
                    src_addr.ip(),
                    hello.quic_port
                );
                let intersection_domains: Vec<u32> = {
                    hello
                        .domains
                        .iter()
                        .filter(|d| local_domains.contains(d))
                        .copied()
                        .collect()
                };
                if intersection_domains.is_empty() {
                    continue;
                }
                eprintln!(
                    "qaxon_daemon: syncing domains {:?} with daemon {}",
                    intersection_domains, hello.daemon_id
                );
                let daemon_clone = sync_endpoint.clone();
                let shm = shm_sync.clone();
                let daemon_id_val = hello.daemon_id;
                let local_daemon_id = daemon_id_sync;
                let qkd = qkd_sync.clone();
                let qkd_control_sender = qkd_control_socket.clone();
                let remote_qkd_sae = hello
                    .qkd_sae_id
                    .clone()
                    .or_else(|| fallback_peer_sae.clone());
                let sync_succeeded = rt.block_on(async move {
                    if let Some(manager) = qkd.as_ref() {
                        if !manager.has_active_session(daemon_id_val) {
                            if local_daemon_id < daemon_id_val {
                                let Some(remote_sae_id) = remote_qkd_sae.as_deref() else {
                                    eprintln!("qaxon_daemon: peer daemon {} did not advertise a QKD SAE ID", daemon_id_val);
                                    return false;
                                };
                                match
                                    manager
                                        .prepare_outbound(daemon_id_val, remote_sae_id).await
                                        .and_then(|session| {
                                            qaxon_core::qkd::encode_key_announcement(
                                                &(qaxon_core::qkd::QkdKeyAnnouncement {
                                                    daemon_id: local_daemon_id,
                                                    sae_id: manager.local_sae_id().to_string(),
                                                    key_id: session.key_id.clone(),
                                                })
                                            )
                                        })
                                {
                                    Ok(announcement) => {
                                        let target = SocketAddr::new(
                                            peer_addr.ip(),
                                            daemon_multicast_port()
                                        );
                                        let _ = qkd_control_sender.send_to(&announcement, target);
                                    }
                                    Err(error) =>
                                        eprintln!(
                                            "qaxon_daemon: QKD key setup for daemon {} failed: {}",
                                            daemon_id_val,
                                            error
                                        ),
                                }
                            }
                            return false;
                        }
                    }

                    let connecting = match configure_client_for_daemon(Some(daemon_id_val)) {
                        Ok(config) => daemon_clone.connect_with(config, peer_addr, "qaxon"),
                        Err(error) => {
                            eprintln!(
                                "qaxon_daemon: client security config for daemon {} failed: {}",
                                daemon_id_val,
                                error
                            );
                            return false;
                        }
                    };
                    match connecting {
                        Ok(connecting) => {
                            match tokio::time::timeout(Duration::from_secs(5), connecting).await {
                                Ok(Ok(connection)) => {
                                    let mut synced_all = true;
                                    eprintln!("qaxon_daemon: QUIC connected to peer daemon {}", daemon_id_val);
                                    for domain_id in &intersection_domains {
                                        let local_nodes =
                                            qaxon_core::daemon::peer_sync::collect_domain_nodes(
                                                &shm,
                                                *domain_id
                                            );
                                        let req =
                                            qaxon_core::daemon::peer_sync::encode_sync_request_with_nodes(
                                                *domain_id,
                                                local_daemon_id,
                                                &local_nodes
                                            );
                                        match connection.open_bi().await {
                                            Ok((mut send, mut recv)) => {
                                                if let Err(e) = send.write_all(&req).await {
                                                    eprintln!("qaxon_daemon: sync request write failed: {}", e);
                                                    synced_all = false;
                                                    continue;
                                                }
                                                let _ = send.finish();
                                                match recv.read_to_end(1048576).await {
                                                    Ok(resp_data) => {
                                                        match
                                                            qaxon_core::daemon::peer_sync::decode_sync_response(
                                                                &resp_data
                                                            )
                                                        {
                                                            Ok((dom, nodes)) => {
                                                                // Serialize this domain's node-table
                                                                // mutation with the monitor and the
                                                                // QUIC acceptor. No await occurs inside
                                                                // this arm, so the guard is not held
                                                                // across a suspension point.
                                                                let _node_table_guard =
                                                                    qaxon_core::daemon::discovery_shm::lock_node_table();
                                                                eprintln!(
                                                                    "qaxon_daemon: sync response from daemon {}: {} nodes in domain {}",
                                                                    daemon_id_val,
                                                                    nodes.len(),
                                                                    dom
                                                                );
                                                                {
                                                                    let node_table =
                                                                        shm.node_table_mut();
                                                                    let max = std::cmp::min(
                                                                        MAX_NODES,
                                                                        node_table.len()
                                                                    );
                                                                    let mut cleared_node_ids: Vec<u64> =
                                                                        Vec::new();
                                                                    for entry in node_table.iter_mut() {
                                                                        if
                                                                            entry.state.load(
                                                                                Ordering::Acquire
                                                                            ) != 0 &&
                                                                            entry.daemon_origin ==
                                                                                daemon_id_val &&
                                                                            // This exchange only covers one domain; never clear the
                                                                            // peer's nodes in other shared domains, or they would flap
                                                                            // and their routes would tear down on every sync round.
                                                                            entry.domain_id ==
                                                                                dom &&
                                                                            !nodes
                                                                                .iter()
                                                                                .any(
                                                                                    |node|
                                                                                        node.node_id ==
                                                                                        entry.node_id
                                                                                )
                                                                        {
                                                                            let nid = entry.node_id;
                                                                            entry.state.store(
                                                                                0,
                                                                                Ordering::Release
                                                                            );
                                                                            entry.node_id = 0;
                                                                            entry.domain_id = 0;
                                                                            entry.pub_count = 0;
                                                                            entry.sub_count = 0;
                                                                            entry.match_count = 0;
                                                                            entry.daemon_origin = 0;
                                                                            entry.pid = 0;
                                                                            entry.last_seen_secs = 0;
                                                                            entry.quic_addr_count = 0;
                                                                            entry.response_gen.store(
                                                                                0,
                                                                                Ordering::Release
                                                                            );
                                                                            entry.node_name = [
                                                                                0u8;
                                                                                MAX_NODE_NAME_LEN
                                                                            ];
                                                                            entry.node_namespace = [
                                                                                0u8;
                                                                                MAX_NODE_NS_LEN
                                                                            ];
                                                                            for t in entry.published_topics.iter_mut() {
                                                                                *t =
                                                                                    qaxon_core::daemon::discovery_shm::TopicEntry {
                                                                                        hash: 0,
                                                                                        type_hash: 0,
                                                                                        qos_reliability: 0,
                                                                                        qos_durability: 0,
                                                                                        qos_history_kind: 0,
                                                                                        qos_history_depth: 0,
                                                                                        qos_deadline_sec: 0,
                                                                                        qos_deadline_nsec: 0,
                                                                                        qos_lifespan_sec: 0,
                                                                                        qos_lifespan_nsec: 0,
                                                                                        qos_liveliness: 0,
                                                                                        qos_liveliness_lease_sec: 0,
                                                                                        qos_liveliness_lease_nsec: 0,
                                                                                        topic_name: [
                                                                                            0u8;
                                                                                            MAX_TOPIC_NAME_LEN
                                                                                        ],
                                                                                        topic_type: [
                                                                                            0u8;
                                                                                            MAX_TOPIC_TYPE_LEN
                                                                                        ],
                                                                                        ..Default::default()
                                                                                    };
                                                                            }
                                                                            for t in entry.subscribed_topics.iter_mut() {
                                                                                *t =
                                                                                    qaxon_core::daemon::discovery_shm::TopicEntry {
                                                                                        hash: 0,
                                                                                        type_hash: 0,
                                                                                        qos_reliability: 0,
                                                                                        qos_durability: 0,
                                                                                        qos_history_kind: 0,
                                                                                        qos_history_depth: 0,
                                                                                        qos_deadline_sec: 0,
                                                                                        qos_deadline_nsec: 0,
                                                                                        qos_lifespan_sec: 0,
                                                                                        qos_lifespan_nsec: 0,
                                                                                        qos_liveliness: 0,
                                                                                        qos_liveliness_lease_sec: 0,
                                                                                        qos_liveliness_lease_nsec: 0,
                                                                                        topic_name: [
                                                                                            0u8;
                                                                                            MAX_TOPIC_NAME_LEN
                                                                                        ],
                                                                                        topic_type: [
                                                                                            0u8;
                                                                                            MAX_TOPIC_TYPE_LEN
                                                                                        ],
                                                                                        ..Default::default()
                                                                                    };
                                                                            }
                                                                            for m in entry.remote_matches.iter_mut() {
                                                                                *m = MatchEntry {
                                                                                    node_id: 0,
                                                                                    topic_hash: 0,
                                                                                    port: 0,
                                                                                    addr: [0u8; 4],
                                                                                };
                                                                            }
                                                                            if nid != 0 {
                                                                                cleared_node_ids.push(
                                                                                    nid
                                                                                );
                                                                            }
                                                                        }
                                                                    }
                                                                    for nid in &cleared_node_ids {
                                                                        remove_matches_for_node(
                                                                            node_table,
                                                                            *nid
                                                                        );
                                                                    }
                                                                    for node in &nodes {
                                                                        let existing_slot =
                                                                            (0..max).find(|idx| {
                                                                                let e =
                                                                                    &node_table
                                                                                        [*idx];
                                                                                e.state.load(
                                                                                    Ordering::Acquire
                                                                                ) != 0 &&
                                                                                    e.node_id ==
                                                                                        node.node_id &&
                                                                                    e.daemon_origin ==
                                                                                        daemon_id_val &&
                                                                                    e.domain_id ==
                                                                                        node.domain_id
                                                                            });
                                                                        let slot =
                                                                            existing_slot.or_else(||
                                                                                (0..max).find(
                                                                                    |idx| {
                                                                                        node_table[
                                                                                            *idx
                                                                                        ].state.load(
                                                                                            Ordering::Acquire
                                                                                        ) == 0
                                                                                    }
                                                                                )
                                                                            );
                                                                        if let Some(idx) = slot {
                                                                            let endpoints_changed =
                                                                                existing_slot
                                                                                    .map(
                                                                                        |existing|
                                                                                            !qaxon_core::daemon::peer_sync::peer_node_endpoints_match(
                                                                                                &node_table[
                                                                                                    existing
                                                                                                ],
                                                                                                node
                                                                                            )
                                                                                    )
                                                                                    .unwrap_or(
                                                                                        false
                                                                                    );
                                                                            if endpoints_changed {
                                                                                remove_matches_for_node(
                                                                                    node_table,
                                                                                    node.node_id
                                                                                );
                                                                            }
                                                                            let entry =
                                                                                &mut node_table[
                                                                                    idx
                                                                                ];
                                                                            let is_new =
                                                                                existing_slot.is_none();
                                                                            entry.node_id =
                                                                                node.node_id;
                                                                            entry.domain_id =
                                                                                node.domain_id;
                                                                            entry.pid = 0;
                                                                            entry.quic_port =
                                                                                node.quic_port;
                                                                            let addr_count =
                                                                                node.quic_addrs
                                                                                    .len()
                                                                                    .min(
                                                                                        MAX_QUIC_ADDRS
                                                                                    );
                                                                            for (
                                                                                k,
                                                                                a,
                                                                            ) in node.quic_addrs
                                                                                .iter()
                                                                                .take(addr_count)
                                                                                .enumerate() {
                                                                                entry.quic_addrs[
                                                                                    k
                                                                                ] = *a;
                                                                            }
                                                                            entry.quic_addr_count =
                                                                                addr_count as u32;
                                                                            entry.daemon_origin =
                                                                                daemon_id_val;
                                                                            entry.last_seen_secs =
                                                                                std::time::SystemTime
                                                                                    ::now()
                                                                                    .duration_since(
                                                                                        std::time::UNIX_EPOCH
                                                                                    )
                                                                                    .unwrap_or_default()
                                                                                    .as_secs();
                                                                            entry.pub_count =
                                                                                std::cmp::min(
                                                                                    node.published_topics.len() as u32,
                                                                                    MAX_TOPICS_PER_NODE as u32
                                                                                );
                                                                            entry.sub_count =
                                                                                std::cmp::min(
                                                                                    node.subscribed_topics.len() as u32,
                                                                                    MAX_TOPICS_PER_NODE as u32
                                                                                );
                                                                            for (
                                                                                k,
                                                                                topic,
                                                                            ) in node.published_topics
                                                                                .iter()
                                                                                .take(
                                                                                    MAX_TOPICS_PER_NODE
                                                                                )
                                                                                .enumerate() {
                                                                                let mut name_buf = [
                                                                                    0u8;
                                                                                    MAX_TOPIC_NAME_LEN
                                                                                ];
                                                                                let name_bytes =
                                                                                    topic.name.as_bytes();
                                                                                let copy =
                                                                                    name_bytes
                                                                                        .len()
                                                                                        .min(
                                                                                            MAX_TOPIC_NAME_LEN -
                                                                                                1
                                                                                        );
                                                                                name_buf[
                                                                                    ..copy
                                                                                ].copy_from_slice(
                                                                                    &name_bytes
                                                                                        [..copy]
                                                                                );
                                                                                let mut type_buf = [
                                                                                    0u8;
                                                                                    MAX_TOPIC_TYPE_LEN
                                                                                ];
                                                                                let type_bytes =
                                                                                    topic.topic_type.as_bytes();
                                                                                let copy =
                                                                                    type_bytes
                                                                                        .len()
                                                                                        .min(
                                                                                            MAX_TOPIC_TYPE_LEN -
                                                                                                1
                                                                                        );
                                                                                type_buf[
                                                                                    ..copy
                                                                                ].copy_from_slice(
                                                                                    &type_bytes
                                                                                        [..copy]
                                                                                );
                                                                                let mut node_name_buf =
                                                                                    [
                                                                                        0u8;
                                                                                        MAX_NODE_NAME_LEN
                                                                                    ];
                                                                                let node_name_bytes =
                                                                                    topic.node_name.as_bytes();
                                                                                let copy =
                                                                                    node_name_bytes
                                                                                        .len()
                                                                                        .min(
                                                                                            MAX_NODE_NAME_LEN -
                                                                                                1
                                                                                        );
                                                                                node_name_buf[
                                                                                    ..copy
                                                                                ].copy_from_slice(
                                                                                    &node_name_bytes
                                                                                        [..copy]
                                                                                );
                                                                                let mut node_ns_buf =
                                                                                    [
                                                                                        0u8;
                                                                                        MAX_NODE_NS_LEN
                                                                                    ];
                                                                                let node_ns_bytes =
                                                                                    topic.node_namespace.as_bytes();
                                                                                let copy =
                                                                                    node_ns_bytes
                                                                                        .len()
                                                                                        .min(
                                                                                            MAX_NODE_NS_LEN -
                                                                                                1
                                                                                        );
                                                                                node_ns_buf[
                                                                                    ..copy
                                                                                ].copy_from_slice(
                                                                                    &node_ns_bytes
                                                                                        [..copy]
                                                                                );
                                                                                entry.published_topics[
                                                                                    k
                                                                                ] = qaxon_core::daemon::discovery_shm::TopicEntry {
                                                                                    hash: topic.hash,
                                                                                    type_hash: topic.type_hash,
                                                                                    qos_reliability: topic.qos_reliability,
                                                                                    qos_durability: topic.qos_durability,
                                                                                    qos_history_kind: topic.qos_history_kind,
                                                                                    qos_history_depth: topic.qos_history_depth,
                                                                                    qos_deadline_sec: topic.qos_deadline_sec,
                                                                                    qos_deadline_nsec: topic.qos_deadline_nsec,
                                                                                    qos_lifespan_sec: topic.qos_lifespan_sec,
                                                                                    qos_lifespan_nsec: topic.qos_lifespan_nsec,
                                                                                    qos_liveliness: topic.qos_liveliness,
                                                                                    qos_liveliness_lease_sec: topic.qos_liveliness_lease_sec,
                                                                                    qos_liveliness_lease_nsec: topic.qos_liveliness_lease_nsec,
                                                                                    topic_name: name_buf,
                                                                                    topic_type: type_buf,
                                                                                    node_name: node_name_buf,
                                                                                    node_namespace: node_ns_buf,
                                                                                };
                                                                            }
                                                                            for (
                                                                                k,
                                                                                topic,
                                                                            ) in node.subscribed_topics
                                                                                .iter()
                                                                                .take(
                                                                                    MAX_TOPICS_PER_NODE
                                                                                )
                                                                                .enumerate() {
                                                                                let mut name_buf = [
                                                                                    0u8;
                                                                                    MAX_TOPIC_NAME_LEN
                                                                                ];
                                                                                let name_bytes =
                                                                                    topic.name.as_bytes();
                                                                                let copy =
                                                                                    name_bytes
                                                                                        .len()
                                                                                        .min(
                                                                                            MAX_TOPIC_NAME_LEN -
                                                                                                1
                                                                                        );
                                                                                name_buf[
                                                                                    ..copy
                                                                                ].copy_from_slice(
                                                                                    &name_bytes
                                                                                        [..copy]
                                                                                );
                                                                                let mut type_buf = [
                                                                                    0u8;
                                                                                    MAX_TOPIC_TYPE_LEN
                                                                                ];
                                                                                let type_bytes =
                                                                                    topic.topic_type.as_bytes();
                                                                                let copy =
                                                                                    type_bytes
                                                                                        .len()
                                                                                        .min(
                                                                                            MAX_TOPIC_TYPE_LEN -
                                                                                                1
                                                                                        );
                                                                                type_buf[
                                                                                    ..copy
                                                                                ].copy_from_slice(
                                                                                    &type_bytes
                                                                                        [..copy]
                                                                                );
                                                                                let mut node_name_buf =
                                                                                    [
                                                                                        0u8;
                                                                                        MAX_NODE_NAME_LEN
                                                                                    ];
                                                                                let node_name_bytes =
                                                                                    topic.node_name.as_bytes();
                                                                                let copy =
                                                                                    node_name_bytes
                                                                                        .len()
                                                                                        .min(
                                                                                            MAX_NODE_NAME_LEN -
                                                                                                1
                                                                                        );
                                                                                node_name_buf[
                                                                                    ..copy
                                                                                ].copy_from_slice(
                                                                                    &node_name_bytes
                                                                                        [..copy]
                                                                                );
                                                                                let mut node_ns_buf =
                                                                                    [
                                                                                        0u8;
                                                                                        MAX_NODE_NS_LEN
                                                                                    ];
                                                                                let node_ns_bytes =
                                                                                    topic.node_namespace.as_bytes();
                                                                                let copy =
                                                                                    node_ns_bytes
                                                                                        .len()
                                                                                        .min(
                                                                                            MAX_NODE_NS_LEN -
                                                                                                1
                                                                                        );
                                                                                node_ns_buf[
                                                                                    ..copy
                                                                                ].copy_from_slice(
                                                                                    &node_ns_bytes
                                                                                        [..copy]
                                                                                );
                                                                                entry.subscribed_topics[
                                                                                    k
                                                                                ] = qaxon_core::daemon::discovery_shm::TopicEntry {
                                                                                    hash: topic.hash,
                                                                                    type_hash: topic.type_hash,
                                                                                    qos_reliability: topic.qos_reliability,
                                                                                    qos_durability: topic.qos_durability,
                                                                                    qos_history_kind: topic.qos_history_kind,
                                                                                    qos_history_depth: topic.qos_history_depth,
                                                                                    qos_deadline_sec: topic.qos_deadline_sec,
                                                                                    qos_deadline_nsec: topic.qos_deadline_nsec,
                                                                                    qos_lifespan_sec: topic.qos_lifespan_sec,
                                                                                    qos_lifespan_nsec: topic.qos_lifespan_nsec,
                                                                                    qos_liveliness: topic.qos_liveliness,
                                                                                    qos_liveliness_lease_sec: topic.qos_liveliness_lease_sec,
                                                                                    qos_liveliness_lease_nsec: topic.qos_liveliness_lease_nsec,
                                                                                    topic_name: name_buf,
                                                                                    topic_type: type_buf,
                                                                                    node_name: node_name_buf,
                                                                                    node_namespace: node_ns_buf,
                                                                                };
                                                                            }
                                                                            {
                                                                                let mut name_buf = [
                                                                                    0u8;
                                                                                    MAX_NODE_NAME_LEN
                                                                                ];
                                                                                let name_bytes =
                                                                                    node.node_name.as_bytes();
                                                                                let copy =
                                                                                    name_bytes
                                                                                        .len()
                                                                                        .min(
                                                                                            MAX_NODE_NAME_LEN -
                                                                                                1
                                                                                        );
                                                                                name_buf[
                                                                                    ..copy
                                                                                ].copy_from_slice(
                                                                                    &name_bytes
                                                                                        [..copy]
                                                                                );
                                                                                entry.node_name =
                                                                                    name_buf;
                                                                            }
                                                                            {
                                                                                let mut ns_buf = [
                                                                                    0u8;
                                                                                    MAX_NODE_NS_LEN
                                                                                ];
                                                                                let ns_bytes =
                                                                                    node.node_namespace.as_bytes();
                                                                                let copy = ns_bytes
                                                                                    .len()
                                                                                    .min(
                                                                                        MAX_NODE_NS_LEN -
                                                                                            1
                                                                                    );
                                                                                ns_buf[
                                                                                    ..copy
                                                                                ].copy_from_slice(
                                                                                    &ns_bytes
                                                                                        [..copy]
                                                                                );
                                                                                entry.node_namespace =
                                                                                    ns_buf;
                                                                            }
                                                                            if is_new {
                                                                                entry.match_count = 0;
                                                                                entry.response_gen.store(
                                                                                    0,
                                                                                    Ordering::Release
                                                                                );
                                                                            }
                                                                            // Publish the active state only after every field
                                                                            // is written so a concurrent reader cannot observe
                                                                            // a partially populated node entry.
                                                                            entry.state.store(
                                                                                2,
                                                                                Ordering::Release
                                                                            );
                                                                        }
                                                                    }
                                                                    let hdr = shm.header();
                                                                    hdr.generation.fetch_add(
                                                                        1,
                                                                        Ordering::Release
                                                                    );
                                                                    futex_wake(&hdr.generation);
                                                                }
                                                                process_topic_updates(
                                                                    &shm,
                                                                    &std::sync::atomic::AtomicBool::new(
                                                                        false
                                                                    )
                                                                );
                                                            }
                                                            Err(error) => {
                                                                synced_all = false;
                                                                eprintln!(
                                                                    "qaxon_daemon: invalid sync response from daemon {}: {}",
                                                                    daemon_id_val,
                                                                    error
                                                                );
                                                            }
                                                        }
                                                    }
                                                    Err(e) => {
                                                        synced_all = false;
                                                        eprintln!("qaxon_daemon: sync response read failed: {}", e);
                                                    }
                                                }
                                            }
                                            Err(e) => {
                                                synced_all = false;
                                                eprintln!("qaxon_daemon: sync bidir open failed: {}", e);
                                                break;
                                            }
                                        }
                                    }
                                    connection.close((0u32).into(), b"done");
                                    synced_all
                                }
                                Ok(Err(e)) => {
                                    eprintln!(
                                        "qaxon_daemon: QUIC handshake with {} failed: {}",
                                        peer_addr,
                                        e
                                    );
                                    false
                                }
                                Err(_) => {
                                    eprintln!("qaxon_daemon: QUIC timeout connecting to {}", peer_addr);
                                    false
                                }
                            }
                        }
                        Err(e) => {
                            eprintln!("qaxon_daemon: QUIC connect to {} failed: {}", peer_addr, e);
                            false
                        }
                    }
                });
                if !sync_succeeded {
                    // A QKD receiver can complete its TLS handshake just before
                    // the initiator processes the ACK.  The peer then rejects
                    // that first graph push.  Forget the attempted generation
                    // so the next HELLO retries after both sides are active.
                    known_peers.remove(&daemon_id_val);
                }
            }
            let now = std::time::Instant::now();
            let stale: Vec<u64> = known_peers
                .iter()
                .filter(|(_, (_, _, _, t))| now.duration_since(*t) > Duration::from_secs(10))
                .map(|(id, _)| *id)
                .collect();
            for id in stale {
                let _node_table_guard = qaxon_core::daemon::discovery_shm::lock_node_table();
                eprintln!("qaxon_daemon: removing stale peer daemon {}", id);
                known_peers.remove(&id);
                if let Some(manager) = qkd_sync.as_ref() {
                    manager.remove_session(id);
                }
                let mut cleared_node_ids: Vec<u64> = Vec::new();
                let node_table = shm_sync2.node_table_mut();
                for entry in node_table.iter_mut() {
                    let s = entry.state.load(Ordering::Acquire);
                    if (s == 2 || s == 1) && entry.daemon_origin == id && entry.pid == 0 {
                        let nid = entry.node_id;
                        entry.state.store(0, Ordering::Release);
                        entry.node_id = 0;
                        entry.domain_id = 0;
                        entry.pub_count = 0;
                        entry.sub_count = 0;
                        entry.match_count = 0;
                        entry.daemon_origin = 0;
                        entry.pid = 0;
                        entry.last_seen_secs = 0;
                        entry.quic_addr_count = 0;
                        entry.response_gen.store(0, Ordering::Release);
                        entry.node_name = [0u8; MAX_NODE_NAME_LEN];
                        entry.node_namespace = [0u8; MAX_NODE_NS_LEN];
                        for t in entry.published_topics.iter_mut() {
                            *t = qaxon_core::daemon::discovery_shm::TopicEntry {
                                hash: 0,
                                type_hash: 0,
                                qos_reliability: 0,
                                qos_durability: 0,
                                qos_history_kind: 0,
                                qos_history_depth: 0,
                                qos_deadline_sec: 0,
                                qos_deadline_nsec: 0,
                                qos_lifespan_sec: 0,
                                qos_lifespan_nsec: 0,
                                qos_liveliness: 0,
                                qos_liveliness_lease_sec: 0,
                                qos_liveliness_lease_nsec: 0,
                                topic_name: [0u8; MAX_TOPIC_NAME_LEN],
                                topic_type: [0u8; MAX_TOPIC_TYPE_LEN],
                                ..Default::default()
                            };
                        }
                        for t in entry.subscribed_topics.iter_mut() {
                            *t = qaxon_core::daemon::discovery_shm::TopicEntry {
                                hash: 0,
                                type_hash: 0,
                                qos_reliability: 0,
                                qos_durability: 0,
                                qos_history_kind: 0,
                                qos_history_depth: 0,
                                qos_deadline_sec: 0,
                                qos_deadline_nsec: 0,
                                qos_lifespan_sec: 0,
                                qos_lifespan_nsec: 0,
                                qos_liveliness: 0,
                                qos_liveliness_lease_sec: 0,
                                qos_liveliness_lease_nsec: 0,
                                topic_name: [0u8; MAX_TOPIC_NAME_LEN],
                                topic_type: [0u8; MAX_TOPIC_TYPE_LEN],
                                ..Default::default()
                            };
                        }
                        for m in entry.remote_matches.iter_mut() {
                            *m = MatchEntry {
                                node_id: 0,
                                topic_hash: 0,
                                port: 0,
                                addr: [0u8; 4],
                            };
                        }
                        if nid != 0 {
                            cleared_node_ids.push(nid);
                        }
                    }
                }
                for nid in &cleared_node_ids {
                    remove_matches_for_node(node_table, *nid);
                }
                let hdr = shm_sync2.header();
                hdr.generation.fetch_add(1, Ordering::Release);
                futex_wake(&hdr.generation);
                topo_changed_sync.store(true, Ordering::Release);
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    });

    // Lazy broker supervisor: spawn a local broker once a compatible peer
    // appears, respawn it if it dies, and reap it after an idle TTL.
    let broker_supervisor = {
        let r5 = running.clone();
        let shm_supervisor = shm.clone();
        let hosts_supervisor = qaxon_core::broker::registry::ShmBrokerHosts::open_or_create(
            &qaxon_core::broker::registry::broker_hosts_shm_name(),
            256,
        )
        .expect("broker host registry");
        let supervisor_gateway_version = local_gateway_version;
        let supervisor_daemon_id = daemon_id;
        let supervisor_transport = broker_transport;
        std::thread::spawn(move || {
            let mut child: Option<std::process::Child> = None;
            let mut idle_since: Option<Instant> = None;
            let mut failures: u32 = 0;
            let mut spawned_domains: Vec<u32> = Vec::new();
            while r5.load(Ordering::SeqCst) {
                hosts_supervisor.reap_stale(90, supervisor_daemon_id);
                let domains = broker_domains(&shm_supervisor);
                if hosts_has_compatible_peer(
                    &hosts_supervisor,
                    supervisor_daemon_id,
                    supervisor_gateway_version,
                    supervisor_transport,
                ) {
                    idle_since = None;
                    match child.as_mut().map(|c| c.try_wait()) {
                        Some(Ok(None)) => failures = 0,
                        Some(Ok(Some(_))) | Some(Err(_)) => {
                            child = None;
                            failures = failures.saturating_add(1);
                        }
                        None => {}
                    }
                    // The broker's domain set is fixed at spawn time
                    // (`QAXON_BROKER_DOMAINS`); a change in the live local
                    // domain set requires a restart. This is intentional, so
                    // it must not inflate the crash backoff.
                    if child.is_some() && domains != spawned_domains {
                        if let Some(c) = child.as_mut() {
                            let _ = c.kill();
                            let _ = c.wait();
                        }
                        child = None;
                        failures = 0;
                        eprintln!("qaxon_daemon: broker domain set changed; restarting");
                    }
                    // A broker spawned with no local domains is permanently
                    // inert (`hello_compatible` rejects every empty domain set),
                    // so wait until at least one local domain is live.
                    if child.is_none() && !domains.is_empty() {
                        match spawn_broker(supervisor_daemon_id, &domains, supervisor_transport) {
                            Ok(c) => {
                                eprintln!("qaxon_daemon: spawned qaxon_broker");
                                child = Some(c);
                                spawned_domains = domains.clone();
                            }
                            Err(e) => {
                                failures = failures.saturating_add(1);
                                eprintln!(
                                    "qaxon_daemon: broker spawn failed: {e} (failures={failures})"
                                );
                            }
                        }
                    }
                } else {
                    failures = 0;
                    let idle = idle_since.get_or_insert_with(Instant::now);
                    if idle.elapsed() >= Duration::from_secs(broker_idle_ttl) {
                        let had_child = child.is_some();
                        if let Some(c) = child.as_mut() {
                            let _ = c.kill();
                            let _ = c.wait();
                            eprintln!("qaxon_daemon: reaped idle qaxon_broker");
                        }
                        child = None;
                        if had_child {
                            hosts_supervisor.remove(supervisor_daemon_id);
                        }
                        idle_since = None;
                    }
                }
                let delay_ms = if failures == 0 {
                    BROKER_RESTART_BACKOFF_MS
                } else {
                    (BROKER_RESTART_BACKOFF_MS << failures.min(6)).min(30_000)
                };
                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
            }
            if let Some(c) = child.as_mut() {
                let _ = c.kill();
                let _ = c.wait();
            }
        })
    };

    let addr = format!("127.0.0.1:{}", cfg.port);

    eprintln!(
        "qaxon_daemon: listening on {} (PID {})",
        addr,
        process::id()
    );

    listener.set_nonblocking(true).ok();
    while running.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
                handle_client(&session, stream);
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

    // The supervisor kills and waits the broker when `running` is false;
    // joining guarantees that path runs before the process exits.
    let _ = broker_supervisor.join();

    if let Ok(hosts) = qaxon_core::broker::registry::ShmBrokerHosts::open_or_create(
        &qaxon_core::broker::registry::broker_hosts_shm_name(),
        256,
    ) {
        hosts.remove(daemon_id);
    }

    // The PidFileLock guard drops here, removing the PID file only if it
    // still records our PID (never a newer daemon's).
    if security_mode == SecurityMode::Qkd {
        if let Some(manager) = qkd_manager.as_ref() {
            manager.clear_sessions();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broker_domain_seed_is_sorted_and_unique() {
        assert_eq!(with_domain_seed(vec![], 0), vec![0]);
        assert_eq!(with_domain_seed(vec![77], 77), vec![77]);
        assert_eq!(with_domain_seed(vec![77], 0), vec![0, 77]);
        assert_eq!(with_domain_seed(vec![5, 77], 0), vec![0, 5, 77]);
    }

    #[test]
    fn peer_hello_only_syncs_new_topology_generations() {
        let daemon_id = 42;
        let addr_a: SocketAddr = "192.168.1.10:7402".parse().unwrap();
        let addr_b: SocketAddr = "10.0.0.10:7402".parse().unwrap();
        let started = Instant::now();
        let mut peers = KnownPeers::new();

        assert!(record_peer_hello(
            &mut peers,
            daemon_id,
            addr_a,
            1,
            &[],
            started
        ));
        assert!(!record_peer_hello(
            &mut peers,
            daemon_id,
            addr_b,
            1,
            &[],
            started + Duration::from_millis(10)
        ));
        assert!(!record_peer_hello(
            &mut peers,
            daemon_id,
            addr_a,
            0,
            &[],
            started + Duration::from_millis(20)
        ));
        assert_eq!(peers[&daemon_id].1, 1);
        assert!(record_peer_hello(
            &mut peers,
            daemon_id,
            addr_a,
            1,
            &[90],
            started + Duration::from_millis(25)
        ));
        assert!(!record_peer_hello(
            &mut peers,
            daemon_id,
            addr_b,
            1,
            &[90],
            started + Duration::from_millis(27)
        ));
        assert!(record_peer_hello(
            &mut peers,
            daemon_id,
            addr_b,
            2,
            &[90],
            started + Duration::from_millis(30)
        ));
        assert_eq!(peers[&daemon_id].1, 2);
    }

    #[test]
    fn daemon_identity_is_unique_across_isolated_instances() {
        let role_one = daemon_node_id();
        let role_two = daemon_node_id();
        assert_ne!(role_one, role_two);
        assert_ne!(role_one, 0);
        assert_ne!(role_two, 0);
    }

    #[test]
    fn half_registered_slots_are_reclaimed_after_claimant_death() {
        let name = format!("/qaxon_reclaim_test_{}", std::process::id());
        let _ = ShmDiscovery::destroy(&name);
        let shm = ShmDiscovery::create(&name, 8, 8).unwrap();
        let topo = AtomicBool::new(false);
        let mut stuck = std::collections::HashMap::new();

        // Claimed slot whose owner died before publishing its metadata.
        {
            let entry = &mut shm.node_table_mut()[0];
            entry.state.store(4, Ordering::Release); // Claiming
            entry.node_id = 0x1001;
            entry.pid = 99999999;
            entry.proc_starttime = 0;
        }
        // Pending slot with no heartbeat and a dead owner.
        {
            let entry = &mut shm.node_table_mut()[1];
            entry.state.store(1, Ordering::Release); // Pending
            entry.node_id = 0x1002;
            entry.pid = 99999998;
            entry.proc_starttime = 0;
            entry.last_seen_secs = 0;
        }
        // A live claimant must never be reclaimed.
        {
            let entry = &mut shm.node_table_mut()[2];
            entry.state.store(4, Ordering::Release);
            entry.pid = std::process::id();
            entry.proc_starttime =
                qaxon_core::daemon::discovery_shm::read_proc_starttime(entry.pid).unwrap_or(0);
        }

        process_departed_nodes_with_claim_reclaim(&shm, &topo, &mut stuck);
        assert_eq!(shm.node_table()[0].state.load(Ordering::Acquire), 0);
        assert_eq!(shm.node_table()[1].state.load(Ordering::Acquire), 0);
        assert_eq!(
            shm.node_table()[2].state.load(Ordering::Acquire),
            4,
            "a live claimant must keep its slot"
        );

        // A pid-less claim (crash between the claim CAS and the pid store) is
        // only reclaimed after the daemon-side grace period.
        {
            let entry = &mut shm.node_table_mut()[2];
            entry.pid = 0;
        }
        process_departed_nodes_with_claim_reclaim(&shm, &topo, &mut stuck);
        assert_eq!(
            shm.node_table()[2].state.load(Ordering::Acquire),
            4,
            "slot must not be reclaimed before the grace period"
        );
        std::thread::sleep(Duration::from_millis(2100));
        process_departed_nodes_with_claim_reclaim(&shm, &topo, &mut stuck);
        assert_eq!(
            shm.node_table()[2].state.load(Ordering::Acquire),
            0,
            "pid-less claim must be reclaimed after the grace period"
        );

        drop(shm);
        ShmDiscovery::destroy(&name).unwrap();
    }
}
