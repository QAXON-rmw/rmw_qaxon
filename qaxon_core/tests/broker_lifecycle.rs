use qaxon_core::broker::registry::{broker_hosts_shm_name, HostRecord, ShmBrokerHosts};
use qaxon_core::broker::BrokerTransport;
use qaxon_core::daemon::discovery_shm::{shm_name, ShmDiscovery};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn wait_until(mut check: impl FnMut() -> bool, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if check() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    check()
}

fn marker_pid(marker: &Path) -> Option<u32> {
    std::fs::read_to_string(marker).ok()?.trim().parse().ok()
}

fn alive(pid: u32) -> bool {
    // A child process stays as a zombie (`/proc/<pid>` still present) until the
    // test reaps it with `wait()`, so treat state Z as no longer alive. The
    // `comm` field can contain spaces and parentheses, so take the state from
    // the fields after the last `)`.
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let Some(rest) = stat.rsplit_once(')').map(|(_, rest)| rest) else {
        return false;
    };
    !matches!(rest.split_whitespace().next(), Some("Z"))
}

/// Seed a live local node so `active_domains` is non-empty. The supervisor now
/// gates broker spawns on at least one local domain, so a compatible peer alone
/// is no longer sufficient.
fn seed_local_domain(shm: &ShmDiscovery, domain_id: u32) {
    let slot = shm.claim_free_slot().expect("free node slot");
    let entry = &mut shm.node_table_mut()[slot];
    entry.node_id = 0x5EED;
    entry.domain_id = domain_id;
    entry.daemon_origin = 0;
    entry.pid = 0;
    entry.state.store(2, std::sync::atomic::Ordering::Release);
}

fn wait_with_peer(hosts: &ShmBrokerHosts, marker: &Path, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        // Re-upsert every iteration so the daemon's one-shot startup reap can
        // never delete the seeded peer out from under the spawn check.
        hosts.upsert(HostRecord {
            daemon_id: 987654321,
            gateway_version: qaxon_core::broker::GATEWAY_VERSION,
            transport: BrokerTransport::Quic,
            broker_port: 0,
            bulk_port: 0,
            addrs: vec![[127, 0, 0, 1]],
            state: 2,
        });
        if marker_pid(marker).is_some() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

struct LifecycleGuard {
    daemon: std::process::Child,
    marker: std::path::PathBuf,
    dir: std::path::PathBuf,
}

impl Drop for LifecycleGuard {
    fn drop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
        if let Some(pid) = marker_pid(&self.marker) {
            unsafe { libc::kill(pid as i32, libc::SIGKILL) };
        }
        let _ = ShmBrokerHosts::destroy(&broker_hosts_shm_name());
        let _ = ShmDiscovery::destroy(&shm_name());
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Points the daemon/broker this test spawns at test-private SHM objects and a
/// private HELLO multicast port so daemons left behind by another test binary
/// cannot leak into the lifecycle assertions. Clears the overrides on drop.
struct IsolationEnvGuard;

impl IsolationEnvGuard {
    fn new(discovery: &str, hosts: &str, multicast_port: u16) -> Self {
        std::env::set_var("QAXON_DAEMON_SHM", discovery);
        std::env::set_var("QAXON_BROKER_HOSTS_SHM", hosts);
        std::env::set_var("QAXON_DAEMON_MULTICAST_PORT", multicast_port.to_string());
        Self
    }
}

impl Drop for IsolationEnvGuard {
    fn drop(&mut self) {
        std::env::remove_var("QAXON_DAEMON_SHM");
        std::env::remove_var("QAXON_BROKER_HOSTS_SHM");
        std::env::remove_var("QAXON_DAEMON_MULTICAST_PORT");
    }
}

#[test]
fn daemon_spawns_respawns_and_reaps_the_broker() {
    if !Path::new("/dev/shm").is_dir() {
        return;
    }
    let discovery_name = format!("/qaxon_daemon_it_{}", std::process::id());
    let hosts_name = format!("/qaxon_broker_hosts_it_{}", std::process::id());
    // Keep this off the default 7403 so a stray daemon's HELLOs are invisible.
    let multicast_port = 7404 + (std::process::id() % 1000) as u16;
    // Declared before `LifecycleGuard` so the guard's Drop (which resolves the
    // names through the env) runs before these overrides are cleared.
    let _env = IsolationEnvGuard::new(&discovery_name, &hosts_name, multicast_port);

    let dir = std::env::temp_dir().join(format!("qaxon_lifecycle_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let marker = dir.join("marker");
    let stub = dir.join("stub_broker.sh");
    std::fs::write(
        &stub,
        "#!/bin/sh\nprintf '%s' \"$$\" > \"$MARKER\"\nexec sleep 3600\n",
    )
    .unwrap();
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    let _ = std::fs::remove_file(&marker);

    let pid_file = dir.join("daemon.pid");
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    let _ = ShmBrokerHosts::destroy(&broker_hosts_shm_name());

    let daemon = Command::new(env!("CARGO_BIN_EXE_qaxon_daemon"))
        .arg("--foreground")
        .arg("--port")
        .arg(port.to_string())
        .arg("--pid-file")
        .arg(&pid_file)
        .env("QAXON_BROKER_PATH", &stub)
        .env("QAXON_BROKER_IDLE_TTL_SECS", "2")
        .env("QAXON_BROKER_PORT", "0")
        .env("QAXON_GATEWAY", "1")
        .env("MARKER", &marker)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn daemon");

    let guard = LifecycleGuard {
        daemon,
        marker: marker.clone(),
        dir: dir.clone(),
    };
    let daemon_pid = guard.daemon.id();

    // Let the supervisor come up.
    std::thread::sleep(Duration::from_millis(1500));
    assert!(alive(daemon_pid), "daemon should be running");
    assert!(
        marker_pid(&marker).is_none(),
        "no broker before a peer is present"
    );

    // Register a local node so the daemon has a live domain to serve.
    let discovery = {
        let start = Instant::now();
        loop {
            if let Ok(shm) = ShmDiscovery::open(&shm_name()) {
                break shm;
            }
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "daemon discovery shm did not appear"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    seed_local_domain(&discovery, 42);

    // Seed a compatible peer daemon with broker_port 0 (as a real HELLO would).
    let hosts = ShmBrokerHosts::open_or_create(&broker_hosts_shm_name(), 256).unwrap();

    assert!(
        wait_with_peer(&hosts, &marker, Duration::from_secs(10)),
        "broker should spawn when a compatible peer is present"
    );
    let first = marker_pid(&marker).unwrap();
    assert!(alive(first));

    // Kill the broker; the supervisor must respawn it.
    unsafe { libc::kill(first as i32, libc::SIGKILL) };
    assert!(
        wait_until(
            || marker_pid(&marker).map(|p| p != first).unwrap_or(false),
            Duration::from_secs(10)
        ),
        "broker should respawn after being killed"
    );
    let second = marker_pid(&marker).unwrap();
    assert!(alive(second));

    // Remove the peer; the broker must be reaped after the idle TTL.
    hosts.remove(987654321);
    assert!(
        wait_until(|| !alive(second), Duration::from_secs(15)),
        "broker should be reaped when no compatible peer remains"
    );

    // Re-seed the peer and confirm a fresh broker starts, then that daemon
    // shutdown exits cleanly and takes the broker with it.
    assert!(
        alive(daemon_pid),
        "daemon must still be alive before shutdown"
    );
    hosts.upsert(HostRecord {
        daemon_id: 987654321,
        gateway_version: qaxon_core::broker::GATEWAY_VERSION,
        transport: BrokerTransport::Quic,
        broker_port: 0,
        bulk_port: 0,
        addrs: vec![[127, 0, 0, 1]],
        state: 2,
    });
    assert!(
        wait_until(
            || marker_pid(&marker).map(|p| p != second).unwrap_or(false),
            Duration::from_secs(10)
        ),
        "broker should start again for the re-seeded peer"
    );
    let third = marker_pid(&marker).unwrap();
    assert!(alive(third));

    unsafe { libc::kill(daemon_pid as i32, libc::SIGTERM) };
    assert!(
        wait_until(|| !alive(daemon_pid), Duration::from_secs(10)),
        "daemon should exit on SIGTERM"
    );
    assert!(
        wait_until(|| !alive(third), Duration::from_secs(10)),
        "broker must not survive daemon shutdown"
    );
}
