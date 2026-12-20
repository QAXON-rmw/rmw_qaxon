use std::ffi::OsString;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::ops::{Deref, DerefMut};
use std::process::{Child, Command};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use qaxon_core::daemon::discovery_shm::{is_process_alive, ShmDiscovery, MAX_TOPICS_PER_NODE};
use qaxon_core::session::Session;
use qaxon_core::types::{fxhash, QosProfile};

const DAEMON_BASE_PORT: u16 = 17402;
/// Private discovery segment so the test never touches a live host daemon.
const TEST_SHM_NAME: &str = "/qaxon_daemon_integration";
const RETRY_ATTEMPTS: u32 = 50;
const RETRY_INTERVAL_MS: u64 = 100;
static DAEMON_TEST_LOCK: Mutex<()> = Mutex::new(());

struct EnvGuard {
    key: &'static str,
    previous: Option<OsString>,
}

impl EnvGuard {
    fn set(key: &'static str, value: impl AsRef<std::ffi::OsStr>) -> Self {
        let previous = std::env::var_os(key);
        std::env::set_var(key, value);
        Self { key, previous }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        match self.previous.take() {
            Some(value) => std::env::set_var(self.key, value),
            None => std::env::remove_var(self.key),
        }
    }
}

struct DaemonGuard {
    child: Option<Child>,
    pid_file: String,
    _test_lock: MutexGuard<'static, ()>,
}

impl DaemonGuard {
    fn start() -> Self {
        let test_lock = DAEMON_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let pid_file = format!("/tmp/qaxon_daemon_test_{}.pid", std::process::id());
        // Keep this suite off the default host segment so a live ros2 daemon
        // or functional-test daemon cannot be unlinked or confused with it.
        std::env::set_var("QAXON_DAEMON_SHM", TEST_SHM_NAME);
        let _ = std::fs::remove_file(&pid_file);
        let _ = ShmDiscovery::destroy(TEST_SHM_NAME);

        let daemon_path = env!("CARGO_BIN_EXE_qaxon_daemon");
        let mut child = Command::new(daemon_path)
            .arg("--foreground")
            .arg("--port")
            .arg(daemon_port().to_string())
            .arg("--pid-file")
            .arg(&pid_file)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("failed to start daemon");

        for _ in 0..RETRY_ATTEMPTS {
            if let Ok(Some(status)) = child.try_wait() {
                panic!("daemon exited before ready: {status}");
            }
            let shm_ready = ShmDiscovery::open(TEST_SHM_NAME).is_ok();
            let tcp_ready = TcpStream::connect(format!("127.0.0.1:{}", daemon_port())).is_ok();
            if shm_ready && tcp_ready {
                return DaemonGuard {
                    child: Some(child),
                    pid_file,
                    _test_lock: test_lock,
                };
            }
            std::thread::sleep(Duration::from_millis(RETRY_INTERVAL_MS));
        }

        let _ = child.kill();
        let _ = child.wait();
        panic!(
            "daemon not ready after {} ms",
            RETRY_ATTEMPTS as u64 * RETRY_INTERVAL_MS
        );
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let child_pid = self.child.as_ref().map(Child::id);
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        // A daemon-restart test leaves the replacement daemon recorded in the
        // same PID file. Kill it too so one test cannot leak a daemon into the
        // next one.
        if let Some(pid) = std::fs::read_to_string(&self.pid_file)
            .ok()
            .and_then(|text| text.trim().parse::<u32>().ok())
        {
            // The restart test deliberately writes this test process's PID
            // into the file to simulate recycling. Never signal an unrelated
            // process just because it owns the stale file.
            if Some(pid) != child_pid
                && pid != std::process::id()
                && qaxon_core::daemon::discovery_shm::process_is_qaxon_daemon(pid)
            {
                unsafe {
                    libc::kill(pid as i32, libc::SIGKILL);
                }
                let start = Instant::now();
                while std::path::Path::new(&format!("/proc/{pid}")).exists()
                    && start.elapsed() < Duration::from_secs(1)
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
        let _ = std::fs::remove_file(&self.pid_file);
        let _ = ShmDiscovery::destroy(TEST_SHM_NAME);
    }
}

impl Deref for DaemonGuard {
    type Target = Child;
    fn deref(&self) -> &Child {
        self.child.as_ref().unwrap()
    }
}

impl DerefMut for DaemonGuard {
    fn deref_mut(&mut self) -> &mut Child {
        self.child.as_mut().unwrap()
    }
}

fn daemon_port() -> u16 {
    DAEMON_BASE_PORT
}

fn send_xmlrpc(port: u16, body: &[u8]) -> String {
    for _ in 0..RETRY_ATTEMPTS {
        let result = (|| -> Result<String, Box<dyn std::error::Error>> {
            let mut stream = TcpStream::connect(format!("127.0.0.1:{}", port))?;
            stream.set_read_timeout(Some(Duration::from_secs(2)))?;
            let http_req = format!(
                "POST /RPC2 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n\r\n",
                port, body.len()
            );
            let mut req = http_req.into_bytes();
            req.extend_from_slice(body);
            stream.write_all(&req)?;
            let mut resp = Vec::new();
            stream.read_to_end(&mut resp)?;
            let body = match resp.windows(4).position(|w| w == b"\r\n\r\n") {
                Some(pos) => resp[pos + 4..].to_vec(),
                None => resp,
            };
            Ok(String::from_utf8(body)?)
        })();
        if let Ok(xml) = result {
            return xml;
        }
        std::thread::sleep(Duration::from_millis(RETRY_INTERVAL_MS));
    }
    panic!(
        "daemon not ready after {} ms",
        RETRY_ATTEMPTS as u64 * RETRY_INTERVAL_MS
    );
}
fn assert_valid_response(xml: &str) {
    assert!(
        xml.starts_with("<?xml"),
        "expected XML declaration, got: {:.80}",
        xml
    );
    assert!(
        xml.contains("</methodResponse>"),
        "expected </methodResponse>, got: {:.80}",
        xml
    );
}

#[test]
fn test_daemon_responds_to_node_names() {
    let _daemon = DaemonGuard::start();
    let port = daemon_port();

    let request = br#"<?xml version="1.0"?>
<methodCall>
  <methodName>get_node_names</methodName>
</methodCall>"#;

    let s = send_xmlrpc(port, request);
    assert_valid_response(&s);
    assert!(
        s.contains("<name>name</name>"),
        "expected name field in node info"
    );
    assert!(
        s.contains("<name>namespace</name>"),
        "expected namespace field in node info"
    );
}

#[test]
fn test_daemon_responds_to_topic_names_and_types() {
    let _domain_id = 201u64;
    let _daemon = DaemonGuard::start();
    let port = daemon_port();

    let request = br#"<?xml version="1.0"?>
<methodCall>
  <methodName>get_topic_names_and_types</methodName>
  <params>
    <param><value><boolean>0</boolean></value></param>
  </params>
</methodCall>"#;

    let s = send_xmlrpc(port, request);
    assert_valid_response(&s);
}

#[test]
fn test_daemon_responds_to_service_names_and_types() {
    let _domain_id = 202u64;
    let _daemon = DaemonGuard::start();
    let port = daemon_port();

    let request = br#"<?xml version="1.0"?>
<methodCall>
  <methodName>get_service_names_and_types</methodName>
</methodCall>"#;

    let s = send_xmlrpc(port, request);
    assert_valid_response(&s);
}

#[test]
fn test_daemon_returns_fault_for_unknown_method() {
    let _domain_id = 203u64;
    let _daemon = DaemonGuard::start();
    let port = daemon_port();

    let request = br#"<?xml version="1.0"?>
<methodCall>
  <methodName>nonexistent_method</methodName>
</methodCall>"#;

    let s = send_xmlrpc(port, request);
    assert_valid_response(&s);
    assert!(
        s.contains("unknown method"),
        "expected fault response containing 'unknown method', got: {:.80}",
        s
    );
}

#[test]
fn test_daemon_responds_to_publishers_info() {
    let _domain_id = 204u64;
    let _daemon = DaemonGuard::start();
    let port = daemon_port();

    let request = br#"<?xml version="1.0"?>
<methodCall>
  <methodName>get_publishers_info_by_topic</methodName>
  <params>
    <param><value><string>/chatter</string></value></param>
  </params>
</methodCall>"#;

    let s = send_xmlrpc(port, request);
    assert_valid_response(&s);
}

#[test]
fn test_daemon_discovers_topics_from_two_nodes() {
    let domain_id = 205u64;
    let _daemon = DaemonGuard::start();
    let first = Session::with_quic(0x20501, 0, domain_id as u32).unwrap();
    let second = Session::with_quic(0x20502, 0, domain_id as u32).unwrap();
    first.set_node_name("camera_node", "/sensors");
    second.set_node_name("control_node", "/robot");

    let qos = QosProfile::default_sensor();
    first
        .create_publisher(
            "/camera/image_raw",
            "sensor_msgs/msg/Image",
            fxhash("/camera/image_raw"),
            &qos,
        )
        .unwrap();
    second
        .create_publisher(
            "/robot/status",
            "std_msgs/msg/String",
            fxhash("/robot/status"),
            &qos,
        )
        .unwrap();

    std::thread::sleep(Duration::from_millis(2500));
    let topics_request = br#"<?xml version="1.0"?>
<methodCall>
  <methodName>get_topic_names_and_types</methodName>
  <params><param><value><boolean>0</boolean></value></param></params>
</methodCall>"#;
    let topics = send_xmlrpc(daemon_port(), topics_request);
    assert_valid_response(&topics);

    let nodes_request = br#"<?xml version="1.0"?>
<methodCall><methodName>get_node_names</methodName></methodCall>"#;
    let nodes = send_xmlrpc(daemon_port(), nodes_request);
    assert_valid_response(&nodes);
    assert!(nodes.contains("<name>name</name>"), "{nodes}");
    assert!(nodes.contains("<name>namespace</name>"), "{nodes}");
}

#[test]
fn overflow_topics_are_visible_through_daemon_xml_rpc() {
    let _daemon = DaemonGuard::start();
    let session = Session::with_daemon(0x20601, 206).expect("session with daemon");
    session.set_node_name("robcraft", "/");
    let qos = QosProfile::default_sensor();
    let total = MAX_TOPICS_PER_NODE + 40;
    for i in 0..total {
        let topic = format!("/robot_wildboar_{i}/camera/image_raw");
        session.register_published_topic_with_daemon(
            fxhash(&topic),
            &topic,
            "sensor_msgs/msg/Image",
            &qos,
        );
    }
    std::thread::sleep(Duration::from_millis(300));

    let request = br#"<?xml version="1.0"?>
<methodCall>
  <methodName>get_topic_names_and_types</methodName>
  <params><param><value><boolean>0</boolean></value></param></params>
</methodCall>"#;
    let response = send_xmlrpc(daemon_port(), request);
    assert_valid_response(&response);
    for i in [
        0usize,
        MAX_TOPICS_PER_NODE - 1,
        MAX_TOPICS_PER_NODE,
        total - 1,
    ] {
        let topic = format!("/robot_wildboar_{i}/camera/image_raw");
        assert!(
            response.contains(&topic),
            "daemon graph response must include {topic}"
        );
    }
}

#[test]
fn test_daemon_creates_shm_segment() {
    let _domain_id = 210u64;
    let _daemon = DaemonGuard::start();
    std::thread::sleep(Duration::from_millis(1500));

    // Verify daemon created the SHM segment
    let shm = ShmDiscovery::open(TEST_SHM_NAME).expect("daemon should create SHM");
    assert_eq!(shm.header().magic, 0x41584441);
    assert!(shm.header().daemon_pid > 0);
    assert!(std::path::Path::new(&format!("/proc/{}", shm.header().daemon_pid)).exists());
}

#[test]
fn test_daemon_shm_node_registration() {
    let domain_id = 211u64;
    let _daemon = DaemonGuard::start();
    std::thread::sleep(Duration::from_millis(1500));

    // Start a node with QUIC transport — this registers with daemon via SHM
    let _node = qaxon_core::session::Session::with_quic(0x21101, 0, domain_id as u32)
        .expect("session with quic");

    std::thread::sleep(Duration::from_millis(500));

    // Verify the node appears in SHM
    let shm = ShmDiscovery::open(TEST_SHM_NAME).expect("open SHM");
    let slot = shm
        .find_slot_by_node_id(0x21101)
        .expect("node should be registered in SHM");
    let entry = &shm.node_table()[slot];
    assert_eq!(entry.node_id, 0x21101);
    assert_eq!(entry.domain_id, domain_id as u32);
    let state = entry.state.load(std::sync::atomic::Ordering::Acquire);
    assert_eq!(state, 2, "node should be Active");

    // Verify XML-RPC still works (daemon still handles graph queries)
    let port = daemon_port();
    let request = br#"<?xml version="1.0"?>
<methodCall><methodName>get_node_names</methodName></methodCall>"#;
    let resp = send_xmlrpc(port, request);
    assert!(resp.contains("</methodResponse>"));
}

#[test]
fn test_daemon_shm_multiple_nodes() {
    let domain_id = 212u64;
    let _daemon = DaemonGuard::start();
    std::thread::sleep(Duration::from_millis(1500));

    let _node1 =
        qaxon_core::session::Session::with_quic(0x21201, 0, domain_id as u32).expect("node1");
    let _node2 =
        qaxon_core::session::Session::with_quic(0x21202, 0, domain_id as u32).expect("node2");

    std::thread::sleep(Duration::from_millis(500));

    let shm = ShmDiscovery::open(TEST_SHM_NAME).expect("open SHM");
    let slot1 = shm.find_slot_by_node_id(0x21201).expect("node1 reg");
    let slot2 = shm.find_slot_by_node_id(0x21202).expect("node2 reg");
    assert_ne!(slot1, slot2, "nodes should be in different slots");
}

fn wait_for_restarted_daemon(old_pid: u32, old_start: u64, timeout: Duration) -> (u32, u64) {
    let start = Instant::now();
    loop {
        if let Ok(shm) = ShmDiscovery::open(TEST_SHM_NAME) {
            let pid = shm.header().daemon_pid;
            let proc_start = shm.header().daemon_proc_starttime;
            if (pid, proc_start) != (old_pid, old_start)
                && pid > 0
                && is_process_alive(pid, proc_start)
            {
                return (pid, proc_start);
            }
        }
        if start.elapsed() >= timeout {
            panic!("daemon was not restarted within {} ms", timeout.as_millis());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn test_daemon_restart_keeps_live_session_registered() {
    let mut daemon = DaemonGuard::start();
    let _daemon_path = EnvGuard::set("QAXON_DAEMON_PATH", env!("CARGO_BIN_EXE_qaxon_daemon"));
    let _pid_file = EnvGuard::set("QAXON_DAEMON_PID_FILE", &daemon.pid_file);
    let _port = EnvGuard::set("QAXON_DAEMON_PORT", daemon_port().to_string());
    let _gateway = EnvGuard::set("QAXON_GATEWAY", "1");

    let domain_id = 213u32;
    let node_id = 0x21301u64;
    let topic = "/daemon_restart_topic";
    let session = Session::with_daemon(node_id, domain_id).expect("session with daemon");
    session.set_node_name("restart_node", "/restart");

    let qos = QosProfile::default_sensor();
    session
        .create_publisher(topic, "std_msgs/msg/String", fxhash(topic), &qos)
        .expect("create publisher");

    let mut registered = false;
    for _ in 0..50 {
        let shm = ShmDiscovery::open(TEST_SHM_NAME).expect("open SHM");
        if let Some(slot) = shm.find_slot_by_node_id(node_id) {
            let entry = &shm.node_table()[slot];
            if entry.state.load(std::sync::atomic::Ordering::Acquire) == 2 && entry.pub_count > 0 {
                registered = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        registered,
        "session should be active with its topic registered"
    );

    let (old_pid, old_start, old_daemon_id) = {
        let shm = ShmDiscovery::open(TEST_SHM_NAME).expect("open SHM");
        (
            shm.header().daemon_pid,
            shm.header().daemon_proc_starttime,
            shm.header().daemon_id,
        )
    };

    // A crashed daemon leaves its PID file behind, and that PID can be
    // recycled by an unrelated process. Simulate the worst case: make the
    // file point at this very test process, which is alive but is not a
    // daemon. Overwrite it before the kill so the old daemon's shutdown does
    // not remove it. The replacement must drop the stale file and reuse the
    // existing discovery segment instead of unlinking it.
    std::fs::write(&daemon.pid_file, format!("{}\n", std::process::id()))
        .expect("write stale PID file");
    daemon.kill().expect("kill daemon");
    daemon.wait().expect("reap daemon");

    let (new_pid, _) = wait_for_restarted_daemon(old_pid, old_start, Duration::from_secs(15));
    assert_ne!(new_pid, old_pid, "the daemon must have been replaced");

    let shm = ShmDiscovery::open(TEST_SHM_NAME).expect("open reused SHM");
    assert_eq!(
        shm.header().daemon_id,
        old_daemon_id,
        "the replacement daemon must keep the host identity"
    );
    let slot = shm
        .find_slot_by_node_id(node_id)
        .expect("live session must survive the daemon restart");
    let entry = &shm.node_table()[slot];
    assert_eq!(
        entry.state.load(std::sync::atomic::Ordering::Acquire),
        2,
        "session must remain active"
    );
    assert_eq!(entry.pub_count, 1, "publisher registration must survive");
    let name_end = entry
        .node_name
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(entry.node_name.len());
    assert_eq!(&entry.node_name[..name_end], b"restart_node");

    let request = br#"<?xml version="1.0"?>
<methodCall><methodName>get_node_names</methodName></methodCall>"#;
    let response = send_xmlrpc(daemon_port(), request);
    assert_valid_response(&response);
    assert!(
        response.contains("restart_node"),
        "restarted daemon must answer for the surviving session: {response}"
    );
}

#[test]
fn dynamic_dds_endpoint_metadata_resyncs_daemon_matches() {
    let _daemon = DaemonGuard::start();
    let _dynamic = EnvGuard::set("QAXON_DDS_DYNAMIC_PARTITIONS", "1");
    let _partition = EnvGuard::set("QAXON_DDS_PARTITION", "A");
    let _advertise = EnvGuard::set("QAXON_ADVERTISE_ADDRS", "127.0.0.1");
    let domain_id = 214u32;
    let pub_session = Session::with_quic(0x21401, 0, domain_id).expect("publisher session");
    let sub_session = Session::with_quic(0x21402, 0, domain_id).expect("subscriber session");
    let topic = "/qaxon_dynamic_daemon_partition";
    let hash = fxhash(topic);
    let qos = QosProfile::default_sensor();
    let pub_gid = pub_session
        .create_publisher_with_gid(topic, "std_msgs/msg/String", hash, &qos)
        .unwrap();
    let (_handle, reader_token) = sub_session
        .create_subscription_with_reader(topic, "std_msgs/msg/String", hash, &qos)
        .unwrap();
    let sub_gid = sub_session
        .subscription_gid_for_reader(topic, reader_token)
        .unwrap();

    let wait_until = |description: &str, mut predicate: Box<dyn FnMut(&ShmDiscovery) -> bool>| {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut snapshot = String::new();
        while Instant::now() < deadline {
            let shm = ShmDiscovery::open(TEST_SHM_NAME).expect("open SHM");
            if predicate(&shm) {
                return;
            }
            snapshot = "slots: ".to_string();
            for e in shm.node_table() {
                snapshot.push_str(&format!(
                    "[id={:x} state={} domain={} pub={} sub={} match={} pub_parts={:?} sub_parts={:?}] ",
                    e.node_id,
                    e.state.load(std::sync::atomic::Ordering::Acquire),
                    e.domain_id,
                    e.pub_count,
                    e.sub_count,
                    e.match_count,
                    e.published_topics.first().map(|t| t.dds_partition_list()),
                    e.subscribed_topics.first().map(|t| t.dds_partition_list()),
                ));
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("timed out waiting for {description}: {snapshot}");
    };
    wait_until(
        "initial daemon partition match",
        Box::new(|shm| {
            let Some(pub_slot) = shm.find_slot_by_node_id(0x21401) else {
                return false;
            };
            let Some(sub_slot) = shm.find_slot_by_node_id(0x21402) else {
                return false;
            };
            let table = shm.node_table();
            let pub_entry = &table[pub_slot];
            let sub_entry = &table[sub_slot];
            pub_entry.state.load(std::sync::atomic::Ordering::Acquire) == 2
                && sub_entry.state.load(std::sync::atomic::Ordering::Acquire) == 2
                && pub_entry.pub_count > 0
                && sub_entry.sub_count > 0
                && pub_entry.published_topics[0].dds_partition_list() == vec!["A".to_string()]
                && sub_entry.subscribed_topics[0].dds_partition_list() == vec!["A".to_string()]
                && pub_entry.match_count > 0
                && sub_entry.match_count > 0
        }),
    );

    // Change only one endpoint's partition; the daemon must drop the stale
    // match without affecting other endpoints or the session default.
    pub_session
        .set_publisher_dds_partition_qos(hash, pub_gid, &["B".to_string()])
        .unwrap();
    wait_until(
        "partition mismatch to clear daemon matches",
        Box::new(|shm| {
            let Some(pub_slot) = shm.find_slot_by_node_id(0x21401) else {
                return false;
            };
            let Some(sub_slot) = shm.find_slot_by_node_id(0x21402) else {
                return false;
            };
            let table = shm.node_table();
            let pub_entry = &table[pub_slot];
            let sub_entry = &table[sub_slot];
            pub_entry.published_topics[0].dds_partition_list() == vec!["B".to_string()]
                && pub_entry.match_count == 0
                && sub_entry.match_count == 0
        }),
    );
    assert_eq!(
        pub_session.dds_partition_qos().unwrap(),
        vec!["A".to_string()],
        "endpoint metadata updates must not overwrite the session default"
    );

    // Updating the peer endpoint to the same partition re-establishes matches.
    sub_session
        .set_subscription_dds_partition_qos(hash, sub_gid, &["B".to_string()])
        .unwrap();
    wait_until(
        "partition match after updating peer endpoint",
        Box::new(|shm| {
            let Some(pub_slot) = shm.find_slot_by_node_id(0x21401) else {
                return false;
            };
            let Some(sub_slot) = shm.find_slot_by_node_id(0x21402) else {
                return false;
            };
            let table = shm.node_table();
            let pub_entry = &table[pub_slot];
            let sub_entry = &table[sub_slot];
            sub_entry.subscribed_topics[0].dds_partition_list() == vec!["B".to_string()]
                && pub_entry.match_count > 0
                && sub_entry.match_count > 0
        }),
    );

    let publishers = sub_session.get_publishers_info(topic);
    assert_eq!(publishers.len(), 1);
    assert_eq!(publishers[0].partitions, vec!["B".to_string()]);

    drop(sub_session);
    drop(pub_session);
    qaxon_core::local::remove_ring_storage(&format!("domain_0_topic_{hash}"));
}
