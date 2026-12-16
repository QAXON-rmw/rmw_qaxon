//! Cross-process QKD message-path soak.
//!
//! The parent process runs a QKD sender and spawns several receiver
//! processes, all sharing the QKD key store. This exercises the cross-process
//! message-key claim protocol under sustained traffic and peer churn (a
//! receiver killed mid-request), which is where a permanently stranded
//! `PENDING` claim would wedge a remote topic.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use qaxon_core::qkd::{QkdKeyMaterial, QkdKeyStore};
use qaxon_core::quic_transport::{install_quic_crypto, QuicTransport};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::process::{Child, Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Mutex, MutexGuard,
};
use std::time::{Duration, Instant};

static ENVIRONMENT_LOCK: Mutex<()> = Mutex::new(());

struct QkdEnvironment {
    _guard: MutexGuard<'static, ()>,
    kme_stop: Arc<AtomicBool>,
    kme_server: Option<std::thread::JoinHandle<()>>,
}

impl QkdEnvironment {
    fn new() -> (Self, QkdKeyStore) {
        let guard = ENVIRONMENT_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        std::env::set_var("QAXON_SECURITY_MODE", "qkd");
        std::env::set_var("QAXON_QUIC_CIPHER", "chacha20");
        std::env::set_var("QAXON_QKD_KEY_MODE", "messages10");
        std::env::set_var("QAXON_QKD_MAX_IN_FLIGHT", "4");
        let (kme_url, kme_stop, kme_server) = spawn_mock_kme();
        std::env::set_var("QAXON_QKD_KME_BASE_URL", kme_url);
        std::env::set_var("QAXON_QKD_LOCAL_SAE_ID", "sae-local");
        std::env::set_var("QAXON_QKD_ALLOW_INSECURE_HTTP", "1");
        let _ = QkdKeyStore::destroy();
        let store = QkdKeyStore::create("sae-local").unwrap();
        (
            Self {
                _guard: guard,
                kme_stop,
                kme_server: Some(kme_server),
            },
            store,
        )
    }
}

impl Drop for QkdEnvironment {
    fn drop(&mut self) {
        self.kme_stop.store(true, Ordering::Release);
        if let Some(server) = self.kme_server.take() {
            let _ = server.join();
        }
        let _ = QkdKeyStore::destroy();
        std::env::remove_var("QAXON_SECURITY_MODE");
        std::env::remove_var("QAXON_QUIC_CIPHER");
        std::env::remove_var("QAXON_QKD_KEY_MODE");
        std::env::remove_var("QAXON_QKD_MAX_IN_FLIGHT");
        std::env::remove_var("QAXON_QKD_KME_BASE_URL");
        std::env::remove_var("QAXON_QKD_LOCAL_SAE_ID");
        std::env::remove_var("QAXON_QKD_ALLOW_INSECURE_HTTP");
    }
}

fn spawn_mock_kme() -> (String, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let issued = Arc::new(Mutex::new(HashMap::<String, [u8; 32]>::new()));
    let next_id = Arc::new(AtomicUsize::new(1));
    let stop = Arc::new(AtomicBool::new(false));
    let handle = std::thread::spawn({
        let issued = issued.clone();
        let next_id = next_id.clone();
        let stop = stop.clone();
        move || {
            while !stop.load(Ordering::Acquire) {
                let (mut stream, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(_) => {
                        break;
                    }
                };
                let mut request = [0u8; 4096];
                let Ok(count) = stream.read(&mut request) else {
                    continue;
                };
                let text = String::from_utf8_lossy(&request[..count]);
                let path = text
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or_default();
                let (key_id, key) = if path.contains("/enc_keys") {
                    let id = format!("message-key-{}", next_id.fetch_add(1, Ordering::Relaxed));
                    let mut key = [0u8; 32];
                    key.fill((id.len() as u8).wrapping_add(0x40));
                    issued.lock().unwrap().insert(id.clone(), key);
                    (id, key)
                } else {
                    let id = path
                        .split("key_ID=")
                        .nth(1)
                        .and_then(|value| value.split('&').next())
                        .unwrap_or_default()
                        .to_string();
                    let key = issued.lock().unwrap().get(&id).copied().unwrap_or([0; 32]);
                    (id, key)
                };
                let body = format!(
                    "{{\"keys\":[{{\"key_ID\":\"{key_id}\",\"key\":\"{}\"}}]}}",
                    BASE64.encode(key)
                );
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.flush();
            }
        }
    });
    (format!("http://{addr}/api/v1/keys"), stop, handle)
}

const CHILD_ENV: &str = "QAXON_QKD_SOAK_CHILD";

fn child_main() {
    install_quic_crypto();
    if QkdKeyStore::open().is_err() {
        let _ = QkdKeyStore::create("sae-local");
    }
    let receiver = QuicTransport::new(0).unwrap();
    let mut messages = receiver.register_recv_topic(0x514b44);
    let port = receiver.local_addr().unwrap().port();
    let ready_file =
        std::env::temp_dir().join(format!("qaxon_qkd_soak_child_{}.port", std::process::id()));
    std::fs::write(&ready_file, port.to_string()).unwrap();
    receiver.start();
    let mut received = 0usize;
    let deadline = Instant::now() + Duration::from_secs(120);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let mut closed_immediately = false;
    while Instant::now() < deadline {
        let data = match runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(15), messages.recv()).await
        }) {
            Ok(Some(data)) => data,
            Ok(None) => {
                closed_immediately = true;
                break;
            }
            Err(_) => {
                break;
            }
        };
        let decoded = qaxon_core::compress::decompress(&data).expect("decode failed");
        let publication_id = u64::from_be_bytes(decoded[0..8].try_into().unwrap());
        if publication_id % 128 == 0 {
            eprintln!("child received {publication_id}");
        }
        received += 1;
    }
    eprintln!("child done received={received} closed_immediately={closed_immediately}");
}

fn parent_main(children: usize, kill_after: Option<(u64, usize)>) {
    install_quic_crypto();
    let (_environment, store) = QkdEnvironment::new();
    let material = QkdKeyMaterial {
        key_id: "session-bootstrap".into(),
        key: [0x5a; 32],
    };
    store.put(41, "sae-peer", &material, true).unwrap();
    for daemon_id in 100..100 + (children as u64) {
        let peer_material = QkdKeyMaterial {
            key_id: format!("session-{daemon_id}"),
            key: [0x5a + (daemon_id as u8); 32],
        };
        store
            .put(daemon_id, "sae-peer", &peer_material, true)
            .unwrap();
    }

    let current_exe = std::env::current_exe().unwrap();
    let mut children: Vec<Child> = (0..children)
        .map(|_| {
            Command::new(&current_exe)
                .env(CHILD_ENV, "1")
                .env("RUST_TEST_THREADS", "1")
                .arg("--nocapture")
                .arg("--exact")
                .arg("qkd_cross_process_soak_with_receiver_kill")
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();

    let mut addrs = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    for child in children.iter_mut() {
        let pid = child.id();
        let ready_file = std::env::temp_dir().join(format!("qaxon_qkd_soak_child_{pid}.port"));
        while Instant::now() < deadline {
            if let Ok(contents) = std::fs::read_to_string(&ready_file) {
                if let Ok(port) = contents.trim().parse::<u16>() {
                    addrs.push(SocketAddr::new(
                        std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
                        port,
                    ));
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    assert_eq!(addrs.len(), children.len(), "not all children became ready");

    let sender = QuicTransport::new(0).unwrap();
    sender.start();
    for (i, _addr) in addrs.iter().enumerate() {
        sender.set_peer_daemon(100 + (i as u64), 100 + (i as u64));
    }
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        for (i, addr) in addrs.iter().enumerate() {
            sender.connect(100 + (i as u64), *addr).await.unwrap();
        }
    });

    let kill_index = kill_after.map(|(_, index)| index);
    let kill_deadline = kill_after.map(|(message, _)| message);
    let mut killed = false;

    let mut payload: Vec<u8> = (0..256).map(|i| (i % 251) as u8).collect();
    payload.splice(0..0, (0u8).to_be_bytes().iter().copied());
    let topic_hash = 0x514b44u64;

    let total = 40_000u64;
    for publication_id in 0..total {
        let mut data = publication_id.to_be_bytes().to_vec();
        data.extend_from_slice(&[0x42; 248]);
        for (i, addr) in addrs.iter().enumerate() {
            sender.send_message_reuse(
                100 + (i as u64),
                topic_hash,
                data.clone(),
                publication_id,
                usize::MAX,
            );
            let _ = addr;
        }
        if !killed {
            if let Some(target) = kill_deadline {
                if publication_id == target {
                    if let Some(index) = kill_index {
                        let mut child = children.remove(index);
                        let _ = child.kill();
                        let _ = child.wait();
                        killed = true;
                        eprintln!("parent killed child {index} after message {target}");
                    }
                }
            }
        }
        if publication_id % 512 == 511 {
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    for mut child in children {
        let _ = child.wait();
    }
    for file in std::fs::read_dir(std::env::temp_dir()).unwrap() {
        let path = file.unwrap().path();
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("qaxon_qkd_soak_child_"))
        {
            let _ = std::fs::remove_file(path);
        }
    }
    let _ = payload;
}

#[test]
fn qkd_cross_process_soak_with_receiver_kill() {
    if std::env::var_os(CHILD_ENV).is_some() {
        child_main();
        return;
    }
    parent_main(2, Some((12_000, 0)));
}
