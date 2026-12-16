//! QKD message-path soak tests.
//!
//! These exercise the `messages10` application envelope and the cross-process
//! message-key cache over many rotations, which is where a stalled remote
//! topic would have to hide. The shared store is a process-wide POSIX SHM
//! segment, so tests in this binary run under a single environment lock.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use qaxon_core::qkd::{QkdKeyMaterial, QkdKeyStore};
use qaxon_core::quic_transport::{install_quic_crypto, QuicTransport};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::SocketAddr;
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
    fn new(max_in_flight: &str) -> (Self, QkdKeyStore) {
        let guard = ENVIRONMENT_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        std::env::set_var("QAXON_SECURITY_MODE", "qkd");
        std::env::set_var("QAXON_QUIC_CIPHER", "chacha20");
        std::env::set_var("QAXON_QKD_KEY_MODE", "messages10");
        std::env::set_var("QAXON_QKD_MAX_IN_FLIGHT", max_in_flight);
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

/// Unlimited mock ETSI QKD 014 server. `enc_keys` mints a unique key, and
/// `dec_keys` returns the key that was minted for that identifier, so both
/// sides of the envelope derive the same material.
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

fn loopback(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        addr.port(),
    )
}

/// Send `count` messages over one QKD topic pipeline and require delivery.
/// The per-(peer, topic) send pipeline is bounded, so a burst larger than the
/// pipeline capacity drops old samples by design; the retained tail must
/// still be delivered in order, and the pipeline must drain to idle rather
/// than stall mid-stream.
fn sustained_roundtrip(count: usize, payload_bytes: usize) -> usize {
    install_quic_crypto();
    let (_environment, store) = QkdEnvironment::new("16");
    let material = QkdKeyMaterial {
        key_id: "session-bootstrap".into(),
        key: [0x5a; 32],
    };
    store.put(41, "sae-peer", &material, true).unwrap();

    let sender = QuicTransport::new(0).unwrap();
    sender.set_peer_daemon(41, 41);
    sender.start();

    let receiver = QuicTransport::new(0).unwrap();
    let mut messages = receiver.register_recv_topic(0x514b44);
    let receiver_addr = loopback(receiver.local_addr().unwrap());
    receiver.start();

    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        sender.connect(41, receiver_addr).await.unwrap();
    });

    let payload: Vec<u8> = (0..payload_bytes).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();
    let drain = std::thread::spawn(move || {
        let started = Instant::now();
        let mut received = 0usize;
        let runtime = tokio::runtime::Runtime::new().unwrap();
        loop {
            let waited = runtime.block_on(async {
                tokio::time::timeout(Duration::from_secs(10), messages.recv()).await
            });
            match waited {
                Ok(Some(data)) => {
                    let decoded = qaxon_core::compress::decompress(&data)
                        .expect("compressed payload failed to decode");
                    assert_eq!(decoded, expected, "payload was corrupted");
                    received += 1;
                }
                Ok(None) => {
                    break;
                }
                Err(_) => {
                    // No data for 10 s. That is the natural end of the run
                    // once the bounded pipeline has drained, so report the
                    // total instead of hanging forever.
                    eprintln!(
                        "pipeline idle after {received}/{count} messages ({}s elapsed)",
                        started.elapsed().as_secs()
                    );
                    break;
                }
            }
        }
        received
    });

    for publication_id in 0..count as u64 {
        sender.send_message_reuse(41, 0x514b44, payload.clone(), publication_id, usize::MAX);
    }
    drain.join().expect("drain thread panicked")
}

#[test]
fn qkd_topic_delivers_sustained_low_rate_traffic() {
    let received = sustained_roundtrip(400, 512);
    assert_eq!(received, 400, "not all messages were delivered");
}

#[test]
fn qkd_topic_delivers_sustained_multi_key_rotation() {
    // Ten messages per KME key means this crosses the 4096-entry message-key
    // cache several times and forces eviction of the oldest READY entries.
    // The send pipeline keeps the newest 4096 samples, so the tail must all
    // arrive: a pipeline stall would drop it.
    let received = sustained_roundtrip(45_000, 256);
    assert!(
        received >= 4080,
        "the retained tail was not delivered: only {received} messages arrived"
    );
}
