use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use qaxon_core::qkd::{QkdKeyMaterial, QkdKeyStore};
use qaxon_core::quic_transport::{configure_client_for_daemon, install_quic_crypto, QuicTransport};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex, MutexGuard,
};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

fn loopback(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port())
}

/// The store is a single process-wide POSIX SHM segment and the environment
/// variables below are process-wide as well, so tests in this binary must not
/// overlap: `destroy()` followed by `create()` is not atomic across threads
/// and parallel tests otherwise race into `EEXIST`.
static ENVIRONMENT_LOCK: Mutex<()> = Mutex::new(());

struct QkdEnvironment {
    _guard: MutexGuard<'static, ()>,
    kme_server: Option<JoinHandle<()>>,
}

impl QkdEnvironment {
    fn new() -> (Self, QkdKeyStore) {
        Self::with_mock_kme(4, false)
    }

    fn with_mock_kme(expected_requests: usize, fail_first_enc: bool) -> (Self, QkdKeyStore) {
        let guard = ENVIRONMENT_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        std::env::set_var("QAXON_SECURITY_MODE", "qkd");
        std::env::set_var("QAXON_QUIC_CIPHER", "chacha20");
        let (kme_url, kme_server) = spawn_mock_kme(expected_requests, fail_first_enc);
        std::env::set_var("QAXON_QKD_KME_BASE_URL", kme_url);
        std::env::set_var("QAXON_QKD_LOCAL_SAE_ID", "sae-local");
        std::env::set_var("QAXON_QKD_ALLOW_INSECURE_HTTP", "1");
        let _ = QkdKeyStore::destroy();
        let store = QkdKeyStore::create("sae-local").unwrap();
        (
            Self {
                _guard: guard,
                kme_server: Some(kme_server),
            },
            store,
        )
    }
}

impl Drop for QkdEnvironment {
    fn drop(&mut self) {
        if let Some(server) = self.kme_server.take() {
            let _ = server.join();
        }
        let _ = QkdKeyStore::destroy();
        std::env::remove_var("QAXON_SECURITY_MODE");
        std::env::remove_var("QAXON_QUIC_CIPHER");
        std::env::remove_var("QAXON_QKD_KME_BASE_URL");
        std::env::remove_var("QAXON_QKD_LOCAL_SAE_ID");
        std::env::remove_var("QAXON_QKD_ALLOW_INSECURE_HTTP");
    }
}

/// A tiny ETSI QKD 014-shaped server used to exercise one fresh key request
/// for each outgoing message and its matching `dec_keys` request. When
/// `fail_first_enc` is set, the first `enc_keys` request is answered with a
/// transient 500 so callers can verify retry behavior.
fn spawn_mock_kme(expected_requests: usize, fail_first_enc: bool) -> (String, JoinHandle<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let issued = Arc::new(Mutex::new(HashMap::<String, [u8; 32]>::new()));
    let next_id = Arc::new(AtomicUsize::new(1));
    let failed_first_enc = Arc::new(AtomicUsize::new(0));
    let handle = std::thread::spawn({
        let issued = issued.clone();
        let next_id = next_id.clone();
        let failed_first_enc = failed_first_enc.clone();
        move || {
            let deadline = Instant::now() + Duration::from_secs(20);
            let mut served = 0;
            while served < expected_requests && Instant::now() < deadline {
                let (mut stream, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(_) => {
                        break;
                    }
                };
                let mut request = [0u8; 4096];
                let count = match stream.read(&mut request) {
                    Ok(count) => count,
                    Err(_) => {
                        continue;
                    }
                };
                let first_line = String::from_utf8_lossy(&request[..count]);
                let path = first_line
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or_default();
                if fail_first_enc
                    && path.contains("/enc_keys")
                    && failed_first_enc.fetch_add(1, Ordering::SeqCst) == 0
                {
                    let body = "{\"message\":\"transient key service failure\"}";
                    let _ = write!(
                        stream,
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.flush();
                    served += 1;
                    continue;
                }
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
                served += 1;
            }
        }
    });
    (format!("http://{addr}/api/v1/keys"), handle)
}

fn assert_qkd_roundtrip(remote_daemon_id: u64, topic_hash: u64, payload: &'static [u8]) {
    let sender = QuicTransport::new(0).unwrap();
    sender.set_peer_daemon(remote_daemon_id, remote_daemon_id);
    sender.start();

    let receiver = QuicTransport::new(0).unwrap();
    let mut messages = receiver.register_recv_topic(topic_hash);
    let receiver_addr = loopback(receiver.local_addr().unwrap());
    receiver.start();

    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        sender
            .connect(remote_daemon_id, receiver_addr)
            .await
            .unwrap();
        sender
            .send_message(remote_daemon_id, topic_hash, payload)
            .await
            .unwrap();
    });

    let received = runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), messages.recv())
            .await
            .unwrap()
            .unwrap()
    });
    assert_eq!(received, payload);
}

#[test]
fn qkd_external_psk_establishes_quic_without_a_key_share() {
    install_quic_crypto();
    let (_environment, store) = QkdEnvironment::new();
    let error = configure_client_for_daemon(Some(999))
        .expect_err("QKD must not construct a client config without a KME key");
    assert!(error.contains("no QKD key"), "unexpected error: {error}");

    let material = QkdKeyMaterial {
        key_id: "qkd-quic-test-key".into(),
        key: [0x6a; 32],
    };
    store.put(2, "sae-peer", &material, true).unwrap();

    assert_qkd_roundtrip(2, 0x514b44, b"protected by QKD TLS PSK");

    let client_with_original_key = configure_client_for_daemon(Some(2)).unwrap();
    let conflicting_material = QkdKeyMaterial {
        key_id: material.key_id.clone(),
        key: [0x35; 32],
    };
    store
        .put(2, "sae-peer", &conflicting_material, true)
        .unwrap();

    let rejecting_server = QuicTransport::new(0).unwrap();
    let rejecting_addr = loopback(rejecting_server.local_addr().unwrap());
    rejecting_server.start();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let connecting = endpoint
            .connect_with(client_with_original_key, rejecting_addr, "qaxon")
            .unwrap();
        let result = tokio::time::timeout(Duration::from_secs(5), connecting)
            .await
            .expect("mismatched QKD handshake timed out");
        assert!(
            result.is_err(),
            "TLS accepted different QKD key material for the same key ID"
        );
    });

    std::env::set_var("QAXON_QUIC_CIPHER", "aes256");
    store
        .put(
            3,
            "sae-peer-aes",
            &(QkdKeyMaterial {
                key_id: "qkd-quic-aes256-key".into(),
                key: [0x91; 32],
            }),
            true,
        )
        .unwrap();
    assert_qkd_roundtrip(3, 0x414553, b"QKD with AES-256-GCM");
}

/// The responder stores an announced session under the *initiator's* daemon id
/// (`QkdDaemonManager::accept_inbound`), while the initiator's PSK identity
/// names the daemon it dialled. Server-side PSK resolution must therefore match
/// the key by id: requiring the identity's daemon id to match the
/// initiator-keyed entry rejects every real handshake and, because QKD mode
/// offers no key exchange group, aborts with `NoKxGroupsInCommon`.
#[test]
fn qkd_external_psk_resolves_with_initiator_keyed_server_store() {
    install_quic_crypto();
    let (_environment, store) = QkdEnvironment::new();

    let responder_daemon_id: u64 = 0x1111_1111_1111_1111;
    let initiator_daemon_id: u64 = 0x2222_2222_2222_2222;
    let material = QkdKeyMaterial {
        key_id: "qkd-handshake-key".into(),
        key: [0x5a; 32],
    };

    // Initiator side: its session is stored against the daemon it dials, and
    // the client config captures the resulting PSK identity.
    store
        .put(responder_daemon_id, "sae-responder", &material, true)
        .unwrap();
    let client_config = configure_client_for_daemon(Some(responder_daemon_id)).unwrap();

    // Responder side: a separate store holds the announced key under the
    // initiator's daemon id. The initiator-side entry is gone in that store.
    store.remove(responder_daemon_id);
    store
        .put(initiator_daemon_id, "sae-initiator", &material, true)
        .unwrap();

    let server = QuicTransport::new(0).unwrap();
    let server_addr = loopback(server.local_addr().unwrap());
    server.start();

    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let connecting = endpoint
            .connect_with(client_config, server_addr, "qaxon")
            .unwrap();
        let result = tokio::time::timeout(Duration::from_secs(5), connecting)
            .await
            .expect("QKD handshake timed out");
        assert!(
            result.is_ok(),
            "QKD TLS handshake failed: {:?}",
            result.err()
        );
    });
}

/// A transient KME failure while sealing a service request must be retried
/// with a freshly fetched key instead of dropping the call. This is the exact
/// failure mode that wedged the demo: one failed QKD key request left the ROS
/// action client waiting forever for a result that was never sent.
#[test]
fn qkd_service_call_retries_transient_kme_failure() {
    install_quic_crypto();
    // One failed enc_keys plus the client enc/server dec and server enc/client
    // dec of the successful retry.
    let (_environment, store) = QkdEnvironment::with_mock_kme(5, true);

    let material = QkdKeyMaterial {
        key_id: "qkd-service-session".into(),
        key: [0x3c; 32],
    };
    store.put(2, "sae-peer", &material, true).unwrap();

    let client = QuicTransport::new(0).unwrap();
    client.set_peer_daemon(2, 2);
    client.start();

    let server = QuicTransport::new(0).unwrap();
    let server_addr = loopback(server.local_addr().unwrap());
    let mut service_rx = server.register_service_handler(0x77);
    server.start();

    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        client.connect(2, server_addr).await.unwrap();
        tokio::spawn(async move {
            while let Some((_req, resp_tx)) = service_rx.recv().await {
                let _ = resp_tx.send(b"pong".to_vec());
            }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;

        let response = client
            .service_call(2, 0x77, b"ping", Some(server_addr))
            .await
            .expect("a transient KME failure must be retried, not returned");
        assert_eq!(&response, b"pong");
    });
}
