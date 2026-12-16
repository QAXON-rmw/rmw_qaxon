use qaxon_core::broker::link::{BrokerConfig, HostLinkManager};
use qaxon_core::broker::wire::TopicFrame;
use qaxon_core::security_mode::{QuicCipher, SecurityMode};
use quinn::{Endpoint, EndpointConfig, TokioRuntime};
use std::net::UdpSocket;
use std::sync::{Arc, Mutex};

fn test_manager(local_daemon_id: u64) -> Arc<HostLinkManager> {
    qaxon_core::quic_transport::install_quic_crypto();
    let (cert, key) = qaxon_core::quic_transport::generate_self_signed_certs();
    let server = qaxon_core::quic_transport::configure_server(cert, key).unwrap();
    let socket = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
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
            local_daemon_id,
            local_domains: &[0],
            security_mode: SecurityMode::Classic,
            cipher: QuicCipher::ChaCha20Poly1305,
            transport: qaxon_core::broker::BrokerTransport::Quic,
            bulk: false,
            qkd_message_crypto: None,
        },
    )
}

fn pseudo_random(len: usize) -> Vec<u8> {
    let mut state = 0x1234_5678u32;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            (state & 0xff) as u8
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn topic_sample_crosses_one_connection() {
    let received: Arc<Mutex<Vec<TopicFrame>>> = Arc::new(Mutex::new(Vec::new()));
    let b = test_manager(2);
    b.spawn_accept_with_topic_sink(Arc::new({
        let received = received.clone();
        move |domain, topic, data: &[u8]| {
            received.lock().unwrap().push(TopicFrame {
                domain_id: domain,
                topic_hash: topic,
                data: data.to_vec(),
            })
        }
    }));
    let b_port = b.local_addr().unwrap().port();

    let a = test_manager(1);
    a.ensure_connected(2, vec![format!("127.0.0.1:{b_port}").parse().unwrap()])
        .await
        .unwrap();
    a.send_topic(
        2,
        &TopicFrame {
            domain_id: 0,
            topic_hash: 0x42,
            data: b"hi".to_vec(),
        },
    )
    .await
    .unwrap();

    for _ in 0..100 {
        if !received.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let frames = received.lock().unwrap().clone();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].topic_hash, 0x42);
    assert_eq!(frames[0].data, b"hi");
    assert_eq!(a.connect_attempts(), 1, "still exactly one connection");
}

struct DirectReceiver {
    bridge: Arc<Mutex<qaxon_core::broker::bridge::RingBridge>>,
    begins: Arc<std::sync::atomic::AtomicUsize>,
}

impl qaxon_core::broker::link::TopicReceiver for DirectReceiver {
    fn deliver(&self, domain: u32, topic: u64, data: &[u8]) {
        self.bridge.lock().unwrap().inject(domain, topic, data);
    }

    fn begin(
        &self,
        domain: u32,
        topic: u64,
        total: usize,
    ) -> Option<qaxon_core::broker::bridge::InjectWrite> {
        self.begins
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.bridge
            .lock()
            .unwrap()
            .begin_inject(domain, topic, total)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_frame_is_read_directly_into_ring() {
    use qaxon_core::broker::bridge::{RingBridge, TopicKind};

    let b = test_manager(2);
    let name = format!("broker_quic_direct_{}", std::process::id());
    let ring = Arc::new(qaxon_core::local::LocalPubSub::new(&name, 256, 8192, false).unwrap());
    let bridge = Arc::new(Mutex::new(RingBridge::new(Box::new(|_, _, _, _, _| {}))));
    bridge.lock().unwrap().reconcile(&[RingBridge::interest(
        0,
        0x52,
        TopicKind::PubSub,
        256,
        8192,
        false,
        Some(name),
        Vec::new(),
    )]);
    let begins = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    b.spawn_accept_with_topic_sink(Arc::new(DirectReceiver {
        bridge: bridge.clone(),
        begins: begins.clone(),
    }));
    let b_port = b.local_addr().unwrap().port();

    let a = test_manager(1);
    a.ensure_connected(2, vec![format!("127.0.0.1:{b_port}").parse().unwrap()])
        .await
        .unwrap();
    // Above the compression prefix-probe threshold, so random data stays raw.
    let payload = pseudo_random(1024 * 1024);
    a.send_topic(
        2,
        &TopicFrame {
            domain_id: 0,
            topic_hash: 0x52,
            data: payload.clone(),
        },
    )
    .await
    .unwrap();

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut out = vec![0u8; payload.len()];
    loop {
        match ring.receive(0, &mut out) {
            Ok(len) => {
                assert_eq!(len, payload.len());
                assert_eq!(&out[..len], payload.as_slice());
                break;
            }
            Err(_) if std::time::Instant::now() < deadline => {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            Err(error) => panic!("QUIC direct ring read timed out: {error}"),
        }
    }
    assert!(
        begins.load(std::sync::atomic::Ordering::Relaxed) > 0,
        "the uncompressed QUIC frame must use the in-place begin hook"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_topic_without_connection_errors() {
    let a = test_manager(1);
    let result = a
        .send_topic(
            2,
            &TopicFrame {
                domain_id: 0,
                topic_hash: 1,
                data: vec![1, 2, 3],
            },
        )
        .await;
    assert!(result.is_err(), "send_topic must fail when not connected");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multiple_frames_arrive_in_order() {
    let received: Arc<Mutex<Vec<TopicFrame>>> = Arc::new(Mutex::new(Vec::new()));
    let b = test_manager(2);
    b.spawn_accept_with_topic_sink(Arc::new({
        let received = received.clone();
        move |domain, topic, data: &[u8]| {
            received.lock().unwrap().push(TopicFrame {
                domain_id: domain,
                topic_hash: topic,
                data: data.to_vec(),
            })
        }
    }));
    let b_port = b.local_addr().unwrap().port();
    let a = test_manager(1);
    a.ensure_connected(2, vec![format!("127.0.0.1:{b_port}").parse().unwrap()])
        .await
        .unwrap();
    for i in 0..5u8 {
        a.send_topic(
            2,
            &TopicFrame {
                domain_id: 0,
                topic_hash: 0x50,
                data: vec![i],
            },
        )
        .await
        .unwrap();
    }
    for _ in 0..200 {
        if received.lock().unwrap().len() == 5 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let frames = received.lock().unwrap().clone();
    assert_eq!(frames.len(), 5);
    assert_eq!(
        frames.iter().map(|f| f.data[0]).collect::<Vec<_>>(),
        vec![0, 1, 2, 3, 4]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_frame_round_trips_through_chunked_reader() {
    let received: Arc<Mutex<Vec<TopicFrame>>> = Arc::new(Mutex::new(Vec::new()));
    let b = test_manager(2);
    b.spawn_accept_with_topic_sink(Arc::new({
        let received = received.clone();
        move |domain, topic, data: &[u8]| {
            received.lock().unwrap().push(TopicFrame {
                domain_id: domain,
                topic_hash: topic,
                data: data.to_vec(),
            })
        }
    }));
    let b_port = b.local_addr().unwrap().port();
    let a = test_manager(1);
    a.ensure_connected(2, vec![format!("127.0.0.1:{b_port}").parse().unwrap()])
        .await
        .unwrap();

    // 200 KiB + 137 bytes of incompressible data: multiple 64 KiB chunks plus a
    // remainder. A compressible pattern would shrink below READ_CHUNK.
    let payload = pseudo_random(200 * 1024 + 137);
    a.send_topic(
        2,
        &TopicFrame {
            domain_id: 0,
            topic_hash: 0x77,
            data: payload.clone(),
        },
    )
    .await
    .unwrap();

    for _ in 0..300 {
        if !received.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let frames = received.lock().unwrap().clone();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].data, payload);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_domain_frame_is_dropped() {
    let received: Arc<Mutex<Vec<TopicFrame>>> = Arc::new(Mutex::new(Vec::new()));
    let b = test_manager(2);
    b.spawn_accept_with_topic_sink(Arc::new({
        let received = received.clone();
        move |domain, topic, data: &[u8]| {
            received.lock().unwrap().push(TopicFrame {
                domain_id: domain,
                topic_hash: topic,
                data: data.to_vec(),
            })
        }
    }));
    let b_port = b.local_addr().unwrap().port();
    let a = test_manager(1);
    a.ensure_connected(2, vec![format!("127.0.0.1:{b_port}").parse().unwrap()])
        .await
        .unwrap();
    // Both managers are configured with local_domains = &[0]; a frame claiming
    // domain 1 must be dropped by the receiver. A later same-domain sentinel
    // proves the sink is live and the cross-domain frame never surfaced.
    a.send_topic(
        2,
        &TopicFrame {
            domain_id: 1,
            topic_hash: 0x99,
            data: b"nope".to_vec(),
        },
    )
    .await
    .unwrap();
    a.send_topic(
        2,
        &TopicFrame {
            domain_id: 0,
            topic_hash: 0x9a,
            data: b"sentinel".to_vec(),
        },
    )
    .await
    .unwrap();
    for _ in 0..200 {
        if !received.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let frames = received.lock().unwrap().clone();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].data, b"sentinel");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn empty_payload_round_trips() {
    let received: Arc<Mutex<Vec<TopicFrame>>> = Arc::new(Mutex::new(Vec::new()));
    let b = test_manager(2);
    b.spawn_accept_with_topic_sink(Arc::new({
        let received = received.clone();
        move |domain, topic, data: &[u8]| {
            received.lock().unwrap().push(TopicFrame {
                domain_id: domain,
                topic_hash: topic,
                data: data.to_vec(),
            })
        }
    }));
    let b_port = b.local_addr().unwrap().port();
    let a = test_manager(1);
    a.ensure_connected(2, vec![format!("127.0.0.1:{b_port}").parse().unwrap()])
        .await
        .unwrap();
    a.send_topic(
        2,
        &TopicFrame {
            domain_id: 0,
            topic_hash: 0x11,
            data: Vec::new(),
        },
    )
    .await
    .unwrap();

    for _ in 0..200 {
        if !received.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let frames = received.lock().unwrap().clone();
    assert_eq!(frames.len(), 1);
    assert!(frames[0].data.is_empty());
}
