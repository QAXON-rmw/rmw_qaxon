//! End-to-end gateway relay without a daemon: two brokers over one loopback
//! connection relaying a local ring sample from A's ring into B's ring.

use qaxon_core::broker::bridge::{RingBridge, TopicInterest, TopicKind};
use qaxon_core::broker::link::{BrokerConfig, HostLinkManager};
use qaxon_core::broker::outbound::RelayPolicy;
use qaxon_core::broker::wire::TopicFrame;
use qaxon_core::local::LocalPubSub;
use qaxon_core::security_mode::{QuicCipher, SecurityMode};
use quinn::{Endpoint, EndpointConfig, TokioRuntime};
use std::net::UdpSocket;
use std::sync::{Arc, Mutex};

fn manager(id: u64) -> Arc<HostLinkManager> {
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
            local_daemon_id: id,
            local_domains: &[0],
            security_mode: SecurityMode::Classic,
            cipher: QuicCipher::ChaCha20Poly1305,
            transport: qaxon_core::broker::BrokerTransport::Quic,
            bulk: false,
            qkd_message_crypto: None,
        },
    )
}

fn unique_ring_name(label: &str) -> String {
    format!("broker_gateway_{}_{}", std::process::id(), label)
}

/// Unlinks the test's SHM segments even if an assertion unwinds.
struct RingCleanup(Vec<String>);

impl Drop for RingCleanup {
    fn drop(&mut self) {
        for name in &self.0 {
            qaxon_core::local::remove_ring_storage(name);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sample_relays_from_one_ring_to_the_other() {
    let a_ring_name = unique_ring_name("a");
    let b_ring_name = unique_ring_name("b");
    // Declared before the rings so it unlinks them after they are dropped.
    let _cleanup = RingCleanup(vec![a_ring_name.clone(), b_ring_name.clone()]);

    let received_on_b: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));

    let b_ring = Arc::new(LocalPubSub::create_or_open(&b_ring_name, 16, 256, false).unwrap());
    let b = manager(2);
    b.spawn_accept_with_topic_sink(Arc::new({
        let b_ring = b_ring.clone();
        let incoming = received_on_b.clone();
        move |domain: u32, topic: u64, data: &[u8]| {
            let _ = domain;
            let _ = topic;
            let _ = b_ring.publish(data);
            incoming.lock().unwrap().push(data.to_vec());
        }
    }));
    let b_port = b.local_addr().unwrap().port();

    let a = manager(1);
    a.ensure_connected(2, vec![format!("127.0.0.1:{b_port}").parse().unwrap()])
        .await
        .unwrap();

    let a_ring = LocalPubSub::create_or_open(&a_ring_name, 16, 256, false).unwrap();

    let mut bridge = RingBridge::new(Box::new({
        let a = a.clone();
        move |domain: u32, topic: u64, hosts: &[u64], _policy: RelayPolicy, data: Vec<u8>| {
            let a = a.clone();
            let data = data.to_vec();
            for host in hosts.iter().copied() {
                let a = a.clone();
                let data = data.clone();
                tokio::spawn(async move {
                    let _ = a
                        .send_topic(
                            host,
                            &TopicFrame {
                                domain_id: domain,
                                topic_hash: topic,
                                data,
                            },
                        )
                        .await;
                });
            }
        }
    }));
    bridge.reconcile(&[TopicInterest {
        domain_id: 0,
        topic_hash: 0x99,
        kind: TopicKind::PubSub,
        slots: 16,
        slot_size: 256,
        keep_all: false,
        transient_local: false,
        channel_name: Some(a_ring_name.clone()),
        hosts: vec![2],
        policy: RelayPolicy {
            reliable: true,
            depth: 32,
            pubsub: true,
            stream: false,
        },
    }]);

    a_ring.publish(b"cross-host").unwrap();
    // Pump on a bounded loop until the relayed frame lands (the bridge is
    // synchronous; the send itself is spawned onto this runtime).
    for _ in 0..200 {
        bridge.pump();
        if !received_on_b.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    let frames = received_on_b.lock().unwrap().clone();
    assert_eq!(frames.len(), 1, "exactly one relayed sample");
    assert_eq!(frames[0], b"cross-host");

    let mut buf = vec![0u8; 64];
    let (_, len) = b_ring
        .receive_resolved(b_ring.oldest_available_seq(), &mut buf)
        .unwrap();
    assert_eq!(&buf[..len], b"cross-host", "B's ring holds the sample once");

    assert_eq!(a.connect_attempts(), 1, "exactly one dial for A -> B");
}
