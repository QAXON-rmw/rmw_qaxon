use qaxon_core::broker::link::{BrokerConfig, HostLinkManager};
use qaxon_core::security_mode::{QuicCipher, SecurityMode};
use quinn::{Endpoint, EndpointConfig, TokioRuntime};
use std::net::UdpSocket;
use std::sync::Arc;
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_connects_share_one_handshake() {
    let responder = test_manager(2, 0);
    responder.spawn_accept();
    let responder_port = responder.local_addr().unwrap().port();

    let dialer = test_manager(1, 0);
    let addrs = vec![format!("127.0.0.1:{responder_port}").parse().unwrap()];

    let mut handles = Vec::new();
    for _ in 0..16 {
        let dialer = dialer.clone();
        let addrs = addrs.clone();
        handles.push(tokio::spawn(async move {
            dialer.ensure_connected(2, addrs).await
        }));
    }
    for h in handles {
        assert!(h.await.unwrap().is_ok());
    }
    assert_eq!(
        dialer.connect_attempts(),
        1,
        "exactly one handshake for the host"
    );
    assert!(responder.is_connected(1));
}

fn test_manager(local_daemon_id: u64, port: u16) -> Arc<HostLinkManager> {
    test_manager_with(
        local_daemon_id,
        port,
        &[0],
        SecurityMode::Classic,
        QuicCipher::ChaCha20Poly1305,
    )
}

fn test_manager_with(
    local_daemon_id: u64,
    port: u16,
    local_domains: &'static [u32],
    security_mode: SecurityMode,
    cipher: QuicCipher,
) -> Arc<HostLinkManager> {
    qaxon_core::quic_transport::install_quic_crypto();
    let (cert, key) = qaxon_core::quic_transport::generate_self_signed_certs();
    let server = qaxon_core::quic_transport::configure_server(cert, key).unwrap();
    let socket = UdpSocket::bind(("127.0.0.1", port)).unwrap();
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
            local_domains,
            security_mode,
            cipher,
            transport: qaxon_core::broker::BrokerTransport::Quic,
            bulk: false,
            qkd_message_crypto: None,
        },
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mutual_dials_converge_on_one_connection() {
    for _ in 0..20 {
        let a = test_manager(1, 0);
        let b = test_manager(2, 0);
        a.spawn_accept();
        b.spawn_accept();
        let a_port = a.local_addr().unwrap().port();
        let b_port = b.local_addr().unwrap().port();
        let (ra, rb) = tokio::join!(
            a.ensure_connected(2, vec![format!("127.0.0.1:{b_port}").parse().unwrap()]),
            b.ensure_connected(1, vec![format!("127.0.0.1:{a_port}").parse().unwrap()]),
        );
        assert!(ra.is_ok(), "A connected");
        assert!(rb.is_ok(), "B connected");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert!(
            ra.as_ref().unwrap().close_reason().is_none(),
            "A's returned handle must stay open"
        );
        assert!(
            rb.as_ref().unwrap().close_reason().is_none(),
            "B's returned handle must stay open"
        );
        // Exactly one physical connection survives for the pair.
        assert!(a.is_connected(2) && b.is_connected(1));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn outbound_hosts_excludes_inbound_only_peers() {
    let a = test_manager(1, 0);
    let b = test_manager(2, 0);
    b.spawn_accept();
    let b_port = b.local_addr().unwrap().port();
    let conn = a
        .ensure_connected(2, vec![format!("127.0.0.1:{b_port}").parse().unwrap()])
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    assert!(a.is_connected(2) && b.is_connected(1));
    assert!(a.outbound_hosts().contains(&2));
    assert!(
        b.outbound_hosts().is_empty(),
        "an inbound-only link must not be treated as a dialed peer"
    );

    conn.close((0u32).into(), b"test close");
    for _ in 0..100 {
        if b.prune_closed_inbound() > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(!b.is_connected(1), "a closed inbound link must be pruned");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bidirectional_reuse_does_not_redial() {
    let a = test_manager(1, 0);
    let b = test_manager(2, 0);
    a.spawn_accept();
    b.spawn_accept();
    let a_port = a.local_addr().unwrap().port();
    let b_port = b.local_addr().unwrap().port();
    let (ra, rb) = tokio::join!(
        a.ensure_connected(2, vec![format!("127.0.0.1:{b_port}").parse().unwrap()]),
        b.ensure_connected(1, vec![format!("127.0.0.1:{a_port}").parse().unwrap()]),
    );
    assert!(ra.is_ok() && rb.is_ok());
    tokio::time::sleep(Duration::from_millis(20)).await;

    let attempts = b.connect_attempts();
    let r = b
        .ensure_connected(1, vec![format!("127.0.0.1:{a_port}").parse().unwrap()])
        .await;
    assert!(r.is_ok(), "B reuse failed: {r:?}");
    assert_eq!(
        b.connect_attempts(),
        attempts,
        "reusing the inbound link must not dial again"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn higher_id_side_recovers_after_drop() {
    let a = test_manager(1, 0);
    let b = test_manager(2, 0);
    a.spawn_accept();
    b.spawn_accept();
    let a_port = a.local_addr().unwrap().port();
    let b_port = b.local_addr().unwrap().port();
    let (ra, rb) = tokio::join!(
        a.ensure_connected(2, vec![format!("127.0.0.1:{b_port}").parse().unwrap()]),
        b.ensure_connected(1, vec![format!("127.0.0.1:{a_port}").parse().unwrap()]),
    );
    assert!(ra.is_ok() && rb.is_ok());
    tokio::time::sleep(Duration::from_millis(30)).await;
    // Drop the physical connection without clearing A's stored slot.
    a.close_stored_for_test(2);
    tokio::time::sleep(Duration::from_millis(30)).await;
    // B is the higher id (winner = inbound); it must be able to reconnect by dialing.
    let r = b
        .ensure_connected(1, vec![format!("127.0.0.1:{a_port}").parse().unwrap()])
        .await;
    assert!(r.is_ok(), "B reconnect dial failed: {r:?}");
    assert!(
        b.is_connected(1),
        "B must have a surviving link after re-dial"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lower_id_side_recovers_after_drop() {
    let a = test_manager(1, 0);
    let b = test_manager(2, 0);
    a.spawn_accept();
    b.spawn_accept();
    let a_port = a.local_addr().unwrap().port();
    let b_port = b.local_addr().unwrap().port();
    let (ra, rb) = tokio::join!(
        a.ensure_connected(2, vec![format!("127.0.0.1:{b_port}").parse().unwrap()]),
        b.ensure_connected(1, vec![format!("127.0.0.1:{a_port}").parse().unwrap()]),
    );
    assert!(ra.is_ok() && rb.is_ok());
    tokio::time::sleep(Duration::from_millis(30)).await;
    b.close_stored_for_test(1);
    tokio::time::sleep(Duration::from_millis(30)).await;
    let r = a
        .ensure_connected(2, vec![format!("127.0.0.1:{b_port}").parse().unwrap()])
        .await;
    assert!(r.is_ok(), "A reconnect dial failed: {r:?}");
    assert!(
        a.is_connected(2),
        "A must have a surviving link after re-dial"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mismatched_peer_identity_is_rejected() {
    let responder = test_manager(2, 0);
    responder.spawn_accept();
    let responder_port = responder.local_addr().unwrap().port();

    let dialer = test_manager(1, 0);
    let addrs = vec![format!("127.0.0.1:{responder_port}").parse().unwrap()];
    // The dialer expects host 99, but the responder identifies as daemon 2.
    assert!(dialer.ensure_connected(99, addrs).await.is_err());
    assert!(!dialer.is_connected(99));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removing_a_host_stops_retries() {
    // The responder identifies as daemon 100; the retry targets host 9, so each
    // attempt fails fast after the identity exchange.
    let responder = test_manager(100, 0);
    responder.spawn_accept();
    let port = responder.local_addr().unwrap().port();

    let a = test_manager(1, 0);
    let addrs = vec![format!("127.0.0.1:{port}").parse().unwrap()];
    a.spawn_retry(9, addrs);

    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let attempts_before_remove = a.connect_attempts();
    assert!(
        attempts_before_remove >= 1,
        "retry worker must dial at least once before removal"
    );

    a.remove_host(9);
    let attempts_after_remove = a.connect_attempts();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(
        a.connect_attempts(),
        attempts_after_remove,
        "retry worker must stop after remove_host"
    );
    assert!(!a.is_connected(9));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hello_cipher_mismatch_is_rejected() {
    let responder = test_manager_with(
        2,
        0,
        &[0],
        SecurityMode::Classic,
        QuicCipher::ChaCha20Poly1305,
    );
    responder.spawn_accept();
    let port = responder.local_addr().unwrap().port();

    let dialer = test_manager_with(1, 0, &[0], SecurityMode::Classic, QuicCipher::Aes256Gcm);
    let addrs = vec![format!("127.0.0.1:{port}").parse().unwrap()];
    assert!(
        dialer.ensure_connected(2, addrs).await.is_err(),
        "cipher mismatch must be rejected at BROKER-HELLO"
    );
    assert!(!dialer.is_connected(2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hello_security_mode_mismatch_is_rejected() {
    let responder = test_manager_with(
        2,
        0,
        &[0],
        SecurityMode::Classic,
        QuicCipher::ChaCha20Poly1305,
    );
    responder.spawn_accept();
    let port = responder.local_addr().unwrap().port();

    let dialer = test_manager_with(1, 0, &[0], SecurityMode::Qkd, QuicCipher::ChaCha20Poly1305);
    let addrs = vec![format!("127.0.0.1:{port}").parse().unwrap()];
    assert!(
        dialer.ensure_connected(2, addrs).await.is_err(),
        "security-mode mismatch must be rejected at BROKER-HELLO"
    );
    assert!(!dialer.is_connected(2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hello_domain_mismatch_is_rejected() {
    let responder = test_manager_with(
        2,
        0,
        &[0],
        SecurityMode::Classic,
        QuicCipher::ChaCha20Poly1305,
    );
    responder.spawn_accept();
    let port = responder.local_addr().unwrap().port();

    let dialer = test_manager_with(
        1,
        0,
        &[1],
        SecurityMode::Classic,
        QuicCipher::ChaCha20Poly1305,
    );
    let addrs = vec![format!("127.0.0.1:{port}").parse().unwrap()];
    assert!(
        dialer.ensure_connected(2, addrs).await.is_err(),
        "disjoint domains must be rejected at BROKER-HELLO"
    );
    assert!(!dialer.is_connected(2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removed_host_is_not_resurrected() {
    let responder = test_manager(9, 0);
    responder.spawn_accept();
    let port = responder.local_addr().unwrap().port();

    let dialer = test_manager(1, 0);
    let addrs = vec![format!("127.0.0.1:{port}").parse().unwrap()];

    dialer.remove_host(9);
    assert!(
        dialer.ensure_connected(9, addrs.clone()).await.is_err(),
        "a removed host must not be re-dialed"
    );
    assert!(!dialer.is_connected(9));

    dialer.reattach_host(9);
    assert!(
        dialer.ensure_connected(9, addrs).await.is_ok(),
        "a reattached host must link again"
    );
    assert!(dialer.is_connected(9));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multiple_incompressible_frames_cross_persistent_stripes() {
    let a = test_manager(1, 0);
    let b = test_manager(2, 0);
    let received = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let sink_received = received.clone();
    let sink: qaxon_core::broker::link::TopicSink =
        Arc::new(move |_domain: u32, _topic: u64, data: &[u8]| {
            sink_received.lock().unwrap().push(data.to_vec());
        });
    b.spawn_accept_with_topic_sink(sink);
    let b_port = b.local_addr().unwrap().port();
    a.ensure_connected(2, vec![format!("127.0.0.1:{b_port}").parse().unwrap()])
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Random bytes stay above the compression threshold, so every frame takes
    // the large best-effort stripe path instead of the ordered single stream.
    let frames: Vec<Vec<u8>> = (0..6)
        .map(|seed| {
            let mut state = 0x9e37_79b9_7f4a_7c15u64 ^ seed;
            (0..1024 * 1024)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    state as u8
                })
                .collect()
        })
        .collect();
    for (index, payload) in frames.iter().enumerate() {
        a.send_topic_mode(
            2,
            &qaxon_core::broker::wire::TopicFrame {
                domain_id: 0,
                topic_hash: 0x52,
                data: payload.clone(),
            },
            true,
        )
        .await
        .unwrap_or_else(|error| panic!("frame {index} send failed: {error}"));
    }
    let start = std::time::Instant::now();
    while received.lock().unwrap().len() < frames.len() {
        if start.elapsed() > Duration::from_secs(5) {
            panic!(
                "only {} of {} striped frames arrived",
                received.lock().unwrap().len(),
                frames.len()
            );
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut received = received.lock().unwrap().clone();
    let mut expected = frames.clone();
    received.sort();
    expected.sort();
    assert_eq!(received, expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_best_effort_frames_reassemble_from_striped_streams() {
    let a = test_manager(1, 0);
    let b = test_manager(2, 0);
    let received = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let sink_received = received.clone();
    let sink: qaxon_core::broker::link::TopicSink =
        Arc::new(move |_domain: u32, _topic: u64, data: &[u8]| {
            *sink_received.lock().unwrap() = data.to_vec();
        });
    b.spawn_accept_with_topic_sink(sink);
    let b_port = b.local_addr().unwrap().port();
    a.ensure_connected(2, vec![format!("127.0.0.1:{b_port}").parse().unwrap()])
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let payload: Vec<u8> = (0..1024 * 1024).map(|i| (i % 251) as u8).collect();
    a.send_topic_mode(
        2,
        &qaxon_core::broker::wire::TopicFrame {
            domain_id: 0,
            topic_hash: 0x51,
            data: payload.clone(),
        },
        true,
    )
    .await
    .unwrap();
    let start = std::time::Instant::now();
    loop {
        if received.lock().unwrap().len() == payload.len() {
            break;
        }
        if start.elapsed() > Duration::from_secs(3) {
            panic!("striped frame did not reassemble");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(&*received.lock().unwrap(), &payload);
}
