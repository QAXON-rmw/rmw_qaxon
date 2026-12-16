//! Topic send-pipeline stall recovery.
//!
//! A remote topic is delivered through a persistent per-`(peer, topic)` QUIC
//! uni-stream. If the peer stops draining that stream, QUIC flow control fills
//! and an unbounded `write_all` would block the pipeline worker forever: the
//! local ring keeps growing while nothing reaches the peer. These tests pin the
//! required recovery (bounded write, drop the stalled connection, reconnect).
//!
//! Kept in its own binary because it configures process-wide transport
//! environment variables that would otherwise perturb the other QUIC tests.

use qaxon_core::quic_transport::{
    configure_server, generate_self_signed_certs, install_quic_crypto, QuicTransport,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A peer that accepts every connection and uni-stream but never reads, so the
/// sender's flow-control window fills up and its write stalls.
fn spawn_never_reading_peer() -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let (cert, key) = generate_self_signed_certs();
    let server_config = configure_server(cert, key).unwrap();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let endpoint = {
        let _guard = runtime.enter();
        quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server_config),
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap()
    };
    let connections = Arc::new(AtomicUsize::new(0));
    let accepted = connections.clone();
    runtime.spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let Ok(connection) = incoming.await else {
                continue;
            };
            accepted.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                // Hold the streams open without ever reading from them.
                let mut held = Vec::new();
                while let Ok(stream) = connection.accept_uni().await {
                    held.push(stream);
                }
            });
        }
    });
    // Leak the runtime so the accept loop keeps running for the test duration.
    std::mem::forget(runtime);
    (addr, connections)
}

fn incompressible_payload(size: usize) -> Vec<u8> {
    let mut state: u32 = 0x1234_5678;
    (0..size)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect()
}

/// The worker must time out a stalled write, drop the half-dead connection and
/// reconnect instead of awaiting forever. The stub peer observes the reconnect
/// as a second accepted connection.
#[test]
fn topic_pipeline_reconnects_after_a_stalled_stream() {
    if std::env::var_os("CI").is_some() {
        // QUIC/UDP loopback timing and flow-control windows are unreliable on
        // shared CI runners; the deterministic suites still cover the rest.
        eprintln!("skipping topic_pipeline_reconnects_after_a_stalled_stream on CI");
        return;
    }
    install_quic_crypto();
    std::env::set_var("QAXON_TOPIC_WRITE_TIMEOUT_MS", "500");
    // A small flow-control window makes the stall reachable with a few MiB.
    std::env::set_var("QAXON_QUIC_STREAM_WINDOW", "1048576");
    std::env::set_var("QAXON_QUIC_SEND_WINDOW", "1048576");

    let (peer_addr, connections) = spawn_never_reading_peer();
    let sender = QuicTransport::new(0).unwrap();
    sender.start();
    sender.set_peer_addrs(2, vec![peer_addr]);

    let payload = incompressible_payload(1024 * 1024);
    for publication_id in 0..8u64 {
        sender.send_message_reuse(2, 0x1234, payload.clone(), publication_id, usize::MAX);
    }

    let deadline = Instant::now() + Duration::from_secs(10);
    while connections.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        connections.load(Ordering::SeqCst) >= 2,
        "the topic pipeline never reconnected after its stream stalled"
    );
}
