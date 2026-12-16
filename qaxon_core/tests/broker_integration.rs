//! End-to-end broker relay loop: the real planner -> pump -> newest-wins queue
//! -> link -> accept -> open -> inject path, with one discovery SHM per
//! simulated host.
//!
//! The narrower `broker_gateway` suite drives the bridge directly and bypasses
//! `planner::derive_interests` and the `NewestWins` queues. These tests start
//! from a seeded discovery graph, derive the interests exactly as the broker
//! binary does, run the bridge sink into per-`(host, domain, topic)` queues,
//! flush those queues onto QUIC links, and assert the sample lands in the
//! destination ring.

use std::collections::HashMap;
use std::net::UdpSocket;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use qaxon_core::broker::bridge::{RingBridge, TopicInterest, TopicKind};
use qaxon_core::broker::link::{BrokerConfig, HostLinkManager, TopicSink};
use qaxon_core::broker::outbound::{RelayPolicy, RelayQueue};
use qaxon_core::broker::planner::derive_interests;
use qaxon_core::broker::wire::TopicFrame;
use qaxon_core::daemon::discovery_shm::{ShmDiscovery, TopicEntry};
use qaxon_core::local::LocalPubSub;
use qaxon_core::security_mode::{QuicCipher, SecurityMode};
use quinn::{Endpoint, EndpointConfig, TokioRuntime};

/// Pending outbound payloads keyed by `(host, domain, topic)`, mirroring the
/// broker binary's relay queues.
type Queues = Arc<Mutex<HashMap<(u64, u32, u64), RelayQueue>>>;

/// The bridge's outbound sink type, mirrored locally because `RingBridge`'s
/// internal alias is private.
type BridgeSink = Box<dyn Fn(u32, u64, &[u64], RelayPolicy, Vec<u8>) + Send + Sync>;

/// Removes discovery SHM and ring segments on drop so a panicking test does not
/// leak state into a later (possibly pid-reusing) run.
struct Cleanup {
    shm_names: Vec<String>,
    ring_names: Vec<String>,
}

impl Cleanup {
    fn new(shm_names: &[String], ring_names: &[String]) -> Self {
        // Clear anything a previously killed run with this pid left behind; the
        // segment names include the pid but pids are recycled.
        Self::remove(shm_names, ring_names);
        Self {
            shm_names: shm_names.to_vec(),
            ring_names: ring_names.to_vec(),
        }
    }

    fn remove(shm_names: &[String], ring_names: &[String]) {
        for name in shm_names {
            let _ = ShmDiscovery::destroy(name);
        }
        for name in ring_names {
            qaxon_core::local::remove_ring_storage(name);
        }
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        Self::remove(&self.shm_names, &self.ring_names);
    }
}

fn shm_name(label: &str) -> String {
    format!("/qaxon_broker_itest_{}_{}", std::process::id(), label)
}

fn ring_name(label: &str, hash: u64) -> String {
    format!("itest_{label}_{}_{}", std::process::id(), hash)
}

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

fn queues() -> Queues {
    Arc::new(Mutex::new(HashMap::new()))
}

/// The broker binary's bridge sink: enqueue each selected host's payload into
/// its relay queue.
fn queues_sink(queues: Queues) -> BridgeSink {
    Box::new(
        move |domain: u32, topic: u64, hosts: &[u64], policy: RelayPolicy, data: Vec<u8>| {
            let mut queues = queues.lock().unwrap();
            for host in hosts {
                queues
                    .entry((*host, domain, topic))
                    .or_insert_with(|| RelayQueue::new(policy))
                    .push(data.to_vec());
            }
        },
    )
}

/// The broker binary's accept sink: inject a received frame into the matching
/// local ring.
fn accept_sink(bridge: Arc<Mutex<RingBridge>>) -> TopicSink {
    Arc::new(move |domain: u32, topic: u64, data: &[u8]| {
        let _ = bridge.lock().unwrap().inject(domain, topic, data);
    })
}

fn queued_hosts(queues: &Queues) -> Vec<u64> {
    let mut hosts: Vec<u64> = queues
        .lock()
        .unwrap()
        .keys()
        .map(|(host, _, _)| *host)
        .collect();
    hosts.sort_unstable();
    hosts.dedup();
    hosts
}

fn drain(queues: &Queues) -> Vec<((u64, u32, u64), Vec<u8>)> {
    let mut queues = queues.lock().unwrap();
    queues
        .iter_mut()
        .filter_map(|(key, slot)| slot.take().map(|data| (*key, data)))
        .collect()
}

/// Drain one frame per relay queue and send it, mirroring the broker binary's
/// flush loop.
async fn flush(manager: &Arc<HostLinkManager>, queues: &Queues) {
    for ((host, domain, topic), data) in drain(queues) {
        manager
            .send_topic(
                host,
                &TopicFrame {
                    domain_id: domain,
                    topic_hash: topic,
                    data,
                },
            )
            .await
            .expect("relay send must succeed on an established link");
    }
}

fn write_cstr<const N: usize>(dst: &mut [u8; N], value: &str) {
    let bytes = value.as_bytes();
    let len = bytes.len().min(N - 1);
    dst[..len].copy_from_slice(&bytes[..len]);
    dst[len] = 0;
}

/// Seed one node-table slot as one endpoint of a topic. A real host's daemon
/// sees its own nodes as `daemon_origin == 0` and peers as a non-zero origin,
/// so each simulated host needs its own discovery SHM.
fn seed_node(
    shm: &ShmDiscovery,
    slot: usize,
    node_id: u64,
    daemon_origin: u64,
    topic_hash: u64,
    topic_name: &str,
    publish: bool,
) {
    let mut entry = TopicEntry {
        hash: topic_hash,
        ..Default::default()
    };
    write_cstr(&mut entry.topic_name, topic_name);
    write_cstr(&mut entry.topic_type, "std_msgs::msg::String");

    let node = &mut shm.node_table_mut()[slot];
    node.domain_id = 0;
    node.node_id = node_id;
    node.daemon_origin = daemon_origin;
    if publish {
        node.pub_count = 1;
        node.published_topics[0] = entry;
    } else {
        node.sub_count = 1;
        node.subscribed_topics[0] = entry;
    }
    // Publish the slot last; `derive_interests` reads `state` with Acquire.
    node.state.store(2, Ordering::Release);
}

/// Override the producer-computed channel name with a per-host unique name.
/// `reconcile_from_shm` cannot be used here because
/// `local_channel_name(domain, hash)` is identical across simulated hosts in
/// one process, which would alias their rings.
fn with_channel(mut interests: Vec<TopicInterest>, name: &str) -> Vec<TopicInterest> {
    for interest in &mut interests {
        interest.channel_name = Some(name.to_string());
    }
    interests
}

fn open_ring(name: &str, interest: &TopicInterest) -> LocalPubSub {
    LocalPubSub::create_or_open(name, interest.slots, interest.slot_size, interest.keep_all)
        .expect("open simulated host ring")
}

/// Bounded poll for the first sample in a ring.
async fn wait_for_sample(ring: &LocalPubSub, timeout: Duration) -> Option<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let mut buf = vec![0u8; 4096];
    while Instant::now() < deadline {
        if let Ok((_, len)) = ring.receive_resolved(ring.oldest_available_seq(), &mut buf) {
            if len > 0 {
                return Some(buf[..len].to_vec());
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pubsub_relays_planner_queue_link_to_destination_ring() {
    const HASH: u64 = 0x00a1_b2c3_d4e5_0099;
    const TOPIC: &str = "/itest_pubsub";

    let a_shm_name = shm_name("t1_a");
    let b_shm_name = shm_name("t1_b");
    let a_ring = ring_name("t1_a", HASH);
    let b_ring = ring_name("t1_b", HASH);
    let _cleanup = Cleanup::new(
        &[a_shm_name.clone(), b_shm_name.clone()],
        &[a_ring.clone(), b_ring.clone()],
    );

    // SHM_A: a local publisher and a remote (origin 2) subscriber.
    let shm_a = ShmDiscovery::create(&a_shm_name, 4, 0).unwrap();
    seed_node(&shm_a, 0, 100, 0, HASH, TOPIC, true);
    seed_node(&shm_a, 1, 200, 2, HASH, TOPIC, false);
    // SHM_B: a local subscriber and a remote (origin 1) publisher.
    let shm_b = ShmDiscovery::create(&b_shm_name, 4, 0).unwrap();
    seed_node(&shm_b, 0, 300, 0, HASH, TOPIC, false);
    seed_node(&shm_b, 1, 400, 1, HASH, TOPIC, true);

    let interests_a = derive_interests(&shm_a, 0);
    assert_eq!(interests_a.len(), 1, "one local topic");
    assert_eq!(interests_a[0].topic_hash, HASH);
    assert_eq!(interests_a[0].kind, TopicKind::PubSub);
    assert_eq!(interests_a[0].hosts, vec![2], "remote subscriber is host 2");
    let interests_a = with_channel(interests_a, &a_ring);

    let interests_b = derive_interests(&shm_b, 0);
    assert_eq!(interests_b.len(), 1);
    assert!(
        interests_b[0].hosts.is_empty(),
        "inbound-only interest has no outbound targets"
    );
    let interests_b = with_channel(interests_b, &b_ring);

    // Sessions create the rings before the broker attaches to them.
    let a_pub = open_ring(&a_ring, &interests_a[0]);
    let b_sub = open_ring(&b_ring, &interests_b[0]);

    drop(shm_a);
    drop(shm_b);

    let host_a = manager(1);
    let host_b = manager(2);

    let a_queues = queues();
    let a_bridge = Arc::new(Mutex::new(RingBridge::new(queues_sink(a_queues.clone()))));
    a_bridge.lock().unwrap().reconcile(&interests_a);

    let b_queues = queues();
    let b_bridge = Arc::new(Mutex::new(RingBridge::new(queues_sink(b_queues.clone()))));
    b_bridge.lock().unwrap().reconcile(&interests_b);

    // B's accept sink must be attached before A dials.
    host_b.spawn_accept_with_topic_sink(accept_sink(b_bridge.clone()));
    host_a.spawn_accept_with_topic_sink(accept_sink(a_bridge.clone()));

    let b_port = host_b.local_addr().unwrap().port();
    host_a
        .ensure_connected(2, vec![format!("127.0.0.1:{b_port}").parse().unwrap()])
        .await
        .unwrap();

    a_pub.publish(b"itest-pubsub-payload").unwrap();

    // One broker loop tick: planner-derived interest -> pump -> queue -> link.
    a_bridge.lock().unwrap().pump();
    assert_eq!(
        queued_hosts(&a_queues),
        vec![2],
        "pub/sub fans out to host 2"
    );
    flush(&host_a, &a_queues).await;

    let got = wait_for_sample(&b_sub, Duration::from_secs(5))
        .await
        .expect("B's destination ring must receive the relayed sample");
    assert_eq!(got, b"itest-pubsub-payload");
    assert_eq!(host_a.connect_attempts(), 1, "exactly one dial A -> B");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_request_relays_to_exactly_one_host() {
    const SERVICE_ID: u64 = 0x1234;
    const HASH: u64 = SERVICE_ID ^ 0x52655100;
    const TOPIC: &str = "__qaxon_service_request:/itest";

    let a_shm_name = shm_name("t2_a");
    let b_shm_name = shm_name("t2_b");
    let c_shm_name = shm_name("t2_c");
    let a_ring = ring_name("t2_a", HASH);
    let b_ring = ring_name("t2_b", HASH);
    let c_ring = ring_name("t2_c", HASH);
    let _cleanup = Cleanup::new(
        &[a_shm_name.clone(), b_shm_name.clone(), c_shm_name.clone()],
        &[a_ring.clone(), b_ring.clone(), c_ring.clone()],
    );

    // SHM_A: a local publisher; remote subscribers on hosts 2 and 3.
    let shm_a = ShmDiscovery::create(&a_shm_name, 4, 0).unwrap();
    seed_node(&shm_a, 0, 100, 0, HASH, TOPIC, true);
    seed_node(&shm_a, 1, 200, 2, HASH, TOPIC, false);
    seed_node(&shm_a, 2, 300, 3, HASH, TOPIC, false);
    // SHM_B and SHM_C: each a local subscriber plus the shared remote publisher.
    let shm_b = ShmDiscovery::create(&b_shm_name, 4, 0).unwrap();
    seed_node(&shm_b, 0, 400, 0, HASH, TOPIC, false);
    seed_node(&shm_b, 1, 500, 1, HASH, TOPIC, true);
    let shm_c = ShmDiscovery::create(&c_shm_name, 4, 0).unwrap();
    seed_node(&shm_c, 0, 600, 0, HASH, TOPIC, false);
    seed_node(&shm_c, 1, 700, 1, HASH, TOPIC, true);

    let interests_a = derive_interests(&shm_a, 0);
    assert_eq!(interests_a.len(), 1);
    assert_eq!(
        interests_a[0].kind,
        TopicKind::ServiceRequest,
        "name prefix must classify as a service request"
    );
    assert_eq!(interests_a[0].hosts, vec![2, 3]);
    assert_eq!(
        interests_a[0].kind.select_hosts(&interests_a[0].hosts),
        vec![2],
        "a service request must execute on exactly one host"
    );
    let interests_a = with_channel(interests_a, &a_ring);

    let interests_b = derive_interests(&shm_b, 0);
    assert_eq!(interests_b.len(), 1);
    let interests_b = with_channel(interests_b, &b_ring);
    let interests_c = derive_interests(&shm_c, 0);
    assert_eq!(interests_c.len(), 1);
    let interests_c = with_channel(interests_c, &c_ring);

    // Sessions create the rings before the broker attaches to them.
    let a_pub = open_ring(&a_ring, &interests_a[0]);
    let b_sub = open_ring(&b_ring, &interests_b[0]);
    let c_sub = open_ring(&c_ring, &interests_c[0]);

    drop(shm_a);
    drop(shm_b);
    drop(shm_c);

    let host_a = manager(1);
    let host_b = manager(2);
    let host_c = manager(3);

    let a_queues = queues();
    let a_bridge = Arc::new(Mutex::new(RingBridge::new(queues_sink(a_queues.clone()))));
    a_bridge.lock().unwrap().reconcile(&interests_a);

    let b_bridge = Arc::new(Mutex::new(RingBridge::new(queues_sink(queues()))));
    b_bridge.lock().unwrap().reconcile(&interests_b);
    let c_bridge = Arc::new(Mutex::new(RingBridge::new(queues_sink(queues()))));
    c_bridge.lock().unwrap().reconcile(&interests_c);

    host_b.spawn_accept_with_topic_sink(accept_sink(b_bridge.clone()));
    host_c.spawn_accept_with_topic_sink(accept_sink(c_bridge.clone()));
    host_a.spawn_accept_with_topic_sink(accept_sink(a_bridge.clone()));

    let b_port = host_b.local_addr().unwrap().port();
    let c_port = host_c.local_addr().unwrap().port();
    host_a
        .ensure_connected(2, vec![format!("127.0.0.1:{b_port}").parse().unwrap()])
        .await
        .unwrap();
    host_a
        .ensure_connected(3, vec![format!("127.0.0.1:{c_port}").parse().unwrap()])
        .await
        .unwrap();

    a_pub.publish(b"itest-service-request").unwrap();

    a_bridge.lock().unwrap().pump();
    assert_eq!(
        queued_hosts(&a_queues),
        vec![2],
        "select_hosts([2, 3]) must enqueue the lowest daemon id only"
    );
    flush(&host_a, &a_queues).await;

    let got = wait_for_sample(&b_sub, Duration::from_secs(5))
        .await
        .expect("host 2's ring must receive the service request");
    assert_eq!(got, b"itest-service-request");

    // Host 3 must stay empty: the request was never sent to it. Give any
    // (incorrect) fan-out delivery ample time to surface before asserting.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !c_sub.data_available(),
        "host 3 must not receive a service request already handled by host 2"
    );
    assert_eq!(host_a.connect_attempts(), 2, "one dial per broker peer");
}
