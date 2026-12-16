//! The broker relay must wake on a local publish instead of waiting for a
//! fixed poll interval. This drives the same load-before-pump + futex-wait
//! pattern the broker binary uses and asserts the wake, not the fallback,
//! delivered the sample.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use qaxon_core::broker::bridge::{RingBridge, TopicKind};
use qaxon_core::broker::wake::BrokerWake;
use qaxon_core::local::LocalPubSub;

const FALLBACK: Duration = Duration::from_secs(3);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_relay_wakes_on_publish_before_the_fallback() {
    let label = format!(
        "wake_relay_{}_{}",
        std::process::id(),
        Instant::now().elapsed().as_nanos()
    );
    let ring_name = format!("{label}_ring");
    let wake_name = format!("/qaxon_broker_wake_test_{label}");

    let ring = LocalPubSub::create_or_open(&ring_name, 16, 256, false).unwrap();
    let bridge = Arc::new(std::sync::Mutex::new(RingBridge::new(Box::new(
        |_domain: u32, _topic: u64, _hosts: &[u64], _policy, _data: Vec<u8>| {},
    ))));
    bridge.lock().unwrap().reconcile(&[RingBridge::interest(
        0,
        0x1234,
        TopicKind::PubSub,
        16,
        256,
        false,
        Some(ring_name.clone()),
        vec![2],
    )]);

    let wake = Arc::new(BrokerWake::open_or_create(&wake_name).unwrap());
    wake.set_active(true);

    let done = Arc::new(AtomicBool::new(false));
    let forwarded = Arc::new(AtomicUsize::new(0));
    let relay = {
        let bridge = bridge.clone();
        let wake = wake.clone();
        let done = done.clone();
        let forwarded = forwarded.clone();
        tokio::spawn(async move {
            loop {
                let expected = wake.counter();
                let count = bridge.lock().unwrap().pump();
                if count > 0 {
                    forwarded.fetch_add(count, Ordering::SeqCst);
                    done.store(true, Ordering::SeqCst);
                    return;
                }
                if wake.counter() != expected {
                    continue;
                }
                let wake = wake.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    wake.wait(expected, FALLBACK);
                })
                .await;
                if forwarded.load(Ordering::SeqCst) > 0 {
                    return;
                }
            }
        })
    };

    // Let the relay enter its wait before publishing.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let start = Instant::now();
    ring.publish(b"payload").unwrap();
    wake.signal();

    let deadline = Instant::now() + Duration::from_millis(500);
    while !done.load(Ordering::SeqCst) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let elapsed = start.elapsed();
    assert!(
        done.load(Ordering::SeqCst),
        "relay did not forward the sample within 500ms (fallback is {FALLBACK:?})"
    );
    assert!(
        elapsed < Duration::from_millis(500),
        "wake took {elapsed:?}; expected an event-driven wake well under the fallback"
    );

    relay.abort();
    BrokerWake::destroy(&wake_name).unwrap();
    qaxon_core::local::remove_ring_storage(&ring_name);
}
