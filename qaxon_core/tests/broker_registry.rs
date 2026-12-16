use qaxon_core::broker::registry::{HostRecord, ShmBrokerHosts, BROKER_HOSTS_SHM};
use qaxon_core::broker::BrokerTransport;

#[test]
fn parent_and_child_share_host_records() {
    let name = format!("{BROKER_HOSTS_SHM}_xp_{}", std::process::id());
    let _ = ShmBrokerHosts::destroy(&name);
    let shm = ShmBrokerHosts::create(&name, 8).unwrap();
    shm.upsert(HostRecord {
        daemon_id: 42,
        gateway_version: 1,
        transport: BrokerTransport::Quic,
        broker_port: 1234,
        bulk_port: 0,
        addrs: vec![[127, 0, 0, 1]],
        state: 2,
    });
    // A second mapping in the same process simulates another process opening it.
    let other = ShmBrokerHosts::open(&name).unwrap();
    assert_eq!(other.find(42).unwrap().broker_port, 1234);
    let _ = ShmBrokerHosts::destroy(&name);
}
