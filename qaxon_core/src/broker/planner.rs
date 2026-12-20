//! Derives the broker's relay interest set from the daemon graph.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::Ordering;

use crate::broker::bridge::TopicInterest;
use crate::broker::outbound::RelayPolicy;
use crate::daemon::discovery_shm::{
    node_published_topics, node_subscribed_topics, topic_entry_qos_compatible, ShmDiscovery,
    TopicEntry,
};

/// Distinct remote daemon ids that subscribe to `topic_hash` in `domain_id`.
///
/// This is the raw graph query used by diagnostics. Relay decisions must use
/// [`derive_compatible_remote_hosts`] so QoS-incompatible subscriptions do not
/// attract traffic.
pub fn derive_remote_hosts(shm: &ShmDiscovery, topic_hash: u64, domain_id: u32) -> Vec<u64> {
    let mut hosts = BTreeSet::new();
    let table = shm.node_table();
    for (node_idx, node) in table.iter().enumerate() {
        if node.is_overflow()
            || node.state.load(Ordering::Acquire) != 2
            || node.domain_id != domain_id
            || node.daemon_origin == 0
        {
            continue;
        }
        if node_subscribed_topics(table, node_idx).any(|entry| entry.hash == topic_hash) {
            hosts.insert(node.daemon_origin);
        }
    }
    hosts.into_iter().collect()
}

/// Distinct remote daemon ids that publish `topic_hash` in `domain_id`.
///
/// A local subscriber needs its ring attached whenever any of these hosts may
/// send inbound samples, even though there are no remote subscribers to
/// forward to.
pub fn derive_remote_publishers(shm: &ShmDiscovery, topic_hash: u64, domain_id: u32) -> Vec<u64> {
    let mut hosts = BTreeSet::new();
    let table = shm.node_table();
    for (node_idx, node) in table.iter().enumerate() {
        if node.is_overflow()
            || node.state.load(Ordering::Acquire) != 2
            || node.domain_id != domain_id
            || node.daemon_origin == 0
        {
            continue;
        }
        if node_published_topics(table, node_idx).any(|entry| entry.hash == topic_hash) {
            hosts.insert(node.daemon_origin);
        }
    }
    hosts.into_iter().collect()
}

/// Distinct remote daemon ids with a QoS-compatible subscription to `topic_hash`.
///
/// The bridge must apply the same compatibility rules as the daemon matching
/// logic. Relaying to an incompatible remote subscription would deliver samples
/// that ROS QoS says the endpoints do not share.
pub fn derive_compatible_remote_hosts(
    shm: &ShmDiscovery,
    topic_hash: u64,
    domain_id: u32,
    publisher: &TopicEntry,
) -> Vec<u64> {
    let mut hosts = BTreeSet::new();
    let table = shm.node_table();
    for (node_idx, node) in table.iter().enumerate() {
        if node.is_overflow()
            || node.state.load(Ordering::Acquire) != 2
            || node.domain_id != domain_id
            || node.daemon_origin == 0
        {
            continue;
        }
        if node_subscribed_topics(table, node_idx)
            .any(|entry| entry.hash == topic_hash && topic_entry_qos_compatible(publisher, entry))
        {
            hosts.insert(node.daemon_origin);
        }
    }
    hosts.into_iter().collect()
}

/// Topics that need relaying because a local endpoint and a remote endpoint of
/// opposite direction both exist.
///
/// An interest is emitted when either:
/// * a local publisher exists and remote hosts subscribe (forward outbound), or
/// * a local subscriber exists (attach the ring so inbound samples can be
///   injected). The inbound case deliberately does not require a known remote
///   publisher: the peer's `published_topics` may lag behind a late publisher,
///   and inbound frames can only arrive if the remote broker already decided to
///   send them. Attaching on the local subscription makes reception independent
///   of that peer-graph freshness.
///
/// `hosts` is always the outbound subscriber set and may be empty for the
/// inbound-only case. Ring parameters are taken from the local entry, matching
/// how sessions size the ring.
pub fn derive_interests(shm: &ShmDiscovery, domain_id: u32) -> Vec<TopicInterest> {
    derive_interests_authorized(shm, domain_id, None)
}

fn entry_label(entry: &TopicEntry) -> String {
    let end = entry
        .topic_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(entry.topic_name.len());
    String::from_utf8_lossy(&entry.topic_name[..end]).into_owned()
}

fn node_enclave(entry: &crate::daemon::discovery_shm::NodeTableEntry) -> String {
    let end = entry
        .node_enclave
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(entry.node_enclave.len());
    let value = std::str::from_utf8(&entry.node_enclave[..end]).unwrap_or("");
    if value.is_empty() {
        "/".to_string()
    } else {
        value.to_string()
    }
}

/// Derive broker relay interests while enforcing SROS2 enclave permissions.
///
/// When `keystore` is present, both the local endpoint's enclave and the
/// remote endpoint's enclave must permit their direction of the topic. Unknown
/// enclaves and malformed/missing grants fail closed (no relay).
pub fn derive_interests_authorized(
    shm: &ShmDiscovery,
    domain_id: u32,
    keystore: Option<&crate::security_config::Keystore>,
) -> Vec<TopicInterest> {
    use crate::types::AclDirection;

    let allowed =
        |enclave: &str, label: &str, direction: AclDirection, entry: &TopicEntry| -> bool {
            match keystore {
                None => true,
                Some(keystore) => keystore.allows_with_context(
                    enclave,
                    domain_id,
                    &crate::security_config::dds_topic_for_label(label),
                    direction,
                    &entry.dds_partition_list(),
                    &entry.dds_tag_map(),
                ),
            }
        };

    // Local publish/subscribe topics with their label, type/qos and enclave.
    let mut local_pub: HashMap<u64, Vec<(String, &TopicEntry, String)>> = HashMap::new();
    let mut local_sub: HashMap<u64, (String, &TopicEntry, String)> = HashMap::new();
    // Remote subscribers indexed by topic: (host, label, entry, enclave).
    let mut remote_sub: HashMap<u64, Vec<(u64, String, &TopicEntry, String)>> = HashMap::new();
    // Remote publishers seen for a topic; a present publisher whose enclave
    // lacks publish permission blocks the inbound attachment for that topic.
    let mut remote_pub_known: BTreeSet<u64> = BTreeSet::new();
    let mut remote_pub_allowed: BTreeSet<u64> = BTreeSet::new();
    let mut has_remote_nodes = false;
    let table = shm.node_table();
    for (node_idx, node) in table.iter().enumerate() {
        if node.is_overflow()
            || node.state.load(Ordering::Acquire) != 2
            || node.domain_id != domain_id
        {
            continue;
        }
        let enclave = node_enclave(node);
        if node.daemon_origin == 0 {
            for entry in node_published_topics(table, node_idx) {
                let label = entry_label(entry);
                if allowed(&enclave, &label, AclDirection::Publish, entry) {
                    local_pub
                        .entry(entry.hash)
                        .or_default()
                        .push((label, entry, enclave.clone()));
                }
            }
            for entry in node_subscribed_topics(table, node_idx) {
                let label = entry_label(entry);
                if allowed(&enclave, &label, AclDirection::Subscribe, entry) {
                    local_sub
                        .entry(entry.hash)
                        .or_insert((label, entry, enclave.clone()));
                }
            }
        } else {
            has_remote_nodes = true;
            for entry in node_subscribed_topics(table, node_idx) {
                let label = entry_label(entry);
                if allowed(&enclave, &label, AclDirection::Subscribe, entry) {
                    remote_sub.entry(entry.hash).or_default().push((
                        node.daemon_origin,
                        label,
                        entry,
                        enclave.clone(),
                    ));
                }
            }
            for entry in node_published_topics(table, node_idx) {
                let label = entry_label(entry);
                remote_pub_known.insert(entry.hash);
                if allowed(&enclave, &label, AclDirection::Publish, entry) {
                    remote_pub_allowed.insert(entry.hash);
                }
            }
        }
    }

    let topics: BTreeSet<u64> = local_pub.keys().chain(local_sub.keys()).copied().collect();
    let mut interests = Vec::new();
    for topic_hash in topics {
        let hosts = match (local_pub.get(&topic_hash), remote_sub.get(&topic_hash)) {
            (Some(publishers), Some(subscribers)) => {
                let mut hosts = BTreeSet::new();
                for (pub_label, publisher, pub_enclave) in publishers {
                    if !allowed(pub_enclave, pub_label, AclDirection::Publish, publisher) {
                        continue;
                    }
                    for (host, sub_label, subscription, sub_enclave) in subscribers {
                        if topic_entry_qos_compatible(publisher, subscription)
                            && allowed(
                                sub_enclave,
                                sub_label,
                                AclDirection::Subscribe,
                                subscription,
                            )
                        {
                            hosts.insert(*host);
                        }
                    }
                }
                hosts.into_iter().collect()
            }
            _ => Vec::new(),
        };
        let outbound = local_pub.contains_key(&topic_hash) && !hosts.is_empty();
        let remote_publish_permitted =
            !remote_pub_known.contains(&topic_hash) || remote_pub_allowed.contains(&topic_hash);
        let inbound =
            has_remote_nodes && local_sub.contains_key(&topic_hash) && remote_publish_permitted;
        if !outbound && !inbound {
            continue;
        }
        let entry = local_pub
            .get(&topic_hash)
            .and_then(|publishers| publishers.first().map(|(_, entry, _)| *entry))
            .or_else(|| local_sub.get(&topic_hash).map(|(_, entry, _)| *entry))
            .expect("topic came from one of the local maps");
        let label = entry_label(entry);
        let name = if label.is_empty() {
            cstr(&entry.topic_name)
        } else {
            label
        };
        let qos = crate::session::Session::entry_fields_to_qos(
            entry.qos_reliability,
            entry.qos_durability,
            entry.qos_history_kind,
            entry.qos_history_depth,
            entry.qos_deadline_sec,
            entry.qos_deadline_nsec,
            entry.qos_lifespan_sec,
            entry.qos_lifespan_nsec,
            entry.qos_liveliness,
            entry.qos_liveliness_lease_sec,
            entry.qos_liveliness_lease_nsec,
        );
        let (slot_size, slots) = crate::session::topic_ring_layout(&qos, qos.max_message_size);
        let slot_size = slot_size.min(u32::MAX as usize) as u32;
        let slots = slots.min(u32::MAX as usize) as u32;
        let queue_depth = match qos.history {
            crate::qos::HistoryKind::KeepAll => 256,
            crate::qos::HistoryKind::KeepLast { depth } => depth.clamp(8, 256),
        };
        let kind = crate::session::classify_topic_name(&name);
        let reliable = qos.reliability == crate::qos::Reliability::Reliable;
        let pubsub = kind == crate::broker::bridge::TopicKind::PubSub;
        interests.push(TopicInterest {
            domain_id,
            topic_hash,
            slots,
            slot_size,
            keep_all: matches!(qos.history, crate::qos::HistoryKind::KeepAll),
            transient_local: qos.durability == crate::qos::Durability::TransientLocal,
            channel_name: Some(crate::session::local_channel_name(domain_id, topic_hash)),
            kind,
            hosts,
            policy: RelayPolicy {
                reliable,
                depth: queue_depth,
                pubsub,
                stream: pubsub && reliable && crate::session::is_streaming_history(&qos.history),
            },
        });
    }
    interests
}

fn cstr(buf: &[u8]) -> String {
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::{derive_interests, derive_remote_hosts};
    use crate::broker::bridge::TopicKind;
    use crate::daemon::discovery_shm::{ShmDiscovery, TopicEntry};
    use std::sync::atomic::Ordering;

    fn unique(label: &str) -> String {
        format!("/qaxon_broker_planner_{}_{}", std::process::id(), label)
    }

    fn with_name(mut entry: TopicEntry, name: &str, topic_type: &str) -> TopicEntry {
        entry.topic_name[..name.len()].copy_from_slice(name.as_bytes());
        entry.topic_type[..topic_type.len()].copy_from_slice(topic_type.as_bytes());
        entry
    }

    fn activate(node: &mut crate::daemon::discovery_shm::NodeTableEntry, domain: u32, origin: u64) {
        node.state.store(2, Ordering::Release);
        node.domain_id = domain;
        node.daemon_origin = origin;
    }

    #[test]
    fn remote_hosts_lists_only_cross_host_subscribers() {
        let name = unique("hosts");
        let _ = ShmDiscovery::destroy(&name);
        let shm = ShmDiscovery::create(&name, 4, 0).unwrap();
        {
            let table = shm.node_table_mut();
            // Local publisher of topic 0x11.
            let local = &mut table[0];
            activate(local, 0, 0);
            local.node_id = 100;
            local.pub_count = 1;
            local.published_topics[0] = TopicEntry {
                hash: 0x11,
                ..Default::default()
            };
            // Remote subscriber of topic 0x11 on daemon 7.
            let remote = &mut table[1];
            activate(remote, 0, 7);
            remote.node_id = 200;
            remote.quic_port = 1;
            remote.sub_count = 1;
            remote.subscribed_topics[0] = TopicEntry {
                hash: 0x11,
                ..Default::default()
            };
            // Same-host subscriber on daemon 0 must be ignored.
            let same = &mut table[2];
            activate(same, 0, 0);
            same.node_id = 300;
            same.sub_count = 1;
            same.subscribed_topics[0] = TopicEntry {
                hash: 0x11,
                ..Default::default()
            };
        }
        let hosts = derive_remote_hosts(&shm, 0x11, 0);
        assert_eq!(hosts, vec![7]);
        let _ = ShmDiscovery::destroy(&name);
    }

    #[test]
    fn local_subscriber_with_remote_publisher_still_attaches() {
        let name = unique("inbound");
        let _ = ShmDiscovery::destroy(&name);
        let shm = ShmDiscovery::create(&name, 4, 0).unwrap();
        {
            let table = shm.node_table_mut();
            let local = &mut table[0];
            activate(local, 0, 0);
            local.node_id = 100;
            local.sub_count = 1;
            local.subscribed_topics[0] = with_name(
                TopicEntry {
                    hash: 0x22,
                    ..Default::default()
                },
                "/inbound_only",
                "std_msgs/msg/String",
            );
            let remote = &mut table[1];
            activate(remote, 0, 9);
            remote.node_id = 200;
            remote.pub_count = 1;
            remote.published_topics[0] = TopicEntry {
                hash: 0x22,
                ..Default::default()
            };
        }
        let interests = derive_interests(&shm, 0);
        assert_eq!(interests.len(), 1);
        let interest = &interests[0];
        assert_eq!(interest.topic_hash, 0x22);
        assert_eq!(interest.kind, TopicKind::PubSub);
        assert!(
            interest.hosts.is_empty(),
            "inbound-only interest has no outbound targets"
        );
        assert_eq!(interest.slots, 256, "KeepAll ring depth");
        assert!(interest.keep_all);
        let _ = ShmDiscovery::destroy(&name);
    }

    #[test]
    fn local_subscriber_without_remote_counterpart_attaches_for_inbound() {
        let name = unique("local_sub_only");
        let _ = ShmDiscovery::destroy(&name);
        let shm = ShmDiscovery::create(&name, 4, 0).unwrap();
        {
            let table = shm.node_table_mut();
            let local = &mut table[0];
            activate(local, 0, 0);
            local.node_id = 100;
            local.sub_count = 1;
            local.subscribed_topics[0] = with_name(
                TopicEntry {
                    hash: 0x66,
                    ..Default::default()
                },
                "/late_peer_publisher",
                "std_msgs/msg/String",
            );
            // A peer exists but its synced graph does not (yet) list this topic
            // as published: the publisher entry lags the actual publisher.
            let peer = &mut table[1];
            activate(peer, 0, 9);
            peer.node_id = 200;
            peer.pub_count = 1;
            peer.published_topics[0] = TopicEntry {
                hash: 0x99,
                ..Default::default()
            };
        }
        // The local subscriber must attach its ring so a peer publisher that
        // syncs later (or whose entry lags) can be injected immediately.
        let interests = derive_interests(&shm, 0);
        assert_eq!(interests.len(), 1, "local subscription attaches its ring");
        assert_eq!(interests[0].topic_hash, 0x66);
        assert!(interests[0].hosts.is_empty());
        assert!(super::derive_remote_publishers(&shm, 0x66, 0).is_empty());
        let _ = ShmDiscovery::destroy(&name);
    }

    #[test]
    fn local_subscription_without_any_peer_is_ignored() {
        let name = unique("local_sub_nopeer");
        let _ = ShmDiscovery::destroy(&name);
        let shm = ShmDiscovery::create(&name, 4, 0).unwrap();
        {
            let table = shm.node_table_mut();
            let local = &mut table[0];
            activate(local, 0, 0);
            local.node_id = 100;
            local.sub_count = 1;
            local.subscribed_topics[0] = TopicEntry {
                hash: 0x67,
                ..Default::default()
            };
        }
        assert!(derive_interests(&shm, 0).is_empty());
        let _ = ShmDiscovery::destroy(&name);
    }

    #[test]
    fn local_publisher_with_remote_subscriber_carries_hosts() {
        let name = unique("outbound");
        let _ = ShmDiscovery::destroy(&name);
        let shm = ShmDiscovery::create(&name, 4, 0).unwrap();
        {
            let table = shm.node_table_mut();
            let local = &mut table[0];
            activate(local, 0, 0);
            local.node_id = 100;
            local.pub_count = 1;
            local.published_topics[0] = with_name(
                TopicEntry {
                    hash: 0x33,
                    ..Default::default()
                },
                "/outbound_only",
                "std_msgs/msg/String",
            );
            let remote = &mut table[1];
            activate(remote, 0, 5);
            remote.node_id = 200;
            remote.sub_count = 1;
            remote.subscribed_topics[0] = TopicEntry {
                hash: 0x33,
                ..Default::default()
            };
        }
        let interests = derive_interests(&shm, 0);
        assert_eq!(interests.len(), 1);
        assert_eq!(interests[0].hosts, vec![5]);
        let _ = ShmDiscovery::destroy(&name);
    }

    #[test]
    fn incompatible_remote_subscription_is_not_relayed() {
        let name = unique("qos");
        let _ = ShmDiscovery::destroy(&name);
        let shm = ShmDiscovery::create(&name, 4, 0).unwrap();
        {
            let table = shm.node_table_mut();
            let local = &mut table[0];
            activate(local, 0, 0);
            local.node_id = 100;
            local.pub_count = 1;
            local.published_topics[0] = with_name(
                TopicEntry {
                    hash: 0x77,
                    qos_reliability: 0,
                    ..Default::default()
                },
                "/qos_topic",
                "std_msgs/msg/String",
            );
            let remote = &mut table[1];
            activate(remote, 0, 5);
            remote.node_id = 200;
            remote.sub_count = 1;
            // The entry encoding is 0 = best-effort, 1 = reliable: a
            // best-effort publisher cannot match a reliable subscriber.
            remote.subscribed_topics[0] = with_name(
                TopicEntry {
                    hash: 0x77,
                    qos_reliability: 1,
                    ..Default::default()
                },
                "/qos_topic",
                "std_msgs/msg/String",
            );
        }
        assert!(
            derive_interests(&shm, 0).is_empty(),
            "an incompatible remote subscription must not attract relay traffic"
        );
        {
            let table = shm.node_table_mut();
            table[1].subscribed_topics[0].qos_reliability = 0;
        }
        let interests = derive_interests(&shm, 0);
        assert_eq!(interests.len(), 1);
        assert_eq!(interests[0].hosts, vec![5]);
        let _ = ShmDiscovery::destroy(&name);
    }

    #[test]
    fn topic_without_remote_counterpart_is_ignored() {
        let name = unique("none");
        let _ = ShmDiscovery::destroy(&name);
        let shm = ShmDiscovery::create(&name, 4, 0).unwrap();
        {
            let table = shm.node_table_mut();
            let local = &mut table[0];
            activate(local, 0, 0);
            local.node_id = 100;
            local.pub_count = 1;
            local.published_topics[0] = TopicEntry {
                hash: 0x44,
                ..Default::default()
            };
        }
        assert!(derive_interests(&shm, 0).is_empty());
        let _ = ShmDiscovery::destroy(&name);
    }

    #[test]
    fn overflow_topics_drive_relay_interests() {
        use crate::daemon::discovery_shm::MAX_TOPICS_PER_NODE;

        let name = unique("overflow");
        let _ = ShmDiscovery::destroy(&name);
        let shm = ShmDiscovery::create(&name, 4, 0).unwrap();
        {
            let table = shm.node_table_mut();
            let local = &mut table[0];
            activate(local, 0, 0);
            local.node_id = 100;
            local.pub_count = MAX_TOPICS_PER_NODE as u32;
            for (i, entry) in local
                .published_topics
                .iter_mut()
                .take(MAX_TOPICS_PER_NODE)
                .enumerate()
            {
                entry.hash = 0x1000 + i as u64;
            }
            let local_overflow = &mut table[1];
            activate(local_overflow, 0, 0);
            local_overflow.node_id = 100;
            local_overflow.overflow_of = 1;
            local_overflow.pub_count = 1;
            local_overflow.published_topics[0] = with_name(
                TopicEntry {
                    hash: 0x88,
                    qos_reliability: 1,
                    ..Default::default()
                },
                "/overflow_camera",
                "sensor_msgs/msg/Image",
            );

            let remote = &mut table[2];
            activate(remote, 0, 5);
            remote.node_id = 200;
            remote.sub_count = MAX_TOPICS_PER_NODE as u32;
            for (i, entry) in remote
                .subscribed_topics
                .iter_mut()
                .take(MAX_TOPICS_PER_NODE)
                .enumerate()
            {
                entry.hash = 0x2000 + i as u64;
            }
            let remote_overflow = &mut table[3];
            activate(remote_overflow, 0, 5);
            remote_overflow.node_id = 200;
            remote_overflow.overflow_of = 3;
            remote_overflow.sub_count = 1;
            remote_overflow.subscribed_topics[0] = TopicEntry {
                hash: 0x88,
                qos_reliability: 1,
                ..Default::default()
            };
        }
        assert_eq!(derive_remote_hosts(&shm, 0x88, 0), vec![5]);
        let interests = derive_interests(&shm, 0);
        assert_eq!(interests.len(), 1);
        assert_eq!(interests[0].topic_hash, 0x88);
        assert_eq!(interests[0].hosts, vec![5]);

        let _ = ShmDiscovery::destroy(&name);
    }

    #[test]
    fn both_directions_yield_one_interest() {
        let name = unique("both");
        let _ = ShmDiscovery::destroy(&name);
        let shm = ShmDiscovery::create(&name, 4, 0).unwrap();
        {
            let table = shm.node_table_mut();
            let local = &mut table[0];
            activate(local, 0, 0);
            local.node_id = 100;
            local.pub_count = 1;
            local.sub_count = 1;
            local.published_topics[0] = TopicEntry {
                hash: 0x55,
                ..Default::default()
            };
            local.subscribed_topics[0] = TopicEntry {
                hash: 0x55,
                ..Default::default()
            };
            let remote = &mut table[1];
            activate(remote, 0, 3);
            remote.node_id = 200;
            remote.sub_count = 1;
            remote.subscribed_topics[0] = TopicEntry {
                hash: 0x55,
                ..Default::default()
            };
        }
        let interests = derive_interests(&shm, 0);
        assert_eq!(interests.len(), 1, "deduplicated across both maps");
        assert_eq!(interests[0].hosts, vec![3]);
        let _ = ShmDiscovery::destroy(&name);
    }
}
