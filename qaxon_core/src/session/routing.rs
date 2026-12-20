use super::Session;
use crate::types::*;
use std::sync::atomic::Ordering;
use std::sync::Arc;

/// Serialize this process's mutations of its discovery slot(s). Multiple ROS
/// nodes created on one context thread may create or destroy endpoints
/// concurrently; the discovery SHM itself has no cross-process lock.
static DAEMON_REGISTRATION_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(crate) fn lock_daemon_registration() -> std::sync::MutexGuard<'static, ()> {
    DAEMON_REGISTRATION_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Session {
    /// Synchronize daemon matches: read remote_matches from SHM, populate known_addrs,
    /// remote_routes, and initiate QUIC connections to peer nodes.
    pub fn sync_daemon_matches(&self) {
        use crate::daemon::discovery_shm::MAX_MATCHES;
        use std::collections::{HashMap, HashSet};
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        if !self.owns_daemon_slot {
            return;
        }

        let shm = match self.daemon_shm.as_ref() {
            Some(s) => s,
            None => {
                return;
            }
        };

        let node_table = shm.node_table();
        let entry = &node_table[self.daemon_slot];

        if entry.state.load(Ordering::Acquire) != 2 {
            self.remote_routes.lock().unwrap().clear();
            self.known_addrs.write().unwrap().clear();
            self.retained_remote_peers.lock().unwrap().clear();
            self.retained_remote_pending.lock().unwrap().clear();
            return;
        }

        let current_gen = entry.response_gen.load(Ordering::Acquire);
        let last_gen = self.daemon_last_response_gen.load(Ordering::Relaxed);
        let retry_retained = self.retained_remote_retry.swap(false, Ordering::AcqRel);

        if last_gen == current_gen && current_gen != 0 && !retry_retained {
            return;
        }
        self.daemon_last_response_gen
            .store(current_gen, Ordering::Relaxed);

        let match_count = entry.match_count as usize;
        if match_count == 0 {
            self.remote_routes.lock().unwrap().clear();
            self.known_addrs.write().unwrap().clear();
            self.retained_remote_peers.lock().unwrap().clear();
            self.retained_remote_pending.lock().unwrap().clear();
            return;
        }

        let limit = std::cmp::min(match_count, MAX_MATCHES);
        let raw_matches: Vec<(u64, u64, u16, [u8; 4])> = entry.remote_matches[..limit]
            .iter()
            .map(|m| (m.node_id, m.topic_hash, m.port, m.addr))
            .collect();

        let valid: Vec<(u64, u64, u16, [u8; 4], u64)> = raw_matches
            .into_iter()
            .filter_map(|(node_id, topic_hash, port, addr)| {
                let slot = shm.find_slot_by_node_id(node_id)?;
                let remote = &node_table[slot];
                (remote.state.load(Ordering::Acquire) == 2 &&
                    // Local-daemon matches are delivered through SHM. Sending
                    // them over QUIC as well can duplicate high-rate topics
                    // such as /clock and make ROS time appear to jump back.
                    remote.daemon_origin != 0)
                    .then_some((node_id, topic_hash, port, addr, remote.daemon_origin))
            })
            .collect();

        self.known_addrs.write().unwrap().clear();
        self.remote_routes.lock().unwrap().clear();

        if valid.is_empty() {
            self.retained_remote_peers.lock().unwrap().clear();
            self.retained_remote_pending.lock().unwrap().clear();
            return;
        }

        let mut peer_addrs: HashMap<u64, Vec<SocketAddr>> = HashMap::new();
        for (node_id, _, port, addr, _) in &valid {
            let sock_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(*addr)), *port);
            let addrs = peer_addrs.entry(*node_id).or_default();
            if !addrs.contains(&sock_addr) {
                addrs.push(sock_addr);
            }
        }

        {
            let mut known = self.known_addrs.write().unwrap();
            for (node_id, addrs) in &peer_addrs {
                if let Some(sock_addr) = addrs.first().copied() {
                    known.insert(*node_id, sock_addr);
                }
            }
        }

        {
            let known = self.known_addrs.read().unwrap();
            let mut routes = self.remote_routes.lock().unwrap();
            let mut routed_peers = HashSet::new();
            for (node_id, topic_hash, _, _, _) in &valid {
                if !routed_peers.insert((*node_id, *topic_hash)) {
                    continue;
                }
                if let Some(sock_addr) = known.get(node_id).copied() {
                    let addrs = routes.entry(*topic_hash).or_default();
                    if !addrs.contains(&sock_addr) {
                        addrs.push(sock_addr);
                    }
                }
            }
        }

        if let Some(ref qt) = self.quic_transport {
            for (node_id, _, _, _, daemon_id) in &valid {
                qt.set_peer_daemon(*node_id, *daemon_id);
            }
            for (node_id, addrs) in peer_addrs {
                qt.set_peer_addrs(node_id, addrs.clone());
                if let Some(sock_addr) = addrs.first().copied() {
                    qt.connect_async(node_id, sock_addr);
                }
            }
            self.send_retained_history_to_new_peers(&valid, qt);
        }
        self.signal_graph_eventfds();
    }

    fn send_retained_history_to_new_peers(
        &self,
        matches: &[(u64, u64, u16, [u8; 4], u64)],
        transport: &crate::quic_transport::QuicTransport,
    ) {
        use std::collections::{HashMap, HashSet};

        let mut active: HashMap<TopicHash, HashSet<NodeId>> = HashMap::new();
        for (node_id, topic_hash, _, _, _) in matches {
            active.entry(*topic_hash).or_default().insert(*node_id);
        }

        let retained = self.retained_remote_samples.lock().unwrap();
        let mut in_flight = self.retained_remote_pending.lock().unwrap();
        let mut delivered = self.retained_remote_peers.lock().unwrap();
        in_flight.retain(|topic_hash, peers| {
            if let Some(active_peers) = active.get(topic_hash) {
                peers.retain(|peer| active_peers.contains(peer));
                true
            } else {
                false
            }
        });
        delivered.retain(|topic_hash, peers| {
            if let Some(active_peers) = active.get(topic_hash) {
                peers.retain(|peer| active_peers.contains(peer));
                true
            } else {
                false
            }
        });

        let mut pending = Vec::new();
        for (topic_hash, samples) in retained.iter() {
            if samples.is_empty() {
                continue;
            }
            let Some(peers) = active.get(topic_hash) else {
                continue;
            };
            let sent = delivered.entry(*topic_hash).or_default();
            let pending_peers = in_flight.entry(*topic_hash).or_default();
            for peer in peers {
                if !sent.contains(peer) && pending_peers.insert(*peer) {
                    pending.push((
                        *peer,
                        *topic_hash,
                        samples.iter().cloned().collect::<Vec<_>>(),
                    ));
                }
            }
        }
        drop(delivered);
        drop(in_flight);
        drop(retained);

        for (peer, topic_hash, samples) in pending {
            let completion = transport.send_retained_history(peer, topic_hash, samples);
            let delivered = self.retained_remote_peers.clone();
            let in_flight = self.retained_remote_pending.clone();
            let retry = self.retained_remote_retry.clone();
            transport.spawn(async move {
                let succeeded = matches!(completion.await, Ok(Ok(())));
                let was_pending = {
                    let mut pending = in_flight.lock().unwrap();
                    let removed = if let Some(peers) = pending.get_mut(&topic_hash) {
                        let removed = peers.remove(&peer);
                        if peers.is_empty() {
                            pending.remove(&topic_hash);
                        }
                        removed
                    } else {
                        false
                    };
                    removed
                };
                if succeeded && was_pending {
                    delivered
                        .lock()
                        .unwrap()
                        .entry(topic_hash)
                        .or_default()
                        .insert(peer);
                } else if was_pending {
                    retry.store(true, Ordering::Release);
                }
            });
        }
    }

    /// Seed a cross-host route directly from the daemon's imported graph.
    ///
    /// A one-shot service client can send its request before the daemon has
    /// materialized the corresponding `remote_matches` entry. The remote node
    /// and endpoint metadata are already present at that point, so derive the
    /// route from the remote subscription instead of dropping the request into
    /// local SHM only. Regular topic matching remains daemon-driven.
    pub(crate) fn seed_remote_service_route(
        &self,
        topic_hash: TopicHash,
    ) -> Vec<(u64, u64, Vec<std::net::SocketAddr>)> {
        use crate::daemon::discovery_shm::{
            node_owned_slot_indices, node_subscribed_topics, topic_entry_qos_compatible,
        };
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let shm = match self.daemon_shm.as_ref() {
            Some(shm) => shm,
            None => {
                return Vec::new();
            }
        };
        let node_table = shm.node_table();
        let local = &node_table[self.daemon_slot];
        if local.state.load(Ordering::Acquire) != 2 {
            return Vec::new();
        }

        let local_pub = node_owned_slot_indices(node_table, self.daemon_slot)
            .into_iter()
            .flat_map(|slot| {
                let entry = &node_table[slot];
                entry.published_topics[..entry.inline_pub_count()].iter()
            })
            .find(|entry| entry.hash == topic_hash);
        let Some(local_pub) = local_pub else {
            return Vec::new();
        };

        let mut peers = Vec::new();
        for (remote_idx, remote) in node_table.iter().enumerate() {
            if remote.is_overflow()
                || remote.state.load(Ordering::Acquire) != 2
                || remote.node_id == self.node_id
                || remote.domain_id != local.domain_id
                || remote.daemon_origin == 0
            {
                continue;
            }

            if !node_subscribed_topics(node_table, remote_idx).any(|subscription| {
                subscription.hash == topic_hash
                    && topic_entry_qos_compatible(local_pub, subscription)
            }) {
                continue;
            }

            let addresses: Vec<SocketAddr> = remote.quic_addrs
                [..(remote.quic_addr_count as usize).min(remote.quic_addrs.len())]
                .iter()
                .map(|addr| SocketAddr::new(IpAddr::V4(Ipv4Addr::from(*addr)), remote.quic_port))
                .filter(|addr| addr.port() != 0 && !addr.ip().is_unspecified())
                .collect();
            if !addresses.is_empty() {
                peers.push((remote.node_id, remote.daemon_origin, addresses));
            }
        }

        for (peer_id, daemon_id, addresses) in &peers {
            if let Some(first) = addresses.first().copied() {
                self.known_addrs.write().unwrap().insert(*peer_id, first);
            }
            {
                let mut routes = self.remote_routes.lock().unwrap();
                let topic_routes = routes.entry(topic_hash).or_default();
                for address in addresses {
                    if !topic_routes.contains(address) {
                        topic_routes.push(*address);
                    }
                }
            }
            if let Some(ref qt) = self.quic_transport {
                qt.set_peer_daemon(*peer_id, *daemon_id);
                qt.set_peer_addrs(*peer_id, addresses.clone());
                if let Some(first) = addresses.first().copied() {
                    qt.connect_async(*peer_id, first);
                }
            }
        }
        peers
    }

    /// True when any local node in this domain subscribes to `topic_hash`.
    pub(crate) fn has_local_subscriber(&self, topic_hash: TopicHash) -> bool {
        let Some(shm) = self.daemon_shm.as_ref() else {
            return false;
        };
        shm.node_table().iter().any(|node| {
            node.state.load(Ordering::Acquire) == 2
                && node.daemon_origin == 0
                && node.domain_id == self.domain_id
                && node.subscribed_topics
                    [..(node.sub_count as usize).min(node.subscribed_topics.len())]
                    .iter()
                    .any(|subscription| subscription.hash == topic_hash)
        })
    }

    /// Remote daemon ids with a QoS-compatible subscription to `topic_hash`,
    /// plus whether any matching subscription requested RELIABLE QoS.
    pub(crate) fn direct_remote_hosts(&self, topic_hash: TopicHash) -> (Vec<u64>, bool) {
        use crate::daemon::discovery_shm::{
            node_published_topics, node_subscribed_topics, topic_entry_qos_compatible,
        };
        use std::collections::BTreeSet;

        let Some(shm) = self.daemon_shm.as_ref() else {
            return (Vec::new(), false);
        };
        let node_table = shm.node_table();
        let local = &node_table[self.daemon_slot];
        if local.state.load(Ordering::Acquire) != 2 {
            return (Vec::new(), false);
        }
        let Some(local_pub) = node_published_topics(node_table, self.daemon_slot)
            .find(|entry| entry.hash == topic_hash)
        else {
            return (Vec::new(), false);
        };
        let mut hosts = BTreeSet::new();
        let mut reliable = false;
        for (remote_idx, remote) in node_table.iter().enumerate() {
            if remote.is_overflow()
                || remote.state.load(Ordering::Acquire) != 2
                || remote.domain_id != local.domain_id
                || remote.daemon_origin == 0
            {
                continue;
            }
            for subscription in node_subscribed_topics(node_table, remote_idx) {
                if subscription.hash == topic_hash
                    && topic_entry_qos_compatible(local_pub, subscription)
                {
                    reliable |= subscription.qos_reliability == 1;
                    hosts.insert(remote.daemon_origin);
                }
            }
        }
        (hosts.into_iter().collect(), reliable)
    }

    /// True when the local publisher's topic has any remote subscriber route
    /// (cached QUIC route or live discovery-daemon match).
    pub(crate) fn has_remote_subscribers_for_topic(&self, topic_hash: TopicHash) -> bool {
        if self
            .remote_routes
            .lock()
            .unwrap()
            .get(&topic_hash)
            .is_some_and(|routes| !routes.is_empty())
        {
            return true;
        }
        if self.daemon_shm.is_none() {
            return false;
        }
        !self.direct_remote_hosts(topic_hash).0.is_empty()
    }

    /// Remote subscriber sessions that can receive `topic_hash` directly.
    ///
    /// A host is eligible only when it has no registered publisher for the same
    /// topic; that keeps the host broker from seeing locally injected samples
    /// as fresh local traffic. Reliable subscriptions are reported separately
    /// so the caller can keep them on the acknowledged broker path.
    pub(crate) fn direct_remote_sessions(
        &self,
        topic_hash: TopicHash,
    ) -> (Vec<crate::session::direct::DirectPeer>, bool) {
        use crate::daemon::discovery_shm::{
            node_published_topics, node_subscribed_topics, topic_entry_qos_compatible,
        };
        use crate::session::direct::DirectPeer;
        use std::collections::HashSet;

        let Some(shm) = self.daemon_shm.as_ref() else {
            return (Vec::new(), false);
        };
        let node_table = shm.node_table();
        let local = &node_table[self.daemon_slot];
        if local.state.load(Ordering::Acquire) != 2 {
            return (Vec::new(), false);
        }
        let Some(local_pub) = node_published_topics(node_table, self.daemon_slot)
            .find(|entry| entry.hash == topic_hash)
        else {
            return (Vec::new(), false);
        };

        let mut publishing_hosts = HashSet::new();
        for (remote_idx, remote) in node_table.iter().enumerate() {
            if remote.state.load(Ordering::Acquire) == 2
                && remote.daemon_origin != 0
                && remote.domain_id == local.domain_id
                && node_published_topics(node_table, remote_idx)
                    .any(|entry| entry.hash == topic_hash)
            {
                publishing_hosts.insert(remote.daemon_origin);
            }
        }

        let mut peers = Vec::new();
        let mut reliable = false;
        for (remote_idx, remote) in node_table.iter().enumerate() {
            if remote.is_overflow()
                || remote.state.load(Ordering::Acquire) != 2
                || remote.domain_id != local.domain_id
                || remote.daemon_origin == 0
                || publishing_hosts.contains(&remote.daemon_origin)
            {
                continue;
            }
            let mut matching = false;
            for subscription in node_subscribed_topics(node_table, remote_idx) {
                if subscription.hash == topic_hash
                    && topic_entry_qos_compatible(local_pub, subscription)
                {
                    matching = true;
                    reliable |= subscription.qos_reliability == 1;
                }
            }
            if !matching {
                continue;
            }
            let enclave_end = remote
                .node_enclave
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(remote.node_enclave.len());
            let enclave = std::str::from_utf8(&remote.node_enclave[..enclave_end])
                .unwrap_or("/")
                .to_string();
            peers.push(DirectPeer {
                host: remote.daemon_origin,
                node_id: remote.node_id,
                enclave,
                addrs: remote.quic_addrs
                    [..(remote.quic_addr_count as usize).min(remote.quic_addrs.len())]
                    .to_vec(),
                port: remote.quic_port,
            });
        }
        (peers, reliable)
    }

    /// True when any node registered with this discovery daemon subscribes to
    /// `topic_hash`.
    ///
    /// Such a node is reachable over the local SHM ring, so a service request
    /// with no cross-host route is still delivered locally and must not be
    /// treated as an undispatched remote request.
    pub(crate) fn has_local_service_subscriber(&self, topic_hash: TopicHash) -> bool {
        let shm = match self.daemon_shm.as_ref() {
            Some(shm) => shm,
            None => {
                return false;
            }
        };
        let node_table = shm.node_table();
        node_table.iter().any(|node| {
            node.state.load(Ordering::Acquire) == 2
                && node.daemon_origin == 0
                && node.domain_id == self.domain_id
                && node.subscribed_topics
                    [..(node.sub_count as usize).min(node.subscribed_topics.len())]
                    .iter()
                    .any(|subscription| subscription.hash == topic_hash)
        })
    }

    /// Resolve the cross-host peers for a service request topic, retrying
    /// briefly when the daemon snapshot is momentarily inconsistent.
    ///
    /// The daemon republishes the local node's graph asynchronously, so a
    /// single `seed_remote_service_route` call can observe an empty route for
    /// one request while the next succeeds. Retrying absorbs that window. When
    /// the topic also has no local subscriber, the request is genuinely
    /// cross-host, so an unresolved route is returned empty for the caller to
    /// report rather than being silently dropped.
    pub(crate) fn resolve_service_request_peers(
        &self,
        topic_hash: TopicHash,
    ) -> Vec<(u64, u64, Vec<std::net::SocketAddr>)> {
        const RETRIES: usize = 10;
        const RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(1);

        let peers = self.seed_remote_service_route(topic_hash);
        if !peers.is_empty() || self.has_local_service_subscriber(topic_hash) {
            return peers;
        }

        for _ in 0..RETRIES {
            std::thread::sleep(RETRY_DELAY);
            self.sync_daemon_matches();
            let peers = self.seed_remote_service_route(topic_hash);
            if !peers.is_empty() {
                return peers;
            }
        }

        Vec::new()
    }

    /// Resolve the remote subscribers of a locally published topic directly
    /// from the discovery daemon's node table.
    ///
    /// This scans live remote subscriptions rather than the process-local
    /// `remote_routes` cache or the per-node `remote_matches` snapshot, both of
    /// which are republished asynchronously and can be empty while the daemon
    /// already knows about a subscriber. Deciding the send from them silently
    /// skipped the remote publication. Peers are also registered with the QUIC
    /// transport so the first send can connect.
    pub(crate) fn daemon_remote_topic_routes(
        &self,
        topic_hash: TopicHash,
    ) -> Vec<(u64, std::net::SocketAddr)> {
        use crate::daemon::discovery_shm::{
            node_published_topics, node_subscribed_topics, topic_entry_qos_compatible,
        };
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let shm = match self.daemon_shm.as_ref() {
            Some(shm) => shm,
            None => {
                return Vec::new();
            }
        };
        let node_table = shm.node_table();
        let local = &node_table[self.daemon_slot];
        if local.state.load(Ordering::Acquire) != 2 {
            return Vec::new();
        }
        let Some(local_pub) = node_published_topics(node_table, self.daemon_slot)
            .find(|entry| entry.hash == topic_hash)
        else {
            return Vec::new();
        };

        let mut routes: Vec<(u64, u64, SocketAddr)> = Vec::new();
        for (remote_idx, remote) in node_table.iter().enumerate() {
            if remote.is_overflow()
                || remote.state.load(Ordering::Acquire) != 2
                || remote.node_id == self.node_id
                || remote.domain_id != local.domain_id
                || remote.daemon_origin == 0
            {
                continue;
            }
            if !node_subscribed_topics(node_table, remote_idx).any(|subscription| {
                subscription.hash == topic_hash
                    && topic_entry_qos_compatible(local_pub, subscription)
            }) {
                continue;
            }
            let addr = remote.quic_addrs
                [..(remote.quic_addr_count as usize).min(remote.quic_addrs.len())]
                .iter()
                .map(|addr| SocketAddr::new(IpAddr::V4(Ipv4Addr::from(*addr)), remote.quic_port))
                .find(|addr| addr.port() != 0 && !addr.ip().is_unspecified());
            if let Some(addr) = addr {
                routes.push((remote.node_id, remote.daemon_origin, addr));
            }
        }

        for (peer_id, daemon_id, addr) in &routes {
            if let Some(ref qt) = self.quic_transport {
                qt.set_peer_daemon(*peer_id, *daemon_id);
                qt.connect_async(*peer_id, *addr);
            }
        }
        routes
            .into_iter()
            .map(|(peer_id, _, addr)| (peer_id, addr))
            .collect()
    }

    fn daemon_topic_entry(
        &self,
        topic_hash: u64,
        topic_name: &str,
        topic_type: &str,
        qos: &QosProfile,
        gid: [u8; 16],
        dds: &crate::types::DdsEndpointMetadata,
    ) -> crate::daemon::discovery_shm::TopicEntry {
        use crate::daemon::discovery_shm::{
            MAX_NODE_NAME_LEN, MAX_NODE_NS_LEN, MAX_TOPIC_NAME_LEN, MAX_TOPIC_TYPE_LEN,
        };
        let mut name_buf = [0u8; MAX_TOPIC_NAME_LEN];
        let name_bytes = topic_name.as_bytes();
        let copy_len = name_bytes.len().min(MAX_TOPIC_NAME_LEN - 1);
        name_buf[..copy_len].copy_from_slice(&name_bytes[..copy_len]);
        let mut type_buf = [0u8; MAX_TOPIC_TYPE_LEN];
        let type_bytes = topic_type.as_bytes();
        let copy_len = type_bytes.len().min(MAX_TOPIC_TYPE_LEN - 1);
        type_buf[..copy_len].copy_from_slice(&type_bytes[..copy_len]);
        let owner_name = self.graph_cache.node_name.read().unwrap().clone();
        let mut node_name_buf = [0u8; MAX_NODE_NAME_LEN];
        let node_name_bytes = owner_name.as_bytes();
        let copy_len = node_name_bytes.len().min(MAX_NODE_NAME_LEN - 1);
        node_name_buf[..copy_len].copy_from_slice(&node_name_bytes[..copy_len]);
        let owner_ns = self.graph_cache.node_namespace.read().unwrap().clone();
        let mut node_ns_buf = [0u8; MAX_NODE_NS_LEN];
        let node_ns_bytes = owner_ns.as_bytes();
        let copy_len = node_ns_bytes.len().min(MAX_NODE_NS_LEN - 1);
        node_ns_buf[..copy_len].copy_from_slice(&node_ns_bytes[..copy_len]);
        let (
            rel,
            dur,
            hist_kind,
            hist_depth,
            dl_sec,
            dl_nsec,
            ls_sec,
            ls_nsec,
            liv,
            ll_sec,
            ll_nsec,
        ) = Self::qos_to_entry_fields(qos);
        let mut entry = crate::daemon::discovery_shm::TopicEntry {
            hash: topic_hash,
            type_hash: 0,
            qos_reliability: rel,
            qos_durability: dur,
            qos_history_kind: hist_kind,
            qos_history_depth: hist_depth,
            qos_deadline_sec: dl_sec,
            qos_deadline_nsec: dl_nsec,
            qos_lifespan_sec: ls_sec,
            qos_lifespan_nsec: ls_nsec,
            qos_liveliness: liv,
            qos_liveliness_lease_sec: ll_sec,
            qos_liveliness_lease_nsec: ll_nsec,
            topic_name: name_buf,
            topic_type: type_buf,
            node_name: node_name_buf,
            node_namespace: node_ns_buf,
            gid,
            ..Default::default()
        };
        if let Err(error) = entry.set_dds_partitions(&dds.partitions) {
            eprintln!("[rmw_qaxon] endpoint DDS partition metadata omitted (fail closed): {error}");
            entry.clear_dds_metadata();
        }
        if let Err(error) = entry.set_dds_data_tags(&dds.data_tags) {
            eprintln!("[rmw_qaxon] endpoint DDS data-tag metadata omitted (fail closed): {error}");
            entry.clear_dds_metadata();
        }
        entry
    }

    /// Claim a spare node-table slot and initialize it as an overflow slot for
    /// this session's primary slot. Returns its index, or None when the table
    /// has no free slots.
    fn claim_daemon_overflow_slot(
        &self,
        shm: &crate::daemon::discovery_shm::ShmDiscovery,
    ) -> Option<usize> {
        use crate::daemon::discovery_shm::SlotState;
        let primary = self.daemon_slot;
        let metadata = {
            let table = shm.node_table();
            let entry = table.get(primary)?;
            (
                entry.node_id,
                entry.domain_id,
                entry.pid,
                entry.proc_starttime,
                entry.quic_port,
                entry.quic_addr_count,
                entry.quic_addrs,
                entry.daemon_origin,
                entry.last_seen_secs,
                entry.node_name,
                entry.node_namespace,
                entry.node_enclave,
            )
        };
        let slot = shm.claim_free_slot()?;
        {
            let table = shm.node_table_mut();
            let entry = &mut table[slot];
            entry.clear();
            let (
                node_id,
                domain_id,
                pid,
                proc_starttime,
                quic_port,
                quic_addr_count,
                quic_addrs,
                daemon_origin,
                last_seen_secs,
                node_name,
                node_namespace,
                node_enclave,
            ) = metadata;
            entry.node_id = node_id;
            entry.domain_id = domain_id;
            entry.pid = pid;
            entry.proc_starttime = proc_starttime;
            entry.quic_port = quic_port;
            entry.quic_addr_count = quic_addr_count;
            entry.quic_addrs = quic_addrs;
            entry.daemon_origin = daemon_origin;
            entry.last_seen_secs = last_seen_secs;
            entry.node_name = node_name;
            entry.node_namespace = node_namespace;
            entry.node_enclave = node_enclave;
            entry.overflow_of = (primary + 1) as u32;
            entry
                .state
                .store(SlotState::Active as u8, Ordering::Release);
        }
        Some(slot)
    }

    fn registration_slot_for(
        &self,
        shm: &crate::daemon::discovery_shm::ShmDiscovery,
        published: bool,
    ) -> Option<usize> {
        use crate::daemon::discovery_shm::{node_owned_slot_indices, MAX_TOPICS_PER_NODE};
        {
            let table = shm.node_table();
            for slot in node_owned_slot_indices(table, self.daemon_slot) {
                let entry = &table[slot];
                let count = if published {
                    entry.pub_count
                } else {
                    entry.sub_count
                } as usize;
                if count < MAX_TOPICS_PER_NODE {
                    return Some(slot);
                }
            }
        }
        self.claim_daemon_overflow_slot(shm)
    }

    /// Register a published topic with the local discovery daemon.
    pub fn register_published_topic_with_daemon(
        &self,
        topic_hash: u64,
        topic_name: &str,
        topic_type: &str,
        qos: &QosProfile,
    ) {
        self.register_published_topic_with_daemon_gid(
            topic_hash, topic_name, topic_type, qos, [0u8; 16],
        );
    }

    /// Register a published topic together with its endpoint GID.
    pub fn register_published_topic_with_daemon_gid(
        &self,
        topic_hash: u64,
        topic_name: &str,
        topic_type: &str,
        qos: &QosProfile,
        gid: [u8; 16],
    ) {
        use crate::daemon::discovery_shm::{futex_wake, MAX_TOPICS_PER_NODE};
        let _registration_guard = lock_daemon_registration();
        let Some(ref shm) = self.daemon_shm else {
            return;
        };
        let Some(slot) = self.registration_slot_for(shm, true) else {
            eprintln!(
                "[rmw_qaxon] discovery node table is full; dropping published topic {topic_name}"
            );
            return;
        };
        let dds = self
            .graph_cache
            .publisher_dds(topic_hash, gid)
            .or_else(|| self.default_dds_metadata().ok())
            .unwrap_or_default();
        let entry = self.daemon_topic_entry(topic_hash, topic_name, topic_type, qos, gid, &dds);
        {
            let table = shm.node_table_mut();
            let target = &mut table[slot];
            let count = (target.pub_count as usize).min(MAX_TOPICS_PER_NODE);
            if count >= MAX_TOPICS_PER_NODE {
                return;
            }
            target.published_topics[count] = entry;
            target.pub_count = (count + 1) as u32;
        }
        shm.header().generation.fetch_add(1, Ordering::Release);
        futex_wake(&shm.header().generation);
    }

    /// Register a subscribed topic with the local discovery daemon.
    pub fn register_subscribed_topic_with_daemon(
        &self,
        topic_hash: u64,
        topic_name: &str,
        topic_type: &str,
        qos: &QosProfile,
    ) {
        self.register_subscribed_topic_with_daemon_gid(
            topic_hash, topic_name, topic_type, qos, [0u8; 16],
        );
    }

    /// Register a subscribed topic together with its endpoint GID.
    pub fn register_subscribed_topic_with_daemon_gid(
        &self,
        topic_hash: u64,
        topic_name: &str,
        topic_type: &str,
        qos: &QosProfile,
        gid: [u8; 16],
    ) {
        use crate::daemon::discovery_shm::{futex_wake, MAX_TOPICS_PER_NODE};
        let _registration_guard = lock_daemon_registration();
        let Some(ref shm) = self.daemon_shm else {
            return;
        };
        let Some(slot) = self.registration_slot_for(shm, false) else {
            eprintln!(
                "[rmw_qaxon] discovery node table is full; dropping subscribed topic {topic_name}"
            );
            return;
        };
        let dds = self
            .graph_cache
            .subscription_dds(topic_hash, gid)
            .or_else(|| self.default_dds_metadata().ok())
            .unwrap_or_default();
        let entry = self.daemon_topic_entry(topic_hash, topic_name, topic_type, qos, gid, &dds);
        {
            let table = shm.node_table_mut();
            let target = &mut table[slot];
            let count = (target.sub_count as usize).min(MAX_TOPICS_PER_NODE);
            if count >= MAX_TOPICS_PER_NODE {
                return;
            }
            target.subscribed_topics[count] = entry;
            target.sub_count = (count + 1) as u32;
        }
        shm.header().generation.fetch_add(1, Ordering::Release);
        futex_wake(&shm.header().generation);
    }

    /// Unregister a published topic from the local discovery daemon.
    ///
    /// Compacts the slot so repeated create/destroy cycles do not exhaust the
    /// topic table or inflate publisher counts. Empty overflow slots are
    /// released back to the node table.
    pub fn unregister_published_topic_from_daemon(&self, topic_hash: u64) {
        use crate::daemon::discovery_shm::{futex_wake, node_owned_slot_indices, TopicEntry};
        let _registration_guard = lock_daemon_registration();
        let Some(ref shm) = self.daemon_shm else {
            return;
        };
        let slots = node_owned_slot_indices(shm.node_table(), self.daemon_slot);
        let mut changed = false;
        for slot in slots {
            let table = shm.node_table_mut();
            let entry = &mut table[slot];
            let count = (entry.pub_count as usize).min(entry.published_topics.len());
            if count == 0 {
                continue;
            }
            let Some(pos) = entry.published_topics[..count]
                .iter()
                .position(|t| t.hash == topic_hash)
            else {
                continue;
            };
            for i in pos..count - 1 {
                entry.published_topics[i] = entry.published_topics[i + 1];
            }
            entry.published_topics[count - 1] = TopicEntry::default();
            entry.pub_count = (count - 1) as u32;
            if slot != self.daemon_slot && entry.pub_count == 0 && entry.sub_count == 0 {
                entry.clear();
            }
            changed = true;
            break;
        }
        if changed {
            shm.header().generation.fetch_add(1, Ordering::Release);
            futex_wake(&shm.header().generation);
        }
    }

    /// Unregister a subscribed topic from the local discovery daemon.
    pub fn unregister_subscribed_topic_from_daemon(&self, topic_hash: u64) {
        use crate::daemon::discovery_shm::{futex_wake, node_owned_slot_indices, TopicEntry};
        let _registration_guard = lock_daemon_registration();
        let Some(ref shm) = self.daemon_shm else {
            return;
        };
        let slots = node_owned_slot_indices(shm.node_table(), self.daemon_slot);
        let mut changed = false;
        for slot in slots {
            let table = shm.node_table_mut();
            let entry = &mut table[slot];
            let count = (entry.sub_count as usize).min(entry.subscribed_topics.len());
            if count == 0 {
                continue;
            }
            let Some(pos) = entry.subscribed_topics[..count]
                .iter()
                .position(|t| t.hash == topic_hash)
            else {
                continue;
            };
            for i in pos..count - 1 {
                entry.subscribed_topics[i] = entry.subscribed_topics[i + 1];
            }
            entry.subscribed_topics[count - 1] = TopicEntry::default();
            entry.sub_count = (count - 1) as u32;
            if slot != self.daemon_slot && entry.pub_count == 0 && entry.sub_count == 0 {
                entry.clear();
            }
            changed = true;
            break;
        }
        if changed {
            shm.header().generation.fetch_add(1, Ordering::Release);
            futex_wake(&shm.header().generation);
        }
    }

    fn qos_to_entry_fields(
        qos: &QosProfile,
    ) -> (u8, u8, u8, i32, u32, u32, u32, u32, u8, u32, u32) {
        use crate::types::{Durability, HistoryKind, Liveliness, Reliability};
        let rel = match qos.reliability {
            Reliability::BestEffort => 0u8,
            Reliability::Reliable => 1u8,
        };
        let dur = match qos.durability {
            Durability::Volatile => 0u8,
            Durability::TransientLocal => 1u8,
        };
        let (hist_kind, hist_depth) = match qos.history {
            HistoryKind::KeepLast { depth } => (1u8, depth as i32),
            HistoryKind::KeepAll => (0u8, -1i32),
        };
        fn duration_to_entry_fields(duration: Option<std::time::Duration>) -> (u32, u32) {
            duration
                .map(|d| (d.as_secs().min(u32::MAX as u64) as u32, d.subsec_nanos()))
                .unwrap_or((0, 0))
        }

        let (dl_sec, dl_nsec) = duration_to_entry_fields(qos.deadline);
        let (ls_sec, ls_nsec) = duration_to_entry_fields(qos.lifespan);
        let liv = match qos.liveliness {
            Liveliness::Automatic => 0u8,
            Liveliness::ManualByTopic => 1u8,
            Liveliness::ManualByParticipant => 2u8,
            Liveliness::Unknown => 0u8,
        };
        let (ll_sec, ll_nsec) = duration_to_entry_fields(qos.liveliness_lease_duration);
        (
            rel, dur, hist_kind, hist_depth, dl_sec, dl_nsec, ls_sec, ls_nsec, liv, ll_sec, ll_nsec,
        )
    }

    #[allow(clippy::too_many_arguments)] // Decodes the fixed shared-memory QoS layout.
    pub(crate) fn entry_fields_to_qos(
        rel: u8,
        dur: u8,
        hist_kind: u8,
        hist_depth: i32,
        dl_sec: u32,
        dl_nsec: u32,
        ls_sec: u32,
        ls_nsec: u32,
        liv: u8,
        ll_sec: u32,
        ll_nsec: u32,
    ) -> QosProfile {
        use crate::types::{Durability, HistoryKind, Liveliness, Reliability};
        let mut qos = QosProfile::default_command();
        qos.reliability = if rel == 0 {
            Reliability::BestEffort
        } else {
            Reliability::Reliable
        };
        qos.durability = if dur == 0 {
            Durability::Volatile
        } else {
            Durability::TransientLocal
        };
        qos.history = if hist_kind == 0 {
            HistoryKind::KeepAll
        } else {
            HistoryKind::KeepLast {
                depth: if hist_depth <= 0 {
                    10
                } else {
                    hist_depth as usize
                },
            }
        };
        qos.deadline = if dl_sec == 0 && dl_nsec == 0 {
            None
        } else {
            Some(Self::entry_duration(dl_sec as u64, dl_nsec))
        };
        qos.lifespan = if ls_sec == 0 && ls_nsec == 0 {
            None
        } else {
            Some(Self::entry_duration(ls_sec as u64, ls_nsec))
        };
        qos.liveliness = match liv {
            1 => Liveliness::ManualByTopic,
            2 => Liveliness::ManualByParticipant,
            _ => Liveliness::Automatic,
        };
        qos.liveliness_lease_duration = if ll_sec == 0 && ll_nsec == 0 {
            None
        } else {
            Some(Self::entry_duration(ll_sec as u64, ll_nsec))
        };
        qos
    }

    /// Build a `Duration` from daemon-recorded seconds/nanoseconds.
    ///
    /// The wire fields are written by remote peers; `Duration::new` panics on
    /// a nanoseconds value >= 1e9, so normalize instead of trusting the field.
    fn entry_duration(sec: u64, nsec: u32) -> std::time::Duration {
        let carry = u64::from(nsec / 1_000_000_000);
        std::time::Duration::new(sec.saturating_add(carry), nsec % 1_000_000_000)
    }

    pub fn set_daemon_shm(
        &mut self,
        shm: crate::daemon::discovery_shm::ShmDiscovery,
        slot: usize,
        include_all_domains: bool,
    ) {
        self.daemon_shm = Some(shm);
        self.daemon_slot = slot;
        self.owns_daemon_slot = true;
        self.include_all_domains = include_all_domains;
    }

    /// Attach a discovery mapping for graph queries without claiming its slot.
    /// The daemon uses this so a live session's slot is never overwritten by
    /// the daemon's own query-only `Session`.
    pub fn set_daemon_shm_observer(
        &mut self,
        shm: crate::daemon::discovery_shm::ShmDiscovery,
        slot: usize,
        include_all_domains: bool,
    ) {
        self.daemon_shm = Some(shm);
        self.daemon_slot = slot;
        self.owns_daemon_slot = false;
        self.include_all_domains = include_all_domains;
    }

    /// Borrow the already-mapped discovery segment.
    ///
    /// Graph queries used to call `ShmDiscovery::open` here, which re-mmaps
    /// the full multi-megabyte segment (and unmaps it on drop) for every
    /// query. The session mapped it at registration and keeps it alive.
    pub(crate) fn daemon_shm_view(&self) -> Option<&crate::daemon::discovery_shm::ShmDiscovery> {
        self.daemon_shm.as_ref()
    }

    /// Unregister from the local discovery daemon on shutdown.
    pub fn unregister_from_daemon(&self) {
        if !self.owns_daemon_slot {
            return;
        }
        if let Some(ref shm) = self.daemon_shm {
            use crate::daemon::discovery_shm::{futex_wake, node_owned_slot_indices};
            let _registration_guard = lock_daemon_registration();
            let mut slots = node_owned_slot_indices(shm.node_table(), self.daemon_slot);
            let extra: Vec<usize> = self
                .node_identity_slots
                .lock()
                .unwrap()
                .iter()
                .map(|(_, _, slot)| *slot)
                .collect();
            slots.extend(extra);
            {
                let table = shm.node_table_mut();
                for slot in slots {
                    if let Some(entry) = table.get_mut(slot) {
                        entry.state.store(3, Ordering::Release); // Leaving
                    }
                }
            }
            shm.header().generation.fetch_add(1, Ordering::Release);
            futex_wake(&shm.header().generation);
        }
    }

    /// Keep one extra active discovery slot for every live local node other
    /// than the identity currently advertised in the primary/overflow slots.
    /// The caller must hold `DAEMON_REGISTRATION_LOCK`. Returns true when any
    /// discovery slot changed.
    fn sync_node_identity_slots_locked(
        &self,
        shm: &crate::daemon::discovery_shm::ShmDiscovery,
        advertised_name: &str,
        advertised_ns: &str,
        update_primary: bool,
    ) -> bool {
        use crate::daemon::discovery_shm::{
            futex_wake, node_owned_slot_indices, MAX_ENCLAVE_LEN, MAX_NODE_NAME_LEN,
            MAX_NODE_NS_LEN,
        };
        let live = self.live_node_names.lock().unwrap().clone();
        let enclave = self.graph_cache.enclave.read().unwrap().clone();
        let mut changed = false;

        if update_primary {
            let slots = node_owned_slot_indices(shm.node_table(), self.daemon_slot);
            let mut name_buf = [0u8; MAX_NODE_NAME_LEN];
            let name_bytes = advertised_name.as_bytes();
            let copy = name_bytes.len().min(MAX_NODE_NAME_LEN - 1);
            name_buf[..copy].copy_from_slice(&name_bytes[..copy]);
            let mut ns_buf = [0u8; MAX_NODE_NS_LEN];
            let ns_bytes = advertised_ns.as_bytes();
            let copy = ns_bytes.len().min(MAX_NODE_NS_LEN - 1);
            ns_buf[..copy].copy_from_slice(&ns_bytes[..copy]);
            {
                let table = shm.node_table_mut();
                for slot in slots {
                    let entry = &mut table[slot];
                    if entry.node_name != name_buf || entry.node_namespace != ns_buf {
                        entry.node_name = name_buf;
                        entry.node_namespace = ns_buf;
                        changed = true;
                    }
                }
            }
        }

        // Desired extra identity slots: every live node except the one
        // advertised in the primary slot.
        let mut wanted: Vec<(String, String)> = Vec::new();
        for (name, ns) in live {
            if name.is_empty() {
                continue;
            }
            if name == advertised_name && ns == advertised_ns {
                continue;
            }
            let pair = (name, ns);
            if !wanted.contains(&pair) {
                wanted.push(pair);
            }
        }

        let mut identities = self.node_identity_slots.lock().unwrap();
        // Release slots for nodes that are now primary, unregistered, or empty.
        let mut kept: Vec<(String, String, usize)> = Vec::new();
        let mut to_free = Vec::new();
        for (name, ns, slot_index) in identities.drain(..) {
            let pair_wanted = wanted
                .iter()
                .any(|(want_name, want_ns)| want_name == &name && want_ns == &ns);
            let valid = pair_wanted
                && slot_index != self.daemon_slot
                && slot_index < shm.node_table().len();
            if valid {
                kept.push((name, ns, slot_index));
            } else {
                to_free.push(slot_index);
            }
        }
        if !to_free.is_empty() {
            let table = shm.node_table_mut();
            for slot_index in to_free {
                if let Some(entry) = table.get_mut(slot_index) {
                    if entry.state.load(Ordering::Acquire) != 0 {
                        entry.state.store(3, Ordering::Release); // Leaving
                        changed = true;
                    }
                }
            }
        }

        // Metadata copied from the primary session slot.
        let primary_meta = {
            let table = shm.node_table();
            let primary = &table[self.daemon_slot];
            (
                primary.domain_id,
                primary.pid,
                primary.proc_starttime,
                primary.quic_port,
                primary.quic_addr_count,
                primary.quic_addrs,
                primary.state.load(Ordering::Acquire),
                primary.last_seen_secs,
            )
        };
        let mut enclave_buf = [0u8; MAX_ENCLAVE_LEN];
        let bytes = enclave.as_bytes();
        let copy = bytes.len().min(MAX_ENCLAVE_LEN - 1);
        enclave_buf[..copy].copy_from_slice(&bytes[..copy]);

        for (name, ns) in wanted {
            if kept.iter().any(|(n, s, _)| n == &name && s == &ns) {
                // Refresh the enclave on an existing identity slot.
                if let Some((_, _, slot_index)) =
                    kept.iter().find(|(n, s, _)| n == &name && s == &ns)
                {
                    let table = shm.node_table_mut();
                    if let Some(entry) = table.get_mut(*slot_index) {
                        if entry.node_enclave != enclave_buf {
                            entry.node_enclave = enclave_buf;
                            changed = true;
                        }
                    }
                }
                continue;
            }
            let Some(slot_index) = shm.claim_free_slot() else {
                eprintln!(
                    "[rmw_qaxon] discovery node table is full; cannot publish node identity {name}"
                );
                continue;
            };
            let seq = self.next_node_identity_seq.fetch_add(1, Ordering::Relaxed);
            let identity_node_id = identity_node_id(self.node_id, seq);
            let mut name_buf = [0u8; MAX_NODE_NAME_LEN];
            let copy = name.len().min(MAX_NODE_NAME_LEN - 1);
            name_buf[..copy].copy_from_slice(&name.as_bytes()[..copy]);
            let mut ns_buf = [0u8; MAX_NODE_NS_LEN];
            let copy = ns.len().min(MAX_NODE_NS_LEN - 1);
            ns_buf[..copy].copy_from_slice(&ns.as_bytes()[..copy]);
            {
                let table = shm.node_table_mut();
                let entry = &mut table[slot_index];
                entry.clear();
                entry.domain_id = primary_meta.0;
                entry.pid = primary_meta.1;
                entry.proc_starttime = primary_meta.2;
                entry.quic_port = primary_meta.3;
                entry.quic_addr_count = primary_meta.4;
                entry.quic_addrs = primary_meta.5;
                entry.daemon_origin = 0;
                entry.last_seen_secs = primary_meta.7;
                entry.node_id = identity_node_id;
                entry.node_name = name_buf;
                entry.node_namespace = ns_buf;
                entry.node_enclave = enclave_buf;
                entry.overflow_of = 0;
                entry
                    .state
                    .store(if primary_meta.6 == 2 { 2 } else { 1 }, Ordering::Release);
            }
            kept.push((name, ns, slot_index));
            changed = true;
        }
        *identities = kept;
        if changed {
            shm.header().generation.fetch_add(1, Ordering::Release);
            futex_wake(&shm.header().generation);
        }
        changed
    }

    /// Set the human-readable node name and namespace for graph introspection.
    ///
    /// An empty name clears the session's node identity so a context that has
    /// destroyed all of its nodes no longer advertises a ghost node.
    pub fn set_node_name(&self, name: &str, namespace_: &str) {
        let ns = if namespace_.is_empty() {
            "/"
        } else {
            namespace_
        };
        let full_name = if name.is_empty() {
            String::new()
        } else if ns == "/" {
            name.to_string()
        } else {
            format!("{}/{}", ns.trim_end_matches('/'), name)
        };
        *self.graph_cache.node_name.write().unwrap() = name.to_string();
        *self.graph_cache.node_namespace.write().unwrap() = ns.to_string();
        *self.node_name_shared.write().unwrap() = full_name;
        if self.owns_daemon_slot {
            if let Some(ref shm) = self.daemon_shm {
                let live = self.live_node_names.lock().unwrap().clone();
                let discovery_matches_live = live.is_empty()
                    || live
                        .iter()
                        .any(|(live_name, live_ns)| live_name == name && live_ns == ns);
                if discovery_matches_live {
                    let _registration_guard = lock_daemon_registration();
                    self.sync_node_identity_slots_locked(shm, name, ns, true);
                }
            }
        }
        self.signal_graph_eventfds();
    }

    /// Validate and install the SROS2 keystore policy for this enclave before
    /// publishing its identity to the graph. Fails closed on missing/malformed
    /// keystore artifacts or governance that allows unauthenticated access.
    pub fn set_enclave_checked(&self, enclave: &str) -> Result<(), String> {
        let enclave = if enclave.is_empty() { "/" } else { enclave };
        if let Some(keystore) = crate::security_config::Keystore::from_env()? {
            self.set_enclave_with_keystore(enclave, keystore)?;
        } else {
            *self.security_policy.write().unwrap() = None;
            self.security_active
                .store(false, std::sync::atomic::Ordering::Release);
            self.set_enclave(enclave);
        }
        Ok(())
    }

    /// Install an explicit keystore policy (used by tests and embedders).
    pub fn set_enclave_with_keystore(
        &self,
        enclave: &str,
        keystore: Arc<crate::security_config::Keystore>,
    ) -> Result<(), String> {
        let enclave = if enclave.is_empty() { "/" } else { enclave };
        let policy = keystore.load_enclave(enclave, self.domain_id)?;
        *self.security_policy.write().unwrap() = Some(Arc::new(policy));
        self.security_active
            .store(true, std::sync::atomic::Ordering::Release);
        self.set_enclave(enclave);
        Ok(())
    }

    pub(crate) fn security_policy(&self) -> Option<Arc<crate::security_config::EnclavePolicy>> {
        if !self.security_active.load(Ordering::Acquire) {
            return None;
        }
        self.security_policy.read().unwrap().clone()
    }

    pub(crate) fn graph_topic_visible(&self, topic_name: &str) -> bool {
        self.security_policy()
            .is_none_or(|policy| policy.is_topic_visible(topic_name))
    }

    pub(crate) fn graph_service_visible(&self, service_name: &str) -> bool {
        self.security_policy()
            .is_none_or(|policy| policy.is_service_visible(service_name))
    }

    pub(crate) fn audit_permission_denied(&self, direction: AclDirection, target: &str) {
        let enclave = self.graph_cache.enclave.read().unwrap().clone();
        let action = match direction {
            AclDirection::Publish => "publish",
            AclDirection::Subscribe => "subscribe",
        };
        crate::security_config::audit_event(
            "permission_denied",
            &format!("enclave '{enclave}' {action} denied for '{target}'"),
        );
    }

    /// Enclave/creator metadata for a newly created local ring.
    pub(crate) fn ring_creator_for(
        &self,
        direction: AclDirection,
    ) -> Option<(String, AclDirection)> {
        self.security_policy()
            .map(|policy| (policy.enclave.clone(), direction))
    }

    /// Enforce enclave permission on both ring creator and attaching endpoint.
    ///
    /// With a keystore active, legacy untagged rings and rings created by an
    /// enclave without permission for the topic are rejected. This is what
    /// prevents same-user processes in different enclaves from sharing a ring
    /// by guessing its name.
    pub(crate) fn validate_ring_security(
        &self,
        pubsub: &crate::local::LocalPubSub,
        label: &str,
        direction: AclDirection,
    ) -> Result<(), String> {
        let Some(policy) = self.security_policy() else {
            return Ok(());
        };
        let creator_enclave = pubsub.creator_enclave();
        let Some(creator_direction) = pubsub.creator_direction() else {
            let detail = format!("access denied: untagged shared-memory ring for '{label}'");
            self.audit_permission_denied(direction, &detail);
            return Err(detail);
        };
        if creator_enclave.is_empty() {
            let detail = format!("access denied: untagged shared-memory ring for '{label}'");
            self.audit_permission_denied(direction, &detail);
            return Err(detail);
        }
        if !policy.enclave_allows_label(&creator_enclave, label, creator_direction) {
            let detail = format!(
                "access denied: ring creator enclave '{creator_enclave}' is not permitted for '{label}'"
            );
            self.audit_permission_denied(direction, &detail);
            return Err(detail);
        }
        if !policy.enclave_allows_label(&policy.enclave, label, direction) {
            let detail = format!(
                "access denied: enclave '{}' is not permitted for '{label}'",
                policy.enclave
            );
            self.audit_permission_denied(direction, &detail);
            return Err(detail);
        }
        Ok(())
    }

    /// Set the security enclave shared by nodes in this session/context and
    /// publish it to the local discovery table.
    pub fn set_enclave(&self, enclave: &str) {
        let enclave = if enclave.is_empty() { "/" } else { enclave };
        *self.graph_cache.enclave.write().unwrap() = enclave.to_string();
        if self.owns_daemon_slot {
            if let Some(ref shm) = self.daemon_shm {
                use crate::daemon::discovery_shm::{
                    futex_wake, node_owned_slot_indices, MAX_ENCLAVE_LEN,
                };
                let _registration_guard = lock_daemon_registration();
                let mut slots = node_owned_slot_indices(shm.node_table(), self.daemon_slot);
                slots.extend(
                    self.node_identity_slots
                        .lock()
                        .unwrap()
                        .iter()
                        .map(|(_, _, slot)| *slot),
                );
                let mut buf = [0u8; MAX_ENCLAVE_LEN];
                let bytes = enclave.as_bytes();
                let copy = bytes.len().min(MAX_ENCLAVE_LEN - 1);
                buf[..copy].copy_from_slice(&bytes[..copy]);
                {
                    let table = shm.node_table_mut();
                    for slot in slots {
                        if let Some(entry) = table.get_mut(slot) {
                            entry.node_enclave = buf;
                        }
                    }
                }
                shm.header().generation.fetch_add(1, Ordering::Release);
                futex_wake(&shm.header().generation);
            }
        }
        self.signal_graph_eventfds();
    }

    /// Register one live ROS node on this session and make it the advertised
    /// node name.
    pub fn register_node_name(&self, name: &str, namespace_: &str) {
        let ns = if namespace_.is_empty() {
            "/"
        } else {
            namespace_
        };
        self.live_node_names
            .lock()
            .unwrap()
            .push((name.to_string(), ns.to_string()));
        self.set_node_name(name, ns);
    }

    /// Remove one destroyed ROS node. The most recently created remaining node
    /// becomes the advertised name, or the session clears its node identity
    /// when no local nodes remain.
    pub fn unregister_node_name(&self, name: &str, namespace_: &str) {
        let ns = if namespace_.is_empty() {
            "/"
        } else {
            namespace_
        };
        let next = {
            let mut nodes = self.live_node_names.lock().unwrap();
            if let Some(position) = nodes.iter().rposition(|(existing_name, existing_ns)| {
                existing_name == name && existing_ns == ns
            }) {
                nodes.remove(position);
            }
            nodes.last().cloned()
        };
        match next {
            Some((name, ns)) => self.set_node_name(&name, &ns),
            None => self.set_node_name("", "/"),
        }
    }
}

/// Derive a non-zero synthetic node id for an additional node identity slot.
/// It must differ from the session's primary node id so remote graph merging
/// keys each local ROS node separately.
fn identity_node_id(session_node_id: u64, seq: u64) -> u64 {
    let mut z = session_node_id ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    if z == 0 || z == session_node_id {
        z = session_node_id.wrapping_add(seq.max(1)) | 1;
    }
    z
}

#[cfg(test)]
mod tests {
    use super::Session;
    use crate::daemon::discovery_shm::{ShmDiscovery, TopicEntry};
    use crate::types::TopicHash;
    use std::net::SocketAddr;
    use std::sync::atomic::Ordering;

    const ROUTE_TOPIC: TopicHash = 0x5265_7265_736f_6c76;

    fn route_test_shm(label: &str) -> (String, ShmDiscovery) {
        let name = format!("/qaxon_route_resolve_test_{}_{}", std::process::id(), label);
        let _ = ShmDiscovery::destroy(&name);
        let shm = ShmDiscovery::create(&name, 2, 0).expect("create route test shm");
        {
            let table = shm.node_table_mut();
            let local = &mut table[0];
            local.state.store(2, Ordering::Release);
            local.domain_id = 42;
            local.node_id = 100;
            local.pid = std::process::id();
            local.pub_count = 1;
            local.published_topics[0] = TopicEntry {
                hash: ROUTE_TOPIC,
                qos_reliability: 1,
                ..Default::default()
            };

            let remote = &mut table[1];
            remote.state.store(2, Ordering::Release);
            remote.domain_id = 42;
            remote.node_id = 200;
            remote.daemon_origin = 999;
            remote.quic_port = 47000;
            remote.quic_addr_count = 1;
            remote.quic_addrs[0] = [127, 0, 0, 1];
            remote.sub_count = 1;
            remote.subscribed_topics[0] = TopicEntry {
                hash: ROUTE_TOPIC,
                qos_reliability: 1,
                ..Default::default()
            };
        }
        (name, shm)
    }

    /// A cross-host service request must be resolved from the discovery
    /// daemon, not from the process-local route cache: that cache is published
    /// by the route-sync thread and can be transiently empty, which silently
    /// dropped the request.
    #[test]
    fn service_route_resolves_from_daemon_without_cached_routes() {
        let (name, shm) = route_test_shm("resolves");
        let mut session = Session::new(100, 42);
        session.set_daemon_shm(shm, 0, false);
        assert!(
            session.remote_routes.lock().unwrap().is_empty(),
            "test precondition: the route cache starts empty"
        );

        let peers = session.seed_remote_service_route(ROUTE_TOPIC);
        assert_eq!(peers.len(), 1, "the remote subscriber must be resolved");
        let (peer_id, daemon_id, addresses) = &peers[0];
        assert_eq!(*peer_id, 200);
        assert_eq!(*daemon_id, 999);
        assert_eq!(addresses, &vec![SocketAddr::from(([127, 0, 0, 1], 47000))]);

        let _ = ShmDiscovery::destroy(&name);
    }

    #[test]
    fn direct_session_route_uses_the_advertised_session_endpoint() {
        let (name, shm) = route_test_shm("direct_session");
        let mut session = Session::new(100, 42);
        session.set_daemon_shm(shm, 0, false);

        let (peers, reliable) = session.direct_remote_sessions(ROUTE_TOPIC);
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].host, 999);
        assert_eq!(peers[0].node_id, 200);
        assert_eq!(peers[0].port, 47000);
        assert_eq!(peers[0].addrs, vec![[127, 0, 0, 1]]);
        assert!(reliable);

        let _ = ShmDiscovery::destroy(&name);
    }

    #[test]
    fn direct_session_route_skips_hosts_that_publish_the_topic() {
        let (name, shm) = route_test_shm("direct_publisher");
        {
            let table = shm.node_table_mut();
            table[1].pub_count = 1;
            table[1].published_topics[0] = TopicEntry {
                hash: ROUTE_TOPIC,
                ..Default::default()
            };
        }
        let mut session = Session::new(100, 42);
        session.set_daemon_shm(shm, 0, false);

        assert!(
            session.direct_remote_sessions(ROUTE_TOPIC).0.is_empty(),
            "a host with a local publisher must stay on the broker path"
        );

        let _ = ShmDiscovery::destroy(&name);
    }

    #[test]
    fn direct_session_route_reports_best_effort_subscriptions() {
        let (name, shm) = route_test_shm("direct_best_effort");
        {
            let table = shm.node_table_mut();
            table[1].subscribed_topics[0].qos_reliability = 0;
        }
        let mut session = Session::new(100, 42);
        session.set_daemon_shm(shm, 0, false);

        let (peers, reliable) = session.direct_remote_sessions(ROUTE_TOPIC);
        assert_eq!(peers.len(), 1);
        assert!(!reliable);

        let _ = ShmDiscovery::destroy(&name);
    }

    #[test]
    fn service_route_is_empty_when_no_remote_subscriber_matches() {
        let (name, shm) = route_test_shm("empty");
        let mut session = Session::new(100, 42);
        session.set_daemon_shm(shm, 0, false);

        assert!(session.seed_remote_service_route(0xdead_beef).is_empty());

        let _ = ShmDiscovery::destroy(&name);
    }

    #[test]
    fn resolve_service_request_peers_resolves_remote_subscriber() {
        let (name, shm) = route_test_shm("resolve_peers");
        let mut session = Session::new(100, 42);
        session.set_daemon_shm(shm, 0, false);

        let peers = session.resolve_service_request_peers(ROUTE_TOPIC);
        assert_eq!(peers.len(), 1, "the remote subscriber must be resolved");
        assert_eq!(peers[0].0, 200);

        let _ = ShmDiscovery::destroy(&name);
    }

    /// A remote subscriber alone must not be mistaken for a local server: the
    /// local-subscriber probe is what decides whether an unresolved route is a
    /// genuine cross-host request (and must be reported) or an in-process
    /// delivery over SHM (and is fine).
    #[test]
    fn has_local_service_subscriber_ignores_remote_nodes() {
        let (name, shm) = route_test_shm("local_probe_remote");
        let mut session = Session::new(100, 42);
        session.set_daemon_shm(shm, 0, false);

        assert!(!session.has_local_service_subscriber(ROUTE_TOPIC));

        let _ = ShmDiscovery::destroy(&name);
    }

    #[test]
    fn has_local_service_subscriber_detects_local_server() {
        let name = format!("/qaxon_local_sub_test_{}", std::process::id());
        let _ = ShmDiscovery::destroy(&name);
        let shm = ShmDiscovery::create(&name, 2, 0).expect("create local sub shm");
        {
            let table = shm.node_table_mut();
            let local = &mut table[0];
            local.state.store(2, Ordering::Release);
            local.domain_id = 42;
            local.node_id = 100;
            local.pid = std::process::id();
            local.pub_count = 1;
            local.published_topics[0] = TopicEntry {
                hash: ROUTE_TOPIC,
                qos_reliability: 1,
                ..Default::default()
            };
            local.sub_count = 1;
            local.subscribed_topics[0] = TopicEntry {
                hash: ROUTE_TOPIC,
                qos_reliability: 1,
                ..Default::default()
            };
        }
        let mut session = Session::new(100, 42);
        session.set_daemon_shm(shm, 0, false);

        assert!(session.has_local_service_subscriber(ROUTE_TOPIC));
        assert!(!session.has_local_service_subscriber(0xdead_beef));

        let _ = ShmDiscovery::destroy(&name);
    }

    /// A published topic must be forwarded to the subscribers the discovery
    /// daemon reports even when the process-local route cache is still empty;
    /// deciding the send from that cache silently skipped remote delivery.
    #[test]
    fn topic_route_resolves_from_daemon_without_cached_routes() {
        let name = format!("/qaxon_topic_route_test_{}", std::process::id());
        let _ = ShmDiscovery::destroy(&name);
        let shm = ShmDiscovery::create(&name, 2, 0).expect("create topic route shm");
        {
            let table = shm.node_table_mut();
            let local = &mut table[0];
            local.state.store(2, Ordering::Release);
            local.domain_id = 42;
            local.node_id = 100;
            local.pid = std::process::id();
            local.pub_count = 1;
            local.published_topics[0] = TopicEntry {
                hash: ROUTE_TOPIC,
                qos_reliability: 1,
                ..Default::default()
            };

            let remote = &mut table[1];
            remote.state.store(2, Ordering::Release);
            remote.domain_id = 42;
            remote.node_id = 200;
            remote.daemon_origin = 999;
            remote.quic_port = 47001;
            remote.quic_addr_count = 1;
            remote.quic_addrs[0] = [127, 0, 0, 1];
            remote.sub_count = 1;
            remote.subscribed_topics[0] = TopicEntry {
                hash: ROUTE_TOPIC,
                qos_reliability: 1,
                ..Default::default()
            };
        }
        let mut session = Session::new(100, 42);
        session.set_daemon_shm(shm, 0, false);
        assert!(
            session.remote_routes.lock().unwrap().is_empty(),
            "test precondition: the route cache starts empty"
        );

        let routes = session.daemon_remote_topic_routes(ROUTE_TOPIC);
        assert_eq!(
            routes,
            vec![(200u64, SocketAddr::from(([127, 0, 0, 1], 47001)))]
        );

        let _ = ShmDiscovery::destroy(&name);
    }

    #[test]
    fn one_session_registers_more_than_max_topics_per_node() {
        use crate::daemon::discovery_shm::MAX_TOPICS_PER_NODE;

        let name = format!("/qaxon_topic_overflow_test_{}", std::process::id());
        let _ = ShmDiscovery::destroy(&name);
        let shm = ShmDiscovery::create(&name, 4, 0).expect("create overflow test shm");
        {
            let table = shm.node_table_mut();
            let local = &mut table[0];
            local.state.store(2, Ordering::Release);
            local.domain_id = 42;
            local.node_id = 100;
            local.pid = std::process::id();
            local.proc_starttime =
                crate::daemon::discovery_shm::read_proc_starttime(local.pid).unwrap_or(0);
        }
        let mut session = Session::new(100, 42);
        session.set_daemon_shm(shm, 0, false);
        session.set_node_name("robcraft", "/");

        let qos = crate::types::QosProfile::default_sensor();
        let total = MAX_TOPICS_PER_NODE + 50;
        for i in 0..total {
            let topic = format!("/robot_wildboar_{i}/camera/image_raw");
            session.register_published_topic_with_daemon(
                crate::types::fxhash(&topic),
                &topic,
                "sensor_msgs/msg/Image",
                &qos,
            );
        }

        let topics = session.get_topic_names_and_types();
        assert_eq!(
            topics.len(),
            total,
            "every published topic must survive discovery registration"
        );
        let last = format!("/robot_wildboar_{}/camera/image_raw", total - 1);
        assert!(
            topics
                .iter()
                .any(|(topic, ty)| { topic == &last && ty == "sensor_msgs/msg/Image" }),
            "topics beyond the old per-node cap must be queryable"
        );

        drop(session);
        let _ = ShmDiscovery::destroy(&name);
    }

    #[test]
    fn one_session_registers_more_than_max_topics_per_node_subscriptions() {
        use crate::daemon::discovery_shm::MAX_TOPICS_PER_NODE;

        let name = format!("/qaxon_sub_overflow_test_{}", std::process::id());
        let _ = ShmDiscovery::destroy(&name);
        let shm = ShmDiscovery::create(&name, 4, 0).expect("create overflow test shm");
        {
            let table = shm.node_table_mut();
            let local = &mut table[0];
            local.state.store(2, Ordering::Release);
            local.domain_id = 42;
            local.node_id = 101;
            local.pid = std::process::id();
            local.proc_starttime =
                crate::daemon::discovery_shm::read_proc_starttime(local.pid).unwrap_or(0);
        }
        let mut session = Session::new(101, 42);
        session.set_daemon_shm(shm, 0, false);
        session.set_node_name("robcraft", "/");

        let qos = crate::types::QosProfile::default_sensor();
        let total = MAX_TOPICS_PER_NODE + 17;
        for i in 0..total {
            let topic = format!("/robot_wildboar_{i}/depth_camera/camera_info");
            session.register_subscribed_topic_with_daemon(
                crate::types::fxhash(&topic),
                &topic,
                "sensor_msgs/msg/CameraInfo",
                &qos,
            );
        }

        let topics = session.get_topic_names_and_types();
        assert_eq!(
            topics.len(),
            total,
            "every subscribed topic must survive discovery registration"
        );
        let last = format!("/robot_wildboar_{}/depth_camera/camera_info", total - 1);
        assert!(topics
            .iter()
            .any(|(topic, ty)| { topic == &last && ty == "sensor_msgs/msg/CameraInfo" }));

        drop(session);
        let _ = ShmDiscovery::destroy(&name);
    }

    #[test]
    fn overflow_slots_are_released_when_their_topics_are_removed() {
        use crate::daemon::discovery_shm::MAX_TOPICS_PER_NODE;

        let name = format!("/qaxon_overflow_release_test_{}", std::process::id());
        let _ = ShmDiscovery::destroy(&name);
        let shm = ShmDiscovery::create(&name, 4, 0).expect("create overflow release shm");
        {
            let table = shm.node_table_mut();
            let local = &mut table[0];
            local.state.store(2, Ordering::Release);
            local.domain_id = 42;
            local.node_id = 102;
            local.pid = std::process::id();
            local.proc_starttime =
                crate::daemon::discovery_shm::read_proc_starttime(local.pid).unwrap_or(0);
        }
        let mut session = Session::new(102, 42);
        session.set_daemon_shm(shm, 0, false);
        session.set_node_name("robcraft", "/");

        let qos = crate::types::QosProfile::default_sensor();
        let total = MAX_TOPICS_PER_NODE + 3;
        let mut hashes = Vec::new();
        for i in 0..total {
            let topic = format!("/overflow_release_{i}");
            let hash = crate::types::fxhash(&topic);
            hashes.push(hash);
            session.register_published_topic_with_daemon(
                hash,
                &topic,
                "sensor_msgs/msg/Image",
                &qos,
            );
        }
        assert_eq!(session.get_topic_names_and_types().len(), total);
        for hash in &hashes[MAX_TOPICS_PER_NODE..] {
            session.unregister_published_topic_from_daemon(*hash);
        }
        assert_eq!(
            session.get_topic_names_and_types().len(),
            MAX_TOPICS_PER_NODE
        );
        let observer = ShmDiscovery::open(&name).expect("reopen observer mapping");
        let table = observer.node_table();
        assert!(
            table.iter().all(|entry| !entry.is_overflow()),
            "empty overflow slot must be released"
        );

        let _ = ShmDiscovery::destroy(&name);
    }

    #[test]
    fn overflow_topics_resolve_remote_routes() {
        use crate::daemon::discovery_shm::MAX_TOPICS_PER_NODE;

        let name = format!("/qaxon_overflow_route_test_{}", std::process::id());
        let _ = ShmDiscovery::destroy(&name);
        let shm = ShmDiscovery::create(&name, 4, 0).expect("create overflow route shm");
        let local_pid = std::process::id();
        let local_start = crate::daemon::discovery_shm::read_proc_starttime(local_pid).unwrap_or(0);
        {
            let table = shm.node_table_mut();
            let local = &mut table[0];
            local.state.store(2, Ordering::Release);
            local.domain_id = 42;
            local.node_id = 100;
            local.pid = local_pid;
            local.proc_starttime = local_start;
            local.node_name = [0; 128];
            let name = b"local";
            local.node_name[..name.len()].copy_from_slice(name);
            local.pub_count = MAX_TOPICS_PER_NODE as u32;
            for (i, entry) in local
                .published_topics
                .iter_mut()
                .take(MAX_TOPICS_PER_NODE)
                .enumerate()
            {
                entry.hash = 0x1000_0000 + i as u64;
                entry.qos_reliability = 1;
            }

            let remote = &mut table[1];
            remote.state.store(2, Ordering::Release);
            remote.domain_id = 42;
            remote.node_id = 200;
            remote.daemon_origin = 999;
            remote.quic_port = 47002;
            remote.quic_addr_count = 1;
            remote.quic_addrs[0] = [127, 0, 0, 1];
            remote.sub_count = MAX_TOPICS_PER_NODE as u32;
            for (i, entry) in remote
                .subscribed_topics
                .iter_mut()
                .take(MAX_TOPICS_PER_NODE)
                .enumerate()
            {
                entry.hash = 0x2000_0000 + i as u64;
                entry.qos_reliability = 1;
            }

            let local_overflow = &mut table[2];
            local_overflow.state.store(2, Ordering::Release);
            local_overflow.domain_id = 42;
            local_overflow.node_id = 100;
            local_overflow.pid = local_pid;
            local_overflow.proc_starttime = local_start;
            local_overflow.node_name = [0; 128];
            local_overflow.node_name[..5].copy_from_slice(b"local");
            local_overflow.overflow_of = 1;
            local_overflow.pub_count = 1;
            local_overflow.published_topics[0] = TopicEntry {
                hash: ROUTE_TOPIC,
                qos_reliability: 1,
                ..Default::default()
            };

            let remote_overflow = &mut table[3];
            remote_overflow.state.store(2, Ordering::Release);
            remote_overflow.domain_id = 42;
            remote_overflow.node_id = 200;
            remote_overflow.daemon_origin = 999;
            remote_overflow.quic_port = 47002;
            remote_overflow.quic_addr_count = 1;
            remote_overflow.quic_addrs[0] = [127, 0, 0, 1];
            remote_overflow.overflow_of = 2;
            remote_overflow.sub_count = 1;
            remote_overflow.subscribed_topics[0] = TopicEntry {
                hash: ROUTE_TOPIC,
                qos_reliability: 1,
                ..Default::default()
            };
        }
        let mut session = Session::new(100, 42);
        session.set_daemon_shm(shm, 0, false);

        let peers = session.seed_remote_service_route(ROUTE_TOPIC);
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].0, 200);
        assert_eq!(peers[0].1, 999);
        assert_eq!(peers[0].2, vec![SocketAddr::from(([127, 0, 0, 1], 47002))]);

        let (sessions, reliable) = session.direct_remote_sessions(ROUTE_TOPIC);
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].node_id, 200);
        assert!(reliable);

        let routes = session.daemon_remote_topic_routes(ROUTE_TOPIC);
        assert_eq!(
            routes,
            vec![(200u64, SocketAddr::from(([127, 0, 0, 1], 47002)))]
        );

        let (hosts, reliable) = session.direct_remote_hosts(ROUTE_TOPIC);
        assert_eq!(hosts, vec![999]);
        assert!(reliable);

        let _ = ShmDiscovery::destroy(&name);
    }

    #[test]
    fn observer_mapping_does_not_unregister_a_live_slot() {
        let (name, shm) = route_test_shm("observer_unregister");
        {
            let mut session = Session::new(100, 42);
            session.set_daemon_shm_observer(shm, 0, true);
        }

        let shm = ShmDiscovery::open(&name).expect("reopen observer SHM");
        assert_eq!(
            shm.node_table()[0].state.load(Ordering::Acquire),
            2,
            "dropping a query-only session must not mark the slot Leaving"
        );

        let _ = ShmDiscovery::destroy(&name);
    }

    #[test]
    fn multiple_endpointless_nodes_get_remote_discovery_slots() {
        let name = format!("/qaxon_multi_node_identity_{}", std::process::id());
        let _ = ShmDiscovery::destroy(&name);
        let shm = ShmDiscovery::create(&name, 8, 0).expect("create identity shm");
        {
            let table = shm.node_table_mut();
            let local = &mut table[0];
            local.state.store(2, Ordering::Release);
            local.domain_id = 42;
            local.node_id = 100;
            local.pid = std::process::id();
            local.proc_starttime =
                crate::daemon::discovery_shm::read_proc_starttime(local.pid).unwrap_or(0);
        }
        let mut session = Session::new(100, 42);
        session.set_daemon_shm(shm, 0, false);
        session.register_node_name("sensor_node", "/robot");
        session.register_node_name("control_node", "/robot");
        assert_eq!(session.get_node_names().len(), 2);

        let nodes =
            crate::daemon::peer_sync::collect_domain_nodes(session.daemon_shm_view().unwrap(), 42);
        let names: Vec<&str> = nodes.iter().map(|node| node.node_name.as_str()).collect();
        assert!(names.contains(&"sensor_node"), "nodes={names:?}");
        assert!(names.contains(&"control_node"), "nodes={names:?}");

        let remote_name = format!("/qaxon_multi_node_remote_{}", std::process::id());
        let _ = ShmDiscovery::destroy(&remote_name);
        let remote = ShmDiscovery::create(&remote_name, 8, 0).expect("create remote shm");
        crate::daemon::peer_sync::merge_remote_nodes(&remote, 999, 42, &nodes);
        let merged: Vec<String> = remote
            .node_table()
            .iter()
            .filter(|entry| entry.state.load(Ordering::Acquire) == 2)
            .filter_map(|entry| {
                let end = entry
                    .node_name
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(entry.node_name.len());
                std::str::from_utf8(&entry.node_name[..end])
                    .ok()
                    .filter(|name| !name.is_empty())
                    .map(str::to_string)
            })
            .collect();
        assert!(merged.contains(&"sensor_node".to_string()), "{merged:?}");
        assert!(merged.contains(&"control_node".to_string()), "{merged:?}");

        session.unregister_node_name("control_node", "/robot");
        let remaining =
            crate::daemon::peer_sync::collect_domain_nodes(session.daemon_shm_view().unwrap(), 42);
        let remaining_names: Vec<&str> = remaining
            .iter()
            .map(|node| node.node_name.as_str())
            .collect();
        assert_eq!(remaining_names, vec!["sensor_node"]);

        drop(session);
        let _ = ShmDiscovery::destroy(&name);
        let _ = ShmDiscovery::destroy(&remote_name);
    }
}
