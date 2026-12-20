use super::{Session, TopicEndpointInfo};
use crate::daemon::discovery_shm::MAX_TOPIC_TYPE_LEN;
use crate::types::*;
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

fn dds_data_tags_sorted(tags: &HashMap<String, String>) -> Vec<(String, String)> {
    let mut tags: Vec<(String, String)> = tags
        .iter()
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    tags.sort_by(|left, right| left.0.cmp(&right.0));
    tags
}

fn entry_dds_data_tags(entry: &crate::daemon::discovery_shm::TopicEntry) -> Vec<(String, String)> {
    let mut tags: Vec<(String, String)> = entry.dds_tag_map().into_iter().collect();
    tags.sort_by(|left, right| left.0.cmp(&right.0));
    tags
}

const DEFAULT_GRAPH_DISCOVERY_WAIT_MS: u64 = 3000;
const GRAPH_DISCOVERY_POLL_MS: u64 = 50;
const NODE_SERVICE_SUFFIXES: &[&str] = &[
    "change_state",
    "describe_parameters",
    "get_available_states",
    "get_available_transitions",
    "get_parameter_types",
    "get_parameters",
    "get_state",
    "get_transition_graph",
    "list_parameters",
    "set_parameters",
    "set_parameters_atomically",
];

fn node_name_from_service_name(service_name: &str) -> Option<(String, String)> {
    let service_path = service_name.strip_prefix('/').unwrap_or(service_name);
    for suffix in NODE_SERVICE_SUFFIXES {
        let suffix_with_sep = format!("/{}", suffix);
        let Some(node_path) = service_path.strip_suffix(&suffix_with_sep) else {
            continue;
        };
        if node_path.is_empty() {
            return None;
        }
        let (namespace, name) = match node_path.rsplit_once('/') {
            Some((ns, name)) if !name.is_empty() => (format!("/{}", ns), name.to_string()),
            None => ("/".to_string(), node_path.to_string()),
            _ => return None,
        };
        return Some((name, namespace));
    }
    None
}

fn fixed_cstr(buf: &[u8], default: &str) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let value = std::str::from_utf8(&buf[..end]).unwrap_or(default);
    if value.is_empty() {
        default.to_string()
    } else {
        value.to_string()
    }
}

fn insert_topic_type(topics: &mut HashMap<String, String>, topic_name: String, topic_type: String) {
    let candidate_is_known =
        !topic_type.is_empty() && topic_type != "unknown" && topic_type != "unknown/msg/Unknown";
    match topics.entry(topic_name) {
        std::collections::hash_map::Entry::Vacant(entry) => {
            entry.insert(topic_type);
        }
        std::collections::hash_map::Entry::Occupied(mut entry) => {
            let current = entry.get();
            let current_is_unknown =
                current.is_empty() || current == "unknown" || current == "unknown/msg/Unknown";
            if current_is_unknown && candidate_is_known {
                entry.insert(topic_type);
            }
        }
    }
}

impl Session {
    fn is_builtin_graph_topic_name(name: &str) -> bool {
        // These are ROS infrastructure present on every node, not remote user
        // data. They must not force the first graph query to wait for peer
        // discovery. Service metadata is QAXON infrastructure.
        name == "/parameter_events" || name == "/rosout" || super::is_service_topic_metadata(name)
    }

    fn has_remote_user_graph_topic(&self) -> bool {
        let Some(shm) = self.daemon_shm_view() else {
            return false;
        };
        use crate::daemon::discovery_shm::MAX_TOPIC_NAME_LEN;
        let _gen = shm.header().generation.load(Ordering::Acquire);
        for entry in shm.node_table() {
            if entry.state.load(Ordering::Acquire) != 2 {
                continue;
            }
            if entry.domain_id != self.domain_id && !self.include_all_domains {
                continue;
            }
            if entry.node_id == self.node_id || entry.daemon_origin == 0 {
                continue;
            }
            if !crate::daemon::discovery_shm::is_daemon_node_alive(entry) {
                continue;
            }
            for topic_entry in &entry.published_topics[..entry.pub_count as usize] {
                if !self.topic_entry_matches_partition(topic_entry) {
                    continue;
                }
                let name_end = topic_entry
                    .topic_name
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(MAX_TOPIC_NAME_LEN);
                let name = std::str::from_utf8(&topic_entry.topic_name[..name_end]).unwrap_or("");
                if !name.is_empty() && !Self::is_builtin_graph_topic_name(name) {
                    return true;
                }
            }
            for topic_entry in &entry.subscribed_topics[..entry.sub_count as usize] {
                if !self.topic_entry_matches_partition(topic_entry) {
                    continue;
                }
                let name_end = topic_entry
                    .topic_name
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(MAX_TOPIC_NAME_LEN);
                let name = std::str::from_utf8(&topic_entry.topic_name[..name_end]).unwrap_or("");
                if !name.is_empty() && !Self::is_builtin_graph_topic_name(name) {
                    return true;
                }
            }
        }
        false
    }

    /// On the first graph query when remote transport is present, sleep for
    /// a bounded interval to give the daemon time to receive remote HELLOs and
    /// sync peer graph data. Short-lived CLI processes such as `ros2 topic info`
    /// otherwise often query before the first remote heartbeat arrives.
    fn wait_for_discovery(&self) {
        self.sync_daemon_matches();
        if self.quic_transport.is_none() || !self.first_graph_query.swap(false, Ordering::AcqRel) {
            return;
        }

        let wait_ms = std::env::var("QAXON_GRAPH_DISCOVERY_WAIT_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(DEFAULT_GRAPH_DISCOVERY_WAIT_MS);
        if wait_ms == 0 {
            return;
        }

        let deadline = Instant::now() + Duration::from_millis(wait_ms);
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(GRAPH_DISCOVERY_POLL_MS));
            self.sync_daemon_matches();
            if self.has_remote_user_graph_topic() {
                break;
            }
        }
    }

    /// Monotonic identifier for the combined local/remote graph. Graph query
    /// caches compare this value instead of rebuilding the table on every call.
    pub fn graph_generation(&self) -> u64 {
        let local = self.graph_cache.generation();
        let remote = self
            .daemon_shm_view()
            .map(|shm| shm.header().generation.load(Ordering::Acquire))
            .unwrap_or(0);
        local
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .wrapping_add(remote)
    }

    /// Return sorted list of all known node names (local + remote).
    ///
    /// # Returns
    /// Deduplicated, sorted vector of node name strings.
    pub fn get_node_names(&self) -> Vec<String> {
        self.get_node_names_and_namespaces()
            .into_iter()
            .map(|(name, _)| name)
            .collect()
    }

    fn normalize_graph_namespace(ns: &str) -> String {
        let trimmed = ns.trim_end_matches('/');
        if trimmed.is_empty() {
            "/".to_string()
        } else {
            trimmed.to_string()
        }
    }

    fn node_identity_matches(name: &str, ns: &str, want_name: &str, want_ns: &str) -> bool {
        name == want_name
            && Self::normalize_graph_namespace(ns) == Self::normalize_graph_namespace(want_ns)
    }

    fn topic_entry_matches_partition(&self, te: &crate::daemon::discovery_shm::TopicEntry) -> bool {
        let name = fixed_cstr(&te.topic_name, "");
        if name.is_empty() {
            return false;
        }
        // DDS named partitions match when the writer and reader share at
        // least one partition name (the same intersection semantics used by
        // the discovery daemon's `topic_entry_qos_compatible`), and the stored
        // per-endpoint metadata must agree with the topic hash.
        let entry_partitions = te.dds_partition_list();
        let mut local_endpoint_partitions: Vec<Vec<String>> = Vec::new();
        {
            let pubs = self.graph_cache.local_publishers.read().unwrap();
            for entity in pubs.values().flatten() {
                local_endpoint_partitions.push(entity.dds.partitions.clone());
            }
        }
        {
            let subs = self.graph_cache.local_subscriptions.read().unwrap();
            for entity in subs.values().flatten() {
                local_endpoint_partitions.push(entity.dds.partitions.clone());
            }
        }
        let partition_matches = if local_endpoint_partitions.is_empty() {
            let session_partitions = self
                .dds_partition_qos()
                .unwrap_or_else(|_| vec![crate::security_config::QAXON_DDS_PARTITION.to_string()]);
            crate::security_config::dds_partition_lists_match(
                &entry_partitions,
                &session_partitions,
            )
        } else {
            local_endpoint_partitions.iter().any(|partitions| {
                crate::security_config::dds_partition_lists_match(&entry_partitions, partitions)
            })
        };
        if !partition_matches {
            return false;
        }
        if let Some(service) = name.strip_prefix(super::SERVICE_REQUEST_PREFIX) {
            let service_id = crate::security_config::partitioned_fxhash(service);
            return te.hash == service_request_topic(service_id);
        }
        if let Some(service) = name.strip_prefix(super::SERVICE_RESPONSE_PREFIX) {
            let service_id = crate::security_config::partitioned_fxhash(service);
            return te.hash == service_response_topic(service_id);
        }
        te.hash == crate::security_config::partitioned_fxhash(&name)
    }

    fn topic_entry_owner_matches(
        te: &crate::daemon::discovery_shm::TopicEntry,
        entry_name: &str,
        entry_ns: &str,
        want_name: &str,
        want_ns: &str,
    ) -> bool {
        let owner_name = fixed_cstr(&te.node_name, "");
        let owner_ns = fixed_cstr(&te.node_namespace, "");
        let name = if owner_name.is_empty() {
            entry_name
        } else {
            owner_name.as_str()
        };
        let ns = if owner_ns.is_empty() {
            entry_ns
        } else {
            owner_ns.as_str()
        };
        Self::node_identity_matches(name, ns, want_name, want_ns)
    }

    /// Return sorted `(name, namespace, enclave)` triples for all known nodes.
    pub fn get_node_names_with_enclaves(&self) -> Vec<(String, String, String)> {
        self.wait_for_discovery();
        let mut nodes: Vec<(String, String, String)> = Vec::new();
        let local_enclave = self.graph_cache.enclave.read().unwrap().clone();
        {
            let live = self.live_node_names.lock().unwrap().clone();
            for (name, ns) in live {
                if !name.is_empty() {
                    let entry = (name, ns, local_enclave.clone());
                    if !nodes.contains(&entry) {
                        nodes.push(entry);
                    }
                }
            }
            let current_name = self.graph_cache.node_name.read().unwrap().clone();
            if !current_name.is_empty() {
                let current_ns = self.graph_cache.node_namespace.read().unwrap().clone();
                let entry = (current_name, current_ns, local_enclave);
                if !nodes.contains(&entry) {
                    nodes.push(entry);
                }
            }
        }
        {
            if let Some(shm) = self.daemon_shm_view() {
                use crate::daemon::discovery_shm::{
                    MAX_ENCLAVE_LEN, MAX_NODE_NAME_LEN, MAX_NODE_NS_LEN, MAX_TOPIC_NAME_LEN,
                };
                let _gen = shm.header().generation.load(Ordering::Acquire);
                for entry in shm.node_table() {
                    if entry.state.load(Ordering::Acquire) != 2 {
                        continue;
                    }
                    if entry.domain_id != self.domain_id && !self.include_all_domains {
                        continue;
                    }
                    if entry.node_id == self.node_id {
                        continue;
                    }
                    if !crate::daemon::discovery_shm::is_daemon_node_alive(entry) {
                        continue;
                    }
                    let name_end = entry
                        .node_name
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(MAX_NODE_NAME_LEN);
                    let name = std::str::from_utf8(&entry.node_name[..name_end]).unwrap_or("");
                    let ns_end = entry
                        .node_namespace
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(MAX_NODE_NS_LEN);
                    let ns = std::str::from_utf8(&entry.node_namespace[..ns_end]).unwrap_or("/");
                    let enclave_end = entry
                        .node_enclave
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(MAX_ENCLAVE_LEN);
                    let enclave =
                        std::str::from_utf8(&entry.node_enclave[..enclave_end]).unwrap_or("/");
                    let enclave = if enclave.is_empty() { "/" } else { enclave };
                    if !name.is_empty() {
                        let triple = (name.to_string(), ns.to_string(), enclave.to_string());
                        if !nodes.contains(&triple) {
                            nodes.push(triple);
                        }
                    }
                    for topic_entry in &entry.published_topics[..entry.pub_count as usize] {
                        let endpoint_name = fixed_cstr(&topic_entry.node_name, "");
                        if !endpoint_name.is_empty() {
                            let endpoint_ns = fixed_cstr(&topic_entry.node_namespace, "/");
                            let endpoint_node = (endpoint_name, endpoint_ns, enclave.to_string());
                            if !nodes.contains(&endpoint_node) {
                                nodes.push(endpoint_node);
                            }
                        }
                        let topic_end = topic_entry
                            .topic_name
                            .iter()
                            .position(|&b| b == 0)
                            .unwrap_or(MAX_TOPIC_NAME_LEN);
                        let topic =
                            std::str::from_utf8(&topic_entry.topic_name[..topic_end]).unwrap_or("");
                        let Some(service_name) = topic.strip_prefix(super::SERVICE_RESPONSE_PREFIX)
                        else {
                            continue;
                        };
                        let Some(node_from_service) = node_name_from_service_name(service_name)
                        else {
                            continue;
                        };
                        let triple = (
                            node_from_service.0,
                            node_from_service.1,
                            enclave.to_string(),
                        );
                        if !nodes.contains(&triple) {
                            nodes.push(triple);
                        }
                    }
                    for topic_entry in &entry.subscribed_topics[..entry.sub_count as usize] {
                        let endpoint_name = fixed_cstr(&topic_entry.node_name, "");
                        if endpoint_name.is_empty() {
                            continue;
                        }
                        let endpoint_ns = fixed_cstr(&topic_entry.node_namespace, "/");
                        let endpoint_node = (endpoint_name, endpoint_ns, enclave.to_string());
                        if !nodes.contains(&endpoint_node) {
                            nodes.push(endpoint_node);
                        }
                    }
                }
            }
        }
        nodes.sort();
        nodes.dedup();
        nodes
    }

    /// Return sorted node names paired with their namespaces.
    pub fn get_node_names_and_namespaces(&self) -> Vec<(String, String)> {
        let mut names: Vec<(String, String)> = self
            .get_node_names_with_enclaves()
            .into_iter()
            .map(|(name, ns, _)| (name, ns))
            .collect();
        names.sort();
        names.dedup();
        names
    }

    fn is_internal_service_topic(&self, topic_hash: TopicHash) -> bool {
        let services = self.graph_cache.local_services.read().unwrap();
        if services.values().any(|service| {
            service_request_topic(service.service_id) == topic_hash
                || service_response_topic(service.service_id) == topic_hash
        }) {
            return true;
        }
        drop(services);
        let clients = self.graph_cache.local_clients.read().unwrap();
        clients.values().any(|client| {
            service_request_topic(client.client_id) == topic_hash
                || service_response_topic(client.client_id) == topic_hash
        })
    }

    /// Return sorted list of all known topic names (local + cached remote).
    ///
    /// # Returns
    /// Deduplicated, sorted vector of topic name strings.
    pub fn get_topic_names(&self) -> Vec<String> {
        self.wait_for_discovery();
        let mut names = std::collections::HashSet::new();
        {
            let pubs = self.graph_cache.local_publishers.read().unwrap();
            for entity in pubs.values().flatten() {
                if !self.is_internal_service_topic(entity.topic_hash)
                    && self.graph_topic_visible(&entity.topic_name)
                {
                    names.insert(entity.topic_name.clone());
                }
            }
        }
        {
            let subs = self.graph_cache.local_subscriptions.read().unwrap();
            for entity in subs.values().flatten() {
                if !self.is_internal_service_topic(entity.topic_hash)
                    && self.graph_topic_visible(&entity.topic_name)
                {
                    names.insert(entity.topic_name.clone());
                }
            }
        }
        {
            let cache = self.topic_name_cache.read().unwrap();
            for name in cache.values() {
                if !super::is_service_topic_metadata(name) && self.graph_topic_visible(name) {
                    names.insert(name.clone());
                }
            }
        }
        {
            if let Some(shm) = self.daemon_shm_view() {
                use crate::daemon::discovery_shm::MAX_TOPIC_NAME_LEN;
                let _gen = shm.header().generation.load(Ordering::Acquire);
                for entry in shm.node_table() {
                    if entry.state.load(Ordering::Acquire) != 2 {
                        continue;
                    }
                    if entry.domain_id != self.domain_id && !self.include_all_domains {
                        continue;
                    }
                    for topic_entry in entry.published_topics
                        [..(entry.pub_count as usize).min(entry.published_topics.len())]
                        .iter()
                        .chain(
                            entry.subscribed_topics
                                [..(entry.sub_count as usize).min(entry.subscribed_topics.len())]
                                .iter(),
                        )
                    {
                        if !self.topic_entry_matches_partition(topic_entry) {
                            continue;
                        }
                        let name_end = topic_entry
                            .topic_name
                            .iter()
                            .position(|&b| b == 0)
                            .unwrap_or(MAX_TOPIC_NAME_LEN);
                        let Ok(name) = std::str::from_utf8(&topic_entry.topic_name[..name_end])
                        else {
                            continue;
                        };
                        if !name.is_empty()
                            && !super::is_service_topic_metadata(name)
                            && self.graph_topic_visible(name)
                        {
                            names.insert(name.to_string());
                        }
                    }
                }
            }
        }
        let mut names: Vec<String> = names.into_iter().collect();
        names.sort();
        names
    }

    /// Return topic names paired with their type strings.
    ///
    /// # Returns
    /// Vector of `(name, type)` tuples.
    pub fn get_topic_names_and_types(&self) -> Vec<(String, String)> {
        self.wait_for_discovery();
        let mut result: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        let pubs = self.graph_cache.local_publishers.read().unwrap();
        for p in pubs.values().flatten() {
            if !self.is_internal_service_topic(p.topic_hash)
                && self.graph_topic_visible(&p.topic_name)
            {
                result.insert(p.topic_name.clone(), p.topic_type.clone());
            }
        }
        let subs = self.graph_cache.local_subscriptions.read().unwrap();
        for s in subs.values().flatten() {
            if !self.is_internal_service_topic(s.topic_hash)
                && self.graph_topic_visible(&s.topic_name)
            {
                result
                    .entry(s.topic_name.clone())
                    .or_insert_with(|| s.topic_type.clone());
            }
        }
        let cache = self.topic_name_cache.read().unwrap();
        let type_cache = self.topic_type_cache.read().unwrap();
        for (hash, name) in cache.iter() {
            if !super::is_service_topic_metadata(name) && self.graph_topic_visible(name) {
                let type_str = type_cache
                    .get(hash)
                    .cloned()
                    .unwrap_or_else(|| "unknown/msg/Unknown".to_string());
                insert_topic_type(&mut result, name.clone(), type_str);
            }
        }
        {
            if let Some(shm) = self.daemon_shm_view() {
                use crate::daemon::discovery_shm::{MAX_TOPIC_NAME_LEN, MAX_TOPIC_TYPE_LEN};
                let _gen = shm.header().generation.load(Ordering::Acquire);
                let node_table = shm.node_table();
                for entry in node_table {
                    if entry.state.load(Ordering::Acquire) != 2 {
                        continue;
                    }
                    if entry.domain_id != self.domain_id && !self.include_all_domains {
                        continue;
                    }
                    if !crate::daemon::discovery_shm::is_daemon_node_alive(entry) {
                        continue;
                    }
                    for topic_entry in entry.published_topics[..entry.pub_count as usize]
                        .iter()
                        .chain(entry.subscribed_topics[..entry.sub_count as usize].iter())
                    {
                        if !self.topic_entry_matches_partition(topic_entry) {
                            continue;
                        }
                        let name_end = topic_entry
                            .topic_name
                            .iter()
                            .position(|&b| b == 0)
                            .unwrap_or(MAX_TOPIC_NAME_LEN);
                        let type_end = topic_entry
                            .topic_type
                            .iter()
                            .position(|&b| b == 0)
                            .unwrap_or(MAX_TOPIC_TYPE_LEN);
                        let name = std::str::from_utf8(&topic_entry.topic_name[..name_end])
                            .unwrap_or("")
                            .to_string();
                        let typ = std::str::from_utf8(&topic_entry.topic_type[..type_end])
                            .unwrap_or("")
                            .to_string();
                        if !name.is_empty()
                            && !super::is_service_topic_metadata(&name)
                            && self.graph_topic_visible(&name)
                        {
                            insert_topic_type(&mut result, name, typ);
                        }
                    }
                }
            }
        }
        let mut pairs: Vec<(String, String)> = result.into_iter().collect();
        pairs.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
        pairs
    }

    /// Return service names paired with their type strings.
    ///
    /// # Returns
    /// Vector of `(name, type)` tuples for all registered services.
    pub fn get_service_names_and_types(&self) -> Vec<(String, String)> {
        self.wait_for_discovery();
        let mut result: HashMap<String, String> = self
            .graph_cache
            .local_services
            .read()
            .unwrap()
            .values()
            .filter(|e| self.graph_service_visible(&e.service_name))
            .map(|e| (e.service_name.clone(), e.service_type.clone()))
            .collect();
        {
            if let Some(shm) = self.daemon_shm_view() {
                use crate::daemon::discovery_shm::MAX_TOPIC_NAME_LEN;
                let _gen = shm.header().generation.load(Ordering::Acquire);
                for entry in shm.node_table() {
                    if entry.state.load(Ordering::Acquire) != 2 {
                        continue;
                    }
                    if entry.domain_id != self.domain_id && !self.include_all_domains {
                        continue;
                    }
                    for te in &entry.published_topics[..entry.pub_count as usize] {
                        if !self.topic_entry_matches_partition(te) {
                            continue;
                        }
                        let name_end = te
                            .topic_name
                            .iter()
                            .position(|&b| b == 0)
                            .unwrap_or(MAX_TOPIC_NAME_LEN);
                        let name = std::str::from_utf8(&te.topic_name[..name_end]).unwrap_or("");
                        let service_name = match name.strip_prefix(super::SERVICE_RESPONSE_PREFIX) {
                            Some(s) => s,
                            None => continue,
                        };
                        if !self.graph_service_visible(service_name) {
                            continue;
                        }
                        if !result.contains_key(service_name) {
                            let type_end = te
                                .topic_type
                                .iter()
                                .position(|&b| b == 0)
                                .unwrap_or(MAX_TOPIC_TYPE_LEN);
                            let type_str = std::str::from_utf8(&te.topic_type[..type_end])
                                .unwrap_or("unknown");
                            result.insert(service_name.to_string(), type_str.to_string());
                        }
                    }
                }
            }
        }
        let mut pairs: Vec<(String, String)> = result.into_iter().collect();
        pairs.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
        pairs
    }

    /// Count the number of publishers on a given topic (local + remote).
    ///
    /// # Arguments
    /// * `topic_name` - Human-readable topic name
    ///
    /// # Returns
    /// Total number of publishers publishing to the topic.
    pub fn count_publishers(&self, topic_name: &str) -> usize {
        if !self.graph_topic_visible(topic_name) {
            return 0;
        }
        let topic_hash = crate::security_config::partitioned_fxhash(topic_name);
        let local_count = self
            .publisher_counts
            .lock()
            .unwrap()
            .get(&topic_hash)
            .copied()
            .unwrap_or_else(|| {
                self.graph_cache
                    .local_publishers
                    .read()
                    .unwrap()
                    .values()
                    .flatten()
                    .filter(|entity| entity.topic_hash == topic_hash)
                    .count()
            });
        let remote_count = 0usize;
        let mut daemon_count = 0usize;
        if let Some(shm) = self.daemon_shm_view() {
            let _gen = shm.header().generation.load(Ordering::Acquire);
            for entry in shm.node_table() {
                if entry.state.load(Ordering::Acquire) != 2 {
                    continue;
                }
                if entry.domain_id != self.domain_id && !self.include_all_domains {
                    continue;
                }
                if entry.node_id == self.node_id {
                    continue;
                }
                if !crate::daemon::discovery_shm::is_daemon_node_alive(entry) {
                    continue;
                }
                for te in &entry.published_topics[..entry.pub_count as usize] {
                    if te.hash == topic_hash {
                        daemon_count += 1;
                    }
                }
            }
        }
        local_count + remote_count + daemon_count
    }

    /// Count the number of subscribers on a given topic (local).
    ///
    /// # Arguments
    /// * `topic_name` - Human-readable topic name
    ///
    /// # Returns
    /// Total number of subscribers to the topic.
    pub fn count_subscribers(&self, topic_name: &str) -> usize {
        if !self.graph_topic_visible(topic_name) {
            return 0;
        }
        let topic_hash = crate::security_config::partitioned_fxhash(topic_name);
        let local_count = self
            .subscription_counts
            .lock()
            .unwrap()
            .get(&topic_hash)
            .copied()
            .unwrap_or_else(|| {
                self.graph_cache
                    .local_subscriptions
                    .read()
                    .unwrap()
                    .values()
                    .flatten()
                    .filter(|entity| entity.topic_hash == topic_hash)
                    .count()
            });
        let remote_count = 0usize;
        let mut daemon_count = 0usize;
        if let Some(shm) = self.daemon_shm_view() {
            let _gen = shm.header().generation.load(Ordering::Acquire);
            for entry in shm.node_table() {
                if entry.state.load(Ordering::Acquire) != 2 {
                    continue;
                }
                if entry.domain_id != self.domain_id && !self.include_all_domains {
                    continue;
                }
                if entry.node_id == self.node_id {
                    continue;
                }
                if !crate::daemon::discovery_shm::is_daemon_node_alive(entry) {
                    continue;
                }
                for te in &entry.subscribed_topics[..entry.sub_count as usize] {
                    if te.hash == topic_hash {
                        daemon_count += 1;
                    }
                }
            }
        }
        local_count + remote_count + daemon_count
    }

    /// Count the number of services with a given name (local).
    ///
    /// # Arguments
    /// * `service_name` - Human-readable service name
    ///
    /// # Returns
    /// Total number of services with the given name.
    pub fn count_services(&self, service_name: &str) -> usize {
        if !self.graph_service_visible(service_name) {
            return 0;
        }
        let svcs = self.graph_cache.local_services.read().unwrap();
        let local_count = svcs
            .values()
            .filter(|e| e.service_name == service_name)
            .count();
        let svc_topic_name = format!("{}{}", super::SERVICE_RESPONSE_PREFIX, service_name);
        let mut daemon_count = 0usize;
        if let Some(shm) = self.daemon_shm_view() {
            use crate::daemon::discovery_shm::MAX_TOPIC_NAME_LEN;
            let _gen = shm.header().generation.load(Ordering::Acquire);
            for entry in shm.node_table() {
                if entry.state.load(Ordering::Acquire) != 2 {
                    continue;
                }
                if entry.domain_id != self.domain_id && !self.include_all_domains {
                    continue;
                }
                if entry.node_id == self.node_id {
                    continue;
                }
                if !crate::daemon::discovery_shm::is_daemon_node_alive(entry) {
                    continue;
                }
                for te in &entry.published_topics[..entry.pub_count as usize] {
                    if !self.topic_entry_matches_partition(te) {
                        continue;
                    }
                    let name_end = te
                        .topic_name
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(MAX_TOPIC_NAME_LEN);
                    let name = std::str::from_utf8(&te.topic_name[..name_end]).unwrap_or("");
                    if name == svc_topic_name {
                        daemon_count += 1;
                    }
                }
            }
        }
        local_count + daemon_count
    }

    /// Count the number of clients with a given service name (local).
    ///
    /// # Arguments
    /// * `service_name` - Human-readable service name
    ///
    /// # Returns
    /// Total number of clients for the given service name.
    pub fn count_clients(&self, service_name: &str) -> usize {
        if !self.graph_service_visible(service_name) {
            return 0;
        }
        let clients = self.graph_cache.local_clients.read().unwrap();
        let local_count = clients
            .values()
            .filter(|e| e.service_name == service_name)
            .count();
        let svc_topic_name = format!("{}{}", super::SERVICE_REQUEST_PREFIX, service_name);
        let mut daemon_count = 0usize;
        if let Some(shm) = self.daemon_shm_view() {
            use crate::daemon::discovery_shm::MAX_TOPIC_NAME_LEN;
            let _gen = shm.header().generation.load(Ordering::Acquire);
            for entry in shm.node_table() {
                if entry.state.load(Ordering::Acquire) != 2 {
                    continue;
                }
                if entry.domain_id != self.domain_id && !self.include_all_domains {
                    continue;
                }
                if entry.node_id == self.node_id {
                    continue;
                }
                if !crate::daemon::discovery_shm::is_daemon_node_alive(entry) {
                    continue;
                }
                for te in &entry.published_topics[..entry.pub_count as usize] {
                    if !self.topic_entry_matches_partition(te) {
                        continue;
                    }
                    let name_end = te
                        .topic_name
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(MAX_TOPIC_NAME_LEN);
                    let name = std::str::from_utf8(&te.topic_name[..name_end]).unwrap_or("");
                    if name == svc_topic_name {
                        daemon_count += 1;
                    }
                }
            }
        }
        local_count + daemon_count
    }

    /// Count matched subscriptions for a publisher on a topic.
    ///
    /// # Arguments
    /// * `topic_name` - Human-readable topic name
    ///
    /// # Returns
    /// Number of subscribers matched to the topic.
    pub fn count_matched_subscriptions(&self, topic_name: &str) -> usize {
        self.count_subscribers(topic_name)
    }

    /// Count matched publishers for a subscription on a topic.
    ///
    /// # Arguments
    /// * `topic_name` - Human-readable topic name
    ///
    /// # Returns
    /// Number of publishers matched to the topic.
    pub fn count_matched_publishers(&self, topic_name: &str) -> usize {
        self.count_publishers(topic_name)
    }

    /// Check whether a service is available (has a server).
    ///
    /// # Arguments
    /// * `service_name` - Human-readable service name
    ///
    /// # Returns
    /// `true` if a service server exists for the given name.
    pub fn service_available(&self, service_name: &str) -> bool {
        if !self.graph_service_visible(service_name) {
            return false;
        }
        let svcs = self.graph_cache.local_services.read().unwrap();
        if svcs.values().any(|e| e.service_name == service_name) {
            return true;
        }
        drop(svcs);
        let svc_topic_name = format!("{}{}", super::SERVICE_RESPONSE_PREFIX, service_name);
        if let Some(shm) = self.daemon_shm_view() {
            use crate::daemon::discovery_shm::MAX_TOPIC_NAME_LEN;
            let _gen = shm.header().generation.load(Ordering::Acquire);
            for entry in shm.node_table() {
                if entry.state.load(Ordering::Acquire) != 2 {
                    continue;
                }
                if entry.domain_id != self.domain_id && !self.include_all_domains {
                    continue;
                }
                for te in &entry.published_topics[..entry.pub_count as usize] {
                    if !self.topic_entry_matches_partition(te) {
                        continue;
                    }
                    let name_end = te
                        .topic_name
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(MAX_TOPIC_NAME_LEN);
                    let name = std::str::from_utf8(&te.topic_name[..name_end]).unwrap_or("");
                    if name == svc_topic_name {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Get publishers by node name.
    ///
    /// # Arguments
    /// * `node_name` - Human-readable node name
    /// * `node_ns` - Node namespace
    ///
    /// # Returns
    /// Vector of (topic_name, vec of type strings) tuples.
    pub fn get_publishers_by_node(
        &self,
        node_name: &str,
        node_ns: &str,
    ) -> Vec<(String, Vec<String>)> {
        self.wait_for_discovery();
        let mut result: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        {
            let pubs = self.graph_cache.local_publishers.read().unwrap();
            for p in pubs.values().flatten() {
                if Self::node_identity_matches(&p.node_name, &p.node_namespace, node_name, node_ns)
                    && !self.is_internal_service_topic(p.topic_hash)
                    && self.graph_topic_visible(&p.topic_name)
                {
                    result
                        .entry(p.topic_name.clone())
                        .or_insert_with(|| vec![p.topic_type.clone()]);
                }
            }
        }
        if let Some(shm) = self.daemon_shm_view() {
            use crate::daemon::discovery_shm::{
                MAX_NODE_NAME_LEN, MAX_NODE_NS_LEN, MAX_TOPIC_NAME_LEN, MAX_TOPIC_TYPE_LEN,
            };
            let _gen = shm.header().generation.load(Ordering::Acquire);
            for entry in shm.node_table() {
                if entry.state.load(Ordering::Acquire) != 2
                    || entry.node_id == self.node_id
                    || (entry.domain_id != self.domain_id && !self.include_all_domains)
                    || !crate::daemon::discovery_shm::is_daemon_node_alive(entry)
                {
                    continue;
                }
                let name_end = entry
                    .node_name
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(MAX_NODE_NAME_LEN);
                let entry_name = std::str::from_utf8(&entry.node_name[..name_end]).unwrap_or("");
                let ns_end = entry
                    .node_namespace
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(MAX_NODE_NS_LEN);
                let entry_ns = std::str::from_utf8(&entry.node_namespace[..ns_end]).unwrap_or("/");
                for te in &entry.published_topics[..entry.pub_count as usize] {
                    if !Self::topic_entry_owner_matches(
                        te, entry_name, entry_ns, node_name, node_ns,
                    ) || !self.topic_entry_matches_partition(te)
                    {
                        continue;
                    }
                    let name_end = te
                        .topic_name
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(MAX_TOPIC_NAME_LEN);
                    let name = std::str::from_utf8(&te.topic_name[..name_end]).unwrap_or("");
                    if name.is_empty()
                        || super::is_service_topic_metadata(name)
                        || !self.graph_topic_visible(name)
                    {
                        continue;
                    }
                    let type_end = te
                        .topic_type
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(MAX_TOPIC_TYPE_LEN);
                    let type_str =
                        std::str::from_utf8(&te.topic_type[..type_end]).unwrap_or("unknown");
                    result
                        .entry(name.to_string())
                        .or_insert_with(|| vec![type_str.to_string()]);
                }
            }
        }
        result.into_iter().collect()
    }

    /// Get subscribers by node name.
    ///
    /// # Arguments
    /// * `node_name` - Human-readable node name
    /// * `node_ns` - Node namespace
    ///
    /// # Returns
    /// Vector of (topic_name, vec of type strings) tuples.
    pub fn get_subscribers_by_node(
        &self,
        node_name: &str,
        node_ns: &str,
    ) -> Vec<(String, Vec<String>)> {
        self.wait_for_discovery();
        let mut result: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        {
            let subs = self.graph_cache.local_subscriptions.read().unwrap();
            for s in subs.values().flatten() {
                if Self::node_identity_matches(&s.node_name, &s.node_namespace, node_name, node_ns)
                    && !self.is_internal_service_topic(s.topic_hash)
                    && self.graph_topic_visible(&s.topic_name)
                {
                    result
                        .entry(s.topic_name.clone())
                        .or_insert_with(|| vec![s.topic_type.clone()]);
                }
            }
        }
        if let Some(shm) = self.daemon_shm_view() {
            use crate::daemon::discovery_shm::{
                MAX_NODE_NAME_LEN, MAX_NODE_NS_LEN, MAX_TOPIC_NAME_LEN, MAX_TOPIC_TYPE_LEN,
            };
            let _gen = shm.header().generation.load(Ordering::Acquire);
            for entry in shm.node_table() {
                if entry.state.load(Ordering::Acquire) != 2
                    || entry.node_id == self.node_id
                    || (entry.domain_id != self.domain_id && !self.include_all_domains)
                    || !crate::daemon::discovery_shm::is_daemon_node_alive(entry)
                {
                    continue;
                }
                let name_end = entry
                    .node_name
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(MAX_NODE_NAME_LEN);
                let entry_name = std::str::from_utf8(&entry.node_name[..name_end]).unwrap_or("");
                let ns_end = entry
                    .node_namespace
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(MAX_NODE_NS_LEN);
                let entry_ns = std::str::from_utf8(&entry.node_namespace[..ns_end]).unwrap_or("/");
                for te in &entry.subscribed_topics[..entry.sub_count as usize] {
                    if !Self::topic_entry_owner_matches(
                        te, entry_name, entry_ns, node_name, node_ns,
                    ) || !self.topic_entry_matches_partition(te)
                    {
                        continue;
                    }
                    let name_end = te
                        .topic_name
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(MAX_TOPIC_NAME_LEN);
                    let name = std::str::from_utf8(&te.topic_name[..name_end]).unwrap_or("");
                    if name.is_empty()
                        || super::is_service_topic_metadata(name)
                        || !self.graph_topic_visible(name)
                    {
                        continue;
                    }
                    let type_end = te
                        .topic_type
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(MAX_TOPIC_TYPE_LEN);
                    let type_str =
                        std::str::from_utf8(&te.topic_type[..type_end]).unwrap_or("unknown");
                    result
                        .entry(name.to_string())
                        .or_insert_with(|| vec![type_str.to_string()]);
                }
            }
        }
        result.into_iter().collect()
    }

    /// Get services by node name.
    ///
    /// # Arguments
    /// * `node_name` - Human-readable node name
    /// * `node_ns` - Node namespace
    ///
    /// # Returns
    /// Vector of (service_name, vec of type strings) tuples.
    pub fn get_services_by_node(
        &self,
        node_name: &str,
        node_ns: &str,
    ) -> Vec<(String, Vec<String>)> {
        self.wait_for_discovery();
        let mut result: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        {
            let svcs = self.graph_cache.local_services.read().unwrap();
            for s in svcs.values() {
                if Self::node_identity_matches(&s.node_name, &s.node_namespace, node_name, node_ns)
                    && self.graph_service_visible(&s.service_name)
                {
                    result
                        .entry(s.service_name.clone())
                        .or_insert_with(|| vec![s.service_type.clone()]);
                }
            }
        }
        if let Some(shm) = self.daemon_shm_view() {
            use crate::daemon::discovery_shm::{
                MAX_NODE_NAME_LEN, MAX_NODE_NS_LEN, MAX_TOPIC_NAME_LEN, MAX_TOPIC_TYPE_LEN,
            };
            let _gen = shm.header().generation.load(Ordering::Acquire);
            for entry in shm.node_table() {
                if entry.state.load(Ordering::Acquire) != 2
                    || entry.node_id == self.node_id
                    || (entry.domain_id != self.domain_id && !self.include_all_domains)
                    || !crate::daemon::discovery_shm::is_daemon_node_alive(entry)
                {
                    continue;
                }
                let name_end = entry
                    .node_name
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(MAX_NODE_NAME_LEN);
                let entry_name = std::str::from_utf8(&entry.node_name[..name_end]).unwrap_or("");
                let ns_end = entry
                    .node_namespace
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(MAX_NODE_NS_LEN);
                let entry_ns = std::str::from_utf8(&entry.node_namespace[..ns_end]).unwrap_or("/");
                for te in &entry.subscribed_topics[..entry.sub_count as usize] {
                    if !Self::topic_entry_owner_matches(
                        te, entry_name, entry_ns, node_name, node_ns,
                    ) || !self.topic_entry_matches_partition(te)
                    {
                        continue;
                    }
                    let name_end = te
                        .topic_name
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(MAX_TOPIC_NAME_LEN);
                    let name = std::str::from_utf8(&te.topic_name[..name_end]).unwrap_or("");
                    let service_name = match name.strip_prefix(super::SERVICE_REQUEST_PREFIX) {
                        Some(s) => s,
                        None => continue,
                    };
                    if !self.graph_service_visible(service_name) {
                        continue;
                    }
                    if !result.contains_key(service_name) {
                        let type_end = te
                            .topic_type
                            .iter()
                            .position(|&b| b == 0)
                            .unwrap_or(MAX_TOPIC_TYPE_LEN);
                        let type_str =
                            std::str::from_utf8(&te.topic_type[..type_end]).unwrap_or("unknown");
                        result.insert(service_name.to_string(), vec![type_str.to_string()]);
                    }
                }
            }
        }
        result.into_iter().collect()
    }

    /// Get clients by node name.
    ///
    /// # Arguments
    /// * `node_name` - Human-readable node name
    /// * `node_ns` - Node namespace
    ///
    /// # Returns
    /// Vector of (service_name, vec of type strings) tuples.
    pub fn get_clients_by_node(
        &self,
        node_name: &str,
        node_ns: &str,
    ) -> Vec<(String, Vec<String>)> {
        self.wait_for_discovery();
        let mut result: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        {
            let clients = self.graph_cache.local_clients.read().unwrap();
            for c in clients.values() {
                if Self::node_identity_matches(&c.node_name, &c.node_namespace, node_name, node_ns)
                    && self.graph_service_visible(&c.service_name)
                {
                    result
                        .entry(c.service_name.clone())
                        .or_insert_with(|| vec![c.service_type.clone()]);
                }
            }
        }
        if let Some(shm) = self.daemon_shm_view() {
            use crate::daemon::discovery_shm::{
                MAX_NODE_NAME_LEN, MAX_NODE_NS_LEN, MAX_TOPIC_NAME_LEN, MAX_TOPIC_TYPE_LEN,
            };
            let _gen = shm.header().generation.load(Ordering::Acquire);
            for entry in shm.node_table() {
                if entry.state.load(Ordering::Acquire) != 2
                    || entry.node_id == self.node_id
                    || (entry.domain_id != self.domain_id && !self.include_all_domains)
                    || !crate::daemon::discovery_shm::is_daemon_node_alive(entry)
                {
                    continue;
                }
                let name_end = entry
                    .node_name
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(MAX_NODE_NAME_LEN);
                let entry_name = std::str::from_utf8(&entry.node_name[..name_end]).unwrap_or("");
                let ns_end = entry
                    .node_namespace
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(MAX_NODE_NS_LEN);
                let entry_ns = std::str::from_utf8(&entry.node_namespace[..ns_end]).unwrap_or("/");
                for te in &entry.published_topics[..entry.pub_count as usize] {
                    if !Self::topic_entry_owner_matches(
                        te, entry_name, entry_ns, node_name, node_ns,
                    ) || !self.topic_entry_matches_partition(te)
                    {
                        continue;
                    }
                    let name_end = te
                        .topic_name
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(MAX_TOPIC_NAME_LEN);
                    let name = std::str::from_utf8(&te.topic_name[..name_end]).unwrap_or("");
                    let service_name = match name.strip_prefix(super::SERVICE_REQUEST_PREFIX) {
                        Some(s) => s,
                        None => continue,
                    };
                    if !self.graph_service_visible(service_name) {
                        continue;
                    }
                    if !result.contains_key(service_name) {
                        let type_end = te
                            .topic_type
                            .iter()
                            .position(|&b| b == 0)
                            .unwrap_or(MAX_TOPIC_TYPE_LEN);
                        let type_str =
                            std::str::from_utf8(&te.topic_type[..type_end]).unwrap_or("unknown");
                        result.insert(service_name.to_string(), vec![type_str.to_string()]);
                    }
                }
            }
        }
        result.into_iter().collect()
    }

    /// Get publisher info for a topic.
    ///
    /// # Arguments
    /// * `topic_name` - Human-readable topic name
    ///
    /// # Returns
    /// Vector of endpoint info for matching publishers.
    pub fn get_publishers_info(&self, topic_name: &str) -> Vec<TopicEndpointInfo> {
        self.wait_for_discovery();
        if !self.graph_topic_visible(topic_name) {
            return Vec::new();
        }
        let topic_hash = crate::security_config::partitioned_fxhash(topic_name);
        let mut result: Vec<TopicEndpointInfo> = Vec::new();
        // Local publishers
        let pubs = self.graph_cache.local_publishers.read().unwrap();
        for e in pubs
            .values()
            .flatten()
            .filter(|e| e.topic_hash == topic_hash)
        {
            result.push(TopicEndpointInfo {
                node_name: e.node_name.clone(),
                node_namespace: e.node_namespace.clone(),
                topic_type: e.topic_type.clone(),
                topic_name: e.topic_name.clone(),
                gid: e.gid,
                qos: e.qos,
                transport_kind: "qaxon".to_string(),
                partitions: e.dds.partitions.clone(),
                data_tags: dds_data_tags_sorted(&e.dds.data_tags),
            });
        }
        drop(pubs);
        {
            if let Some(shm) = self.daemon_shm_view() {
                use std::sync::atomic::Ordering;
                let _gen = shm.header().generation.load(Ordering::Acquire);
                for entry in shm.node_table() {
                    if entry.state.load(Ordering::Acquire) != 2 {
                        continue;
                    }
                    if entry.domain_id != self.domain_id && !self.include_all_domains {
                        continue;
                    }
                    if entry.node_id == self.node_id {
                        continue;
                    }
                    if !crate::daemon::discovery_shm::is_daemon_node_alive(entry) {
                        continue;
                    }
                    let shm_node_name = {
                        use crate::daemon::discovery_shm::MAX_NODE_NAME_LEN;
                        let name_end = entry
                            .node_name
                            .iter()
                            .position(|&b| b == 0)
                            .unwrap_or(MAX_NODE_NAME_LEN);
                        std::str::from_utf8(&entry.node_name[..name_end])
                            .unwrap_or("")
                            .to_string()
                    };
                    let shm_node_ns = {
                        use crate::daemon::discovery_shm::MAX_NODE_NS_LEN;
                        let ns_end = entry
                            .node_namespace
                            .iter()
                            .position(|&b| b == 0)
                            .unwrap_or(MAX_NODE_NS_LEN);
                        std::str::from_utf8(&entry.node_namespace[..ns_end])
                            .unwrap_or("/")
                            .to_string()
                    };
                    let entry_pubs = &entry.published_topics[..entry.inline_pub_count()];
                    for te in entry_pubs.iter().filter(|te| te.hash == topic_hash) {
                        let shm_topic_type = {
                            use crate::daemon::discovery_shm::MAX_TOPIC_TYPE_LEN;
                            let type_end = te
                                .topic_type
                                .iter()
                                .position(|&b| b == 0)
                                .unwrap_or(MAX_TOPIC_TYPE_LEN);
                            let t = std::str::from_utf8(&te.topic_type[..type_end]).unwrap_or("");
                            if t.is_empty() {
                                "unknown/msg/Unknown".to_string()
                            } else {
                                t.to_string()
                            }
                        };
                        let endpoint_node_name = fixed_cstr(&te.node_name, "");
                        let endpoint_node_ns = fixed_cstr(&te.node_namespace, "");
                        let proper_node_name = if !endpoint_node_name.is_empty() {
                            endpoint_node_name
                        } else if shm_node_name.is_empty() {
                            format!("node_{}", entry.node_id)
                        } else {
                            shm_node_name.clone()
                        };
                        let proper_node_ns = if endpoint_node_ns.is_empty() {
                            shm_node_ns.clone()
                        } else {
                            endpoint_node_ns
                        };
                        let gid = if te.gid != [0u8; 16] {
                            te.gid
                        } else {
                            make_gid("pub", entry.node_id, topic_hash)
                        };
                        let pub_qos = Self::entry_fields_to_qos(
                            te.qos_reliability,
                            te.qos_durability,
                            te.qos_history_kind,
                            te.qos_history_depth,
                            te.qos_deadline_sec,
                            te.qos_deadline_nsec,
                            te.qos_lifespan_sec,
                            te.qos_lifespan_nsec,
                            te.qos_liveliness,
                            te.qos_liveliness_lease_sec,
                            te.qos_liveliness_lease_nsec,
                        );
                        result.push(TopicEndpointInfo {
                            node_name: proper_node_name,
                            node_namespace: proper_node_ns,
                            topic_type: shm_topic_type,
                            topic_name: topic_name.to_string(),
                            gid,
                            qos: pub_qos,
                            transport_kind: "qaxon".to_string(),
                            partitions: te.dds_partition_list(),
                            data_tags: entry_dds_data_tags(te),
                        });
                    }
                }
            }
        }
        result
    }

    /// Get subscription info for a topic.
    ///
    /// # Arguments
    /// * `topic_name` - Human-readable topic name
    ///
    /// # Returns
    /// Vector of endpoint info for matching subscriptions.
    pub fn get_subscriptions_info(&self, topic_name: &str) -> Vec<TopicEndpointInfo> {
        self.wait_for_discovery();
        if !self.graph_topic_visible(topic_name) {
            return Vec::new();
        }
        let topic_hash = crate::security_config::partitioned_fxhash(topic_name);
        let mut result: Vec<TopicEndpointInfo> = Vec::new();
        // Local subscriptions
        let subs = self.graph_cache.local_subscriptions.read().unwrap();
        for e in subs
            .values()
            .flatten()
            .filter(|e| e.topic_hash == topic_hash)
        {
            result.push(TopicEndpointInfo {
                node_name: e.node_name.clone(),
                node_namespace: e.node_namespace.clone(),
                topic_type: e.topic_type.clone(),
                topic_name: e.topic_name.clone(),
                gid: e.gid,
                qos: e.qos,
                transport_kind: "qaxon".to_string(),
                partitions: e.dds.partitions.clone(),
                data_tags: dds_data_tags_sorted(&e.dds.data_tags),
            });
        }
        drop(subs);
        {
            if let Some(shm) = self.daemon_shm_view() {
                use crate::daemon::discovery_shm::{
                    MAX_NODE_NAME_LEN, MAX_NODE_NS_LEN, MAX_TOPIC_TYPE_LEN,
                };
                use std::sync::atomic::Ordering;
                let _gen = shm.header().generation.load(Ordering::Acquire);
                for entry in shm.node_table() {
                    if entry.state.load(Ordering::Acquire) != 2 {
                        continue;
                    }
                    if entry.domain_id != self.domain_id && !self.include_all_domains {
                        continue;
                    }
                    if entry.node_id == self.node_id {
                        continue;
                    }
                    if !crate::daemon::discovery_shm::is_daemon_node_alive(entry) {
                        continue;
                    }
                    let shm_node_name = {
                        let name_end = entry
                            .node_name
                            .iter()
                            .position(|&b| b == 0)
                            .unwrap_or(MAX_NODE_NAME_LEN);
                        std::str::from_utf8(&entry.node_name[..name_end])
                            .unwrap_or("")
                            .to_string()
                    };
                    let shm_node_ns = {
                        let ns_end = entry
                            .node_namespace
                            .iter()
                            .position(|&b| b == 0)
                            .unwrap_or(MAX_NODE_NS_LEN);
                        std::str::from_utf8(&entry.node_namespace[..ns_end])
                            .unwrap_or("/")
                            .to_string()
                    };
                    let entry_subs = &entry.subscribed_topics[..entry.inline_sub_count()];
                    for te in entry_subs.iter().filter(|te| te.hash == topic_hash) {
                        let shm_topic_type = {
                            let type_end = te
                                .topic_type
                                .iter()
                                .position(|&b| b == 0)
                                .unwrap_or(MAX_TOPIC_TYPE_LEN);
                            let t = std::str::from_utf8(&te.topic_type[..type_end]).unwrap_or("");
                            if t.is_empty() {
                                "unknown/msg/Unknown".to_string()
                            } else {
                                t.to_string()
                            }
                        };
                        let endpoint_node_name = fixed_cstr(&te.node_name, "");
                        let endpoint_node_ns = fixed_cstr(&te.node_namespace, "");
                        let proper_node_name = if !endpoint_node_name.is_empty() {
                            endpoint_node_name
                        } else if shm_node_name.is_empty() {
                            format!("node_{}", entry.node_id)
                        } else {
                            shm_node_name.clone()
                        };
                        let proper_node_ns = if endpoint_node_ns.is_empty() {
                            shm_node_ns.clone()
                        } else {
                            endpoint_node_ns
                        };
                        let gid = if te.gid != [0u8; 16] {
                            te.gid
                        } else {
                            make_gid("sub", entry.node_id, topic_hash)
                        };
                        let sub_qos = Self::entry_fields_to_qos(
                            te.qos_reliability,
                            te.qos_durability,
                            te.qos_history_kind,
                            te.qos_history_depth,
                            te.qos_deadline_sec,
                            te.qos_deadline_nsec,
                            te.qos_lifespan_sec,
                            te.qos_lifespan_nsec,
                            te.qos_liveliness,
                            te.qos_liveliness_lease_sec,
                            te.qos_liveliness_lease_nsec,
                        );
                        result.push(TopicEndpointInfo {
                            node_name: proper_node_name,
                            node_namespace: proper_node_ns,
                            topic_type: shm_topic_type,
                            topic_name: topic_name.to_string(),
                            gid,
                            qos: sub_qos,
                            transport_kind: "qaxon".to_string(),
                            partitions: te.dds_partition_list(),
                            data_tags: entry_dds_data_tags(te),
                        });
                    }
                }
            }
        }
        result
    }

    /// Get actual QoS for a service endpoint.
    ///
    /// role: 0=request-reader, 1=response-sender, 2=request-sender, 3=response-reader
    pub fn service_actual_qos(&self, service_name: &str, role: u8) -> Option<QosProfile> {
        let service_id = crate::security_config::partitioned_fxhash(service_name);
        let topic_hash = match role {
            0 => service_request_topic(service_id),
            1 => service_response_topic(service_id),
            2 => service_request_topic(service_id),
            3 => service_response_topic(service_id),
            _ => return None,
        };
        match role {
            0 | 3 => self
                .graph_cache
                .local_subscriptions
                .read()
                .unwrap()
                .get(&topic_hash)
                .and_then(|entries| entries.first())
                .map(|e| e.qos),
            1 | 2 => self
                .graph_cache
                .local_publishers
                .read()
                .unwrap()
                .get(&topic_hash)
                .and_then(|entries| entries.first())
                .map(|e| e.qos),
            _ => None,
        }
    }

    /// Get the local node's human-readable name.
    pub fn get_node_name(&self) -> String {
        self.graph_cache.node_name.read().unwrap().clone()
    }

    /// Get the local node's namespace.
    pub fn get_node_namespace(&self) -> String {
        self.graph_cache.node_namespace.read().unwrap().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::{insert_topic_type, node_name_from_service_name};
    use std::collections::HashMap;

    #[test]
    fn test_node_name_from_standard_service_name() {
        assert_eq!(
            node_name_from_service_name("/controller_server/get_state"),
            Some(("controller_server".to_string(), "/".to_string()))
        );
        assert_eq!(
            node_name_from_service_name("/local_costmap/local_costmap/get_parameters"),
            Some(("local_costmap".to_string(), "/local_costmap".to_string()))
        );
        assert_eq!(
            node_name_from_service_name("/navigate_to_pose/_action/send_goal"),
            None
        );
    }

    #[test]
    fn topic_names_and_types_are_deterministically_sorted() {
        use crate::qos::QosProfile;
        use crate::session::Session;
        use crate::types::fxhash;

        let session = Session::new(9001, 0);
        let names = ["/z_topic", "/a_topic", "/m_topic"];
        let qos = QosProfile::default_sensor();
        for name in names {
            session
                .create_publisher(name, "std_msgs/msg/String", fxhash(name), &qos)
                .unwrap();
        }
        let topics = session.get_topic_names_and_types();
        let mut previous: Option<&str> = None;
        for (name, _type) in &topics {
            if let Some(previous) = previous {
                assert!(
                    previous <= name.as_str(),
                    "topic list is not sorted: {previous} before {name}"
                );
            }
            previous = Some(name);
        }
        for name in names {
            crate::local::remove_ring_storage(&crate::session::local_channel_name(0, fxhash(name)));
        }
    }

    #[test]
    fn test_known_subscription_type_replaces_unknown_cached_type() {
        let mut topics = HashMap::new();
        insert_topic_type(
            &mut topics,
            "/subscriber_only".to_string(),
            "unknown/msg/Unknown".to_string(),
        );
        insert_topic_type(
            &mut topics,
            "/subscriber_only".to_string(),
            "std_msgs/msg/String".to_string(),
        );

        assert_eq!(
            topics.get("/subscriber_only").map(String::as_str),
            Some("std_msgs/msg/String")
        );
    }

    #[test]
    fn duplicate_topic_endpoints_on_one_node_are_all_reported() {
        use crate::daemon::discovery_shm::{ShmDiscovery, TopicEntry};
        use crate::session::Session;
        use crate::types::fxhash;
        use std::sync::atomic::Ordering;

        let shm_name = format!("/qaxon_graph_dup_test_{}", std::process::id());
        let _ = ShmDiscovery::destroy(&shm_name);
        let shm = ShmDiscovery::create(&shm_name, 4, 0).unwrap();
        let topic = "/duplicate_topic";
        let hash = fxhash(topic);
        let make_entry = || {
            let mut entry = TopicEntry {
                hash,
                qos_reliability: 1,
                ..Default::default()
            };
            let bytes = topic.as_bytes();
            entry.topic_name[..bytes.len()].copy_from_slice(bytes);
            let ty = b"std_msgs/msg/String";
            entry.topic_type[..ty.len()].copy_from_slice(ty);
            entry
        };
        {
            let table = shm.node_table_mut();
            let remote = &mut table[1];
            remote.state.store(2, Ordering::Release);
            remote.domain_id = 7;
            remote.node_id = 4242;
            remote.pid = 0;
            remote.daemon_origin = 99;
            remote.pub_count = 2;
            remote.published_topics[0] = make_entry();
            remote.published_topics[1] = make_entry();
            remote.sub_count = 2;
            remote.subscribed_topics[0] = make_entry();
            remote.subscribed_topics[1] = make_entry();
        }
        let mut session = Session::new(100, 7);
        session.set_daemon_shm_observer(shm, 0, false);
        assert_eq!(session.get_publishers_info(topic).len(), 2);
        assert_eq!(session.get_subscriptions_info(topic).len(), 2);
        assert_eq!(session.count_publishers(topic), 2);
        assert_eq!(session.count_subscribers(topic), 2);
        drop(session);
        let _ = ShmDiscovery::destroy(&shm_name);
    }

    #[test]
    fn destroying_all_nodes_removes_local_graph_identity() {
        use crate::session::Session;

        let session = Session::new(101, 7);
        session.register_node_name("first_node", "/");
        assert_eq!(session.get_node_names(), vec!["first_node".to_string()]);
        session.register_node_name("second_node", "/robot");
        // All live nodes in one context are reported, not only the newest.
        assert_eq!(
            session.get_node_names(),
            vec!["first_node".to_string(), "second_node".to_string()]
        );
        session.unregister_node_name("second_node", "/robot");
        assert_eq!(session.get_node_names(), vec!["first_node".to_string()]);
        session.unregister_node_name("first_node", "/");
        assert!(
            session.get_node_names().is_empty(),
            "last destroyed node must not leave a ghost graph entry"
        );
    }

    #[test]
    fn duplicate_local_endpoints_have_distinct_gids() {
        use crate::qos::QosProfile;
        use crate::session::Session;
        use crate::types::fxhash;

        let session = Session::new(103, 7);
        let topic = "/duplicate_gid_topic";
        let hash = fxhash(topic);
        let qos = QosProfile::default_sensor();
        let first = session
            .create_publisher_with_gid(topic, "std_msgs/msg/String", hash, &qos)
            .unwrap();
        let second = session
            .create_publisher_with_gid(topic, "std_msgs/msg/String", hash, &qos)
            .unwrap();
        assert_ne!(first, second);
        session
            .create_subscription(topic, "std_msgs/msg/String", hash, &qos)
            .unwrap();
        session
            .create_subscription(topic, "std_msgs/msg/String", hash, &qos)
            .unwrap();
        let pubs = session.get_publishers_info(topic);
        let subs = session.get_subscriptions_info(topic);
        assert_eq!(pubs.len(), 2);
        assert_eq!(subs.len(), 2);
        assert_ne!(pubs[0].gid, pubs[1].gid);
        assert_ne!(subs[0].gid, subs[1].gid);
        crate::local::remove_ring_storage(&crate::session::local_channel_name(7, hash));
    }

    #[test]
    fn dds_partition_matching_uses_intersection_across_graph_and_daemon() {
        let mut writer = crate::daemon::discovery_shm::TopicEntry::default();
        let mut reader = crate::daemon::discovery_shm::TopicEntry::default();
        writer
            .set_dds_partitions(&["A".into(), "B".into()])
            .unwrap();
        reader
            .set_dds_partitions(&["B".into(), "C".into()])
            .unwrap();
        let writer_partitions = writer.dds_partition_list();
        let reader_partitions = reader.dds_partition_list();
        assert!(crate::security_config::dds_partition_lists_match(
            &writer_partitions,
            &reader_partitions
        ));
        assert!(crate::daemon::discovery_shm::topic_entry_qos_compatible(
            &writer, &reader
        ));

        reader.set_dds_partitions(&["C".into()]).unwrap();
        let reader_partitions = reader.dds_partition_list();
        assert!(!crate::security_config::dds_partition_lists_match(
            &writer_partitions,
            &reader_partitions
        ));
        assert!(!crate::daemon::discovery_shm::topic_entry_qos_compatible(
            &writer, &reader
        ));
    }

    #[test]
    fn multiple_nodes_in_one_session_keep_distinct_owners_and_enclaves() {
        use crate::qos::QosProfile;
        use crate::session::Session;
        use crate::types::fxhash;

        let session = Session::new(102, 7);
        session.set_enclave("/robot");
        session.register_node_name("first_node", "/");
        let topic = "/owned_by_first";
        let qos = QosProfile::default_sensor();
        session
            .create_publisher(topic, "std_msgs/msg/String", fxhash(topic), &qos)
            .unwrap();
        session.register_node_name("second_node", "/robot");
        let pubs = session.get_publishers_by_node("first_node", "/");
        assert!(
            pubs.iter().any(|(name, _)| name == topic),
            "endpoint must stay attributed to its creating node: {pubs:?}"
        );
        assert!(
            session
                .get_publishers_by_node("second_node", "/robot")
                .is_empty(),
            "newer node must not inherit the earlier node's publisher"
        );
        let nodes = session.get_node_names_with_enclaves();
        assert!(nodes.contains(&(
            "first_node".to_string(),
            "/".to_string(),
            "/robot".to_string()
        )));
        assert!(nodes.contains(&(
            "second_node".to_string(),
            "/robot".to_string(),
            "/robot".to_string()
        )));
    }
}
