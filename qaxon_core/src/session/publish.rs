use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

static TRACE_PUB_COUNTER: AtomicU64 = AtomicU64::new(0);

use super::{is_streaming_frame, topic_ring_layout, Session};
use crate::events::EventKind;
use crate::local::LocalPubSub;
use crate::resource::LeakyBucket;
use crate::types::*;

impl Session {
    /// Check the ACL for a topic using explicit per-endpoint DDS metadata.
    pub(crate) fn acl_allows_with_dds(
        &self,
        direction: AclDirection,
        topic_hash: TopicHash,
        metadata: &crate::types::DdsEndpointMetadata,
    ) -> bool {
        let policy = self.security_policy();
        let acl_active = self.acl_active.load(std::sync::atomic::Ordering::Relaxed);
        if policy.is_none() && !acl_active {
            return true;
        }
        // Borrow the cached name; do not clone it on every publish. The ACL
        // check only runs when rules exist, so the read lock and engine lock
        // are both off the default hot path.
        let names = self.topic_name_cache.read().unwrap();
        let raw_label = names.get(&topic_hash).map(String::as_str);
        if let Some(policy) = policy.as_ref() {
            let Some(raw) = raw_label else {
                let target = format!("topic hash {:x} (unregistered)", topic_hash);
                drop(names);
                self.audit_permission_denied(direction, &target);
                return false;
            };
            let dds_topic = crate::security_config::dds_topic_for_label(raw);
            if !policy.allows_dds_with_context(
                &dds_topic,
                direction,
                &metadata.partitions,
                &metadata.data_tags,
            ) {
                let target = raw.to_string();
                drop(names);
                self.audit_permission_denied(direction, &target);
                return false;
            }
        }
        if !acl_active {
            return true;
        }
        let acl = self.acl_engine.lock().unwrap();
        // Service internal topics are cached with a marker prefix; match ACL
        // rules against the bare service name as well as the topic hash.
        let acl_label = raw_label.map(|name| {
            name.strip_prefix(super::SERVICE_REQUEST_PREFIX)
                .or_else(|| name.strip_prefix(super::SERVICE_RESPONSE_PREFIX))
                .unwrap_or(name)
        });
        let allowed = acl_label.is_some_and(|label| acl.check(direction, label))
            || acl.check(direction, &format!("{:x}", topic_hash));
        if allowed {
            return true;
        }
        let target = acl_label
            .map(str::to_string)
            .unwrap_or_else(|| format!("topic hash {:x}", topic_hash));
        drop(acl);
        drop(names);
        self.audit_permission_denied(direction, &target);
        false
    }

    /// Check the ACL for a topic using this session's default DDS metadata.
    pub(crate) fn acl_allows(&self, direction: AclDirection, topic_hash: TopicHash) -> bool {
        match self.default_dds_metadata() {
            Ok(metadata) => self.acl_allows_with_dds(direction, topic_hash, &metadata),
            Err(error) => {
                let target = format!("invalid DDS metadata: {error}");
                self.audit_permission_denied(direction, &target);
                false
            }
        }
    }

    /// Check ACL and SROS2 permissions against an explicit topic name and
    /// endpoint DDS metadata before the topic cache entry is populated.
    pub(crate) fn acl_allows_topic_name_with_dds(
        &self,
        direction: AclDirection,
        topic_name: &str,
        topic_hash: TopicHash,
        metadata: &crate::types::DdsEndpointMetadata,
    ) -> bool {
        let policy = self.security_policy();
        if let Some(policy) = policy.as_ref() {
            let dds_topic = crate::security_config::dds_topic_name(topic_name);
            if !policy.allows_dds_with_context(
                &dds_topic,
                direction,
                &metadata.partitions,
                &metadata.data_tags,
            ) {
                self.audit_permission_denied(direction, topic_name);
                return false;
            }
        }
        if !self.acl_active.load(std::sync::atomic::Ordering::Relaxed) {
            return true;
        }
        let acl = self.acl_engine.lock().unwrap();
        if acl.check(direction, topic_name) || acl.check(direction, &format!("{:x}", topic_hash)) {
            return true;
        }
        drop(acl);
        self.audit_permission_denied(direction, topic_name);
        false
    }

    /// Check ACL for a service endpoint using explicit DDS metadata.
    pub(crate) fn acl_allows_service_with_dds(
        &self,
        direction: AclDirection,
        service_name: &str,
        topic_hash: TopicHash,
        metadata: &crate::types::DdsEndpointMetadata,
    ) -> bool {
        let policy = self.security_policy();
        let acl_active = self.acl_active.load(std::sync::atomic::Ordering::Relaxed);
        if policy.is_none() && !acl_active {
            return true;
        }
        if let Some(policy) = policy.as_ref() {
            let service_id = crate::security_config::partitioned_fxhash(service_name);
            let label = if topic_hash == service_request_topic(service_id) {
                format!("{}{}", super::SERVICE_REQUEST_PREFIX, service_name)
            } else if topic_hash == service_response_topic(service_id) {
                format!("{}{}", super::SERVICE_RESPONSE_PREFIX, service_name)
            } else {
                service_name.to_string()
            };
            let dds_topic = crate::security_config::dds_topic_for_label(&label);
            if !policy.allows_dds_with_context(
                &dds_topic,
                direction,
                &metadata.partitions,
                &metadata.data_tags,
            ) {
                self.audit_permission_denied(direction, service_name);
                return false;
            }
        }
        if !acl_active {
            return true;
        }
        let acl = self.acl_engine.lock().unwrap();
        if acl.check(direction, service_name) || acl.check(direction, &format!("{:x}", topic_hash))
        {
            return true;
        }
        drop(acl);
        self.audit_permission_denied(direction, service_name);
        false
    }

    /// Manually add a remote route for a topic.
    ///
    /// # Arguments
    /// * `topic_hash` - Hashed topic identifier
    /// * `addr` - Remote peer socket address
    pub fn add_remote_route(&self, topic_hash: TopicHash, addr: SocketAddr) {
        let mut routes = self.remote_routes.lock().unwrap();
        let addrs = routes.entry(topic_hash).or_default();
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
    }

    /// Add an ACL rule for a topic pattern.
    ///
    /// # Arguments
    /// * `direction` - Publish or Subscribe
    /// * `topic_pattern` - Topic name or pattern to match
    /// * `allowed` - Whether the direction is permitted
    ///
    /// # Returns
    /// Whether the rule was added successfully.
    pub fn add_acl(&self, direction: AclDirection, topic_pattern: &str, allowed: bool) -> bool {
        // The ACL engine only models allow rules. Refuse a deny request rather
        // than silently installing an allow rule for it.
        if !allowed {
            return false;
        }
        let added = self
            .acl_engine
            .lock()
            .unwrap()
            .add_rule(direction, topic_pattern);
        if added {
            self.acl_active
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        added
    }

    /// Register a node's network address for routing.
    ///
    /// # Arguments
    /// * `node_id` - Remote node identifier
    /// * `addr` - Remote node socket address
    pub fn set_node_addr(&self, node_id: NodeId, addr: SocketAddr) {
        self.known_addrs.write().unwrap().insert(node_id, addr);
    }

    /// Add remote routes for both request and response topics of a service.
    ///
    /// # Arguments
    /// * `service_id` - Unique service identifier
    /// * `node_id` - Remote node hosting the service
    pub fn add_remote_service_route(&self, service_id: ServiceId, node_id: NodeId) {
        let addr = match self.known_addrs.read().unwrap().get(&node_id).copied() {
            Some(a) => a,
            None => {
                return;
            }
        };
        let req = service_request_topic(service_id);
        let res = service_response_topic(service_id);
        let mut routes = self.remote_routes.lock().unwrap();
        for topic in [req, res] {
            let addrs = routes.entry(topic).or_default();
            if !addrs.contains(&addr) {
                addrs.push(addr);
            }
        }
    }

    /// Register a topic hash for discovery advertisement.
    ///
    /// # Arguments
    /// * `topic_hash` - Hashed topic identifier
    pub fn add_published_topic(&self, topic_hash: TopicHash) {
        let mut topics = self.published_topics.write().unwrap();
        if !topics.contains(&topic_hash) {
            topics.push(topic_hash);
        }
    }

    pub(crate) fn add_subscribed_topic(&self, topic_hash: TopicHash) {
        let mut topics = self.subscribed_topics.write().unwrap();
        if !topics.contains(&topic_hash) {
            topics.push(topic_hash);
        }
    }

    /// Create a publisher on the given topic.
    ///
    /// # Arguments
    /// * `topic_name` - Human-readable topic name
    /// * `topic_hash` - Hashed topic identifier
    /// * `qos` - Quality-of-service profile
    ///
    /// # Returns
    /// `Ok(())` on success, or an error string if SHM creation fails.
    pub fn create_publisher(
        &self,
        topic_name: &str,
        topic_type: &str,
        topic_hash: TopicHash,
        qos: &QosProfile,
    ) -> Result<(), String> {
        self.create_publisher_with_gid(topic_name, topic_type, topic_hash, qos)
            .map(|_| ())
    }

    /// Create a publisher and return the unique endpoint GID assigned to it.
    pub fn create_publisher_with_gid(
        &self,
        topic_name: &str,
        topic_type: &str,
        topic_hash: TopicHash,
        qos: &QosProfile,
    ) -> Result<[u8; 16], String> {
        let dds = self.default_dds_metadata()?;
        Self::validate_dds_metadata_shape(&dds)?;
        if !self.acl_allows_topic_name_with_dds(AclDirection::Publish, topic_name, topic_hash, &dds)
        {
            return Err("access denied".into());
        }
        let crypto_policy = crate::security_config::TopicCryptoPolicy::for_topic(topic_name)?;
        if let Some(policy) = self.security_policy() {
            policy.validate_topic_crypto(
                &crate::security_config::dds_topic_name(topic_name),
                crypto_policy,
            )?;
        }
        let (slot_size, effective_depth) = topic_ring_layout(qos, qos.max_message_size);
        let name = super::local_channel_name(self.domain_id, topic_hash);
        let slot_size = slot_size.min(u32::MAX as usize) as u32;
        let existing_publisher = self.publishers.lock().unwrap().get(&topic_hash).cloned();
        let existing_subscription = self.subscriptions.lock().unwrap().get(&topic_hash).cloned();
        // First publisher for this topic in this session — used to stamp a new
        // generation so a reused (orphaned) SHM segment doesn't leak the
        // previous run's retained data to late TRANSIENT_LOCAL subscribers.
        let is_first_publisher = existing_publisher.is_none();
        let existing = existing_publisher.or(existing_subscription);
        let creator = self.ring_creator_for(AclDirection::Publish);
        let pubsub = match existing {
            // The first endpoint on a topic owns its ring layout. A later
            // publisher must share it even when its QoS depth would derive a
            // different slot size.
            Some(pubsub) => pubsub,
            _ => Arc::new(
                LocalPubSub::create_or_attach_with_creator_and_crypto(
                    &name,
                    effective_depth as u32,
                    slot_size,
                    matches!(qos.history, HistoryKind::KeepAll),
                    creator
                        .as_ref()
                        .map(|(enclave, direction)| (enclave.as_str(), *direction)),
                    crypto_policy,
                )
                .map_err(|e| {
                    format!(
                        "failed to create publisher for {topic_name} ({topic_type}): {e}; \
                         clean stale QAXON ring segments, lower QAXON_RING_BUFFER_SIZE_MB/\
                         QAXON_MAX_MESSAGE_SIZE, increase /dev/shm, or set \
                         QAXON_SHM_FALLBACK_DIR/QAXON_SHM_MAX_SLOT_MB"
                    )
                })?,
            ),
        };
        self.validate_ring_security(&pubsub, topic_name, AclDirection::Publish)?;
        // Transient-local rings are shared by independent latched writers
        // (`/tf_static`, `/map`). Resetting the epoch when one of them attaches
        // hides every other writer's retained samples, which disconnects the
        // TF tree after a camera or sensor restart. Orphaned segments are
        // removed by the daemon sweep instead.
        if is_first_publisher
            && qos.durability != Durability::TransientLocal
            && pubsub.should_start_new_generation()
        {
            pubsub.mark_generation();
        }
        if self
            .subscription_counts
            .lock()
            .unwrap()
            .contains_key(&topic_hash)
        {
            self.subscriptions
                .lock()
                .unwrap()
                .insert(topic_hash, pubsub.clone());
        }
        self.publishers.lock().unwrap().insert(topic_hash, pubsub);
        *self
            .publisher_counts
            .lock()
            .unwrap()
            .entry(topic_hash)
            .or_default() += 1;
        let gid = self.next_endpoint_gid("pub", topic_hash);
        self.graph_cache.register_publisher_with_dds(
            topic_hash,
            topic_name,
            topic_type,
            self.node_id,
            *qos,
            gid,
            dds,
        );
        self.add_published_topic(topic_hash);
        self.register_published_topic_with_daemon_gid(topic_hash, topic_name, topic_type, qos, gid);
        self.topic_name_cache
            .write()
            .unwrap()
            .insert(topic_hash, topic_name.to_string());
        self.topic_type_cache
            .write()
            .unwrap()
            .insert(topic_hash, topic_type.to_string());
        self.publisher_qos_cache
            .write()
            .unwrap()
            .insert((self.node_id, topic_hash), RemoteQos::from_qos_profile(qos));
        if qos.durability == Durability::TransientLocal && is_first_publisher {
            self.retained_remote_samples
                .lock()
                .unwrap()
                .insert(topic_hash, std::collections::VecDeque::new());
            self.retained_remote_peers
                .lock()
                .unwrap()
                .remove(&topic_hash);
            self.retained_remote_pending
                .lock()
                .unwrap()
                .remove(&topic_hash);
        }

        if let Some(limit) = qos.bandwidth_limit {
            self.publishers_budget
                .lock()
                .unwrap()
                .insert(topic_hash, LeakyBucket::new(limit));
        }
        if let Some(ref em) = self.event_monitor {
            if let Some(deadline) = qos.deadline {
                if !deadline.is_zero() {
                    let handle = em.create_event(EventKind::DeadlineMissed);
                    let publisher_gid = u64::from_le_bytes(gid[..8].try_into().unwrap());
                    em.register_deadline_monitor(handle, topic_hash, publisher_gid, deadline);
                    self.publisher_event_handles
                        .lock()
                        .unwrap()
                        .entry(topic_hash)
                        .or_default()
                        .push(handle);
                }
            }
        }
        self.signal_graph_eventfds();
        Ok(gid)
    }

    /// Destroy one publisher endpoint for a topic.
    pub fn destroy_publisher(&self, topic_hash: TopicHash) -> Result<(), String> {
        let mut counts = self.publisher_counts.lock().unwrap();
        let count = counts.get_mut(&topic_hash).ok_or("publisher not found")?;
        *count -= 1;
        if *count > 0 {
            drop(counts);
            self.graph_cache.remove_one_publisher(topic_hash);
            self.signal_graph_eventfds();
            return Ok(());
        }
        counts.remove(&topic_hash);
        drop(counts);
        // Stop the per-(peer, topic) QUIC pipelines: a worker must not keep
        // retrying a topic this process no longer publishes.
        if let Some(ref qt) = self.quic_transport {
            qt.close_topic_senders(topic_hash);
        }
        if let Some(ref em) = self.event_monitor {
            let handles = self
                .publisher_event_handles
                .lock()
                .unwrap()
                .remove(&topic_hash);
            if let Some(handles) = handles {
                for handle in handles {
                    em.destroy_event(handle);
                }
            }
        }
        self.publishers.lock().unwrap().remove(&topic_hash);
        self.direct_routes.lock().unwrap().remove(&topic_hash);
        self.publishers_budget.lock().unwrap().remove(&topic_hash);
        self.message_timestamps
            .lock()
            .unwrap()
            .retain(|(th, _), _| *th != topic_hash);
        self.retained_remote_samples
            .lock()
            .unwrap()
            .remove(&topic_hash);
        self.retained_remote_peers
            .lock()
            .unwrap()
            .remove(&topic_hash);
        self.retained_remote_pending
            .lock()
            .unwrap()
            .remove(&topic_hash);
        self.graph_cache
            .local_publishers
            .write()
            .unwrap()
            .remove(&topic_hash);
        self.published_topics
            .write()
            .unwrap()
            .retain(|hash| *hash != topic_hash);
        self.unregister_published_topic_from_daemon(topic_hash);
        if !self
            .subscription_counts
            .lock()
            .unwrap()
            .contains_key(&topic_hash)
        {
            self.publisher_qos_cache
                .write()
                .unwrap()
                .remove(&(self.node_id, topic_hash));
            self.topic_name_cache.write().unwrap().remove(&topic_hash);
            self.topic_type_cache.write().unwrap().remove(&topic_hash);
        }
        self.signal_graph_eventfds();
        Ok(())
    }

    /// Publish a message to the given topic (legacy, no GID — assumes gid=0).
    ///
    /// # Arguments
    /// * `topic_hash` - Hashed topic identifier
    /// * `data` - Raw message bytes
    ///
    /// # Returns
    /// Sequence number on success, or an error if ACL denies or budget is exceeded.
    pub fn publish(&self, topic_hash: TopicHash, data: &[u8]) -> Result<u64, String> {
        self.publish_with_gid(topic_hash, data, [0u8; 16])
    }

    /// Publish a message to the given topic with a publisher GID.
    ///
    /// When `publisher_gid` is non-zero, the deadline monitor for that specific
    /// publisher is reset instead of all monitors for the topic.
    ///
    /// # Arguments
    /// * `topic_hash` - Hashed topic identifier
    /// * `data` - Raw message bytes
    /// * `publisher_gid` - Unique GID for the publishing endpoint
    ///
    /// # Returns
    /// Sequence number on success, or an error if ACL denies or budget is exceeded.
    pub fn publish_with_gid(
        &self,
        topic_hash: TopicHash,
        data: &[u8],
        publisher_gid: [u8; 16],
    ) -> Result<u64, String> {
        self.publish_with_gid_and_sample_tags(topic_hash, data, publisher_gid, None)
    }

    /// Publish a sample carrying per-sample DDS data tags. Tags are
    /// authenticated/encrypted in the SHM slot and enforced against SROS2
    /// permissions on publish and subscribe.
    pub fn publish_with_tags(
        &self,
        topic_hash: TopicHash,
        data: &[u8],
        tags: &[(String, String)],
    ) -> Result<u64, String> {
        let name = self
            .topic_name_cache
            .read()
            .unwrap()
            .get(&topic_hash)
            .cloned()
            .unwrap_or_else(|| format!("{:x}", topic_hash));
        let gid = self.publisher_gid(&name).unwrap_or([0u8; 16]);
        self.publish_with_gid_and_sample_tags(topic_hash, data, gid, Some(tags))
    }

    pub(crate) fn publish_with_gid_and_sample_tags_public(
        &self,
        topic_hash: TopicHash,
        data: &[u8],
        publisher_gid: [u8; 16],
        tags: &[(String, String)],
    ) -> Result<u64, String> {
        self.publish_with_gid_and_sample_tags(topic_hash, data, publisher_gid, Some(tags))
    }

    fn publish_with_gid_and_sample_tags(
        &self,
        topic_hash: TopicHash,
        data: &[u8],
        publisher_gid: [u8; 16],
        sample_tags: Option<&[(String, String)]>,
    ) -> Result<u64, String> {
        let mut metadata = self.publisher_metadata_for_gid(topic_hash, publisher_gid)?;
        if let Some(tags) = sample_tags {
            if !tags.is_empty() {
                let cached_label = self
                    .topic_name_cache
                    .read()
                    .unwrap()
                    .get(&topic_hash)
                    .cloned();
                if cached_label
                    .as_deref()
                    .is_some_and(super::is_service_topic_metadata)
                {
                    return Err(
                        "per-sample DDS data tags are not supported for service request/reply topics; local topic publishers only"
                            .into(),
                    );
                }
                if !self.publishers.lock().unwrap().contains_key(&topic_hash) {
                    return Err(
                        "per-sample DDS data tags require a local topic publisher; services and remote/broker transports are not supported"
                            .into(),
                    );
                }
                // Per-sample tags are currently carried only by the local SHM
                // ring. Local-only publication is allowed even in gateway
                // sessions (broker wake word/transport present) when no remote
                // subscriber exists; matched remote/broker subscribers fail
                // closed instead of receiving a tagless sample.
                if self.has_remote_subscribers_for_topic(topic_hash) {
                    return Err(
                        "per-sample DDS data tags are local-only and not supported across remote/broker transport; refusing to publish degraded sample"
                            .into(),
                    );
                }
                let mut sample_map: HashMap<String, String> = HashMap::new();
                for (name, value) in tags {
                    let name = name.trim().to_string();
                    let value = value.trim().to_string();
                    if sample_map.insert(name, value).is_some() {
                        return Err("duplicate per-sample DDS data tag name".into());
                    }
                }
                // Per-sample tags extend static endpoint tags; a per-sample
                // tag with the same name overrides the endpoint value for
                // this sample's authorization decision.
                for (name, value) in sample_map {
                    metadata.data_tags.insert(name, value);
                }
                if !self.acl_allows_with_dds(AclDirection::Publish, topic_hash, &metadata) {
                    if let Some(policy) = self.security_policy() {
                        let dds_topic =
                            self.dds_topic_label(topic_hash, &format!("{:x}", topic_hash));
                        if !policy.allows_dds_with_context(
                            &dds_topic,
                            AclDirection::Publish,
                            &metadata.partitions,
                            &metadata.data_tags,
                        ) {
                            return Err("access denied by per-sample DDS data tags".into());
                        }
                    }
                    return Err("access denied".into());
                }
            } else if !self.acl_allows_with_dds(AclDirection::Publish, topic_hash, &metadata) {
                return Err("access denied".into());
            }
        } else if !self.acl_allows_with_dds(AclDirection::Publish, topic_hash, &metadata) {
            return Err("access denied".into());
        }
        let mut budget_exceeded = false;
        {
            let budgets = self.publishers_budget.lock().unwrap();
            if let Some(bucket) = budgets.get(&topic_hash) {
                if !bucket.try_send(data.len()) {
                    tracing::warn!(
                        topic_hash = topic_hash,
                        bytes = data.len(),
                        "bandwidth budget exceeded, dropping message"
                    );
                    budget_exceeded = true;
                }
            }
        }
        if budget_exceeded {
            return Err("bandwidth budget exceeded".into());
        }

        let pubsub = self
            .publishers
            .lock()
            .unwrap()
            .get(&topic_hash)
            .cloned()
            .ok_or("publisher not found")?;
        let publisher_qos = self
            .publisher_qos_cache
            .read()
            .unwrap()
            .get(&(self.node_id, topic_hash))
            .copied();
        let source_qos =
            publisher_qos.map(|qos| SourceQos::from_qos_profile(&QosProfile::from(qos)));
        if sample_tags.is_none_or(|tags| tags.is_empty()) {
            if let Some(result) =
                self.try_direct_publish(topic_hash, data, source_qos, publisher_gid)
            {
                return result;
            }
        }
        let reliable = publisher_qos.is_some_and(|qos| qos.reliability == Reliability::Reliable);
        // Short KEEP_LAST streams are latest-wins. A slow display or inference
        // node must not throttle the camera; small control messages keep the
        // wait. This is a QoS rule, not a message-type or topic-name rule.
        let streaming =
            publisher_qos.is_some_and(|qos| is_streaming_frame(&qos.history, data.len()));
        if reliable && !streaming {
            let _ = pubsub.wait_for_space(data.len(), super::reliable_backpressure_timeout());
        }
        let seq = match sample_tags {
            Some(tags) if !tags.is_empty() => pubsub
                .publish_with_tags_and_source(data, publisher_gid, source_qos, tags)
                .map_err(|e| e.to_string())?,
            _ => pubsub
                .publish_with_gid_and_source(data, publisher_gid, source_qos)
                .map_err(|e| e.to_string())?,
        };

        // Gateway mode: wake the host broker's relay loop so it drains this
        // topic immediately. The signal is a no-op (and syscall-free) while no
        // broker is attached, so same-host-only deployments pay nothing.
        if let Some(wake) = self.broker_wake.as_ref() {
            wake.signal();
        }

        crate::qaxon_trace!(
            "event=shm_publish topic_hash={} seq={} bytes={} publisher_gid={:x} transport=shared_memory",
            topic_hash,
            seq,
            data.len(),
            u64::from_le_bytes(publisher_gid[..8].try_into().unwrap_or([0; 8]))
        );

        // Record publish timestamp for lifespan enforcement
        self.message_timestamps
            .lock()
            .unwrap()
            .insert((topic_hash, seq), Instant::now());
        self.retain_remote_sample(topic_hash, seq, data);

        // The subscriber take path prunes these maps, but a publish-only
        // process (e.g. a camera node whose consumers are remote) never takes
        // locally, so without periodic pruning they grow without bound.
        // Prune every 128 publishes to keep the amortized cost negligible.
        if seq % 128 == 0 {
            let oldest = pubsub.oldest_available_seq();
            self.message_timestamps
                .lock()
                .unwrap()
                .retain(|(th, s), _| *th != topic_hash || *s >= oldest);
            pubsub
                .timestamps
                .lock()
                .unwrap()
                .retain(|&s, _| s >= oldest);
            pubsub
                .publisher_gids
                .lock()
                .unwrap()
                .retain(|&s, _| s >= oldest);
        }

        // Update deadline monitoring — per-publisher when GID is known
        if let Some(ref em) = self.event_monitor {
            let gid_u64 = u64::from_le_bytes(publisher_gid[..8].try_into().unwrap_or([0; 8]));
            em.update_deadline_publish_time(topic_hash, gid_u64);
        }

        // Assert liveliness — only for Automatic mode.
        // ManualByTopic / ManualByParticipant require explicit app assertion.
        if let Some(ref em) = self.event_monitor {
            let is_automatic = self
                .publisher_qos_cache
                .read()
                .unwrap()
                .get(&(self.node_id, topic_hash))
                .is_none_or(|rq| rq.liveliness == crate::types::Liveliness::Automatic);
            if is_automatic {
                em.assert_liveliness(self.node_id);
            }
        }

        // Forward to remote subscribers via QUIC. Tagged samples are local-only;
        // never strip their tag metadata by sending the raw payload remotely.
        if sample_tags.is_none_or(|tags| tags.is_empty()) {
            if let Some(ref qt) = self.quic_transport {
                self.sync_daemon_matches();
                let send_depth = self.publisher_send_depth(topic_hash);
                // Resolve remote subscribers from the discovery daemon and union
                // that with the process-local cache. Either source can be
                // momentarily stale, but a remote publication must not be silently
                // dropped while one of them still knows a subscriber.
                let mut peers: Vec<u64> = self
                    .daemon_remote_topic_routes(topic_hash)
                    .into_iter()
                    .map(|(peer_id, _addr)| peer_id)
                    .collect();
                {
                    let known = self.known_addrs.read().unwrap();
                    let routes = self.remote_routes.lock().unwrap();
                    if let Some(addrs) = routes.get(&topic_hash) {
                        for addr in addrs {
                            if let Some((peer_id, _)) = known.iter().find(|(_, a)| **a == *addr) {
                                if !peers.contains(peer_id) {
                                    peers.push(*peer_id);
                                }
                            }
                        }
                    }
                }
                // Copy once and share among remote peers.
                let data_owned = data.to_vec();
                let orig_size = data.len();
                let seen_peers = peers.len();
                for peer_id in peers {
                    let _ = qt.send_message_reuse(
                        peer_id,
                        topic_hash,
                        data_owned.clone(),
                        seq,
                        send_depth,
                    );
                }
                if seen_peers > 0 {
                    let c = TRACE_PUB_COUNTER.fetch_add(1, Ordering::Relaxed);
                    if crate::trace::enabled() || c.is_multiple_of(30) {
                        tracing::info!(target: "qaxon_latency", topic_hash, size = orig_size, peers = seen_peers, "publish_dispatched");
                    }
                    crate::qaxon_trace!(
                    "event=remote_route_enqueued topic_hash={} seq={} bytes={} peers={} transport=quic",
                    topic_hash,
                    seq,
                    orig_size,
                    seen_peers
                );
                } else {
                    crate::qaxon_trace!(
                        "event=remote_route_none topic_hash={} seq={} bytes={}",
                        topic_hash,
                        seq,
                        orig_size
                    );
                }
            }
        }

        Ok(seq)
    }

    /// Publish into one contiguous ring slot without a staging buffer.
    ///
    /// Returns `Ok(None)` when the fast path is not applicable (remote
    /// subscribers, transient-local history, a multi-slot payload, or the
    /// legacy direct transport). The caller then uses the normal publish path.
    pub(crate) fn publish_direct<F>(
        &self,
        topic_hash: TopicHash,
        publisher_gid: [u8; 16],
        max_len: usize,
        serialize: F,
    ) -> Result<Option<u64>, String>
    where
        F: FnOnce(&mut [u8]) -> Result<usize, String>,
    {
        if !self.acl_allows(AclDirection::Publish, topic_hash) {
            return Err("access denied".into());
        }
        if !super::direct_cdr_enabled() || self.quic_transport.is_some() {
            return Ok(None);
        }
        // The legacy direct transport bypasses the ring for remote-only
        // topics. Keep it on the copying path so its routing is unchanged.
        if self
            .direct_config
            .get_or_init(crate::session::direct::DirectConfig::from_env)
            .is_some()
        {
            return Ok(None);
        }
        if !self.acl_allows(AclDirection::Publish, topic_hash) {
            return Err("access denied".into());
        }
        let qos = self
            .publisher_qos_cache
            .read()
            .unwrap()
            .get(&(self.node_id, topic_hash))
            .copied()
            .ok_or("publisher not found")?;
        if qos.durability == Durability::TransientLocal
            || !self.daemon_remote_topic_routes(topic_hash).is_empty()
            || self
                .remote_routes
                .lock()
                .unwrap()
                .get(&topic_hash)
                .is_some_and(|routes| !routes.is_empty())
        {
            return Ok(None);
        }
        let pubsub = self
            .publishers
            .lock()
            .unwrap()
            .get(&topic_hash)
            .cloned()
            .ok_or("publisher not found")?;
        if max_len > pubsub.max_message_size() {
            return Ok(None);
        }
        let reliable = qos.reliability == Reliability::Reliable;
        let streaming = is_streaming_frame(&qos.history, max_len);
        if reliable && !streaming {
            let _ = pubsub.wait_for_space(max_len, super::reliable_backpressure_timeout());
        }
        let source_qos = SourceQos::from_qos_profile(&QosProfile::from(qos));
        let source_gid = (publisher_gid != [0u8; 16]).then_some(publisher_gid);
        let mut write = pubsub
            .begin_write_with_source_and_gid(max_len, Some(source_qos), source_gid)
            .map_err(|error| error.to_string())?;
        let buffer = write
            .span_mut()
            .ok_or_else(|| "direct publish reservation is not contiguous".to_string())?;
        let written = serialize(buffer)?;
        if written > max_len {
            return Err("serializer exceeded the reserved slot".into());
        }
        write.set_total_len(written);
        let Some(seq) = write.commit_if_current() else {
            return Ok(None);
        };
        let now = Instant::now();
        pubsub.timestamps.lock().unwrap().insert(seq, now);
        if publisher_gid != [0u8; 16] {
            pubsub
                .publisher_gids
                .lock()
                .unwrap()
                .insert(seq, publisher_gid);
        }
        self.message_timestamps
            .lock()
            .unwrap()
            .insert((topic_hash, seq), now);
        if let Some(wake) = self.broker_wake.as_ref() {
            wake.signal();
        }
        crate::qaxon_trace!(
            "event=shm_publish_direct topic_hash={} seq={} bytes={} publisher_gid={:x} transport=shared_memory",
            topic_hash,
            seq,
            written,
            u64::from_le_bytes(publisher_gid[..8].try_into().unwrap_or([0; 8]))
        );
        if seq % 128 == 0 {
            let oldest = pubsub.oldest_available_seq();
            self.message_timestamps
                .lock()
                .unwrap()
                .retain(|(th, s), _| *th != topic_hash || *s >= oldest);
            pubsub
                .timestamps
                .lock()
                .unwrap()
                .retain(|&s, _| s >= oldest);
            pubsub
                .publisher_gids
                .lock()
                .unwrap()
                .retain(|&s, _| s >= oldest);
        }
        if let Some(ref em) = self.event_monitor {
            let gid_u64 = u64::from_le_bytes(publisher_gid[..8].try_into().unwrap_or([0; 8]));
            em.update_deadline_publish_time(topic_hash, gid_u64);
            let is_automatic = self
                .publisher_qos_cache
                .read()
                .unwrap()
                .get(&(self.node_id, topic_hash))
                .is_none_or(|qos| qos.liveliness == crate::types::Liveliness::Automatic);
            if is_automatic {
                em.assert_liveliness(self.node_id);
            }
        }
        Ok(Some(seq))
    }

    pub(crate) fn try_direct_service_publish(
        &self,
        topic_hash: TopicHash,
        data: &[u8],
        request: bool,
    ) -> Option<Result<u64, String>> {
        use crate::session::direct::DirectKind;
        self.try_direct_publish_inner(
            topic_hash,
            data,
            if request {
                DirectKind::ServiceRequest
            } else {
                DirectKind::ServiceResponse
            },
            None,
            [0u8; 16],
        )
    }

    fn try_direct_publish(
        &self,
        topic_hash: TopicHash,
        data: &[u8],
        source_qos: Option<SourceQos>,
        publisher_gid: [u8; 16],
    ) -> Option<Result<u64, String>> {
        self.try_direct_publish_inner(
            topic_hash,
            data,
            crate::session::direct::DirectKind::Topic,
            source_qos,
            publisher_gid,
        )
    }

    fn try_direct_publish_inner(
        &self,
        topic_hash: TopicHash,
        data: &[u8],
        kind: crate::session::direct::DirectKind,
        source_qos: Option<SourceQos>,
        publisher_gid: [u8; 16],
    ) -> Option<Result<u64, String>> {
        use crate::session::direct::{
            select_direct_targets, select_service_direct_targets, DirectKind,
        };
        if self.quic_transport.is_some() {
            return None;
        }
        let service = kind.is_service();
        let config = self
            .direct_config
            .get_or_init(crate::session::direct::DirectConfig::from_env)
            .as_ref()?;
        if service {
            if !config.service_direct {
                return None;
            }
        } else if !config.bulk_direct || data.len() < config.threshold {
            return None;
        }
        let shm = self.daemon_shm.as_ref()?;
        let generation = shm.header().generation.load(Ordering::Acquire);
        let cached = {
            let routes = self.direct_routes.lock().unwrap();
            routes
                .get(&topic_hash)
                .filter(|route| route.generation == generation)
                .cloned()
        };
        let route = match cached {
            Some(route) => route,
            None => {
                let (target_hosts, reliable_hosts) = self.direct_remote_hosts(topic_hash);
                let (peers, reliable_peers) = if config.session_direct {
                    self.direct_remote_sessions(topic_hash)
                } else {
                    (Vec::new(), false)
                };
                let (peers, hosts) = if service {
                    // A request must pick one host; a response must reach all
                    // client hosts. Either way, a partial direct set falls
                    // back to the acknowledged broker path for every host.
                    let request = kind == DirectKind::ServiceRequest;
                    (
                        select_service_direct_targets(peers, target_hosts, request),
                        Vec::new(),
                    )
                } else {
                    select_direct_targets(peers, target_hosts)
                };
                let route = crate::session::direct::DirectRoute {
                    generation,
                    has_local: self.has_local_subscriber(topic_hash),
                    hosts: hosts.into(),
                    peers: peers.into(),
                    reliable: reliable_hosts || reliable_peers,
                };
                self.direct_routes
                    .lock()
                    .unwrap()
                    .insert(topic_hash, route.clone());
                route
            }
        };
        if route.has_local {
            return None;
        }
        if !config.allows(&route, service) {
            return None;
        }
        let peers = route.peers;
        let hosts = route.hosts;
        if peers.is_empty() && hosts.is_empty() {
            return None;
        }

        let mut delivered = false;
        let mut direct_failed = false;
        if !peers.is_empty() {
            let sender = {
                let mut slot = self.direct_sessions.lock().unwrap();
                if slot.is_none() {
                    *slot = crate::session::direct::DirectSessionConfig::from_env()
                        .and_then(|session_config| {
                            crate::session::direct::DirectSessionSender::new(
                                self.node_id,
                                self.domain_id,
                                session_config,
                            )
                            .ok()
                        })
                        .map(Arc::new);
                }
                slot.clone()
            };
            if let Some(sender) = sender {
                let source_gid = (publisher_gid != [0u8; 16]).then_some(publisher_gid);
                let result = if service {
                    // A service response must reach every matched client host.
                    sender.send_all_with_qos(&peers, topic_hash, data, source_qos, source_gid)
                } else {
                    sender.send_with_qos(&peers, topic_hash, data, source_qos, source_gid)
                };
                match result {
                    Ok(()) => delivered = true,
                    Err(error) => {
                        direct_failed = true;
                        tracing::warn!(
                            topic_hash,
                            bytes = data.len(),
                            "direct session publish failed: {error}"
                        );
                    }
                }
            }
        }

        if !hosts.is_empty() {
            let bulk = {
                let mut slot = self.direct_bulk.lock().unwrap();
                if slot.is_none() {
                    // The remote broker authenticates this peer against the
                    // host certificate-derived daemon id, not the session node
                    // id. Use the live discovery segment's daemon id when
                    // gateway mode is active.
                    let local_daemon_id = self
                        .daemon_shm
                        .as_ref()
                        .map(|shm| shm.header().daemon_id)
                        .filter(|id| *id != 0)
                        .unwrap_or(self.node_id);
                    *slot = crate::session::direct::DirectBulk::new(
                        local_daemon_id,
                        self.domain_id,
                        config.transport,
                    )
                    .ok()
                    .map(Arc::new);
                }
                slot.clone()
            };
            if let Some(bulk) = bulk {
                let source_gid = (publisher_gid != [0u8; 16]).then_some(publisher_gid);
                match bulk.send_with_qos(
                    &hosts,
                    self.domain_id,
                    topic_hash,
                    data,
                    source_qos,
                    source_gid,
                ) {
                    Ok(()) => delivered = true,
                    Err(error) => {
                        direct_failed = true;
                        tracing::warn!(
                            topic_hash,
                            bytes = data.len(),
                            "direct bulk publish failed: {error}"
                        );
                    }
                }
            }
        }

        if direct_failed {
            // The cached endpoint may have moved (session restart, broker
            // restart, or a changed direct port). Recompute on the next publish.
            self.direct_routes.lock().unwrap().remove(&topic_hash);
        }
        if !delivered {
            return None;
        }
        let seq = self
            .direct_seq
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        crate::qaxon_trace!(
            "event=direct_publish topic_hash={} seq={} bytes={} peers={} hosts={} host_ids={:?}",
            topic_hash,
            seq,
            data.len(),
            peers.len(),
            hosts.len(),
            hosts.as_ref()
        );
        Some(Ok(seq))
    }

    fn retain_remote_sample(&self, topic_hash: TopicHash, seq: u64, data: &[u8]) {
        // Gateway sessions (daemon-backed, endpoint-free) relay through the
        // local SHM ring and `qaxon_broker`, so there is no per-session QUIC
        // peer that could replay this history. Keeping it would duplicate up
        // to 256 payloads per topic for nothing. A daemon-less local session
        // keeps the legacy bookkeeping for compatibility.
        if self.quic_transport.is_none() && self.daemon_shm.is_some() {
            return;
        }
        let qos = self
            .publisher_qos_cache
            .read()
            .unwrap()
            .get(&(self.node_id, topic_hash))
            .copied();
        let Some(qos) = qos else {
            return;
        };
        let transient = qos.durability == Durability::TransientLocal;
        let reliable_startup = qos.reliability == crate::qos::Reliability::Reliable;
        if !transient && !reliable_startup {
            return;
        }

        // A reliable writer can publish while discovery and the secured QUIC
        // connection are still converging. Preserve its bounded startup
        // history until the first remote reader receives it; otherwise a
        // short-lived synchronization request can disappear before matching.
        // Unlike TRANSIENT_LOCAL history, this is not updated for later
        // joiners once a first delivery is active or complete.
        if !transient
            && (self
                .retained_remote_peers
                .lock()
                .unwrap()
                .get(&topic_hash)
                .is_some_and(|peers| !peers.is_empty())
                || self
                    .retained_remote_pending
                    .lock()
                    .unwrap()
                    .get(&topic_hash)
                    .is_some_and(|peers| !peers.is_empty()))
        {
            return;
        }

        // KeepAll must still be bounded in a finite middleware process. The
        // local SHM path uses the same 256-sample cap.
        let depth = match qos.history {
            HistoryKind::KeepLast { depth } => depth.clamp(1, 256),
            HistoryKind::KeepAll => 256,
        };
        let mut retained = self.retained_remote_samples.lock().unwrap();
        let history = retained.entry(topic_hash).or_default();
        history.push_back((seq, data.to_vec()));
        while history.len() > depth {
            history.pop_front();
        }
    }

    /// Borrow a loaned message buffer from a publisher.
    pub fn borrow_loaned(
        &self,
        topic_hash: TopicHash,
        max_size: usize,
    ) -> Option<(*mut u8, usize)> {
        let pubs = self.publishers.lock().unwrap();
        let pubsub = pubs.get(&topic_hash)?;
        pubsub.borrow_buffer(max_size)
    }

    /// Commit a loaned message buffer for publishing.
    pub fn commit_loaned(&self, topic_hash: TopicHash, ptr: *const u8, size: usize) -> bool {
        let pubs = self.publishers.lock().unwrap();
        if let Some(pubsub) = pubs.get(&topic_hash) {
            pubsub.commit_buffer(ptr, size, 0)
        } else {
            false
        }
    }

    /// Return the send-channel depth hint for a publisher.
    ///
    /// Reliable publishers use an unbounded ordered queue so middleware does
    /// not silently lose graph or command updates. Best-effort publishers use
    /// their configured history depth.
    pub fn publisher_send_depth(&self, topic_hash: TopicHash) -> usize {
        let qos = self
            .publisher_qos_cache
            .read()
            .unwrap()
            .get(&(self.node_id, topic_hash))
            .copied();
        let Some(qos) = qos else {
            return 1;
        };
        if qos.reliability == crate::qos::Reliability::Reliable {
            return usize::MAX;
        }
        match qos.history {
            HistoryKind::KeepLast { depth } => depth.max(1),
            HistoryKind::KeepAll => 256,
        }
    }

    /// Get actual QoS for a publisher.
    ///
    /// # Arguments
    /// * `topic_name` - Human-readable topic name
    ///
    /// # Returns
    /// The QoS profile if a publisher exists for the topic.
    pub fn publisher_actual_qos(&self, topic_name: &str) -> Option<QosProfile> {
        let topic_hash = crate::security_config::partitioned_fxhash(topic_name);
        let pubs = self.graph_cache.local_publishers.read().unwrap();
        pubs.values()
            .flatten()
            .find(|e| e.topic_hash == topic_hash)
            .map(|e| e.qos)
    }

    /// Get the 16-byte GID for a publisher on the given topic.
    ///
    /// # Arguments
    /// * `topic_name` - Human-readable topic name
    ///
    /// # Returns
    /// `Some(gid)` if a publisher exists for the topic.
    pub fn publisher_gid(&self, topic_name: &str) -> Option<[u8; 16]> {
        let topic_hash = crate::security_config::partitioned_fxhash(topic_name);
        let pubs = self.graph_cache.local_publishers.read().unwrap();
        pubs.values()
            .flatten()
            .find(|e| e.topic_hash == topic_hash)
            .map(|e| e.gid)
    }

    /// Get the 16-byte GID that actually published the message at `seq`.
    ///
    /// Falls back to the topic-level publisher GID when no per-sequence GID was
    /// recorded (e.g. samples delivered via QUIC, which do not carry the
    /// originating publisher's GID on the wire).
    pub fn publisher_gid_for_seq(
        &self,
        topic_hash: TopicHash,
        seq: u64,
    ) -> Result<[u8; 16], String> {
        let pubsub = {
            let pubs = self.publishers.lock().unwrap();
            if let Some(p) = pubs.get(&topic_hash) {
                Some(p.clone())
            } else {
                self.subscriptions.lock().unwrap().get(&topic_hash).cloned()
            }
        }
        .ok_or("publisher not found")?;
        let per_seq = pubsub.publisher_gids.lock().unwrap().get(&seq).copied();
        if let Some(gid) = per_seq {
            return Ok(gid);
        }
        if let Some(gid) = pubsub.source_gid_at(seq) {
            return Ok(gid);
        }
        let graph = self.graph_cache.local_publishers.read().unwrap();
        graph
            .values()
            .flatten()
            .find(|e| e.topic_hash == topic_hash)
            .map(|e| e.gid)
            .ok_or("no publisher gid for topic".into())
    }

    /// Return the source timestamp and publisher GID for a taken sample with
    /// one session and publisher lookup. `rmw_take_with_info` used to call two
    /// separate FFI functions, each taking the global session lock.
    pub fn message_metadata_for_seq(
        &self,
        topic_hash: TopicHash,
        seq: u64,
    ) -> Result<(Option<i64>, Option<[u8; 16]>), String> {
        let pubsub = {
            let pubs = self.publishers.lock().unwrap();
            if let Some(p) = pubs.get(&topic_hash) {
                Some(p.clone())
            } else {
                self.subscriptions.lock().unwrap().get(&topic_hash).cloned()
            }
        }
        .ok_or("publisher not found")?;
        let timestamp = pubsub.publish_timestamp(seq);
        let gid = pubsub
            .publisher_gids
            .lock()
            .unwrap()
            .get(&seq)
            .copied()
            .or_else(|| pubsub.source_gid_at(seq))
            .or_else(|| {
                let graph = self.graph_cache.local_publishers.read().unwrap();
                graph
                    .values()
                    .flatten()
                    .find(|e| e.topic_hash == topic_hash)
                    .map(|e| e.gid)
            });
        Ok((timestamp, gid))
    }

    /// Read the per-sample DDS data tags stored with a sample.
    pub fn message_data_tags_for_seq(
        &self,
        topic_hash: TopicHash,
        seq: u64,
    ) -> Result<Vec<(String, String)>, String> {
        let pubsub = {
            let pubs = self.publishers.lock().unwrap();
            if let Some(p) = pubs.get(&topic_hash) {
                Some(p.clone())
            } else {
                self.subscriptions.lock().unwrap().get(&topic_hash).cloned()
            }
        }
        .ok_or("topic endpoint not found")?;
        pubsub
            .sample_data_tags(seq)
            .map_err(|error| error.to_string())
    }

    /// Get the wall-clock publish timestamp (ns since the Unix epoch) recorded
    /// for the message at `seq`, if the slot still holds it.
    pub fn publish_timestamp_for_seq(
        &self,
        topic_hash: TopicHash,
        seq: u64,
    ) -> Result<Option<i64>, String> {
        let pubs = self.publishers.lock().unwrap();
        let pubsub = pubs.get(&topic_hash).ok_or("publisher not found")?;
        Ok(pubsub.publish_timestamp(seq))
    }

    /// Get remote flow endpoints for a publisher.
    ///
    /// # Arguments
    /// * `topic_name` - Human-readable topic name
    ///
    /// # Returns
    /// Vector of remote socket addresses.
    pub fn publisher_flow_endpoints(&self, topic_name: &str) -> Vec<std::net::SocketAddr> {
        let topic_hash = crate::security_config::partitioned_fxhash(topic_name);
        let routes = self.remote_routes.lock().unwrap();
        routes.get(&topic_hash).cloned().unwrap_or_default()
    }

    /// Count the number of publishers for a given topic (local + remote).
    ///
    /// # Arguments
    /// * `topic` - Topic name string
    ///
    /// # Returns
    /// Total publisher count.
    pub fn get_publisher_count(&self, topic: &str) -> usize {
        let mut count = 0;
        {
            let pubs = self.graph_cache.local_publishers.read().unwrap();
            for entity in pubs.values().flatten() {
                if entity.topic_name == topic {
                    count += 1;
                }
            }
        }
        count
    }
}
