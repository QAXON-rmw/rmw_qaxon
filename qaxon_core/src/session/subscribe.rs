use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

static TRACE_RECV_NEXT: AtomicU64 = AtomicU64::new(0);
use super::{topic_ring_layout, Session};
use crate::events::EventKind;
use crate::filter::ContentFilter;
use crate::local::LocalPubSub;
use crate::types::*;

/// Result of a direct single-slot deserializing take.
pub(crate) enum DirectTake {
    Taken {
        actual_seq: u64,
        next_seq: u64,
        size: usize,
    },
    Skipped {
        next_seq: u64,
    },
    Empty,
    Fallback,
}

/// Latest-wins is a frame-stream policy, matching the publisher rule.
///
/// Short KEEP_LAST streams with frame-sized payloads (camera, LiDAR,
/// inference) may skip stale samples. Deep histories (for example `/tf` uses
/// depth 100) and small messages (bond heartbeats, TF control samples) keep
/// their retained history: jumping over them makes tf2/AMCL see holes or
/// "earliest data" errors.
fn stale_backlog_applies(qos: &crate::qos::RemoteQos, sample_bytes: usize) -> bool {
    qos.durability != crate::qos::Durability::TransientLocal
        && super::is_streaming_frame(&qos.history, sample_bytes)
}

impl Session {
    /// Create a subscription on the given topic.
    ///
    /// # Arguments
    /// * `topic_name` - Human-readable topic name
    /// * `topic_hash` - Hashed topic identifier
    /// * `qos` - Quality-of-service profile
    ///
    /// # Returns
    /// `Ok(SubscriptionHandle)` on success, or an error string if ACL denies access or SHM open fails.
    pub fn create_subscription(
        &self,
        topic_name: &str,
        topic_type: &str,
        topic_hash: TopicHash,
        qos: &QosProfile,
    ) -> Result<SubscriptionHandle, String> {
        self.create_subscription_inner(topic_name, topic_type, topic_hash, qos, false)
            .map(|(handle, _)| handle)
    }

    /// Create a subscription together with a per-subscription reader cursor.
    ///
    /// The reader token is used by the QAXON C++ layer to take samples for
    /// this exact subscription without sharing QoS state with other
    /// subscriptions to the same topic in the same session.
    pub fn create_subscription_with_reader(
        &self,
        topic_name: &str,
        topic_type: &str,
        topic_hash: TopicHash,
        qos: &QosProfile,
    ) -> Result<(SubscriptionHandle, u64), String> {
        self.create_subscription_inner(topic_name, topic_type, topic_hash, qos, true)
    }

    fn create_subscription_inner(
        &self,
        topic_name: &str,
        topic_type: &str,
        topic_hash: TopicHash,
        qos: &QosProfile,
        register_reader: bool,
    ) -> Result<(SubscriptionHandle, u64), String> {
        let dds = self.default_dds_metadata()?;
        Self::validate_dds_metadata_shape(&dds)?;
        if !self.acl_allows_topic_name_with_dds(
            AclDirection::Subscribe,
            topic_name,
            topic_hash,
            &dds,
        ) {
            return Err("access denied".into());
        }
        let crypto_policy = crate::security_config::TopicCryptoPolicy::for_topic(topic_name)?;
        if let Some(policy) = self.security_policy() {
            policy.validate_topic_crypto(
                &crate::security_config::dds_topic_name(topic_name),
                crypto_policy,
            )?;
        }
        let name = super::local_channel_name(self.domain_id, topic_hash);
        let (slot_size, effective_depth) = topic_ring_layout(qos, qos.max_message_size);
        let slot_size = slot_size.min(u32::MAX as usize) as u32;
        // Cross-host delivery is owned by the QUIC receiver. Sharing a
        // publisher's SHM mapping across processes would write every remote
        // packet into the same ring a second time and duplicate messages.
        let existing_subscription = self.subscriptions.lock().unwrap().get(&topic_hash).cloned();
        let existing_publisher = self.publishers.lock().unwrap().get(&topic_hash).cloned();
        let existing = existing_subscription.or(existing_publisher);
        let creator = self.ring_creator_for(AclDirection::Subscribe);
        let pubsub = match existing {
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
                        "failed to create subscription for {topic_name} ({topic_type}): {e}; \
                         clean stale QAXON ring segments, lower QAXON_RING_BUFFER_SIZE_MB/\
                         QAXON_MAX_MESSAGE_SIZE, increase /dev/shm, or set \
                         QAXON_SHM_FALLBACK_DIR/QAXON_SHM_MAX_SLOT_MB"
                    )
                })?,
            ),
        };
        self.validate_ring_security(&pubsub, topic_name, AclDirection::Subscribe)?;
        if self
            .publisher_counts
            .lock()
            .unwrap()
            .contains_key(&topic_hash)
        {
            self.publishers
                .lock()
                .unwrap()
                .insert(topic_hash, pubsub.clone());
        }
        let gid = self.next_endpoint_gid("sub", topic_hash);
        self.graph_cache.register_subscription_with_dds(
            topic_hash,
            topic_name,
            topic_type,
            self.node_id,
            *qos,
            gid,
            dds,
        );
        let eventfd = pubsub.event_fd();
        let initial_seq = if qos.durability == crate::types::Durability::TransientLocal {
            // Deliver retained samples for latched topics, but never below the
            // current publisher generation: a reused (orphaned) SHM segment may
            // still hold the previous run's frames, which must not resurface.
            pubsub.oldest_available_seq().max(pubsub.generation_start())
        } else {
            pubsub.current_seq()
        };
        if let Some(ref qt) = self.quic_transport {
            let (depth, keep_all) = match qos.history {
                HistoryKind::KeepLast { .. } => (effective_depth, false),
                HistoryKind::KeepAll => (effective_depth, true),
            };
            // A session may contain several ROS subscriptions to the same
            // topic (the demo creates one graph subscription per knowledge
            // graph).  Keep one transport queue per topic and fan samples
            // out by cursor instead of replacing the queue/sender for every
            // new subscription.  Replacing it silently orphaned the earlier
            // subscribers and left their graphs permanently stale.
            let (queue, register_receiver) = {
                let mut queues = self.remote_recv_queues.lock().unwrap();
                if let Some(queue) = queues.get(&topic_hash) {
                    (queue.clone(), false)
                } else {
                    let queue =
                        Arc::new(crate::subscriber_queue::SubscriberQueue::with_seq_and_mode(
                            depth,
                            initial_seq,
                            keep_all,
                        ));
                    queues.insert(topic_hash, queue.clone());
                    (queue, true)
                }
            };
            if register_receiver {
                qt.register_recv_subscriber(topic_hash, pubsub.clone(), queue);
            }
        }
        let reader_token = if register_reader {
            pubsub.register_reader_token(initial_seq).unwrap_or(0)
        } else {
            0
        };
        if reader_token != 0 {
            self.subscription_reader_qos
                .lock()
                .unwrap()
                .insert((topic_hash, reader_token), RemoteQos::from_qos_profile(qos));
            self.subscription_reader_gids
                .lock()
                .unwrap()
                .insert((topic_hash, reader_token), gid);
        }
        let handle = SubscriptionHandle {
            topic_hash,
            shm_path: crate::local::ring_storage_path(&name)
                .to_string_lossy()
                .into_owned(),
            ring_buf: std::ptr::null_mut(),
            data_ptr: std::ptr::null_mut(),
            eventfd,
            initial_seq,
            reader_token,
        };
        self.direct_subscriptions
            .lock()
            .unwrap()
            .insert(topic_hash, Arc::clone(&pubsub));
        self.subscriptions
            .lock()
            .unwrap()
            .insert(topic_hash, pubsub);
        *self
            .subscription_counts
            .lock()
            .unwrap()
            .entry(topic_hash)
            .or_default() += 1;
        let mut subscribed_topics = self.subscribed_topics.write().unwrap();
        if !subscribed_topics.contains(&topic_hash) {
            subscribed_topics.push(topic_hash);
        }
        self.register_subscribed_topic_with_daemon_gid(
            topic_hash, topic_name, topic_type, qos, gid,
        );
        self.topic_name_cache
            .write()
            .unwrap()
            .insert(topic_hash, topic_name.to_string());
        self.topic_type_cache
            .write()
            .unwrap()
            .insert(topic_hash, topic_type.to_string());
        self.subscription_qos_cache
            .write()
            .unwrap()
            .insert((self.node_id, topic_hash), RemoteQos::from_qos_profile(qos));

        self.signal_graph_eventfds();

        // Auto-register deadline/liveliness monitors if QoS specifies them
        if let Some(ref em) = self.event_monitor {
            if let Some(deadline) = qos.deadline {
                if !deadline.is_zero() {
                    let handle = em.create_event(EventKind::DeadlineMissed);
                    em.register_deadline_monitor(handle, topic_hash, 0, deadline);
                    self.subscription_event_handles
                        .lock()
                        .unwrap()
                        .entry(topic_hash)
                        .or_default()
                        .push(handle);
                }
            }
            if let Some(liveliness_lease) = qos.liveliness_lease_duration {
                if !liveliness_lease.is_zero() {
                    let handle = em.create_event(EventKind::LivelinessLost);
                    em.register_liveliness_monitor(handle, self.node_id, liveliness_lease);
                    self.subscription_event_handles
                        .lock()
                        .unwrap()
                        .entry(topic_hash)
                        .or_default()
                        .push(handle);
                }
            }
        }

        Ok((handle, reader_token))
    }

    /// Destroy one subscription endpoint for a topic.
    pub fn destroy_subscription(&self, topic_hash: TopicHash) -> Result<(), String> {
        let mut counts = self.subscription_counts.lock().unwrap();
        let count = counts
            .get_mut(&topic_hash)
            .ok_or("subscription not found")?;
        *count -= 1;
        if *count > 0 {
            drop(counts);
            self.graph_cache.remove_one_subscription(topic_hash);
            self.signal_graph_eventfds();
            return Ok(());
        }
        counts.remove(&topic_hash);
        drop(counts);
        if let Some(ref em) = self.event_monitor {
            let handles = self
                .subscription_event_handles
                .lock()
                .unwrap()
                .remove(&topic_hash);
            if let Some(handles) = handles {
                for handle in handles {
                    em.destroy_event(handle);
                }
            }
        }
        self.remote_recv_queues.lock().unwrap().remove(&topic_hash);
        if let Some(ref qt) = self.quic_transport {
            qt.recv_channels.lock().unwrap().remove(&topic_hash);
        }
        self.subscriptions.lock().unwrap().remove(&topic_hash);
        self.direct_subscriptions
            .lock()
            .unwrap()
            .remove(&topic_hash);
        self.subscription_reader_qos
            .lock()
            .unwrap()
            .retain(|(topic, _), _| *topic != topic_hash);
        self.subscription_reader_gids
            .lock()
            .unwrap()
            .retain(|(topic, _), _| *topic != topic_hash);
        self.content_filters.lock().unwrap().remove(&topic_hash);
        self.graph_cache
            .local_subscriptions
            .write()
            .unwrap()
            .remove(&topic_hash);
        self.subscribed_topics
            .write()
            .unwrap()
            .retain(|hash| *hash != topic_hash);
        self.unregister_subscribed_topic_from_daemon(topic_hash);
        if !self
            .publisher_counts
            .lock()
            .unwrap()
            .contains_key(&topic_hash)
        {
            self.subscription_qos_cache
                .write()
                .unwrap()
                .remove(&(self.node_id, topic_hash));
            self.topic_name_cache.write().unwrap().remove(&topic_hash);
            self.topic_type_cache.write().unwrap().remove(&topic_hash);
        }
        self.signal_graph_eventfds();
        Ok(())
    }

    fn enforce_sample_data_tags_map(
        &self,
        topic_hash: TopicHash,
        direction: AclDirection,
        metadata: &crate::types::DdsEndpointMetadata,
        tags: &[(String, String)],
    ) -> Result<(), String> {
        let Some(policy) = self.security_policy() else {
            return Ok(());
        };
        // Per-sample tags extend the endpoint's static tags; same-name
        // per-sample values override the static value for this sample.
        let mut map = metadata.data_tags.clone();
        for (name, value) in tags {
            map.insert(name.trim().to_string(), value.trim().to_string());
        }
        let dds_topic = self.dds_topic_label(topic_hash, &format!("{:x}", topic_hash));
        if policy.allows_dds_with_context(&dds_topic, direction, &metadata.partitions, &map) {
            Ok(())
        } else {
            Err("access denied by per-sample DDS data tags".into())
        }
    }

    fn enforce_sample_tags_on_take(
        &self,
        topic_hash: TopicHash,
        seq: u64,
        pubsub: &LocalPubSub,
        reader_token: u64,
    ) -> Result<(), String> {
        let metadata = self.subscription_metadata_for_reader(topic_hash, reader_token)?;
        let publisher_gid = pubsub
            .publisher_gids
            .lock()
            .unwrap()
            .get(&seq)
            .copied()
            .or_else(|| pubsub.source_gid_at(seq));
        if let Some(publisher_gid) = publisher_gid {
            if let Some(publisher_partitions) =
                self.publisher_partitions_for_gid(topic_hash, publisher_gid)
            {
                if !crate::security_config::dds_partition_lists_match(
                    &publisher_partitions,
                    &metadata.partitions,
                ) {
                    return Err("DDS partition mismatch".into());
                }
            }
        }
        let tags = pubsub
            .sample_data_tags(seq)
            .map_err(|error| error.to_string())?;
        self.enforce_sample_data_tags_map(topic_hash, AclDirection::Subscribe, &metadata, &tags)
    }

    /// Receive a message from the given topic by sequence number.
    ///
    /// # Arguments
    /// * `topic_hash` - Hashed topic identifier
    /// * `seq` - Message sequence number
    /// * `out` - Output buffer
    ///
    /// # Returns
    /// Number of bytes read on success, or an error if subscription not found.
    pub fn receive(
        &self,
        topic_hash: TopicHash,
        seq: u64,
        out: &mut [u8],
    ) -> Result<usize, String> {
        let metadata = self.subscription_metadata_for_reader(topic_hash, 0)?;
        if !self.acl_allows_with_dds(AclDirection::Subscribe, topic_hash, &metadata) {
            return Err("access denied".into());
        }
        let queue = self
            .remote_recv_queues
            .lock()
            .unwrap()
            .get(&topic_hash)
            .cloned();
        // Check decompressed size before consuming from remote queue
        if let Some(ref q) = queue {
            if let Some((prefix, _)) = q.peek_prefix(seq) {
                let needed = decompressed_size_from_prefix(seq, q, &prefix);
                if let Some(n) = needed {
                    if n > out.len() {
                        return Ok(n);
                    }
                }
            }
        }
        let mut remote_data: Option<(usize, Option<Instant>)> = None;
        if let Some(ref q) = queue {
            if let Some((size, actual_seq)) = q.try_take(seq, out) {
                if size > out.len() {
                    return Ok(size);
                }
                let ts = q.timestamp_for(actual_seq);
                remote_data = Some((size, ts));
            }
        }
        if let Some((size, ts)) = remote_data {
            self.enforce_sample_data_tags_map(topic_hash, AclDirection::Subscribe, &metadata, &[])?;
            let qos_cache = self.subscription_qos_cache.read().unwrap();
            if let Some(rq) = qos_cache.get(&(self.node_id, topic_hash)) {
                let qos: QosProfile = (*rq).into();
                if let Some(lifespan) = qos.lifespan {
                    if !lifespan.is_zero() {
                        let now = Instant::now();
                        let effective_ts = ts.unwrap_or(now);
                        if now.duration_since(effective_ts) > lifespan {
                            return Err("message expired (lifespan exceeded)".into());
                        }
                    }
                }
            }
            match crate::compress::decompress(&out[..size]) {
                Ok(d) => {
                    let dlen = d.len().min(out.len());
                    out[..dlen].copy_from_slice(&d[..dlen]);
                    return Ok(dlen);
                }
                Err(_) => {
                    return Err("decompression failed".into());
                }
            }
        }

        let subs = self.subscriptions.lock().unwrap();
        let pubsub = subs
            .get(&topic_hash)
            .ok_or("subscription not found")?
            .as_ref();

        {
            let local_pubs = self.graph_cache.local_publishers.read().unwrap();
            let local_subs = self.graph_cache.local_subscriptions.read().unwrap();
            if let (Some(pub_entity), Some(sub_entity)) = (
                local_pubs
                    .get(&topic_hash)
                    .and_then(|entries| entries.first()),
                local_subs
                    .get(&topic_hash)
                    .and_then(|entries| entries.first()),
            ) {
                if !crate::types::qos_profiles_compatible(&pub_entity.qos, &sub_entity.qos) {
                    // The ring is shared by every local publisher/subscriber
                    // on the topic, and a remote sample has no per-sample
                    // publisher QoS here. Rejecting the take would wedge this
                    // cursor on the same slot forever; discovery and the
                    // broker planner already filter incompatible endpoints.
                    tracing::debug!(
                        topic_hash,
                        "taking a sample whose local publisher/subscription QoS pair is incompatible"
                    );
                }
            }
        }

        {
            let qos_cache = self.subscription_qos_cache.read().unwrap();
            if let Some(remote_qos) = qos_cache.get(&(self.node_id, topic_hash)) {
                let qos: QosProfile = (*remote_qos).into();
                if let Some(lifespan) = qos.lifespan {
                    if !lifespan.is_zero() {
                        let ts_map = self.message_timestamps.lock().unwrap();
                        let timestamp = ts_map
                            .get(&(topic_hash, seq))
                            .copied()
                            .or_else(|| pubsub.timestamps.lock().unwrap().get(&seq).copied());
                        if let Some(ts) = timestamp {
                            if Instant::now().duration_since(ts) > lifespan {
                                return Err("message expired (lifespan exceeded)".into());
                            }
                        } else if let Some(wall_ns) = pubsub.publish_timestamp(seq) {
                            // Cross-process sample: the slot carries the
                            // publisher's wall-clock timestamp.
                            let now_ns = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_nanos() as i64)
                                .unwrap_or(0);
                            let lifespan_ns = (lifespan.as_secs() as i64) * 1_000_000_000
                                + i64::from(lifespan.subsec_nanos());
                            if now_ns.saturating_sub(wall_ns) > lifespan_ns {
                                return Err("message expired (lifespan exceeded)".into());
                            }
                        }
                    }
                }
            }
        }

        {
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

        self.enforce_sample_tags_on_take(topic_hash, seq, pubsub, 0)?;
        let result = pubsub.receive(seq, out);
        if let (Ok(_), Some(ref em)) = (&result, &self.event_monitor) {
            let gid = pubsub
                .publisher_gids
                .lock()
                .unwrap()
                .get(&seq)
                .copied()
                .unwrap_or([0u8; 16]);
            let gid_u64 = u64::from_le_bytes(gid[..8].try_into().unwrap_or([0; 8]));
            em.update_deadline_publish_time(topic_hash, gid_u64);
        }
        result.map_err(|e| e.to_string())
    }

    /// Peek at the message size for a given sequence number without consuming it.
    pub fn peek_message_size(&self, topic_hash: TopicHash, seq: u64) -> Result<usize, String> {
        if let Some(q) = self.remote_recv_queues.lock().unwrap().get(&topic_hash) {
            if let Some((prefix, _)) = q.peek_prefix(seq) {
                return Ok(decompressed_size_from_prefix(seq, q, &prefix).unwrap_or(0));
            }
        }
        let subs = self.subscriptions.lock().unwrap();
        let pubsub = subs
            .get(&topic_hash)
            .ok_or("subscription not found")?
            .as_ref();
        pubsub.message_size(seq).map_err(|e| e.to_string())
    }

    /// Resolve a consumer sequence to the oldest retained message and return
    /// that message's size.
    /// Peek the next deliverable sample without consuming it.
    ///
    /// Returns `(size, actual_seq, next_seq)`. `next_seq` skips the whole
    /// multi-slot span, so an undeliverable sample can be skipped safely.
    pub fn peek_next_message_size(
        &self,
        topic_hash: TopicHash,
        requested_seq: u64,
    ) -> Result<(usize, u64, u64), String> {
        if let Some(q) = self.remote_recv_queues.lock().unwrap().get(&topic_hash) {
            if let Some((prefix, actual_seq)) = q.peek_prefix(requested_seq) {
                let size = decompressed_size_from_prefix(requested_seq, q, &prefix)
                    .ok_or_else(|| "subscription not found".to_string())?;
                // Remote queue entries use one sequence number per sample.
                return Ok((size, actual_seq, actual_seq.saturating_add(1)));
            }
        }
        // Clone the ring handle and release the subscriptions lock before
        // copying the payload. Holding it across a multi-megabyte read blocks
        // every data_available probe (rmw_wait and the on-new poller).
        let pubsub = {
            let subs = self.subscriptions.lock().unwrap();
            subs.get(&topic_hash)
                .ok_or("subscription not found")?
                .clone()
        };
        let write_idx = pubsub.current_seq();
        if write_idx == 0 || requested_seq >= write_idx {
            return Err("no data at this sequence number".into());
        }
        let oldest = pubsub.oldest_available_seq();
        let actual_seq = if requested_seq >= oldest {
            requested_seq
        } else {
            pubsub.newest_message_start()
        };
        let actual_seq = pubsub.message_start(actual_seq).unwrap_or(actual_seq);
        let size = match pubsub.message_size(actual_seq) {
            Ok(size) => size,
            Err("slot overwritten") => {
                let latest_seq = pubsub.newest_message_start();
                let size = pubsub.message_size(latest_seq).map_err(|e| e.to_string())?;
                return Ok((size, latest_seq, pubsub.next_seq_for_read(latest_seq, size)));
            }
            Err(e) => {
                return Err(e.to_string());
            }
        };
        Ok((size, actual_seq, pubsub.next_seq_for_read(actual_seq, size)))
    }

    /// Check whether data is available on the given topic subscription.
    ///
    /// # Arguments
    /// * `topic_hash` - Hashed topic identifier
    ///
    /// # Returns
    /// `true` if at least one message is available.
    /// Register one per-subscription reader cursor on a topic ring.
    pub fn register_subscription_reader(
        &self,
        topic_hash: TopicHash,
        initial_cursor: u64,
    ) -> Option<u64> {
        let token = self
            .subscriptions
            .lock()
            .unwrap()
            .get(&topic_hash)
            .and_then(|pubsub| pubsub.register_reader_token(initial_cursor))?;
        // Legacy callers register a reader after creating a subscription; bind
        // the session's latest QoS to this cursor so per-reader receive paths
        // still use independent QoS state.
        if let Some(qos) = self
            .subscription_qos_cache
            .read()
            .unwrap()
            .get(&(self.node_id, topic_hash))
            .copied()
        {
            self.subscription_reader_qos
                .lock()
                .unwrap()
                .insert((topic_hash, token), qos);
        }
        Some(token)
    }

    pub fn update_subscription_reader(&self, topic_hash: TopicHash, token: u64, cursor: u64) {
        if let Some(pubsub) = self.subscriptions.lock().unwrap().get(&topic_hash) {
            pubsub.update_reader_token(token, cursor);
        }
    }

    pub fn unregister_subscription_reader(&self, topic_hash: TopicHash, token: u64) {
        if let Some(pubsub) = self.subscriptions.lock().unwrap().get(&topic_hash) {
            pubsub.unregister_reader_token(token);
        }
        self.subscription_reader_qos
            .lock()
            .unwrap()
            .remove(&(topic_hash, token));
    }

    /// Resolve the QoS for one subscription cursor, falling back to the
    /// legacy per-topic cache when no reader token is supplied.
    fn subscription_qos_for(&self, topic_hash: TopicHash, reader_token: u64) -> Option<RemoteQos> {
        if reader_token != 0 {
            if let Some(qos) = self
                .subscription_reader_qos
                .lock()
                .unwrap()
                .get(&(topic_hash, reader_token))
                .copied()
            {
                return Some(qos);
            }
        }
        self.subscription_qos_cache
            .read()
            .unwrap()
            .get(&(self.node_id, topic_hash))
            .copied()
    }

    pub fn data_available(&self, topic_hash: TopicHash) -> bool {
        let queue = self
            .remote_recv_queues
            .lock()
            .unwrap()
            .get(&topic_hash)
            .cloned();
        if let Some(ref q) = queue {
            if q.is_active() && q.data_available_from(0) {
                return true;
            }
        }
        self.subscriptions
            .lock()
            .unwrap()
            .get(&topic_hash)
            .map(|s| s.data_available())
            .unwrap_or(false)
    }

    /// Check whether a particular consumer sequence has data available.
    pub fn data_available_from(&self, topic_hash: TopicHash, sequence_number: u64) -> bool {
        let queue = self
            .remote_recv_queues
            .lock()
            .unwrap()
            .get(&topic_hash)
            .cloned();
        if let Some(ref q) = queue {
            if q.is_active() && q.data_available_from(sequence_number) {
                return true;
            }
        }
        self.subscriptions
            .lock()
            .unwrap()
            .get(&topic_hash)
            .map(|s| s.data_available_from(sequence_number))
            .unwrap_or(false)
    }

    /// Whether a sample's offered QoS is compatible with this subscription.
    /// Untagged samples (services, broker injections, legacy peers) match.
    fn source_qos_matches(
        &self,
        topic_hash: TopicHash,
        pubsub: &Arc<LocalPubSub>,
        start: u64,
        reader_token: u64,
    ) -> bool {
        let Some(source_qos) = pubsub.source_qos_at(start) else {
            return true;
        };
        let Some(remote_qos) = self.subscription_qos_for(topic_hash, reader_token) else {
            return true;
        };
        let subscription_qos: QosProfile = remote_qos.into();
        source_qos.is_compatible_with(&subscription_qos)
    }

    /// Whether a KEEP_LAST reader should jump over a stale backlog.
    fn stale_backlog(
        &self,
        topic_hash: TopicHash,
        pubsub: &Arc<LocalPubSub>,
        requested_seq: u64,
        latest_seq: u64,
        oldest: u64,
        reader_token: u64,
    ) -> bool {
        if latest_seq <= requested_seq || requested_seq < oldest || !super::sensor_latest_wins() {
            return false;
        }
        let sample_bytes = pubsub.message_size(latest_seq).unwrap_or(0);
        let streaming_qos = self
            .subscription_qos_for(topic_hash, reader_token)
            .is_some_and(|qos| stale_backlog_applies(&qos, sample_bytes));
        match (
            streaming_qos,
            super::stale_backlog_timeout(),
            pubsub.publish_timestamp(requested_seq),
            pubsub.publish_timestamp(latest_seq),
        ) {
            (true, Some(limit), Some(requested_ts), Some(latest_ts))
                if latest_ts > requested_ts =>
            {
                (latest_ts - requested_ts) as u64 >= limit.as_nanos() as u64
            }
            _ => false,
        }
    }

    /// Read the next available message for a consumer.
    ///
    /// If the consumer's requested sequence is still in the ring buffer, reads
    /// from there.  If the consumer fell behind (the slot was overwritten),
    /// skips to the latest written message — avoids replaying the entire
    /// ring buffer depth on a late-joining subscriber.
    pub fn receive_next(
        &self,
        topic_hash: TopicHash,
        requested_seq: u64,
        out: &mut [u8],
    ) -> Result<(usize, u64, u64), String> {
        self.receive_next_for_reader(topic_hash, requested_seq, out, 0)
    }

    pub fn receive_next_for_reader(
        &self,
        topic_hash: TopicHash,
        requested_seq: u64,
        out: &mut [u8],
        reader_token: u64,
    ) -> Result<(usize, u64, u64), String> {
        let metadata = self.subscription_metadata_for_reader(topic_hash, reader_token)?;
        if !self.acl_allows_with_dds(AclDirection::Subscribe, topic_hash, &metadata) {
            return Err("access denied".into());
        }
        let queue = self
            .remote_recv_queues
            .lock()
            .unwrap()
            .get(&topic_hash)
            .cloned();
        // Peek decompressed size before consuming from remote queue.
        // This prevents consuming a message whose decompressed data would
        // overflow the caller's buffer — the caller can resize and retry.
        if let Some(ref q) = queue {
            if let Some((prefix, peek_seq)) = q.peek_prefix(requested_seq) {
                let needed = decompressed_size_from_prefix(requested_seq, q, &prefix);
                if let Some(n) = needed {
                    if n > out.len() {
                        return Ok((n, peek_seq, peek_seq));
                    }
                }
            }
        }
        let mut remote_data: Option<(usize, u64, Option<Instant>)> = None;
        if let Some(ref q) = queue {
            if let Some((size, actual_seq)) = q.read_at(requested_seq, out) {
                if size > out.len() {
                    // Buffer too small — don't decompress, pass size through so
                    // the caller can resize and retry without losing the message.
                    return Ok((size, actual_seq, actual_seq));
                }
                let ts = q.timestamp_for(actual_seq);
                remote_data = Some((size, actual_seq, ts));
            }
        }
        if let Some((size, actual_seq, ts)) = remote_data {
            self.enforce_sample_data_tags_map(topic_hash, AclDirection::Subscribe, &metadata, &[])?;
            let c = TRACE_RECV_NEXT.fetch_add(1, Ordering::Relaxed);
            if crate::trace::enabled() || c.is_multiple_of(30) {
                let queue_us = ts.map(|t| t.elapsed().as_micros() as u64).unwrap_or(0);
                tracing::info!(target: "qaxon_latency", topic_hash, size, seq = actual_seq, queue_wait_us = queue_us, "subscriber_took");
            }
            crate::qaxon_trace!(
                "event=quic_to_shm topic_hash={} seq={} bytes={} queue_wait_us={} transport=quic_to_shared_memory",
                topic_hash,
                actual_seq,
                size,
                ts.map(|t| t.elapsed().as_micros() as u64).unwrap_or(0)
            );
            if let Some(qos) = self
                .subscription_qos_for(topic_hash, reader_token)
                .map(QosProfile::from)
            {
                if let Some(lifespan) = qos.lifespan {
                    if !lifespan.is_zero() {
                        let now = Instant::now();
                        let effective_ts = ts.unwrap_or(now);
                        if now.duration_since(effective_ts) > lifespan {
                            return Err("message expired (lifespan exceeded)".into());
                        }
                    }
                }
            }
            match crate::compress::decompress(&out[..size]) {
                Ok(d) => {
                    let dlen = d.len().min(out.len());
                    out[..dlen].copy_from_slice(&d[..dlen]);
                    return Ok((dlen, actual_seq, actual_seq + 1));
                }
                Err(_) => {
                    return Err("decompression failed".into());
                }
            }
        }

        // Clone the ring handle and release the subscriptions lock before the
        // multi-megabyte payload copy. Holding it here serialized every
        // subscription in the process, so a slow image display blocked the
        // other camera/annotated subscribers in the same executor.
        let pubsub = {
            let subs = self.subscriptions.lock().unwrap();
            subs.get(&topic_hash)
                .ok_or("subscription not found")?
                .clone()
        };
        let write_idx = pubsub.current_seq();
        let oldest = pubsub.oldest_available_seq();
        if write_idx == 0 || requested_seq >= write_idx {
            return Err("no data at this sequence number".into());
        }
        let latest_seq = pubsub.newest_message_start();
        // A reader that has more than one sample queued and whose oldest
        // pending sample is older than the stale-backlog window should jump to
        // the newest sample. This is based on timestamps and QoS, so it covers
        // any camera/inference message type without a type table.
        let stale_backlog = self.stale_backlog(
            topic_hash,
            &pubsub,
            requested_seq,
            latest_seq,
            oldest,
            reader_token,
        );
        let initial_seq = if stale_backlog {
            latest_seq
        } else if requested_seq >= oldest {
            requested_seq
        } else {
            latest_seq
        };

        // Prune old timestamps and publisher_gids periodically, not on every
        // take. The publisher also prunes every 128 publishes, so the maps stay
        // bounded to roughly one ring depth plus one prune window.
        if requested_seq.is_multiple_of(128) {
            let mut ts_map = self.message_timestamps.lock().unwrap();
            ts_map.retain(|(th, s), _| *th != topic_hash || *s >= oldest);
            let mut pubsub_ts = pubsub.timestamps.lock().unwrap();
            pubsub_ts.retain(|&s, _| s >= oldest);
            let mut gid_map = pubsub.publisher_gids.lock().unwrap();
            gid_map.retain(|&s, _| s >= oldest);
        }

        let mut actual_seq = initial_seq;
        let mut retries = 0;
        let (start, size) = loop {
            // `RingBuffer::read` only advances the producer watermark; it does
            // not remove or invalidate the slot.  Each ROS subscription keeps
            // its own cursor, so later subscriptions can still read the same
            // sample while the writer gets an accurate consumer watermark.
            match pubsub.receive_resolved(actual_seq, out) {
                Ok((start, size)) => {
                    if !self.source_qos_matches(topic_hash, &pubsub, start, reader_token) {
                        return Err("qos incompatible".into());
                    }
                    break (start, size);
                }
                Err("slot overwritten") if retries < 4 => {
                    let latest_seq = pubsub.newest_message_start();
                    if latest_seq == actual_seq {
                        return Err(
                            format!(
                                "slot overwritten (write_idx={} actual_seq={} requested_seq={} oldest={})",
                                pubsub.current_seq(),
                                actual_seq,
                                requested_seq,
                                pubsub.oldest_available_seq()
                            )
                        );
                    }
                    actual_seq = latest_seq;
                    retries += 1;
                }
                Err("slot not yet written") if retries < 4 => {
                    let latest_seq = pubsub.newest_message_start();
                    if latest_seq > actual_seq {
                        actual_seq = latest_seq;
                    } else {
                        std::thread::yield_now();
                    }
                    retries += 1;
                }
                Err("slot not yet written") => {
                    return Err("no data at this sequence number".into());
                }
                Err(e) => {
                    return Err(format!(
                        "{} (write_idx={} actual_seq={} requested_seq={} oldest={})",
                        e,
                        pubsub.current_seq(),
                        actual_seq,
                        requested_seq,
                        pubsub.oldest_available_seq()
                    ));
                }
            }
        };
        actual_seq = start;
        self.enforce_sample_tags_on_take(topic_hash, actual_seq, &pubsub, reader_token)?;

        {
            if let Some(remote_qos) = self.subscription_qos_for(topic_hash, reader_token) {
                let qos: QosProfile = remote_qos.into();
                if let Some(lifespan) = qos.lifespan {
                    if !lifespan.is_zero() {
                        let ts_map = self.message_timestamps.lock().unwrap();
                        let timestamp =
                            ts_map.get(&(topic_hash, actual_seq)).copied().or_else(|| {
                                pubsub.timestamps.lock().unwrap().get(&actual_seq).copied()
                            });
                        if let Some(ts) = timestamp {
                            if Instant::now().duration_since(ts) > lifespan {
                                return Err("message expired (lifespan exceeded)".into());
                            }
                        } else if let Some(wall_ns) = pubsub.publish_timestamp(actual_seq) {
                            // Cross-process sample: the slot carries the
                            // publisher's wall-clock timestamp.
                            let now_ns = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_nanos() as i64)
                                .unwrap_or(0);
                            let lifespan_ns = (lifespan.as_secs() as i64) * 1_000_000_000
                                + i64::from(lifespan.subsec_nanos());
                            if now_ns.saturating_sub(wall_ns) > lifespan_ns {
                                return Err("message expired (lifespan exceeded)".into());
                            }
                        }
                    }
                }
            }
        }

        // Update per-publisher deadline tracking on successful receive
        if let Some(ref em) = self.event_monitor {
            let gid = pubsub
                .publisher_gids
                .lock()
                .unwrap()
                .get(&actual_seq)
                .copied()
                .unwrap_or([0u8; 16]);
            let gid_u64 = u64::from_le_bytes(gid[..8].try_into().unwrap_or([0; 8]));
            em.update_deadline_publish_time(topic_hash, gid_u64);
        }

        crate::qaxon_trace!(
            "event=shm_take topic_hash={} requested_seq={} seq={} bytes={} transport=shared_memory",
            topic_hash,
            requested_seq,
            actual_seq,
            size
        );
        Ok((size, start, pubsub.next_seq_for_read(start, size)))
    }

    /// Deserialize the next single-slot message directly from shared memory.
    ///
    /// Returns [`DirectTake::Fallback`] for multi-slot messages, remote queues,
    /// or subscriptions with a lifespan, so the caller can use the copying
    /// path. The callback may reject a message (deserialization failure); the
    /// cursor is then advanced and the caller falls back for the next sample.
    pub(crate) fn take_direct<F>(
        &self,
        topic_hash: TopicHash,
        requested_seq: u64,
        reader_token: u64,
        mut deserialize: F,
    ) -> Result<DirectTake, String>
    where
        F: FnMut(&[u8]) -> Result<bool, String>,
    {
        let metadata = self.subscription_metadata_for_reader(topic_hash, reader_token)?;
        if !self.acl_allows_with_dds(AclDirection::Subscribe, topic_hash, &metadata) {
            return Err("access denied".into());
        }
        if !super::direct_cdr_enabled()
            || self
                .remote_recv_queues
                .lock()
                .unwrap()
                .contains_key(&topic_hash)
        {
            return Ok(DirectTake::Fallback);
        }
        if self
            .subscription_qos_for(topic_hash, reader_token)
            .is_some_and(|qos| !qos.lifespan.is_zero())
        {
            return Ok(DirectTake::Fallback);
        }
        let pubsub = {
            let subs = self.subscriptions.lock().unwrap();
            match subs.get(&topic_hash) {
                Some(pubsub) => pubsub.clone(),
                None => return Ok(DirectTake::Fallback),
            }
        };
        if pubsub.current_seq() == 0 || requested_seq >= pubsub.current_seq() {
            return Ok(DirectTake::Empty);
        }
        let oldest = pubsub.oldest_available_seq();
        let latest = pubsub.newest_message_start();
        let stale = self.stale_backlog(
            topic_hash,
            &pubsub,
            requested_seq,
            latest,
            oldest,
            reader_token,
        );
        let mut actual_seq = if stale {
            latest
        } else if requested_seq >= oldest {
            requested_seq
        } else {
            latest
        };
        for _retry in 0..4 {
            match pubsub.receive_view_resolved(actual_seq) {
                Err("slot is encrypted") | Err("slot is authenticated") => {
                    let size = match pubsub.message_size(actual_seq) {
                        Ok(size) if size > 0 => size,
                        Ok(_) => return Ok(DirectTake::Empty),
                        Err("slot overwritten") if _retry < 3 => {
                            let newest = pubsub.newest_message_start();
                            if newest == actual_seq {
                                return Ok(DirectTake::Empty);
                            }
                            actual_seq = newest;
                            continue;
                        }
                        Err("slot not yet written") if _retry < 3 => {
                            let newest = pubsub.newest_message_start();
                            if newest > actual_seq {
                                actual_seq = newest;
                            } else {
                                std::thread::yield_now();
                            }
                            continue;
                        }
                        Err(_) => return Ok(DirectTake::Empty),
                    };
                    let mut plain = vec![0u8; size];
                    let (start, len) = match pubsub.receive_peek_resolved(actual_seq, &mut plain) {
                        Ok(value) => value,
                        Err(_) => return Ok(DirectTake::Empty),
                    };
                    let next_seq = pubsub.next_seq_for_read(start, len);
                    if !self.source_qos_matches(topic_hash, &pubsub, start, reader_token) {
                        pubsub.commit_view(start, len);
                        if reader_token != 0 {
                            pubsub.update_reader_token(reader_token, next_seq);
                        }
                        return Ok(DirectTake::Skipped { next_seq });
                    }
                    if let Err(error) =
                        self.enforce_sample_tags_on_take(topic_hash, start, &pubsub, reader_token)
                    {
                        pubsub.commit_view(start, len);
                        if reader_token != 0 {
                            pubsub.update_reader_token(reader_token, next_seq);
                        }
                        return Err(error);
                    }
                    let accepted = deserialize(&plain[..len])?;
                    pubsub.commit_view(start, len);
                    if reader_token != 0 {
                        pubsub.update_reader_token(reader_token, next_seq);
                    }
                    if let Some(ref em) = self.event_monitor {
                        let gid = pubsub
                            .publisher_gids
                            .lock()
                            .unwrap()
                            .get(&start)
                            .copied()
                            .unwrap_or([0u8; 16]);
                        let gid_u64 = u64::from_le_bytes(gid[..8].try_into().unwrap_or([0; 8]));
                        em.update_deadline_publish_time(topic_hash, gid_u64);
                    }
                    return Ok(if accepted {
                        DirectTake::Taken {
                            actual_seq: start,
                            next_seq,
                            size: len,
                        }
                    } else {
                        DirectTake::Skipped { next_seq }
                    });
                }
                Ok((start, size, ptr)) => {
                    let next_seq = pubsub.next_seq_for_read(start, size);
                    if !self.source_qos_matches(topic_hash, &pubsub, start, reader_token) {
                        pubsub.commit_view(start, size);
                        if reader_token != 0 {
                            pubsub.update_reader_token(reader_token, next_seq);
                        }
                        return Ok(DirectTake::Skipped { next_seq });
                    }
                    if let Err(error) =
                        self.enforce_sample_tags_on_take(topic_hash, start, &pubsub, reader_token)
                    {
                        pubsub.commit_view(start, size);
                        if reader_token != 0 {
                            pubsub.update_reader_token(reader_token, next_seq);
                        }
                        return Err(error);
                    }
                    let slice = unsafe { std::slice::from_raw_parts(ptr, size) };
                    let accepted = deserialize(slice)?;
                    if !pubsub.view_still_current(start, size) {
                        let newest = pubsub.newest_message_start();
                        if newest == actual_seq {
                            return Ok(DirectTake::Empty);
                        }
                        actual_seq = newest;
                        continue;
                    }
                    pubsub.commit_view(start, size);
                    if reader_token != 0 {
                        pubsub.update_reader_token(reader_token, next_seq);
                    }
                    if let Some(ref em) = self.event_monitor {
                        let gid = pubsub
                            .publisher_gids
                            .lock()
                            .unwrap()
                            .get(&start)
                            .copied()
                            .unwrap_or([0u8; 16]);
                        let gid_u64 = u64::from_le_bytes(gid[..8].try_into().unwrap_or([0; 8]));
                        em.update_deadline_publish_time(topic_hash, gid_u64);
                    }
                    crate::qaxon_trace!(
                        "event=shm_take_direct topic_hash={} requested_seq={} seq={} bytes={} transport=shared_memory",
                        topic_hash,
                        requested_seq,
                        start,
                        size
                    );
                    return Ok(if accepted {
                        DirectTake::Taken {
                            actual_seq: start,
                            next_seq,
                            size,
                        }
                    } else {
                        DirectTake::Skipped { next_seq }
                    });
                }
                Err("message spans multiple slots") => return Ok(DirectTake::Fallback),
                Err("slot overwritten") if _retry < 3 => {
                    let newest = pubsub.newest_message_start();
                    if newest == actual_seq {
                        return Ok(DirectTake::Empty);
                    }
                    actual_seq = newest;
                }
                Err("slot not yet written") if _retry < 3 => {
                    let newest = pubsub.newest_message_start();
                    if newest > actual_seq {
                        actual_seq = newest;
                    } else {
                        std::thread::yield_now();
                    }
                }
                Err("slot not yet written") | Err("no data at this sequence number") => {
                    return Ok(DirectTake::Empty);
                }
                Err(_) => return Ok(DirectTake::Fallback),
            }
        }
        Ok(DirectTake::Empty)
    }

    /// Take a loaned message from a subscription.
    pub fn take_loaned(&self, topic_hash: TopicHash, seq: u64) -> Option<(*const u8, usize)> {
        let pubsub = self
            .subscriptions
            .lock()
            .unwrap()
            .get(&topic_hash)
            .cloned()?;
        if self
            .enforce_sample_tags_on_take(topic_hash, seq, &pubsub, 0)
            .is_err()
        {
            return None;
        }
        pubsub.take_loaned(seq)
    }

    /// Return a loaned message to a subscription.
    pub fn return_loaned(&self, topic_hash: TopicHash, ptr: *const u8, size: usize) {
        let subs = self.subscriptions.lock().unwrap();
        if let Some(pubsub) = subs.get(&topic_hash) {
            pubsub.return_loaned(ptr, size);
        }
    }

    /// Get actual QoS for a subscription.
    ///
    /// # Arguments
    /// * `topic_name` - Human-readable topic name
    ///
    /// # Returns
    /// The QoS profile if a subscription exists for the topic.
    pub fn subscription_actual_qos(&self, topic_name: &str) -> Option<QosProfile> {
        let topic_hash = crate::security_config::partitioned_fxhash(topic_name);
        let subs = self.graph_cache.local_subscriptions.read().unwrap();
        subs.values()
            .flatten()
            .find(|e| e.topic_hash == topic_hash)
            .map(|e| e.qos)
    }

    /// Get the 16-byte GID for a subscription on the given topic.
    ///
    /// # Arguments
    /// * `topic_name` - Human-readable topic name
    ///
    /// # Returns
    /// `Some(gid)` if a subscription exists for the topic.
    pub fn subscription_gid(&self, topic_name: &str) -> Option<[u8; 16]> {
        let topic_hash = crate::security_config::partitioned_fxhash(topic_name);
        let subs = self.graph_cache.local_subscriptions.read().unwrap();
        subs.values()
            .flatten()
            .find(|e| e.topic_hash == topic_hash)
            .map(|e| e.gid)
    }

    /// Return the endpoint GID associated with a subscription reader token,
    /// allowing per-endpoint DDS QoS updates when several subscriptions share
    /// one topic in a session.
    pub fn subscription_gid_for_reader(
        &self,
        topic_name: &str,
        reader_token: u64,
    ) -> Option<[u8; 16]> {
        let topic_hash = crate::security_config::partitioned_fxhash(topic_name);
        self.subscription_reader_gids
            .lock()
            .unwrap()
            .get(&(topic_hash, reader_token))
            .copied()
    }

    /// Count the number of subscriptions for a given topic (local only).
    ///
    /// # Arguments
    /// * `topic` - Topic name string
    ///
    /// # Returns
    /// Total subscription count.
    pub fn get_subscription_count(&self, topic: &str) -> usize {
        let mut count = 0;
        {
            let subs = self.graph_cache.local_subscriptions.read().unwrap();
            for entity in subs.values().flatten() {
                if entity.topic_name == topic {
                    count += 1;
                }
            }
        }
        count
    }

    /// Get the eventfd for a topic subscription.
    ///
    /// # Arguments
    /// * `topic_hash` - Hashed topic identifier
    ///
    /// # Returns
    /// `Some(fd)` if the subscription exists, `None` otherwise.
    pub fn subscription_eventfd(&self, topic_hash: TopicHash) -> Option<std::os::fd::RawFd> {
        self.subscriptions
            .lock()
            .unwrap()
            .get(&topic_hash)
            .map(|s| s.event_fd())
    }

    /// Get eventfds for all topic subscriptions.
    ///
    /// # Returns
    /// Vector of eventfd file descriptors.
    pub fn subscription_eventfds(&self) -> Vec<std::os::fd::RawFd> {
        self.subscriptions
            .lock()
            .unwrap()
            .values()
            .map(|s| s.event_fd())
            .collect()
    }

    /// Set a content filter for a subscription topic.
    ///
    /// # Arguments
    /// * `topic_name` - Topic name
    /// * `name` - Filter name
    /// * `expression` - SQL-like expression
    /// * `parameters` - Named parameters
    pub fn set_content_filter(
        &self,
        topic_name: &str,
        name: &str,
        expression: &str,
        parameters: HashMap<String, String>,
    ) {
        let topic_hash = crate::security_config::partitioned_fxhash(topic_name);
        let filter = ContentFilter::new(name, expression, parameters);
        self.content_filters
            .lock()
            .unwrap()
            .insert(topic_hash, filter);
    }

    /// Get the content filter for a subscription topic.
    ///
    /// # Arguments
    /// * `topic_name` - Topic name
    ///
    /// # Returns
    /// Reference to the ContentFilter if one exists.
    pub fn get_content_filter(&self, topic_name: &str) -> Option<ContentFilter> {
        let topic_hash = crate::security_config::partitioned_fxhash(topic_name);
        self.content_filters
            .lock()
            .unwrap()
            .get(&topic_hash)
            .cloned()
    }

    /// Get remote flow endpoints for a subscription.
    ///
    /// # Arguments
    /// * `topic_name` - Human-readable topic name
    ///
    /// # Returns
    /// Vector of remote socket addresses.
    pub fn subscription_flow_endpoints(&self, topic_name: &str) -> Vec<std::net::SocketAddr> {
        self.publisher_flow_endpoints(topic_name)
    }
}

/// Extract the decompressed message size from the compression prefix stored
/// in the remote subscriber queue.  Returns `None` when the prefix is
/// ambiguous or the queue has been emptied between the peek and the call.
fn decompressed_size_from_prefix(
    seq: u64,
    q: &crate::subscriber_queue::SubscriberQueue,
    prefix: &[u8; 5],
) -> Option<usize> {
    if prefix[0] == 1 && prefix[1..].iter().any(|&b| b != 0) {
        // Compressed: original size stored in bytes 1-4 (big-endian)
        let size = u32::from_be_bytes(prefix[1..5].try_into().unwrap()) as usize;
        if size > crate::compress::MAX_DECOMPRESSED_BYTES {
            return None;
        }
        Some(size)
    } else if prefix[0] == 0 {
        // Uncompressed: stored size minus the 0x00 prefix byte
        q.message_size(seq).map(|s| s.saturating_sub(1))
    } else {
        q.message_size(seq)
    }
}

#[cfg(test)]
mod tests {
    use super::stale_backlog_applies;
    use crate::qos::{HistoryKind, QosProfile, Reliability, RemoteQos};

    fn remote(qos: QosProfile) -> RemoteQos {
        RemoteQos::from_qos_profile(&qos)
    }

    #[test]
    fn deep_keep_last_keeps_history() {
        let qos = QosProfile {
            history: HistoryKind::KeepLast { depth: 100 },
            ..QosProfile::default_sensor()
        };
        assert!(!stale_backlog_applies(&remote(qos), 4096));
    }

    #[test]
    fn small_control_messages_do_not_skip() {
        let qos = QosProfile {
            history: HistoryKind::KeepLast { depth: 5 },
            ..QosProfile::default_sensor()
        };
        assert!(!stale_backlog_applies(&remote(qos), 128));
    }

    #[test]
    fn short_reliable_frame_stream_may_skip() {
        let qos = QosProfile {
            reliability: Reliability::Reliable,
            history: HistoryKind::KeepLast { depth: 10 },
            ..QosProfile::default_sensor()
        };
        assert!(stale_backlog_applies(&remote(qos), 4096));
    }

    #[test]
    fn best_effort_keep_last_may_skip_stale_backlog() {
        let qos = QosProfile::default_sensor();
        assert_eq!(qos.reliability, Reliability::BestEffort);
        assert!(stale_backlog_applies(&remote(qos), 4096));
    }

    #[test]
    fn transient_local_never_skips_history() {
        let mut qos = QosProfile::default_sensor();
        qos.durability = crate::qos::Durability::TransientLocal;
        assert!(!stale_backlog_applies(&remote(qos), 4096));
    }

    #[test]
    fn keep_all_never_skips_history() {
        let mut qos = QosProfile::default_sensor();
        qos.history = HistoryKind::KeepAll;
        assert!(!stale_backlog_applies(&remote(qos), 4096));
    }
}
