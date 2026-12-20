use super::Session;
thread_local! {
    /// Reused envelope buffer for service take/peek calls. Service envelopes
    /// are decoded and copied on every call; allocating a fresh Vec per take
    /// (and per scanned response) dominated small-call latency.
    static SERVICE_SCRATCH: std::cell::UnsafeCell<Vec<u8>> =
        const { std::cell::UnsafeCell::new(Vec::new()) };
}

/// Borrow this thread's service scratch buffer.
///
/// The returned lifetime is extended to `'static` because `LocalKey::with`
/// cannot express a borrow that outlives the closure. This is sound here: the
/// service take/peek helpers are synchronous, never call user code, and never
/// re-enter another take on the same thread while the buffer is in use.
fn service_scratch() -> &'static mut Vec<u8> {
    SERVICE_SCRATCH.with(|cell| unsafe { &mut *cell.get() })
}

use crate::local::LocalPubSub;
use crate::types::*;
use std::sync::atomic::Ordering;
use std::sync::Arc;

fn service_ring_error(role: &str, name: &str, service_type: &str, error: String) -> String {
    format!(
        "failed to create service {role} for {name} ({service_type}): {error}; \
         clean stale QAXON ring segments, lower QAXON_SERVICE_MAX_MESSAGE_SIZE, \
         increase /dev/shm, or set QAXON_SHM_FALLBACK_DIR/QAXON_SHM_MAX_SLOT_MB"
    )
}

fn service_max_ring_depth(floor: u32) -> u32 {
    std::env::var("QAXON_SERVICE_RING_DEPTH")
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(8)
        .clamp(floor, 256)
}

fn service_ring_depth(qos: &QosProfile, service_type: &str) -> u32 {
    // Depth still absorbs bring-up bursts, but every service creates two rings
    // (request + response) and a large launch has hundreds of services. rclcpp
    // commonly asks for a depth of 1000 on parameter services; honoring that
    // would create a 256-slot, 16 MiB ring per endpoint even after the slot size
    // was reduced. A small maximum is the difference between fitting in shared
    // memory and failing every node with ENOSPC.
    let floor = if service_type.starts_with("rcl_interfaces/srv/")
        || service_type.starts_with("rtabmap_msgs/srv/")
        || matches!(
            service_type,
            "nav_msgs/srv/GetMap"
                | "map_msgs/srv/GetMap"
                | "nav2_msgs/srv/GetCostmap"
                | "octomap_msgs/srv/GetOctomap"
        ) {
        2
    } else {
        4
    };
    let max_depth = service_max_ring_depth(floor);
    match qos.history {
        HistoryKind::KeepLast { depth } => (depth as u32).clamp(floor, max_depth),
        HistoryKind::KeepAll => max_depth,
    }
}

const SERVICE_ENVELOPE_MAGIC: &[u8; 8] = b"AXSRV001";
const SERVICE_ENVELOPE_HEADER_LEN: usize = 40;

#[derive(Debug, Clone, Copy)]
struct ServiceEnvelopeHeader {
    kind: u8,
    client_gid: [u8; 16],
    request_sequence: i64,
}

/// Result of scanning the shared service response ring for a specific client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceResponseTake {
    Taken {
        size: usize,
        next_seq: u64,
        request_sequence: i64,
    },
    BufferTooSmall {
        required: usize,
    },
    NoMatch {
        next_seq: u64,
    },
}

/// Result of taking a service request on the server-side request ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceRequestTake {
    Taken {
        size: usize,
        next_seq: u64,
        client_gid: [u8; 16],
        request_sequence: i64,
    },
    BufferTooSmall {
        required: usize,
    },
    NoData {
        next_seq: u64,
    },
}

fn encode_service_envelope(
    kind: u8,
    client_gid: [u8; 16],
    request_sequence: i64,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(SERVICE_ENVELOPE_HEADER_LEN + payload.len());
    out.extend_from_slice(SERVICE_ENVELOPE_MAGIC);
    out.push(kind);
    out.extend_from_slice(&[0u8; 7]);
    out.extend_from_slice(&client_gid);
    out.extend_from_slice(&request_sequence.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

/// Write an envelope header plus payload into a reserved ring span.
///
/// The service path used to build a `Vec` with `encode_service_envelope` and
/// then copy it into the ring, so a 64 KiB request paid for two full copies
/// and an allocation. Filling the ring fragments directly keeps the same wire
/// format while removing the intermediate buffer.
fn publish_service_envelope(
    pubsub: &std::sync::Arc<crate::local::LocalPubSub>,
    kind: u8,
    client_gid: [u8; 16],
    request_sequence: i64,
    payload: &[u8],
) -> Result<u64, String> {
    let mut header = [0u8; SERVICE_ENVELOPE_HEADER_LEN];
    header[..8].copy_from_slice(SERVICE_ENVELOPE_MAGIC);
    header[8] = kind;
    header[16..32].copy_from_slice(&client_gid);
    header[32..40].copy_from_slice(&request_sequence.to_le_bytes());

    // `publish_parts_shared` writes both slices into one reserved span and
    // commits the first slot last, so a shallow service ring cannot observe a
    // half-filled envelope or lap an uncommitted reservation.
    pubsub
        .publish_parts_shared(&header, payload)
        .map_err(|e| e.to_string())
}

fn decode_service_header(data: &[u8]) -> Option<ServiceEnvelopeHeader> {
    if data.len() < SERVICE_ENVELOPE_HEADER_LEN {
        return None;
    }
    if &data[..8] != SERVICE_ENVELOPE_MAGIC {
        return None;
    }
    let kind = data[8];
    let client_gid: [u8; 16] = data[16..32].try_into().ok()?;
    let request_sequence = i64::from_le_bytes(data[32..40].try_into().ok()?);
    Some(ServiceEnvelopeHeader {
        kind,
        client_gid,
        request_sequence,
    })
}

fn decode_service_envelope(data: &[u8]) -> Option<(ServiceEnvelopeHeader, &[u8])> {
    let header = decode_service_header(data)?;
    Some((header, &data[SERVICE_ENVELOPE_HEADER_LEN..]))
}

impl Session {
    /// Create a service server endpoint.
    ///
    /// # Arguments
    /// * `service_id` - Unique service identifier
    /// * `service_type` - Service type string
    /// * `qos` - Quality-of-service profile
    ///
    /// # Returns
    /// `Ok(())` on success, or an error string if SHM creation fails.
    pub fn create_service(
        &self,
        service_id: ServiceId,
        service_type: &str,
        qos: &QosProfile,
    ) -> Result<(), String> {
        self.create_named_service(service_id, &format!("{:x}", service_id), service_type, qos)
    }

    /// Create a named service server endpoint.
    pub fn create_named_service(
        &self,
        service_id: ServiceId,
        service_name: &str,
        service_type: &str,
        qos: &QosProfile,
    ) -> Result<(), String> {
        self.create_named_service_with_token(service_id, service_name, service_type, qos, None)
            .map(|_| ())
    }

    /// Create a named service server and return `(server_token, initial_seq)`.
    ///
    /// Multiple servers with the same name in one session share the request
    /// ring but claim each request through their unique server token, so a
    /// request is executed by exactly one of them.
    pub fn create_named_service_with_token(
        &self,
        service_id: ServiceId,
        service_name: &str,
        service_type: &str,
        qos: &QosProfile,
        requested_token: Option<u64>,
    ) -> Result<(u64, u64), String> {
        let dds = self.default_dds_metadata()?;
        Self::validate_dds_metadata_shape(&dds)?;
        let request_crypto_policy =
            crate::security_config::TopicCryptoPolicy::for_service_topic(service_name, true)?;
        let reply_crypto_policy =
            crate::security_config::TopicCryptoPolicy::for_service_topic(service_name, false)?;
        if let Some(policy) = self.security_policy() {
            let (request_dds, reply_dds) = crate::security_config::dds_service_topics(service_name);
            policy.validate_topic_crypto(&request_dds, request_crypto_policy)?;
            policy.validate_topic_crypto(&reply_dds, reply_crypto_policy)?;
        }
        let depth = service_ring_depth(qos, service_type);
        let req_topic = service_request_topic(service_id);
        let res_topic = service_response_topic(service_id);
        if !self.acl_allows_service_with_dds(AclDirection::Subscribe, service_name, req_topic, &dds)
            || !self.acl_allows_service_with_dds(
                AclDirection::Publish,
                service_name,
                res_topic,
                &dds,
            )
        {
            return Err("access denied".into());
        }

        let req_name = super::local_channel_name(self.domain_id, req_topic);
        let res_name = super::local_channel_name(self.domain_id, res_topic);
        let slot_size = qos
            .max_message_size
            .saturating_add(SERVICE_ENVELOPE_HEADER_LEN)
            .min(u32::MAX as usize) as u32;

        let existing_request_pub = self
            .service_request_pubs
            .lock()
            .unwrap()
            .get(&service_id)
            .cloned();
        let req_label = format!("{}{}", super::SERVICE_REQUEST_PREFIX, service_name);
        let res_label = format!("{}{}", super::SERVICE_RESPONSE_PREFIX, service_name);
        let req_creator = self.ring_creator_for(AclDirection::Subscribe);
        let req_sub_arc = match existing_request_pub {
            Some(pubsub) => pubsub,
            None => Arc::new(
                LocalPubSub::create_or_open_with_creator_and_crypto(
                    &req_name,
                    depth,
                    slot_size,
                    false,
                    req_creator
                        .as_ref()
                        .map(|(enclave, direction)| (enclave.as_str(), *direction)),
                    request_crypto_policy,
                )
                .map_err(|e| {
                    service_ring_error("request sub", service_name, service_type, e.to_string())
                })?,
            ),
        };
        self.validate_ring_security(&req_sub_arc, &req_label, AclDirection::Subscribe)?;
        // Capture before the service is advertised. Requests that arrive
        // between ring creation and registration must still be readable for
        // this server endpoint; a later server starts at the current cursor
        // and only claims newer requests.
        let initial_request_seq = req_sub_arc.current_seq();
        req_sub_arc.register_reader(initial_request_seq);

        let existing_response_sub = self
            .service_response_subs
            .lock()
            .unwrap()
            .get(&service_id)
            .cloned();
        let res_creator = self.ring_creator_for(AclDirection::Publish);
        let res_pub = match existing_response_sub {
            Some(pubsub) => pubsub,
            None => Arc::new(
                LocalPubSub::create_or_open_with_creator_and_crypto(
                    &res_name,
                    depth,
                    slot_size,
                    false,
                    res_creator
                        .as_ref()
                        .map(|(enclave, direction)| (enclave.as_str(), *direction)),
                    reply_crypto_policy,
                )
                .map_err(|e| {
                    service_ring_error("response pub", service_name, service_type, e.to_string())
                })?,
            ),
        };
        self.validate_ring_security(&res_pub, &res_label, AclDirection::Publish)?;

        // Only mutate shared state once both channels exist, so a failed
        // creation cannot leave a half-registered service behind.
        let server_token = requested_token
            .filter(|token| *token != 0)
            .unwrap_or_else(|| {
                self.next_service_server_token
                    .fetch_add(1, Ordering::Relaxed)
            });
        self.service_request_subs
            .lock()
            .unwrap()
            .insert(service_id, req_sub_arc.clone());
        self.direct_subscriptions
            .lock()
            .unwrap()
            .insert(req_topic, req_sub_arc);
        *self
            .service_server_counts
            .lock()
            .unwrap()
            .entry(service_id)
            .or_default() += 1;
        self.service_server_tokens
            .lock()
            .unwrap()
            .entry(service_id)
            .or_default()
            .push((server_token, initial_request_seq));
        self.service_initial_seqs
            .lock()
            .unwrap()
            .entry(service_id)
            .or_insert(initial_request_seq);
        self.service_response_pubs
            .lock()
            .unwrap()
            .insert(service_id, res_pub);
        let res_topic = service_response_topic(service_id);
        self.add_published_topic(res_topic);
        self.add_subscribed_topic(req_topic);
        self.topic_name_cache.write().unwrap().insert(
            req_topic,
            format!("{}{}", super::SERVICE_REQUEST_PREFIX, service_name),
        );
        self.topic_name_cache.write().unwrap().insert(
            res_topic,
            format!("{}{}", super::SERVICE_RESPONSE_PREFIX, service_name),
        );
        self.topic_type_cache
            .write()
            .unwrap()
            .insert(req_topic, service_type.to_string());
        self.topic_type_cache
            .write()
            .unwrap()
            .insert(res_topic, service_type.to_string());
        self.subscription_qos_cache
            .write()
            .unwrap()
            .insert((self.node_id, req_topic), RemoteQos::from_qos_profile(qos));
        self.publisher_qos_cache
            .write()
            .unwrap()
            .insert((self.node_id, res_topic), RemoteQos::from_qos_profile(qos));
        self.graph_cache
            .register_service(service_id, service_name, service_type, self.node_id);
        let res_gid = self.next_endpoint_gid("pub", res_topic);
        self.graph_cache.register_publisher_with_dds(
            res_topic,
            &format!("{:x}", res_topic),
            "",
            self.node_id,
            *qos,
            res_gid,
            dds.clone(),
        );
        let req_gid = self.next_endpoint_gid("sub", req_topic);
        self.graph_cache.register_subscription_with_dds(
            req_topic,
            &format!("{:x}", req_topic),
            "",
            self.node_id,
            *qos,
            req_gid,
            dds,
        );
        self.register_published_topic_with_daemon_gid(
            res_topic,
            &format!("{}{}", super::SERVICE_RESPONSE_PREFIX, service_name),
            service_type,
            qos,
            res_gid,
        );
        self.register_subscribed_topic_with_daemon_gid(
            req_topic,
            &format!("{}{}", super::SERVICE_REQUEST_PREFIX, service_name),
            service_type,
            qos,
            req_gid,
        );

        self.signal_graph_eventfds();

        // If QUIC transport is available, register a service handler that bridges
        // incoming QUIC bi-stream requests into the service request sub.
        if let Some(ref qt) = self.quic_transport {
            let mut rx = qt.register_service_handler(req_topic);
            let pending = qt.pending_service_responses.clone();
            let req_sub = self
                .service_request_subs
                .lock()
                .unwrap()
                .get(&service_id)
                .cloned();
            qt.spawn(async move {
                while let Some((req_data, resp_tx)) = rx.recv().await {
                    // Correlate the response stream with the request that
                    // arrived on it: parse the client GID and request
                    // sequence from the request envelope so send_response
                    // completes exactly this stream, not merely the oldest.
                    let (client_gid, request_sequence) = decode_service_envelope(&req_data)
                        .map(|(header, _)| (header.client_gid, header.request_sequence))
                        .unwrap_or(([0u8; 16], 0));
                    // Store response oneshot BEFORE publishing to SHM to avoid a
                    // race: the server application may process the request and call
                    // send_response (which calls try_complete_pending_response)
                    // between the publish (which signals the eventfd) and the
                    // oneshot store. Storing first ensures the response channel
                    // is ready before the server can see the request.
                    {
                        let mut pending = pending.lock().unwrap();
                        let senders = pending.entry(res_topic).or_insert_with(Vec::new);
                        // Drop entries whose bi-stream handler already timed out
                        // or vanished so a remote server that stops answering
                        // cannot grow the list without bound.
                        senders.retain(|p| !p.tx.is_closed());
                        senders.push(crate::quic_transport::PendingServiceResponse {
                            client_gid,
                            request_sequence,
                            tx: resp_tx,
                        });
                    }
                    // Publish request to the request sub
                    if let Some(ref pubsub) = req_sub {
                        let _ = pubsub.publish(&req_data);
                    }
                }
            });
        }

        Ok((server_token, initial_request_seq))
    }

    /// Create a service client endpoint.
    ///
    /// # Arguments
    /// * `service_id` - Unique service identifier
    /// * `service_type` - Service type string
    /// * `qos` - Quality-of-service profile
    ///
    /// # Returns
    /// `Ok(())` on success, or an error string if SHM creation fails.
    pub fn create_client(
        &self,
        service_id: ServiceId,
        service_type: &str,
        qos: &QosProfile,
    ) -> Result<(), String> {
        self.create_named_client(service_id, &format!("{:x}", service_id), service_type, qos)
    }

    /// Create a named service client endpoint.
    pub fn create_named_client(
        &self,
        service_id: ServiceId,
        service_name: &str,
        service_type: &str,
        qos: &QosProfile,
    ) -> Result<(), String> {
        let dds = self.default_dds_metadata()?;
        Self::validate_dds_metadata_shape(&dds)?;
        let request_crypto_policy =
            crate::security_config::TopicCryptoPolicy::for_service_topic(service_name, true)?;
        let reply_crypto_policy =
            crate::security_config::TopicCryptoPolicy::for_service_topic(service_name, false)?;
        if let Some(policy) = self.security_policy() {
            let (request_dds, reply_dds) = crate::security_config::dds_service_topics(service_name);
            policy.validate_topic_crypto(&request_dds, request_crypto_policy)?;
            policy.validate_topic_crypto(&reply_dds, reply_crypto_policy)?;
        }
        let depth = service_ring_depth(qos, service_type);
        let req_topic = service_request_topic(service_id);
        let res_topic = service_response_topic(service_id);
        if !self.acl_allows_service_with_dds(AclDirection::Publish, service_name, req_topic, &dds)
            || !self.acl_allows_service_with_dds(
                AclDirection::Subscribe,
                service_name,
                res_topic,
                &dds,
            )
        {
            return Err("access denied".into());
        }

        let req_name = super::local_channel_name(self.domain_id, req_topic);
        let res_name = super::local_channel_name(self.domain_id, res_topic);
        let slot_size = qos
            .max_message_size
            .saturating_add(SERVICE_ENVELOPE_HEADER_LEN)
            .min(u32::MAX as usize) as u32;

        let existing_request_sub = self
            .service_request_subs
            .lock()
            .unwrap()
            .get(&service_id)
            .cloned();
        let req_label = format!("{}{}", super::SERVICE_REQUEST_PREFIX, service_name);
        let res_label = format!("{}{}", super::SERVICE_RESPONSE_PREFIX, service_name);
        let req_creator = self.ring_creator_for(AclDirection::Publish);
        let req_pub = match existing_request_sub {
            Some(pubsub) => pubsub,
            None => Arc::new(
                LocalPubSub::create_or_open_with_creator_and_crypto(
                    &req_name,
                    depth,
                    slot_size,
                    false,
                    req_creator
                        .as_ref()
                        .map(|(enclave, direction)| (enclave.as_str(), *direction)),
                    request_crypto_policy,
                )
                .map_err(|e| {
                    service_ring_error("request pub", service_name, service_type, e.to_string())
                })?,
            ),
        };
        self.validate_ring_security(&req_pub, &req_label, AclDirection::Publish)?;

        let existing_response_pub = self
            .service_response_pubs
            .lock()
            .unwrap()
            .get(&service_id)
            .cloned();
        let res_creator = self.ring_creator_for(AclDirection::Subscribe);
        let res_sub_arc = match existing_response_pub {
            Some(pubsub) => pubsub,
            None => Arc::new(
                LocalPubSub::create_or_open_with_creator_and_crypto(
                    &res_name,
                    depth,
                    slot_size,
                    false,
                    res_creator
                        .as_ref()
                        .map(|(enclave, direction)| (enclave.as_str(), *direction)),
                    reply_crypto_policy,
                )
                .map_err(|e| {
                    service_ring_error("response sub", service_name, service_type, e.to_string())
                })?,
            ),
        };
        self.validate_ring_security(&res_sub_arc, &res_label, AclDirection::Subscribe)?;
        res_sub_arc.register_reader(res_sub_arc.current_seq());

        // Only mutate shared state once both channels exist, so a failed
        // creation cannot leave a half-registered client behind.
        self.service_request_pubs
            .lock()
            .unwrap()
            .insert(service_id, req_pub);
        *self
            .service_client_counts
            .lock()
            .unwrap()
            .entry(service_id)
            .or_default() += 1;
        self.service_response_subs
            .lock()
            .unwrap()
            .insert(service_id, res_sub_arc.clone());
        let req_topic = service_request_topic(service_id);
        self.direct_subscriptions
            .lock()
            .unwrap()
            .insert(res_topic, res_sub_arc);
        self.add_published_topic(req_topic);
        self.add_subscribed_topic(res_topic);
        self.topic_name_cache.write().unwrap().insert(
            req_topic,
            format!("{}{}", super::SERVICE_REQUEST_PREFIX, service_name),
        );
        self.topic_name_cache.write().unwrap().insert(
            res_topic,
            format!("{}{}", super::SERVICE_RESPONSE_PREFIX, service_name),
        );
        self.topic_type_cache
            .write()
            .unwrap()
            .insert(req_topic, service_type.to_string());
        self.topic_type_cache
            .write()
            .unwrap()
            .insert(res_topic, service_type.to_string());
        self.publisher_qos_cache
            .write()
            .unwrap()
            .insert((self.node_id, req_topic), RemoteQos::from_qos_profile(qos));
        self.subscription_qos_cache
            .write()
            .unwrap()
            .insert((self.node_id, res_topic), RemoteQos::from_qos_profile(qos));
        self.graph_cache
            .register_client(service_id, service_name, service_type, self.node_id);
        let req_gid = self.next_endpoint_gid("pub", req_topic);
        self.graph_cache.register_publisher_with_dds(
            req_topic,
            &format!("{:x}", req_topic),
            "",
            self.node_id,
            *qos,
            req_gid,
            dds.clone(),
        );
        let res_gid = self.next_endpoint_gid("sub", res_topic);
        self.graph_cache.register_subscription_with_dds(
            res_topic,
            &format!("{:x}", res_topic),
            "",
            self.node_id,
            *qos,
            res_gid,
            dds,
        );
        self.register_published_topic_with_daemon_gid(
            req_topic,
            &format!("{}{}", super::SERVICE_REQUEST_PREFIX, service_name),
            service_type,
            qos,
            req_gid,
        );
        self.register_subscribed_topic_with_daemon_gid(
            res_topic,
            &format!("{}{}", super::SERVICE_RESPONSE_PREFIX, service_name),
            service_type,
            qos,
            res_gid,
        );
        self.signal_graph_eventfds();
        Ok(())
    }

    /// Send a service request.
    ///
    /// # Arguments
    /// * `service_id` - Unique service identifier
    /// * `data` - Raw request bytes
    ///
    /// # Returns
    /// Sequence number on success, or an error if client not found or ACL denied.
    pub fn send_request(&self, service_id: ServiceId, data: &[u8]) -> Result<u64, String> {
        let client_gid = make_gid("pub", self.node_id, service_request_topic(service_id));
        self.send_request_with_gid(service_id, client_gid, data)
    }

    /// Send a service request with an endpoint-specific client GID. ROS can
    /// create several clients for the same service from one node (notably
    /// concurrent action clients), so a deterministic topic-only GID would
    /// make their response streams indistinguishable.
    pub fn send_request_with_gid(
        &self,
        service_id: ServiceId,
        client_gid: [u8; 16],
        data: &[u8],
    ) -> Result<u64, String> {
        let req_topic = service_request_topic(service_id);
        if !self.acl_allows(AclDirection::Publish, req_topic) {
            return Err("access denied".into());
        }
        let request_sequence = self
            .service_request_sequence
            .fetch_add(1, Ordering::Relaxed) as i64;

        if !self
            .service_request_pubs
            .lock()
            .unwrap()
            .contains_key(&service_id)
        {
            return Err("service client not found".into());
        }
        // A remote direct session path avoids both broker hops for service
        // requests. It falls back to the SHM/broker path when no direct peer
        // is attached or the direct send fails.
        let envelope = encode_service_envelope(1, client_gid, request_sequence, data);
        if matches!(
            self.try_direct_service_publish(req_topic, &envelope, true),
            Some(Ok(_))
        ) {
            return Ok(request_sequence as u64);
        }

        let pubs = self.service_request_pubs.lock().unwrap();
        let pubsub = pubs.get(&service_id).ok_or("service client not found")?;
        let _ring_seq = publish_service_envelope(pubsub, 1, client_gid, request_sequence, data)?;
        if let Some(ref wake) = self.broker_wake {
            wake.signal();
        }
        drop(pubs);

        // Fire-and-forget QUIC service calls for cross-host peers.  The
        // response is always delivered via SHM (from the server's send_response
        // → try_complete_pending_response → QUIC stream → our background task
        // → response SHM publish).  We don't block: rmw_wait picks up the
        // response from SHM through its eventfd + data_available polling.
        //
        // For same-host service calls (daemon_origin == 0), the SHM ring buffer
        // alone handles delivery — no QUIC needed.
        if let Some(ref qt) = self.quic_transport {
            self.sync_daemon_matches();
            // Resolve the remote server directly from the discovery daemon and
            // use the returned peers for this send. The process-local
            // `remote_routes`/`known_addrs` caches are published by the
            // route-sync thread and can be transiently empty; deciding the send
            // from those caches silently dropped a cross-host request (no QUIC
            // call, no error) and left the ROS client waiting forever.
            //
            // The daemon snapshot can also be momentarily inconsistent, so the
            // resolver retries before concluding there is no route. If the
            // topic has neither a local subscriber nor a resolved remote peer,
            // the request is genuinely undeliverable and is logged rather than
            // dropped without a trace.
            let mut peers = self.resolve_service_request_peers(req_topic);
            peers.sort_by_key(|(peer_id, _, _)| *peer_id);
            if peers.is_empty() && !self.has_local_service_subscriber(req_topic) {
                tracing::error!(
                    "no route and no local server for service request topic {req_topic:016x}; request {request_sequence} was not delivered"
                );
            }
            // Load-balance requests across matching remote servers while
            // sending each request to exactly one server (fan-out would execute
            // the request on every server). The cursor is per service topic so
            // concurrent services do not perturb each other's round robin.
            let selected = if peers.is_empty() {
                None
            } else {
                let mut cursors = self.service_peer_cursor.lock().unwrap();
                let cursor = cursors.entry(req_topic).or_insert(0);
                let index = *cursor % peers.len();
                *cursor = cursor.wrapping_add(1);
                Some(peers.swap_remove(index))
            };
            if let Some((peer_id, _daemon_id, addresses)) = selected {
                let addr = addresses.first().copied();
                let res_sub = self
                    .service_response_subs
                    .lock()
                    .unwrap()
                    .get(&service_id)
                    .cloned();
                let q = qt.clone();
                let q_call = q.clone();
                // The local SHM write above avoided the envelope allocation;
                // the cross-host stream still needs the framed payload.
                let data = encode_service_envelope(1, client_gid, request_sequence, data);
                let sub = res_sub.clone();
                q.spawn(async move {
                    // `service_call` retries transient failures internally with
                    // a freshly sealed request, so a single dropped frame, a
                    // stream reset, or a failed QKD key request cannot lose the
                    // response and leave the ROS client waiting forever.
                    match q_call.service_call(peer_id, req_topic, &data, addr).await {
                        Ok(response) => {
                            if let Some(pubsub) = &sub {
                                let _ = pubsub.publish(&response);
                            }
                        }
                        Err(e) => {
                            tracing::warn!(
                                "QUIC send_request service_call to peer {peer_id} failed after retries: {e}"
                            );
                        }
                    }
                });
            }
        }

        Ok(request_sequence as u64)
    }

    pub(crate) fn ensure_request_sub(&self, service_id: ServiceId) {
        let mut subs = self.service_request_subs.lock().unwrap();
        if subs.get(&service_id).is_none() {
            if let Some(pubsub) = self
                .service_request_pubs
                .lock()
                .unwrap()
                .get(&service_id)
                .cloned()
            {
                subs.insert(service_id, pubsub);
            }
        }
    }

    pub(crate) fn ensure_response_sub(&self, service_id: ServiceId) {
        let mut subs = self.service_response_subs.lock().unwrap();
        if subs.get(&service_id).is_none() {
            if let Some(pubsub) = self
                .service_response_pubs
                .lock()
                .unwrap()
                .get(&service_id)
                .cloned()
            {
                subs.insert(service_id, pubsub);
            }
        }
    }

    /// Current request-ring cursor. Intended for callers that track a live
    /// cursor, not for service creation.
    pub fn service_initial_seq(&self, service_id: ServiceId) -> u64 {
        self.ensure_request_sub(service_id);
        self.service_request_subs
            .lock()
            .unwrap()
            .get(&service_id)
            .map(|s| s.current_seq())
            .unwrap_or(0)
    }

    /// Start cursor captured when the service request ring was created.
    /// This is the value a newly created server must use so requests that
    /// arrive during registration are not skipped.
    pub fn service_initial_seq_at_create(&self, service_id: ServiceId) -> u64 {
        self.service_initial_seqs
            .lock()
            .unwrap()
            .get(&service_id)
            .copied()
            .unwrap_or_else(|| self.service_initial_seq(service_id))
    }

    pub fn client_initial_seq(&self, service_id: ServiceId) -> u64 {
        self.ensure_response_sub(service_id);
        self.service_response_subs
            .lock()
            .unwrap()
            .get(&service_id)
            .map(|s| s.current_seq())
            .unwrap_or(0)
    }

    pub fn service_request_data_available(&self, service_id: ServiceId, seq: u64) -> bool {
        self.ensure_request_sub(service_id);
        self.service_request_subs
            .lock()
            .unwrap()
            .get(&service_id)
            .map(|s| s.data_available_from(seq))
            .unwrap_or(false)
    }

    pub fn service_response_data_available(&self, service_id: ServiceId, seq: u64) -> bool {
        self.ensure_response_sub(service_id);
        self.service_response_subs
            .lock()
            .unwrap()
            .get(&service_id)
            .map(|s| s.data_available_from(seq))
            .unwrap_or(false)
    }

    /// Peek the size of a service request message without consuming it.
    pub fn request_message_size(&self, service_id: ServiceId, seq: u64) -> Result<usize, String> {
        if !self.acl_allows(AclDirection::Subscribe, service_request_topic(service_id)) {
            return Err("access denied".into());
        }
        self.ensure_request_sub(service_id);
        let pubsub = {
            let subs = self.service_request_subs.lock().unwrap();
            subs.get(&service_id)
                .ok_or("service request sub not available")?
                .clone()
        };
        let msg_size = pubsub.message_size(seq).map_err(|e| e.to_string())?;
        let scratch = service_scratch();
        scratch.resize(msg_size, 0);
        let buf = scratch.as_mut_slice();
        let n = pubsub.receive_peek(seq, buf).map_err(|e| e.to_string())?;
        Ok(decode_service_envelope(&buf[..n])
            .map(|(_, payload)| payload.len())
            .unwrap_or(n))
    }

    /// Peek the size of a service response message without consuming it.
    pub fn response_message_size(&self, service_id: ServiceId, seq: u64) -> Result<usize, String> {
        if !self.acl_allows(AclDirection::Subscribe, service_response_topic(service_id)) {
            return Err("access denied".into());
        }
        self.ensure_response_sub(service_id);
        let pubsub = {
            let subs = self.service_response_subs.lock().unwrap();
            subs.get(&service_id)
                .ok_or("service response sub not available")?
                .clone()
        };
        let msg_size = pubsub.message_size(seq).map_err(|e| e.to_string())?;
        let scratch = service_scratch();
        scratch.resize(msg_size, 0);
        let buf = scratch.as_mut_slice();
        let n = pubsub.receive_peek(seq, buf).map_err(|e| e.to_string())?;
        Ok(decode_service_envelope(&buf[..n])
            .map(|(_, payload)| payload.len())
            .unwrap_or(n))
    }

    /// Take a service request from the server-side request subscription.
    ///
    /// # Arguments
    /// * `service_id` - Unique service identifier
    /// * `seq` - Message sequence number
    /// * `out` - Output buffer
    ///
    /// # Returns
    /// Number of bytes read on success, or an error if subscription unavailable.
    pub fn take_request(
        &self,
        service_id: ServiceId,
        seq: u64,
        out: &mut [u8],
    ) -> Result<usize, String> {
        match self.take_request_for_server(service_id, seq, out)? {
            ServiceRequestTake::Taken { size, .. } => Ok(size),
            ServiceRequestTake::BufferTooSmall { .. } => Err("buffer too small".into()),
            ServiceRequestTake::NoData { .. } => Err("no data at this sequence number".into()),
        }
    }

    /// Take the server-side service request at or after `seq`.
    ///
    /// A bounded request ring can overwrite unread requests when a burst
    /// outruns the server. The returned `next_seq` always names a sequence
    /// that is still in the ring so the caller's cursor can never wedge on an
    /// evicted slot: when `seq` has been overwritten the take skips forward to
    /// the oldest surviving request.
    pub fn take_request_for_server(
        &self,
        service_id: ServiceId,
        seq: u64,
        out: &mut [u8],
    ) -> Result<ServiceRequestTake, String> {
        self.take_request_for_server_token(service_id, seq, out, 0)
    }

    /// Take a request for a specific service-server endpoint.
    ///
    /// Several servers for one service name can share a request ring in one
    /// process. The server token claims each request atomically so exactly one
    /// server executes it; a server skips requests already claimed by another.
    pub fn take_request_for_server_token(
        &self,
        service_id: ServiceId,
        seq: u64,
        out: &mut [u8],
        server_token: u64,
    ) -> Result<ServiceRequestTake, String> {
        if !self.acl_allows(AclDirection::Subscribe, service_request_topic(service_id)) {
            return Err("access denied".into());
        }
        if server_token != 0 {
            let registered = self
                .service_server_tokens
                .lock()
                .unwrap()
                .get(&service_id)
                .is_some_and(|tokens| tokens.iter().any(|(token, _)| *token == server_token));
            if !registered {
                return Err("service server not found".into());
            }
        }
        self.ensure_request_sub(service_id);
        let pubsub = {
            let subs = self.service_request_subs.lock().unwrap();
            subs.get(&service_id)
                .ok_or("service request sub not available")?
                .clone()
        };

        let write_idx = pubsub.current_seq();
        if write_idx == 0 || seq >= write_idx {
            return Ok(ServiceRequestTake::NoData { next_seq: seq });
        }
        let oldest = pubsub.oldest_available_seq();
        let mut actual_seq = if seq >= oldest { seq } else { oldest };

        for _ in 0..4096 {
            if actual_seq >= write_idx {
                return Ok(ServiceRequestTake::NoData {
                    next_seq: actual_seq,
                });
            }
            let mut header = [0u8; SERVICE_ENVELOPE_HEADER_LEN];
            let (start, total) = match pubsub.peek_prefix(actual_seq, &mut header) {
                Ok(value) => value,
                Err("slot not yet written") => {
                    return Ok(ServiceRequestTake::NoData {
                        next_seq: actual_seq,
                    });
                }
                Err("slot overwritten") => {
                    actual_seq = pubsub.oldest_available_seq();
                    continue;
                }
                Err(error) => return Err(error.to_string()),
            };
            actual_seq = start;
            if server_token != 0 {
                let mut claims_map = self.service_request_claims.lock().unwrap();
                let claims = claims_map.entry(service_id).or_default();
                claims.retain(|&sequence, _| sequence >= oldest);
                if let Some(&owner) = claims.get(&start) {
                    if owner != server_token {
                        actual_seq = pubsub.next_seq_for_read(start, total);
                        continue;
                    }
                } else {
                    claims.insert(start, server_token);
                }
            }
            let legacy = total < SERVICE_ENVELOPE_HEADER_LEN
                || &header[..SERVICE_ENVELOPE_MAGIC.len()] != SERVICE_ENVELOPE_MAGIC;
            let header_len = if legacy {
                0
            } else {
                SERVICE_ENVELOPE_HEADER_LEN
            };
            let payload_len = total - header_len;
            if payload_len > out.len() {
                return Ok(ServiceRequestTake::BufferTooSmall {
                    required: payload_len,
                });
            }
            let mut actual_header = [0u8; SERVICE_ENVELOPE_HEADER_LEN];
            let (start, total, payload_len) = match pubsub.read_payload_resolved(
                actual_seq,
                header_len,
                &mut actual_header[..header_len],
                out,
            ) {
                Ok(value) => value,
                Err("payload buffer too small") => {
                    let required = pubsub
                        .message_size(actual_seq)
                        .map(|size| size.saturating_sub(header_len))
                        .unwrap_or(payload_len);
                    return Ok(ServiceRequestTake::BufferTooSmall { required });
                }
                Err("slot not yet written") => {
                    return Ok(ServiceRequestTake::NoData {
                        next_seq: actual_seq,
                    });
                }
                Err("slot overwritten") => {
                    if server_token != 0 {
                        if let Some(claims) = self
                            .service_request_claims
                            .lock()
                            .unwrap()
                            .get_mut(&service_id)
                        {
                            claims.remove(&actual_seq);
                        }
                    }
                    actual_seq = pubsub.oldest_available_seq();
                    continue;
                }
                Err(error) => return Err(error.to_string()),
            };
            if header_len == SERVICE_ENVELOPE_HEADER_LEN {
                let header =
                    decode_service_header(&actual_header).ok_or("invalid service envelope")?;
                if header.kind != 1 {
                    return Err("unexpected service envelope kind for request".into());
                }
                return Ok(ServiceRequestTake::Taken {
                    size: payload_len,
                    next_seq: pubsub.next_seq_for_read(start, total),
                    client_gid: header.client_gid,
                    request_sequence: header.request_sequence,
                });
            }
            return Ok(ServiceRequestTake::Taken {
                size: payload_len,
                next_seq: pubsub.next_seq_for_read(start, total),
                client_gid: [0u8; 16],
                request_sequence: start as i64,
            });
        }
        Ok(ServiceRequestTake::NoData {
            next_seq: actual_seq,
        })
    }

    /// Take a service request and return the ROS request correlation metadata.
    pub fn take_request_with_info(
        &self,
        service_id: ServiceId,
        seq: u64,
        out: &mut [u8],
    ) -> Result<(usize, [u8; 16], i64), String> {
        self.take_request_with_info_token(service_id, seq, out, 0)
    }

    pub fn take_request_with_info_token(
        &self,
        service_id: ServiceId,
        seq: u64,
        out: &mut [u8],
        server_token: u64,
    ) -> Result<(usize, [u8; 16], i64), String> {
        match self.take_request_for_server_token(service_id, seq, out, server_token)? {
            ServiceRequestTake::Taken {
                size,
                client_gid,
                request_sequence,
                ..
            } => Ok((size, client_gid, request_sequence)),
            ServiceRequestTake::BufferTooSmall { .. } => Err("buffer too small".into()),
            ServiceRequestTake::NoData { .. } => Err("no data at this sequence number".into()),
        }
    }

    /// Send a service response.
    ///
    /// # Arguments
    /// * `service_id` - Unique service identifier
    /// * `data` - Raw response bytes
    ///
    /// # Returns
    /// Sequence number on success, or an error if server not found or ACL denied.
    pub fn send_response(&self, service_id: ServiceId, data: &[u8]) -> Result<u64, String> {
        self.send_response_with_info(service_id, [0u8; 16], 0, data)
    }

    /// Send a service response tagged for the client/request that issued it.
    pub fn send_response_with_info(
        &self,
        service_id: ServiceId,
        client_gid: [u8; 16],
        request_sequence: i64,
        data: &[u8],
    ) -> Result<u64, String> {
        self.send_response_with_info_token(service_id, client_gid, request_sequence, data, 0)
    }

    /// Send a service response from a specific server endpoint.
    pub fn send_response_with_info_token(
        &self,
        service_id: ServiceId,
        client_gid: [u8; 16],
        request_sequence: i64,
        data: &[u8],
        server_token: u64,
    ) -> Result<u64, String> {
        let res_topic = service_response_topic(service_id);
        if !self.acl_allows(AclDirection::Publish, res_topic) {
            return Err("access denied".into());
        }
        if server_token != 0 {
            let registered = self
                .service_server_tokens
                .lock()
                .unwrap()
                .get(&service_id)
                .is_some_and(|tokens| tokens.iter().any(|(token, _)| *token == server_token));
            if !registered {
                return Err("service server not found".into());
            }
        }
        if client_gid.iter().any(|byte| *byte != 0) {
            let envelope = encode_service_envelope(2, client_gid, request_sequence, data);
            if let Some(Ok(seq)) = self.try_direct_service_publish(res_topic, &envelope, false) {
                return Ok(seq);
            }
        }
        let pubs = self.service_response_pubs.lock().unwrap();
        let pubsub = pubs.get(&service_id).ok_or("service server not found")?;
        let seq = if client_gid.iter().any(|byte| *byte != 0) {
            publish_service_envelope(pubsub, 2, client_gid, request_sequence, data)?
        } else {
            pubsub.publish_shared(data).map_err(|e| e.to_string())?
        };
        if let Some(ref wake) = self.broker_wake {
            wake.signal();
        }
        drop(pubs);
        if let Some(ref qt) = self.quic_transport {
            // Cross-host completion still needs the complete envelope on the
            // stream; only the local SHM path avoids the intermediate buffer.
            let response_data = if client_gid.iter().any(|byte| *byte != 0) {
                encode_service_envelope(2, client_gid, request_sequence, data)
            } else {
                data.to_vec()
            };
            let _ = qt.try_complete_pending_response(
                res_topic,
                client_gid,
                request_sequence,
                response_data,
            );
        }
        Ok(seq)
    }

    /// Destroy a service server endpoint, cleaning up SHM and graph entries.
    ///
    /// # Arguments
    /// * `service_id` - Unique service identifier
    ///
    /// # Returns
    /// `Ok(())` on success.
    pub fn destroy_service(&self, service_id: ServiceId) -> Result<(), String> {
        self.destroy_service_with_token(service_id, 0)
    }

    /// Destroy one service-server endpoint identified by its registration token.
    pub fn destroy_service_with_token(
        &self,
        service_id: ServiceId,
        server_token: u64,
    ) -> Result<(), String> {
        let req_topic = service_request_topic(service_id);
        let res_topic = service_response_topic(service_id);
        let mut counts = self.service_server_counts.lock().unwrap();
        let count = counts
            .get_mut(&service_id)
            .ok_or("service server not found")?;
        // Remove this server's token. A zero token is the legacy single-server
        // path and removes the oldest registered token.
        {
            let mut tokens = self.service_server_tokens.lock().unwrap();
            let list = tokens
                .get_mut(&service_id)
                .ok_or("service server not found")?;
            let position = if server_token == 0 {
                (!list.is_empty()).then_some(0)
            } else {
                list.iter().position(|(token, _)| *token == server_token)
            };
            let Some(position) = position else {
                return Err("service server not found".into());
            };
            let (removed_token, _) = list.remove(position);
            if let Some(claims) = self
                .service_request_claims
                .lock()
                .unwrap()
                .get_mut(&service_id)
            {
                claims.retain(|_, owner| *owner != removed_token);
            }
            if list.is_empty() {
                tokens.remove(&service_id);
            }
        }
        *count = count.saturating_sub(1);
        if *count > 0 {
            return Ok(());
        }
        counts.remove(&service_id);
        self.service_initial_seqs
            .lock()
            .unwrap()
            .remove(&service_id);
        self.service_server_tokens
            .lock()
            .unwrap()
            .remove(&service_id);
        self.service_request_claims
            .lock()
            .unwrap()
            .remove(&service_id);
        drop(counts);
        // A client still needs the request/response channel Arcs; only tear
        // down the mirrored entries (`service_response_subs` may have been
        // populated by `ensure_response_sub`) when no client remains.
        let client_alive = self
            .service_client_counts
            .lock()
            .unwrap()
            .contains_key(&service_id);
        self.service_request_subs
            .lock()
            .unwrap()
            .remove(&service_id);
        self.service_response_pubs
            .lock()
            .unwrap()
            .remove(&service_id);
        self.direct_subscriptions.lock().unwrap().remove(&req_topic);
        if !client_alive {
            self.service_response_subs
                .lock()
                .unwrap()
                .remove(&service_id);
            self.direct_subscriptions.lock().unwrap().remove(&res_topic);
        }
        self.graph_cache
            .local_services
            .write()
            .unwrap()
            .remove(&service_id);
        self.graph_cache
            .local_publishers
            .write()
            .unwrap()
            .remove(&res_topic);
        self.graph_cache
            .local_subscriptions
            .write()
            .unwrap()
            .remove(&req_topic);
        self.published_topics
            .write()
            .unwrap()
            .retain(|hash| *hash != res_topic);
        self.subscribed_topics
            .write()
            .unwrap()
            .retain(|hash| *hash != req_topic);
        self.unregister_published_topic_from_daemon(res_topic);
        self.unregister_subscribed_topic_from_daemon(req_topic);
        if !self
            .graph_cache
            .local_clients
            .read()
            .unwrap()
            .contains_key(&service_id)
        {
            self.topic_name_cache.write().unwrap().remove(&req_topic);
            self.topic_name_cache.write().unwrap().remove(&res_topic);
            self.topic_type_cache.write().unwrap().remove(&req_topic);
            self.topic_type_cache.write().unwrap().remove(&res_topic);
            self.publisher_qos_cache
                .write()
                .unwrap()
                .remove(&(self.node_id, req_topic));
            self.publisher_qos_cache
                .write()
                .unwrap()
                .remove(&(self.node_id, res_topic));
            self.subscription_qos_cache
                .write()
                .unwrap()
                .remove(&(self.node_id, req_topic));
            self.subscription_qos_cache
                .write()
                .unwrap()
                .remove(&(self.node_id, res_topic));
        }
        // Clean up QUIC service handler so the handler task can exit and
        // orphaned pending responses don't accumulate.
        if let Some(ref qt) = self.quic_transport {
            qt.service_request_channels
                .lock()
                .unwrap()
                .remove(&req_topic);
            qt.pending_service_responses
                .lock()
                .unwrap()
                .remove(&res_topic);
        }
        self.signal_graph_eventfds();
        Ok(())
    }

    /// Destroy a service client endpoint, cleaning up SHM and graph entries.
    ///
    /// # Arguments
    /// * `service_id` - Unique service identifier
    ///
    /// # Returns
    /// `Ok(())` on success.
    pub fn destroy_client(&self, service_id: ServiceId) -> Result<(), String> {
        let req_topic = service_request_topic(service_id);
        let res_topic = service_response_topic(service_id);
        let mut counts = self.service_client_counts.lock().unwrap();
        let count = counts
            .get_mut(&service_id)
            .ok_or("service client not found")?;
        *count -= 1;
        if *count > 0 {
            return Ok(());
        }
        counts.remove(&service_id);
        drop(counts);
        // A server still needs the request/response channel Arcs; only tear
        // down the mirrored `service_request_subs` entry (which may have been
        // populated by `ensure_request_sub`) when no server remains.
        let server_alive = self
            .service_server_counts
            .lock()
            .unwrap()
            .contains_key(&service_id);
        self.service_response_subs
            .lock()
            .unwrap()
            .remove(&service_id);
        self.service_request_pubs
            .lock()
            .unwrap()
            .remove(&service_id);
        self.direct_subscriptions.lock().unwrap().remove(&res_topic);
        if !server_alive {
            self.service_request_subs
                .lock()
                .unwrap()
                .remove(&service_id);
            self.direct_subscriptions.lock().unwrap().remove(&req_topic);
        }
        self.graph_cache
            .local_clients
            .write()
            .unwrap()
            .remove(&service_id);
        self.graph_cache
            .local_publishers
            .write()
            .unwrap()
            .remove(&req_topic);
        self.graph_cache
            .local_subscriptions
            .write()
            .unwrap()
            .remove(&res_topic);
        self.published_topics
            .write()
            .unwrap()
            .retain(|hash| *hash != req_topic);
        self.subscribed_topics
            .write()
            .unwrap()
            .retain(|hash| *hash != res_topic);
        self.unregister_published_topic_from_daemon(req_topic);
        self.unregister_subscribed_topic_from_daemon(res_topic);
        if !self
            .graph_cache
            .local_services
            .read()
            .unwrap()
            .contains_key(&service_id)
        {
            self.topic_name_cache.write().unwrap().remove(&req_topic);
            self.topic_name_cache.write().unwrap().remove(&res_topic);
            self.topic_type_cache.write().unwrap().remove(&req_topic);
            self.topic_type_cache.write().unwrap().remove(&res_topic);
            self.publisher_qos_cache
                .write()
                .unwrap()
                .remove(&(self.node_id, req_topic));
            self.publisher_qos_cache
                .write()
                .unwrap()
                .remove(&(self.node_id, res_topic));
            self.subscription_qos_cache
                .write()
                .unwrap()
                .remove(&(self.node_id, req_topic));
            self.subscription_qos_cache
                .write()
                .unwrap()
                .remove(&(self.node_id, res_topic));
        }
        self.signal_graph_eventfds();
        Ok(())
    }

    /// Take a service response from the client-side response subscription.
    ///
    /// # Arguments
    /// * `service_id` - Unique service identifier
    /// * `seq` - Message sequence number
    /// * `out` - Output buffer
    ///
    /// # Returns
    /// Number of bytes read on success, or an error if subscription unavailable.
    pub fn take_response(
        &self,
        service_id: ServiceId,
        seq: u64,
        out: &mut [u8],
    ) -> Result<usize, String> {
        if !self.acl_allows(AclDirection::Subscribe, service_response_topic(service_id)) {
            return Err("access denied".into());
        }
        self.ensure_response_sub(service_id);
        let pubsub = {
            let subs = self.service_response_subs.lock().unwrap();
            subs.get(&service_id)
                .ok_or("service response sub not available")?
                .clone()
        };
        let msg_size = pubsub.message_size(seq).map_err(|e| e.to_string())?;
        let scratch = service_scratch();
        scratch.resize(msg_size, 0);
        let buf = scratch.as_mut_slice();
        let n = pubsub.receive(seq, buf).map_err(|e| e.to_string())?;
        if let Some((header, payload)) = decode_service_envelope(&buf[..n]) {
            if header.kind != 2 {
                return Err("unexpected service envelope kind for response".into());
            }
            if payload.len() > out.len() {
                return Err("buffer too small".into());
            }
            out[..payload.len()].copy_from_slice(payload);
            return Ok(payload.len());
        }
        if n > out.len() {
            return Err("buffer too small".into());
        }
        out[..n].copy_from_slice(&buf[..n]);
        Ok(n)
    }

    /// Scan shared service responses and return only responses addressed to one client.
    pub fn take_response_for_client(
        &self,
        service_id: ServiceId,
        seq: u64,
        client_gid: [u8; 16],
        out: &mut [u8],
    ) -> Result<ServiceResponseTake, String> {
        if !self.acl_allows(AclDirection::Subscribe, service_response_topic(service_id)) {
            return Err("access denied".into());
        }
        self.ensure_response_sub(service_id);
        let pubsub = {
            let subs = self.service_response_subs.lock().unwrap();
            subs.get(&service_id)
                .ok_or("service response sub not available")?
                .clone()
        };

        let mut scan_seq = seq.max(pubsub.oldest_available_seq());
        let current = pubsub.current_seq();
        let legacy_client = client_gid.iter().all(|byte| *byte == 0);

        let scratch = service_scratch();
        while scan_seq < current {
            let msg_size = match pubsub.message_size(scan_seq) {
                Ok(size) if size > 0 => size,
                Err("slot not yet written") => {
                    return Ok(ServiceResponseTake::NoMatch { next_seq: scan_seq });
                }
                _ => {
                    scan_seq += 1;
                    continue;
                }
            };
            scratch.resize(msg_size, 0);
            let buf = scratch.as_mut_slice();
            // Service responses are multiplexed by client GID in one shared
            // ring. Do not advance the ring's global read watermark while
            // scanning: another ROS client may need to inspect this same
            // response before its own cursor reaches it.
            let (start, n) = match pubsub.receive_peek_resolved(scan_seq, buf) {
                Ok((start, n)) => (start, n),
                Err("slot not yet written") => {
                    return Ok(ServiceResponseTake::NoMatch { next_seq: scan_seq });
                }
                Err(_) => {
                    scan_seq += 1;
                    continue;
                }
            };

            if let Some((header, payload)) = decode_service_envelope(&buf[..n]) {
                if header.kind == 2 && header.client_gid == client_gid {
                    if payload.len() > out.len() {
                        return Ok(ServiceResponseTake::BufferTooSmall {
                            required: payload.len(),
                        });
                    }
                    out[..payload.len()].copy_from_slice(payload);
                    return Ok(ServiceResponseTake::Taken {
                        size: payload.len(),
                        next_seq: pubsub.next_seq_for_read(start, n),
                        request_sequence: header.request_sequence,
                    });
                }
            } else if legacy_client {
                if n > out.len() {
                    return Ok(ServiceResponseTake::BufferTooSmall { required: n });
                }
                out[..n].copy_from_slice(&buf[..n]);
                return Ok(ServiceResponseTake::Taken {
                    size: n,
                    next_seq: pubsub.next_seq_for_read(start, n),
                    request_sequence: start as i64,
                });
            }

            scan_seq = pubsub.next_seq_for_read(start, n);
        }

        Ok(ServiceResponseTake::NoMatch { next_seq: current })
    }

    pub fn service_request_eventfd(&self, service_id: ServiceId) -> Option<std::os::fd::RawFd> {
        self.service_request_subs
            .lock()
            .unwrap()
            .get(&service_id)
            .map(|s| s.event_fd())
    }

    pub fn service_response_eventfd(&self, service_id: ServiceId) -> Option<std::os::fd::RawFd> {
        self.service_response_subs
            .lock()
            .unwrap()
            .get(&service_id)
            .map(|s| s.event_fd())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameter_service_depth_is_capped() {
        let qos = QosProfile {
            history: HistoryKind::KeepLast { depth: 1000 },
            ..QosProfile::default_command()
        };
        assert_eq!(
            service_ring_depth(&qos, "rcl_interfaces/srv/GetParameters"),
            service_max_ring_depth(2)
        );
        assert_eq!(
            service_ring_depth(&qos, "example_interfaces/srv/AddTwoInts"),
            service_max_ring_depth(4)
        );
    }
}
