//! Ring bridge: relays topic samples between SHM rings and peer hosts.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::broker::outbound::RelayPolicy;
use crate::local::LocalPubSub;
use crate::types::SourceQos;

/// Maximum samples a single [`TopicBridge::drain`] call will forward, bounding
/// how long a re-entrant sink can stall the outbound task.
const MAX_DRAIN_BATCH: usize = 64;

/// How a topic's samples are relayed to remote hosts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TopicKind {
    PubSub,
    ServiceRequest,
    ServiceResponse,
}

impl TopicKind {
    /// Which of the candidate hosts should receive a sample.
    pub fn select_hosts(self, candidates: &[u64]) -> Vec<u64> {
        self.select_hosts_for_seq(candidates, 0)
    }

    /// Pick the target hosts for one sample. Service requests rotate through
    /// matching remote hosts (load balancing) while still executing on exactly
    /// one server; pub/sub and responses fan out.
    pub fn select_hosts_for_seq(self, candidates: &[u64], seq: u64) -> Vec<u64> {
        match self {
            TopicKind::ServiceRequest => {
                if candidates.is_empty() {
                    Vec::new()
                } else {
                    let index = (seq as usize) % candidates.len();
                    vec![candidates[index]]
                }
            }
            TopicKind::PubSub | TopicKind::ServiceResponse => candidates.to_vec(),
        }
    }
}

/// Tracks ring sequences the bridge itself injected (inbound remote samples),
/// so the outbound reader never forwards them back toward the originating
/// remote host.
///
/// Contract: `mark` and `should_forward` are called under the same
/// synchronization as the ring read/write (the owning topic bridge's state
/// lock), and a `mark` is visible to `should_forward` before the reader can
/// reach that sequence. Direct in-place writes reserve spans concurrently and
/// may commit out of order, so marks are kept as a set rather than assuming
/// monotonic commit order. `should_forward` is destructive: it consumes skip
/// state as reads advance.
#[derive(Default)]
pub struct InjectedSkip {
    seqs: BTreeSet<u64>,
}

impl InjectedSkip {
    pub fn new() -> Self {
        Self {
            seqs: BTreeSet::new(),
        }
    }

    /// Record a sequence the bridge just wrote into the ring.
    pub fn mark(&mut self, seq: u64) {
        self.seqs.insert(seq);
    }

    /// Consume the skip state up to `seq` and report whether an outbound read
    /// at `seq` should be forwarded. Drops consumed entries at or below `seq`.
    pub fn should_forward(&mut self, seq: u64) -> bool {
        let injected = self.seqs.remove(&seq);
        self.seqs.retain(|&marked| marked > seq);
        !injected
    }
}

struct TopicState {
    cursor: u64,
    skip: InjectedSkip,
    /// In-place inbound writes that have reserved ring space but not yet
    /// committed. Draining pauses while any write is pending so the outbound
    /// reader cannot resolve a reserved-but-invisible span and rewind its
    /// cursor.
    pending: usize,
}

/// A reserved inbound ring write filled directly from a transport reader.
///
/// Dropping without [`commit`](Self::commit) leaves the reserved slots
/// unpublished; the ring write index has already advanced, which the normal
/// overwrite path handles.
pub struct InjectWrite {
    write: Option<crate::local::RingWrite>,
    state: Arc<Mutex<TopicState>>,
}

impl InjectWrite {
    /// Total payload bytes to fill.
    pub fn total_len(&self) -> usize {
        self.write.as_ref().map_or(0, |write| write.total_len())
    }

    /// Number of ring fragments to fill in order.
    pub fn fragment_count(&self) -> usize {
        self.write
            .as_ref()
            .map_or(0, |write| write.fragment_count())
    }

    /// Mutable payload area of fragment `index`.
    pub fn fragment_mut(&mut self, index: usize) -> Option<&mut [u8]> {
        self.write.as_mut()?.fragment_mut(index)
    }

    /// Publish the fully filled message, mark it as injected, and release the
    /// drain pause. Returns 0 when the reserved span was overwritten.
    pub fn commit(self) -> u64 {
        self.commit_if_current().unwrap_or(0)
    }

    /// Publish only if the reserved span is still current. Returns `None` for
    /// a stale span; the newer writer's data is never overwritten.
    pub fn commit_if_current(mut self) -> Option<u64> {
        let write = self.write.take()?;
        let seq = write.commit_shared_if_current();
        let mut state = self.state.lock().unwrap();
        if let Some(seq) = seq {
            state.skip.mark(seq);
        }
        state.pending = state.pending.saturating_sub(1);
        seq
    }
}

impl Drop for InjectWrite {
    fn drop(&mut self) {
        if self.write.is_none() {
            return;
        }
        let mut state = self.state.lock().unwrap();
        state.pending = state.pending.saturating_sub(1);
    }
}

/// One topic's SHM ring plus the outbound cursor and loop-prevention state.
pub struct TopicBridge {
    pubsub: Arc<LocalPubSub>,
    pub kind: TopicKind,
    hosts: Vec<u64>,
    policy: RelayPolicy,
    state: Arc<Mutex<TopicState>>,
    /// Round-robin index for service-request host selection.
    service_rr: AtomicUsize,
}

impl TopicBridge {
    pub fn new(pubsub: Arc<LocalPubSub>, initial_cursor: u64) -> Self {
        Self {
            pubsub,
            kind: TopicKind::PubSub,
            hosts: Vec::new(),
            policy: RelayPolicy {
                reliable: true,
                depth: 32,
                pubsub: true,
                stream: false,
            },
            state: Arc::new(Mutex::new(TopicState {
                cursor: initial_cursor,
                skip: InjectedSkip::new(),
                pending: 0,
            })),
            service_rr: AtomicUsize::new(0),
        }
    }

    /// Pick one target host for the next service request sample.
    pub fn next_service_targets(&self) -> Vec<u64> {
        if self.hosts.is_empty() {
            return Vec::new();
        }
        let index = self.service_rr.fetch_add(1, Ordering::Relaxed) % self.hosts.len();
        vec![self.hosts[index]]
    }

    /// Remote daemon ids the outbound sink should forward this topic to.
    pub fn hosts(&self) -> &[u64] {
        &self.hosts
    }

    /// How samples on this topic are relayed to remote hosts.
    pub fn kind(&self) -> TopicKind {
        self.kind
    }

    /// Rewind to the oldest retained sample so a newly joined host receives
    /// latched history (for example `/tf_static`) that was forwarded before it
    /// appeared. Duplicates to existing hosts are harmless for latched topics.
    pub fn rewind_to_oldest(&self) {
        let cursor = self
            .pubsub
            .oldest_available_seq()
            .max(self.pubsub.generation_start());
        self.state.lock().unwrap().cursor = cursor;
    }

    /// Read newly published local samples and hand each payload to `forward`,
    /// returning the number of samples forwarded (at most MAX_DRAIN_BATCH).
    /// Samples the bridge injected are skipped. The state lock is released
    /// before `forward` runs, so the sink may re-enter the bridge and cannot
    /// starve `inject`. Called from one task.
    pub fn drain(&self, forward: &mut dyn FnMut(Vec<u8>)) -> usize {
        self.drain_admitted(&mut |data| {
            forward(data);
            true
        })
    }

    /// Variant of [`drain`](Self::drain) with admission control. Returning
    /// `false` from `forward` leaves the sample at the current cursor so a
    /// reliable non-stream topic can apply pressure to its publisher instead
    /// of dropping the oldest queued sample.
    pub fn drain_admitted(&self, forward: &mut dyn FnMut(Vec<u8>) -> bool) -> usize {
        self.drain_admitted_with_qos(&mut |data, _source_qos| forward(data))
    }

    /// Drain samples together with their offered-QoS tags.
    pub fn drain_admitted_with_qos(
        &self,
        forward: &mut dyn FnMut(Vec<u8>, Option<SourceQos>) -> bool,
    ) -> usize {
        self.drain_admitted_with_meta(&mut |data, source_qos, _source_gid| {
            forward(data, source_qos)
        })
    }

    /// Drain samples together with their offered-QoS tags and originating
    /// publisher GID. The broker uses this to carry source metadata across
    /// hosts.
    pub fn drain_admitted_with_meta(
        &self,
        forward: &mut dyn FnMut(Vec<u8>, Option<SourceQos>, Option<[u8; 16]>) -> bool,
    ) -> usize {
        let mut forwarded = 0usize;
        for _ in 0..MAX_DRAIN_BATCH {
            let (payload, resolved_start, total, next_cursor) = {
                let mut state = self.state.lock().unwrap();
                if state.pending > 0 {
                    return forwarded;
                }
                if !self.pubsub.data_available_from(state.cursor) {
                    return forwarded;
                }
                let start = match self.pubsub.message_start(state.cursor) {
                    Ok(start) => start,
                    Err(_) => {
                        state.cursor = self.pubsub.newest_message_start();
                        return forwarded;
                    }
                };
                let total = match self.pubsub.message_size(start) {
                    Ok(total) => total,
                    Err(_) => {
                        state.cursor = self.pubsub.newest_message_start();
                        return forwarded;
                    }
                };
                let mut buf = vec![0u8; total];
                // Peek without advancing the shared read watermark or the
                // broker's reader cursor. Admission can reject the sample; if
                // we advanced the watermark first, a reliable publisher would
                // think the broker had consumed it and overwrite unread data.
                let (resolved, len) = match self.pubsub.receive_peek_resolved(start, &mut buf) {
                    Ok(result) => result,
                    Err(_) => {
                        state.cursor = self.pubsub.newest_message_start();
                        return forwarded;
                    }
                };
                let next = self.pubsub.next_seq_for_read(resolved, len);
                let should_forward = state.skip.should_forward(resolved);
                let carries_tags = self.pubsub.has_sample_data_tags(resolved).unwrap_or(true);
                if should_forward && (self.hosts.is_empty() || !carries_tags) {
                    let source_qos = self.pubsub.source_qos_at(resolved);
                    let source_gid = self.pubsub.source_gid_at(resolved);
                    buf.truncate(len);
                    (Some((buf, source_qos, source_gid)), resolved, len, next)
                } else {
                    if should_forward {
                        tracing::warn!(
                            hosts = ?self.hosts,
                            "broker refusing to forward per-sample DDS-tagged sample over transport without tag metadata"
                        );
                    }
                    // Injected or unforwardable tagged samples are consumed
                    // immediately and never sent out; advance both the cursor
                    // and ring watermark.
                    state.cursor = next;
                    (None, resolved, len, next)
                }
            };
            if let Some((data, source_qos, source_gid)) = payload {
                if !forward(data, source_qos, source_gid) {
                    // Leave state.cursor and the ring watermark untouched so
                    // the sample is retried and the publisher sees backpressure.
                    return forwarded;
                }
                {
                    let mut state = self.state.lock().unwrap();
                    state.cursor = state.cursor.max(next_cursor);
                }
                self.pubsub.commit_view(resolved_start, total);
                forwarded += 1;
            } else {
                self.pubsub.commit_view(resolved_start, total);
            }
        }
        forwarded
    }

    /// Write an inbound remote sample into the ring and mark it so the drain
    /// loop does not send it back out. The state lock is held across the write
    /// and the mark so a concurrent `drain` cannot forward the sample before it
    /// is recorded as injected.
    pub fn inject(&self, data: &[u8]) -> Result<u64, &'static str> {
        self.inject_with_meta(data, None, None)
    }

    pub fn inject_with_qos(
        &self,
        data: &[u8],
        source_qos: Option<SourceQos>,
    ) -> Result<u64, &'static str> {
        self.inject_with_meta(data, source_qos, None)
    }

    pub fn inject_with_meta(
        &self,
        data: &[u8],
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) -> Result<u64, &'static str> {
        if self.policy.reliable
            && self.policy.pubsub
            && !(self.policy.stream && data.len() >= crate::session::stream_frame_bytes())
        {
            let _ = self
                .pubsub
                .wait_for_space(data.len(), crate::session::reliable_backpressure_timeout());
        }
        self.inject_no_wait_with_meta(data, source_qos, source_gid)
    }

    /// Inject without the pre-wait. Callers that can drop the bridge lock must
    /// use [`wait_for_ring_space`] first; waiting while holding the broker-wide
    /// bridge mutex stalls every other topic and direction.
    pub fn inject_no_wait(&self, data: &[u8]) -> Result<u64, &'static str> {
        self.inject_no_wait_with_meta(data, None, None)
    }

    pub fn inject_no_wait_with_qos(
        &self,
        data: &[u8],
        source_qos: Option<SourceQos>,
    ) -> Result<u64, &'static str> {
        self.inject_no_wait_with_meta(data, source_qos, None)
    }

    pub fn inject_no_wait_with_meta(
        &self,
        data: &[u8],
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) -> Result<u64, &'static str> {
        let mut state = self.state.lock().unwrap();
        let seq = self
            .pubsub
            .publish_shared_with_source_and_gid(data, source_qos, source_gid)?;
        state.skip.mark(seq);
        Ok(seq)
    }

    /// Reserve ring space for an inbound sample that a transport reader will
    /// fill directly. Pauses outbound draining until the returned guard is
    /// committed or dropped.
    pub fn begin_inject(&self, total_len: usize) -> Option<InjectWrite> {
        self.begin_inject_with_meta(total_len, None, None)
    }

    pub fn begin_inject_with_qos(
        &self,
        total_len: usize,
        source_qos: Option<SourceQos>,
    ) -> Option<InjectWrite> {
        self.begin_inject_with_meta(total_len, source_qos, None)
    }

    pub fn begin_inject_with_meta(
        &self,
        total_len: usize,
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) -> Option<InjectWrite> {
        if self.policy.reliable
            && self.policy.pubsub
            && !(self.policy.stream && total_len >= crate::session::stream_frame_bytes())
        {
            let _ = self
                .pubsub
                .wait_for_space(total_len, crate::session::reliable_backpressure_timeout());
        }
        self.begin_inject_no_wait_with_meta(total_len, source_qos, source_gid)
    }

    /// Reserve an inbound span without the pre-wait; see [`Self::inject_no_wait`].
    pub fn begin_inject_no_wait(&self, total_len: usize) -> Option<InjectWrite> {
        self.begin_inject_no_wait_with_meta(total_len, None, None)
    }

    pub fn begin_inject_no_wait_with_qos(
        &self,
        total_len: usize,
        source_qos: Option<SourceQos>,
    ) -> Option<InjectWrite> {
        self.begin_inject_no_wait_with_meta(total_len, source_qos, None)
    }

    pub fn begin_inject_no_wait_with_meta(
        &self,
        total_len: usize,
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) -> Option<InjectWrite> {
        let mut state = self.state.lock().unwrap();
        state.pending += 1;
        match self
            .pubsub
            .begin_write_with_source_and_gid(total_len, source_qos, source_gid)
        {
            Ok(write) => Some(InjectWrite {
                write: Some(write),
                state: Arc::clone(&self.state),
            }),
            Err(_) => {
                state.pending -= 1;
                None
            }
        }
    }
}

type Sink = Box<dyn Fn(u32, u64, &[u64], RelayPolicy, Vec<u8>) + Send + Sync>;
type SinkQos = Box<
    dyn Fn(u32, u64, &[u64], RelayPolicy, Vec<u8>, Option<SourceQos>, Option<[u8; 16]>)
        + Send
        + Sync,
>;

/// Admission check run before a local sample is removed from its ring and
/// handed to the outbound queues. Returning false leaves the sample in the
/// ring so a reliable publisher can observe backpressure.
type Admit = Box<dyn Fn(u32, u64, &[u64], RelayPolicy, &[u8]) -> bool + Send + Sync>;

/// A cross-host interest in a local topic ring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopicInterest {
    pub domain_id: u32,
    pub topic_hash: u64,
    /// How samples on this topic are relayed to remote hosts.
    pub kind: TopicKind,
    /// Ring parameters, derived exactly as sessions derive them.
    pub slots: u32,
    pub slot_size: u32,
    pub keep_all: bool,
    /// Whether the topic is TRANSIENT_LOCAL and should seed retained history.
    pub transient_local: bool,
    /// Pre-computed channel name; `Some` in tests, `None` in production where it
    /// is computed from `local_channel_name(domain_id, topic_hash)`.
    pub channel_name: Option<String>,
    /// Remote daemon ids to forward outbound samples to. Empty for an
    /// inbound-only interest (local subscriber, remote publisher).
    pub hosts: Vec<u64>,
    /// Relay queue policy for reliable vs best-effort samples.
    pub policy: RelayPolicy,
}

const MAX_PENDING_FRAMES: usize = 64;
const MAX_PENDING_BYTES: usize = 16 * 1024 * 1024;
const PENDING_TTL: Duration = Duration::from_secs(5);

struct PendingInbound {
    domain: u32,
    topic: u64,
    data: Vec<u8>,
    source_qos: Option<SourceQos>,
    source_gid: Option<[u8; 16]>,
    queued: Instant,
}

/// Owns all attached `TopicBridge`s and reconciles them against an interest set.
pub struct RingBridge {
    sink: SinkQos,
    admit: Admit,
    topics: HashMap<(u32, u64), TopicBridge>,
    /// Frames that arrived before their ring was attached. Retried on the next
    /// reconcile so the first cross-host service request is not dropped while
    /// the daemon graph and broker planner converge.
    pending: VecDeque<PendingInbound>,
}

/// Per-call cap on drain batches so one hot topic cannot monopolize `pump`.
const MAX_PUMP_BATCHES: usize = 16;

impl RingBridge {
    pub fn new(sink: Sink) -> Self {
        let sink_qos: SinkQos = Box::new(move |domain, topic, hosts, policy, data, _qos, _gid| {
            sink(domain, topic, hosts, policy, data)
        });
        Self::with_qos_admission(Box::new(|_, _, _, _, _| true), sink_qos)
    }

    pub fn with_admission(admit: Admit, sink: Sink) -> Self {
        let sink_qos: SinkQos = Box::new(move |domain, topic, hosts, policy, data, _qos, _gid| {
            sink(domain, topic, hosts, policy, data)
        });
        Self::with_qos_admission(admit, sink_qos)
    }

    pub fn with_qos_admission(admit: Admit, sink: SinkQos) -> Self {
        Self {
            sink,
            admit,
            topics: HashMap::new(),
            pending: VecDeque::new(),
        }
    }

    pub fn topic_count(&self) -> usize {
        self.topics.len()
    }

    /// Test helper: build an interest with an explicit channel name.
    #[allow(clippy::too_many_arguments)]
    pub fn interest(
        domain_id: u32,
        topic_hash: u64,
        kind: TopicKind,
        slots: u32,
        slot_size: u32,
        keep_all: bool,
        channel_name: Option<String>,
        hosts: Vec<u64>,
    ) -> TopicInterest {
        TopicInterest {
            domain_id,
            topic_hash,
            kind,
            slots,
            slot_size,
            keep_all,
            transient_local: keep_all,
            channel_name,
            hosts,
            policy: RelayPolicy {
                reliable: true,
                depth: 32,
                pubsub: true,
                stream: false,
            },
        }
    }

    /// Attach new interests, detach interests no longer present. Existing
    /// attachments are preserved so their cursors and ring parameters are not
    /// reset; only `kind` and `hosts` are refreshed on an already-attached key.
    pub fn reconcile(&mut self, interests: &[TopicInterest]) {
        let mut wanted: HashSet<(u32, u64)> = HashSet::new();
        for interest in interests {
            let key = (interest.domain_id, interest.topic_hash);
            wanted.insert(key);
            if let Some(existing) = self.topics.get_mut(&key) {
                let was_inbound_only = existing.hosts.is_empty();
                let gained_host = interest
                    .hosts
                    .iter()
                    .any(|host| !existing.hosts.contains(host));
                existing.kind = interest.kind;
                if interest.transient_local && gained_host {
                    // The new host missed latched samples already forwarded to
                    // the old host set; replay what the ring still retains.
                    existing.rewind_to_oldest();
                }
                if existing.hosts != interest.hosts {
                    existing.hosts = interest.hosts.clone();
                }
                existing.policy = interest.policy;
                if was_inbound_only && !interest.hosts.is_empty() {
                    let cursor = existing.state.lock().unwrap().cursor;
                    existing.pubsub.register_reader(cursor);
                }
                continue;
            }
            let name = interest.channel_name.clone().unwrap_or_else(|| {
                crate::session::local_channel_name(interest.domain_id, interest.topic_hash)
            });
            // Attach only to a ring an endpoint already created. The broker must
            // never create or replace a segment: doing so could unlink a live
            // endpoint's ring (for example a service ring whose slot size is
            // smaller than the broker's derived size) and split the endpoints.
            // A not-yet-created ring is retried on the next reconcile.
            let pubsub = match crate::local::LocalPubSub::open_existing_auto_policy(
                &name,
                interest.keep_all,
            ) {
                Ok(pubsub) => Arc::new(pubsub),
                Err(error) => {
                    tracing::debug!("broker ring not attached yet for {name}: {error}");
                    continue;
                }
            };
            // Service request/response rings must start at the oldest retained
            // sample: the broker may reconcile its interest just after a
            // client published the first request, and dropping that request
            // makes a cross-host service call time out on its first attempt.
            //
            // An outbound pub/sub ring has the same race on a larger scale.
            // The broker often starts after the publisher's first samples
            // (lazy spawn, peer discovery, graph sync), and starting at
            // `current_seq` drops a fixed prefix that every remote subscriber
            // is missing. Replay the retained current-generation samples
            // instead. Inbound-only rings (empty `hosts`) still start at the
            // newest sample: they are never drained, and replaying them on a
            // broker restart could echo a peer's samples back to the peer.
            //
            // The generation floor prevents a reused segment from replaying a
            // previous process's history.
            let replay_service = matches!(
                interest.kind,
                TopicKind::ServiceRequest | TopicKind::ServiceResponse
            );
            let replay_outbound_pubsub =
                matches!(interest.kind, TopicKind::PubSub) && !interest.hosts.is_empty();
            let initial = if interest.transient_local || replay_service || replay_outbound_pubsub {
                pubsub.oldest_available_seq().max(pubsub.generation_start())
            } else {
                pubsub.current_seq()
            };
            let mut topic = TopicBridge::new(pubsub, initial);
            crate::qaxon_trace!(
                "event=broker_attach domain={} topic={} kind={:?} hosts={:?} initial={}",
                interest.domain_id,
                interest.topic_hash,
                interest.kind,
                interest.hosts,
                initial
            );
            topic.kind = interest.kind;
            topic.hosts = interest.hosts.clone();
            topic.policy = interest.policy;
            if !interest.hosts.is_empty() {
                // This bridge drains the ring as a reader. Register its cursor
                // so a reliable local publisher waits for the broker too.
                topic.pubsub.register_reader(initial);
            }
            self.topics.insert(key, topic);
        }
        self.topics.retain(|key, _| wanted.contains(key));
        self.flush_pending();
    }

    /// Rebuild the attached set from the daemon graph for one domain.
    pub fn reconcile_from_shm(
        &mut self,
        shm: &crate::daemon::discovery_shm::ShmDiscovery,
        domain_id: u32,
    ) {
        self.reconcile(&crate::broker::planner::derive_interests(shm, domain_id));
    }

    /// Whether a topic ring is currently attached for `(domain_id, topic_hash)`.
    pub fn has_topic(&self, domain_id: u32, topic_hash: u64) -> bool {
        self.topics.contains_key(&(domain_id, topic_hash))
    }

    /// Route an inbound remote sample into the matching attached topic ring.
    /// Returns false when the topic is not attached or the ring write fails
    /// (for example when the payload is larger than the ring slot).
    pub fn inject(&self, domain_id: u32, topic_hash: u64, data: &[u8]) -> bool {
        self.inject_with_meta(domain_id, topic_hash, data, None, None)
    }

    pub fn inject_with_qos(
        &self,
        domain_id: u32,
        topic_hash: u64,
        data: &[u8],
        source_qos: Option<SourceQos>,
    ) -> bool {
        self.inject_with_meta(domain_id, topic_hash, data, source_qos, None)
    }

    pub fn inject_with_meta(
        &self,
        domain_id: u32,
        topic_hash: u64,
        data: &[u8],
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) -> bool {
        match self.topics.get(&(domain_id, topic_hash)) {
            Some(bridge) => bridge
                .inject_with_meta(data, source_qos, source_gid)
                .is_ok(),
            None => false,
        }
    }

    /// Return the destination ring when an inbound reliable sample should wait
    /// for room. The caller drops the bridge lock before waiting.
    pub fn topic_space_target(
        &self,
        domain_id: u32,
        topic_hash: u64,
        bytes: usize,
    ) -> Option<Arc<crate::local::LocalPubSub>> {
        let bridge = self.topics.get(&(domain_id, topic_hash))?;
        (bridge.policy.reliable
            && bridge.policy.pubsub
            && !(bridge.policy.stream && bytes >= crate::session::stream_frame_bytes()))
        .then(|| bridge.pubsub.clone())
    }

    /// Inject without the in-lock wait, for callers that pre-waited.
    pub fn inject_no_wait(&self, domain_id: u32, topic_hash: u64, data: &[u8]) -> bool {
        self.inject_no_wait_with_meta(domain_id, topic_hash, data, None, None)
    }

    pub fn inject_no_wait_with_qos(
        &self,
        domain_id: u32,
        topic_hash: u64,
        data: &[u8],
        source_qos: Option<SourceQos>,
    ) -> bool {
        self.inject_no_wait_with_meta(domain_id, topic_hash, data, source_qos, None)
    }

    pub fn inject_no_wait_with_meta(
        &self,
        domain_id: u32,
        topic_hash: u64,
        data: &[u8],
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) -> bool {
        match self.topics.get(&(domain_id, topic_hash)) {
            Some(bridge) => bridge
                .inject_no_wait_with_meta(data, source_qos, source_gid)
                .is_ok(),
            None => false,
        }
    }

    /// Reserve an inbound span without the in-lock wait.
    pub fn begin_inject_no_wait(
        &self,
        domain_id: u32,
        topic_hash: u64,
        total_len: usize,
    ) -> Option<InjectWrite> {
        self.begin_inject_no_wait_with_meta(domain_id, topic_hash, total_len, None, None)
    }

    pub fn begin_inject_no_wait_with_qos(
        &self,
        domain_id: u32,
        topic_hash: u64,
        total_len: usize,
        source_qos: Option<SourceQos>,
    ) -> Option<InjectWrite> {
        self.begin_inject_no_wait_with_meta(domain_id, topic_hash, total_len, source_qos, None)
    }

    pub fn begin_inject_no_wait_with_meta(
        &self,
        domain_id: u32,
        topic_hash: u64,
        total_len: usize,
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) -> Option<InjectWrite> {
        self.topics
            .get(&(domain_id, topic_hash))
            .and_then(|bridge| {
                bridge.begin_inject_no_wait_with_meta(total_len, source_qos, source_gid)
            })
    }

    /// Inject a frame, forcing one planner reconcile if the topic is not
    /// attached yet. The first cross-host service request can arrive before
    /// the periodic reconcile has picked up the new service ring; without this
    /// the remote broker would drop the request and the client would time out.
    pub fn inject_or_reconcile(
        &mut self,
        shm: &crate::daemon::discovery_shm::ShmDiscovery,
        domain_id: u32,
        topic_hash: u64,
        data: &[u8],
    ) -> bool {
        self.inject_or_reconcile_with_meta(shm, domain_id, topic_hash, data, None, None)
    }

    pub fn inject_or_reconcile_with_qos(
        &mut self,
        shm: &crate::daemon::discovery_shm::ShmDiscovery,
        domain_id: u32,
        topic_hash: u64,
        data: &[u8],
        source_qos: Option<SourceQos>,
    ) -> bool {
        self.inject_or_reconcile_with_meta(shm, domain_id, topic_hash, data, source_qos, None)
    }

    pub fn inject_or_reconcile_with_meta(
        &mut self,
        shm: &crate::daemon::discovery_shm::ShmDiscovery,
        domain_id: u32,
        topic_hash: u64,
        data: &[u8],
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) -> bool {
        if self.inject_with_meta(domain_id, topic_hash, data, source_qos, source_gid) {
            return true;
        }
        self.reconcile_from_shm(shm, domain_id);
        if self.inject_with_meta(domain_id, topic_hash, data, source_qos, source_gid) {
            return true;
        }
        crate::qaxon_trace!(
            "event=broker_pending_inbound domain={} topic={} bytes={}",
            domain_id,
            topic_hash,
            data.len()
        );
        self.queue_pending_with_meta(domain_id, topic_hash, data, source_qos, source_gid);
        false
    }

    /// Alternate used by transport readers that already waited for ring room
    /// outside the bridge lock.
    pub fn inject_or_reconcile_no_wait(
        &mut self,
        shm: &crate::daemon::discovery_shm::ShmDiscovery,
        domain_id: u32,
        topic_hash: u64,
        data: &[u8],
    ) -> bool {
        self.inject_or_reconcile_no_wait_with_meta(shm, domain_id, topic_hash, data, None, None)
    }

    pub fn inject_or_reconcile_no_wait_with_qos(
        &mut self,
        shm: &crate::daemon::discovery_shm::ShmDiscovery,
        domain_id: u32,
        topic_hash: u64,
        data: &[u8],
        source_qos: Option<SourceQos>,
    ) -> bool {
        self.inject_or_reconcile_no_wait_with_meta(
            shm, domain_id, topic_hash, data, source_qos, None,
        )
    }

    pub fn inject_or_reconcile_no_wait_with_meta(
        &mut self,
        shm: &crate::daemon::discovery_shm::ShmDiscovery,
        domain_id: u32,
        topic_hash: u64,
        data: &[u8],
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) -> bool {
        if self.inject_no_wait_with_meta(domain_id, topic_hash, data, source_qos, source_gid) {
            return true;
        }
        self.reconcile_from_shm(shm, domain_id);
        if self.inject_no_wait_with_meta(domain_id, topic_hash, data, source_qos, source_gid) {
            return true;
        }
        crate::qaxon_trace!(
            "event=broker_pending_inbound domain={} topic={} bytes={}",
            domain_id,
            topic_hash,
            data.len()
        );
        self.queue_pending_with_meta(domain_id, topic_hash, data, source_qos, source_gid);
        false
    }

    #[cfg(test)]
    fn queue_pending(&mut self, domain: u32, topic: u64, data: &[u8]) {
        self.queue_pending_with_meta(domain, topic, data, None, None);
    }

    fn queue_pending_with_meta(
        &mut self,
        domain: u32,
        topic: u64,
        data: &[u8],
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) {
        if data.len() > MAX_PENDING_BYTES {
            return;
        }
        let mut bytes: usize = self.pending.iter().map(|item| item.data.len()).sum();
        while !self.pending.is_empty()
            && (self.pending.len() >= MAX_PENDING_FRAMES || bytes + data.len() > MAX_PENDING_BYTES)
        {
            if let Some(dropped) = self.pending.pop_front() {
                bytes = bytes.saturating_sub(dropped.data.len());
            }
        }
        self.pending.push_back(PendingInbound {
            domain,
            topic,
            data: data.to_vec(),
            source_qos,
            source_gid,
            queued: Instant::now(),
        });
    }

    fn flush_pending(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut remaining = VecDeque::with_capacity(self.pending.len());
        while let Some(item) = self.pending.pop_front() {
            if now.duration_since(item.queued) > PENDING_TTL {
                continue;
            }
            if self.inject_with_meta(
                item.domain,
                item.topic,
                &item.data,
                item.source_qos,
                item.source_gid,
            ) {
                crate::qaxon_trace!(
                    "event=broker_flush_pending domain={} topic={} bytes={}",
                    item.domain,
                    item.topic,
                    item.data.len()
                );
            } else {
                remaining.push_back(item);
            }
        }
        self.pending = remaining;
    }

    /// Reserve a destination ring span for a transport reader to fill directly.
    /// Returns `None` when the topic is not attached or the payload does not
    /// fit the ring; the caller should fall back to [`inject`](Self::inject).
    pub fn begin_inject(
        &self,
        domain_id: u32,
        topic_hash: u64,
        total_len: usize,
    ) -> Option<InjectWrite> {
        self.topics
            .get(&(domain_id, topic_hash))
            .and_then(|bridge| bridge.begin_inject(total_len))
    }

    pub fn begin_inject_with_qos(
        &self,
        domain_id: u32,
        topic_hash: u64,
        total_len: usize,
        source_qos: Option<SourceQos>,
    ) -> Option<InjectWrite> {
        self.begin_inject_with_meta(domain_id, topic_hash, total_len, source_qos, None)
    }

    pub fn begin_inject_with_meta(
        &self,
        domain_id: u32,
        topic_hash: u64,
        total_len: usize,
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) -> Option<InjectWrite> {
        self.topics
            .get(&(domain_id, topic_hash))
            .and_then(|bridge| bridge.begin_inject_with_meta(total_len, source_qos, source_gid))
    }

    /// Drain every attached topic, forwarding outbound samples to the sink.
    /// Returns the number of samples forwarded, so a caller driving the loop
    /// from a wake word can tell whether the ring moved.
    pub fn pump(&self) -> usize {
        // `pump` takes `&self`; pending retries happen on reconcile. Keeping
        // this method shared avoids a second lock around the whole bridge.
        let mut total = 0usize;
        for ((domain, topic), bridge) in &self.topics {
            // Service requests rotate one target host per sample; pub/sub and
            // responses fan out to all matching hosts.
            let fixed_targets = bridge.kind().select_hosts(bridge.hosts());
            let policy = bridge.policy;
            if matches!(
                bridge.kind(),
                TopicKind::ServiceRequest | TopicKind::ServiceResponse
            ) {
                crate::qaxon_trace!(
                    "event=broker_pump_service domain={} topic={} kind={:?} hosts={:?} targets={:?}",
                    domain,
                    topic,
                    bridge.kind(),
                    bridge.hosts(),
                    fixed_targets
                );
            }
            let mut batches = 0;
            loop {
                let forwarded =
                    bridge.drain_admitted_with_meta(&mut |data, source_qos, source_gid| {
                        let targets = if bridge.kind() == TopicKind::ServiceRequest {
                            bridge.next_service_targets()
                        } else {
                            fixed_targets.clone()
                        };
                        if !(self.admit)(*domain, *topic, &targets, policy, &data) {
                            return false;
                        }
                        (self.sink)(
                            *domain, *topic, &targets, policy, data, source_qos, source_gid,
                        );
                        true
                    });
                total += forwarded;
                if forwarded < MAX_DRAIN_BATCH || batches + 1 >= MAX_PUMP_BATCHES {
                    break;
                }
                batches += 1;
            }
        }
        total
    }
}

/// Wait for room in an inbound topic ring without holding the broker's
/// bridge-wide mutex. A slow reliable reader must not stall unrelated topics.
pub fn wait_for_ring_space(
    bridge: &std::sync::Mutex<RingBridge>,
    domain_id: u32,
    topic_hash: u64,
    bytes: usize,
) {
    let target = bridge
        .lock()
        .unwrap()
        .topic_space_target(domain_id, topic_hash, bytes);
    if let Some(pubsub) = target {
        let _ = pubsub.wait_for_space(bytes, crate::session::reliable_backpressure_timeout());
    }
}

#[cfg(test)]
mod tests {
    use super::InjectedSkip;

    #[test]
    fn injected_sequence_is_not_forwarded() {
        let mut skip = InjectedSkip::new();
        skip.mark(5);
        assert!(!skip.should_forward(5));
    }

    #[test]
    fn local_sequences_are_forwarded() {
        let mut skip = InjectedSkip::new();
        skip.mark(5);
        assert!(skip.should_forward(4));
        assert!(skip.should_forward(6));
    }

    #[test]
    fn out_of_order_marks_are_drained() {
        let mut skip = InjectedSkip::new();
        skip.mark(3);
        skip.mark(7);
        assert!(skip.should_forward(5)); // drops 3, leaves 7
        assert!(!skip.should_forward(7));
    }

    #[test]
    fn future_marks_do_not_hide_earlier_samples() {
        let mut skip = InjectedSkip::new();
        skip.mark(10);
        assert!(skip.should_forward(5));
        assert!(!skip.should_forward(10));
    }

    #[test]
    fn consumed_and_stale_marks_are_dropped() {
        let mut skip = InjectedSkip::new();
        skip.mark(3);
        skip.mark(7);
        assert!(skip.should_forward(4));
        assert!(!skip.should_forward(7));
        assert!(skip.should_forward(8));
        assert!(skip.should_forward(9));
    }

    #[test]
    fn injected_below_read_drains_and_does_not_block() {
        let mut skip = InjectedSkip::new();
        skip.mark(3);
        skip.mark(9);
        assert!(skip.should_forward(5)); // drains 3, leaves 9
        assert!(!skip.should_forward(9));
    }
}

#[cfg(test)]
mod topic_bridge_tests {
    use super::TopicBridge;
    use crate::local::LocalPubSub;
    use std::sync::Arc;

    fn unique_name(label: &str) -> String {
        format!("broker_bridge_{}_{}", std::process::id(), label)
    }

    fn bridge(name: &str, slots: u32, slot_size: u32) -> (Arc<LocalPubSub>, TopicBridge) {
        let pubsub = Arc::new(
            LocalPubSub::create_or_open(name, slots, slot_size, false).expect("open ring"),
        );
        let start = pubsub.current_seq();
        let tb = TopicBridge::new(pubsub.clone(), start);
        (pubsub, tb)
    }

    #[test]
    fn forwards_exactly_once_per_local_publish() {
        let name = unique_name("once");
        let (ring, tb) = bridge(&name, 16, 256);
        let mut forwards = Vec::new();

        ring.publish(b"hello").unwrap();
        tb.drain(&mut |data| forwards.push(data));

        assert_eq!(forwards, vec![b"hello".to_vec()]);
        tb.drain(&mut |data| forwards.push(data));
        assert_eq!(forwards.len(), 1, "cursor must not re-read");
    }

    #[test]
    fn drain_returns_number_forwarded() {
        let name = unique_name("count");
        let (ring, tb) = bridge(&name, 16, 256);
        assert_eq!(tb.drain(&mut |_| {}), 0);
        ring.publish(b"a").unwrap();
        ring.publish(b"b").unwrap();
        assert_eq!(tb.drain(&mut |_| {}), 2);
        assert_eq!(tb.drain(&mut |_| {}), 0);
    }

    #[test]
    fn drain_admitted_with_qos_carries_ring_metadata() {
        let name = unique_name("drain_qos");
        let (ring, tb) = bridge(&name, 16, 256);
        let qos = crate::types::SourceQos {
            tag: crate::types::SOURCE_QOS_VALID | crate::types::SOURCE_QOS_RELIABLE,
            deadline_ns: 125_000_000,
            lifespan_ns: u64::MAX,
            lease_ns: u64::MAX,
        };
        let gid = [0x7fu8; 16];
        ring.publish_with_gid_and_source(b"tagged", gid, Some(qos))
            .unwrap();
        let mut forwarded = Vec::new();
        assert_eq!(
            tb.drain_admitted_with_meta(&mut |data, source_qos, source_gid| {
                forwarded.push((data, source_qos, source_gid));
                true
            }),
            1
        );
        assert_eq!(forwarded.len(), 1);
        assert_eq!(forwarded[0].0, b"tagged");
        assert_eq!(forwarded[0].1, Some(qos));
        assert_eq!(forwarded[0].2, Some(gid));
    }

    #[test]
    fn tagged_sample_is_not_relayed_to_remote_hosts() {
        let name = unique_name("tagged_remote");
        let (ring, mut tb) = bridge(&name, 16, 512);
        tb.hosts = vec![9];
        let tags = vec![("zone".to_string(), "A".to_string())];
        ring.publish_with_tags_and_source(b"tagged-remote", [0x11u8; 16], None, &tags)
            .unwrap();
        let mut forwards = Vec::new();
        let forwarded = tb.drain_admitted_with_meta(&mut |data, _qos, _gid| {
            forwards.push(data);
            true
        });
        assert_eq!(forwarded, 0, "tagged samples must not be forwarded");
        assert!(forwards.is_empty());
        // An untagged sample after the skipped tagged one still forwards.
        ring.publish(b"plain").unwrap();
        assert_eq!(
            tb.drain_admitted_with_meta(&mut |data, _qos, _gid| {
                forwards.push(data);
                true
            }),
            1
        );
        assert_eq!(forwards, vec![b"plain".to_vec()]);
    }

    #[test]
    fn inject_with_qos_tags_the_ring_slot() {
        let name = unique_name("inject_qos");
        let (ring, tb) = bridge(&name, 16, 256);
        let qos = crate::types::SourceQos {
            tag: crate::types::SOURCE_QOS_VALID | crate::types::SOURCE_QOS_TRANSIENT_LOCAL,
            deadline_ns: u64::MAX,
            lifespan_ns: 3_000_000_000,
            lease_ns: u64::MAX,
        };
        let gid = [0x71u8; 16];
        tb.inject_with_meta(b"remote", Some(qos), Some(gid))
            .unwrap();
        let mut out = [0u8; 32];
        let n = ring.receive(0, &mut out).unwrap();
        assert_eq!(&out[..n], b"remote");
        assert_eq!(ring.source_qos_at(0), Some(qos));
        assert_eq!(ring.source_gid_at(0), Some(gid));
    }

    #[test]
    fn injected_sample_is_not_drained() {
        let name = unique_name("inject");
        let (ring, tb) = bridge(&name, 16, 256);

        tb.inject(b"remote").unwrap();
        let mut forwards = Vec::new();
        tb.drain(&mut |data| forwards.push(data));
        assert!(
            forwards.is_empty(),
            "injected sample must not be re-forwarded"
        );

        ring.publish(b"local").unwrap();
        tb.drain(&mut |data| forwards.push(data));
        assert_eq!(forwards, vec![b"local".to_vec()]);
    }

    #[test]
    fn begin_inject_fills_ring_in_place_and_is_not_drained() {
        let name = unique_name("direct");
        let (ring, tb) = bridge(&name, 8, 64);
        let payload: Vec<u8> = (0..150).map(|i| (i % 251) as u8).collect();
        {
            let mut write = tb.begin_inject(payload.len()).unwrap();
            assert_eq!(write.fragment_count(), 3);
            let mut offset = 0usize;
            for index in 0..write.fragment_count() {
                let fragment = write.fragment_mut(index).unwrap();
                fragment.copy_from_slice(&payload[offset..offset + fragment.len()]);
                offset += fragment.len();
            }
            write.commit();
        }

        let mut out = vec![0u8; 192];
        let n = ring.receive(0, &mut out).unwrap();
        assert_eq!(&out[..n], payload.as_slice());

        let mut forwards = Vec::new();
        tb.drain(&mut |data| forwards.push(data));
        assert!(
            forwards.is_empty(),
            "in-place injected sample must not be re-forwarded"
        );
    }

    #[test]
    fn out_of_order_inject_commits_are_not_forwarded() {
        let name = unique_name("order");
        let (_ring, tb) = bridge(&name, 8, 64);
        let mut first = tb.begin_inject(5).unwrap();
        let mut second = tb.begin_inject(5).unwrap();
        first.fragment_mut(0).unwrap().copy_from_slice(b"first");
        second.fragment_mut(0).unwrap().copy_from_slice(b"other");
        // Commit in reverse reservation order; both must still be skipped.
        second.commit();
        first.commit();
        let mut forwards = Vec::new();
        tb.drain(&mut |data| forwards.push(data));
        assert!(
            forwards.is_empty(),
            "out-of-order in-place injections must not be re-forwarded"
        );
    }

    #[test]
    fn pending_inject_pauses_drain_until_commit() {
        let name = unique_name("pending");
        let (ring, tb) = bridge(&name, 8, 64);
        ring.publish(b"before").unwrap();
        let write = tb.begin_inject(4).unwrap();
        let mut forwards = Vec::new();
        tb.drain(&mut |data| forwards.push(data));
        assert!(
            forwards.is_empty(),
            "drain must pause during a direct write"
        );
        drop(write);
        tb.drain(&mut |data| forwards.push(data));
        assert_eq!(forwards, vec![b"before".to_vec()]);
    }

    #[test]
    fn aborted_inject_keeps_drain_alive_for_later_publishes() {
        let name = unique_name("abort-drain");
        let (ring, tb) = bridge(&name, 8, 64);
        ring.publish(b"before").unwrap();
        let write = tb.begin_inject(8).unwrap();
        drop(write);
        ring.publish(b"after").unwrap();

        let mut forwards = Vec::new();
        tb.drain(&mut |data| forwards.push(data));
        assert_eq!(
            forwards,
            vec![b"before".to_vec(), b"after".to_vec()],
            "an aborted reservation must not wedge the outbound cursor"
        );
    }

    #[test]
    fn multiple_pending_injects_keep_drain_paused_until_the_last_one() {
        let name = unique_name("multi-pending");
        let (ring, tb) = bridge(&name, 8, 64);
        ring.publish(b"before").unwrap();
        let first = tb.begin_inject(4).unwrap();
        let mut second = tb.begin_inject(4).unwrap();
        second.fragment_mut(0).unwrap().copy_from_slice(b"last");

        let mut forwards = Vec::new();
        tb.drain(&mut |data| forwards.push(data));
        assert!(forwards.is_empty());

        drop(first);
        tb.drain(&mut |data| forwards.push(data));
        assert!(
            forwards.is_empty(),
            "the remaining pending write must keep drain paused"
        );

        second.commit();
        tb.drain(&mut |data| forwards.push(data));
        assert_eq!(
            forwards,
            vec![b"before".to_vec()],
            "committed direct samples are skipped and local samples still flow"
        );
    }

    #[test]
    fn direct_inject_then_local_publish_forwards_only_the_local_sample() {
        let name = unique_name("direct-local");
        let (ring, tb) = bridge(&name, 8, 64);
        {
            let mut write = tb.begin_inject(6).unwrap();
            write.fragment_mut(0).unwrap().copy_from_slice(b"remote");
            write.commit();
        }
        ring.publish(b"local").unwrap();

        let mut forwards = Vec::new();
        tb.drain(&mut |data| forwards.push(data));
        assert_eq!(forwards, vec![b"local".to_vec()]);
    }

    #[test]
    fn begin_inject_rejects_oversized_span() {
        let name = unique_name("direct-oversized");
        let (_ring, tb) = bridge(&name, 2, 64);
        assert!(tb.begin_inject(2 * 64 + 1).is_none());
    }

    #[test]
    fn concurrent_direct_injects_are_never_forwarded() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let name = unique_name("direct-race");
        let (_ring, tb) = bridge(&name, 256, 256);
        let tb = std::sync::Arc::new(tb);
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let writer = {
            let tb = tb.clone();
            let stop = stop.clone();
            std::thread::spawn(move || {
                let mut n = 0u64;
                while !stop.load(Ordering::SeqCst) {
                    let payload = format!("remote-{n}");
                    let mut write = tb.begin_inject(payload.len()).unwrap();
                    write
                        .fragment_mut(0)
                        .unwrap()
                        .copy_from_slice(payload.as_bytes());
                    write.commit();
                    n += 1;
                }
            })
        };
        let mut forwarded = Vec::new();
        for _ in 0..2000 {
            tb.drain(&mut |data| forwarded.push(data));
        }
        stop.store(true, Ordering::SeqCst);
        writer.join().unwrap();
        assert!(
            forwarded.is_empty(),
            "direct in-place injections must never be re-forwarded"
        );
    }

    #[test]
    fn drain_handles_multiple_local_samples_in_order() {
        let name = unique_name("multi");
        let (ring, tb) = bridge(&name, 16, 256);
        ring.publish(b"a").unwrap();
        ring.publish(b"b").unwrap();
        ring.publish(b"c").unwrap();

        let mut forwards = Vec::new();
        tb.drain(&mut |data| forwards.push(data));
        assert_eq!(forwards, vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]);
    }

    #[test]
    fn concurrent_inject_is_never_drained_as_local() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let name = unique_name("race");
        let (_ring, tb) = bridge(&name, 64, 256);
        let tb = std::sync::Arc::new(tb);
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let writer = {
            let tb = tb.clone();
            let stop = stop.clone();
            std::thread::spawn(move || {
                let mut n = 0u64;
                while !stop.load(Ordering::SeqCst) {
                    let _ = tb.inject(format!("remote-{n}").as_bytes());
                    n += 1;
                }
            })
        };
        let mut forwarded = Vec::new();
        for _ in 0..2000 {
            tb.drain(&mut |data| forwarded.push(data));
        }
        stop.store(true, Ordering::SeqCst);
        writer.join().unwrap();
        assert!(
            forwarded.is_empty(),
            "injected samples must never be forwarded"
        );
    }

    #[test]
    fn forward_callback_may_reenter_the_bridge() {
        let name = unique_name("reenter");
        let (ring, tb) = bridge(&name, 16, 256);
        ring.publish(b"outer").unwrap();
        let mut seen = Vec::new();
        tb.drain(&mut |data| {
            seen.push(data);
            // Re-entering inject while drain's callback runs must not deadlock.
            tb.inject(b"inner").unwrap();
        });
        assert_eq!(seen, vec![b"outer".to_vec()]);
    }
}

#[cfg(test)]
mod ring_bridge_tests {
    use super::{RelayPolicy, RingBridge, TopicKind, MAX_PENDING_FRAMES};
    use crate::daemon::discovery_shm::{ShmDiscovery, TopicEntry};
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};

    type Forwarded = Arc<Mutex<Vec<(u32, u64, Vec<u8>)>>>;

    #[test]
    fn reconcile_attaches_and_detaches_topics() {
        let forwarded: Forwarded = Arc::new(Mutex::new(Vec::new()));
        let sink = {
            let forwarded = forwarded.clone();
            move |domain: u32, topic: u64, _hosts: &[u64], _policy: RelayPolicy, data: Vec<u8>| {
                forwarded.lock().unwrap().push((domain, topic, data));
            }
        };
        let mut bridge = RingBridge::new(Box::new(sink));

        let name = format!("broker_ring_bridge_{}", std::process::id());
        let _ring = crate::local::LocalPubSub::create_or_open(&name, 16, 256, false).unwrap();
        bridge.reconcile(&[RingBridge::interest(
            0x2001,
            0x55,
            TopicKind::PubSub,
            16,
            256,
            false,
            Some(name),
            vec![],
        )]);
        assert_eq!(bridge.topic_count(), 1);

        bridge.reconcile(&[]);
        assert_eq!(bridge.topic_count(), 0);
    }

    #[test]
    fn forwards_attached_topic_to_sink() {
        let forwarded: Forwarded = Arc::new(Mutex::new(Vec::new()));
        let sink = {
            let forwarded = forwarded.clone();
            move |domain: u32, topic: u64, _hosts: &[u64], _policy: RelayPolicy, data: Vec<u8>| {
                forwarded.lock().unwrap().push((domain, topic, data));
            }
        };
        let mut bridge = RingBridge::new(Box::new(sink));
        let name = format!("broker_ring_fwd_{}", std::process::id());
        let ring = crate::local::LocalPubSub::create_or_open(&name, 16, 256, false).unwrap();
        bridge.reconcile(&[RingBridge::interest(
            0x2002,
            0x66,
            TopicKind::PubSub,
            16,
            256,
            false,
            Some(name),
            vec![],
        )]);

        ring.publish(b"payload").unwrap();
        bridge.pump();

        let got = forwarded.lock().unwrap().clone();
        assert_eq!(got, vec![(0x2002u32, 0x66u64, b"payload".to_vec())]);
    }

    #[test]
    fn outbound_pubsub_replays_samples_published_before_attach() {
        let forwarded: Forwarded = Arc::new(Mutex::new(Vec::new()));
        let sink = {
            let forwarded = forwarded.clone();
            move |domain: u32, topic: u64, _hosts: &[u64], _policy: RelayPolicy, data: Vec<u8>| {
                forwarded.lock().unwrap().push((domain, topic, data));
            }
        };
        let mut bridge = RingBridge::new(Box::new(sink));
        let name = format!("broker_ring_replay_{}", std::process::id());
        let ring = crate::local::LocalPubSub::create_or_open(&name, 16, 256, false).unwrap();
        // The publisher wins the race against broker spawn/discovery.
        ring.publish(b"first").unwrap();
        ring.publish(b"second").unwrap();

        bridge.reconcile(&[RingBridge::interest(
            0x2003,
            0x67,
            TopicKind::PubSub,
            16,
            256,
            false,
            Some(name),
            vec![7],
        )]);
        bridge.pump();

        let got = forwarded.lock().unwrap().clone();
        assert_eq!(
            got,
            vec![
                (0x2003u32, 0x67u64, b"first".to_vec()),
                (0x2003u32, 0x67u64, b"second".to_vec()),
            ]
        );
    }

    #[test]
    fn transient_local_replays_to_a_new_host() {
        type Replay = Arc<Mutex<Vec<(Vec<u64>, Vec<u8>)>>>;
        let forwarded: Replay = Arc::new(Mutex::new(Vec::new()));
        let sink = {
            let forwarded = forwarded.clone();
            move |_domain: u32, _topic: u64, hosts: &[u64], _policy: RelayPolicy, data: Vec<u8>| {
                forwarded.lock().unwrap().push((hosts.to_vec(), data));
            }
        };
        let mut bridge = RingBridge::new(Box::new(sink));
        let name = format!("broker_ring_tl_replay_{}", std::process::id());
        let ring = crate::local::LocalPubSub::create_or_open(&name, 16, 256, false).unwrap();
        ring.publish(b"latched").unwrap();

        let mut interest = RingBridge::interest(
            0x2004,
            0x68,
            TopicKind::PubSub,
            16,
            256,
            false,
            Some(name),
            vec![1],
        );
        interest.transient_local = true;
        bridge.reconcile(&[interest.clone()]);
        bridge.pump();
        assert_eq!(forwarded.lock().unwrap().len(), 1);

        // A second host appears after the latched sample was already sent.
        interest.hosts = vec![1, 2];
        bridge.reconcile(&[interest.clone()]);
        bridge.pump();
        let got = forwarded.lock().unwrap().clone();
        assert_eq!(got.len(), 2, "new host must receive retained history");
        assert_eq!(
            got[1].0,
            vec![1, 2],
            "replay is addressed to the new host set"
        );

        // Re-reconciling the same host set must not duplicate the replay.
        bridge.reconcile(&[interest]);
        bridge.pump();
        assert_eq!(forwarded.lock().unwrap().len(), 2);
    }

    #[test]
    fn inbound_only_pubsub_starts_at_the_newest_sample() {
        let forwarded: Forwarded = Arc::new(Mutex::new(Vec::new()));
        let sink = {
            let forwarded = forwarded.clone();
            move |domain: u32, topic: u64, _hosts: &[u64], _policy: RelayPolicy, data: Vec<u8>| {
                forwarded.lock().unwrap().push((domain, topic, data));
            }
        };
        let mut bridge = RingBridge::new(Box::new(sink));
        let name = format!("broker_ring_inbound_{}", std::process::id());
        let ring = crate::local::LocalPubSub::create_or_open(&name, 16, 256, false).unwrap();
        ring.publish(b"old").unwrap();

        bridge.reconcile(&[RingBridge::interest(
            0x2004,
            0x68,
            TopicKind::PubSub,
            16,
            256,
            false,
            Some(name),
            vec![],
        )]);
        bridge.pump();
        assert!(
            forwarded.lock().unwrap().is_empty(),
            "an inbound-only ring must not replay remote samples"
        );

        ring.publish(b"new").unwrap();
        bridge.pump();
        let got = forwarded.lock().unwrap().clone();
        assert_eq!(got, vec![(0x2004u32, 0x68u64, b"new".to_vec())]);
    }

    #[test]
    fn pending_inbound_flushes_when_the_ring_appears() {
        let shm_name = format!("/qaxon_bridge_pending_flush_{}", std::process::id());
        let _ = ShmDiscovery::destroy(&shm_name);
        let shm = ShmDiscovery::create(&shm_name, 4, 0).unwrap();
        let topic = 0x3011;
        {
            let table = shm.node_table_mut();
            table[0].state.store(2, Ordering::Release);
            table[0].domain_id = 0;
            table[0].daemon_origin = 0;
            table[0].sub_count = 1;
            table[0].subscribed_topics[0] = TopicEntry {
                hash: topic,
                topic_name: {
                    let mut name = [0u8; crate::daemon::discovery_shm::MAX_TOPIC_NAME_LEN];
                    let text = b"/comm_bench/pending";
                    name[..text.len()].copy_from_slice(text);
                    name
                },
                topic_type: {
                    let mut kind = [0u8; crate::daemon::discovery_shm::MAX_TOPIC_TYPE_LEN];
                    let text = b"comm_bench/msg/BenchPayload";
                    kind[..text.len()].copy_from_slice(text);
                    kind
                },
                ..Default::default()
            };
            table[1].state.store(2, Ordering::Release);
            table[1].domain_id = 0;
            table[1].daemon_origin = 999;
        }

        let ring_name = crate::session::local_channel_name(0, topic);
        crate::local::remove_ring_storage(&ring_name);
        let mut bridge = RingBridge::new(Box::new(|_, _, _, _, _| {}));
        assert!(!bridge.inject_or_reconcile(&shm, 0, topic, b"first"));

        let ring = crate::local::LocalPubSub::create_or_open(&ring_name, 10, 65536, false).unwrap();
        assert!(bridge.inject_or_reconcile(&shm, 0, topic, b"second"));

        let mut out = vec![0u8; 64];
        let n = ring.receive(0, &mut out).unwrap();
        assert_eq!(&out[..n], b"first");
        let n = ring.receive(1, &mut out).unwrap();
        assert_eq!(&out[..n], b"second");
        let _ = ShmDiscovery::destroy(&shm_name);
    }

    #[test]
    fn pending_inbound_frames_are_bounded() {
        let mut bridge = RingBridge::new(Box::new(|_, _, _, _, _| {}));
        for _ in 0..(MAX_PENDING_FRAMES * 2) {
            bridge.queue_pending(0, 1, &vec![0u8; 1024]);
        }
        assert!(bridge.pending.len() <= MAX_PENDING_FRAMES);
    }

    #[test]
    fn service_interest_replays_request_published_before_attach() {
        let forwarded: Forwarded = Arc::new(Mutex::new(Vec::new()));
        let sink = {
            let forwarded = forwarded.clone();
            move |domain: u32, topic: u64, _hosts: &[u64], _policy: RelayPolicy, data: Vec<u8>| {
                forwarded.lock().unwrap().push((domain, topic, data));
            }
        };
        let name = format!("broker_ring_service_replay_{}", std::process::id());
        let ring = crate::local::LocalPubSub::create_or_open(&name, 16, 256, false).unwrap();
        ring.publish(b"first request").unwrap();

        let mut bridge = RingBridge::new(Box::new(sink));
        bridge.reconcile(&[RingBridge::interest(
            0x2004,
            0x68,
            TopicKind::ServiceRequest,
            16,
            256,
            false,
            Some(name),
            vec![],
        )]);
        bridge.pump();
        assert_eq!(
            forwarded.lock().unwrap().clone(),
            vec![(0x2004u32, 0x68u64, b"first request".to_vec())],
            "the first cross-host service request must survive broker attach"
        );
    }

    #[test]
    fn admission_pressure_keeps_the_sample_for_retry() {
        use std::sync::atomic::AtomicBool;
        let forwarded: Forwarded = Arc::new(Mutex::new(Vec::new()));
        let admitted = Arc::new(AtomicBool::new(false));
        let admitted_for_admit = admitted.clone();
        let forwarded_for_sink = forwarded.clone();
        let mut bridge = RingBridge::with_admission(
            Box::new(move |_, _, _, _, _| admitted_for_admit.load(Ordering::Acquire)),
            Box::new(move |domain, topic, _hosts, _policy, data| {
                forwarded_for_sink
                    .lock()
                    .unwrap()
                    .push((domain, topic, data));
            }),
        );
        let name = format!("broker_admission_{}", std::process::id());
        crate::local::remove_ring_storage(&name);
        let ring = crate::local::LocalPubSub::create_or_open(&name, 16, 16, false).unwrap();
        bridge.reconcile(&[RingBridge::interest(
            0x2005,
            0x69,
            TopicKind::PubSub,
            16,
            16,
            false,
            Some(name.clone()),
            vec![7],
        )]);
        ring.publish(b"retry me").unwrap();

        bridge.pump();
        assert!(forwarded.lock().unwrap().is_empty());

        // While admission is refusing the sample, the broker must not advance
        // its reader watermark. Filling the ring must therefore still report
        // backpressure to a reliable publisher instead of letting it overwrite
        // the sample waiting for retry.
        for _ in 0..15 {
            ring.publish(b"other123").unwrap();
        }
        assert!(
            !ring.wait_for_space(8, std::time::Duration::from_millis(25)),
            "rejected sample must keep backpressure on the ring"
        );

        admitted.store(true, Ordering::Release);
        bridge.pump();
        let got = forwarded.lock().unwrap().clone();
        assert_eq!(got.len(), 16);
        assert_eq!(got[0], (0x2005u32, 0x69u64, b"retry me".to_vec()));
        crate::local::remove_ring_storage(&name);
    }

    #[test]
    fn volatile_topic_does_not_replay_samples_from_before_attach() {
        let forwarded: Forwarded = Arc::new(Mutex::new(Vec::new()));
        let sink = {
            let forwarded = forwarded.clone();
            move |domain: u32, topic: u64, _hosts: &[u64], _policy: RelayPolicy, data: Vec<u8>| {
                forwarded.lock().unwrap().push((domain, topic, data));
            }
        };
        let name = format!("broker_ring_volatile_no_replay_{}", std::process::id());
        let ring = crate::local::LocalPubSub::create_or_open(&name, 16, 256, false).unwrap();
        ring.publish(b"stale").unwrap();

        let mut bridge = RingBridge::new(Box::new(sink));
        bridge.reconcile(&[RingBridge::interest(
            0x2005,
            0x69,
            TopicKind::PubSub,
            16,
            256,
            false,
            Some(name),
            vec![],
        )]);
        bridge.pump();
        assert!(forwarded.lock().unwrap().is_empty());
    }

    #[test]
    fn begin_inject_requires_an_attached_topic_and_a_fitting_span() {
        let mut bridge = RingBridge::new(Box::new(|_, _, _, _, _| {}));
        assert!(bridge.begin_inject(0x2003, 0x77, 4).is_none());

        let name = format!("broker_ring_direct_attach_{}", std::process::id());
        let ring = crate::local::LocalPubSub::create_or_open(&name, 2, 64, false).unwrap();
        bridge.reconcile(&[RingBridge::interest(
            0x2003,
            0x77,
            TopicKind::PubSub,
            2,
            64,
            false,
            Some(name),
            vec![],
        )]);

        assert!(
            bridge.begin_inject(0x2003, 0x77, 2 * 64 + 1).is_none(),
            "oversized payloads must fall back to the copy path"
        );
        let mut write = bridge.begin_inject(0x2003, 0x77, 4).unwrap();
        write.fragment_mut(0).unwrap().copy_from_slice(b"ring");
        write.commit();

        let mut out = vec![0u8; 64];
        let n = ring.receive(0, &mut out).unwrap();
        assert_eq!(&out[..n], b"ring");
    }

    #[test]
    fn inject_routes_into_attached_ring_and_is_not_forwarded() {
        let forwarded: Forwarded = Arc::new(Mutex::new(Vec::new()));
        let sink = {
            let forwarded = forwarded.clone();
            move |domain: u32, topic: u64, _hosts: &[u64], _policy: RelayPolicy, data: Vec<u8>| {
                forwarded.lock().unwrap().push((domain, topic, data));
            }
        };
        let mut bridge = RingBridge::new(Box::new(sink));
        let name = format!("broker_ring_inject_{}", std::process::id());
        // A session creates the ring before the broker attaches to it.
        let _creator = crate::local::LocalPubSub::create_or_open(&name, 16, 256, false).unwrap();
        bridge.reconcile(&[RingBridge::interest(
            0x2003,
            0x88,
            TopicKind::PubSub,
            16,
            256,
            false,
            Some(name.clone()),
            vec![],
        )]);

        assert!(bridge.inject(0x2003, 0x88, b"remote"));

        let reader = crate::local::LocalPubSub::create_or_open(&name, 16, 256, false).unwrap();
        let mut buf = vec![0u8; 64];
        let (_, len) = reader
            .receive_resolved(reader.oldest_available_seq(), &mut buf)
            .unwrap();
        assert_eq!(&buf[..len], b"remote");

        bridge.pump();
        assert!(
            forwarded.lock().unwrap().is_empty(),
            "injected remote sample must not be forwarded back out"
        );
        assert!(!bridge.inject(9, 9, b"x"));
        // 16 slots * 256 B payload = 4096 B; one byte more must be refused.
        assert!(!bridge.inject(0x2003, 0x88, &vec![0u8; 4097]));
    }

    #[test]
    fn keep_all_seeds_retained_samples() {
        let forwarded: Forwarded = Arc::new(Mutex::new(Vec::new()));
        let sink = {
            let forwarded = forwarded.clone();
            move |domain: u32, topic: u64, _hosts: &[u64], _policy: RelayPolicy, data: Vec<u8>| {
                forwarded.lock().unwrap().push((domain, topic, data));
            }
        };
        let mut bridge = RingBridge::new(Box::new(sink));
        let name = format!("broker_ring_keepall_{}", std::process::id());
        let ring = crate::local::LocalPubSub::create_or_open(&name, 16, 256, true).unwrap();
        ring.publish(b"old").unwrap();

        bridge.reconcile(&[RingBridge::interest(
            0x2004,
            0x77,
            TopicKind::PubSub,
            16,
            256,
            true,
            Some(name),
            vec![],
        )]);
        bridge.pump();

        let got = forwarded.lock().unwrap().clone();
        assert_eq!(got, vec![(0x2004u32, 0x77u64, b"old".to_vec())]);
    }

    #[test]
    fn reconcile_preserves_cursor() {
        let forwarded: Forwarded = Arc::new(Mutex::new(Vec::new()));
        let sink = {
            let forwarded = forwarded.clone();
            move |domain: u32, topic: u64, _hosts: &[u64], _policy: RelayPolicy, data: Vec<u8>| {
                forwarded.lock().unwrap().push((domain, topic, data));
            }
        };
        let mut bridge = RingBridge::new(Box::new(sink));
        let name = format!("broker_ring_cursor_{}", std::process::id());
        let ring = crate::local::LocalPubSub::create_or_open(&name, 16, 256, false).unwrap();
        let interest = RingBridge::interest(
            0x2005,
            0x99,
            TopicKind::PubSub,
            16,
            256,
            false,
            Some(name),
            vec![],
        );

        bridge.reconcile(std::slice::from_ref(&interest));
        ring.publish(b"once").unwrap();
        bridge.pump();
        assert_eq!(forwarded.lock().unwrap().len(), 1);

        bridge.reconcile(&[interest]);
        bridge.pump();
        assert_eq!(
            forwarded.lock().unwrap().len(),
            1,
            "re-reconcile must not reset the cursor and re-forward samples"
        );
    }

    #[test]
    fn pump_applies_kind_host_selection() {
        type Seen = Arc<Mutex<Vec<(u32, u64, Vec<u64>)>>>;
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let sink = {
            let seen = seen.clone();
            move |domain: u32, topic: u64, hosts: &[u64], _policy: RelayPolicy, _data: Vec<u8>| {
                seen.lock().unwrap().push((domain, topic, hosts.to_vec()));
            }
        };
        let mut bridge = RingBridge::new(Box::new(sink));
        let name = format!("broker_ring_select_{}", std::process::id());
        let ring = crate::local::LocalPubSub::create_or_open(&name, 16, 256, false).unwrap();
        bridge.reconcile(&[RingBridge::interest(
            0x2006,
            0xaa,
            TopicKind::ServiceRequest,
            16,
            256,
            false,
            Some(name),
            vec![9, 3, 7],
        )]);

        ring.publish(b"req").unwrap();
        bridge.pump();

        let got = seen.lock().unwrap().clone();
        assert_eq!(
            got,
            vec![(0x2006u32, 0xaau64, vec![9u64])],
            "a service request must target exactly one host"
        );
        ring.publish(b"req2").unwrap();
        bridge.pump();
        let got = seen.lock().unwrap().clone();
        assert_eq!(got.len(), 2);
        assert_eq!(
            got[1].2,
            vec![3u64],
            "the next request rotates to another host"
        );
    }
}

#[cfg(test)]
mod topic_kind_tests {
    use super::TopicKind;

    #[test]
    fn service_request_targets_one_host_and_rotates() {
        assert_eq!(
            TopicKind::ServiceRequest.select_hosts_for_seq(&[9, 3, 7], 0),
            vec![9]
        );
        assert_eq!(
            TopicKind::ServiceRequest.select_hosts_for_seq(&[9, 3, 7], 1),
            vec![3]
        );
        assert_eq!(
            TopicKind::ServiceRequest.select_hosts_for_seq(&[9, 3, 7], 2),
            vec![7]
        );
        assert_eq!(
            TopicKind::ServiceRequest.select_hosts_for_seq(&[9, 3, 7], 3),
            vec![9],
            "requests must rotate across all matching servers without fan-out"
        );
    }

    #[test]
    fn pubsub_and_response_target_all_hosts() {
        assert_eq!(TopicKind::PubSub.select_hosts(&[9, 3, 7]), vec![9, 3, 7]);
        assert_eq!(
            TopicKind::ServiceResponse.select_hosts(&[9, 3, 7]),
            vec![9, 3, 7]
        );
    }

    #[test]
    fn service_request_selection_is_balanced() {
        let mut counts = std::collections::HashMap::new();
        for seq in 0..30u64 {
            let selected = TopicKind::ServiceRequest.select_hosts_for_seq(&[9, 3, 7], seq);
            assert_eq!(selected.len(), 1);
            *counts.entry(selected[0]).or_insert(0) += 1;
        }
        assert_eq!(counts.get(&9), Some(&10));
        assert_eq!(counts.get(&3), Some(&10));
        assert_eq!(counts.get(&7), Some(&10));
    }

    #[test]
    fn selection_handles_empty_candidates() {
        assert!(TopicKind::ServiceRequest.select_hosts(&[]).is_empty());
        assert!(TopicKind::PubSub.select_hosts(&[]).is_empty());
        assert!(TopicKind::ServiceResponse.select_hosts(&[]).is_empty());
    }
}
