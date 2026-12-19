//! Bounded outbound queues for a `(host, domain, topic)`.

use std::collections::VecDeque;

/// Default per-queue byte budget. Sample-count depth alone can pin hundreds of
/// MiB for a topic carrying large images or point clouds.
const MAX_QUEUE_BYTES: usize = 64 * 1024 * 1024;

fn configured_max_queue_bytes() -> usize {
    std::env::var("QAXON_BROKER_QUEUE_MB")
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .filter(|mb| *mb > 0)
        .map(|mb| mb.clamp(1, 4096).saturating_mul(1024 * 1024))
        .unwrap_or(MAX_QUEUE_BYTES)
}

/// Delivery policy for one topic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayPolicy {
    /// Reliable topics keep a bounded FIFO so a scheduling hiccup does not
    /// turn into a dropped sample. Best-effort topics intentionally keep only
    /// the newest sample to preserve low latency for sensor streams.
    pub reliable: bool,
    /// Keep-last depth (or 256 for keep-all), used as the FIFO capacity.
    pub depth: usize,
    /// True for a normal pub/sub topic, false for service/action synthetic
    /// topics. The broker can move small pub/sub frames onto the QUIC bulk
    /// link when the control transport is TCP, while service/action traffic
    /// stays on the lower-latency control path.
    pub pubsub: bool,
    /// Short KEEP_LAST pub/sub stream (camera, LiDAR, inference). Large
    /// reliable stream frames use a two-sample queue so a constrained link
    /// cannot accumulate seconds of stale frames, and their injections do not
    /// wait for a slow local reader. Small messages keep the normal FIFO.
    pub stream: bool,
}

impl RelayPolicy {
    pub fn capacity(self) -> usize {
        if self.reliable {
            self.depth.clamp(8, 256)
        } else {
            // A tiny FIFO absorbs scheduler jitter without turning a
            // best-effort stream into a stale backlog. Once full, the oldest
            // sample is dropped so the newest data still wins.
            8
        }
    }
}

/// Bounded FIFO for reliable topics and a short newest-wins window for
/// best-effort topics.
pub struct RelayQueue {
    pending: VecDeque<Vec<u8>>,
    capacity: usize,
    bytes: usize,
    max_bytes: usize,
    best_effort: bool,
    pubsub: bool,
    stream: bool,
}

impl RelayQueue {
    pub fn new(policy: RelayPolicy) -> Self {
        Self {
            pending: VecDeque::with_capacity(policy.capacity().min(32)),
            capacity: policy.capacity(),
            bytes: 0,
            max_bytes: configured_max_queue_bytes(),
            best_effort: !policy.reliable,
            pubsub: policy.pubsub,
            stream: policy.stream,
        }
    }

    /// Refresh the queue limits when the topic QoS changes.
    pub fn set_policy(&mut self, policy: RelayPolicy) {
        self.capacity = policy.capacity();
        self.best_effort = !policy.reliable;
        self.pubsub = policy.pubsub;
        self.stream = policy.stream;
        self.trim(0, false);
    }

    /// Frames of a short KEEP_LAST stream keep only the sample in flight and
    /// the newest pending one. Small messages on the same topic keep the full
    /// QoS FIFO so reliable control traffic is not compressed away.
    fn limit_for(&self, incoming: usize) -> usize {
        if self.stream && incoming >= crate::session::stream_frame_bytes() {
            2
        } else {
            self.capacity
        }
    }

    /// Whether a reliable non-stream sample can enter without dropping an
    /// older sample. Best-effort and large stream frames always accept and
    /// evict instead; small reliable control traffic and deep reliable topics
    /// get admission backpressure.
    pub fn can_accept(&self, incoming: usize) -> bool {
        if self.best_effort
            || !self.pubsub
            || (self.stream && incoming >= crate::session::stream_frame_bytes())
        {
            return true;
        }
        self.pending.len() < self.capacity && self.bytes + incoming <= self.max_bytes
    }

    pub fn is_best_effort(&self) -> bool {
        self.best_effort
    }

    pub fn is_pubsub(&self) -> bool {
        self.pubsub
    }

    fn trim(&mut self, incoming: usize, drop_newest: bool) {
        let limit = self.limit_for(incoming);
        while !self.pending.is_empty()
            && (self.pending.len() >= limit || self.bytes + incoming > self.max_bytes)
        {
            if drop_newest {
                if let Some(dropped) = self.pending.pop_back() {
                    self.bytes = self.bytes.saturating_sub(dropped.len());
                }
            } else if let Some(dropped) = self.pending.pop_front() {
                self.bytes = self.bytes.saturating_sub(dropped.len());
            } else {
                break;
            }
        }
    }

    pub fn push(&mut self, payload: Vec<u8>) {
        self.trim(payload.len(), false);
        self.bytes = self.bytes.saturating_add(payload.len());
        self.pending.push_back(payload);
    }

    /// Put a failed sample back at the front so a reconnect does not lose it.
    pub fn push_front(&mut self, payload: Vec<u8>) {
        self.trim(payload.len(), true);
        self.bytes = self.bytes.saturating_add(payload.len());
        self.pending.push_front(payload);
    }

    /// Put a failed batch back at the front, preserving its original order.
    pub fn push_front_batch(&mut self, batch: Vec<Vec<u8>>) {
        for payload in batch.into_iter().rev() {
            self.push_front(payload);
        }
    }

    /// Remove and return up to `max` oldest payloads.
    pub fn take_batch(&mut self, max: usize) -> Vec<Vec<u8>> {
        let count = max.min(self.pending.len());
        let batch: Vec<Vec<u8>> = self.pending.drain(..count).collect();
        self.bytes = self
            .bytes
            .saturating_sub(batch.iter().map(Vec::len).sum::<usize>());
        batch
    }

    pub fn take(&mut self) -> Option<Vec<u8>> {
        let payload = self.pending.pop_front();
        if let Some(ref payload) = payload {
            self.bytes = self.bytes.saturating_sub(payload.len());
        }
        payload
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }
}

/// Holds at most one pending payload; a newer payload replaces the older one.
/// Kept for compatibility with the original broker slot tests.
#[derive(Default)]
pub struct NewestWins {
    pending: Option<Vec<u8>>,
}

impl NewestWins {
    pub fn new() -> Self {
        Self { pending: None }
    }

    pub fn push(&mut self, payload: Vec<u8>) {
        self.pending = Some(payload);
    }

    pub fn take(&mut self) -> Option<Vec<u8>> {
        self.pending.take()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_none()
    }

    /// Store `payload` only when nothing newer is already pending. Used to
    /// retry a payload whose send failed (for example while the host link is
    /// still being established) without clobbering a newer sample.
    pub fn push_if_empty(&mut self, payload: Vec<u8>) {
        if self.pending.is_none() {
            self.pending = Some(payload);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{NewestWins, RelayPolicy, RelayQueue};

    #[test]
    fn best_effort_keeps_a_bounded_newest_window() {
        let mut q = RelayQueue::new(RelayPolicy {
            reliable: false,
            depth: 100,
            pubsub: true,
            stream: false,
        });
        for n in 0..10 {
            q.push(vec![n]);
        }
        assert_eq!(q.len(), 8);
        assert_eq!(q.take(), Some(vec![2]));
    }

    #[test]
    fn reliable_queue_preserves_burst_order_up_to_depth() {
        let mut q = RelayQueue::new(RelayPolicy {
            reliable: true,
            depth: 8,
            pubsub: true,
            stream: false,
        });
        for n in 0..8 {
            q.push(vec![n]);
        }
        let batch = q.take_batch(4);
        assert_eq!(batch, vec![vec![0], vec![1], vec![2], vec![3]]);
        assert_eq!(q.take(), Some(vec![4]));
    }

    #[test]
    fn reliable_non_stream_queue_reports_full() {
        let mut q = RelayQueue::new(RelayPolicy {
            reliable: true,
            depth: 8,
            pubsub: true,
            stream: false,
        });
        for _ in 0..8 {
            q.push(vec![0u8; 64]);
        }
        assert!(!q.can_accept(64));
    }

    #[test]
    fn large_stream_frames_bypass_admission() {
        let mut q = RelayQueue::new(RelayPolicy {
            reliable: true,
            depth: 8,
            pubsub: true,
            stream: true,
        });
        for _ in 0..8 {
            q.push(vec![0u8; 4096]);
        }
        assert!(q.can_accept(4096));
    }

    #[test]
    fn large_stream_frames_keep_only_the_newest() {
        let mut q = RelayQueue::new(RelayPolicy {
            reliable: true,
            depth: 10,
            pubsub: true,
            stream: true,
        });
        for n in 0..6u8 {
            q.push(vec![n; 4096]);
        }
        assert_eq!(q.len(), 2);
        assert_eq!(q.take(), Some(vec![4; 4096]));
        assert_eq!(q.take(), Some(vec![5; 4096]));
    }

    #[test]
    fn reliable_queue_drops_oldest_when_full() {
        let mut q = RelayQueue::new(RelayPolicy {
            reliable: true,
            depth: 8,
            pubsub: true,
            stream: false,
        });
        for n in 0..10 {
            q.push(vec![n]);
        }
        assert_eq!(q.len(), 8);
        assert_eq!(q.take(), Some(vec![2]));
    }

    #[test]
    fn failed_sample_can_be_retried_at_the_front() {
        let mut q = RelayQueue::new(RelayPolicy {
            reliable: true,
            depth: 8,
            pubsub: true,
            stream: false,
        });
        q.push(vec![2]);
        q.push_front(vec![1]);
        assert_eq!(q.take(), Some(vec![1]));
        assert_eq!(q.take(), Some(vec![2]));
    }

    #[test]
    fn keeps_only_the_newest_sample() {
        let mut q = NewestWins::new();
        q.push(vec![1]);
        q.push(vec![2]);
        q.push(vec![3]);
        assert_eq!(q.take(), Some(vec![3]));
        assert_eq!(q.take(), None);
    }

    #[test]
    fn take_clears_pending() {
        let mut q = NewestWins::new();
        q.push(vec![9]);
        assert_eq!(q.take(), Some(vec![9]));
        assert!(q.is_empty());
    }

    #[test]
    fn push_if_empty_preserves_newer_pending() {
        let mut q = NewestWins::new();
        q.push(vec![2]);
        q.push_if_empty(vec![1]);
        assert_eq!(q.take(), Some(vec![2]));
        q.push_if_empty(vec![7]);
        assert_eq!(q.take(), Some(vec![7]));
    }
}
