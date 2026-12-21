use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64};

pub use crate::qos::*;

pub type NodeId = u64;
pub type TopicHash = u64;
pub type SequenceNumber = u64;
pub type ServiceId = u64;

pub fn service_request_topic(service_id: ServiceId) -> TopicHash {
    service_id ^ 0x52655100
}

pub fn service_response_topic(service_id: ServiceId) -> TopicHash {
    service_id ^ 0x52657300
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AclDirection {
    Publish,
    Subscribe,
}

pub fn fxhash(s: &str) -> u64 {
    let mut h: u64 = 0;
    for b in s.bytes() {
        h = h.rotate_left(5) ^ h.rotate_right(7);
        h = h.wrapping_add(b as u64);
    }
    h
}

#[inline]
fn gid_mix(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h = h.rotate_left(5) ^ h.rotate_right(7);
        h = h.wrapping_add(u64::from(b));
    }
    h
}

/// Build a 16-byte endpoint GID without allocating. This runs for every
/// publish that does not pass an explicit GID; the old implementation built
/// two formatted Strings per call.
pub fn make_gid(prefix: &str, node_id: u64, topic_hash: u64) -> [u8; 16] {
    let low = gid_mix(
        gid_mix(
            gid_mix(gid_mix(0, prefix.as_bytes()), b"_"),
            &node_id.to_le_bytes(),
        ),
        &topic_hash.to_le_bytes(),
    );
    let high = gid_mix(
        gid_mix(low ^ 0x9e37_79b9_7f4a_7c15, b"high"),
        &topic_hash.to_le_bytes(),
    );
    ((high as u128) << 64 | low as u128).to_le_bytes()
}

/// Build a 16-byte endpoint GID that also incorporates a per-session endpoint
/// sequence. Multiple publishers or subscriptions on one topic in one process
/// must report distinct GIDs in graph introspection and message metadata.
pub fn make_gid_with_seq(prefix: &str, node_id: u64, topic_hash: u64, seq: u64) -> [u8; 16] {
    if seq == 0 {
        return make_gid(prefix, node_id, topic_hash);
    }
    let base = make_gid(prefix, node_id, topic_hash);
    let low = gid_mix(
        u64::from_le_bytes(base[..8].try_into().unwrap()),
        &seq.to_le_bytes(),
    );
    let high = gid_mix(
        u64::from_le_bytes(base[8..].try_into().unwrap()),
        &seq.to_le_bytes(),
    );
    ((high as u128) << 64 | low as u128).to_le_bytes()
}

/// Per-endpoint DDS partition and static data-tag metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DdsEndpointMetadata {
    pub partitions: Vec<String>,
    pub data_tags: HashMap<String, String>,
}

impl Default for DdsEndpointMetadata {
    fn default() -> Self {
        Self {
            partitions: vec![String::new()],
            data_tags: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PublisherEntity {
    pub topic_name: String,
    pub topic_type: String,
    pub topic_hash: TopicHash,
    pub node_id: NodeId,
    pub node_name: String,
    pub node_namespace: String,
    pub qos: QosProfile,
    pub gid: [u8; 16],
    pub dds: DdsEndpointMetadata,
}

#[derive(Debug, Clone)]
pub struct SubscriptionEntity {
    pub topic_name: String,
    pub topic_type: String,
    pub topic_hash: TopicHash,
    pub node_id: NodeId,
    pub node_name: String,
    pub node_namespace: String,
    pub qos: QosProfile,
    pub gid: [u8; 16],
    pub dds: DdsEndpointMetadata,
}

#[derive(Debug, Clone)]
pub struct ServiceEntity {
    pub service_name: String,
    pub service_type: String,
    pub service_id: ServiceId,
    pub node_id: NodeId,
    pub node_name: String,
    pub node_namespace: String,
}

#[derive(Debug, Clone)]
pub struct ClientEntity {
    pub service_name: String,
    pub service_type: String,
    pub client_id: u64,
    pub node_id: NodeId,
    pub node_name: String,
    pub node_namespace: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditDirection {
    Send,
    Recv,
}

pub const MAX_RING_READERS: usize = 32;
pub const MAX_RING_ENCLAVE_LEN: usize = 256;

/// One subscription's cursor in a shared ring.
///
/// Readers publish their own cursor here so a reliable writer can wait for the
/// slowest live reader, not just the fastest one. Stale entries are reaped by
/// `wait_for_space` after `READER_STALE_SECS` without a read.
#[derive(Debug, Default)]
pub struct RingReaderSlot {
    pub id: AtomicU64,
    pub cursor: AtomicU64,
    pub last_seen_secs: AtomicU64,
}

/// Shared-memory ring layout version. Bump when the header/metadata/payload
/// layout changes; stale segments are recreated instead of misread.
pub const RING_LAYOUT_VERSION: u32 = 8;
/// Maximum canonical per-sample data-tag map encoded size.
pub const MAX_SAMPLE_TAGS_LEN: usize = 256;
pub const MAX_SAMPLE_TAGS: usize = 16;
pub const RING_CRYPTO_NONE: u32 = 0;
pub const RING_CRYPTO_ENCRYPT: u32 = 1;
pub const RING_CRYPTO_SIGN: u32 = 2;
pub const RING_CIPHER_DEFAULT: u32 = 0;
pub const RING_CIPHER_AES256GCM: u32 = 1;
pub const RING_CIPHER_CHACHA20POLY1305: u32 = 2;

pub const SOURCE_QOS_VALID: u8 = 0x80;
pub const SOURCE_QOS_RELIABLE: u8 = 0x01;
pub const SOURCE_QOS_TRANSIENT_LOCAL: u8 = 0x02;
pub const SOURCE_QOS_LIVELINESS_SHIFT: u8 = 2;
pub const SOURCE_QOS_LIVELINESS_MASK: u8 = 0x03;

/// Compact offered-QoS metadata stored with a ring sample so same-host
/// subscribers can reject samples from incompatible publishers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SourceQos {
    pub tag: u8,
    pub deadline_ns: u64,
    pub lifespan_ns: u64,
    pub lease_ns: u64,
}

fn duration_ns_or_max(duration: Option<std::time::Duration>) -> u64 {
    match duration {
        None => u64::MAX,
        Some(d) => d.as_nanos().min(u64::MAX as u128) as u64,
    }
}

impl SourceQos {
    pub fn from_qos_profile(qos: &QosProfile) -> Self {
        let mut tag = SOURCE_QOS_VALID;
        if qos.reliability == Reliability::Reliable {
            tag |= SOURCE_QOS_RELIABLE;
        }
        if qos.durability == Durability::TransientLocal {
            tag |= SOURCE_QOS_TRANSIENT_LOCAL;
        }
        let liveliness = match qos.liveliness {
            Liveliness::ManualByParticipant => 1u8,
            Liveliness::ManualByTopic => 2u8,
            Liveliness::Automatic | Liveliness::Unknown => 0u8,
        };
        tag |= (liveliness & SOURCE_QOS_LIVELINESS_MASK) << SOURCE_QOS_LIVELINESS_SHIFT;
        Self {
            tag,
            deadline_ns: duration_ns_or_max(qos.deadline),
            lifespan_ns: duration_ns_or_max(qos.lifespan),
            lease_ns: duration_ns_or_max(qos.liveliness_lease_duration),
        }
    }

    pub fn is_compatible_with(&self, subscription: &QosProfile) -> bool {
        if (self.tag & SOURCE_QOS_VALID) == 0 {
            return true;
        }
        if subscription.reliability == Reliability::Reliable
            && (self.tag & SOURCE_QOS_RELIABLE) == 0
        {
            return false;
        }
        if subscription.durability == Durability::TransientLocal
            && (self.tag & SOURCE_QOS_TRANSIENT_LOCAL) == 0
        {
            return false;
        }
        let offered_liveliness =
            (self.tag >> SOURCE_QOS_LIVELINESS_SHIFT) & SOURCE_QOS_LIVELINESS_MASK;
        let requested_liveliness = match subscription.liveliness {
            Liveliness::ManualByParticipant => 1u8,
            Liveliness::ManualByTopic => 2u8,
            Liveliness::Automatic | Liveliness::Unknown => 0u8,
        };
        if offered_liveliness < requested_liveliness {
            return false;
        }
        // Deadline and liveliness lease are offered <= requested; lifespan is
        // offered >= requested. Infinite is represented by u64::MAX.
        if self.deadline_ns > duration_ns_or_max(subscription.deadline) {
            return false;
        }
        if self.lease_ns > duration_ns_or_max(subscription.liveliness_lease_duration) {
            return false;
        }
        if self.lifespan_ns < duration_ns_or_max(subscription.lifespan) {
            return false;
        }
        true
    }
}

/// Per-slot metadata kept in a separate array so the payload region is one
/// contiguous byte range. The fixed 56-byte logical metadata record (timestamp,
/// source QoS, publisher GID) is stored as seven 64-bit words and encrypted
/// with the ring key; `seq` and `len` remain structural atomics needed by the
/// lock-free reader/writer algorithms.
pub const SLOT_META_WORDS: usize = 7;

#[derive(Debug)]
#[repr(C)]
pub struct SlotMeta {
    pub seq: AtomicU64,
    pub len: AtomicU32,
    pub _padding: u32,
    /// Encrypted (or plaintext when encryption is disabled) fixed-size metadata
    /// record, split into atomic words for lock-free publication.
    pub meta0: AtomicU64,
    pub meta1: AtomicU64,
    pub meta2: AtomicU64,
    pub meta3: AtomicU64,
    pub meta4: AtomicU64,
    pub meta5: AtomicU64,
    pub meta6: AtomicU64,
    /// Per-sample AEAD nonce and authentication tag for encrypted SHM payloads.
    pub nonce_lo: AtomicU64,
    pub nonce_hi: AtomicU32,
    pub tag_lo: AtomicU64,
    pub tag_hi: AtomicU64,
    /// Separate nonce/tag for the encrypted slot metadata record.
    pub meta_nonce_lo: AtomicU64,
    pub meta_nonce_hi: AtomicU32,
    pub meta_tag_lo: AtomicU64,
    pub meta_tag_hi: AtomicU64,
    /// Per-sample DDS data-tag map length, nonce/tag, and protected bytes.
    pub sample_tags_len: AtomicU32,
    pub _sample_tags_padding: u32,
    pub sample_tags_nonce_lo: AtomicU64,
    pub sample_tags_nonce_hi: AtomicU32,
    pub _sample_tags_padding2: u32,
    pub sample_tags_tag_lo: AtomicU64,
    pub sample_tags_tag_hi: AtomicU64,
    pub sample_tags_cipher: [u8; MAX_SAMPLE_TAGS_LEN],
}

impl Default for SlotMeta {
    fn default() -> Self {
        Self {
            seq: AtomicU64::new(0),
            len: AtomicU32::new(0),
            _padding: 0,
            meta0: AtomicU64::new(0),
            meta1: AtomicU64::new(0),
            meta2: AtomicU64::new(0),
            meta3: AtomicU64::new(0),
            meta4: AtomicU64::new(0),
            meta5: AtomicU64::new(0),
            meta6: AtomicU64::new(0),
            nonce_lo: AtomicU64::new(0),
            nonce_hi: AtomicU32::new(0),
            tag_lo: AtomicU64::new(0),
            tag_hi: AtomicU64::new(0),
            meta_nonce_lo: AtomicU64::new(0),
            meta_nonce_hi: AtomicU32::new(0),
            meta_tag_lo: AtomicU64::new(0),
            meta_tag_hi: AtomicU64::new(0),
            sample_tags_len: AtomicU32::new(0),
            _sample_tags_padding: 0,
            sample_tags_nonce_lo: AtomicU64::new(0),
            sample_tags_nonce_hi: AtomicU32::new(0),
            _sample_tags_padding2: 0,
            sample_tags_tag_lo: AtomicU64::new(0),
            sample_tags_tag_hi: AtomicU64::new(0),
            sample_tags_cipher: [0u8; MAX_SAMPLE_TAGS_LEN],
        }
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct RingBufferHeader {
    pub capacity: u32,
    /// Payload bytes per slot (no per-slot header).
    pub slot_size: u32,
    pub layout_version: AtomicU32,
    /// Byte offset from the header base to the payload region.
    pub data_offset: u32,
    pub write_index: AtomicU64,
    pub read_index: AtomicU64,
    /// First sequence a real reader has consumed. Unlike `read_index`, this is
    /// never advanced by writer-side eviction, so reliable backpressure can
    /// distinguish a slow consumer from a ring with no consumer at all.
    pub consumer_index: AtomicU64,
    pub epoch: AtomicU64,
    /// SHA-256 identifier of the ring payload encryption key; all zeroes only
    /// when `QAXON_SHM_ENCRYPTION=0` explicitly disabled encryption.
    pub encryption_key_id: [u8; 32],
    /// Ring payload protection mode (`RING_CRYPTO_*`) and cipher
    /// (`RING_CIPHER_*`). Legacy rings use encrypt/default.
    pub crypto_mode: u32,
    pub crypto_cipher: u32,
    /// AEAD nonce/tag for the encrypted creator metadata:
    /// `[direction u8][enclave path, zero-padded]` stored in `creator_cipher`.
    pub creator_nonce: [u8; 12],
    pub creator_tag: [u8; 16],
    pub creator_cipher: [u8; MAX_RING_ENCLAVE_LEN],
    /// Per-reader cursors. `id == 0` marks a free slot.
    pub readers: [RingReaderSlot; MAX_RING_READERS],
}

#[derive(Debug, Clone)]
pub struct SubscriptionHandle {
    pub topic_hash: TopicHash,
    pub shm_path: String,
    pub ring_buf: *mut RingBufferHeader,
    pub data_ptr: *mut u8,
    pub eventfd: std::os::fd::RawFd,
    pub initial_seq: u64,
    /// Per-subscription reader cursor token (0 when not registered).
    pub reader_token: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_source_qos_filters_incompatible_subscriptions() {
        let reliable_volatile = QosProfile::default_command();
        let source = SourceQos::from_qos_profile(&reliable_volatile);
        assert!(source.is_compatible_with(&reliable_volatile));

        let mut best_effort_sub = reliable_volatile;
        best_effort_sub.reliability = Reliability::BestEffort;
        assert!(source.is_compatible_with(&best_effort_sub));

        let best_effort_pub = QosProfile::default_sensor();
        let best_source = SourceQos::from_qos_profile(&best_effort_pub);
        assert!(!best_source.is_compatible_with(&reliable_volatile));

        let mut transient_sub = reliable_volatile;
        transient_sub.durability = Durability::TransientLocal;
        assert!(!source.is_compatible_with(&transient_sub));

        let mut transient_pub = reliable_volatile;
        transient_pub.durability = Durability::TransientLocal;
        let tl_source = SourceQos::from_qos_profile(&transient_pub);
        assert!(tl_source.is_compatible_with(&transient_sub));

        let mut deadline_sub = reliable_volatile;
        deadline_sub.deadline = Some(std::time::Duration::from_millis(50));
        assert!(!source.is_compatible_with(&deadline_sub));
        let mut deadline_pub = reliable_volatile;
        deadline_pub.deadline = Some(std::time::Duration::from_millis(25));
        assert!(SourceQos::from_qos_profile(&deadline_pub).is_compatible_with(&deadline_sub));

        let mut manual_sub = reliable_volatile;
        manual_sub.liveliness = Liveliness::ManualByTopic;
        assert!(!source.is_compatible_with(&manual_sub));

        let mut finite_lifespan_pub = reliable_volatile;
        finite_lifespan_pub.lifespan = Some(std::time::Duration::from_millis(100));
        let mut long_lifespan_sub = reliable_volatile;
        long_lifespan_sub.lifespan = Some(std::time::Duration::from_millis(500));
        assert!(!SourceQos::from_qos_profile(&finite_lifespan_pub)
            .is_compatible_with(&long_lifespan_sub));
    }

    #[test]
    fn test_entity_types() {
        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            std::mem::size_of::<SlotMeta>(),
            432,
            "layout v8 per-slot metadata budget is documented as 432 bytes"
        );
        let pub_entity = PublisherEntity {
            topic_name: "/cmd_vel".to_string(),
            topic_type: "geometry_msgs/msg/Twist".to_string(),
            topic_hash: 0xdeadbeef,
            node_id: 42,
            node_name: "cmd_node".to_string(),
            node_namespace: "/".to_string(),
            qos: QosProfile::default_sensor(),
            gid: [0u8; 16],
            dds: DdsEndpointMetadata::default(),
        };
        assert_eq!(pub_entity.topic_name, "/cmd_vel");
        assert_eq!(pub_entity.topic_type, "geometry_msgs/msg/Twist");
        assert_eq!(pub_entity.topic_hash, 0xdeadbeef);

        let sub_entity = SubscriptionEntity {
            topic_name: "/odom".to_string(),
            topic_type: "nav_msgs/msg/Odometry".to_string(),
            topic_hash: 0xcafe,
            node_id: 43,
            node_name: "odom_node".to_string(),
            node_namespace: "/nav".to_string(),
            qos: QosProfile::default_sensor(),
            gid: [0u8; 16],
            dds: DdsEndpointMetadata::default(),
        };
        assert_eq!(sub_entity.node_id, 43);
        assert_eq!(sub_entity.node_name, "odom_node");
        assert_eq!(sub_entity.topic_type, "nav_msgs/msg/Odometry");

        let svc_entity = ServiceEntity {
            service_name: "/spawn".to_string(),
            service_type: "std_srvs/srv/Empty".to_string(),
            service_id: 0x5e51563,
            node_id: 44,
            node_name: "spawn_node".to_string(),
            node_namespace: "/".to_string(),
        };
        assert_eq!(svc_entity.service_name, "/spawn");

        assert_eq!(AuditDirection::Send, AuditDirection::Send);
        assert_ne!(AuditDirection::Send, AuditDirection::Recv);
    }
}
