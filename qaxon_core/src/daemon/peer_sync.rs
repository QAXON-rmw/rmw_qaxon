use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::Duration;

use quinn::SendStream;

use crate::daemon::discovery_shm::{
    futex_wake, node_published_topics, node_subscribed_topics, MatchEntry, NodeTableEntry,
    ShmDiscovery, TopicEntry, MAX_DDS_DATA_TAGS, MAX_DDS_PARTITIONS, MAX_ENCLAVE_LEN, MAX_MATCHES,
    MAX_NODE_NAME_LEN, MAX_NODE_NS_LEN, MAX_QUIC_ADDRS, MAX_TOPICS_PER_NODE, MAX_TOPIC_NAME_LEN,
    MAX_TOPIC_TYPE_LEN,
};

pub const PEER_HEARTBEAT_MS: u64 = 10000;
pub const PEER_TIMEOUT_MS: u64 = 30000;

// Decoder allocation caps. Sync payloads are read with a 1 MiB wire ceiling
// (read_to_end(1048576)); count fields are validated against the remaining
// buffer and this ceiling before any Vec::with_capacity so a hostile peer
// cannot turn a 4-byte 0xFFFFFFFF length field into an unbounded allocation
// (allocator abort). The record sizes below are deliberately conservative
// lower bounds of what a single record occupies on the wire.
const SYNC_PAYLOAD_CAP: usize = 1048576;
// Minimum bytes a well-formed record can occupy on the wire. These must match
// the decoder layout below; understating them lets a peer claim a huge record
// count and force a large `Vec::with_capacity` from a tiny payload.
const MIN_NODE_RECORD_BYTES: usize = 30;
const MIN_TOPIC_RECORD_BYTES: usize = 60;
const MAX_SYNC_RECORDS: usize = SYNC_PAYLOAD_CAP / MIN_NODE_RECORD_BYTES;

// Sync message types
const MSG_SYNC_REQUEST: u8 = 0x01;
const MSG_SYNC_RESPONSE: u8 = 0x02;
const MSG_PING: u8 = 0x04;
const MSG_PONG: u8 = 0x05;

/// Versioned graph-sync frame. Carries the sender daemon id and a monotonic
/// sequence number so a record cannot be replayed or attributed to another
/// connection identity.
pub const SYNC_FRAME_MAGIC: &[u8; 8] = b"QXSYNC03";
const SYNC_FRAME_REQUEST: u8 = 1;
const SYNC_FRAME_RESPONSE: u8 = 2;
const SYNC_FRAME_HEADER_LEN: usize = 8 + 1 + 4 + 8 + 8;

#[derive(Debug, Clone)]
pub struct PeerTopicInfo {
    pub hash: u64,
    pub type_hash: u64,
    pub qos_reliability: u8,
    pub qos_durability: u8,
    pub qos_history_kind: u8,
    pub qos_history_depth: i32,
    pub qos_deadline_sec: u32,
    pub qos_deadline_nsec: u32,
    pub qos_lifespan_sec: u32,
    pub qos_lifespan_nsec: u32,
    pub qos_liveliness: u8,
    pub qos_liveliness_lease_sec: u32,
    pub qos_liveliness_lease_nsec: u32,
    pub name: String,
    pub topic_type: String,
    pub node_name: String,
    pub node_namespace: String,
    pub gid: [u8; 16],
    /// Per-endpoint DDS named partitions.
    pub partitions: Vec<String>,
    /// Per-endpoint static DDS data tags (name, value).
    pub data_tags: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct PeerNodeInfo {
    pub node_id: u64,
    pub domain_id: u32,
    pub published_topics: Vec<PeerTopicInfo>,
    pub subscribed_topics: Vec<PeerTopicInfo>,
    pub quic_port: u16,
    pub quic_addrs: Vec<[u8; 4]>,
    pub node_name: String,
    pub node_namespace: String,
    pub node_enclave: String,
}

#[derive(Debug)]
pub struct PeerConnection {
    pub daemon_id: u64,
    pub connection: quinn::Connection,
    pub last_heartbeat: std::time::Instant,
}

impl PeerConnection {
    pub fn is_stale(&self, timeout: Duration) -> bool {
        self.last_heartbeat.elapsed() > timeout
    }
}

fn topic_entry_to_peer_info(
    t: &TopicEntry,
    default_node_name: &str,
    default_node_namespace: &str,
) -> PeerTopicInfo {
    let name_end = t
        .topic_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(MAX_TOPIC_NAME_LEN);
    let type_end = t
        .topic_type
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(MAX_TOPIC_TYPE_LEN);
    let name = std::str::from_utf8(&t.topic_name[..name_end])
        .unwrap_or("")
        .to_string();
    let topic_type = std::str::from_utf8(&t.topic_type[..type_end])
        .unwrap_or("")
        .to_string();
    let node_name_end = t
        .node_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(MAX_NODE_NAME_LEN);
    let topic_node_name =
        std::str::from_utf8(&t.node_name[..node_name_end]).unwrap_or(default_node_name);
    let node_ns_end = t
        .node_namespace
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(MAX_NODE_NS_LEN);
    let topic_node_namespace =
        std::str::from_utf8(&t.node_namespace[..node_ns_end]).unwrap_or(default_node_namespace);
    PeerTopicInfo {
        hash: t.hash,
        type_hash: t.type_hash,
        qos_reliability: t.qos_reliability,
        qos_durability: t.qos_durability,
        qos_history_kind: t.qos_history_kind,
        qos_history_depth: t.qos_history_depth,
        qos_deadline_sec: t.qos_deadline_sec,
        qos_deadline_nsec: t.qos_deadline_nsec,
        qos_lifespan_sec: t.qos_lifespan_sec,
        qos_lifespan_nsec: t.qos_lifespan_nsec,
        qos_liveliness: t.qos_liveliness,
        qos_liveliness_lease_sec: t.qos_liveliness_lease_sec,
        qos_liveliness_lease_nsec: t.qos_liveliness_lease_nsec,
        name,
        topic_type,
        node_name: if topic_node_name.is_empty() {
            default_node_name.to_string()
        } else {
            topic_node_name.to_string()
        },
        node_namespace: if topic_node_namespace.is_empty() {
            default_node_namespace.to_string()
        } else {
            topic_node_namespace.to_string()
        },
        gid: t.gid,
        partitions: t.dds_partition_list(),
        data_tags: {
            let mut tags: Vec<(String, String)> = t.dds_tag_map().into_iter().collect();
            tags.sort_by(|left, right| left.0.cmp(&right.0));
            tags
        },
    }
}

/// Build a NodeInfo from a NodeTableEntry for sync transmission
pub fn node_entry_to_info(
    entry: &NodeTableEntry,
    node_name: &str,
    node_namespace: &str,
) -> PeerNodeInfo {
    let published_topics: Vec<PeerTopicInfo> = entry.published_topics[..entry.inline_pub_count()]
        .iter()
        .map(|t| topic_entry_to_peer_info(t, node_name, node_namespace))
        .collect();
    let subscribed_topics: Vec<PeerTopicInfo> = entry.subscribed_topics[..entry.inline_sub_count()]
        .iter()
        .map(|t| topic_entry_to_peer_info(t, node_name, node_namespace))
        .collect();
    PeerNodeInfo {
        node_id: entry.node_id,
        domain_id: entry.domain_id,
        published_topics,
        subscribed_topics,
        quic_port: entry.quic_port,
        quic_addrs: entry.quic_addrs[..(entry.quic_addr_count as usize).min(MAX_QUIC_ADDRS)]
            .to_vec(),
        node_name: node_name.to_string(),
        node_namespace: node_namespace.to_string(),
        node_enclave: {
            let end = entry
                .node_enclave
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(MAX_ENCLAVE_LEN);
            let value = std::str::from_utf8(&entry.node_enclave[..end]).unwrap_or("/");
            if value.is_empty() {
                "/".to_string()
            } else {
                value.to_string()
            }
        },
    }
}

/// Collect all active nodes for a given domain from the SHM node table
pub fn collect_domain_nodes(shm: &ShmDiscovery, domain_id: u32) -> Vec<PeerNodeInfo> {
    use crate::daemon::discovery_shm::{is_process_alive, MAX_NODE_NAME_LEN, MAX_NODE_NS_LEN};
    let table = shm.node_table();
    let mut nodes = Vec::new();
    for (idx, entry) in table.iter().enumerate() {
        let state = entry.state.load(Ordering::Acquire);
        if state != 2 {
            continue;
        }
        if entry.is_overflow() {
            continue;
        }
        if entry.domain_id != domain_id {
            continue;
        }
        if entry.daemon_origin != 0 {
            continue;
        }
        if entry.pid > 0 && !is_process_alive(entry.pid, entry.proc_starttime) {
            continue;
        }
        let name_end = entry
            .node_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(MAX_NODE_NAME_LEN);
        let ns_end = entry
            .node_namespace
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(MAX_NODE_NS_LEN);
        let enclave_end = entry
            .node_enclave
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(MAX_ENCLAVE_LEN);
        let name = std::str::from_utf8(&entry.node_name[..name_end]).unwrap_or("");
        let ns = std::str::from_utf8(&entry.node_namespace[..ns_end]).unwrap_or("/");
        let enclave = std::str::from_utf8(&entry.node_enclave[..enclave_end]).unwrap_or("/");
        let published_topics = node_published_topics(table, idx)
            .map(|t| topic_entry_to_peer_info(t, name, ns))
            .collect();
        let subscribed_topics = node_subscribed_topics(table, idx)
            .map(|t| topic_entry_to_peer_info(t, name, ns))
            .collect();
        nodes.push(PeerNodeInfo {
            node_id: entry.node_id,
            domain_id: entry.domain_id,
            published_topics,
            subscribed_topics,
            quic_port: entry.quic_port,
            quic_addrs: entry.quic_addrs[..(entry.quic_addr_count as usize).min(MAX_QUIC_ADDRS)]
                .to_vec(),
            node_name: name.to_string(),
            node_namespace: ns.to_string(),
            node_enclave: if enclave.is_empty() {
                "/".to_string()
            } else {
                enclave.to_string()
            },
        });
    }
    nodes
}

// ── Serialization ──────────────────────────────────────────────────

pub fn encode_sync_request(domain_id: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(5);
    buf.push(MSG_SYNC_REQUEST);
    buf.extend(&domain_id.to_le_bytes());
    buf
}

pub fn encode_sync_request_with_nodes(
    domain_id: u32,
    daemon_id: u64,
    nodes: &[PeerNodeInfo],
) -> Vec<u8> {
    let mut buf = encode_sync_request(domain_id);
    buf.extend(&daemon_id.to_le_bytes());
    buf.extend(encode_sync_response(domain_id, nodes));
    buf
}

pub fn decode_sync_request(buf: &[u8]) -> Result<u32, &'static str> {
    if buf.len() < 5 || buf[0] != MSG_SYNC_REQUEST {
        return Err("bad sync request");
    }
    Ok(u32::from_le_bytes(buf[1..5].try_into().unwrap()))
}

/// Return the daemon identity carried by a graph push without decoding its
/// node payload. Legacy five-byte requests do not carry an identity.
pub fn sync_request_daemon_id(buf: &[u8]) -> Result<Option<u64>, &'static str> {
    if buf.len() < 5 || buf[0] != MSG_SYNC_REQUEST {
        return Err("bad sync request");
    }
    if buf.len() == 5 {
        return Ok(None);
    }
    if buf.len() < 13 {
        return Err("truncated sync request daemon id");
    }
    Ok(Some(u64::from_le_bytes(buf[5..13].try_into().unwrap())))
}

pub fn decode_sync_request_push(
    buf: &[u8],
) -> Result<Option<(u64, Vec<PeerNodeInfo>)>, &'static str> {
    if buf.len() == 5 {
        return Ok(None);
    }
    if buf.len() < 14 || buf[0] != MSG_SYNC_REQUEST {
        return Err("bad sync request push");
    }
    let daemon_id = u64::from_le_bytes(buf[5..13].try_into().unwrap());
    let (_domain_id, nodes) = decode_sync_response(&buf[13..])?;
    Ok(Some((daemon_id, nodes)))
}

fn encode_node(buf: &mut Vec<u8>, node: &PeerNodeInfo) {
    buf.extend(&node.node_id.to_le_bytes());
    buf.extend(&node.domain_id.to_le_bytes());
    let name_bytes = node.node_name.as_bytes();
    buf.extend(&(name_bytes.len() as u16).to_le_bytes());
    buf.extend(name_bytes);
    let ns_bytes = node.node_namespace.as_bytes();
    buf.extend(&(ns_bytes.len() as u16).to_le_bytes());
    buf.extend(ns_bytes);
    let enclave_bytes = node.node_enclave.as_bytes();
    buf.extend(&(enclave_bytes.len() as u16).to_le_bytes());
    buf.extend(enclave_bytes);
    let pub_count = node.published_topics.len() as u32;
    buf.extend(&pub_count.to_le_bytes());
    for topic in &node.published_topics {
        encode_topic(buf, topic);
    }
    let sub_count = node.subscribed_topics.len() as u32;
    buf.extend(&sub_count.to_le_bytes());
    for topic in &node.subscribed_topics {
        encode_topic(buf, topic);
    }
    buf.extend(&node.quic_port.to_le_bytes());
    let addr_count = node.quic_addrs.len() as u32;
    buf.extend(&addr_count.to_le_bytes());
    for addr in &node.quic_addrs {
        buf.extend(addr);
    }
}

fn encode_topic(buf: &mut Vec<u8>, topic: &PeerTopicInfo) {
    buf.extend(&topic.hash.to_le_bytes());
    buf.extend(&topic.type_hash.to_le_bytes());
    buf.push(topic.qos_reliability);
    buf.push(topic.qos_durability);
    buf.push(topic.qos_history_kind);
    buf.extend(&topic.qos_history_depth.to_le_bytes());
    buf.extend(&topic.qos_deadline_sec.to_le_bytes());
    buf.extend(&topic.qos_deadline_nsec.to_le_bytes());
    buf.extend(&topic.qos_lifespan_sec.to_le_bytes());
    buf.extend(&topic.qos_lifespan_nsec.to_le_bytes());
    buf.push(topic.qos_liveliness);
    buf.extend(&topic.qos_liveliness_lease_sec.to_le_bytes());
    buf.extend(&topic.qos_liveliness_lease_nsec.to_le_bytes());
    let tn = topic.name.as_bytes();
    buf.extend(&(tn.len() as u16).to_le_bytes());
    buf.extend(tn);
    let tt = topic.topic_type.as_bytes();
    buf.extend(&(tt.len() as u16).to_le_bytes());
    buf.extend(tt);
    let nn = topic.node_name.as_bytes();
    buf.extend(&(nn.len() as u16).to_le_bytes());
    buf.extend(nn);
    let ns = topic.node_namespace.as_bytes();
    buf.extend(&(ns.len() as u16).to_le_bytes());
    buf.extend(ns);
    buf.extend(topic.gid);
    let partitions = &topic.partitions;
    let partition_count = partitions.len().min(MAX_DDS_PARTITIONS) as u16;
    buf.extend(partition_count.to_le_bytes());
    for partition in partitions.iter().take(partition_count as usize) {
        let bytes = partition.as_bytes();
        let len = bytes.len().min(u16::MAX as usize);
        buf.extend(&(len as u16).to_le_bytes());
        buf.extend(&bytes[..len]);
    }
    let data_tags = &topic.data_tags;
    let tag_count = data_tags.len().min(MAX_DDS_DATA_TAGS) as u16;
    buf.extend(tag_count.to_le_bytes());
    for (name, value) in data_tags.iter().take(tag_count as usize) {
        let name_bytes = name.as_bytes();
        let value_bytes = value.as_bytes();
        let name_len = name_bytes.len().min(u16::MAX as usize);
        let value_len = value_bytes.len().min(u16::MAX as usize);
        buf.extend(&(name_len as u16).to_le_bytes());
        buf.extend(&name_bytes[..name_len]);
        buf.extend(&(value_len as u16).to_le_bytes());
        buf.extend(&value_bytes[..value_len]);
    }
}

#[derive(Debug, Clone)]
pub struct SyncRequestFrame {
    pub domain_id: u32,
    pub sender_daemon_id: u64,
    pub sequence: u64,
    pub nodes: Vec<PeerNodeInfo>,
}

#[derive(Debug, Clone)]
pub struct SyncResponseFrame {
    pub domain_id: u32,
    pub sender_daemon_id: u64,
    pub sequence: u64,
    pub nodes: Vec<PeerNodeInfo>,
}

fn encode_sync_frame(
    kind: u8,
    domain_id: u32,
    sender_daemon_id: u64,
    sequence: u64,
    nodes: &[PeerNodeInfo],
) -> Vec<u8> {
    let body = encode_sync_response(domain_id, nodes);
    if body.len() > SYNC_PAYLOAD_CAP {
        return Vec::new();
    }
    let mut buf = Vec::with_capacity(SYNC_FRAME_HEADER_LEN + body.len());
    buf.extend_from_slice(SYNC_FRAME_MAGIC);
    buf.push(kind);
    buf.extend_from_slice(&domain_id.to_le_bytes());
    buf.extend_from_slice(&sender_daemon_id.to_le_bytes());
    buf.extend_from_slice(&sequence.to_le_bytes());
    buf.extend_from_slice(&body);
    buf
}

pub fn encode_sync_request_frame(
    domain_id: u32,
    sender_daemon_id: u64,
    sequence: u64,
    nodes: &[PeerNodeInfo],
) -> Vec<u8> {
    encode_sync_frame(
        SYNC_FRAME_REQUEST,
        domain_id,
        sender_daemon_id,
        sequence,
        nodes,
    )
}

pub fn encode_sync_response_frame(
    domain_id: u32,
    sender_daemon_id: u64,
    sequence: u64,
    nodes: &[PeerNodeInfo],
) -> Vec<u8> {
    encode_sync_frame(
        SYNC_FRAME_RESPONSE,
        domain_id,
        sender_daemon_id,
        sequence,
        nodes,
    )
}

fn decode_sync_frame(
    buf: &[u8],
    expected_kind: u8,
) -> Result<(u32, u64, u64, Vec<PeerNodeInfo>), &'static str> {
    if buf.len() < SYNC_FRAME_HEADER_LEN || &buf[..8] != SYNC_FRAME_MAGIC {
        return Err("bad sync frame magic");
    }
    let kind = buf[8];
    if kind != expected_kind {
        return Err("unexpected sync frame kind");
    }
    let header_domain = u32::from_le_bytes(buf[9..13].try_into().unwrap());
    let sender = u64::from_le_bytes(buf[13..21].try_into().unwrap());
    let sequence = u64::from_le_bytes(buf[21..29].try_into().unwrap());
    let (body_domain, nodes) = decode_sync_response(&buf[SYNC_FRAME_HEADER_LEN..])?;
    if body_domain != header_domain {
        return Err("sync frame domain mismatch");
    }
    Ok((header_domain, sender, sequence, nodes))
}

pub fn decode_sync_request_frame(buf: &[u8]) -> Result<SyncRequestFrame, &'static str> {
    let (domain_id, sender_daemon_id, sequence, nodes) =
        decode_sync_frame(buf, SYNC_FRAME_REQUEST)?;
    Ok(SyncRequestFrame {
        domain_id,
        sender_daemon_id,
        sequence,
        nodes,
    })
}

pub fn decode_sync_response_frame(buf: &[u8]) -> Result<SyncResponseFrame, &'static str> {
    let (domain_id, sender_daemon_id, sequence, nodes) =
        decode_sync_frame(buf, SYNC_FRAME_RESPONSE)?;
    Ok(SyncResponseFrame {
        domain_id,
        sender_daemon_id,
        sequence,
        nodes,
    })
}

pub fn encode_sync_response(domain_id: u32, nodes: &[PeerNodeInfo]) -> Vec<u8> {
    // Bound the encoded response to the wire ceiling the peer reads with. A
    // node that would overflow it is skipped (its count is adjusted) instead
    // of producing a response the peer cannot read, which would fail sync.
    let mut nodes_buf: Vec<u8> = Vec::new();
    let mut encoded_count: u32 = 0;
    for node in nodes {
        let start = nodes_buf.len();
        encode_node(&mut nodes_buf, node);
        if 9 + nodes_buf.len() > SYNC_PAYLOAD_CAP {
            nodes_buf.truncate(start);
            continue;
        }
        encoded_count += 1;
    }
    let mut buf = Vec::with_capacity(9 + nodes_buf.len());
    buf.push(MSG_SYNC_RESPONSE);
    buf.extend(&domain_id.to_le_bytes());
    buf.extend(&encoded_count.to_le_bytes());
    buf.extend_from_slice(&nodes_buf);
    buf
}

pub fn decode_sync_response(buf: &[u8]) -> Result<(u32, Vec<PeerNodeInfo>), &'static str> {
    fn read_string(buf: &[u8], off: &mut usize) -> Result<String, &'static str> {
        if *off + 2 > buf.len() {
            return Err("truncated len");
        }
        let len = u16::from_le_bytes(buf[*off..*off + 2].try_into().unwrap()) as usize;
        *off += 2;
        if *off + len > buf.len() {
            return Err("truncated string");
        }
        let s = std::str::from_utf8(&buf[*off..*off + len])
            .map_err(|_| "bad utf8")?
            .to_string();
        *off += len;
        Ok(s)
    }

    fn read_topic(buf: &[u8], off: &mut usize) -> Result<PeerTopicInfo, &'static str> {
        if *off + 48 > buf.len() {
            return Err("truncated topic");
        }
        let hash = u64::from_le_bytes(buf[*off..*off + 8].try_into().unwrap());
        let type_hash = u64::from_le_bytes(buf[*off + 8..*off + 16].try_into().unwrap());
        let qos_reliability = buf[*off + 16];
        let qos_durability = buf[*off + 17];
        let qos_history_kind = buf[*off + 18];
        let qos_history_depth = i32::from_le_bytes(buf[*off + 19..*off + 23].try_into().unwrap());
        let qos_deadline_sec = u32::from_le_bytes(buf[*off + 23..*off + 27].try_into().unwrap());
        let qos_deadline_nsec = u32::from_le_bytes(buf[*off + 27..*off + 31].try_into().unwrap());
        let qos_lifespan_sec = u32::from_le_bytes(buf[*off + 31..*off + 35].try_into().unwrap());
        let qos_lifespan_nsec = u32::from_le_bytes(buf[*off + 35..*off + 39].try_into().unwrap());
        let qos_liveliness = buf[*off + 39];
        let qos_liveliness_lease_sec =
            u32::from_le_bytes(buf[*off + 40..*off + 44].try_into().unwrap());
        let qos_liveliness_lease_nsec =
            u32::from_le_bytes(buf[*off + 44..*off + 48].try_into().unwrap());
        *off += 48;
        let name = read_string(buf, off)?;
        let topic_type = read_string(buf, off)?;
        let node_name = read_string(buf, off)?;
        let node_namespace = read_string(buf, off)?;
        if *off + 16 > buf.len() {
            return Err("truncated topic gid");
        }
        let mut gid = [0u8; 16];
        gid.copy_from_slice(&buf[*off..*off + 16]);
        *off += 16;
        if *off + 2 > buf.len() {
            return Err("truncated topic partition count");
        }
        let partition_count = u16::from_le_bytes([buf[*off], buf[*off + 1]]) as usize;
        *off += 2;
        if partition_count > MAX_DDS_PARTITIONS {
            return Err("topic partition count exceeds limit");
        }
        let mut partitions = Vec::with_capacity(partition_count);
        for _ in 0..partition_count {
            partitions.push(read_string(buf, off)?);
        }
        if *off + 2 > buf.len() {
            return Err("truncated topic data-tag count");
        }
        let tag_count = u16::from_le_bytes([buf[*off], buf[*off + 1]]) as usize;
        *off += 2;
        if tag_count > MAX_DDS_DATA_TAGS {
            return Err("topic data-tag count exceeds limit");
        }
        let mut data_tags = Vec::with_capacity(tag_count);
        for _ in 0..tag_count {
            let tag_name = read_string(buf, off)?;
            let tag_value = read_string(buf, off)?;
            if tag_name.is_empty() || tag_value.is_empty() {
                return Err("empty topic data-tag entry");
            }
            data_tags.push((tag_name, tag_value));
        }
        Ok(PeerTopicInfo {
            hash,
            type_hash,
            qos_reliability,
            qos_durability,
            qos_history_kind,
            qos_history_depth,
            qos_deadline_sec,
            qos_deadline_nsec,
            qos_lifespan_sec,
            qos_lifespan_nsec,
            qos_liveliness,
            qos_liveliness_lease_sec,
            qos_liveliness_lease_nsec,
            name,
            topic_type,
            node_name,
            node_namespace,
            gid,
            partitions,
            data_tags,
        })
    }

    if buf.len() < 9 || buf[0] != MSG_SYNC_RESPONSE {
        return Err("bad sync response");
    }
    let domain_id = u32::from_le_bytes(buf[1..5].try_into().unwrap());
    let count_raw = u32::from_le_bytes(buf[5..9].try_into().unwrap()) as usize;
    let remaining = buf.len().saturating_sub(9);
    if count_raw > MAX_SYNC_RECORDS || count_raw > remaining / MIN_NODE_RECORD_BYTES {
        return Err("sync response node count exceeds payload");
    }
    let count = count_raw;
    let mut nodes = Vec::with_capacity(count);
    let mut off = 9;
    for _ in 0..count {
        if off + 12 > buf.len() {
            return Err("truncated node header");
        }
        let node_id = u64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
        let dom_id = u32::from_le_bytes(buf[off + 8..off + 12].try_into().unwrap());
        off += 12;
        let node_name = read_string(buf, &mut off)?;
        let node_namespace = read_string(buf, &mut off)?;
        let node_enclave = read_string(buf, &mut off)?;
        if off + 4 > buf.len() {
            return Err("truncated pub count");
        }
        let pub_count_raw = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        let topics_remaining = buf.len().saturating_sub(off);
        if pub_count_raw > MAX_SYNC_RECORDS
            || pub_count_raw > topics_remaining / MIN_TOPIC_RECORD_BYTES
        {
            return Err("sync response pub topic count exceeds payload");
        }
        let pub_count = pub_count_raw;
        let mut published_topics = Vec::with_capacity(pub_count);
        for _ in 0..pub_count {
            published_topics.push(read_topic(buf, &mut off)?);
        }
        if off + 4 > buf.len() {
            return Err("truncated sub count");
        }
        let sub_count_raw = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        let topics_remaining = buf.len().saturating_sub(off);
        if sub_count_raw > MAX_SYNC_RECORDS
            || sub_count_raw > topics_remaining / MIN_TOPIC_RECORD_BYTES
        {
            return Err("sync response sub topic count exceeds payload");
        }
        let sub_count = sub_count_raw;
        let mut subscribed_topics = Vec::with_capacity(sub_count);
        for _ in 0..sub_count {
            subscribed_topics.push(read_topic(buf, &mut off)?);
        }
        if off + 6 > buf.len() {
            return Err("truncated endpoint");
        }
        let quic_port = u16::from_le_bytes(buf[off..off + 2].try_into().unwrap());
        off += 2;
        if off + 4 > buf.len() {
            return Err("truncated addr count");
        }
        let addr_count = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        let limit = addr_count.min(MAX_QUIC_ADDRS);
        if off + limit * 4 > buf.len() {
            return Err("truncated addrs");
        }
        let mut quic_addrs = Vec::with_capacity(limit);
        for _ in 0..limit {
            let mut addr = [0u8; 4];
            addr.copy_from_slice(&buf[off..off + 4]);
            off += 4;
            quic_addrs.push(addr);
        }
        nodes.push(PeerNodeInfo {
            node_id,
            domain_id: dom_id,
            published_topics,
            subscribed_topics,
            quic_port,
            quic_addrs,
            node_name,
            node_namespace,
            node_enclave: if node_enclave.is_empty() {
                "/".to_string()
            } else {
                node_enclave
            },
        });
    }
    Ok((domain_id, nodes))
}

fn copy_str<const N: usize>(dst: &mut [u8; N], value: &str) {
    *dst = [0u8; N];
    let bytes = value.as_bytes();
    let copy = bytes.len().min(N.saturating_sub(1));
    dst[..copy].copy_from_slice(&bytes[..copy]);
}

fn topic_info_to_entry(topic: &PeerTopicInfo) -> TopicEntry {
    let mut entry = TopicEntry {
        hash: topic.hash,
        type_hash: topic.type_hash,
        qos_reliability: topic.qos_reliability,
        qos_durability: topic.qos_durability,
        qos_history_kind: topic.qos_history_kind,
        qos_history_depth: topic.qos_history_depth,
        qos_deadline_sec: topic.qos_deadline_sec,
        qos_deadline_nsec: topic.qos_deadline_nsec,
        qos_lifespan_sec: topic.qos_lifespan_sec,
        qos_lifespan_nsec: topic.qos_lifespan_nsec,
        qos_liveliness: topic.qos_liveliness,
        qos_liveliness_lease_sec: topic.qos_liveliness_lease_sec,
        qos_liveliness_lease_nsec: topic.qos_liveliness_lease_nsec,
        ..Default::default()
    };
    copy_str::<MAX_TOPIC_NAME_LEN>(&mut entry.topic_name, &topic.name);
    copy_str::<MAX_TOPIC_TYPE_LEN>(&mut entry.topic_type, &topic.topic_type);
    copy_str::<MAX_NODE_NAME_LEN>(&mut entry.node_name, &topic.node_name);
    copy_str::<MAX_NODE_NS_LEN>(&mut entry.node_namespace, &topic.node_namespace);
    entry.gid = topic.gid;
    if let Err(error) = entry.set_dds_partitions(&topic.partitions) {
        let _ = error;
        entry.clear_dds_metadata();
    } else if !topic.data_tags.is_empty() {
        let tags: HashMap<String, String> = topic.data_tags.iter().cloned().collect();
        if entry.set_dds_data_tags(&tags).is_err() {
            entry.clear_dds_metadata();
        }
    }
    entry
}

pub fn peer_node_endpoints_match(entry: &NodeTableEntry, node: &PeerNodeInfo) -> bool {
    if entry.domain_id != node.domain_id
        || entry.quic_port != node.quic_port
        || (entry.quic_addr_count as usize) != node.quic_addrs.len().min(MAX_QUIC_ADDRS)
        || entry.quic_addrs[..(entry.quic_addr_count as usize).min(entry.quic_addrs.len())]
            != node.quic_addrs[..node.quic_addrs.len().min(MAX_QUIC_ADDRS)]
    {
        return false;
    }

    let pub_count = node
        .published_topics
        .len()
        .min(entry.published_topics.len());
    if (entry.pub_count as usize) != pub_count
        || !entry.published_topics[..pub_count]
            .iter()
            .zip(node.published_topics.iter())
            .all(|(current, incoming)| *current == topic_info_to_entry(incoming))
    {
        return false;
    }

    let sub_count = node
        .subscribed_topics
        .len()
        .min(entry.subscribed_topics.len());
    (entry.sub_count as usize) == sub_count
        && entry.subscribed_topics[..sub_count]
            .iter()
            .zip(node.subscribed_topics.iter())
            .all(|(current, incoming)| *current == topic_info_to_entry(incoming))
}

/// Compare a tracked primary node (including any overflow topic slots) against
/// an incoming sync snapshot.
pub fn peer_node_endpoints_match_in_table(
    node_table: &[NodeTableEntry],
    primary: usize,
    node: &PeerNodeInfo,
) -> bool {
    let Some(entry) = node_table.get(primary) else {
        return false;
    };
    if entry.domain_id != node.domain_id
        || entry.quic_port != node.quic_port
        || (entry.quic_addr_count as usize) != node.quic_addrs.len().min(MAX_QUIC_ADDRS)
        || entry.quic_addrs[..(entry.quic_addr_count as usize).min(entry.quic_addrs.len())]
            != node.quic_addrs[..node.quic_addrs.len().min(MAX_QUIC_ADDRS)]
    {
        return false;
    }
    let pub_count = node_published_topics(node_table, primary).count();
    if pub_count != node.published_topics.len()
        || !node_published_topics(node_table, primary)
            .zip(node.published_topics.iter())
            .all(|(current, incoming)| *current == topic_info_to_entry(incoming))
    {
        return false;
    }
    let sub_count = node_subscribed_topics(node_table, primary).count();
    sub_count == node.subscribed_topics.len()
        && node_subscribed_topics(node_table, primary)
            .zip(node.subscribed_topics.iter())
            .all(|(current, incoming)| *current == topic_info_to_entry(incoming))
}

fn clear_node_entry(entry: &mut NodeTableEntry) {
    entry.state.store(0, Ordering::Release);
    entry.node_id = 0;
    entry.domain_id = 0;
    entry.pid = 0;
    entry.proc_starttime = 0;
    entry.pub_count = 0;
    entry.sub_count = 0;
    entry.quic_port = 0;
    entry.match_count = 0;
    entry.response_gen.store(0, Ordering::Release);
    entry.quic_addr_count = 0;
    entry.quic_addrs = [[0u8; 4]; MAX_QUIC_ADDRS];
    entry.daemon_origin = 0;
    entry.last_seen_secs = 0;
    entry.overflow_of = 0;
    entry.node_name = [0u8; MAX_NODE_NAME_LEN];
    entry.node_namespace = [0u8; MAX_NODE_NS_LEN];
    entry.node_enclave = [0u8; MAX_ENCLAVE_LEN];
    for topic in entry.published_topics.iter_mut() {
        *topic = TopicEntry::default();
    }
    for topic in entry.subscribed_topics.iter_mut() {
        *topic = TopicEntry::default();
    }
    for m in entry.remote_matches.iter_mut() {
        *m = MatchEntry {
            node_id: 0,
            topic_hash: 0,
            port: 0,
            addr: [0u8; 4],
        };
    }
}

fn remove_matches_for_node(node_table: &mut [NodeTableEntry], dead_node_id: u64) {
    for entry in node_table.iter_mut() {
        if entry.state.load(Ordering::Acquire) != 2 {
            continue;
        }
        let count = (entry.match_count as usize).min(MAX_MATCHES);
        let mut write_idx = 0usize;
        for read_idx in 0..count {
            let m = entry.remote_matches[read_idx];
            if m.node_id != dead_node_id {
                if write_idx != read_idx {
                    entry.remote_matches[write_idx] = m;
                }
                write_idx += 1;
            }
        }
        if write_idx < count {
            for slot in entry.remote_matches.iter_mut().take(count).skip(write_idx) {
                *slot = MatchEntry {
                    node_id: 0,
                    topic_hash: 0,
                    port: 0,
                    addr: [0u8; 4],
                };
            }
            entry.match_count = write_idx as u32;
            entry.response_gen.fetch_add(1, Ordering::Release);
            futex_wake(&entry.response_gen);
        }
    }
}

pub fn merge_remote_nodes(
    shm: &ShmDiscovery,
    daemon_origin: u64,
    domain_id: u32,
    nodes: &[PeerNodeInfo],
) {
    if daemon_origin == 0 {
        return;
    }

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let node_table = shm.node_table_mut();
    let mut cleared_node_ids = Vec::new();
    let incoming_node_ids: Vec<u64> = nodes.iter().map(|node| node.node_id).collect();

    for entry in node_table.iter_mut() {
        let state = entry.state.load(Ordering::Acquire);
        if state == 0 {
            continue;
        }
        // This exchange only describes one domain: stale/duplicate sweeps must
        // never clear the peer's entries in other shared domains, or its nodes
        // there would flap and routes would tear down every sync round.
        let stale_from_origin = entry.daemon_origin == daemon_origin
            && entry.domain_id == domain_id
            && !incoming_node_ids.contains(&entry.node_id);
        let duplicate_remote = entry.daemon_origin != 0
            && entry.daemon_origin != daemon_origin
            && entry.domain_id == domain_id
            && incoming_node_ids.contains(&entry.node_id);
        if stale_from_origin || duplicate_remote {
            let node_id = entry.node_id;
            clear_node_entry(entry);
            if node_id != 0 {
                cleared_node_ids.push(node_id);
            }
        }
    }
    for node_id in cleared_node_ids {
        remove_matches_for_node(node_table, node_id);
    }

    // Index existing remote entries once instead of scanning the 256-slot
    // table for every incoming node. Overflow slots share their primary's
    // identity, so only primary slots belong in this index.
    let mut existing_by_key: HashMap<(u64, u64, u32), usize> = HashMap::new();
    for (idx, entry) in node_table.iter().enumerate() {
        if !entry.is_overflow() && entry.state.load(Ordering::Acquire) != 0 {
            existing_by_key
                .entry((entry.node_id, entry.daemon_origin, entry.domain_id))
                .or_insert(idx);
        }
    }

    for node in nodes {
        // Match only entries owned by the same daemon in the same domain.
        // Node ids are random, but a cross-domain collision must relocate to a
        // free slot instead of overwriting (and repointing) another daemon's
        // live node entry.
        let existing_idx = existing_by_key
            .get(&(node.node_id, daemon_origin, node.domain_id))
            .copied();
        let Some(idx) = existing_idx.or_else(|| {
            node_table
                .iter()
                .position(|entry| entry.state.load(Ordering::Acquire) == 0)
        }) else {
            break;
        };
        if existing_idx.is_none() {
            existing_by_key.insert((node.node_id, daemon_origin, node.domain_id), idx);
        }

        let endpoints_changed = existing_idx
            .map(|existing| !peer_node_endpoints_match_in_table(node_table, existing, node))
            .unwrap_or(false);
        if endpoints_changed {
            remove_matches_for_node(node_table, node.node_id);
        }

        // Reuse or allocate overflow slots for topics beyond the inline cap.
        let owner_tag = (idx + 1) as u32;
        let mut existing_overflows: Vec<usize> = node_table
            .iter()
            .enumerate()
            .filter(|(slot, entry)| {
                *slot != idx
                    && entry.overflow_of == owner_tag
                    && entry.state.load(Ordering::Acquire) != 0
                    && entry.node_id == node.node_id
                    && entry.daemon_origin == daemon_origin
                    && entry.domain_id == node.domain_id
            })
            .map(|(slot, _)| slot)
            .collect();
        existing_overflows.sort_unstable();
        let pub_chunks_total = node.published_topics.len().div_ceil(MAX_TOPICS_PER_NODE);
        let sub_chunks_total = node.subscribed_topics.len().div_ceil(MAX_TOPICS_PER_NODE);
        let needed_overflow = pub_chunks_total.max(sub_chunks_total).saturating_sub(1);
        let mut overflow_slots = Vec::with_capacity(needed_overflow);
        for slot in existing_overflows {
            if overflow_slots.len() < needed_overflow {
                overflow_slots.push(slot);
            } else {
                clear_node_entry(&mut node_table[slot]);
            }
        }
        while overflow_slots.len() < needed_overflow {
            let Some(free) = node_table
                .iter()
                .enumerate()
                .find(|(slot, entry)| *slot != idx && entry.state.load(Ordering::Acquire) == 0)
                .map(|(slot, _)| slot)
            else {
                break;
            };
            overflow_slots.push(free);
        }

        let is_new = existing_idx.is_none();
        if is_new {
            clear_node_entry(&mut node_table[idx]);
        }
        let entry = &mut node_table[idx];
        entry.node_id = node.node_id;
        entry.domain_id = node.domain_id;
        entry.pid = 0;
        entry.proc_starttime = 0;
        entry.quic_port = node.quic_port;
        entry.quic_addrs = [[0u8; 4]; MAX_QUIC_ADDRS];
        let addr_count = node.quic_addrs.len().min(MAX_QUIC_ADDRS);
        for (i, addr) in node.quic_addrs.iter().take(addr_count).enumerate() {
            entry.quic_addrs[i] = *addr;
        }
        entry.quic_addr_count = addr_count as u32;
        entry.daemon_origin = daemon_origin;
        entry.last_seen_secs = now_secs;
        entry.overflow_of = 0;
        copy_str::<MAX_NODE_NAME_LEN>(&mut entry.node_name, &node.node_name);
        copy_str::<MAX_NODE_NS_LEN>(&mut entry.node_namespace, &node.node_namespace);
        copy_str::<MAX_ENCLAVE_LEN>(&mut entry.node_enclave, &node.node_enclave);
        entry.pub_count = 0;
        entry.sub_count = 0;

        for &slot in &overflow_slots {
            clear_node_entry(&mut node_table[slot]);
            let entry = &mut node_table[slot];
            entry.node_id = node.node_id;
            entry.domain_id = node.domain_id;
            entry.pid = 0;
            entry.proc_starttime = 0;
            entry.quic_port = node.quic_port;
            entry.quic_addrs = [[0u8; 4]; MAX_QUIC_ADDRS];
            for (i, addr) in node.quic_addrs.iter().take(addr_count).enumerate() {
                entry.quic_addrs[i] = *addr;
            }
            entry.quic_addr_count = addr_count as u32;
            entry.daemon_origin = daemon_origin;
            entry.last_seen_secs = now_secs;
            entry.overflow_of = owner_tag;
            copy_str::<MAX_NODE_NAME_LEN>(&mut entry.node_name, &node.node_name);
            copy_str::<MAX_NODE_NS_LEN>(&mut entry.node_namespace, &node.node_namespace);
            copy_str::<MAX_ENCLAVE_LEN>(&mut entry.node_enclave, &node.node_enclave);
        }

        for (chunk_idx, chunk) in node
            .published_topics
            .chunks(MAX_TOPICS_PER_NODE)
            .enumerate()
        {
            let Some(slot) = (if chunk_idx == 0 {
                Some(idx)
            } else {
                overflow_slots.get(chunk_idx - 1).copied()
            }) else {
                break;
            };
            let entry = &mut node_table[slot];
            entry.pub_count = chunk.len() as u32;
            for (i, topic) in chunk.iter().enumerate() {
                entry.published_topics[i] = topic_info_to_entry(topic);
            }
        }
        for (chunk_idx, chunk) in node
            .subscribed_topics
            .chunks(MAX_TOPICS_PER_NODE)
            .enumerate()
        {
            let Some(slot) = (if chunk_idx == 0 {
                Some(idx)
            } else {
                overflow_slots.get(chunk_idx - 1).copied()
            }) else {
                break;
            };
            let entry = &mut node_table[slot];
            entry.sub_count = chunk.len() as u32;
            for (i, topic) in chunk.iter().enumerate() {
                entry.subscribed_topics[i] = topic_info_to_entry(topic);
            }
        }

        for &slot in &overflow_slots {
            node_table[slot].state.store(2, Ordering::Release);
        }
        node_table[idx].state.store(2, Ordering::Release);
    }

    shm.header().generation.fetch_add(1, Ordering::Release);
    futex_wake(&shm.header().generation);
}

pub fn encode_ping() -> Vec<u8> {
    vec![MSG_PING]
}

pub fn encode_pong() -> Vec<u8> {
    vec![MSG_PONG]
}

/// Process a graph-control request without coupling protocol parsing to QUIC.
/// QUIC provides packet confidentiality and integrity for remote calls; this
/// function only parses and produces the graph-control payload.
pub fn handle_sync_payload(shm: &ShmDiscovery, data: &[u8]) -> Result<Vec<u8>, String> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    match data[0] {
        MSG_SYNC_REQUEST => {
            let req_domain = decode_sync_request(data).map_err(|e| e.to_string())?;
            if let Some((daemon_id, pushed_nodes)) =
                decode_sync_request_push(data).map_err(|e| e.to_string())?
            {
                merge_remote_nodes(shm, daemon_id, req_domain, &pushed_nodes);
            }
            let nodes = collect_domain_nodes(shm, req_domain);
            Ok(encode_sync_response(req_domain, &nodes))
        }
        MSG_PING => Ok(encode_pong()),
        _ => Err("unsupported daemon sync message".into()),
    }
}

/// Process a versioned, authenticated graph-sync request.
///
/// The caller supplies the daemon identity authenticated by the transport
/// (certificate fingerprint -> daemon id, or a verified QKD session). The
/// request sender must match it, and its sequence number must strictly increase
/// within the connection, preventing replay or origin spoofing.
pub fn handle_sync_payload_authenticated(
    shm: &ShmDiscovery,
    local_daemon_id: u64,
    data: &[u8],
    authenticated_peer_daemon_id: Option<u64>,
    last_sequence: &mut u64,
) -> Result<Vec<u8>, String> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    if data[0] == MSG_PING {
        return Ok(encode_pong());
    }
    let frame = decode_sync_request_frame(data).map_err(|error| {
        crate::security_config::audit_event(
            "graph_sync_rejected",
            &format!("malformed or legacy sync frame: {error}"),
        );
        format!("malformed sync request frame: {error}")
    })?;
    if frame.sequence == 0 || frame.sequence <= *last_sequence {
        crate::security_config::audit_event(
            "graph_sync_rejected",
            &format!(
                "replayed or out-of-order sync sequence {} (last {}) from daemon {}",
                frame.sequence, *last_sequence, frame.sender_daemon_id
            ),
        );
        return Err("replayed or out-of-order graph sync sequence".into());
    }
    if let Some(expected) = authenticated_peer_daemon_id {
        if frame.sender_daemon_id != expected {
            crate::security_config::audit_event(
                "graph_sync_rejected",
                &format!(
                    "origin mismatch: transport identity daemon {expected}, frame claims {}",
                    frame.sender_daemon_id
                ),
            );
            return Err("graph sync origin identity does not match connection".into());
        }
    }
    *last_sequence = frame.sequence;
    merge_remote_nodes(shm, frame.sender_daemon_id, frame.domain_id, &frame.nodes);
    let nodes = collect_domain_nodes(shm, frame.domain_id);
    Ok(encode_sync_response_frame(
        frame.domain_id,
        local_daemon_id,
        frame.sequence,
        &nodes,
    ))
}

/// Handle an incoming sync message (runs on acceptor thread)
pub async fn handle_sync_message_authenticated(
    shm: &ShmDiscovery,
    local_daemon_id: u64,
    data: &[u8],
    send_stream: &mut SendStream,
    authenticated_peer_daemon_id: Option<u64>,
    last_sequence: &mut u64,
) -> Result<(), String> {
    let response = {
        let _guard = crate::daemon::discovery_shm::lock_node_table();
        handle_sync_payload_authenticated(
            shm,
            local_daemon_id,
            data,
            authenticated_peer_daemon_id,
            last_sequence,
        )?
    };
    if !response.is_empty() {
        send_stream
            .write_all(&response)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Handle an incoming legacy sync message (kept for unit compatibility/tests).
pub async fn handle_sync_message(
    shm: &ShmDiscovery,
    _domain_id: u32,
    data: &[u8],
    send_stream: &mut SendStream,
) -> Result<(), String> {
    // Serialize node-table mutation with the daemon's monitor/sync threads.
    // The guard is scoped so it is not held across the `write_all` await.
    let response = {
        let _guard = crate::daemon::discovery_shm::lock_node_table();
        handle_sync_payload(shm, data)?
    };
    if !response.is_empty() {
        send_stream
            .write_all(&response)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sync_response_roundtrip() {
        let nodes = vec![PeerNodeInfo {
            node_id: 0x1001,
            domain_id: 0,
            published_topics: vec![PeerTopicInfo {
                hash: 0x42,
                type_hash: 0x100,
                qos_reliability: 1,
                qos_durability: 0,
                qos_history_kind: 1,
                qos_history_depth: 5,
                qos_deadline_sec: 2,
                qos_deadline_nsec: 25,
                qos_lifespan_sec: 9,
                qos_lifespan_nsec: 50,
                qos_liveliness: 1,
                qos_liveliness_lease_sec: 7,
                qos_liveliness_lease_nsec: 75,
                name: "topic_a".into(),
                topic_type: "std_msgs/msg/String".into(),
                node_name: "camera_node".into(),
                node_namespace: "/sensors".into(),
                gid: [0u8; 16],
                partitions: vec!["robot_1".into(), "camera".into()],
                data_tags: vec![("zone".into(), "alpha".into())],
            }],
            subscribed_topics: vec![PeerTopicInfo {
                hash: 0x43,
                type_hash: 0x101,
                qos_reliability: 1,
                qos_durability: 0,
                qos_history_kind: 0,
                qos_history_depth: 0,
                qos_deadline_sec: 3,
                qos_deadline_nsec: 125,
                qos_lifespan_sec: 10,
                qos_lifespan_nsec: 250,
                qos_liveliness: 2,
                qos_liveliness_lease_sec: 8,
                qos_liveliness_lease_nsec: 500,
                name: "topic_b".into(),
                topic_type: "std_msgs/msg/Int32".into(),
                node_name: "consumer_node".into(),
                node_namespace: "/tools".into(),
                gid: [0u8; 16],
                partitions: Vec::new(),
                data_tags: Vec::new(),
            }],
            quic_port: 12345,
            quic_addrs: vec![[127, 0, 0, 1], [192, 168, 1, 1]],
            node_name: "my_node".into(),
            node_namespace: "/".into(),
            node_enclave: "/robot".into(),
        }];
        let encoded = encode_sync_response(0, &nodes);
        let (dom, decoded) = decode_sync_response(&encoded).unwrap();
        assert_eq!(dom, 0);
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].node_id, 0x1001);
        assert_eq!(decoded[0].node_name, "my_node");
        assert_eq!(decoded[0].node_enclave, "/robot");
        assert_eq!(decoded[0].published_topics[0].hash, 0x42);
        assert_eq!(decoded[0].published_topics[0].name, "topic_a");
        assert_eq!(decoded[0].published_topics[0].node_name, "camera_node");
        assert_eq!(decoded[0].published_topics[0].node_namespace, "/sensors");
        assert_eq!(decoded[0].published_topics[0].qos_deadline_sec, 2);
        assert_eq!(decoded[0].published_topics[0].qos_deadline_nsec, 25);
        assert_eq!(decoded[0].published_topics[0].qos_lifespan_sec, 9);
        assert_eq!(decoded[0].published_topics[0].qos_lifespan_nsec, 50);
        assert_eq!(decoded[0].published_topics[0].qos_liveliness, 1);
        assert_eq!(decoded[0].published_topics[0].qos_liveliness_lease_sec, 7);
        assert_eq!(decoded[0].published_topics[0].qos_liveliness_lease_nsec, 75);
        assert_eq!(
            decoded[0].published_topics[0].partitions,
            vec!["robot_1".to_string(), "camera".to_string()]
        );
        assert_eq!(
            decoded[0].published_topics[0].data_tags,
            vec![("zone".to_string(), "alpha".to_string())]
        );
        let converted = topic_info_to_entry(&decoded[0].published_topics[0]);
        assert_eq!(
            converted.dds_partition_list(),
            vec!["camera".to_string(), "robot_1".to_string()]
        );
        assert_eq!(
            converted.dds_tag_map().get("zone").map(String::as_str),
            Some("alpha")
        );
        assert_eq!(decoded[0].subscribed_topics[0].name, "topic_b");
        assert_eq!(decoded[0].subscribed_topics[0].node_name, "consumer_node");
        assert_eq!(decoded[0].subscribed_topics[0].node_namespace, "/tools");
        assert_eq!(decoded[0].subscribed_topics[0].qos_deadline_sec, 3);
        assert_eq!(decoded[0].subscribed_topics[0].qos_deadline_nsec, 125);
        assert_eq!(decoded[0].subscribed_topics[0].qos_lifespan_sec, 10);
        assert_eq!(decoded[0].subscribed_topics[0].qos_lifespan_nsec, 250);
        assert_eq!(decoded[0].subscribed_topics[0].qos_liveliness, 2);
        assert_eq!(decoded[0].subscribed_topics[0].qos_liveliness_lease_sec, 8);
        assert_eq!(
            decoded[0].subscribed_topics[0].qos_liveliness_lease_nsec,
            500
        );
        assert_eq!(decoded[0].quic_addrs.len(), 2);
        assert_eq!(decoded[0].quic_addrs[0], [127, 0, 0, 1]);
        assert_eq!(decoded[0].quic_addrs[1], [192, 168, 1, 1]);
    }

    #[test]
    fn test_sync_response_empty() {
        let encoded = encode_sync_response(0, &[]);
        let (dom, decoded) = decode_sync_response(&encoded).unwrap();
        assert_eq!(dom, 0);
        assert!(decoded.is_empty());
    }

    #[test]
    fn test_sync_request_roundtrip() {
        let encoded = encode_sync_request(42);
        let decoded = decode_sync_request(&encoded).unwrap();
        assert_eq!(decoded, 42);
        assert!(decode_sync_request_push(&encoded).unwrap().is_none());
    }

    #[test]
    fn test_sync_request_with_nodes_roundtrip() {
        let nodes = vec![PeerNodeInfo {
            node_id: 0x2001,
            domain_id: 42,
            published_topics: Vec::new(),
            subscribed_topics: Vec::new(),
            quic_port: 17601,
            quic_addrs: vec![[172, 17, 0, 2]],
            node_name: "docker_node".into(),
            node_namespace: "/docker".into(),
            node_enclave: "/".into(),
        }];
        let encoded = encode_sync_request_with_nodes(42, 0x9abc, &nodes);

        assert_eq!(decode_sync_request(&encoded).unwrap(), 42);
        let (daemon_id, pushed_nodes) = decode_sync_request_push(&encoded).unwrap().unwrap();
        assert_eq!(daemon_id, 0x9abc);
        assert_eq!(pushed_nodes.len(), 1);
        assert_eq!(pushed_nodes[0].node_id, 0x2001);
        assert_eq!(pushed_nodes[0].domain_id, 42);
        assert_eq!(pushed_nodes[0].quic_port, 17601);
        assert_eq!(pushed_nodes[0].quic_addrs, vec![[172, 17, 0, 2]]);
        assert_eq!(pushed_nodes[0].node_name, "docker_node");
        assert_eq!(pushed_nodes[0].node_namespace, "/docker");
    }

    #[test]
    fn sync_request_identity_distinguishes_legacy_and_daemon_pushes() {
        assert_eq!(
            sync_request_daemon_id(&encode_sync_request(42)).unwrap(),
            None
        );

        let request = encode_sync_request_with_nodes(42, 0x9abc, &[]);
        assert_eq!(sync_request_daemon_id(&request).unwrap(), Some(0x9abc));
        assert!(sync_request_daemon_id(&[MSG_SYNC_REQUEST, 0, 0, 0, 0, 1]).is_err());
    }

    #[test]
    fn test_collect_domain_nodes_empty() {
        // This tests the encode/decode logic; integration test covers full flow
        let request = encode_sync_request(0);
        assert_eq!(request.len(), 5);
        assert_eq!(request[0], MSG_SYNC_REQUEST);
    }

    #[test]
    fn repeated_remote_merge_preserves_matches_until_node_disappears() {
        let name = format!("/qaxon_peer_merge_test_{}", std::process::id());
        let _ = ShmDiscovery::destroy(&name);
        let shm = ShmDiscovery::create(&name, 8, 8).unwrap();
        let local_node_id = 0x1001;
        let remote_node_id = 0x2002;
        let daemon_origin = 0x3003;

        {
            let local = &mut shm.node_table_mut()[0];
            local.node_id = local_node_id;
            local.domain_id = 42;
            local.state.store(2, Ordering::Release);
        }

        let remote = PeerNodeInfo {
            node_id: remote_node_id,
            domain_id: 42,
            published_topics: vec![PeerTopicInfo {
                hash: 0x55,
                type_hash: 0,
                qos_reliability: 1,
                qos_durability: 0,
                qos_history_kind: 1,
                qos_history_depth: 10,
                qos_deadline_sec: 0,
                qos_deadline_nsec: 0,
                qos_lifespan_sec: 0,
                qos_lifespan_nsec: 0,
                qos_liveliness: 0,
                qos_liveliness_lease_sec: 0,
                qos_liveliness_lease_nsec: 0,
                name: "/remote".into(),
                topic_type: "std_msgs/msg/String".into(),
                node_name: "remote_node".into(),
                node_namespace: "/".into(),
                gid: [0u8; 16],
                partitions: Vec::new(),
                data_tags: Vec::new(),
            }],
            subscribed_topics: Vec::new(),
            quic_port: 17400,
            quic_addrs: vec![[192, 168, 1, 20]],
            node_name: "remote_node".into(),
            node_namespace: "/".into(),
            node_enclave: "/".into(),
        };

        merge_remote_nodes(&shm, daemon_origin, 42, std::slice::from_ref(&remote));
        let original_slot = shm.find_slot_by_node_id(remote_node_id).unwrap();
        {
            let local = &mut shm.node_table_mut()[0];
            local.remote_matches[0] = MatchEntry {
                node_id: remote_node_id,
                topic_hash: 0x55,
                port: 17400,
                addr: [192, 168, 1, 20],
            };
            local.match_count = 1;
            local.response_gen.store(7, Ordering::Release);
        }

        merge_remote_nodes(&shm, daemon_origin, 42, std::slice::from_ref(&remote));
        assert_eq!(
            shm.find_slot_by_node_id(remote_node_id),
            Some(original_slot),
            "an unchanged remote node must be updated in place"
        );
        assert_eq!(shm.node_table()[0].match_count, 1);
        assert_eq!(shm.node_table()[0].response_gen.load(Ordering::Acquire), 7);

        merge_remote_nodes(&shm, daemon_origin, 42, &[]);
        assert!(shm.find_slot_by_node_id(remote_node_id).is_none());
        assert_eq!(shm.node_table()[0].match_count, 0);

        drop(shm);
        ShmDiscovery::destroy(&name).unwrap();
    }

    #[test]
    fn sync_preserves_topics_beyond_the_per_node_cap() {
        let name = format!("/qaxon_peer_overflow_test_{}", std::process::id());
        let _ = ShmDiscovery::destroy(&name);
        let shm = ShmDiscovery::create(&name, 8, 0).unwrap();
        let daemon_origin = 0xabc;
        let make_topic = |index: usize, prefix: &str| PeerTopicInfo {
            hash: 0x1_0000 + index as u64,
            type_hash: 0,
            qos_reliability: 1,
            qos_durability: 0,
            qos_history_kind: 1,
            qos_history_depth: 10,
            qos_deadline_sec: 0,
            qos_deadline_nsec: 0,
            qos_lifespan_sec: 0,
            qos_lifespan_nsec: 0,
            qos_liveliness: 0,
            qos_liveliness_lease_sec: 0,
            qos_liveliness_lease_nsec: 0,
            name: format!("/{prefix}_{index}"),
            topic_type: "sensor_msgs/msg/Image".into(),
            node_name: "robcraft".into(),
            node_namespace: "/".into(),
            gid: [0u8; 16],
            partitions: Vec::new(),
            data_tags: Vec::new(),
        };
        let pub_total = MAX_TOPICS_PER_NODE + 5;
        let sub_total = MAX_TOPICS_PER_NODE + 3;
        let node = PeerNodeInfo {
            node_id: 0x3001,
            domain_id: 42,
            published_topics: (0..pub_total).map(|i| make_topic(i, "pub")).collect(),
            subscribed_topics: (0..sub_total).map(|i| make_topic(i, "sub")).collect(),
            quic_port: 17400,
            quic_addrs: vec![[192, 168, 1, 20]],
            node_name: "robcraft".into(),
            node_namespace: "/".into(),
            node_enclave: "/".into(),
        };

        let encoded = encode_sync_response(42, std::slice::from_ref(&node));
        let (_, decoded) = decode_sync_response(&encoded).unwrap();
        assert_eq!(decoded[0].published_topics.len(), pub_total);
        assert_eq!(decoded[0].subscribed_topics.len(), sub_total);

        merge_remote_nodes(&shm, daemon_origin, 42, std::slice::from_ref(&node));
        let table = shm.node_table();
        let slot = shm.find_slot_by_node_id(0x3001).unwrap();
        assert!(!table[slot].is_overflow());
        assert_eq!(
            node_published_topics(table, slot).count(),
            pub_total,
            "all published topics must survive remote merge"
        );
        assert_eq!(
            node_subscribed_topics(table, slot).count(),
            sub_total,
            "all subscribed topics must survive remote merge"
        );
        assert!(peer_node_endpoints_match_in_table(table, slot, &node));
        assert!(
            table
                .iter()
                .any(|entry| entry.is_overflow() && entry.state.load(Ordering::Acquire) == 2),
            "overflow slot must be active"
        );

        merge_remote_nodes(&shm, daemon_origin, 42, &[]);
        assert!(shm.find_slot_by_node_id(0x3001).is_none());
        assert!(
            shm.node_table()
                .iter()
                .all(|entry| entry.state.load(Ordering::Acquire) == 0),
            "removing the remote node must release its overflow slots"
        );

        let _ = ShmDiscovery::destroy(&name);
    }

    #[test]
    fn per_domain_merge_keeps_remote_entries_in_other_domains() {
        let name = format!("/qaxon_peer_domain_merge_test_{}", std::process::id());
        let _ = ShmDiscovery::destroy(&name);
        let shm = ShmDiscovery::create(&name, 8, 8).unwrap();
        let daemon_origin = 0x77;

        let remote_node = |node_id: u64, domain_id: u32| PeerNodeInfo {
            node_id,
            domain_id,
            published_topics: Vec::new(),
            subscribed_topics: Vec::new(),
            quic_port: 17400,
            quic_addrs: vec![[192, 168, 1, 20]],
            node_name: "remote_node".into(),
            node_namespace: "/".into(),
            node_enclave: "/".into(),
        };
        let node42 = remote_node(0x111, 42);
        let node43 = remote_node(0x222, 43);

        merge_remote_nodes(&shm, daemon_origin, 42, std::slice::from_ref(&node42));
        merge_remote_nodes(&shm, daemon_origin, 43, std::slice::from_ref(&node43));
        assert!(shm.find_slot_by_node_id(0x111).is_some());
        assert!(shm.find_slot_by_node_id(0x222).is_some());

        // A domain-42 exchange with an empty node set must only clear the
        // peer's domain-42 entries, never its domain-43 nodes.
        merge_remote_nodes(&shm, daemon_origin, 42, &[]);
        assert!(
            shm.find_slot_by_node_id(0x111).is_none(),
            "stale domain-42 node must be cleared"
        );
        assert!(
            shm.find_slot_by_node_id(0x222).is_some(),
            "domain-43 node must survive a domain-42 sync"
        );

        drop(shm);
        ShmDiscovery::destroy(&name).unwrap();
    }

    #[test]
    fn sync_frame_magic_qxsync03_rejects_older_qxsync02_frames() {
        use crate::daemon::discovery_shm::ShmDiscovery;
        assert_eq!(SYNC_FRAME_MAGIC, b"QXSYNC03");
        let name = format!("/qaxon_peer_sync_magic_{}", std::process::id());
        let _ = ShmDiscovery::destroy(&name);
        let shm = ShmDiscovery::create(&name, 8, 8).unwrap();
        let frame = encode_sync_request_frame(7, 0x42, 1, &[]);
        let mut older = frame.clone();
        older[..8].copy_from_slice(b"QXSYNC02");
        assert!(decode_sync_request_frame(&older).is_err());
        let mut last = 0u64;
        assert!(
            handle_sync_payload_authenticated(&shm, 0x99, &older, Some(0x42), &mut last).is_err(),
            "QXSYNC02 frames from an older peer must be rejected fail-closed"
        );
        assert_eq!(
            last, 0,
            "rejected older sync frames must not advance replay state"
        );
        drop(shm);
        ShmDiscovery::destroy(&name).unwrap();
    }

    #[test]
    fn authenticated_sync_frames_enforce_origin_sequence_and_legacy_rejection() {
        use crate::daemon::discovery_shm::{ShmDiscovery, MAX_ENCLAVE_LEN};
        let name = format!("/qaxon_peer_sync_auth_{}", std::process::id());
        let _ = ShmDiscovery::destroy(&name);
        let shm = ShmDiscovery::create(&name, 8, 8).unwrap();
        let node = PeerNodeInfo {
            node_id: 0x7777,
            domain_id: 7,
            published_topics: Vec::new(),
            subscribed_topics: Vec::new(),
            quic_port: 17400,
            quic_addrs: vec![[192, 168, 1, 20]],
            node_name: "remote_node".into(),
            node_namespace: "/".into(),
            node_enclave: "/talker".into(),
        };
        let frame = encode_sync_request_frame(7, 0x42, 1, std::slice::from_ref(&node));
        let mut last = 0u64;
        let response =
            handle_sync_payload_authenticated(&shm, 0x99, &frame, Some(0x42), &mut last).unwrap();
        let decoded = decode_sync_response_frame(&response).unwrap();
        assert_eq!(decoded.sender_daemon_id, 0x99);
        assert_eq!(decoded.sequence, 1);
        assert_eq!(decoded.domain_id, 7);
        assert_eq!(last, 1);
        let slot = shm.find_slot_by_node_id(0x7777).unwrap();
        assert_eq!(shm.node_table()[slot].daemon_origin, 0x42);
        assert_eq!(shm.node_table()[slot].domain_id, 7);
        let enclave = &shm.node_table()[slot].node_enclave;
        let end = enclave
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(MAX_ENCLAVE_LEN);
        assert_eq!(&enclave[..end], b"/talker");

        // Replaying the same sequence is rejected.
        let error = handle_sync_payload_authenticated(&shm, 0x99, &frame, Some(0x42), &mut last)
            .unwrap_err();
        assert!(error.contains("replayed"), "error: {error}");
        assert_eq!(last, 1);

        // Sequence zero and legacy unversioned frames are rejected.
        let zero = encode_sync_request_frame(7, 0x42, 0, &[]);
        assert!(
            handle_sync_payload_authenticated(&shm, 0x99, &zero, Some(0x42), &mut last).is_err()
        );
        let legacy = encode_sync_request(7);
        assert!(
            handle_sync_payload_authenticated(&shm, 0x99, &legacy, Some(0x42), &mut last).is_err()
        );

        // A frame claiming another daemon identity is rejected before updating state.
        let mismatch = encode_sync_request_frame(7, 0x43, 2, &[]);
        let mut other_last = 0u64;
        assert!(handle_sync_payload_authenticated(
            &shm,
            0x99,
            &mismatch,
            Some(0x42),
            &mut other_last
        )
        .is_err());
        assert_eq!(
            other_last, 0,
            "rejected frames must not advance replay state"
        );

        // Strictly increasing sequences are accepted and ping/pong remains available.
        let next = encode_sync_request_frame(7, 0x42, 2, &[]);
        assert!(
            handle_sync_payload_authenticated(&shm, 0x99, &next, Some(0x42), &mut last).is_ok()
        );
        assert_eq!(last, 2);
        assert_eq!(
            handle_sync_payload_authenticated(&shm, 0x99, &encode_ping(), Some(0x42), &mut last)
                .unwrap(),
            encode_pong()
        );
        drop(shm);
        ShmDiscovery::destroy(&name).unwrap();
    }
}
