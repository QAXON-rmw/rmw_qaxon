//! Broker topic frame: domain-tagged, length-prefixed payload.
//!
//! Layout: `domain_id: u32 | topic_hash: u64 | len: u32 | data`. `data` is the
//! compressed payload; encryption is layered in Phase 4.

use crate::types::{SourceQos, TopicHash, SOURCE_QOS_VALID};

/// Magic prefix for the optional source metadata header prepended to
/// cross-host topic payloads. It survives compression/encryption because it is
/// part of the opaque broker payload and is stripped only after decompression.
const SOURCE_QOS_MAGIC: &[u8; 8] = b"QXQOS001";
const SOURCE_QOS_VERSION: u8 = 2;
const SOURCE_META_FLAG_GID: u8 = 0x01;
/// Minimum header length: magic (8) + version (1) + tag (1) + flags (1) +
/// reserved (3) + three u64 durations.
pub const SOURCE_QOS_HEADER_LEN: usize = 38;
/// Maximum header length including the optional 16-byte publisher GID.
pub const SOURCE_META_MAX_HEADER_LEN: usize = SOURCE_QOS_HEADER_LEN + 16;

/// Wrap an outbound payload with its offered-QoS and optional publisher-GID
/// metadata when either is present.
pub fn wrap_source_meta(
    data: &[u8],
    source_qos: Option<SourceQos>,
    source_gid: Option<[u8; 16]>,
) -> std::borrow::Cow<'_, [u8]> {
    use std::borrow::Cow;
    let source_gid = source_gid.filter(|gid| *gid != [0u8; 16]);
    let Some(qos) = source_qos else {
        if source_gid.is_none() {
            return Cow::Borrowed(data);
        }
        let gid = source_gid.unwrap();
        let mut out = Vec::with_capacity(SOURCE_QOS_HEADER_LEN + 16 + data.len());
        write_meta_header(&mut out, SourceQos::default(), Some(gid));
        out.extend_from_slice(data);
        return Cow::Owned(out);
    };
    let mut out = Vec::with_capacity(
        SOURCE_QOS_HEADER_LEN + if source_gid.is_some() { 16 } else { 0 } + data.len(),
    );
    write_meta_header(&mut out, qos, source_gid);
    out.extend_from_slice(data);
    Cow::Owned(out)
}

fn write_meta_header(out: &mut Vec<u8>, qos: SourceQos, gid: Option<[u8; 16]>) {
    out.extend_from_slice(SOURCE_QOS_MAGIC);
    out.push(SOURCE_QOS_VERSION);
    out.push(qos.tag);
    out.push(if gid.is_some() {
        SOURCE_META_FLAG_GID
    } else {
        0
    });
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&qos.deadline_ns.to_be_bytes());
    out.extend_from_slice(&qos.lifespan_ns.to_be_bytes());
    out.extend_from_slice(&qos.lease_ns.to_be_bytes());
    if let Some(gid) = gid {
        out.extend_from_slice(&gid);
    }
}

/// Wrap an outbound payload with only its offered-QoS metadata.
pub fn wrap_source_qos(data: &[u8], source_qos: Option<SourceQos>) -> std::borrow::Cow<'_, [u8]> {
    wrap_source_meta(data, source_qos, None)
}

/// Split an optional source metadata header from a decoded payload.
pub fn split_source_meta(data: &[u8]) -> (Option<SourceQos>, Option<[u8; 16]>, &[u8]) {
    if data.len() < SOURCE_QOS_HEADER_LEN
        || &data[..8] != SOURCE_QOS_MAGIC
        || data[8] != SOURCE_QOS_VERSION
        || data[11..14] != [0u8; 3]
    {
        return (None, None, data);
    }
    let flags = data[10];
    if flags & !SOURCE_META_FLAG_GID != 0 {
        return (None, None, data);
    }
    let header_len = if flags & SOURCE_META_FLAG_GID != 0 {
        if data.len() < SOURCE_META_MAX_HEADER_LEN {
            return (None, None, data);
        }
        SOURCE_META_MAX_HEADER_LEN
    } else {
        SOURCE_QOS_HEADER_LEN
    };
    let tag = data[9];
    let qos = if (tag & SOURCE_QOS_VALID) != 0 {
        Some(SourceQos {
            tag,
            deadline_ns: u64::from_be_bytes(data[14..22].try_into().unwrap()),
            lifespan_ns: u64::from_be_bytes(data[22..30].try_into().unwrap()),
            lease_ns: u64::from_be_bytes(data[30..38].try_into().unwrap()),
        })
    } else {
        None
    };
    let gid = if flags & SOURCE_META_FLAG_GID != 0 {
        let mut value = [0u8; 16];
        value.copy_from_slice(&data[SOURCE_QOS_HEADER_LEN..SOURCE_META_MAX_HEADER_LEN]);
        Some(value)
    } else {
        None
    };
    if qos.is_none() && gid.is_none() {
        return (None, None, data);
    }
    (qos, gid, &data[header_len..])
}

/// Split an optional source-QoS header from a decoded payload.
pub fn split_source_qos(data: &[u8]) -> (Option<SourceQos>, &[u8]) {
    let (qos, _gid, payload) = split_source_meta(data);
    (qos, payload)
}

/// Upper bound for the framed payload, shared with the QUIC wire cap so the
/// two cannot drift apart.
pub const MAX_FRAME_PAYLOAD: usize = crate::quic_transport::MAX_QUIC_PAYLOAD;
pub(crate) const TOPIC_FRAME_HEADER: usize = 4 + 8 + 4;
const READ_CHUNK: usize = 64 * 1024;
/// Preallocate contiguous storage for common sensor frames. Above this bound
/// the reader grows in `READ_CHUNK` steps so a peer cannot force a huge
/// allocation just by declaring a large length.
const PREALLOCATE_LIMIT: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopicFrame {
    pub domain_id: u32,
    pub topic_hash: TopicHash,
    pub data: Vec<u8>,
}

/// Outbound payload before topic framing.
///
/// `Raw` keeps an uncompressed sample borrowed so the QUIC broker can write it
/// without materializing a full tagged copy. `Tagged` is an owned payload that
/// already starts with the one-byte compression tag (compressed payloads also
/// carry the four-byte original length after it); QKD-sealed payloads use the
/// same variant because their plaintext is no longer available.
pub enum WirePayload<'a> {
    Raw(&'a [u8]),
    Tagged(Vec<u8>),
}

impl WirePayload<'_> {
    /// Number of payload bytes after the fixed 16-byte topic frame header.
    pub fn wire_len(&self) -> usize {
        match self {
            Self::Raw(data) => 1 + data.len(),
            Self::Tagged(data) => data.len(),
        }
    }

    /// Materialize the payload with its compression tag for paths that need
    /// contiguous bytes (datagrams and the legacy bulk-chunk splitter).
    pub fn into_tagged(self) -> Vec<u8> {
        match self {
            Self::Raw(data) => {
                let mut out = Vec::with_capacity(1 + data.len());
                out.push(0);
                out.extend_from_slice(data);
                out
            }
            Self::Tagged(data) => data,
        }
    }
}

/// A topic frame whose payload may still borrow the caller's sample buffer.
pub struct WireFrame<'a> {
    pub domain_id: u32,
    pub topic_hash: TopicHash,
    pub payload: WirePayload<'a>,
}

fn wire_header(
    domain_id: u32,
    topic_hash: TopicHash,
    len: usize,
) -> Result<[u8; TOPIC_FRAME_HEADER], String> {
    if len > MAX_FRAME_PAYLOAD {
        return Err("frame payload exceeds maximum".to_string());
    }
    let len = u32::try_from(len).map_err(|_| "frame payload does not fit in u32".to_string())?;
    let mut header = [0u8; TOPIC_FRAME_HEADER];
    header[0..4].copy_from_slice(&domain_id.to_be_bytes());
    header[4..12].copy_from_slice(&topic_hash.to_be_bytes());
    header[12..16].copy_from_slice(&len.to_be_bytes());
    Ok(header)
}

/// Encode a borrowed outbound frame as one datagram-sized buffer.
pub fn encode_wire_frame(frame: &WireFrame<'_>) -> Result<Vec<u8>, String> {
    let wire_len = frame.payload.wire_len();
    let header = wire_header(frame.domain_id, frame.topic_hash, wire_len)?;
    let mut buf = Vec::with_capacity(TOPIC_FRAME_HEADER + wire_len);
    buf.extend_from_slice(&header);
    match &frame.payload {
        WirePayload::Raw(data) => {
            buf.push(0);
            buf.extend_from_slice(data);
        }
        WirePayload::Tagged(data) => buf.extend_from_slice(data),
    }
    Ok(buf)
}

/// Write a borrowed outbound frame to a QUIC stream.
///
/// Raw payloads avoid a full-frame copy: the header and zero tag go out as one
/// small write followed by the sample slice. Small frames still use a single
/// stack buffer to avoid an extra async yield.
pub async fn write_wire_frame(
    send: &mut quinn::SendStream,
    frame: &WireFrame<'_>,
) -> Result<(), String> {
    let wire_len = frame.payload.wire_len();
    let header = wire_header(frame.domain_id, frame.topic_hash, wire_len)?;
    match &frame.payload {
        WirePayload::Raw(data) if wire_len <= 1024 => {
            let mut small = [0u8; TOPIC_FRAME_HEADER + 1 + 1024];
            small[..TOPIC_FRAME_HEADER].copy_from_slice(&header);
            small[TOPIC_FRAME_HEADER] = 0;
            small[TOPIC_FRAME_HEADER + 1..TOPIC_FRAME_HEADER + 1 + data.len()]
                .copy_from_slice(data);
            send.write_all(&small[..TOPIC_FRAME_HEADER + 1 + data.len()])
                .await
                .map_err(|e| format!("write frame: {e}"))
        }
        WirePayload::Raw(data) => {
            let mut tagged_header = [0u8; TOPIC_FRAME_HEADER + 1];
            tagged_header[..TOPIC_FRAME_HEADER].copy_from_slice(&header);
            send.write_all(&tagged_header)
                .await
                .map_err(|e| format!("write frame header: {e}"))?;
            send.write_all(data)
                .await
                .map_err(|e| format!("write frame payload: {e}"))
        }
        WirePayload::Tagged(data) if wire_len <= 1024 => {
            let mut small = [0u8; TOPIC_FRAME_HEADER + 1024];
            small[..TOPIC_FRAME_HEADER].copy_from_slice(&header);
            small[TOPIC_FRAME_HEADER..TOPIC_FRAME_HEADER + data.len()].copy_from_slice(data);
            send.write_all(&small[..TOPIC_FRAME_HEADER + data.len()])
                .await
                .map_err(|e| format!("write frame: {e}"))
        }
        WirePayload::Tagged(data) => {
            send.write_all(&header)
                .await
                .map_err(|e| format!("write frame header: {e}"))?;
            send.write_all(data)
                .await
                .map_err(|e| format!("write frame payload: {e}"))
        }
    }
}

pub fn encode_topic_frame(frame: &TopicFrame) -> Result<Vec<u8>, String> {
    let len = u32::try_from(frame.data.len())
        .map_err(|_| "frame payload does not fit in u32".to_string())?;
    if frame.data.len() > MAX_FRAME_PAYLOAD {
        return Err("frame payload exceeds maximum".to_string());
    }
    let mut buf = Vec::with_capacity(TOPIC_FRAME_HEADER + frame.data.len());
    buf.extend_from_slice(&frame.domain_id.to_be_bytes());
    buf.extend_from_slice(&frame.topic_hash.to_be_bytes());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(&frame.data);
    Ok(buf)
}

pub fn decode_topic_frame(buf: &[u8]) -> Result<TopicFrame, &'static str> {
    if buf.len() < TOPIC_FRAME_HEADER {
        return Err("frame too short");
    }
    let domain_id = u32::from_be_bytes(buf[0..4].try_into().unwrap());
    let topic_hash = u64::from_be_bytes(buf[4..12].try_into().unwrap());
    let len = u32::from_be_bytes(buf[12..16].try_into().unwrap()) as usize;
    if len > MAX_FRAME_PAYLOAD {
        return Err("frame payload exceeds maximum");
    }
    let data = buf
        .get(TOPIC_FRAME_HEADER..TOPIC_FRAME_HEADER + len)
        .ok_or("truncated frame")?
        .to_vec();
    Ok(TopicFrame {
        domain_id,
        topic_hash,
        data,
    })
}

/// Async read from a QUIC receive stream: header, then the declared payload.
pub async fn read_topic_frame(recv: &mut quinn::RecvStream) -> Result<TopicFrame, String> {
    let mut header = [0u8; TOPIC_FRAME_HEADER];
    recv.read_exact(&mut header)
        .await
        .map_err(|e| format!("read frame header: {e}"))?;
    let len = u32::from_be_bytes(header[12..16].try_into().unwrap()) as usize;
    if len > MAX_FRAME_PAYLOAD {
        return Err("frame payload exceeds maximum".to_string());
    }
    let mut data = Vec::with_capacity(len.min(PREALLOCATE_LIMIT));
    let mut remaining = len;
    while remaining > 0 {
        let take = remaining.min(READ_CHUNK);
        let start = data.len();
        data.resize(start + take, 0);
        recv.read_exact(&mut data[start..])
            .await
            .map_err(|e| format!("read frame payload: {e}"))?;
        remaining -= take;
    }
    Ok(TopicFrame {
        domain_id: u32::from_be_bytes(header[0..4].try_into().unwrap()),
        topic_hash: u64::from_be_bytes(header[4..12].try_into().unwrap()),
        data,
    })
}

/// Async write helper symmetric with [`read_topic_frame`].
///
/// Writes the fixed header and payload separately. This avoids allocating and
/// copying a second buffer the size of the message on the large-frame path.
pub async fn write_topic_frame(
    send: &mut quinn::SendStream,
    frame: &TopicFrame,
) -> Result<(), String> {
    let len = u32::try_from(frame.data.len())
        .map_err(|_| "frame payload does not fit in u32".to_string())?;
    if frame.data.len() > MAX_FRAME_PAYLOAD {
        return Err("frame payload exceeds maximum".to_string());
    }
    let mut header = [0u8; TOPIC_FRAME_HEADER];
    header[0..4].copy_from_slice(&frame.domain_id.to_be_bytes());
    header[4..12].copy_from_slice(&frame.topic_hash.to_be_bytes());
    header[12..16].copy_from_slice(&len.to_be_bytes());
    if frame.data.len() <= 1024 {
        // Small frames: one write avoids an extra async yield on the hot
        // 64B-1KiB path. Large frames keep the zero-extra-copy two-write path.
        let mut small = [0u8; TOPIC_FRAME_HEADER + 1024];
        small[..TOPIC_FRAME_HEADER].copy_from_slice(&header);
        small[TOPIC_FRAME_HEADER..TOPIC_FRAME_HEADER + frame.data.len()]
            .copy_from_slice(&frame.data);
        let total = TOPIC_FRAME_HEADER + frame.data.len();
        send.write_all(&small[..total])
            .await
            .map_err(|e| format!("write frame: {e}"))
    } else {
        send.write_all(&header)
            .await
            .map_err(|e| format!("write frame header: {e}"))?;
        send.write_all(&frame.data)
            .await
            .map_err(|e| format!("write frame payload: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let frame = TopicFrame {
            domain_id: 7,
            topic_hash: 0xabcdef,
            data: vec![1, 2, 3, 4],
        };
        assert_eq!(
            decode_topic_frame(&encode_topic_frame(&frame).unwrap()).unwrap(),
            frame
        );
    }

    #[test]
    fn round_trips_empty_payload() {
        let frame = TopicFrame {
            domain_id: 0,
            topic_hash: 0,
            data: Vec::new(),
        };
        assert_eq!(
            decode_topic_frame(&encode_topic_frame(&frame).unwrap()).unwrap(),
            frame
        );
    }

    #[test]
    fn rejects_short_header() {
        assert_eq!(
            decode_topic_frame(&[0u8; 8]).unwrap_err(),
            "frame too short"
        );
    }

    #[test]
    fn rejects_truncated_payload() {
        let frame = TopicFrame {
            domain_id: 0,
            topic_hash: 1,
            data: vec![9; 10],
        };
        let mut encoded = encode_topic_frame(&frame).unwrap();
        encoded.truncate(TOPIC_FRAME_HEADER + 3);
        assert_eq!(decode_topic_frame(&encoded).unwrap_err(), "truncated frame");
    }

    #[test]
    fn rejects_oversized_declared_length() {
        let mut header = [0u8; TOPIC_FRAME_HEADER];
        let len = (MAX_FRAME_PAYLOAD + 1) as u32;
        header[12..16].copy_from_slice(&len.to_be_bytes());
        assert_eq!(
            decode_topic_frame(&header).unwrap_err(),
            "frame payload exceeds maximum"
        );
    }

    #[test]
    fn raw_wire_payload_encodes_with_zero_tag() {
        let raw = b"raw payload";
        let wire_frame = WireFrame {
            domain_id: 3,
            topic_hash: 0x42,
            payload: WirePayload::Raw(raw),
        };
        assert_eq!(wire_frame.payload.wire_len(), raw.len() + 1);
        let encoded = encode_wire_frame(&wire_frame).unwrap();
        let frame = decode_topic_frame(&encoded).unwrap();
        assert_eq!(frame.domain_id, 3);
        assert_eq!(frame.topic_hash, 0x42);
        assert_eq!(frame.data[0], 0);
        assert_eq!(&frame.data[1..], raw);
    }

    #[test]
    fn tagged_wire_payload_is_written_verbatim() {
        let tagged = vec![1, 0, 0, 0, 7, 9, 9];
        let wire_frame = WireFrame {
            domain_id: 3,
            topic_hash: 4,
            payload: WirePayload::Tagged(tagged.clone()),
        };
        assert_eq!(wire_frame.payload.wire_len(), tagged.len());
        let encoded = encode_wire_frame(&wire_frame).unwrap();
        let frame = decode_topic_frame(&encoded).unwrap();
        assert_eq!(frame.data, tagged);
    }

    #[test]
    fn raw_wire_payload_materializes_with_zero_tag() {
        let payload = WirePayload::Raw(b"abc");
        assert_eq!(payload.into_tagged(), vec![0, b'a', b'b', b'c']);
    }

    #[test]
    fn source_qos_header_round_trips_and_leaves_plain_payloads_alone() {
        let qos = SourceQos {
            tag: SOURCE_QOS_VALID | crate::types::SOURCE_QOS_RELIABLE,
            deadline_ns: 123,
            lifespan_ns: u64::MAX,
            lease_ns: 456,
        };
        let wrapped = wrap_source_qos(b"payload", Some(qos));
        assert_eq!(wrapped.len(), SOURCE_QOS_HEADER_LEN + 7);
        let (decoded, payload) = split_source_qos(&wrapped);
        assert_eq!(decoded, Some(qos));
        assert_eq!(payload, b"payload");

        let plain = b"not wrapped";
        let (decoded, payload) = split_source_qos(plain);
        assert_eq!(decoded, None);
        assert_eq!(payload, plain);
        assert_eq!(wrap_source_qos(plain, None).as_ref(), plain);

        let gid = [7u8; 16];
        let wrapped = wrap_source_meta(b"payload", Some(qos), Some(gid));
        assert_eq!(wrapped.len(), SOURCE_META_MAX_HEADER_LEN + 7);
        let (decoded_qos, decoded_gid, payload) = split_source_meta(&wrapped);
        assert_eq!(decoded_qos, Some(qos));
        assert_eq!(decoded_gid, Some(gid));
        assert_eq!(payload, b"payload");
        let wrapped_gid_only = wrap_source_meta(b"x", None, Some(gid));
        let (decoded_qos, decoded_gid, payload) = split_source_meta(&wrapped_gid_only);
        assert_eq!(decoded_qos, None);
        assert_eq!(decoded_gid, Some(gid));
        assert_eq!(payload, b"x");
    }
}
