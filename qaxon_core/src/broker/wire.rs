//! Broker topic frame: domain-tagged, length-prefixed payload.
//!
//! Layout: `domain_id: u32 | topic_hash: u64 | len: u32 | data`. `data` is the
//! compressed payload; encryption is layered in Phase 4.

use crate::types::TopicHash;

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
}
