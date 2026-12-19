//! `BROKER-HELLO` identity exchange.
//!
//! Sent as the first message on a bidirectional stream whenever a QUIC
//! connection is established, in either direction. Both sides key the
//! connection by the peer `daemon_id`.

use crate::broker::transport::BrokerTransport;
use crate::security_mode::{QuicCipher, SecurityMode};

/// Broker wire version. Bump when stream framing or relay semantics change:
/// version 4 adds striped bulk chunks for large best-effort QUIC frames on
/// top of version 3's persistent streams/datagrams. Version 5 adds the
/// separate bulk connection role. Version 6 carries source QoS and endpoint
/// GID metadata inside relayed topic payloads. Version 7 requires
/// authenticated graph sync and certificate-identity checks.
pub const GATEWAY_VERSION: u8 = 7;
pub const BROKER_HELLO_MAGIC: u8 = 0xb7;
/// Encoder and decoder must agree, or the trailing fields shift.
const MAX_DOMAINS: usize = 64;
const HEADER_LEN: usize = 1 + 1 + 8 + 1 + 1 + 2; // magic + version + daemon_id + mode + cipher + domain_count

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerHello {
    pub gateway_version: u8,
    pub daemon_id: u64,
    pub domains: Vec<u32>,
    pub security_mode: SecurityMode,
    pub cipher: QuicCipher,
    /// Data-plane transport. QUIC omits the trailing byte so older QUIC
    /// brokers can still decode the hello; TCP transports append it.
    pub transport: BrokerTransport,
    /// TCP bulk-stream role: false is the control connection, true is one of
    /// the striped large-frame connections.
    pub bulk: bool,
}

pub fn encode_broker_hello(hello: &BrokerHello) -> Vec<u8> {
    let mut buf = Vec::with_capacity(HEADER_LEN + hello.domains.len() * 4 + 1);
    buf.push(BROKER_HELLO_MAGIC);
    buf.push(hello.gateway_version);
    buf.extend(&hello.daemon_id.to_le_bytes());
    buf.push(hello.security_mode.wire_value());
    buf.push(cipher_wire(hello.cipher));
    let domains = &hello.domains[..hello.domains.len().min(MAX_DOMAINS)];
    buf.extend(&(domains.len() as u16).to_le_bytes());
    for d in domains {
        buf.extend(&d.to_le_bytes());
    }
    // Version 5 carries the transport and bulk-role byte for every transport,
    // including QUIC, so the control and bulk endpoints cannot confuse roles.
    buf.push(hello.transport.wire_value());
    buf.push(u8::from(hello.bulk));
    buf
}

pub fn decode_broker_hello(buf: &[u8]) -> Result<BrokerHello, &'static str> {
    if buf.len() < HEADER_LEN {
        return Err("truncated header");
    }
    if buf[0] != BROKER_HELLO_MAGIC {
        return Err("bad magic");
    }
    let gateway_version = buf[1];
    if gateway_version != GATEWAY_VERSION {
        return Err("gateway version mismatch");
    }
    let daemon_id = u64::from_le_bytes(buf[2..10].try_into().unwrap());
    let security_mode = SecurityMode::from_wire(buf[10]).ok_or("invalid security mode")?;
    let cipher = cipher_from_wire(buf[11]).ok_or("invalid cipher")?;
    let domain_count_raw = u16::from_le_bytes(buf[12..14].try_into().unwrap()) as usize;
    let domain_count = domain_count_raw.min(MAX_DOMAINS);
    let mut domains = Vec::with_capacity(domain_count);
    let mut off = 14;
    for _ in 0..domain_count {
        if off + 4 > buf.len() {
            return Err("truncated domains");
        }
        domains.push(u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()));
        off += 4;
    }
    let (transport, bulk) = if off + 2 == buf.len() {
        (
            BrokerTransport::from_wire(buf[off]).ok_or("invalid broker transport")?,
            buf[off + 1] != 0,
        )
    } else {
        return Err("missing broker transport/bulk trailer");
    };
    Ok(BrokerHello {
        gateway_version,
        daemon_id,
        domains,
        security_mode,
        cipher,
        transport,
        bulk,
    })
}

fn cipher_wire(cipher: QuicCipher) -> u8 {
    match cipher {
        QuicCipher::ChaCha20Poly1305 => 0,
        QuicCipher::Aes256Gcm => 1,
    }
}

fn cipher_from_wire(value: u8) -> Option<QuicCipher> {
    match value {
        0 => Some(QuicCipher::ChaCha20Poly1305),
        1 => Some(QuicCipher::Aes256Gcm),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> BrokerHello {
        BrokerHello {
            gateway_version: GATEWAY_VERSION,
            daemon_id: 0xdead_beef,
            domains: vec![0, 3, 7],
            security_mode: SecurityMode::Classic,
            cipher: QuicCipher::ChaCha20Poly1305,
            transport: BrokerTransport::Quic,
            bulk: false,
        }
    }

    #[test]
    fn tcp_transport_round_trips() {
        let mut hello = sample();
        hello.transport = BrokerTransport::TcpTls;
        hello.bulk = true;
        let encoded = encode_broker_hello(&hello);
        let decoded = decode_broker_hello(&encoded).unwrap();
        assert_eq!(decoded.transport, BrokerTransport::TcpTls);
        assert!(decoded.bulk);
    }

    #[test]
    fn quic_hello_carries_transport_and_bulk_role() {
        let encoded = encode_broker_hello(&sample());
        assert_eq!(encoded.len(), HEADER_LEN + sample().domains.len() * 4 + 2);
        let decoded = decode_broker_hello(&encoded).unwrap();
        assert_eq!(decoded.transport, BrokerTransport::Quic);
        assert!(!decoded.bulk);
    }

    #[test]
    fn round_trips() {
        let encoded = encode_broker_hello(&sample());
        assert_eq!(decode_broker_hello(&encoded).unwrap(), sample());
    }

    #[test]
    fn rejects_other_gateway_version() {
        let mut encoded = encode_broker_hello(&sample());
        encoded[1] = GATEWAY_VERSION + 1;
        assert_eq!(
            decode_broker_hello(&encoded).unwrap_err(),
            "gateway version mismatch"
        );
    }

    #[test]
    fn rejects_truncated_domains() {
        let mut encoded = encode_broker_hello(&sample());
        encoded.truncate(HEADER_LEN + 4);
        assert_eq!(
            decode_broker_hello(&encoded).unwrap_err(),
            "truncated domains"
        );
    }

    #[test]
    fn rejects_trailing_bytes() {
        let mut encoded = encode_broker_hello(&sample());
        encoded.extend([0, 0, 0]);
        assert_eq!(
            decode_broker_hello(&encoded).unwrap_err(),
            "missing broker transport/bulk trailer"
        );
    }

    #[test]
    fn rejects_bad_magic() {
        assert_eq!(decode_broker_hello(&[0x00; 14]).unwrap_err(), "bad magic");
    }

    #[test]
    fn domain_count_caps_at_max() {
        let mut hello = sample();
        hello.domains = (0..100).collect();
        let encoded = encode_broker_hello(&hello);
        assert_eq!(
            decode_broker_hello(&encoded).unwrap().domains.len(),
            MAX_DOMAINS
        );
    }

    #[test]
    fn zero_domain_hello_round_trips() {
        let mut hello = sample();
        hello.domains = Vec::new();
        assert_eq!(
            decode_broker_hello(&encode_broker_hello(&hello)).unwrap(),
            hello
        );
    }

    #[test]
    fn rejects_truncated_header() {
        assert_eq!(
            decode_broker_hello(&[0xb7; 5]).unwrap_err(),
            "truncated header"
        );
    }

    #[test]
    fn rejects_invalid_security_mode() {
        let mut encoded = encode_broker_hello(&sample());
        encoded[10] = 0xff;
        assert_eq!(
            decode_broker_hello(&encoded).unwrap_err(),
            "invalid security mode"
        );
    }

    #[test]
    fn rejects_invalid_cipher() {
        let mut encoded = encode_broker_hello(&sample());
        encoded[11] = 0xff;
        assert_eq!(decode_broker_hello(&encoded).unwrap_err(), "invalid cipher");
    }

    #[test]
    fn rejects_invalid_transport() {
        let mut encoded = encode_broker_hello(&sample());
        let len = encoded.len();
        encoded[len - 2] = 0xff;
        assert_eq!(
            decode_broker_hello(&encoded).unwrap_err(),
            "invalid broker transport"
        );
    }

    #[test]
    fn gateway_version_is_seven() {
        assert_eq!(GATEWAY_VERSION, 7);
    }
}
