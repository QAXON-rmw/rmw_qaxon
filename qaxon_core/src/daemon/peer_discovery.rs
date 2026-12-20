use ring::hmac;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::time::Duration;

use crate::broker::transport::BrokerTransport;
use crate::security_mode::SecurityMode;

pub const DAEMON_MULTICAST_ADDR: &str = "239.255.0.2";
pub const DAEMON_HELLO_INTERVAL_MS: u64 = 500;
pub const DAEMON_MULTICAST_PORT: u16 = 7403;
/// Maximum authenticated UDP HELLO packet size. The sender enforces this bound
/// and the receiver allocates a matching buffer so a valid unsigned base HELLO
/// can never be silently truncated by a larger certificate-chain envelope.
pub const MAX_HELLO_PACKET_LEN: usize = 16 * 1024;

/// Daemon-to-daemon HELLO/control multicast port; `QAXON_DAEMON_MULTICAST_PORT`
/// overrides the default. Tests use this to keep a spawned daemon from
/// discovering unrelated daemons on the host.
pub fn daemon_multicast_port() -> u16 {
    std::env::var("QAXON_DAEMON_MULTICAST_PORT")
        .ok()
        .and_then(|value| value.trim().parse::<u16>().ok())
        .filter(|port| *port != 0)
        .unwrap_or(DAEMON_MULTICAST_PORT)
}

/// Maximum domains encoded in a HELLO. Encoder and decoder must agree, or a
/// daemon with more domains would shift the trailing QKD/security fields and
/// the HELLO would fail to parse.
const MAX_HELLO_DOMAINS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloDaemon {
    pub daemon_id: u64,
    pub quic_port: u16,
    pub domains: Vec<u32>,
    pub generation: u64,
    /// SAE identity advertised only when this daemon runs in QKD mode.
    pub qkd_sae_id: Option<String>,
    pub security_mode: SecurityMode,
    /// Broker gateway protocol version. `0` means the peer does not use the
    /// per-host broker and is incompatible with gateway-mode hosts.
    pub gateway_version: u8,
    /// The host broker's data port, or `0` when no broker is running.
    pub broker_port: u16,
    /// The broker's separate QUIC bulk endpoint, or `0` when it has none.
    pub bulk_port: u16,
    /// Broker data-plane transport. QUIC keeps the legacy 3-byte gateway
    /// trailer; TCP/TLS appends one transport byte.
    pub transport: BrokerTransport,
}

#[derive(Debug, Clone)]
pub struct HelloDaemonMessage {
    pub hello: HelloDaemon,
    pub src_addr: SocketAddr,
}

#[derive(Debug, Clone)]
pub struct QkdControlMessage {
    pub data: Vec<u8>,
    pub src_addr: SocketAddr,
}

/// Magic suffix marking an authenticated discovery HELLO. The base HELLO is
/// unchanged; the authentication payload and its length precede this suffix.
pub const HELLO_AUTH_MAGIC: &[u8; 8] = b"QXHAUTH1";
const HELLO_AUTH_TLS: u8 = 1;
const HELLO_AUTH_QKD: u8 = 2;
const HELLO_AUTH_TLS_OCSP: u8 = 3;
const HELLO_AUTH_TLS_PQ: u8 = 6;
const HELLO_AUTH_TLS_OCSP_PQ: u8 = 7;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QkdHelloAuthEntry {
    pub target_daemon_id: u64,
    pub key_id: String,
    pub tag: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelloAuth {
    Unsigned,
    Tls {
        certificate_chain: Vec<Vec<u8>>,
        signature: Vec<u8>,
        ocsp_response: Vec<u8>,
        classical_payload: Vec<u8>,
        pq_trailer: Vec<u8>,
    },
    Qkd {
        entries: Vec<QkdHelloAuthEntry>,
    },
}

#[derive(Debug, Clone)]
pub struct DecodedHello {
    pub hello: HelloDaemon,
    pub auth: HelloAuth,
    pub base_len: usize,
}

#[derive(Debug, Clone)]
pub struct HelloAuthVerifier {
    pub local_daemon_id: u64,
    pub security_mode: SecurityMode,
    /// True when classic-mode mTLS is configured, making signed HELLOs
    /// mandatory. Zero-config classic remains explicitly unauthenticated.
    pub require_tls_auth: bool,
}

fn wrap_hello_auth(mut base: Vec<u8>, payload: &[u8]) -> Result<Vec<u8>, String> {
    if payload.len() > u16::MAX as usize {
        return Err("HELLO authentication payload exceeds u16 length".into());
    }
    let total = base
        .len()
        .checked_add(payload.len())
        .and_then(|len| len.checked_add(2 + HELLO_AUTH_MAGIC.len()))
        .ok_or_else(|| "HELLO authentication packet length overflow".to_string())?;
    if total > MAX_HELLO_PACKET_LEN {
        return Err(format!(
            "authenticated HELLO packet is {total} bytes; limit is {MAX_HELLO_PACKET_LEN}"
        ));
    }
    base.extend_from_slice(payload);
    base.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    base.extend_from_slice(HELLO_AUTH_MAGIC);
    Ok(base)
}

fn qkd_hello_auth_payload(base: &[u8]) -> Option<Vec<u8>> {
    let store = crate::qkd::QkdKeyStore::open().ok()?;
    let sessions = store.active_sessions();
    let mut payload = Vec::new();
    payload.push(HELLO_AUTH_QKD);
    let mut count = 0u16;
    let mut body = Vec::new();
    for session in sessions {
        if session.remote_daemon_id == 0 || session.key_id.is_empty() || session.key_id.len() > 192
        {
            continue;
        }
        let mut signed = Vec::with_capacity(base.len() + 8 + session.key_id.len());
        signed.extend_from_slice(base);
        signed.extend_from_slice(&session.remote_daemon_id.to_le_bytes());
        signed.extend_from_slice(session.key_id.as_bytes());
        let key = hmac::Key::new(hmac::HMAC_SHA256, &session.key);
        let tag = hmac::sign(&key, &signed);
        body.extend_from_slice(&session.remote_daemon_id.to_le_bytes());
        body.extend_from_slice(&(session.key_id.len() as u16).to_le_bytes());
        body.extend_from_slice(session.key_id.as_bytes());
        body.extend_from_slice(tag.as_ref());
        count = count.saturating_add(1);
        if payload.len() + body.len() + 2 > u16::MAX as usize || count >= 64 {
            break;
        }
    }
    if count == 0 {
        return None;
    }
    payload.extend_from_slice(&count.to_le_bytes());
    payload.extend_from_slice(&body);
    Some(payload)
}

/// Encode a HELLO and attach a TLS certificate signature or per-peer QKD
/// session HMACs when credentials are available. Initial QKD bootstrap HELLOs
/// before any session key exists remain unsigned; the QUIC PSK handshake
/// authenticates the peer, and subsequent HELLOs are HMAC-protected.
pub fn encode_hello_daemon_authenticated(hello: &HelloDaemon) -> Vec<u8> {
    let base = encode_hello_daemon(hello);
    match crate::security_config::tls_hello_auth_payload(&base) {
        Ok(Some(payload)) => match wrap_hello_auth(base.clone(), &payload) {
            Ok(packet) => return packet,
            Err(error) => crate::security_config::audit_event("hello_auth_failed", &error),
        },
        Ok(None) => {}
        Err(error) => crate::security_config::audit_event("hello_auth_failed", &error),
    }
    if hello.security_mode == SecurityMode::Qkd {
        if let Some(payload) = qkd_hello_auth_payload(&base) {
            match wrap_hello_auth(base.clone(), &payload) {
                Ok(packet) => return packet,
                Err(error) => crate::security_config::audit_event("hello_auth_failed", &error),
            }
        }
    }
    base
}

fn verify_hello_auth(
    decoded: &DecodedHello,
    base: &[u8],
    verifier: &HelloAuthVerifier,
) -> Result<(), String> {
    match &decoded.auth {
        HelloAuth::Unsigned => {
            if verifier.require_tls_auth {
                return Err("unauthenticated discovery HELLO rejected".into());
            }
            if verifier.security_mode == SecurityMode::Qkd {
                if let Ok(store) = crate::qkd::QkdKeyStore::open() {
                    if store
                        .find_for_daemon(decoded.hello.daemon_id, true)
                        .is_some()
                    {
                        return Err(
                            "unsigned discovery HELLO rejected after QKD session establishment"
                                .into(),
                        );
                    }
                }
            }
            Ok(())
        }
        HelloAuth::Tls {
            certificate_chain,
            signature,
            ocsp_response,
            classical_payload,
            pq_trailer,
        } => {
            crate::security_config::verify_tls_hello_auth(
                base,
                certificate_chain,
                signature,
                ocsp_response,
                decoded.hello.daemon_id,
            )?;
            crate::pq::verify_composite_trailer(
                decoded.hello.daemon_id,
                base,
                classical_payload,
                pq_trailer,
            )
        }
        HelloAuth::Qkd { entries } => {
            let entry = entries
                .iter()
                .find(|entry| entry.target_daemon_id == verifier.local_daemon_id)
                .ok_or_else(|| {
                    "QKD HELLO has no authentication entry for this daemon".to_string()
                })?;
            let store = crate::qkd::QkdKeyStore::open()
                .map_err(|error| format!("open QKD key store for HELLO: {error}"))?;
            let session = store
                .find_for_daemon(decoded.hello.daemon_id, true)
                .ok_or_else(|| "no active QKD session for authenticated HELLO".to_string())?;
            if session.key_id != entry.key_id {
                return Err("QKD HELLO key id does not match active session".into());
            }
            let mut signed = Vec::with_capacity(base.len() + 8 + entry.key_id.len());
            signed.extend_from_slice(base);
            signed.extend_from_slice(&entry.target_daemon_id.to_le_bytes());
            signed.extend_from_slice(entry.key_id.as_bytes());
            let key = hmac::Key::new(hmac::HMAC_SHA256, &session.key);
            hmac::verify(&key, &signed, &entry.tag)
                .map_err(|_| "invalid QKD HELLO HMAC".to_string())
        }
    }
}

pub fn encode_hello_daemon(hello: &HelloDaemon) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    buf.push(0xdd);
    buf.extend(&hello.daemon_id.to_le_bytes());
    buf.extend(&hello.quic_port.to_le_bytes());
    buf.extend(&hello.generation.to_le_bytes());
    let domains = &hello.domains[..hello.domains.len().min(MAX_HELLO_DOMAINS)];
    buf.extend(&(domains.len() as u16).to_le_bytes());
    for d in domains {
        buf.extend(&d.to_le_bytes());
    }
    let qkd_sae = hello.qkd_sae_id.as_deref().unwrap_or("").as_bytes();
    buf.extend(&(qkd_sae.len() as u16).to_le_bytes());
    buf.extend(qkd_sae);
    buf.push(hello.security_mode.wire_value());
    buf.push(hello.gateway_version);
    buf.extend(&hello.broker_port.to_le_bytes());
    if hello.transport != BrokerTransport::Quic {
        buf.push(hello.transport.wire_value());
    }
    buf.extend(&hello.bulk_port.to_le_bytes());
    buf
}

fn decode_hello_daemon_base(buf: &[u8]) -> Result<HelloDaemon, &'static str> {
    if buf.len() < 21 || buf[0] != 0xdd {
        return Err("bad magic");
    }
    let daemon_id = u64::from_le_bytes(buf[1..9].try_into().unwrap());
    let quic_port = u16::from_le_bytes(buf[9..11].try_into().unwrap());
    let generation = u64::from_le_bytes(buf[11..19].try_into().unwrap());
    let domain_count_raw = u16::from_le_bytes(buf[19..21].try_into().unwrap()) as usize;
    // The count is attacker-controlled; clamp it to a small sane maximum and
    // to what the remaining HELLO bytes can actually hold before allocating.
    let domain_count = domain_count_raw.min(MAX_HELLO_DOMAINS);
    let mut domains = Vec::with_capacity(domain_count);
    let mut off = 21;
    for _ in 0..domain_count {
        if off + 4 > buf.len() {
            return Err("truncated");
        }
        domains.push(u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()));
        off += 4;
    }
    let (qkd_sae_id, security_mode) = if off == buf.len() {
        // Backward compatibility with daemons built before QKD support.
        (None, SecurityMode::Classic)
    } else {
        if off + 2 > buf.len() {
            return Err("truncated qkd sae length");
        }
        let len = u16::from_le_bytes(buf[off..off + 2].try_into().unwrap()) as usize;
        off += 2;
        if off + len > buf.len() {
            return Err("truncated qkd sae id");
        }
        let qkd_sae_id = if len == 0 {
            None
        } else {
            Some(
                std::str::from_utf8(&buf[off..off + len])
                    .map_err(|_| "invalid qkd sae id")?
                    .to_string(),
            )
        };
        off += len;
        let security_mode = if off == buf.len() {
            // Compatibility with the initial QKD-capable HELLO format.
            SecurityMode::Classic
        } else {
            let mode = SecurityMode::from_wire(buf[off]).ok_or("invalid security mode")?;
            off += 1;
            mode
        };
        (qkd_sae_id, security_mode)
    };
    // Optional gateway trailer: [gateway_version u8][broker_port u16] plus an
    // optional transport byte for non-QUIC brokers. QUIC keeps the legacy
    // 3-byte trailer so old and new QUIC daemons can still discover each
    // other.
    let (gateway_version, broker_port, transport, bulk_port) = if off == buf.len() {
        (0u8, 0u16, BrokerTransport::Quic, 0u16)
    } else if off + 3 == buf.len() {
        (
            buf[off],
            u16::from_le_bytes(buf[off + 1..off + 3].try_into().unwrap()),
            BrokerTransport::Quic,
            0,
        )
    } else if off + 4 == buf.len() {
        (
            buf[off],
            u16::from_le_bytes(buf[off + 1..off + 3].try_into().unwrap()),
            BrokerTransport::from_wire(buf[off + 3]).ok_or("invalid broker transport")?,
            0,
        )
    } else if off + 5 == buf.len() {
        (
            buf[off],
            u16::from_le_bytes(buf[off + 1..off + 3].try_into().unwrap()),
            BrokerTransport::Quic,
            u16::from_le_bytes(buf[off + 3..off + 5].try_into().unwrap()),
        )
    } else if off + 6 == buf.len() {
        (
            buf[off],
            u16::from_le_bytes(buf[off + 1..off + 3].try_into().unwrap()),
            BrokerTransport::from_wire(buf[off + 3]).ok_or("invalid broker transport")?,
            u16::from_le_bytes(buf[off + 4..off + 6].try_into().unwrap()),
        )
    } else {
        return Err("trailing hello data");
    };
    Ok(HelloDaemon {
        daemon_id,
        quic_port,
        domains,
        generation,
        qkd_sae_id,
        security_mode,
        gateway_version,
        broker_port,
        bulk_port,
        transport,
    })
}

fn parse_hello_auth(payload: &[u8]) -> Result<HelloAuth, &'static str> {
    let (kind, mut off) = payload.split_first().ok_or("empty HELLO auth payload")?;
    match *kind {
        HELLO_AUTH_TLS | HELLO_AUTH_TLS_OCSP | HELLO_AUTH_TLS_PQ | HELLO_AUTH_TLS_OCSP_PQ => {
            let has_ocsp = matches!(*kind, HELLO_AUTH_TLS_OCSP | HELLO_AUTH_TLS_OCSP_PQ);
            let has_pq = matches!(*kind, HELLO_AUTH_TLS_PQ | HELLO_AUTH_TLS_OCSP_PQ);
            if off.len() < 2 {
                return Err("truncated HELLO TLS auth");
            }
            let count = u16::from_le_bytes(off[..2].try_into().unwrap()) as usize;
            off = &off[2..];
            if count == 0 || count > 8 {
                return Err("invalid HELLO certificate count");
            }
            let mut certificate_chain = Vec::with_capacity(count);
            for _ in 0..count {
                if off.len() < 2 {
                    return Err("truncated HELLO certificate length");
                }
                let len = u16::from_le_bytes(off[..2].try_into().unwrap()) as usize;
                off = &off[2..];
                if off.len() < len {
                    return Err("truncated HELLO certificate");
                }
                certificate_chain.push(off[..len].to_vec());
                off = &off[len..];
            }
            if off.len() < 2 {
                return Err("truncated HELLO signature length");
            }
            let signature_len = u16::from_le_bytes(off[..2].try_into().unwrap()) as usize;
            off = &off[2..];
            if off.len() < signature_len {
                return Err("truncated HELLO signature");
            }
            let signature = off[..signature_len].to_vec();
            off = &off[signature_len..];
            let ocsp_response = if has_ocsp {
                if off.len() < 2 {
                    return Err("truncated HELLO OCSP length");
                }
                let ocsp_len = u16::from_le_bytes(off[..2].try_into().unwrap()) as usize;
                off = &off[2..];
                if ocsp_len == 0 || off.len() < ocsp_len {
                    return Err("truncated HELLO OCSP response");
                }
                let ocsp = off[..ocsp_len].to_vec();
                off = &off[ocsp_len..];
                ocsp
            } else {
                Vec::new()
            };
            let (classical_payload, pq_trailer) = if has_pq {
                if off.is_empty() {
                    return Err("missing HELLO ML-DSA trailer");
                }
                let classical_len = payload.len() - off.len();
                if classical_len == 0 {
                    return Err("invalid HELLO ML-DSA trailer");
                }
                (payload[..classical_len].to_vec(), off.to_vec())
            } else {
                if !off.is_empty() {
                    return Err("trailing HELLO TLS auth data");
                }
                (payload.to_vec(), Vec::new())
            };
            Ok(HelloAuth::Tls {
                certificate_chain,
                signature,
                ocsp_response,
                classical_payload,
                pq_trailer,
            })
        }
        HELLO_AUTH_QKD => {
            if off.len() < 2 {
                return Err("truncated QKD HELLO auth");
            }
            let count = u16::from_le_bytes(off[..2].try_into().unwrap()) as usize;
            off = &off[2..];
            if count == 0 || count > 64 {
                return Err("invalid QKD HELLO auth count");
            }
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                if off.len() < 10 {
                    return Err("truncated QKD HELLO auth entry");
                }
                let target_daemon_id = u64::from_le_bytes(off[..8].try_into().unwrap());
                let key_id_len = u16::from_le_bytes(off[8..10].try_into().unwrap()) as usize;
                off = &off[10..];
                if off.len() < key_id_len + 32 {
                    return Err("truncated QKD HELLO auth entry");
                }
                let key_id = std::str::from_utf8(&off[..key_id_len])
                    .map_err(|_| "invalid QKD HELLO key id")?
                    .to_string();
                let mut tag = [0u8; 32];
                tag.copy_from_slice(&off[key_id_len..key_id_len + 32]);
                off = &off[key_id_len + 32..];
                entries.push(QkdHelloAuthEntry {
                    target_daemon_id,
                    key_id,
                    tag,
                });
            }
            if !off.is_empty() {
                return Err("trailing QKD HELLO auth data");
            }
            Ok(HelloAuth::Qkd { entries })
        }
        _ => Err("unknown HELLO auth kind"),
    }
}

/// Decode a HELLO and its optional authentication envelope without verifying
/// the signature/HMAC. Callers processing discovery must verify it.
pub fn decode_hello_daemon_auth(buf: &[u8]) -> Result<DecodedHello, &'static str> {
    if buf.len() >= HELLO_AUTH_MAGIC.len() + 2
        && &buf[buf.len() - HELLO_AUTH_MAGIC.len()..] == HELLO_AUTH_MAGIC
    {
        let len_pos = buf.len() - HELLO_AUTH_MAGIC.len() - 2;
        let payload_len =
            u16::from_le_bytes(buf[len_pos..len_pos + 2].try_into().unwrap()) as usize;
        if payload_len > len_pos {
            return Err("HELLO auth payload length exceeds packet");
        }
        let payload_start = len_pos - payload_len;
        let auth = parse_hello_auth(&buf[payload_start..len_pos])?;
        let hello = decode_hello_daemon_base(&buf[..payload_start])?;
        Ok(DecodedHello {
            hello,
            auth,
            base_len: payload_start,
        })
    } else {
        let hello = decode_hello_daemon_base(buf)?;
        Ok(DecodedHello {
            hello,
            auth: HelloAuth::Unsigned,
            base_len: buf.len(),
        })
    }
}

/// Decode a HELLO, accepting an attached authentication envelope but not
/// verifying it. Discovery listeners must use [`verify_hello_packet`]; this
/// compatibility helper keeps tests/utilities simple and never grants trust.
pub fn decode_hello_daemon(buf: &[u8]) -> Result<HelloDaemon, &'static str> {
    decode_hello_daemon_auth(buf).map(|decoded| decoded.hello)
}

/// Decode and verify a discovery HELLO packet according to `verifier`.
pub fn verify_hello_packet(
    buf: &[u8],
    verifier: &HelloAuthVerifier,
) -> Result<HelloDaemon, String> {
    let decoded = decode_hello_daemon_auth(buf).map_err(|error| error.to_string())?;
    let base = &buf[..decoded.base_len];
    verify_hello_auth(&decoded, base, verifier)?;
    Ok(decoded.hello)
}

pub fn start_daemon_multicast_listener(
    port: u16,
    hello_tx: std::sync::mpsc::SyncSender<HelloDaemonMessage>,
    qkd_tx: std::sync::mpsc::SyncSender<QkdControlMessage>,
) -> std::io::Result<()> {
    start_daemon_multicast_listener_authenticated(
        port,
        hello_tx,
        qkd_tx,
        HelloAuthVerifier {
            local_daemon_id: 0,
            security_mode: SecurityMode::Classic,
            require_tls_auth: false,
        },
    )
}

pub fn start_daemon_multicast_listener_authenticated(
    port: u16,
    hello_tx: std::sync::mpsc::SyncSender<HelloDaemonMessage>,
    qkd_tx: std::sync::mpsc::SyncSender<QkdControlMessage>,
    verifier: HelloAuthVerifier,
) -> std::io::Result<()> {
    let socket = bind_multicast_listener_socket(port)?;
    let mcast_addr: Ipv4Addr = DAEMON_MULTICAST_ADDR.parse().unwrap();
    // Multicast may be unavailable (containers, isolated network namespaces,
    // no multicast route). Configuration peers still deliver a unicast HELLO to
    // this bound port, so a failed join must not prevent listening.
    if let Err(error) = socket.join_multicast_v4(&mcast_addr, &Ipv4Addr::UNSPECIFIED) {
        eprintln!(
            "qaxon_daemon: multicast join failed: {error} (static daemon peers still supported)"
        );
    }
    for ip in non_loopback_ipv4s() {
        let _ = socket.join_multicast_v4(&mcast_addr, &ip);
    }
    socket.set_read_timeout(Some(Duration::from_secs(1)))?;

    std::thread::spawn(move || {
        // Larger than the HELLO cap so authenticated revocation-push control
        // datagrams carrying a CRL can also be received over UDP.
        let mut buf = vec![0u8; 65_535];
        loop {
            match socket.recv_from(&mut buf) {
                Ok((n, src)) => {
                    if buf[..n].first() == Some(&0xdd) {
                        if n > MAX_HELLO_PACKET_LEN {
                            crate::security_config::audit_event(
                                "peer_rejected",
                                &format!("discovery HELLO from {src}: packet exceeds {MAX_HELLO_PACKET_LEN} bytes"),
                            );
                            continue;
                        }
                        let hello = match verify_hello_packet(&buf[..n], &verifier) {
                            Ok(hello) => hello,
                            Err(error) => {
                                crate::security_config::audit_event(
                                    "peer_rejected",
                                    &format!("discovery HELLO from {src}: {error}"),
                                );
                                continue;
                            }
                        };
                        // Bounded queue: when the sync consumer is busy (e.g.
                        // blocked on a dead peer's connect timeout), drop the
                        // HELLO instead of growing memory without bound. The
                        // next periodic HELLO (100 ms) retries anyway.
                        let _ = hello_tx.try_send(HelloDaemonMessage {
                            hello,
                            src_addr: src,
                        });
                    } else if matches!(
                        buf[..n].first(),
                        Some(&crate::qkd::MSG_QKD_KEY_ANNOUNCE)
                            | Some(&crate::qkd::MSG_QKD_KEY_ACK)
                            | Some(&crate::qkd::MSG_QKD_KEY_ERROR)
                            | Some(&crate::security_config::MSG_REVOCATION_PUSH)
                            | Some(&crate::security_config::MSG_REVOCATION_PUSH_ACK)
                            | Some(&crate::security_config::MSG_REVOCATION_PUSH_CHUNK)
                    ) || buf[..n].starts_with(crate::qkd::QKD_CONTROL_MAGIC)
                    {
                        let _ = qkd_tx.try_send(QkdControlMessage {
                            data: buf[..n].to_vec(),
                            src_addr: src,
                        });
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => {
                    break;
                }
            }
        }
    });
    Ok(())
}

fn bind_multicast_listener_socket(port: u16) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    // Docker host networking places the host and container daemons in the same
    // network namespace. Set reuse before bind so both receive discovery.
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    socket.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into())?;
    Ok(socket.into())
}

pub fn send_hello_multicast(socket: &UdpSocket, hello: &HelloDaemon, port: u16) {
    let encoded = encode_hello_daemon_authenticated(hello);
    let addr: std::net::SocketAddr = format!("{}:{}", DAEMON_MULTICAST_ADDR, port)
        .parse()
        .unwrap();
    let _ = socket.send_to(&encoded, addr);
}

pub fn send_hello_multicast_all_interfaces(sockets: &[UdpSocket], hello: &HelloDaemon, port: u16) {
    let encoded = encode_hello_daemon_authenticated(hello);
    send_control_all_interfaces(sockets, &encoded, port);
}

/// Send an authenticated daemon control datagram (for example a revocation
/// push) over multicast, limited broadcast, and each interface's directed
/// broadcast address. Returns the number of sockets/datagrams accepted.
pub fn send_control_all_interfaces_checked(
    sockets: &[UdpSocket],
    packet: &[u8],
    port: u16,
) -> Result<usize, String> {
    let mcast_addr: std::net::SocketAddr = format!("{}:{}", DAEMON_MULTICAST_ADDR, port)
        .parse()
        .unwrap();
    let bcast_addr: std::net::SocketAddr = format!("255.255.255.255:{}", port).parse().unwrap();
    let directed = directed_broadcasts(port);
    let mut targets = vec![mcast_addr, bcast_addr];
    targets.extend(directed);
    let mut sent = 0usize;
    let mut errors = Vec::new();
    for socket in sockets {
        for addr in &targets {
            match socket.send_to(packet, addr) {
                Ok(written) if written == packet.len() => sent += 1,
                Ok(written) => errors.push(format!(
                    "short send to {addr}: wrote {written}/{} bytes",
                    packet.len()
                )),
                Err(error) => errors.push(format!("send to {addr}: {error}")),
            }
        }
    }
    if sent > 0 {
        Ok(sent)
    } else if errors.is_empty() {
        Err("no control send interfaces are available".into())
    } else {
        Err(errors.join("; "))
    }
}

pub fn send_control_all_interfaces(sockets: &[UdpSocket], packet: &[u8], port: u16) {
    let _ = send_control_all_interfaces_checked(sockets, packet, port);
}

pub fn send_control_multicast_checked(
    socket: &UdpSocket,
    packet: &[u8],
    port: u16,
) -> Result<usize, String> {
    let mcast_addr: std::net::SocketAddr = format!("{}:{}", DAEMON_MULTICAST_ADDR, port)
        .parse()
        .unwrap();
    let bcast_addr: std::net::SocketAddr = format!("255.255.255.255:{}", port).parse().unwrap();
    let mut targets = vec![mcast_addr, bcast_addr];
    targets.extend(directed_broadcasts(port));
    let mut sent = 0usize;
    let mut errors = Vec::new();
    for addr in targets {
        match socket.send_to(packet, addr) {
            Ok(written) if written == packet.len() => sent += 1,
            Ok(written) => errors.push(format!(
                "short send to {addr}: wrote {written}/{} bytes",
                packet.len()
            )),
            Err(error) => errors.push(format!("send to {addr}: {error}")),
        }
    }
    if sent > 0 {
        Ok(sent)
    } else if errors.is_empty() {
        Err("no control multicast targets are available".into())
    } else {
        Err(errors.join("; "))
    }
}

pub fn send_control_multicast(socket: &UdpSocket, packet: &[u8], port: u16) {
    let _ = send_control_multicast_checked(socket, packet, port);
}

/// Directed subnet broadcasts, e.g. 192.168.1.255:7403 for 192.168.1.80/24.
/// Some APs drop 255.255.255.255 and multicast but forward the subnet
/// broadcast, so try both rather than requiring static peers.
fn directed_broadcasts(port: u16) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return out;
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null() && !ifa.ifa_netmask.is_null() {
                let family = (*ifa.ifa_addr).sa_family as i32;
                if family == libc::AF_INET {
                    let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                    let mask = &*(ifa.ifa_netmask as *const libc::sockaddr_in);
                    let ip = u32::from_ne_bytes(sin.sin_addr.s_addr.to_ne_bytes());
                    let netmask = u32::from_ne_bytes(mask.sin_addr.s_addr.to_ne_bytes());
                    let broadcast = ip | !netmask;
                    if broadcast != ip && broadcast != u32::MAX {
                        let addr =
                            SocketAddr::from((Ipv4Addr::from(broadcast.to_ne_bytes()), port));
                        if !out.contains(&addr) {
                            out.push(addr);
                        }
                    }
                }
            }
            cur = (*cur).ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    out
}

fn non_loopback_ipv4s() -> Vec<Ipv4Addr> {
    let mut addrs = Vec::new();
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) == 0 {
            let mut cur = ifap;
            while !cur.is_null() {
                let ifa = &*cur;
                if !ifa.ifa_addr.is_null() && !ifa.ifa_name.is_null() {
                    let family = (*ifa.ifa_addr).sa_family as i32;
                    if family == libc::AF_INET {
                        let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                        let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
                        if !ip.is_loopback() && !ip.is_unspecified() && !addrs.contains(&ip) {
                            addrs.push(ip);
                        }
                    }
                }
                cur = (*cur).ifa_next;
            }
            libc::freeifaddrs(ifap);
        }
    }
    addrs
}

fn set_multicast_interface(socket: &UdpSocket, ip: Ipv4Addr) -> std::io::Result<()> {
    let iface = libc::in_addr {
        s_addr: u32::from_ne_bytes(ip.octets()),
    };
    let ret = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_MULTICAST_IF,
            &iface as *const libc::in_addr as *const libc::c_void,
            std::mem::size_of::<libc::in_addr>() as libc::socklen_t,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Enumerate all non-loopback IPv4 interfaces and bind a UDP socket to each one.
/// This ensures the HelloDaemon multicast reaches peers on all connected networks.
pub fn bind_per_interface_sockets() -> Vec<UdpSocket> {
    let mut sockets = Vec::new();
    for ip in non_loopback_ipv4s() {
        if let Ok(sock) = UdpSocket::bind(SocketAddr::from((ip, 0))) {
            let _ = sock.set_multicast_loop_v4(true);
            let _ = sock.set_multicast_ttl_v4(1);
            let _ = sock.set_broadcast(true);
            if set_multicast_interface(&sock, ip).is_ok() {
                sockets.push(sock);
            }
        }
    }
    if sockets.is_empty() {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
            let mcast_addr: Ipv4Addr = DAEMON_MULTICAST_ADDR.parse().unwrap();
            let _ = sock.join_multicast_v4(&mcast_addr, &Ipv4Addr::UNSPECIFIED);
            let _ = sock.set_multicast_loop_v4(true);
            let _ = sock.set_multicast_ttl_v4(1);
            let _ = sock.set_broadcast(true);
            sockets.push(sock);
        }
    }
    sockets
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qkd_hello_hmac_authenticates_active_session() {
        use crate::qkd::{QkdKeyMaterial, QkdKeyStore};
        let _ = QkdKeyStore::destroy();
        let store = QkdKeyStore::create("sae-local").unwrap();
        let material = QkdKeyMaterial {
            key_id: "key-hello".into(),
            key: [0x5a; 32],
        };
        store.put(0x2222, "sae-peer", &material, true).unwrap();
        store
            .put(0x1111, "sae-local-peer", &material, true)
            .unwrap();
        let hello = HelloDaemon {
            daemon_id: 0x1111,
            quic_port: 7402,
            domains: vec![0],
            generation: 1,
            qkd_sae_id: Some("sae-local".into()),
            security_mode: SecurityMode::Qkd,
            gateway_version: 7,
            broker_port: 0,
            bulk_port: 0,
            transport: BrokerTransport::Quic,
        };
        let packet = encode_hello_daemon_authenticated(&hello);
        let decoded = decode_hello_daemon_auth(&packet).unwrap();
        assert!(matches!(decoded.auth, HelloAuth::Qkd { .. }));
        let verifier = HelloAuthVerifier {
            local_daemon_id: 0x2222,
            security_mode: SecurityMode::Qkd,
            require_tls_auth: false,
        };
        assert_eq!(verify_hello_packet(&packet, &verifier).unwrap(), hello);
        let mut tampered = packet.clone();
        tampered[10] ^= 0x01;
        assert!(verify_hello_packet(&tampered, &verifier).is_err());
        let unsigned = encode_hello_daemon(&hello);
        assert!(
            verify_hello_packet(&unsigned, &verifier).is_err(),
            "unsigned HELLO must be rejected once an active QKD session exists"
        );
        let _ = QkdKeyStore::destroy();
    }

    #[test]
    fn authenticated_hello_rejects_packets_above_receive_limit() {
        let base = encode_hello_daemon(&HelloDaemon {
            daemon_id: 1,
            quic_port: 7402,
            domains: vec![0],
            generation: 1,
            qkd_sae_id: None,
            security_mode: SecurityMode::Classic,
            gateway_version: 7,
            broker_port: 0,
            bulk_port: 0,
            transport: BrokerTransport::Quic,
        });
        let payload = vec![0u8; MAX_HELLO_PACKET_LEN];
        assert!(wrap_hello_auth(base.clone(), &payload).is_err());
        let fits = vec![0u8; 16];
        assert!(wrap_hello_auth(base, &fits).is_ok());
    }

    #[test]
    fn test_hello_daemon_encode_decode() {
        let hello = HelloDaemon {
            daemon_id: 0x1234,
            quic_port: 7402,
            domains: vec![0, 1, 5],
            generation: 42,
            qkd_sae_id: Some("sae-1".into()),
            security_mode: SecurityMode::Qkd,
            gateway_version: 5,
            broker_port: 48000,
            bulk_port: 48001,
            transport: BrokerTransport::Quic,
        };
        let encoded = encode_hello_daemon(&hello);
        let decoded = decode_hello_daemon(&encoded).unwrap();
        assert_eq!(hello.daemon_id, decoded.daemon_id);
        assert_eq!(hello.quic_port, decoded.quic_port);
        assert_eq!(hello.domains, decoded.domains);
        assert_eq!(hello.generation, decoded.generation);
        assert_eq!(hello.qkd_sae_id, decoded.qkd_sae_id);
        assert_eq!(hello.security_mode, decoded.security_mode);
        assert_eq!(hello.gateway_version, decoded.gateway_version);
        assert_eq!(hello.broker_port, decoded.broker_port);
        assert_eq!(hello.bulk_port, decoded.bulk_port);
    }

    #[test]
    fn rejects_malformed_gateway_trailer() {
        let hello = HelloDaemon {
            daemon_id: 6,
            quic_port: 7402,
            domains: vec![0],
            generation: 1,
            qkd_sae_id: None,
            security_mode: SecurityMode::Classic,
            gateway_version: 1,
            broker_port: 48000,
            bulk_port: 0,
            transport: BrokerTransport::Quic,
        };
        let mut tcp_hello = hello.clone();
        tcp_hello.transport = BrokerTransport::TcpTls;
        let mut invalid = encode_hello_daemon(&tcp_hello);
        let transport_at = invalid.len() - 3;
        invalid[transport_at] = 0xff;
        assert_eq!(
            decode_hello_daemon(&invalid).unwrap_err(),
            "invalid broker transport"
        );
        let base = encode_hello_daemon(&hello);
        let mut too_long = base;
        too_long.extend([0u8, 0, 0, 0]);
        assert_eq!(
            decode_hello_daemon(&too_long).unwrap_err(),
            "trailing hello data"
        );
    }

    #[test]
    fn tcp_transport_round_trips() {
        let mut hello = HelloDaemon {
            daemon_id: 8,
            quic_port: 7402,
            domains: vec![0],
            generation: 1,
            qkd_sae_id: None,
            security_mode: SecurityMode::Classic,
            gateway_version: 1,
            broker_port: 7447,
            bulk_port: 0,
            transport: BrokerTransport::TcpTls,
        };
        let decoded = decode_hello_daemon(&encode_hello_daemon(&hello)).unwrap();
        assert_eq!(decoded.transport, BrokerTransport::TcpTls);
        assert_eq!(decoded.broker_port, 7447);
        // QUIC must keep the legacy 3-byte trailer for old peers.
        hello.transport = BrokerTransport::Quic;
        let quic = encode_hello_daemon(&hello);
        let tcp_len = encoded_len_with_transport(&hello, BrokerTransport::TcpTls);
        assert_eq!(quic.len() + 1, tcp_len);
    }

    fn encoded_len_with_transport(hello: &HelloDaemon, transport: BrokerTransport) -> usize {
        let mut copy = hello.clone();
        copy.transport = transport;
        encode_hello_daemon(&copy).len()
    }

    #[test]
    fn pre_profile_qkd_hello_decodes_as_classic() {
        let hello = HelloDaemon {
            daemon_id: 1,
            quic_port: 7402,
            domains: vec![7],
            generation: 2,
            qkd_sae_id: Some("sae-old".into()),
            security_mode: SecurityMode::Qkd,
            gateway_version: 0,
            broker_port: 0,
            bulk_port: 0,
            transport: BrokerTransport::Quic,
        };
        let mut old = encode_hello_daemon(&hello);
        // Drop the security-mode byte and the gateway trailer to mimic the
        // initial QKD-capable HELLO format.
        old.truncate(old.len() - 6);
        assert_eq!(
            decode_hello_daemon(&old).unwrap().security_mode,
            SecurityMode::Classic
        );
    }

    #[test]
    fn multicast_listener_port_can_be_shared_by_host_network_containers() {
        let probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let first = bind_multicast_listener_socket(port).unwrap();
        let second = bind_multicast_listener_socket(port).unwrap();
        assert_eq!(first.local_addr().unwrap().port(), port);
        assert_eq!(second.local_addr().unwrap().port(), port);
    }

    #[test]
    fn test_decode_empty_buffer() {
        assert!(decode_hello_daemon(&[]).is_err());
        assert!(decode_hello_daemon(&[0xdd, 0x00]).is_err());
    }

    #[test]
    fn test_decode_bad_magic() {
        assert!(decode_hello_daemon(&[0x00; 20]).is_err());
    }

    #[test]
    fn hello_carries_gateway_version_and_broker_port() {
        let hello = HelloDaemon {
            daemon_id: 5,
            quic_port: 7402,
            domains: vec![0],
            generation: 1,
            qkd_sae_id: None,
            security_mode: SecurityMode::Classic,
            gateway_version: 1,
            broker_port: 48000,
            bulk_port: 0,
            transport: BrokerTransport::Quic,
        };
        let decoded = decode_hello_daemon(&encode_hello_daemon(&hello)).unwrap();
        assert_eq!(decoded.gateway_version, 1);
        assert_eq!(decoded.broker_port, 48000);
    }

    #[test]
    fn legacy_hello_decodes_as_gateway_version_zero() {
        let hello = HelloDaemon {
            daemon_id: 6,
            quic_port: 7402,
            domains: vec![2],
            generation: 3,
            qkd_sae_id: None,
            security_mode: SecurityMode::Qkd,
            gateway_version: 0,
            broker_port: 0,
            bulk_port: 0,
            transport: BrokerTransport::Quic,
        };
        let mut encoded = encode_hello_daemon(&hello);
        encoded.truncate(encoded.len() - 5); // drop the gateway/bulk trailer
        let decoded = decode_hello_daemon(&encoded).unwrap();
        assert_eq!(decoded.gateway_version, 0);
        assert_eq!(decoded.broker_port, 0);
        assert_eq!(decoded.security_mode, SecurityMode::Qkd);
    }

    #[test]
    fn hello_with_many_domains_still_decodes() {
        // The encoder and decoder must agree on the domain cap, otherwise the
        // trailing QKD/security fields shift and the HELLO fails to parse.
        let hello = HelloDaemon {
            daemon_id: 9,
            quic_port: 7402,
            domains: (0..100).collect(),
            generation: 1,
            qkd_sae_id: Some("sae".into()),
            security_mode: SecurityMode::Qkd,
            gateway_version: 0,
            broker_port: 0,
            bulk_port: 0,
            transport: BrokerTransport::Quic,
        };
        let encoded = encode_hello_daemon(&hello);
        let decoded = decode_hello_daemon(&encoded).unwrap();
        assert_eq!(decoded.domains.len(), MAX_HELLO_DOMAINS);
        assert_eq!(decoded.qkd_sae_id.as_deref(), Some("sae"));
        assert_eq!(decoded.security_mode, SecurityMode::Qkd);
    }
}
