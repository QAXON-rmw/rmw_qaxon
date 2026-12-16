//! Broker data-plane transport selection.
//!
//! Both endpoints must use the same transport. QUIC remains the default so an
//! upgrade does not change the wire path unless `QAXON_BROKER_TRANSPORT` is set.

/// Environment variable selecting the broker transport.
pub const BROKER_TRANSPORT_ENV: &str = "QAXON_BROKER_TRANSPORT";
pub const ALLOW_INSECURE_ENV: &str = "QAXON_ALLOW_INSECURE_BROKER";

/// Broker data-plane transport used between hosts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BrokerTransport {
    /// QUIC with persistent per-topic streams (the default).
    #[default]
    Quic,
    /// TLS 1.3 over a single TCP connection per host.
    TcpTls,
    /// Plaintext TCP. Explicitly opt-in; no confidentiality or authentication.
    TcpPlain,
}

impl BrokerTransport {
    /// Read `QAXON_BROKER_TRANSPORT`; unset or empty selects QUIC.
    pub fn from_env() -> Result<Self, String> {
        match std::env::var(BROKER_TRANSPORT_ENV) {
            Ok(value) => Self::parse(&value),
            Err(std::env::VarError::NotPresent) => Ok(Self::Quic),
            Err(error) => Err(format!("{BROKER_TRANSPORT_ENV}: {error}")),
        }
    }

    /// Parse a transport name.
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "quic" => Ok(Self::Quic),
            "tcp" | "tcp_tls" | "tcp-tls" | "tls" => Ok(Self::TcpTls),
            "tcp_plain" | "tcp-plain" | "plaintext" => Ok(Self::TcpPlain),
            other => Err(format!(
                "invalid {BROKER_TRANSPORT_ENV} '{other}'; expected quic, tcp_tls, or tcp_plain"
            )),
        }
    }

    /// Reject accidental plaintext use unless the operator explicitly opted in.
    pub fn ensure_allowed(self) -> Result<(), String> {
        if self == Self::TcpPlain && std::env::var(ALLOW_INSECURE_ENV).ok().as_deref() != Some("1")
        {
            return Err(format!(
                "QAXON_BROKER_TRANSPORT=tcp_plain is unencrypted and unauthenticated; \
                 set {ALLOW_INSECURE_ENV}=1 only on a trusted network"
            ));
        }
        Ok(())
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Quic => "quic",
            Self::TcpTls => "tcp_tls",
            Self::TcpPlain => "tcp_plain",
        }
    }

    pub fn wire_value(self) -> u8 {
        match self {
            Self::Quic => 0,
            Self::TcpTls => 1,
            Self::TcpPlain => 2,
        }
    }

    pub fn from_wire(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Quic),
            1 => Some(Self::TcpTls),
            2 => Some(Self::TcpPlain),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_names() {
        assert_eq!(BrokerTransport::parse("").unwrap(), BrokerTransport::Quic);
        assert_eq!(
            BrokerTransport::parse("QUIC").unwrap(),
            BrokerTransport::Quic
        );
        assert_eq!(
            BrokerTransport::parse("tcp_tls").unwrap(),
            BrokerTransport::TcpTls
        );
        assert_eq!(
            BrokerTransport::parse("tcp").unwrap(),
            BrokerTransport::TcpTls
        );
        assert_eq!(
            BrokerTransport::parse("tcp_plain").unwrap(),
            BrokerTransport::TcpPlain
        );
    }

    #[test]
    fn rejects_unknown_names() {
        assert!(BrokerTransport::parse("udp").is_err());
    }

    #[test]
    fn wire_round_trip() {
        for transport in [
            BrokerTransport::Quic,
            BrokerTransport::TcpTls,
            BrokerTransport::TcpPlain,
        ] {
            assert_eq!(
                BrokerTransport::from_wire(transport.wire_value()),
                Some(transport)
            );
        }
        assert_eq!(BrokerTransport::from_wire(3), None);
    }
}

/// Whether a frame should use the separate QUIC bulk link.
///
/// On a TCP control link, small pub/sub frames use the loss-tolerant QUIC bulk
/// connection so they do not queue behind TCP head-of-line stalls. Service and
/// action synthetic topics stay on control, where their round trip is shorter.
/// Large frames use bulk on any control transport only when they are not
/// highly compressible, the topic's rate limit allows it, and (on TCP) the
/// control link's RTT is high enough and the frame reaches `bulk_min_bytes`.
#[allow(clippy::too_many_arguments)]
pub fn use_bulk_link(
    transport: BrokerTransport,
    pubsub: bool,
    len: usize,
    interval_allows: bool,
    compressible: bool,
    tcp_control_slow: bool,
    bulk_threshold: usize,
    bulk_min_bytes: usize,
) -> bool {
    let control_is_tcp = matches!(
        transport,
        BrokerTransport::TcpTls | BrokerTransport::TcpPlain
    );
    let small = control_is_tcp && pubsub && len < bulk_threshold;
    let large = len >= bulk_threshold
        && interval_allows
        && !compressible
        && (!control_is_tcp || (tcp_control_slow && len >= bulk_min_bytes));
    small || large
}

#[cfg(test)]
mod bulk_tests {
    use super::{use_bulk_link, BrokerTransport};

    const THRESHOLD: usize = 256 * 1024;
    const MIN_BYTES: usize = 800 * 1024;

    fn select(transport: BrokerTransport, pubsub: bool, len: usize) -> bool {
        use_bulk_link(
            transport, pubsub, len, true, false, true, THRESHOLD, MIN_BYTES,
        )
    }

    #[test]
    fn tcp_small_pubsub_uses_bulk() {
        assert!(select(BrokerTransport::TcpTls, true, 64));
        assert!(select(BrokerTransport::TcpPlain, true, 64));
    }

    #[test]
    fn tcp_small_service_and_quic_small_pubsub_stay_on_control() {
        assert!(!select(BrokerTransport::TcpTls, false, 64));
        assert!(!select(BrokerTransport::Quic, true, 64));
    }

    #[test]
    fn tcp_large_frame_needs_the_minimum_size_and_a_slow_control_link() {
        let robot_image = 691 * 1024;
        assert!(!select(BrokerTransport::TcpTls, true, robot_image));
        assert!(!select(BrokerTransport::TcpTls, true, THRESHOLD));
        assert!(select(BrokerTransport::TcpTls, true, MIN_BYTES));
        assert!(!use_bulk_link(
            BrokerTransport::TcpTls,
            true,
            MIN_BYTES,
            true,
            false,
            false,
            THRESHOLD,
            MIN_BYTES
        ));
    }

    #[test]
    fn quic_large_frame_uses_bulk_at_the_threshold() {
        assert!(select(BrokerTransport::Quic, true, THRESHOLD));
        assert!(select(BrokerTransport::Quic, false, THRESHOLD));
    }

    #[test]
    fn rate_limit_and_compressibility_keep_large_frames_on_control() {
        assert!(!use_bulk_link(
            BrokerTransport::Quic,
            true,
            MIN_BYTES,
            false,
            false,
            true,
            THRESHOLD,
            MIN_BYTES
        ));
        assert!(!use_bulk_link(
            BrokerTransport::Quic,
            true,
            MIN_BYTES,
            true,
            true,
            true,
            THRESHOLD,
            MIN_BYTES
        ));
    }
}
