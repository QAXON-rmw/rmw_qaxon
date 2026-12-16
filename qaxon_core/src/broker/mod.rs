//! Per-host cross-host data broker: one QUIC connection per remote host.

pub mod bridge;
pub mod hello;
pub mod link;
pub mod outbound;
pub mod planner;
pub mod registry;
pub mod tcp;
pub mod transport;
pub mod wake;
pub mod wire;

pub use hello::{BrokerHello, GATEWAY_VERSION};
pub use transport::{BrokerTransport, BROKER_TRANSPORT_ENV};
