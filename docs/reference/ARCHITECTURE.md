# QAXON Architecture and Source Map

Technical reference for the QAXON internals: how the layers fit together, what
each source file owns, how data and control flow through the system, and where
the tests for each area live.

For cryptography and the security profiles, see
[`CRYPTOGRAPHY.md`](../security/CRYPTOGRAPHY.md). For QKD deployment, see
[`QKD.md`](../security/QKD.md). For the security threat model and claims, see
[`POST_QUANTUM_SECURITY.md`](../security/POST_QUANTUM_SECURITY.md). For the
configuration variables referenced below, see [`CONFIGURATION.md`](CONFIGURATION.md).

## Contents

1. [Two-layer design](#two-layer-design)
2. [Repository layout](#repository-layout)
3. [The Rust core, file by file](#the-rust-core-file-by-file)
4. [The C++ RMW layer, file by file](#the-c-rmw-layer-file-by-file)
5. [Control plane vs data plane](#control-plane-vs-data-plane)
6. [Data path: publishing a message](#data-path-publishing-a-message)
7. [Control path: discovery and graph](#control-path-discovery-and-graph)
8. [Session and entity model](#session-and-entity-model)
9. [Shared-memory layout](#shared-memory-layout)
10. [Wait sets and file descriptors](#wait-sets-and-file-descriptors)
11. [Known limitations](#known-limitations)
12. [Where the tests are](#where-the-tests-are)
13. [Build pipeline](#build-pipeline)

## Two-layer design

QAXON separates the **ROS 2 middleware contract** from **transport policy**:

```mermaid
flowchart TB
    subgraph APPS["ROS 2 applications and tools"]
        APP["rcl / rclcpp / rclpy<br/>ros2 CLI / RViz / Gazebo"]
    end

    subgraph ADAPTER["rmw_qaxon (C++ RMW adapter)"]
        RMW["rmw_* API<br/>FastCDR serialization<br/>entity and node lifecycle"]
    end

    FFI["C FFI boundary<br/>qaxon_session_* ↔ c_bridge*.rs"]

    subgraph HOST_A["Host A - qaxon_core (Rust)"]
        SESSION["Session layer<br/>publishers, subscriptions, services<br/>QoS, graph cache, wait sets"]
        SHM["POSIX SHM topic/service rings<br/>same-host data plane<br/>AEAD-protected payloads"]
        SECURITY_A["Security layer<br/>mTLS + SROS2 enclave permissions<br/>classic: hybrid X25519+ML-KEM-768<br/>qkd: external PSK + messages10 envelope"]
        REGISTRY["Local SHM state<br/>discovery registry, host records,<br/>broker wake word"]
        DAEMON["qaxon_daemon<br/>discovery, graph sync, XML-RPC,<br/>QKD bootstrap, broker supervisor"]
        BROKER["qaxon_broker<br/>relay planner, ring bridge,<br/>outbound queues, host links"]
    end

    subgraph HOST_B["Host B - qaxon_core (Rust)"]
        SESSION_B["Sessions + SHM rings"]
        DAEMON_B["qaxon_daemon"]
        BROKER_B["qaxon_broker"]
        DAEMON_B -.->|"supervises"| BROKER_B
        BROKER_B <-->|"relay"| SESSION_B
    end

    KME["ETSI GS QKD 014 KME<br/>(QKD mode only)"]

    APP --> RMW
    RMW --> FFI
    FFI --> SESSION
    SESSION <-->|"publish / take"| SHM
    SESSION --> SECURITY_A
    SESSION <--> REGISTRY
    DAEMON <--> REGISTRY
    BROKER <--> REGISTRY
    DAEMON -.->|"supervises"| BROKER
    SESSION -.->|"broker wake"| BROKER
    BROKER <-->|"attach rings / inject frames"| SHM
    BROKER --> SECURITY_A

    DAEMON <-->|"QUIC control<br/>discovery + graph sync"| DAEMON_B
    BROKER <-->|"data link: QUIC/UDP or TCP/TLS<br/>one connection per remote host<br/>plus optional QUIC bulk link"| BROKER_B

    DAEMON <-->|"HTTPS"| KME
    BROKER -.->|"HTTPS"| KME
```

The diagram shows gateway mode (`QAXON_GATEWAY=1`); legacy per-process mode is
described below. The C++ layer contains no networking logic. The Rust layer
never links against ROS 2 headers. The FFI boundary is the only coupling point,
which keeps the transport testable in isolation (`cargo test --locked`) without
a ROS installation.

Two session backends exist:

- **Gateway mode (default, `QAXON_GATEWAY=1`).** A session owns no QUIC endpoint.
  It reads and writes the same POSIX shared-memory rings as a local-only
  session. A daemon-supervised `qaxon_broker` process attaches to those rings
  and relays cross-host traffic through exactly one QUIC connection per remote
  host. This keeps cross-host connection count independent of the number of ROS
  processes.
- **Per-process mode (`QAXON_GATEWAY=0`, legacy).** Each session creates its own
  QUIC endpoint and talks to each remote session directly. The path remains
  compiled and tested as a compatibility path, but it is not compatible with
  gateway-mode hosts.

Both modes use the same daemon-to-daemon control connection for discovery and
graph synchronization.

## Repository layout

| Path                                 | Purpose                                                                              |
| ------------------------------------ | ------------------------------------------------------------------------------------ |
| `qaxon_core/src/`                    | Rust transport core (library)                                                        |
| `qaxon_core/src/bin/qaxon_daemon.rs` | Discovery daemon binary                                                              |
| `qaxon_core/src/bin/qaxon_broker.rs` | Per-host cross-host data broker binary                                               |
| `qaxon_core/src/broker/`             | Broker link, ring bridge, relay planner, host registry                               |
| `qaxon_core/src/daemon/`             | Daemon discovery, graph sync, XML-RPC server                                         |
| `qaxon_core/tests/`                  | Rust integration test suites                                                         |
| `qaxon_core/build.rs`                | Cargo build script                                                                   |
| `rmw_qaxon/src/*.cpp`                | ROS 2 `rmw_*` C API implementation                                                   |
| `rmw_qaxon/include/rmw_qaxon/`       | C API header and internal C++ helpers                                                |
| `rmw_qaxon/CMakeLists.txt`           | Builds Rust via cargo, links the shared library                                      |
| `rmw_qaxon/plugin_description.xml`   | pluginlib export for `rmw_implementation`                                            |
| `qkd_beta_profiles/`                 | Optional bundled QuKayDee SAE profiles                                               |
| `docker/`                            | Dockerfile for per-distro images                                                     |
| `benchmarks/`                        | Two-container Qaxon vs CycloneDDS harness                                            |
| `.github/workflows/`                 | CI: Rust suite plus one job per ROS 2 distro                                         |
| `.github/scripts/functional_test.sh` | End-to-end functional test used by every CI job                                      |
| `.github/scripts/security_test.sh`   | SROS2 keystore, permission, graph-filtering, SHM and mTLS validation               |
| `.github/scripts/two_host_security_test.sh` | Privileged two-host mTLS/CRL/OCSP/authenticated-HELLO broker validation       |
| `docs/`                              | Documentation index, reference, security, development, and historical design records |

## The Rust core, file by file

Module declarations live in [`qaxon_core/src/lib.rs`](../../qaxon_core/src/lib.rs).
The tables describe ownership, not strict layering: several modules cooperate on
one path.

### Local data plane

| File                  | Responsibility                                                                                                                                                                                            |
| --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `local.rs`            | POSIX SHM ring buffers: `shm_open`/`mmap`, contiguous payload spans, publisher/subscriber cursors, `eventfd` signaling, non-wrapping multi-slot allocation, overwrite recovery, encrypted creator-enclave metadata, per-slot AEAD payload/metadata sealing (ChaCha20-Poly1305/AES-256-GCM), and key-id/mode fail-closed checks. The same-host data plane. |
| `subscriber_queue.rs` | Bounded per-subscriber receive queues for the legacy per-process QUIC path, with depth policies for large sensor types.                                                                                   |
| `resource.rs`         | Leaky-bucket rate limiter for optional per-topic bandwidth caps.                                                                                                                                          |
| `scm.rs`              | `SCM_RIGHTS` file-descriptor passing over Unix sockets, used to hand eventfds between processes.                                                                                                          |
| `compress.rs`         | zstd compression of remote payloads above 1 KiB. The wire format is a one-byte tag (`0` = raw, `1` = zstd plus the original length), not a flag in the topic frame.                                       |

### Session and ROS semantics

| File                   | Responsibility                                                                                                                                                                                                                                                                                                                                                                                                     |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `session/mod.rs`       | Session lifecycle, entity registration (publishers, subscriptions, services), the central `Session` struct, and most session-level unit tests.                                                                                                                                                                                                                                                                     |
| `session/graph.rs`     | Graph construction and introspection queries backing `ros2 topic/node/service`.                                                                                                                                                                                                                                                                                                                                    |
| `session/service.rs`   | Service request/response routing, client/server reference counting, response ownership per client.                                                                                                                                                                                                                                                                                                                 |
| `session/subscribe.rs` | Subscription take path, queue draining, QoS-aware delivery.                                                                                                                                                                                                                                                                                                                                                        |
| `session/publish.rs`   | Publish path: local ring write, broker wake signal, direct TCP/QUIC publish for topics with no local subscriber, and legacy remote fan-out of serialized payloads.                                                                                                                                                                                                                                                 |
| `session/direct.rs`    | Optional direct TCP and QUIC paths: publisher-to-remote-broker large frames, and an opt-in publisher-to-subscriber-session listener (`QAXON_DIRECT_SESSION`) that also carries service request/response envelopes (`QAXON_DIRECT_SERVICE`). QUIC reuses one unidirectional stream per peer and direction for successive frames; both transports use cached route selection, reload TLS settings, bind authenticated peers to certificate-derived host IDs when TLS is configured, and fall back to the broker on failure. |
| `session/routing.rs`   | Daemon match synchronization, gateway direct-host lookup, and legacy per-process QUIC route tables. In gateway mode the legacy tables remain for graph introspection; no QUIC endpoint is created.                                                                                                                                                                                                                 |
| `session/events.rs`    | Session-level event plumbing.                                                                                                                                                                                                                                                                                                                                                                                      |
| `qos.rs`               | QoS profile representation, policy defaults, and publisher/subscription compatibility checks.                                                                                                                                                                                                                                                                                                                      |
| `events.rs`            | Deadline and liveliness monitoring, QoS event bookkeeping.                                                                                                                                                                                                                                                                                                                                                         |
| `filter.rs`            | Content filtering for subscriptions.                                                                                                                                                                                                                                                                                                                                                                               |
| `graph_cache.rs`       | Thin cache facade over daemon-provided graph data.                                                                                                                                                                                                                                                                                                                                                                 |
| `types.rs`             | Core types: `NodeId`, `TopicHash`, `QosProfile`, entity metadata, `fxhash`; `RingBufferHeader`/`SlotMeta` (layout v8) carry key id, encrypted creator enclave/direction, encrypted slot metadata (timestamp/source QoS/GID), and payload/metadata nonces/tags.                                                                                 |
| `serialize.rs`         | CDR serialization helpers via the `cdr-encoding` crate.                                                                                                                                                                                                                                                                                                                                                            |
| `wait.rs`              | `epoll`-based wait set multiplexing subscription, service, and guard-condition eventfds, with optional timerfd polling.                                                                                                                                                                                                                                                                                            |

### Legacy per-process QUIC path

| File                | Responsibility                                                                                                                                                                                                                                                                   |
| ------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `quic_transport.rs` | QUIC endpoints via `quinn`: mandatory hybrid ML-KEM classic mode, QKD external-PSK mode, 256-bit traffic cipher selection, connection pool, streams, and flow-control tuning. Used by `QAXON_GATEWAY=0` sessions, the daemon control connection, and the broker link primitives. |

### Discovery daemon

| File                       | Responsibility                                                                                                                                                                           |
| -------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `bin/qaxon_daemon.rs`      | Daemon entry point: argument parsing, daemonization, socket binding, peer accept loop, graph sync scheduling, QKD negotiation driving, broker supervision, security-profile enforcement. |
| `daemon/peer_sync.rs`      | Daemon-to-daemon graph sync: `QXSYNC03` versioned frames with sender identity and monotonic sequence/replay checks, origin binding, node merging, `handle_sync_payload_authenticated`.                                                                  |
| `daemon/discovery_shm.rs`  | Shared-memory registry that local sessions and the daemon use to exchange graph and match information.                                                                                   |
| `daemon/rpc.rs`            | XML-RPC server answering graph queries from local ROS CLI tools.                                                                                                                         |
| `daemon/peer_discovery.rs` | UDP multicast/broadcast HELLO and QKD bootstrap control delivery, including advertised SAE ID, security mode, gateway version, and broker port.                                          |
| `daemon/handler.rs`        | Per-connection request handling helpers.                                                                                                                                                 |

### Host broker

| File                  | Responsibility                                                                                                                                                                                                                                                                                                                                           |
| --------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `bin/qaxon_broker.rs` | Broker entry point: security configuration, QUIC or TCP/TLS listener, accept loop, relay planner/pump/flush loop, host-record heartbeat, and debug probes.                                                                                                                                                                                               |
| `broker/mod.rs`       | Module root; re-exports `BrokerHello`, `BrokerTransport`, `GATEWAY_VERSION`, and the transport env name.                                                                                                                                                                                                                                                 |
| `broker/hello.rs`     | `BROKER-HELLO` identity exchange: daemon id, gateway version, served domains, security mode, cipher, and optional TCP/TLS transport tag. QUIC keeps the original byte layout; TCP/TLS appends one byte. Sent on every new connection so both sides key it by peer `daemon_id`.                                                                           |
| `broker/link.rs`      | `HostLinkManager`: exactly one QUIC connection per remote host, per-host async mutex coalescing concurrent dials, duplicate-connection arbitration, persistent per-topic send streams, small best-effort QUIC datagrams, up-to-four-stream striping for large best-effort frames, in-place ring reads, and reconnect/retry.                              |
| `broker/tcp.rs`       | `TcpLinkManager`: optional TLS 1.3 or guarded plaintext over one TCP connection per remote host, length-prefixed topic frames, the same identity/duplicate/reconnect rules as the QUIC manager, and classic-mode-only security. Inbound frames are read directly into a reserved subscriber-ring span, and compressed frames are decoded into that span. |
| `broker/transport.rs` | `QAXON_BROKER_TRANSPORT` parsing (`quic` default, `tcp_tls`, guarded `tcp_plain`) and the wire tag shared by broker HELLOs and host records.                                                                                                                                                                                                             |
| `broker/wake.rs`      | Host-wide futex wake word (`/qaxon_broker_wake`) so the broker reacts to a local publish immediately without stealing subscriber eventfds.                                                                                                                                                                                                               |
| `broker/wire.rs`      | Domain-tagged, length-prefixed `TopicFrame` codec (`domain_id`, `topic_hash`, `len`, `data`) with bounded reads.                                                                                                                                                                                                                                         |
| `broker/bridge.rs`    | `RingBridge`: attaches to existing SHM rings, drains local samples, injects inbound frames (including in-place reserved-span writes), and tracks injected sequences to prevent relay loops.                                                                                                                                                              |
| `broker/registry.rs`  | `ShmBrokerHosts`: shared host-record table holding the local broker endpoint, transport, and discovered peer endpoints.                                                                                                                                                                                                                                  |
| `broker/planner.rs`   | Derives the relay interest set (domain, topic, ring parameters, kind, QoS-compatible candidate hosts) from the daemon discovery graph.                                                                                                                                                                                                                   |
| `broker/outbound.rs`  | Bounded FIFO queue per `(host, domain, topic)` for reliable topics and a newest-wins slot for best-effort topics, bounding broker memory while absorbing scheduling bursts.                                                                                                                                                                              |

Cross-host data uses **one QUIC connection per remote host by default, or one TCP connection with `QAXON_BROKER_TRANSPORT=tcp_tls` / guarded `tcp_plain`**. A dedicated
`qaxon_broker` process owns that connection and the relay loop; the local
`qaxon_daemon` manages its lifecycle (spawning it once a compatible peer is
advertised, restarting it after a crash, and reaping it after an idle TTL).
The broker's domain set is seeded from `ROS_DOMAIN_ID` (default 0), so the
supervisor can start it before the first local ROS endpoint appears; this
removes the fanout startup prefix where early samples were published before
any broker existed. The broker's only local data seam is the SHM
topic rings: in gateway mode sessions run endpoint-free, publish/take through shared
memory exactly as same-host traffic does, the broker drains those rings, and
`broker/link.rs` forwards matching samples to the remote host and injects
inbound frames back into the rings. This is separate from the daemon-to-daemon
QUIC control connection, which still carries discovery and distributed-graph
synchronization (`daemon/peer_sync.rs`).

The broker attaches only to rings a session already created
(`LocalPubSub::open_existing`); it never creates or replaces a segment. If the
ring does not exist yet, the interest is retried on the next reconcile. An
outbound pub/sub bridge starts at the oldest retained sample of the current
publisher generation, so a broker that attaches after the first publishes
still replays the prefix that is still in the ring; inbound-only bridges start
at the newest sample to avoid echoing remote samples after a restart. Each
inbound frame is written into the same-named ring and marked so the outbound
reader does not forward it back to the originating host. Outbound frames use a
persistent QUIC stream per `(domain, topic)`, with small best-effort samples
sent as unreliable QUIC datagrams; `GATEWAY_VERSION` is 7. Cross-host payloads
may carry a compact `QXQOS001` v2 metadata header with the original publisher's
offered QoS and endpoint GID; the receiver strips it after decompression and
stores both in the destination ring slot so QoS filtering and publisher GIDs
survive the broker hop and direct sessions. Large best-effort
frames are distributed across four persistent stripes by default so a lost
packet on one stream cannot head-of-line block the rest; low-rate frames may
instead use the separate bulk link. Reliable topics always use one ordered
stream and get a bounded FIFO sized from QoS history and capped at 64 MiB per
queue; best-effort topics keep a short newest window.

A separate QUIC bulk endpoint is enabled by default (`QAXON_BROKER_QUIC_BULK=1`,
ephemeral UDP or `QAXON_BROKER_BULK_PORT`) and advertised in the host registry
as `bulk_port` and in the daemon HELLO. The broker runs a second
`HostLinkManager` with `bulk=true`; it accepts and dials its own per-host
connections, so bulk and control traffic have independent QUIC connection
state. Frames at or above `QAXON_QUIC_BULK_THRESHOLD` (default 256 KiB) use the
bulk link only when the topic's previous send was at least
`QAXON_QUIC_BULK_MIN_INTERVAL_MS` ago (default 100 ms). High-rate streams such
as a 30 Hz camera stay on the control link's persistent stripes, while a 2 Hz
1 MiB stream uses the bulk link. Best-effort consumers must tolerate
cross-stripe reordering; reliable topics stay on a single ordered stream. On a
TCP/TLS control link, pub/sub frames below the threshold also use the bulk
link: reliable topics use a QUIC stream and best-effort topics use datagrams,
so small telemetry avoids TCP head-of-line blocking and loss stalls.
Service/action synthetic topics stay on control. Large TCP frames use the bulk
link only at or above `QAXON_QUIC_BULK_MIN_BYTES` (default 800 KiB), when not
highly compressible, and when the TCP large-frame path's RTT reaches
`QAXON_TCP_BULK_RTT_MS` (default 10 ms); a clean wired link therefore keeps a
1 MiB frame on the lower-latency striped TCP path. If the bulk link is down,
the frame falls back to control. The old session/broker direct-bulk path is
disabled while the bulk link is enabled; set `QAXON_BROKER_QUIC_BULK=0` to
restore it.

### Security

| File                       | Responsibility                                                                                                           |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `security_config.rs`       | mTLS credential loading/verifiers, pinned identity, delta CRL/OCSP verification plus opt-in single-flight cached SSRF-filtered online CRL-DP/AIA OCSP fetch, authenticated push revocation and push-file propagation, OCSP responder config, inotify TLS/keystore hot reload and connection-teardown signalling, periodic reauthentication, external HSM/TPM signer provider, signed discovery HELLO/control verification with optional ML-DSA composite trailers, PKI validation helpers, SROS2 keystore + CMS-signed governance/permissions/named-partition/data-tag/protection-kind enforcement with per-enclave cert/key error isolation, SHM per-enclave key derivation/discovery, private-key permission checks, peer identity checks, chained local/remote audit events. |
| `security.rs`              | ACL engine, audit logging helpers, runtime validation, the `AXQKD001` message envelope, and QKD crypto helpers.         |
| `qkd.rs`                   | ETSI GS QKD 014 KME client, daemon-pair key negotiation messages, authenticated pre-session control envelopes, production SAE validation/provisioning, and the user-only SHM key store. |
| `pq.rs`                    | ML-DSA-65 (AWS-LC) composite control-message signatures and pinned per-daemon trust.                                       |
| `pki.rs`                   | Private-PKI CSR generation, enrollment/renewal HTTP client, chain/CN/key verification, and atomic certificate installation. |
| `ocsp_responder.rs`        | Bounded HTTP OCSP responder hosting backed by an OpenSSL CA index, with responder key/chain/EKU validation and daemon/broker bind coordination. |
| `hsm.rs`                   | Native PKCS#11 signer via `dlopen`/`CK_FUNCTION_LIST`: token/slot selection, PIN file login/logout, session lifecycle, EC/RSA-PSS/Ed25519 signing and key-match self-test. |
| `security_mode.rs`         | Strict `classic` / `qkd` mode parsing and ChaCha20/AES-256 traffic cipher selection.                                     |
| `third_party/qaxon-rustls` | Pinned vendored fork: rustls 0.23.40 plus the narrow TLS 1.3 external-PSK API used by QKD mode.                          |

### FFI

| File                  | Responsibility                                                                                                                  |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| `c_bridge.rs`         | Core multi-session C API: `qaxon_session_create`, publish, take, ACL, configuration, and gateway/per-process backend selection. |
| `c_bridge_graph.rs`   | Graph introspection C API.                                                                                                      |
| `c_bridge_service.rs` | Service and client C API.                                                                                                       |

## The C++ RMW layer, file by file

| File                             | Responsibility                                                                                     |
| -------------------------------- | -------------------------------------------------------------------------------------------------- |
| `src/misc_stubs.cpp`             | The long tail of the `rmw_*` surface: features that are no-ops, unsupported, or thin passthroughs. |
| `src/pubsub.cpp`                 | `rmw_create_publisher`/`subscription`, publish, take.                                              |
| `src/service.cpp`                | Services and clients.                                                                              |
| `src/wait.cpp`                   | `rmw_wait`, wait-set construction, event handling.                                                 |
| `src/graph.cpp`                  | Graph introspection entry points.                                                                  |
| `src/guard_condition.cpp`        | Guard conditions and their eventfds.                                                               |
| `src/node.cpp`                   | Node creation and destruction.                                                                     |
| `src/serialization.cpp`          | CDR serialization with FastCDR/Fast RTPS type-support callbacks.                                   |
| `src/init_shutdown.cpp`          | `rmw_init` / `rmw_shutdown` and context setup.                                                     |
| `include/rmw_qaxon/internal.hpp` | Internal helpers: FastCDR type-support selection, handle wrappers, conversions.                    |
| `include/rmw_qaxon/rmw_qaxon.h`  | The C API surface exposed by the Rust core.                                                        |

## Control plane vs data plane

This distinction is the single most useful mental model when debugging QAXON.

|                    | Control plane                                                                          | Data plane                                                  |
| ------------------ | -------------------------------------------------------------------------------------- | ----------------------------------------------------------- |
| Owner              | `qaxon_daemon` + `daemon/`                                                             | `local.rs` (SHM), `qaxon_broker` (cross-host)               |
| Transport          | UDP multicast HELLO, QUIC control streams, SHM registry, XML-RPC, broker host registry | SHM rings, broker QUIC data streams                         |
| Answers            | "Which peers, endpoints, and brokers exist?"                                           | "Move these bytes"                                          |
| Failure looks like | Topic missing from `ros2 topic list`, wrong type, wrong endpoint count                 | Topic listed but `echo` receives nothing, `hz` reports zero |

A graph can be correct while a route is unreachable, and a route can be healthy
while a wait set fails to wake. Diagnose them separately. `QAXON_BROKER_DEBUG=1`
adds broker relay diagnostics on stderr.

## Data path: publishing a message

1. The application calls `rclcpp::Publisher::publish`, which reaches
   `rmw_publish` in [`rmw_qaxon/src/pubsub.cpp`](../../rmw_qaxon/src/pubsub.cpp).
2. The C++ layer serializes the message with FastCDR
   ([`serialization.cpp`](../../rmw_qaxon/src/serialization.cpp)) and calls the FFI
   publish entry point in [`c_bridge.rs`](../../qaxon_core/src/c_bridge.rs).
3. [`session/publish.rs`](../../qaxon_core/src/session/publish.rs) writes the
   payload into the topic's SHM ring
   ([`local.rs`](../../qaxon_core/src/local.rs)) and signals subscriber eventfds.
   In gateway mode it also increments the broker wake word
   ([`broker/wake.rs`](../../qaxon_core/src/broker/wake.rs)) so the broker relays
   the sample immediately. When the broker transport is TCP, the legacy direct
   bulk path is enabled (`QAXON_BROKER_QUIC_BULK=0`), and the topic has remote
   subscribers but no local subscriber, a frame at or above
   `QAXON_DIRECT_BULK_THRESHOLD` instead goes over the persisted direct
   connection in [`session/direct.rs`](../../qaxon_core/src/session/direct.rs),
   bypassing the local ring and broker queue. With `QAXON_DIRECT_SESSION=1`, a
   TCP or QUIC publisher instead connects to the remote subscriber session's
   advertised listener when that host has no local publisher for the topic; multiple
   subscriber sessions on one host stay on broker fanout. The same listener
   carries service request/response envelopes directly between the client and
   server sessions (`QAXON_DIRECT_SERVICE`, default follows
   `QAXON_DIRECT_SESSION`) and injects them into the existing service ring. A
   request is round-robin balanced across matching remote hosts while going to
   exactly one (the same one-server-execution policy as the broker); a response
   goes to one direct session per matching client host because sessions on a
   host share the response ring. If any required host is not direct-capable,
   the whole call falls back to the normal relay path. QUIC uses the session's
   advertised UDP port and keeps one unidirectional stream per peer and
   direction, so successive service calls do not pay for a new stream.
4. **Same-host subscribers** read the ring directly. Payload slots are
   AEAD-encrypted in place (unless `QAXON_SHM_ENCRYPTION=0`), so reads copy and
   authenticate the span instead of mapping a plaintext buffer through the
   kernel network stack.
5. **Gateway mode (cross-host).** The daemon's graph tells the broker which
   local topics have QoS-compatible remote subscribers, or local subscriptions
   that may need inbound injection
   ([`broker/planner.rs`](../../qaxon_core/src/broker/planner.rs)). The broker's
   ring bridge drains newly published samples into a bounded FIFO per
   `(host, domain, topic)` for reliable topics, or a newest-wins slot for
   best-effort topics
   ([`broker/outbound.rs`](../../qaxon_core/src/broker/outbound.rs)), optionally
   zstd-compresses and QKD-seals the payload, and writes one domain-tagged frame
   on the host link ([`broker/link.rs`](../../qaxon_core/src/broker/link.rs)). The
   remote broker opens the frame (verifying and decrypting the QKD envelope in
   `messages10` mode), decompresses it, and injects the payload into its local
   ring. For an uncompressed classic-mode TCP or QUIC frame, the broker
   reserves the destination ring span and reads the payload directly from the
   transport into the slot. Compressed TCP frames are decoded straight into
   the reserved fragments. No intermediate decompressed `Vec` or copy is
   needed. A local eventfd wakes the waiting subscription.
6. **Legacy per-process mode (`QAXON_GATEWAY=0`).** The session routes the
   payload through its own QUIC sender
   ([`quic_transport.rs`](../../qaxon_core/src/quic_transport.rs)); the receiver
   opens/decrypts/decompresses it into a subscriber queue
   ([`subscriber_queue.rs`](../../qaxon_core/src/subscriber_queue.rs)) and signals
   the subscription eventfd.
7. In QKD `messages10` mode every remote sample is additionally wrapped in an
   `AXQKD001` AEAD envelope. In gateway mode the broker applies that envelope
   once per host-level frame; in legacy mode each session applies it. QKD
   `session` mode omits the extra envelope. In both cases QUIC protects the
   wire.

Best-effort topics keep only the newest pending sample per host/topic, which
favors freshness for sensor streams. Reliable topics use a bounded FIFO sized
from their history depth, so ordinary scheduling jitter does not drop samples;
a sustained overload still drops from the front once the queue is full.
Same-host SHM delivery honors the ring depth instead. The legacy per-process
QUIC path keeps its own per-`(peer, topic)` depth policy.

For services, the request and response topics are ordinary topic rings. A
service request is relayed to exactly one remote host, round-robin across
matching hosts, and multiple servers in one session claim a request atomically
so it executes once; responses fan out to every matching host and each client
filters by its GID. Actions build on services and topics and need no separate
transport.

## Control path: discovery and graph

1. On first use a session auto-spawns `qaxon_daemon` if none is running
   (`QAXON_DAEMON_PATH`, then installation, `PATH`, and build outputs; PID file
   `/tmp/qaxon_daemon.pid`). The daemon takes an exclusive PID-file lock. Each
   daemon-backed session also runs a watchdog: if the daemon dies, the
   watchdog respawns it, and the replacement takes over the existing
   discovery SHM segment instead of replacing it. Live local node entries,
   their rings, and their registrations therefore survive the restart; the
   daemon's broker supervisor starts a fresh `qaxon_broker`, which reattaches
   those rings. The segment also stores the host daemon identity and topology
   generation, so peers update the restarted host's endpoint instead of
   treating it as a new host or ignoring its HELLOs.
2. The daemon binds UDP on `0.0.0.0:<port>` for peer traffic and TCP on
   `127.0.0.1:<port>` for local XML-RPC graph queries. TCP is intentionally
   loopback-only: it serves local CLI tools, not remote peers
   (`bind_daemon_endpoints` in
   [`bin/qaxon_daemon.rs`](../../qaxon_core/src/bin/qaxon_daemon.rs)).
3. HELLO datagrams are multicast to `239.255.0.2:7403`
   (`QAXON_DAEMON_MULTICAST_PORT`), with a broadcast fallback on every
   non-loopback IPv4 interface
   ([`daemon/peer_discovery.rs`](../../qaxon_core/src/daemon/peer_discovery.rs)).
   `QAXON_DAEMON_PEERS` adds unicast HELLO targets; the configured port is
   accepted but HELLO is sent to the daemon control port. The daemon also
   advertises `_qaxon._udp.local.` and browses the same service through
   mDNS/DNS-SD; resolved addresses join the unicast HELLO list, which recovers
   zero-config peering when a network filters the custom UDP ports but still
   forwards Bonjour. `QAXON_MDNS=0` disables it. A HELLO carries the
   daemon ID, QUIC port, domains, generation, the QKD SAE ID when in QKD mode,
   the security profile byte, the gateway version, and the local broker's UDP
   port.
4. The daemon rejects peers with a different security mode or gateway version
   (logged), then connects over QUIC and exchanges graph state with the sync
   protocol in [`daemon/peer_sync.rs`](../../qaxon_core/src/daemon/peer_sync.rs).
   A cipher mismatch is rejected by the QUIC/TLS handshake instead, because the
   cipher is not carried in the HELLO.
5. Local sessions publish their entities into the SHM registry
   ([`daemon/discovery_shm.rs`](../../qaxon_core/src/daemon/discovery_shm.rs)); the
   daemon merges local and remote views and answers introspection queries.
6. The daemon records peer broker endpoints in
   [`broker/registry.rs`](../../qaxon_core/src/broker/registry.rs) and the local
   broker publishes its own endpoint there. Each broker dials the peers it
   discovers, so network address changes and broker restarts are handled by
   reconnection. A daemon restart is handled by the session watchdog and the
   discovery-segment takeover above; neither path requires restarting the ROS
   nodes. Large-frame direct sessions and publishers drop cached endpoints
   whose host failed and continue with the remaining hosts, so a replacement
   broker is picked up on the next frame.

Run the daemon with `--foreground` (and `QAXON_TRACE=1` if needed) to see
discovery, broker spawn, and rejection diagnostics.

## Session and entity model

Every `rmw_init`/`rmw_shutdown` pair is an isolated **session** with its own
graph cache. In legacy mode it also owns QUIC endpoints; in gateway mode it
owns none. Sessions are identified by an integer used across the FFI, so one
process can hold several.

Topics are identified by a 64-bit `TopicHash` (`fxhash` over the topic name in
[`types.rs`](../../qaxon_core/src/types.rs)). SHM object names include the ROS
domain, so `ROS_DOMAIN_ID` isolation is enforced at the operating-system object
level rather than by filtering.

Services map to **two internal topics**, one for requests and one for responses,
with type-bounded allocation
([`session/service.rs`](../../qaxon_core/src/session/service.rs)). Actions build on
services and topics and need no separate transport.

Nodes in one context share a discovery slot: the local graph reports every live
node and each endpoint keeps the node that created it (including services and
clients), while a remote peer syncing a process with no endpoints can only see
the session's latest node identity.

QAXON implements the statically typed RMW paths exercised by its supported ROS 2
distributions. On Jazzy and newer it also provides dynamic-message takes and
serialization-support initialization through `rmw_take_dynamic_message`,
`rmw_take_dynamic_message_with_info`, and `rmw_serialization_support_init`;
Humble has no dynamic RMW API. QAXON also uses its own discovery and QUIC
protocols, so it is not DDS/RTPS wire-compatible with DDS-based RMWs.

The core exposes an internal zero-copy byte-slot API, but those buffers contain
serialized CDR data and are not initialized ROS message objects. The C++ RMW
layer therefore implements typed publisher and subscription loans through the
message introspection type support: it allocates and initializes a typed
object, the application fills it, and publish serializes it; take-loans
allocate/init a message and deserialize into it. This is a typed API, not a
zero-copy SHM message layout.

## Shared-memory layout

Objects created under `/dev/shm` (the discovery registry and topic/service
rings may instead appear as file-backed mappings in `QAXON_SHM_FALLBACK_DIR`
when `/dev/shm` is full):

| Name pattern                         | Created by        | Contents                                                                                                                                                                                       |
| ------------------------------------ | ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `qaxon_domain_<domain>_topic_<hash>` | Sessions          | Topic ring buffer: header, slot metadata array, contiguous payload region                                                                                                                      |
| `qaxon_daemon`                       | Daemon            | Local discovery/graph registry                                                                                                                                                                 |
| `qaxon_broker_hosts`                 | Daemon/broker     | Host records: daemon id, gateway version, broker UDP port, addresses                                                                                                                           |
| `qaxon_broker_wake`                  | Broker/publishers | Futex wake word for the broker relay loop                                                                                                                                                      |
| `qaxon_qkd_keys`                     | Daemon (QKD mode) | Bootstrap daemon-pair keys plus the cross-process message-key cache and claim table, user-only permissions. KME key bytes never cross the network; peers exchange only public `key_ID` values. |

`QAXON_DAEMON_SHM`, `QAXON_BROKER_HOSTS_SHM`, and `QAXON_BROKER_WAKE_SHM` override
the corresponding names, primarily for isolated tests. The daemon start lock is
`/tmp/qaxon_daemon-<uid>.start.lock`; the daemon PID file defaults to
`/tmp/qaxon_daemon.pid`.

The discovery registry is about 77 MiB for the default 256-node table, which
does not fit in Docker's 64 MiB `/dev/shm`. Each node slot stores up to 256
inline published and subscribed topic entries; a process that needs more claims
spare node-table slots marked as overflow children of its primary slot, so a
single simulation process can publish hundreds or thousands of topics without
growing the fixed registry layout. The header records the node-entry size so a
segment from a different layout is rejected instead of misread. `discovery_shm.rs`
reserves pages before zeroing the table; if the registry cannot fit it uses the
same file-backed fallback as the rings, so the daemon survives a small container.

Ring sizing is bounded by `QAXON_RING_BUFFER_SIZE_MB` (default 256 MB per ring
budget) and capped at 4096 slots. There is no per-type slot table: the slot
count comes from the requested KEEP_LAST depth and the slot size grows so the
ring totals about `QAXON_TOPIC_RING_MB` (default 16 MiB). A shallow camera
stream therefore gets one large slot per frame (a 5-deep ring gets ~3.2 MiB
slots); a deep history keeps 64 KiB slots and many entries. Publishers and
subscribers commonly request different depths, so the first endpoint to
create a topic ring owns its slot size and depth; later endpoints attach to
that existing header instead of unlinking and splitting the topic. A configured
`max_message_size` below the 64 KiB default keeps the requested QoS depth for
explicitly small rings. Slot metadata lives in a separate array, so payload
slots are one contiguous region. Ring layout v8 adds an encrypted creator
enclave/direction record in the header, a 32-byte encryption key id, and
separate payload/metadata nonces and tags in each `SlotMeta`. When
`QAXON_SHM_ENCRYPTION` is enabled (default), each payload span is sealed in
place with ChaCha20-Poly1305 or AES-256-GCM before publication and opened after
copying out; AAD binds the start sequence, total length, and key id. Creator
metadata and each slot's logical metadata (timestamp, source QoS, GID) are also
AEAD-sealed with their own nonces/tags. Attaching endpoints in keystore mode
discover the matching enclave key by the header key id and authenticate the
creator metadata. Rings from the other encryption mode, a mismatched key id, or
an incompatible old layout are rejected rather than unlinked. Multi-slot records are allocated so they
never cross the physical end; an allocation that would wrap jumps to the next
boundary and leaves a sequence gap. This keeps every record contiguous without
a scatter copy. The direct CDR path serializes into that reserved span and the
subscriber deserializes directly from it, including multi-slot messages up to
the ring capacity; encrypted rings fall back to the authenticated copying path
and decrypted take-loans are returned from per-take buffers. Slots larger than `QAXON_SHM_MAX_SLOT_MB` (default
8 MiB), and rings larger than `QAXON_SHM_MAX_RING_MB` (default 32 MiB total),
are placed in the file-backed fallback immediately, so large image/point-cloud
rings and deep history topics cannot starve the small service and control rings
that share `/dev/shm`. If a remaining ring still cannot be allocated in
`/dev/shm`, `local.rs` also creates a file-backed `MAP_SHARED` ring in
`QAXON_SHM_FALLBACK_DIR` (default `/tmp/qaxon_shm-<uid>`). All local endpoints
check the fallback file first and stay on that backend.

Service rings are deliberately much smaller than topic rings: ordinary services
use a 32 KiB slot and a four-slot floor while `rcl_interfaces` and known large
map services get type-specific capacities. Depth is capped at 8 by default
(`QAXON_SERVICE_RING_DEPTH`); rclcpp's depth-1000 parameter-service requests used
to create ~16 MiB request and response rings per service, per node. A launch
with many parameter, lifecycle, and Nav2 services used to allocate hundreds of
MiB of `/dev/shm` before the first application topic existed. Use
`QAXON_SERVICE_MAX_MESSAGE_SIZE` only when a custom service genuinely needs a
larger payload; `QAXON_MAX_MESSAGE_SIZE` is topic-only.

Stale objects from a previous run are detected and reused or recreated. A
replacement daemon first tries to take over the existing discovery segment,
preserving live local sessions and clearing remote/dead entries; only when no
usable segment exists does it remove orphaned ring segments from the default
discovery namespace. In both cases it sweeps rings not referenced by any live
local node every few seconds; segments younger than 30 s are left alone so a
session can finish registering. Removing the discovery segment itself
(`rm /dev/shm/qaxon_*`) while nodes are live still requires a node restart,
because those sessions keep mapping the old segment. When debugging, removing
`/dev/shm/qaxon_*`, `/tmp/qaxon_shm-<uid>`, `/tmp/qaxon_daemon.pid`, and any
`qaxon_daemon`/`qaxon_broker` processes returns the system to a clean state.

### Variable-size messages (multi-slot spans)

A local message may occupy several consecutive ring slots. Slot metadata is
separate from payload storage, so a span is one contiguous byte range. The
first slot's metadata stores the total length and is published last;
continuation metadata stores the message's first sequence. An allocation that
would cross the physical end jumps to the next boundary instead of wrapping, so
a record is always contiguous (the skipped tail is a sequence gap). Readers
validate every slot's metadata, so overwriting any fragment is detected as
`slot overwritten`. The maximum message size is the ring's total capacity
(`slot_count * payload_capacity`, bounded by `QAXON_RING_BUFFER_SIZE_MB`), not
the per-slot size. Loaned payloads can therefore span slots too.

## Wait sets and file descriptors

[`wait.rs`](../../qaxon_core/src/wait.rs) builds a Linux `epoll` set over the
eventfds of subscriptions, services, clients, and guard conditions, plus an
optional timerfd. `QAXON_WAIT_POLL_MS` bounds the epoll slice before QAXON polls
SHM readiness directly; it defaults to 100 ms. The `SCM_RIGHTS` eventfd hub
hands the owner descriptor to other processes, and multiple handles in the
same process share a dup of that descriptor, so service request/response
wakeups are level-correct even with several clients; the poll slice is now only
a missed-wake safety net. Earlier 1-10 ms service slices caused false Nav2
lifecycle timeouts and dominated the unshaped 8-client service p50.

Descriptor accounting matters: every subscription and service consumes
descriptors, and long-running RViz/Gazebo sessions can expose leaks that short
tests do not. `QAXON_TRACE_FDS` enables descriptor tracing.

On-new message/request/response callbacks are invoked when `rmw_wait` marks
the endpoint ready, with a 1 ms fallback dispatcher for event-only executors
(`QAXON_EVENT_CALLBACK_POLL_US`, default `1000`). QoS events (deadline,
liveliness, incompatibility) are observable by polling `rmw_take_event` and
through `rmw_event_set_callback`; callbacks are invoked from `rmw_wait` when
the event is ready, or by the fallback dispatcher when it is not included in a
wait set.

## Known limitations

- `QAXON_GATEWAY=0` is a legacy path. Gateway-on and gateway-off hosts advertise
  different gateway versions and refuse to relay cross-host data; mixed
  deployments fail closed rather than falling back per peer.
- Cross-host best-effort delivery keeps a short newest window per host/topic.
  Reliable topics get a bounded FIFO, but sustained overload beyond that depth
  or the 64 MiB queue budget still drops from the front. Same-host best-effort
  SHM rings overwrite by design. Reliable topic publishers and broker
  injections wait up to `QAXON_RELIABLE_BACKPRESSURE_MS` (default 100 ms) for
  the consumer watermark before overwriting a full KEEP_LAST ring, so a short
  Wi-Fi retransmission stall does not drop reliable samples. Reliable
  non-stream topics wait for ring room at every size; frame-sized payloads on a
  short KEEP_LAST stream are exempt, so a slow display or YOLO node cannot
  throttle a camera. A KEEP_LAST subscriber with more than one queued sample
  jumps to the newest retained sample once its oldest pending sample exceeds
  `QAXON_STALE_BACKLOG_MS` (`QAXON_SENSOR_LATEST_WINS=0` restores sequential
  reads). The broker also refuses to drain a reliable non-stream sample into a
  full outbound queue, leaving it in the ring so the publisher sees the
  pressure. The wait is bounded so a dead consumer cannot wedge the publisher.
- A service request is relayed to exactly one remote server. Session and broker
  delivery round-robin across matching remote hosts, and multiple servers in
  one session claim each request atomically so it executes once.
- Gateway relay interest is decided per remote host and topic and, with a
  keystore, requires both local and remote enclave permissions. Every local
  subscription on that host reads the same SHM ring; incompatible subscriptions
  are filtered per session using source QoS metadata stored in each ring slot
  and per-subscription reader tokens/QoS caches, so multiple subscriptions with
  different QoS on one topic in one session keep independent filtering state.
- The broker reaps its outbound link and queued samples when the daemon removes
  a peer host record, and prunes closed inbound-only links on each reconnect
  tick. A link with an in-flight retry worker is kept until the registry says
  the host is gone. Each host is flushed by an independent task with a short
  retry backoff when its link is down, so one slow peer does not block other
  hosts or topics on the relay loop.
- The SHM ring has an advisory read watermark, a consumer watermark that only
  real reads advance, and a 32-entry per-reader cursor table. Reliable
  backpressure waits for the slowest live registered reader, so separate
  processes, the broker, and multiple ROS subscriptions to one topic in the
  same process cannot overwrite each other's unread samples.
- Classic zero-config mode does not authenticate peer identity; configured
  mutual TLS or pinned identities authenticate transport, discovery HELLO (when
  TLS credentials are configured), and graph-sync peers. QKD uses `psk_dhe_ke`
  with an ephemeral hybrid X25519+ML-KEM-768 key share for forward secrecy and
  authenticated pre-session control datagrams. Local SHM payload slots and
  creator/slot metadata are encrypted by default, but structural ring header
  fields and ring/topic names remain plaintext, and same-UID processes can read
  keystore keys and map rings; use OS separation for hard isolation. CRL/OCSP
  revocation supports configured/delta CRLs, stapled/online/hosted/pushed
  OCSP/CRL material, periodic TLS reauthentication, and inotify TLS/keystore
  hot reload with tracked connection teardown. External HSM/TPM/PKCS#11 signing
  bridges, private-PKI enrollment/renewal, ML-DSA composite control signatures,
  and chained local/remote audit anchoring are implemented; TLS X.509
  certificate signatures themselves remain classical. See
  [`CRYPTOGRAPHY.md`](../security/CRYPTOGRAPHY.md).
- A daemon crash is recovered without restarting ROS nodes, but deleting the
  discovery segment (`/dev/shm/qaxon_*`) while nodes are live still leaves
  those sessions mapped to the old object; restart them to re-register.
- Dynamic message takes and serialization-support loading are implemented on
  Jazzy and newer; Humble has no such RMW API. On-new message/request/response
  and QoS event callbacks are supported. Typed publisher and subscription
  loans are supported through message introspection.
- Discovery HELLOs are signed with the configured TLS certificate and verified
  against the chain/pins/CRL/fingerprint-derived daemon id when TLS is
  configured; QKD session HMACs protect post-bootstrap HELLOs. Unsigned/tampered
  HELLOs are rejected and audited in authenticated modes.
- Content filters support scalar fields at top-level or nested message paths,
  array/sequence indexes (`data[0]`, `pose.position.x`), quoted strings, and
  `%N` expression parameters using either C or C++ introspection type supports
  on typed, serialized, and dynamic take paths. Malformed expressions, unknown
  paths, unsupported field types, and missing introspection fail the filter
  install instead of silently passing data.
- Publisher and subscription GIDs are unique per endpoint and carried in
  encrypted SHM slot metadata and cross-host/direct payload metadata. Legacy
  untagged samples can still arrive with fallback topic-scoped GIDs or zero GID.
- Enclave identity from `rmw_init_options_t` is carried through local discovery
  and peer graph sync, returned by `rmw_get_node_names_with_enclaves`, and
  enforced with a keystore at endpoint creation, graph queries, broker relay
  planning, service paths, and SHM ring creator/attacher checks. Signed keystore
  artifacts are verified with OpenSSL CMS, content-fingerprinted for hot reload
  (cert/key errors isolated per enclave; governance/permissions/signatures fail
  globally), and checked for CRL/delta-CRL/stapled/online-OCSP/pushed
  revocation. Named DDS partitions (`QAXON_DDS_PARTITION`), static data tags
  (`QAXON_DDS_DATA_TAGS`), and governance protection kinds are enforced;
  per-endpoint partition/tag metadata travels through SHM and `QXSYNC03` graph
  sync and is exposed in graph RPC endpoint info. PKI enrollment supports direct
  CSR POST, EST (`/cacerts`, `/csrattrs`, multipart), ACME v2 http-01, and
  SCEP (encrypted PKCS#7/CertRep) are implemented, with Certificate
  Transparency SCT enforcement and ML-DSA X.509/TLS/CMS opt-in.
- Multiple service servers with the same name in one session share the request
  ring but claim each request through unique server tokens, so each request is
  handled by exactly one server.
- A process with several nodes publishes additional discovery identity slots;
  local and remote graph queries see all live node names. Endpointless nodes are
  included in remote sync using these slots.

## Where the tests are

### Rust unit tests

Inline `#[cfg(test)]` modules, run with
`cargo test --locked --manifest-path qaxon_core/Cargo.toml --lib --bins`. They
cover session lifecycle and entity registration, the FFI contract, ring
creation/overwrite recovery, QoS compatibility, the discovery SHM registry,
XML-RPC encoding, peer sync, wait sets, subscriber queues, QKD key handling,
security modes, compression, the broker link/bridge/registry/planner, and
daemon/broker argument parsing.

### Rust integration suites

In `qaxon_core/tests/`, run with
`cargo test --locked --manifest-path qaxon_core/Cargo.toml`:

| Suite                                      | Covers                                                                                         |
| ------------------------------------------ | ---------------------------------------------------------------------------------------------- |
| `cross_process_shm.rs`                     | SHM ring across real process boundaries, including multi-slot spans                            |
| `daemon_integration.rs`                    | Daemon startup, XML-RPC graph queries, SHM registration                                        |
| `remote_integration.rs`                    | Session APIs, compression, content filtering, counters                                         |
| `security_env.rs`                          | SHM metadata encryption, per-enclave key discovery, encryption opt-out/key mismatch, key-file hardening, audit log |
| `security_tls.rs`                          | Real QUIC/TCP handshakes: mTLS, pinned-only, CRL/OCSP, online CRL/OCSP fetch, TLS hot reload + active-link teardown, signed HELLO/OCSP, broker identity |
| `quic_integration.rs`                      | Legacy per-process QUIC connect, streams, service calls, shutdown                              |
| `topic_stall_recovery.rs`                  | A stalled QUIC stream times out and the pipeline reconnects                                    |
| `qkd_quic_psk.rs`                          | Real QUIC external-PSK round trips with both traffic ciphers and fail-closed behavior          |
| `broker_link.rs`                           | Handshake coalescing, duplicate arbitration, profile/domain rejection, reconnect, host removal |
| `broker_bridge.rs`                         | Topic frames over one connection, ordering, chunked large frames, cross-domain rejection       |
| `broker_gateway.rs`                        | Ring-to-ring relay through a loopback broker connection                                        |
| `broker_integration.rs`                    | Planner to queue to link to destination ring, pub/sub and single-host service routing          |
| `broker_lifecycle.rs`                      | Daemon spawn, respawn, idle reap, and shutdown of `qaxon_broker`                               |
| `broker_registry.rs`                       | Cross-process host-record table                                                                |
| `broker_wake_relay.rs`                     | Event-driven broker wakeup before the idle fallback                                            |
| `qkd_soak.rs`, `qkd_cross_process_soak.rs` | Manual QKD message-path stress runs, not part of CI                                            |

`remote_integration.rs` has one `#[ignore]`d test that needs an isolated live
daemon; run it with `--ignored` only when one is available.

Run a single area:

```bash
cargo test --locked --manifest-path qaxon_core/Cargo.toml --lib qkd
cargo test --locked --manifest-path qaxon_core/Cargo.toml --test qkd_quic_psk
cargo test --locked --manifest-path qaxon_core/Cargo.toml --test broker_integration
```

### Functional and CI tests

[`.github/scripts/functional_test.sh`](../../.github/scripts/functional_test.sh)
exercises the real ROS 2 stack: publish/subscribe, an AddTwoInts service round
trip, and graph introspection. It is shared by every per-distro CI workflow in
[`.github/workflows/`](../../.github/workflows) and can be run locally after
sourcing the workspace.

[`.github/scripts/stress_test.sh`](../../.github/scripts/stress_test.sh)
covers the longer-running ROS 2 scenarios: publisher/subscriber, service, and
action kill+respawn; daemon SIGKILL recovery; graceful ghost-node removal;
overflow topic registration; large multi-slot payloads; parameters; QoS
incompatibility filtering; per-subscription QoS in one process; nested/array/
`%N` content filters and invalid-filter rejection; multi-node discovery slots;
and single-execution duplicate service servers.

[`.github/scripts/security_test.sh`](../../.github/scripts/security_test.sh)
generates a real signed SROS2 keystore and validates permitted cross-enclave
pub/sub and services, denied endpoint creation, graph filtering, tampered
keystore rejection, and malformed mTLS startup failure. Per-distro CI workflows
run it alongside the functional and stress scripts.

Setting `QAXON_TWO_HOST_FUNCTIONAL=1` adds a cross-host pass that creates two
isolated IPC/mount/network namespaces joined by a veth pair, runs a daemon, its
broker, and a node in each, asserts that a sample crosses the broker, and checks
that cross-host best-effort/reliable QoS metadata filtering works.
[`.github/scripts/two_host_security_test.sh`](../../.github/scripts/two_host_security_test.sh)
creates the same isolated topology with per-host CA-signed certificates, CRL,
and stapled OCSP responses, validates cross-host mTLS broker relay, and checks
that an unsigned discovery HELLO is rejected and audited. Both require
`unshare`/`nsenter`/`ip` (iproute2) and `CAP_SYS_ADMIN` (or equivalent) and fail
closed when the namespaces cannot be created; Jazzy CI runs both in a
privileged container.

CI runs `rust.yml` for the Rust core (unit, deterministic integration, QUIC,
and broker suites), `docs.yml` for the `-D warnings` rustdoc build, and
`<distro>-build-test.yml` for each supported ROS 2 distribution inside the
official `ros:<distro>` image.

## Build pipeline

```bash
# As a ROS 2 package (invokes cargo, then links libqaxon_core.a)
colcon build --packages-select rmw_qaxon

# Rust core only, no ROS installation required
cargo build --locked --manifest-path qaxon_core/Cargo.toml --release
```

`rmw_qaxon/CMakeLists.txt` runs `cargo build --release --locked` on `qaxon_core`
first, then links the resulting static library into the `rmw_qaxon` shared
library and installs both the `qaxon_daemon` and `qaxon_broker` binaries into
`install/rmw_qaxon/lib/`. CMake always builds the Rust side in release mode, so a
debug colcon build still links an optimized core. `QAXON_QKD_ROLE=1` or `2`
installs the corresponding beta profile under `share/rmw_qaxon/qkd`; a normal
build installs none.
