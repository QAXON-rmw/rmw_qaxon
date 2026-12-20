# rmw_qaxon

<div align="center">

**A purpose-built ROS 2 middleware (RMW) that pairs a high-performance Rust transport core with a C++ ROS 2 adapter** — shared-memory ring buffers on the same host, QUIC/TCP between hosts, daemon-based discovery, ROS 2 graph introspection, service routing over internal topics, mutual TLS, CRL/OCSP revocation and SROS2 enclave permissions, authenticated discovery, encrypted local SHM payload and metadata, and selectable ML-KEM or QKD key establishment.

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/license/apache-2-0)
[![Code Size](https://img.shields.io/github/languages/code-size/QAXON-rmw/rmw_qaxon.svg)](https://github.com/QAXON-rmw/rmw_qaxon)
[![Last Commit](https://img.shields.io/github/last-commit/QAXON-rmw/rmw_qaxon.svg)](https://github.com/QAXON-rmw/rmw_qaxon/commits/main)
[![GitHub issues](https://img.shields.io/github/issues/QAXON-rmw/rmw_qaxon)](https://github.com/QAXON-rmw/rmw_qaxon/issues)
[![GitHub pull requests](https://img.shields.io/github/issues-pr/QAXON-rmw/rmw_qaxon)](https://github.com/QAXON-rmw/rmw_qaxon/pulls)
[![Contributors](https://img.shields.io/github/contributors/QAXON-rmw/rmw_qaxon.svg)](https://github.com/QAXON-rmw/rmw_qaxon/graphs/contributors)
[![Rust](https://github.com/QAXON-rmw/rmw_qaxon/actions/workflows/rust.yml/badge.svg?branch=main)](https://github.com/QAXON-rmw/rmw_qaxon/actions/workflows/rust.yml)
[![Docs](https://github.com/QAXON-rmw/rmw_qaxon/actions/workflows/docs.yml/badge.svg?branch=main)](https://QAXON-rmw.github.io/rmw_qaxon/)

| ROS 2 Distro |                                                                                                   Build and Test                                                                                                    |
| :----------: | :-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------: |
|  **Humble**  |  [![Humble Build and Test](https://github.com/QAXON-rmw/rmw_qaxon/actions/workflows/humble-build-test.yml/badge.svg?branch=main)](https://github.com/QAXON-rmw/rmw_qaxon/actions/workflows/humble-build-test.yml)   |
|  **Jazzy**   |    [![Jazzy Build and Test](https://github.com/QAXON-rmw/rmw_qaxon/actions/workflows/jazzy-build-test.yml/badge.svg?branch=main)](https://github.com/QAXON-rmw/rmw_qaxon/actions/workflows/jazzy-build-test.yml)    |
| **Lyrical**  | [![Lyrical Build and Test](https://github.com/QAXON-rmw/rmw_qaxon/actions/workflows/lyrical-build-test.yml/badge.svg?branch=main)](https://github.com/QAXON-rmw/rmw_qaxon/actions/workflows/lyrical-build-test.yml) |

</div>

## Overview

Qaxon replaces the default ROS 2 middleware while keeping the normal ROS 2 APIs:
`rclcpp`, `rclpy`, topics, services, actions, QoS and graph tools continue to
work as usual. The transport is selected with `RMW_IMPLEMENTATION=rmw_qaxon`.

- Processes on one host use POSIX shared-memory rings.
- Different hosts use encrypted QUIC/UDP through one `qaxon_broker` data
  connection per host pair (`QAXON_GATEWAY=1`, the default).
- `qaxon_daemon` provides discovery, synchronises the distributed ROS graph, and
  supervises the broker.

Qaxon is Linux-specific and is not DDS/RTPS wire-compatible with other ROS 2
middleware implementations.

## Architecture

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

The diagram shows gateway mode (`QAXON_GATEWAY=1`). In legacy per-process mode
(`QAXON_GATEWAY=0`), each session owns its own QUIC endpoint instead of relaying
through `qaxon_broker`, and does not interoperate with gateway-mode hosts. See
the [architecture reference](docs/reference/ARCHITECTURE.md) for the full
layer-by-layer source map and data/control paths.

## Install

### Requirements

- ROS 2 and `colcon` (Humble or another supported distribution).
- A Rust toolchain with `cargo` available in `PATH`.
- OpenSSL development headers (`libssl-dev` / `pkg-config`) for CMS
  signature verification and TLS linkage.
- Network access for the normal Rust dependencies and, when using QKD, the
  configured KME endpoint.

### Build from source

The following example uses ROS 2 Humble. Replace `humble` with the distribution
installed on the machine.

```bash
source /opt/ros/humble/setup.bash

mkdir -p ~/qaxon_ws/src
git clone https://github.com/QAXON-rmw/rmw_qaxon.git ~/qaxon_ws/src/rmw_qaxon

cd ~/qaxon_ws
rosdep install --from-paths src --ignore-src -r -y
colcon build --packages-select rmw_qaxon
source install/setup.bash
export RMW_IMPLEMENTATION=rmw_qaxon
```

Source the ROS and workspace setup files, and export `RMW_IMPLEMENTATION`, in
each terminal that launches a Qaxon node. After the first build, no extra
middleware process or application changes are required for normal use.

## Run

A same-host smoke test can use the standard ROS 2 demo nodes:

```bash
# Terminal 1
source /opt/ros/humble/setup.bash
source ~/qaxon_ws/install/setup.bash
export RMW_IMPLEMENTATION=rmw_qaxon
ros2 run demo_nodes_cpp listener

# Terminal 2: repeat the three setup lines, then run:
ros2 run demo_nodes_cpp talker
```

For a two-host deployment, build and source Qaxon on both machines, use the same
`ROS_DOMAIN_ID`, and start the ROS nodes normally:

```bash
export ROS_DOMAIN_ID=90
export RMW_IMPLEMENTATION=rmw_qaxon
```

Discovery normally uses multicast and broadcast HELLOs. The daemon also
advertises and browses `_qaxon._udp.local.` through mDNS/DNS-SD, which recovers
zero-config peering on networks that filter custom UDP ports but still forward
Bonjour (5353). If both are blocked, or the AP uses client isolation, point
each daemon at the other host with `QAXON_DAEMON_PEERS=host:7403` (the HELLO
control port; the configured port is parsed but HELLO uses
`QAXON_DAEMON_MULTICAST_PORT`).

Cross-host data is relayed by `qaxon_broker` (`QAXON_GATEWAY=1`, the default).
The daemon seeds the broker with `ROS_DOMAIN_ID` so it can start before the
first local endpoint, and a broker that attaches after the publisher's first
writes replays the retained prefix instead of dropping it. Gateway mode
requires every host to run the same Qaxon version: a peer that
advertises a different broker version is ignored and cross-host delivery fails
closed, so upgrade all hosts together. The broker uses an ephemeral UDP port by
default; for firewalled or NATed hosts set a fixed `QAXON_BROKER_PORT` and allow
it in both directions (or use host networking). `QAXON_GATEWAY=0` restores the
legacy per-process QUIC path, but it does not interoperate with gateway-mode
hosts.

## Performance

Cross-host payloads use persistent per-topic QUIC streams and a bounded
reliable queue in `qaxon_broker`; best-effort topics keep a short newest window.
Reliable topic rings wait up to `QAXON_RELIABLE_BACKPRESSURE_MS` for the
slowest live reader instead of overwriting unread samples, while best-effort
rings keep their low-latency overwrite behavior. Low-rate large frames use a
separate QUIC bulk connection, so a TCP/TLS control link no longer collapses
on a lossy Wi-Fi path; high-rate camera streams stay on the control link to
keep restart recovery fast. On TCP control links, small pub/sub frames also
use the bulk QUIC connection to avoid TCP head-of-line blocking, while
service/action traffic stays on control. A 691 KiB robot camera frame stays on
the four-stream TCP path. On a clean wired link a 1 MiB frame also stays on
that path (~1 ms); the QUIC bulk link is selected only when the TCP path's RTT
shows a shaped/lossy link. Short KEEP_LAST streams are latest-wins: frame-sized
reliable payloads skip the backpressure wait, a reader with a stale backlog
jumps to the newest sample, and large reliable frames use a two-frame outbound
queue. Reliable non-stream topics keep the bounded backpressure wait at every
size, and the broker leaves a sample in the source ring when its non-stream
outbound queue is full instead of dropping the oldest one.
The two-container benchmark harness in
[`benchmarks/`](benchmarks/README.md) compares Qaxon with `rmw_cyclonedds_cpp`
and `rmw_fastrtps_cpp` over the non-shared-memory path and publishes its latest
numbers in [`benchmarks/results/report.md`](benchmarks/results/report.md).

## Security modes

All communicating Qaxon daemons must use the same security mode and traffic
cipher. Restart the Qaxon nodes after changing security variables.

### Classic (default)

```bash
export QAXON_SECURITY_MODE=classic
```

Classic mode uses TLS 1.3 over QUIC with hybrid X25519 + ML-KEM-768 key
establishment and ChaCha20-Poly1305 traffic encryption by default.

Configure mutual TLS either with explicit certificates:

```bash
export QAXON_TLS_CA_FILE=/path/to/ca.pem
export QAXON_TLS_CERT_FILE=/path/to/this-host-or-enclave.crt
export QAXON_TLS_KEY_FILE=/path/to/this-host-or-enclave.key
export QAXON_TLS_SERVER_NAME=qaxon
# Optional SHA-256 pin (narrows a CA-issued certificate, or works without a CA):
# export QAXON_TLS_PINNED_SHA256=sha256:<64 hex chars>
```

or with a standard SROS2 keystore and enclave:

```bash
export ROS_SECURITY_KEYSTORE=/path/to/keystore
# Select the enclave, for example with --ros-args --enclave /talker or:
export ROS_SECURITY_ENCLAVE_OVERRIDE=/talker
```

With trust material configured, QUIC, TCP/TLS, broker, daemon, direct-session,
and graph-sync peers verify certificates, and daemon identities are derived from
the certificate fingerprint. Without any TLS material, zero-config classic mode
prints a startup warning and remains unauthenticated for local experiments.

With `ROS_SECURITY_KEYSTORE` set, Qaxon verifies signed `governance.xml`,
`permissions.xml`, and their S/MIME signatures against the keystore permissions
CA, enforces publish/subscribe/service permissions at endpoint creation, filters
graph queries, prevents unauthorized broker relaying, and requires both the
creator and every attaching endpoint to be permitted for a local SHM ring.
Named DDS partitions (`QAXON_DDS_PARTITION`), static data tags
(`QAXON_DDS_DATA_TAGS`) propagated per endpoint through SHM/`QXSYNC03` graph
sync, and governance protection kinds are enforced. TLS and
keystore files hot-reload on inotify events, long-lived connections are
periodically reauthenticated, CRLs include delta CRLs, OCSP can be stapled,
fetched online, hosted by QAXON, or pushed with authenticated revocation
updates, and optional external HSM/TPM signers (`QAXON_TLS_KEY_PROVIDER`),
private-PKI enrollment/renewal (`QAXON_PKI_ENROLL_URL`, CSR POST or EST, SAN/EKU/CRL validation and keystore auto-enrollment), native PKCS#11 signing (`QAXON_PKCS11_MODULE`) alongside the external signer bridge, composite ML-DSA-65
control signatures, and remote audit anchoring are available. See the
[cryptography notes](docs/security/CRYPTOGRAPHY.md) for the exact claims and
residual limits.

### QKD

QKD mode integrates an ETSI GS QKD 014 key-management endpoint. Qaxon obtains a
key from the KME and uses it as the external PSK for the QUIC TLS 1.3 session,
combined with an ephemeral hybrid X25519+ML-KEM-768 key share (`psk_dhe_ke`)
for forward secrecy. Pre-session key-announcement/ACK/error control datagrams
are authenticated by default with v2 `\x9aQKDCTL2` envelopes, default-on
persistent replay, and production-required TLS signatures or per-sender
`QAXON_QKD_CONTROL_PEER_KEYS_FILE` HMAC keys (the shared
`QAXON_QKD_CONTROL_KEY_FILE` + `QAXON_QKD_CONTROL_ALLOWED_SENDERS` mode and
unauthenticated opt-out are beta/insecure-HTTP simulator-only). Choose one
application-key strategy:

```bash
export QAXON_SECURITY_MODE=qkd
export QAXON_QKD_KEY_MODE=messages10  # one fresh KME key per 10 outgoing messages
# export QAXON_QKD_KEY_MODE=session   # one key for the QUIC session
```

The distinction between local and remote traffic is important: processes on
the same host normally use shared memory, so a local talker/listener does not
exercise the remote KME or consume QKD message keys. To validate the QKD data
path, use two different hosts or two isolated containers/IPC namespaces, with
one QKD profile at each endpoint. The two endpoints then communicate through
different Qaxon daemons over QUIC.

For the bundled QuKayDee beta test profiles, build the two endpoints as
separate installations:

```bash
# Endpoint 1
colcon build --packages-select rmw_qaxon \
  --cmake-args -DQAXON_QKD_ROLE=1

# Endpoint 2
colcon build --packages-select rmw_qaxon \
  --cmake-args -DQAXON_QKD_ROLE=2
```

The profiles are simulator credentials for integration tests, not production
identity provisioning. QuKayDee validates the KME/SAE API and key lifecycle; it
does not provide a physical quantum channel. For custom or production
credentials, follow [`docs/security/QKD.md`](docs/security/QKD.md).

## Configuration

The defaults are suitable for a same-host test or a small LAN. The most common
variables are:

| Variable                                            | Default                        | Purpose                                                                                                                                                                               |
| --------------------------------------------------- | ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `RMW_IMPLEMENTATION`                                | —                              | Select `rmw_qaxon`.                                                                                                                                                                   |
| `ROS_DOMAIN_ID`                                     | ROS 2 default                  | Isolate independent ROS systems.                                                                                                                                                      |
| `QAXON_SECURITY_MODE`                               | `classic`                      | Select `classic` or `qkd`.                                                                                                                                                            |
| `QAXON_QUIC_CIPHER`                                 | `chacha20`                     | Select `chacha20` or `aes256`.                                                                                                                                                        |
| `QAXON_QUIC_CONGESTION`                             | `no`                           | `no` for unthrottled local links, or `bbr`/`cubic` on shared or lossy uplinks.                                                                                                        |
| `QAXON_GATEWAY`                                     | `1`                            | Use the per-host broker; `0` is the legacy per-process QUIC path.                                                                                                                     |
| `QAXON_BROKER_PORT`                                 | `0`                            | Fixed broker UDP port; `0` picks an ephemeral port.                                                                                                                                   |
| `QAXON_BROKER_QUIC_BULK`                            | `1`                            | Separate QUIC bulk endpoint/connection for low-rate large frames; also fixes TCP/TLS bulk over lossy Wi-Fi.                                                                           |
| `QAXON_BROKER_BULK_PORT`                            | `0`                            | Fixed UDP port for the bulk endpoint; `0` picks an ephemeral port.                                                                                                                    |
| `QAXON_QUIC_BULK_THRESHOLD`                         | `262144`                       | Minimum large-frame bytes eligible for the bulk link; on TCP control links, smaller pub/sub frames also use it.                                                                       |
| `QAXON_QUIC_BULK_MIN_INTERVAL_MS`                   | `100`                          | High-rate streams below this interval stay on the control link and use persistent best-effort stripes.                                                                                |
| `QAXON_QUIC_BEST_EFFORT_STRIPES`                    | `4`                            | Persistent streams per large best-effort topic, 1-16. Whole frames are spread round-robin to avoid single-stream head-of-line blocking; `1` restores the older fallback.              |
| `QAXON_QUIC_BULK_MIN_BYTES`                         | `819200`                       | On TCP control links, large frames below this size stay on the lower-latency TCP path.                                                                                                |
| `QAXON_TCP_BULK_RTT_MS`                             | `10`                           | On TCP control links, large frames use QUIC bulk only when the TCP path RTT reaches this value.                                                                                       |
| `QAXON_TOPIC_RING_MB`                               | `16`                           | Generic per-topic ring data budget; shallow streams get large single-frame slots instead of type-specific capacities.                                                                 |
| `QAXON_DIRECT_CDR`                                  | `1`                            | Serialize into and deserialize from the contiguous ring span directly, including multi-slot messages; remote, transient-local, filtered, and lifespan topics fall back automatically. |
| `QAXON_DIRECT_SERVICE`                              | follows `QAXON_DIRECT_SESSION` | Direct service request/response delivery over TCP/TLS/QUIC session listeners, with broker fallback.                                                                                   |
| `QAXON_STREAM_FRAME_BYTES`                          | `4096`                         | Frame-size threshold for latest-wins streams; reliable non-stream topics wait for room at any size.                                                                                   |
| `QAXON_STALE_BACKLOG_MS`                            | `100`                          | Age after which a KEEP_LAST frame-stream reader with more than one queued sample jumps to the newest retained sample; `0` disables the age guard.                                     |
| `QAXON_SENSOR_LATEST_WINS`                          | `1`                            | Enable the stale-backlog jump for short KEEP_LAST frame streams (depth at most 16, samples at least 4 KiB); `0` keeps sequential reads.                                               |
| `QAXON_DAEMON_PEERS`                                | automatic discovery            | Static `host:port` peers when multicast and mDNS are unavailable.                                                                                                                     |
| `QAXON_MDNS`                                        | `1`                            | Advertise/browse `_qaxon._udp.local.`; set `0` to disable.                                                                                                                            |
| `QAXON_COMPRESSION`                                 | enabled                        | Set to `0` to disable remote zstd compression.                                                                                                                                        |
| `QAXON_SHM_ENCRYPTION`                              | `1`                            | AEAD-encrypt local SHM payload slots, creator metadata, and timestamps/source QoS/GIDs with a per-user or per-enclave key; set `0` only for diagnostics/benchmarks.                   |
| `QAXON_BROKER_QUEUE_MB`                             | `64`                           | Per-queue byte budget for broker outbound queues, clamped to 1-4096 MiB.                                                                                                              |
| `ROS_SECURITY_KEYSTORE`                             | —                              | Standard SROS2 keystore root. Selects enclave credentials, signed permissions, SHM enclave keys, and broker authorization.                                                            |
| `QAXON_TLS_CA_FILE`                                 | —                              | PEM CA bundle enabling mutual TLS. Requires `QAXON_TLS_CERT_FILE` and `QAXON_TLS_KEY_FILE`.                                                                                           |
| `QAXON_TLS_PINNED_SHA256`                           | —                              | Optional SHA-256 certificate pin(s); also enables pinned-only mutual TLS with cert/key and no CA.                                                                                     |
| `QAXON_TLS_CRL_FILE`                                | —                              | PEM/DER CRL bundle enforced over the non-root peer chain.                                                                                                                             |
| `QAXON_TLS_OCSP_RESPONSE_FILE`                      | —                              | DER OCSP response stapled by a server and validated by clients/HELLOs.                                                                                                                |
| `QAXON_TLS_REQUIRE_OCSP`                            | unset                          | `1` requires a valid stapled OCSP response (TLS handshakes and signed discovery HELLOs).                                                                                              |
| `QAXON_TLS_ONLINE_REVOCATION`                       | unset                          | `1` enables single-flight, cached, SSRF-filtered CRL-distribution-point/AIA OCSP fetching with fail-closed behavior.                                                                  |
| `QAXON_TLS_REAUTH_INTERVAL_SECS`                    | `300`                          | Periodic forced TLS reauthentication interval (`0` disables).                                                                                                                         |
| `QAXON_TLS_KEY_PROVIDER`                            | `file`                         | `file`, native PKCS#11 (`hsm`/`pkcs11` + `QAXON_PKCS11_MODULE`), or external/command bridge via `QAXON_EXTERNAL_SIGNER_CMD` (EC/RSA-PSS/Ed25519).                                     |
| `QAXON_TLS_KEY_PASSPHRASE_FILE`                     | —                              | Passphrase file for encrypted PKCS#8 private keys (preferred over inline passphrase).                                                                                                 |
| `QAXON_PKI_ENROLL_URL`                              | —                              | Optional private-PKI certificate enrollment/renewal endpoint (CSR POST or EST) with chain/CN/SAN/EKU/CRL validation, transactional install, and keystore auto-enrollment.             |
| `QAXON_PQ_SIGNING_KEY_FILE` / `QAXON_PQ_TRUST_FILE` | —                              | Optional ML-DSA-65 composite signatures for HELLOs/revocation pushes; `QAXON_PQ_REQUIRE=1` requires them.                                                                             |
| `QAXON_DDS_PARTITION` / `QAXON_DDS_DATA_TAGS`       | `""` / —                       | Named DDS partition list and static data tags enforced by SROS2 permissions and mixed into topic hashes.                                                                              |
| `QAXON_OCSP_RESPONDER_LISTEN`                       | —                              | Optional hosted OCSP responder address in daemon/broker; see configuration reference for CA/index variables.                                                                          |
| `QAXON_AUDIT_LOG` / `QAXON_AUDIT_REMOTE_URL`        | —                              | Hash/HMAC-chained local audit log and retrying/queueing remote audit anchoring with bounded durable spool (`QAXON_AUDIT_REMOTE_SPOOL_FILE`).                                          |
| `QAXON_TLS_HELLO_LEGACY_COMPAT`                     | unset                          | `1` emits legacy kind-1 signed HELLOs for mixed-version fleets without OCSP trailers.                                                                                                 |

See the [complete configuration reference](docs/reference/CONFIGURATION.md) for
mTLS, SROS2, SHM encryption, QKD, network, memory and tuning options.

## Docker

Build and run a standard Qaxon image:

```bash
docker build -f docker/Dockerfile \
  --build-arg ROS_DISTRO=humble \
  -t rmw_qaxon:humble .

docker run -it --rm --network host --shm-size=1g rmw_qaxon:humble
```

For a QKD test, build one image with `QAXON_QKD_ROLE=1` and another with
`QAXON_QKD_ROLE=2`, run them in separate containers with isolated IPC, and set
`QAXON_SECURITY_MODE=qkd` in both. The complete two-endpoint procedure is in
[`docs/security/QKD.md`](docs/security/QKD.md).

Large Nav2/Gazebo/rtabmap launches create many topic and service rings. Use
`--shm-size=2g` or larger for best performance. Slots above
`QAXON_SHM_MAX_SLOT_MB` (8 MiB by default) and rings above
`QAXON_SHM_MAX_RING_MB` (32 MiB by default) are kept out of `/dev/shm`, and the
discovery registry or a smaller ring that still does not fit falls back to a
file-backed mapping under `/tmp/qaxon_shm-<uid>` (configurable through
`QAXON_SHM_FALLBACK_DIR`). This lets a container with Docker's 64 MiB default
run a large launch. A fresh daemon automatically removes orphaned segments from
both locations. A crashed daemon is respawned by session watchdogs and takes
over the existing discovery segment, so live nodes and rings survive; deleting
`/dev/shm/qaxon_*` while nodes are live still requires restarting them.

## Limitations

- Local SHM payload spans and creator/slot metadata (layout v8: enclave path,
  direction, timestamps, source QoS, GIDs) are ChaCha20-Poly1305/AES-256-GCM
  encrypted by default; structural ring header fields, key id, and ring/topic
  names remain in plaintext. The encryption key is derived per enclave from the
  keystore (discovered by key id when attaching) or from a per-user `0600` key
  file. Same-UID processes can still read keystore keys, map rings, or override
  the enclave selector, so use separate Unix accounts or OS sandboxes for hard
  isolation and optionally `QAXON_STRICT_KEY_PERMISSIONS=1`.
- Classic mode without configured TLS credentials remains unauthenticated.
  With TLS credentials, discovery HELLOs are signed and verified; zero-config
  classic HELLOs remain hints. QKD bootstrap HELLOs before the session PSK are
  hints authenticated by the QUIC PSK handshake; pre-session QKD control
  datagrams require TLS/HMAC authentication (the simulator opt-out is explicit).
- Best-effort remote delivery favours the newest frame. Reliable topics use a
  bounded FIFO, but sustained overload beyond its depth still drops samples.
- Gateway mode requires homogeneous Qaxon versions; mixed gateway-on/off hosts
  fail closed for cross-host delivery.
- A service request is relayed to one remote server and round-robin balanced
  across matching remote hosts; multiple servers in one session claim each
  request atomically so it executes once.
- Dynamic message types are supported on Jazzy and newer through
  `rmw_take_dynamic_message`, `rmw_take_dynamic_message_with_info`, and
  `rmw_serialization_support_init`; Humble has no dynamic RMW API. Content
  filters work with C and C++ introspection type supports on typed, serialized,
  and dynamic takes for dotted nested fields, array/sequence indexes, quoted
  strings, and `%N` expression parameters; malformed expressions and unknown
  paths fail closed. On-new and QoS event callbacks are supported. Typed
  publisher and subscription loans are supported through the message
  introspection type support.
- Publisher/subscription GIDs are unique per endpoint and carried in SHM and
  cross-host metadata. Enclaves from `rmw_init_options_t` are propagated through
  the graph and returned by `rmw_get_node_names_with_enclaves`; with a keystore
  they are enforced as an authorization boundary.
- A context with several nodes reports all local nodes (additional discovery
  identity slots) and per-endpoint owners; per-subscription QoS is tracked
  independently for multiple subscriptions on one topic in one session.
- SROS2 permissions, named DDS partitions, static `<data_tags>`, governance
  protection kinds, delta CRLs, stapled/online/hosted/pushed OCSP and CRL
  handling, periodic TLS reauthentication, inotify TLS/keystore hot reload with
  tracked connection teardown, external HSM/TPM signing bridges, PKI
  enrollment/renewal, composite ML-DSA-65 control signatures, and chained
  local/remote audit anchoring are implemented. X.509/TLS certificate-chain
  signatures themselves remain classical, physical QKD/CA/HSM hardware and
  same-UID OS isolation remain external boundaries, and online revocation
  egress is restricted unless explicitly allowed for private responders. See
  [Cryptography](docs/security/CRYPTOGRAPHY.md) for the exact behaviour and
  security boundaries.

See [Architecture](docs/reference/ARCHITECTURE.md) and
[Cryptography](docs/security/CRYPTOGRAPHY.md) for the exact behaviour and
security boundaries.

## Testing and documentation

```bash
cargo test --locked --manifest-path qaxon_core/Cargo.toml --lib --bins

source /opt/ros/humble/setup.bash
colcon build --packages-select rmw_qaxon
source install/setup.bash
.github/scripts/functional_test.sh

# Longer-running kill/respawn, daemon recovery, overflow, payload, QoS,
# per-subscription QoS, nested/array content filters, multi-node, and
# single-execution multi-server checks
.github/scripts/stress_test.sh

# SROS2 keystore, signed permissions, graph filtering, SHM and mTLS checks
.github/scripts/security_test.sh

# Optional isolated cross-host broker/security passes (CAP_SYS_ADMIN)
QAXON_TWO_HOST_FUNCTIONAL=1 .github/scripts/functional_test.sh
.github/scripts/two_host_security_test.sh
```

The Rust integration and broker suites are listed in
[`docs/development/VALIDATION.md`](docs/development/VALIDATION.md). The QKD soak
suites are manual stress runs and are not part of the CI baseline.

- [Documentation index](docs/README.md)
- [Architecture and source map](docs/reference/ARCHITECTURE.md)
- [Configuration reference](docs/reference/CONFIGURATION.md)
- [Cryptography](docs/security/CRYPTOGRAPHY.md)
- [Post-quantum security claims](docs/security/POST_QUANTUM_SECURITY.md)
- [QKD deployment](docs/security/QKD.md)
- [Manual security validation](docs/security/MANUAL_SECURITY_VALIDATION.md)
- [SROS2 and authentication roadmap](docs/security/SECURITY_ROADMAP.md)
- [Validation baseline](docs/development/VALIDATION.md)
- [Generated Rust API](https://QAXON-rmw.github.io/rmw_qaxon/)

## License

Apache-2.0. See [`LICENSE`](LICENSE).
