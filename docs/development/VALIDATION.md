# QAXON validation

This document lists checks for the Qaxon middleware itself. External robotics
applications, simulators, and private experiment logs are intentionally kept
out of this repository.

## Automated baseline

- Rust formatting, strict Clippy, shell-script syntax checks (`bash -n`), and
  rustdoc are enforced in CI with the pinned lockfile.
- The Rust unit and deterministic integration suites pass. The CI integration
  set covers SHM, SHM payload/metadata encryption and per-enclave key discovery,
  encryption opt-out/key hardening, encrypted-vs-plain key-seed equivalence,
  hash/HMAC-chained local and remote audit anchoring, mTLS and pinned QUIC/TCP
  handshakes (positive and negative), CRL/delta-CRL/OCSP, online revocation,
  hosted OCSP responder, signed push revocation with ACK/sender pinning,
  runtime TLS/keystore inotify reload and periodic reauthentication teardown,
  composite ML-DSA-65 control signatures and multi-pin key rollover, SROS2
  ML-DSA CMS sidecars, external HSM signer handshakes/self-tests (ECDSA,
  RSA-PSS, Ed25519) with credential-cache checks, native PKCS#11 signer tests
  (mock module/PIN/session lifecycle/reopen and ECDSA/RSA-PSS/Ed25519), PKI
  enrollment/renewal with DNS/IP SAN/EKU/CRL checks and keystore
  auto-enrollment, EST response parsing, HTTPS+bearer-token OCSP responder
  reload, authenticated discovery HELLOs with OCSP enforcement, per-endpoint
  SROS2 partition/data-tag/governance protection-kind enforcement on QXSYNC03,
  authenticated QKD control datagrams with replay/freshness/sender pinning and
  persistent/per-sender replay/key files and event-driven KME credential
  rotation, request-id-bound revocation-push chunking/per-peer ACK tracking and
  authenticated `QXRPF002` files, durable bounded remote-audit batching/ACK
  retry/spooling and symlink-safe fsynced local audit logs, private HTTPS
  revocation CA/mTLS, in-process OCSP responder mTLS/rate-limit/rotation cache
  invalidation, and fail-closed mixed-fleet rejection tests (layout v8,
  `QXSYNC03`, QKD v2 control, legacy HELLO/push formats), Certificate Transparency embedded SCT/log pinning/enforcement,
  ML-DSA-65 X.509/TLS CertificateVerify/standard CMS and SROS2 p7s, ACME v2
  http-01/EST `/cacerts`/`/csrattrs`/multipart/SCEP enrollment, native TPM2
  quote/PCR/key-certification and PKCS#11 token identity/attestation, process
  hardening, and per-topic selective crypto/per-sample tags/dynamic DDS
  partitions,
  daemon discovery, daemon-restart registration recovery, session APIs,
  external-PSK `psk_dhe_ke` QKD, QUIC transport, stall recovery, and the broker
  link/bridge/gateway/integration/lifecycle/registry paths.
- One timing-sensitive cross-session test remains explicitly ignored unless an
  isolated live daemon is provided.
- The broker lifecycle suite exercises daemon spawn, crash respawn, idle reap,
  and shutdown of `qaxon_broker`; it uses private SHM names and a private daemon
  multicast port so it does not depend on a clean host.
- The ROS 2 functional script covers pub/sub, an AddTwoInts service call, and
  graph introspection through `rmw_qaxon`. The security script generates a real
  `ros2 security` keystore, verifies signed governance/permissions, cross-enclave
  pub/sub and service calls, endpoint and graph denial, tampered-keystore
  rejection, and malformed mTLS fail-closed startup. The stress script covers
  publisher/subscriber, service, and action kill+respawn, daemon SIGKILL
  recovery, graceful ghost-node removal, overflow topic registration, large
  multi-slot payloads, parameters, same-host QoS incompatibility filtering,
  per-subscription QoS in one process, nested/array/`%N` content filters and
  invalid-filter rejection, multi-node discovery slots, and single-execution
  multi-server services. With `QAXON_TWO_HOST_FUNCTIONAL=1` the functional
  script also runs an isolated two-host pass through `qaxon_broker`, including
  cross-host QoS incompatibility filtering; that pass needs
  `unshare`/`nsenter`/`ip` and fails closed when the namespaces cannot be
  created. `.github/scripts/two_host_security_test.sh` adds a privileged
  two-host mTLS/CRL/stapled-OCSP broker relay and unsigned-HELLO rejection pass;
  it performs an early `unshare --mount --ipc --net` capability preflight and
  prints a privileged-container hint instead of partially generating fixtures
  when `CAP_SYS_ADMIN` is unavailable. Jazzy CI runs both in a privileged
  container; unprivileged local validation can run `bash -n` on the scripts.
- The QKD QUIC integration test exercises the external-PSK `psk_dhe_ke`
  handshake, rejects missing or mismatched key material, and the QKD/security
  tests cover production profile validation/provisioning and authenticated
  pre-session control datagrams.
- The broker link suite includes a real 1 MiB striped-QUIC reassembly test,
  and the `rcl_loaned` cell asserts 500/500 valid typed publisher loans on every
  QAXON transport. Subscription take-loans are implemented but not exercised by
  the current loaned-cell workload.
- On-new callbacks are validated with `topic_bench --role cb_sub
  --callback-take`: 400/400 published samples were taken through subscription
  callbacks with no executor spin. `service_bench --role client --callback`
  reported 201 callbacks for 200 measured calls (the extra is its warmup).
  `topic_bench --role sub_two` delivered 400/400 to each of two subscriptions
  on one topic in one process, exercising per-subscription reader tokens.
  `topic_bench --role qos_event` fires the offered-deadline-missed callback
  through `rmw_event_set_callback`.
- mDNS discovery is validated with two isolated containers on a bridge
  network and empty `QAXON_DAEMON_PEERS`: each daemon logs the other's
  `_qaxon._udp.local.` address and completes the HELLO exchange.
- The Jazzy image builds with the dynamic-message take and serialization
  support paths. Humble does not expose those RMW APIs. C and C++
  introspection content filters handle scalar top-level and nested dotted
  fields, array/sequence indexes, quoted strings, and `%N` expression
  parameters on typed, serialized, and dynamic take paths; malformed
  expressions, unknown paths, and missing introspection fail the filter install
  (`FILTER_REJECTED` in the live stress probe).
- Unique per-endpoint GIDs are checked in Rust graph/SHM/broker/direct tests
  and live `rmw_take_with_info` metadata: two publishers on one topic report
  distinct non-zero 128-bit GIDs. The two-host pass is validated in a
  privileged Docker container with `unshare`/`nsenter`/`ip`; fail-closed
  behavior is checked on hosts without namespace privileges.
- The separate QUIC bulk link is exercised by the 1 MiB Wi-Fi cell on all
  five QAXON transports: **20/20 at ~459 ms**, versus 0-10% and multi-second
  stalls before. The 30 Hz camera and daemon-restart checks keep high-rate
  frames on control: 1782/1800 and 1776/1800 on QUIC, 1796/1800 and
  1789/1800 on TLS/TCP over 60 s. On TCP control links, small pub/sub frames
  also use the bulk link: the 64 B best-effort Wi-Fi cells moved from 92-95%
  at 11.3-11.5 ms p50 to 97-98% at 8.6-9.1 ms, and reliable delivery stayed
  at 100% at 8.6-9.6 ms.
- A reliable 1 MiB camera topic with a stalled subscriber keeps the publisher
  at 30 Hz (600 samples in 20 s) because frame-sized payloads on a short
  KEEP_LAST stream are latest-wins; before that rule the publisher was
  throttled to ~10 Hz (207 samples). Reliable non-stream topics keep the
  bounded wait at every size. The 64 B reliable Wi-Fi cells remain at 100%.
- TCP 1 MiB keeps the wired path at 1.0-1.5 ms p50 (TLS/plain and both session
  variants) and remains 30/30 at ~459 ms on the Wi-Fi and CPU+Wi-Fi profiles;
  the `net` profile stays at ~183 ms. The RTT gate uses
  `QAXON_TCP_BULK_RTT_MS` (default 10 ms).
- The QAXON-only communication matrix (five transports x fourteen scenarios x
  five stress profiles) is rerun after transport or wait-set changes. The
  eventfd-hub fix moved the unshaped 8-client service p50 from 0.78-0.91 ms to
  0.31 ms on every QAXON transport; reliable 64 B Wi-Fi topic delivery moved from
  89-96% to 100% after consumer-watermark backpressure; the 16-container
  fanout/mesh suites and the camera resilience suite remain separate checks.
- The fanout and mesh harnesses warm discovery for five seconds before the
  measured stream, matching the communication matrix's publisher
  `--start-delay`. With the warmup, all five QAXON transports deliver
  99.9-100% on fanout and 99.8-99.9% on the heterogeneous mesh. The mesh
  workload additionally waits for both its upstream publisher and downstream
  subscriber to appear before starting. Without these guards, the cold-start
  run loses the samples published before the first broker connects, and a
  simultaneous 16-way join can leave a host whose subscription was not yet in
  the remote graph snapshot with no inbound traffic; those are startup
  conditions, not steady-state loss.
- The Docker image builds with the bundled `qaxon-rustls` subtree and does not
  require an SSH agent or a second repository.

## Scope and limitations

- Same-host ROS traffic uses POSIX shared memory and does not exercise remote
  QUIC, the broker, or KME message-key delivery.
- In the default gateway mode, cross-host traffic goes through `qaxon_broker`.
  A local talker/listener therefore proves only the SHM path; use two hosts or
  two isolated IPC/mount/network namespaces to validate the broker.
- Local SHM payload slots and creator/slot metadata are AEAD-encrypted by
  default and ring creator/attacher permissions are enforced in keystore mode.
  Structural ring header fields remain plaintext, and same-UID processes can
  read keystore keys; hard isolation between mutually hostile same-user
  processes still requires OS separation. Cross-host mTLS/broker security is
  covered by Rust QUIC/TCP handshake tests (including CRL/OCSP, online
  revocation fetch, reload/teardown, and HELLO verification), the single-host live SROS2 security script, and the privileged
  two-host mTLS script on Jazzy.
- QKD tests use the ETSI QKD 014 API and simulator credentials; they do not
  represent a physical QKD link.
- The QKD soak suites (`qkd_soak`, `qkd_cross_process_soak`) are manual stress
  runs, not part of the CI baseline.
- Two-host QKD, Docker networking, and other ROS distributions require the
  procedures in [`MANUAL_SECURITY_VALIDATION.md`](../security/MANUAL_SECURITY_VALIDATION.md)
  and should be reported with their exact environment.

## Performance comparison

The `benchmarks/` harness runs Qaxon, CycloneDDS, and Fast DDS in two IPC-isolated
containers with static discovery peers; cross-container runs therefore exercise
Qaxon's broker/QUIC path and the DDS UDP paths rather than shared memory. The
latest generated report is
[`benchmarks/results/report.md`](../../benchmarks/results/report.md). The focused
2026-11-20 rerun shows Qaxon winning cross-host reliable 64 B p50 against both
DDS RMWs, matching both at 16 kHz lossless 64 KiB throughput, and remaining
behind Fast DDS on best-effort small messages and 1 MiB p50. Transport changes
that affect the hot path should be accompanied by a cross-placement run.

## Reproduce the core checks

```bash
cargo fmt --manifest-path qaxon_core/Cargo.toml -- --check
cargo clippy --locked --manifest-path qaxon_core/Cargo.toml \
  --all-targets --all-features -- -D warnings
cargo test --locked --manifest-path qaxon_core/Cargo.toml --lib --bins

cargo test --locked --manifest-path qaxon_core/Cargo.toml \
  --test cross_process_shm \
  --test daemon_integration \
  --test remote_integration \
  --test qkd_quic_psk \
  --test security_env \
  --test security_tls

cargo test --locked --manifest-path qaxon_core/Cargo.toml \
  --test quic_integration \
  --test topic_stall_recovery \
  --test broker_link \
  --test broker_bridge \
  --test broker_gateway \
  --test broker_integration \
  --test broker_lifecycle \
  --test broker_registry

RUSTDOCFLAGS="-D warnings" cargo doc --locked \
  --manifest-path qaxon_core/Cargo.toml --no-deps
```

`cargo test --locked --all-targets` additionally runs the manual QKD soak
suites, so it is not the CI baseline.

Run the ROS functional test after building:

```bash
source /opt/ros/humble/setup.bash
colcon build --packages-select rmw_qaxon
source install/setup.bash
.github/scripts/functional_test.sh
.github/scripts/security_test.sh
.github/scripts/stress_test.sh
```

Add the isolated cross-host broker and security passes (require
`CAP_SYS_ADMIN`, for example a privileged `ros:jazzy` container):

```bash
QAXON_TWO_HOST_FUNCTIONAL=1 .github/scripts/functional_test.sh
.github/scripts/two_host_security_test.sh
```

Build the portable image with:

```bash
docker build -f docker/Dockerfile \
  --build-arg ROS_DISTRO=humble \
  -t rmw_qaxon:humble .
```

Security-mode and two-host procedures are maintained separately in
[`MANUAL_SECURITY_VALIDATION.md`](../security/MANUAL_SECURITY_VALIDATION.md).
