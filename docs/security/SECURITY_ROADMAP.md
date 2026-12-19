# QAXON security roadmap

This document tracks the path from encrypted but unauthenticated transport to
authenticated SROS2-compatible identity, enclave permissions, and local
shared-memory protection. The exact claims and residual limits are documented in
[`CRYPTOGRAPHY.md`](CRYPTOGRAPHY.md) and
[`POST_QUANTUM_SECURITY.md`](POST_QUANTUM_SECURITY.md).

## Implemented state

- **Authenticated transport.** Classic mode uses hybrid X25519+ML-KEM-768 with
  mandatory TLS 1.3 on QUIC and TCP/TLS. Operators can configure mutual TLS via
  `QAXON_TLS_CA_FILE/CERT_FILE/KEY_FILE/SERVER_NAME`, narrow peer certificates
  with `QAXON_TLS_PINNED_SHA256`, or run pinned-only mutual TLS with cert/key and
  no CA. All transport paths (daemon, broker, bulk, direct sessions, legacy
  per-process sessions) share the credential loader. Zero-config classic mode
  remains available with an explicit startup warning.
- **QKD mode.** ETSI GS QKD 014 KME keys are imported as TLS 1.3 external PSKs
  (with optional `messages10` envelope). Peer authentication comes from the PSK;
  no classical/MD-KEM fallback exists.
- **Daemon and graph-sync identity.** Daemon ids are derived from certificate
  fingerprints when TLS is configured. Broker HELLO, TCP/TLS links, and
  `QXSYNC02` graph-sync frames verify the claimed daemon id against the
  authenticated peer identity. Graph sync rejects legacy frames, replays,
  out-of-order sequences, and origin mismatches. UDP discovery HELLO remains
  unauthenticated as a discovery hint.
- **SROS2 keystore and permissions.** Standard `ros2 security` keystores are
  loaded per enclave. `governance.xml`/`governance.p7s` and
  `permissions.xml`/`permissions.p7s` are verified with OpenSSL CMS against the
  keystore permissions CA; malformed, unsigned, expired, or tampered files fail
  closed. Enclave permissions are enforced at endpoint creation, publish/take/
  service paths, graph queries, broker relay planning (local and remote
  enclaves), and local SHM ring attach (creator and attacher). Legacy
  QAXON ACL environment variables layer on top.
- **Local SHM protection.** Payload spans are sealed with ChaCha20-Poly1305 or
  AES-256-GCM by default, with nonce/tag in `SlotMeta`, key id in the ring
  header, HKDF-derived per-enclave keys in keystore mode or a hardened per-user
  `0600` key file otherwise, and fail-closed mode/key mismatch checks. Direct
  zero-copy views fall back to authenticated copies; loaned messages are
  decrypted per take.
- **Audit events.** Rejected peers, graph-sync rejections, and permission
  denials are logged through tracing and optional `QAXON_AUDIT_LOG`.
- **Protocol compatibility.** Graph sync and broker framing changes are gated by
  `GATEWAY_VERSION=7`; mixed gateway versions fail closed.
- **Validation.** Rust unit/integration tests, `security_env`, `security_tls`,
  the live `security_test.sh` SROS2 keystore validation, and expanded stress
  scenarios cover nested/array `%N` content filters, per-subscription QoS,
  multi-node discovery slots, and single-execution multi-server services.

## Remaining work and non-goals

- **Revocation and runtime rotation.** CRL/OCSP checking and certificate/CA or
  permissions hot reload are not implemented. Rotate trust material and restart
  peers.
- **TLS material, keystore permissions, and graph-sync authentication are
  fail-closed when configured.** Daemon/broker certificate identity on a host is
  process-wide; use a stable host certificate/enclave for those processes when a
  host runs nodes in multiple enclaves.
- **Discovery authentication, revocation, and DDS partitions.** UDP HELLO is a
  hint; CRL/OCSP, policy hot reload, DDS partitions, and post-quantum
  signatures remain future work.
- **Hard same-UID enclave isolation.** Keystore keys and SHM ring metadata are
  readable by processes under the same Unix account. Use separate OS users or
  sandboxes for mutually hostile same-user processes.
- **DDS-Security coverage.** Standard ROS topics, services, and action topics
  are enforced. DDS partitions, full governance protection-kind enforcement,
  and metadata-only policy extensions are not implemented.
- **Post-quantum signatures.** Key establishment is hybrid X25519+ML-KEM-768 in
  classic mode; certificate signatures remain classical (typically ECDSA
  P-256). Add ML-DSA or a composite signature scheme if post-quantum
  authentication is required.
- **QKD forward secrecy and production identity.** `psk_ke` has no independent
  Diffie-Hellman forward secrecy; the bundled QuKayDee profiles are simulator
  test fixtures, not production credentials.
- **Zero-config classic mode.** Kept for local experiments and benchmarks with a
  startup warning; it is not an authenticated or MITM-resistant profile.

## Compatibility and rollout

- TLS material, keystore permissions, and graph-sync authentication are
  fail-closed when configured. Deploy the same gateway version on all hosts;
  mixed versions are rejected rather than silently falling back.
- Provide keystores using standard `ros2 security create_keystore`,
  `create_enclave`, and `create_permission`; mount the keystore read-only where
  possible and select each process's enclave with `--ros-args --enclave` or
  `ROS_SECURITY_ENCLAVE_OVERRIDE`.
- Use two-host manual validation procedures in
  [`MANUAL_SECURITY_VALIDATION.md`](MANUAL_SECURITY_VALIDATION.md) for
  cross-host broker scenarios; single-host traffic uses SHM and does not
  exercise remote QUIC/TCP or the broker.
