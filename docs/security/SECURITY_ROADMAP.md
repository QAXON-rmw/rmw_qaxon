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
  out-of-order sequences, and origin mismatches. UDP discovery HELLOs are
  certificate-signed and verified when TLS is configured (or HMAC-authenticated
  with active QKD session keys); unsigned/tampered HELLOs are rejected and
  audited. Zero-config classic discovery remains explicitly unauthenticated.
- **Revocation, rotation, and hot reload.** `QAXON_TLS_CRL_FILE` enforces
  issuer-signed CRLs over the full non-root chain with expiry/revocation checks.
  Servers staple a validated DER OCSP response from
  `QAXON_TLS_OCSP_RESPONSE_FILE`; clients validate it and can require it with
  `QAXON_TLS_REQUIRE_OCSP=1` (including signed discovery HELLOs).
  `QAXON_TLS_ONLINE_REVOCATION=1` fetches CRL distribution points and AIA OCSP
  responses with bounded/cached HTTP(S) requests and fails closed without valid
  material. `qaxon_daemon`, `qaxon_broker`, broker TCP/TLS links, and direct
  session/bulk TLS contexts reload trust material; changed/rejected reloads
  close tracked connections and force re-authentication, and malformed/removed
  reloads fail closed. Keystore governance, permissions, certificates, and names
  are content-fingerprinted and hot-reloaded; cert/key errors are isolated per
  enclave while governance/permission/signature errors fail globally. Private
  keys are checked for ownership, symlink, and mode issues;
  `QAXON_STRICT_KEY_PERMISSIONS` enforces `0600`; encrypted PKCS#8 keys are
  supported through a passphrase file/environment, and keystore CN validation is
  enforced during session and daemon/broker TLS credential loading.
- **SROS2 keystore and permissions.** Standard `ros2 security` keystores are
  loaded per enclave. `governance.xml`/`governance.p7s` and
  `permissions.xml`/`permissions.p7s` are verified with OpenSSL CMS against the
  keystore permissions CA; malformed, unsigned, expired, or tampered files fail
  closed. Enclave permissions are enforced at endpoint creation, publish/take/
  service paths, graph queries, broker relay planning (local and remote
  enclaves), and local SHM ring attach (creator and attacher). `<partitions>`
  criteria are enforced against the default DDS partition `""`; `<data_tags>` is
  rejected fail-closed. Legacy QAXON ACL environment variables layer on top.
- **Local SHM protection.** Payload spans, creator enclave/direction metadata
  (layout v7), and per-slot timestamps/source QoS/GIDs are sealed with
  ChaCha20-Poly1305 or AES-256-GCM by default. Structural header fields remain
  plaintext. Keys are HKDF-derived per enclave in keystore mode (discovered by
  key id when attaching) or from a hardened per-user `0600` key file otherwise;
  mismatched/unencrypted rings fail closed. Direct zero-copy views fall back to
  authenticated copies; loaned messages are decrypted per take.
- **Audit events.** Rejected peers, graph-sync rejections, failed reloads,
  insecure key permissions, and permission denials are logged through tracing
  and optional `QAXON_AUDIT_LOG`.
- **Protocol compatibility.** Graph sync and broker framing changes are gated by
  `GATEWAY_VERSION=7`; mixed gateway versions fail closed.
- **Validation.** Rust unit/integration tests, `security_env`, `security_tls`,
  the live `security_test.sh` SROS2 keystore validation, and expanded stress
  scenarios cover CRL/OCSP, TLS/keystore hot reload, authenticated HELLOs, SHM
  metadata encryption/key discovery, nested/array `%N` content filters,
  per-subscription QoS, multi-node discovery slots, and single-execution
  multi-server services. Jazzy CI adds privileged two-host functional and
  mTLS/CRL/OCSP/HELLO validation in isolated namespaces.

## Remaining work and non-goals

- **TLS material and graph-sync authentication are fail-closed when configured.**
  Daemon/broker certificate identity on a host is process-wide; use a stable host
  certificate/enclave for those processes when a host runs nodes in multiple
  enclaves.
- **Remaining revocation limits.** Online CRL distribution-point/AIA OCSP
  fetching is opt-in and cached; delta CRLs, OCSP responder hosting, push
  revocation updates, and periodic revalidation of an established connection
  without a trust-file reload remain unimplemented. Pinned-only mode without an
  issuer chain cannot validate CRL/OCSP and fails closed.
- **Hard same-UID enclave isolation.** Same-UID processes can read keystore keys,
  map rings, and override the enclave selector; metadata is encrypted and key
  files can be mode/ownership checked, but mutually hostile same-user processes
  require separate OS users or sandboxes.
- **DDS-Security coverage.** Standard ROS topics, services, action topics, and
  `""` partition criteria are enforced. `<data_tags>` and metadata-only policy
  extensions are rejected fail-closed; named partition selection and full DDS
  governance protection-kind enforcement remain unimplemented because ROS does
  not expose those attributes to endpoints.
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

- TLS material, keystore permissions/revocation, and graph-sync/discovery
  authentication are fail-closed when configured. Deploy the same gateway
  version on all hosts; mixed versions are rejected rather than silently falling
  back.
- Provide keystores using standard `ros2 security create_keystore`,
  `create_enclave`, and `create_permission`; mount the keystore read-only where
  possible, keep private keys `0600` and enable `QAXON_STRICT_KEY_PERMISSIONS=1`
  where compatible, and select each process's enclave with `--ros-args --enclave`
  or `ROS_SECURITY_ENCLAVE_OVERRIDE`.
- Run `.github/scripts/two_host_security_test.sh` (privileged namespaces) and the
  two-host procedure in [`MANUAL_SECURITY_VALIDATION.md`](MANUAL_SECURITY_VALIDATION.md)
  for cross-host broker/security scenarios; single-host traffic uses SHM and
  does not exercise remote QUIC/TCP or the broker.
