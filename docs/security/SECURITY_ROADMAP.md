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
  combined with an ephemeral hybrid X25519+ML-KEM-768 key share (`psk_dhe_ke`,
  optional `messages10` envelope). Peer authentication comes from the PSK with
  forward secrecy; no certificate-only or plaintext fallback exists.
  Pre-session key-announcement/ACK/error datagrams require a TLS/ML-DSA
  signature or per-sender HMAC keys (`QAXON_QKD_CONTROL_PEER_KEYS_FILE`); the
  shared `QAXON_QKD_CONTROL_KEY_FILE` + `QAXON_QKD_CONTROL_ALLOWED_SENDERS`
  mode and unauthenticated opt-out are simulator-only. V2 `\x9aQKDCTL2`
  envelopes carry timestamps/nonces with default-on persistent replay storage
  and reject unsigned, stale, replayed, tampered, or sender-spoofed input.
  SAE certificates must chain to the QKD CA and carry `id-kp-clientAuth` EKU;
  TLS external PSKs require `psk_dhe_ke` and never fall back to `psk_ke`.
  SAE CA/certificate/key rotations trigger event-driven inotify reloads and
  invalid replacements fail closed. Production SAE profiles are validated and
  provisioned with `qaxon_qkd_provision`; beta profiles are marked
  `simulator_only` and can be rejected with `QAXON_QKD_REQUIRE_PRODUCTION=1`.
- **Daemon and graph-sync identity.** Daemon ids are derived from certificate
  fingerprints when TLS is configured. Broker HELLO, TCP/TLS links, and
  `QXSYNC03` graph-sync frames verify the claimed daemon id against the
  authenticated peer identity. Graph sync rejects legacy frames, replays,
  out-of-order sequences, and origin mismatches. UDP discovery HELLOs are
  certificate-signed and verified when TLS is configured (or HMAC-authenticated
  with active QKD session keys); unsigned/tampered HELLOs are rejected and
  audited. Zero-config classic discovery remains explicitly unauthenticated.
- **Revocation, rotation, and hot reload.** `QAXON_TLS_CRL_FILE` enforces
  issuer-signed CRLs (including delta CRLs with base/delta CRL Number
  validation) over the full non-root chain with expiry/revocation checks.
  Servers staple a validated DER OCSP response from
  `QAXON_TLS_OCSP_RESPONSE_FILE`; clients validate it and can require it with
  `QAXON_TLS_REQUIRE_OCSP=1` (including signed discovery HELLOs).
  `QAXON_TLS_ONLINE_REVOCATION=1` fetches CRL distribution points and AIA OCSP
  responses with single-flight background workers, bounded handshake budget,
  positive/negative caches, pinned resolved IPs against DNS rebinding, URL count
  caps, SSRF URL/IP filtering (opt-in private targets), and configured
  `QAXON_TLS_CA_FILE` trust plus optional mTLS client credentials for private
  HTTPS responders; it fails closed without valid material.
  `QAXON_OCSP_RESPONDER_LISTEN` hosts an in-process OCSP HTTP responder from a
  CA index with responder key/ownership, key-match, chain/EKU validation,
  nonce echo, cache invalidation on material rotation, optional HTTPS mTLS,
  per-client rate limiting, and single-binder daemon/broker coordination.
  Authenticated UDP/file revocation pushes with composite chunks for large
  messages, random 128-bit request IDs, request-id-bound per-peer ACK tracking,
  authenticated `QXRPF002` durable files, durable retry queue, and install-time
  OCSP signer verification invalidate active links; legacy push packets/ACKs
  and `QXRPF001` files are rejected. `qaxon_daemon`, `qaxon_broker`, broker TCP/TLS links, and direct
  session/bulk TLS contexts reload trust material on inotify events (with poll
  fallback); changed/rejected reloads close tracked connections and force
  re-authentication, malformed/removed reloads fail closed, and
  `QAXON_TLS_REAUTH_INTERVAL_SECS` forces periodic successful-handshake
  revalidation. Keystore governance, permissions, certificates, and names are
  inotify/content-fingerprint hot-reloaded; cert/key errors are isolated per
  enclave while governance/permission/signature errors fail globally. Private
  keys are checked for ownership, symlink, and mode issues; explicit keys and
  passphrase files default to strict `0600` (keystore keys enforce strict with
  `QAXON_STRICT_KEY_PERMISSIONS=1`), encrypted PKCS#8 keys and inline whitespace
  passphrases are supported, encrypted/plain keystore keys derive identical SHM
  keys, and keystore CN validation is enforced during session and
  daemon/broker TLS credential loading; daemon startup validates signed
  governance/permissions for its enclave and domain. Parsed TLS credentials are
  cached by configuration/file fingerprint so maintenance loops do not re-run
  external signer self-tests. Native PKCS#11 signing is available through
  `QAXON_TLS_KEY_PROVIDER=pkcs11`/`hsm` + `QAXON_PKCS11_MODULE` (PIN/session
  lifecycle with reopen/re-login, mechanism probing, combined ECDSA
  hash-and-sign fallback, RSA-PSS SHA-256/384/512 raw/combined, key attribute
  policy checks, token identity pinning, and nonce-bound replay-resistant key
  attestation with a custom serial/manufacturer/key binding extension,
  validated against SoftHSM 2.6.1); native TPM2
  (`QAXON_TLS_KEY_PROVIDER=tpm` + `QAXON_TPM2_DEVICE`) implements direct TPM2
  command transport, restricted AK/EK provisioning, EK certificate pinning,
  credential activation, persistent handles, signer self-test, quote/PCR
  verification and key-certification attestation against pinned AK chains with
  fresh random nonces, validated against swtpm 0.7.3/libtpms 0.9.3; other
  HSM/TPM wrappers use `QAXON_EXTERNAL_SIGNER_CMD` with startup certificate-key
  self-tests. Private-PKI enrollment/renewal uses `QAXON_PKI_ENROLL_URL` with
  direct CSR POST, RFC 7030 EST (`/cacerts`, `/csrattrs`, multipart, 202
  polling), ACME v2 http-01, or SCEP (RFC 8894 encrypted PKCS#7/CertRep), DNS/IP
  SAN/EKU/chain/key-match/CRL+online revocation validation, bounded
  retry/backoff, optional Basic/mTLS auth, locked transactional installation
  with rollback, and keystore enclave auto-enrollment. Certificate
  Transparency verification is enforced with `QAXON_CT_LOG_TRUST_FILE`/
  `QAXON_CT_REQUIRE` (precertificate TBS reconstruction, log pinning,
  embedded/TLS-extension/OCSP-stapled SCT support, validity/backdate/skew and
  min-SCT/operator-diversity policy) in TLS and PKI validation.
- **SROS2 keystore and permissions.** Standard `ros2 security` keystores are
  loaded per enclave. `governance.xml`/`governance.p7s` and
  `permissions.xml`/`permissions.p7s` are verified with OpenSSL CMS against the
  keystore permissions CA; malformed, unsigned, expired, or tampered files fail
  closed. Enclave permissions are enforced at endpoint creation, publish/take/
  service paths, graph queries, broker relay planning (local and remote
  enclaves), and local SHM ring attach (creator and attacher). Named DDS
  partitions (`QAXON_DDS_PARTITION`) are enforced against `<partitions>` and
  mixed into topic/service hashes, with `QAXON_DDS_DYNAMIC_PARTITIONS=1` giving
  stable hashes and per-session/per-endpoint runtime partition/data-tag
  metadata updates (no process-global dynamic override) with immediate daemon
  re-sync and C ABI getters/setters; static `<data_tags>`
  (`QAXON_DDS_DATA_TAGS`) and per-sample tags (`publish_with_tags`/C ABI,
  stored encrypted/authenticated in SHM and rechecked on take) extend each other
  (per-sample same-name override) and are evaluated against permissions using
  metadata propagated in `QXSYNC03` graph sync (and exposed through graph RPC
  endpoint info); per-sample tags fail closed on remote/broker transports and
  service request/reply topics; per-topic selective SHM cryptography
  (`QAXON_DDS_TOPIC_CRYPTO` matching ROS and DDS `rt*`/`rq*`/`rr*` patterns,
  separate service request/reply policies and keys, per-topic derived keys,
  AES-256-GCM/ChaCha20/128-bit-truncated-HMAC-SHA256/explicit plaintext, plus
  explicit ring recreation after key/policy rotation) is validated against
  governance protection requirements; governance protection
  kinds (domain and topic metadata, liveliness, readability, topic/data kinds,
  read/write access-control flags) are parsed and fail closed when unavailable,
  with conservative multi-rule combination and unknown XML element rejection.
  Legacy QAXON ACL environment variables layer on top. Per-sample tags, dynamic
  partition/data-tag QoS, and per-topic crypto introspection are documented as
  Rust/C-ABI-only QAXON extensions, not standard rmw C++ APIs. SHM layout v8
  `SlotMeta` overhead is 432 bytes/slot (256-byte per-sample tag block); this
  was assessed as acceptable for current depths/payloads with a sidecar
  considered only for future very deep, tiny-payload rings.
- **Local SHM protection.** Payload spans, creator enclave/direction metadata
  (layout v8), per-slot timestamps/source QoS/GIDs, and per-sample data tags
  are sealed with ChaCha20-Poly1305/AES-256-GCM (or HMAC-authenticated/plaintext
  per explicit `QAXON_DDS_TOPIC_CRYPTO` policy) by default. Structural header
  fields remain plaintext. Keys are HKDF-derived per enclave in keystore mode
  (discovered by key id when attaching) or from a hardened per-user `0600` key
  file otherwise, with per-topic ring-derived keys when selective crypto is
  configured; mismatched/unencrypted/plaintext-disallowed rings fail closed.
  Direct zero-copy views fall back to authenticated copies; loaned messages are
  decrypted per take.
- **Audit events.** Rejected peers, graph-sync rejections, failed reloads,
  insecure key permissions, and permission denials are logged through tracing
  and optional `QAXON_AUDIT_LOG`. Local audit lines are hash/HMAC-chained,
  `fsync`ed per event, and verifiable (strict `0600` HMAC key validation; long
  tail lines are handled); `QAXON_AUDIT_REMOTE_URL` anchors chained events
  asynchronously with batch POSTs, optional application ACK
  (`QAXON_AUDIT_REMOTE_REQUIRE_ACK=1`), optional hot-reloaded custom CA/mTLS,
  bounded retry/backoff, and a synchronously appended durable bounded spool
  file.
- **Post-quantum signatures and X.509/TLS/CMS.** Optional composite ML-DSA-65
  signatures (AWS-LC FIPS 204) protect discovery HELLOs and revocation pushes
  alongside the classical certificate signature; public keys are pinned per
  daemon id in `QAXON_PQ_TRUST_FILE` (multiple pins per daemon support overlap
  key rollover), optional pinned ML-DSA SROS2 CMS sidecars (`permissions.pqsig`,
  `governance.pqsig` via `QAXON_PQ_CA_TRUST_FILE`), and `QAXON_PQ_REQUIRE=1`
  rejects classical-only control messages (with
  `QAXON_PQ_REQUIRE_KEYSTORE=1` requiring CMS sidecars). Opt-in ML-DSA-44/65/87
  X.509 certificate chains, TLS 1.3 CertificateVerify, and standard CMS
  SignedData/S/MIME signatures (multi-signer, detached content, optional
  signingTime; encrypted PKCS#8 keys; hardened pathLen/NameConstraints/keyUsage
  chain validation and explicit trust-anchor policy) are implemented via
  `QAXON_TLS_KEY_PROVIDER=mldsa`/`QAXON_TLS_PQ_KEY_FILE` and
  `QAXON_PKI_KEY_TYPE=mldsa44|mldsa65|mldsa87`; Go 1.27 interoperability
  vectors and ML-DSA QUIC/HELLO tests are included. ML-DSA revocation
  configuration is rejected explicitly at startup and fails closed at runtime.
  CT SCT verification uses `QAXON_CT_*` (embedded, TLS-extension, and
  OCSP-stapled SCTs with STH/Merkle auditing primitives and
  validity/operator policy).
- **Protocol compatibility.** Graph sync and broker framing changes are gated by
  `GATEWAY_VERSION=7`; graph sync uses `QXSYNC03` frames carrying per-endpoint
  DDS metadata, and mixed versions fail closed.
- **Validation.** Rust unit/integration tests (`security_env`, `security_tls`,
  `security_ct`, `security_pq_x509`, `security_pki`, `security_dds`,
  `security_audit`, plus PKCS#11/TPM2 mock, SoftHSM 2.6.1, and swtpm 0.7.3
  optional validation tests), the live
  `security_test.sh` SROS2 keystore validation, and expanded stress
  scenarios cover delta CRLs, online revocation, hosted OCSP responder, push
  revocation, PKI enrollment/renewal, external HSM signer, composite ML-DSA
  signatures, TLS/keystore inotify reload, periodic reauthentication,
  authenticated QKD control datagrams, SHM metadata/encrypted-key equivalence,
  nested/array `%N` content filters, per-subscription QoS, multi-node discovery
  slots, single-execution multi-server services, per-endpoint dynamic DDS
  partitions with daemon re-sync/C ABI getters, signed-keystore per-sample data
  tags, service request/reply crypto domains, and ring recreation after key
  rotation. Jazzy CI adds privileged two-host functional and
  mTLS/CRL/OCSP/HELLO validation in isolated namespaces.

## Remaining work and non-goals

- **TLS material and graph-sync authentication are fail-closed when configured.**
  Daemon/broker certificate identity on a host is process-wide; use a stable host
  certificate/enclave for those processes when a host runs nodes in multiple
  enclaves.
- **Physical hardware, production services, and OS isolation remain external.**
  Native PKCS#11/TPM2 providers (mock-module, SoftHSM 2.6.1, and swtpm 0.7.3
  tested), external signer bridge, startup self-tests, OCSP responder hosting, PKI
  EST/ACME/SCEP clients, CT enforcement, and SAE profile provisioning are
  implemented, but physical HSM/TPM/QKD hardware/drivers, production CA/KME/SAE
  services and secrets, and separate service UIDs/user namespaces for
  same-UID isolation are deployment components. `QAXON_HARDEN_PROCESS=1`
  disables dumpable/ptrace and sets `no_new_privs`;
  `QAXON_DROP_CAPABILITIES=1` clears capability sets and
  `QAXON_SECCOMP=1` installs a deny-list seccomp filter (with hardened user and
  system systemd units provided); `QAXON_REQUIRE_UID_ISOLATION=1` requires
  hardening/yama ptrace_scope/cleared capabilities and enforces same-UID peer
  rejection at daemon local-node registration/restore, broker attach, and
  session daemon connection (directly mapped SHM rings and network/direct-session
  peers still require deployment UID/namespace isolation). Secret-directory
  loaders enforce owner/symlink/non-writable checks and strict `0700` mode under
  `QAXON_STRICT_KEY_PERMISSIONS=1`. Pinned-only
  mode without an issuer chain cannot validate CRL/OCSP and fails closed.
- **Default PKI/TLS signatures and DDS transport limits.** ML-DSA-44/65/87
  X.509/TLS/CMS is opt-in (`QAXON_TLS_KEY_PROVIDER=mldsa` or
  `QAXON_PKI_KEY_TYPE=mldsa44|mldsa65|mldsa87`); default PKI generates P-256
  keys and ML-DSA certificate verification does not use OpenSSL CRL/OCSP/stapled
  OCSP checks (revocation configuration is rejected at startup and runtime
  material fails closed). Native PKCS#11 ML-DSA signing is not supported because
  available SoftHSM/PKCS#11 deployments lack ML-DSA mechanisms. Standard ROS 2 QoS has no partition or
  per-sample-tag fields, so dynamic partitions (`QAXON_DDS_DYNAMIC_PARTITIONS=1`)
  and per-sample tags use QAXON extension APIs/C ABI; per-sample tags are local
  SHM only (local-only publishes work in gateway sessions when no remote
  subscriber matches) and fail closed when remote/broker subscribers would
  otherwise receive a tagless sample. Static
  `QAXON_DDS_PARTITION`/`QAXON_DDS_DATA_TAGS` changes outside dynamic mode still
  require endpoint restart.
- **Zero-config classic mode.** Kept for local experiments and benchmarks with a
  startup warning; it is not an authenticated or MITM-resistant profile.

## Compatibility and rollout

- TLS material, keystore permissions/revocation, and graph-sync/discovery
  authentication are fail-closed when configured. Deploy the same gateway
  version on all hosts; mixed versions are rejected rather than silently falling
  back. Explicit compatibility markers: SHM rings require
  `RING_LAYOUT_VERSION=8`, graph sync requires authenticated `QXSYNC03`, QKD
  control requires v2 `\x9aQKDCTL2` with default persistent replay, signed
  HELLOs use kind-3 OCSP-aware envelopes by default (`QAXON_TLS_HELLO_LEGACY_COMPAT=1`
  emits legacy kind-1 and cannot satisfy OCSP-required peers), and revocation
  pushes/ACKs require request IDs plus authenticated `QXRPF002` files. See
  [`CONFIGURATION.md`](../reference/CONFIGURATION.md#mixed-fleet-compatibility).
- Provide keystores using standard `ros2 security create_keystore`,
  `create_enclave`, and `create_permission`; mount the keystore read-only where
  possible, keep private keys `0600` and enable `QAXON_STRICT_KEY_PERMISSIONS=1`
  where compatible, and select each process's enclave with `--ros-args --enclave`
  or `ROS_SECURITY_ENCLAVE_OVERRIDE`.
- Run `.github/scripts/two_host_security_test.sh` (privileged namespaces) and the
  two-host procedure in [`MANUAL_SECURITY_VALIDATION.md`](MANUAL_SECURITY_VALIDATION.md)
  for cross-host broker/security scenarios; single-host traffic uses SHM and
  does not exercise remote QUIC/TCP or the broker.
