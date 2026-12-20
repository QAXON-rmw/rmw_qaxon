# Scope of QAXON's Post-Quantum Security Claims

QAXON exposes two alternative, fail-closed key-establishment modes:

- `classic`: mandatory hybrid X25519+ML-KEM-768;
- `qkd`: QKD-derived TLS 1.3 external PSK combined with an ephemeral hybrid
  X25519+ML-KEM-768 key share (`psk_dhe_ke`).

Both modes protect ROS traffic with QUIC using ChaCha20-Poly1305 or
AES-256-GCM. The two key-establishment modes are alternatives, not stacked
layers. QKD `messages10` adds a separate per-message AEAD envelope whose key
comes from the KME; that envelope is applied by `qaxon_broker` in the default
gateway mode and by each session in legacy `QAXON_GATEWAY=0` mode. Local
shared-memory payload slots are also protected by ChaCha20-Poly1305 or
AES-256-GCM with a per-user or per-enclave key. See
[`CRYPTOGRAPHY.md`](CRYPTOGRAPHY.md) for the protocol design and
[`QKD.md`](QKD.md) for deployment.

## Claims supported by the current implementation

- Classic mode enforces hybrid X25519+ML-KEM-768 key establishment without a
  classical-only fallback.
- Classic mode can authenticate peers with mutual TLS using an operator CA and
  certificates, with optional SHA-256 leaf pinning, or with pinned-only
  certificate fingerprints. SROS2 enclave certificates and signed governance and
  permissions bind the identity to an authorization policy.
- Certificate-authenticated deployments verify daemon identity against the
  certificate fingerprint in broker handshakes, replay-protected graph sync, and
  signed UDP discovery HELLOs. Configured CRLs (including delta CRLs),
  server-stapled OCSP, opt-in online CRL-DP/AIA OCSP fetching, hosted OCSP
  responses, authenticated revocation pushes, event-driven TLS/keystore reload,
  and periodic forced reauthentication are enforced.
- Optional ML-DSA-65 composite signatures (FIPS 204 via AWS-LC) protect
  discovery HELLOs and revocation pushes in addition to classical certificate
  signatures; ML-DSA public keys are pinned per daemon id in
  `QAXON_PQ_TRUST_FILE`, multiple pins support overlap key rollover, and
  `QAXON_PQ_REQUIRE=1` rejects classical-only control messages. Optional
  ML-DSA sidecar assertions (`permissions.pqsig`/`governance.pqsig`, pinned per
  permissions CA fingerprint in `QAXON_PQ_CA_TRUST_FILE`) add PQ authentication
  over SROS2 CMS-signed artifacts; `QAXON_PQ_REQUIRE_KEYSTORE=1` requires them.
- With a standard SROS2 keystore, governance and permissions XML signatures are
  cryptographically verified against the keystore permissions CA and enforced
  at endpoint creation, graph queries, broker relay planning, service routing,
  and local SHM ring attach. Permission files and certificates can hot-reload
  with fail-closed behavior on malformed/tampered updates. Named DDS partitions
  (`QAXON_DDS_PARTITION`), static `<data_tags>` (`QAXON_DDS_DATA_TAGS`), and
  governance protection kinds are enforced; unavailable requested protection
  fails closed.
- Private keys can be backed by native PKCS#11 (`QAXON_TLS_KEY_PROVIDER=pkcs11`
  + `QAXON_PKCS11_MODULE`, checked PIN/session lifecycle, mechanism probing,
  token identity pinning and optional token key attestation), native TPM2
  (`QAXON_TLS_KEY_PROVIDER=tpm` + `QAXON_TPM2_DEVICE`, direct TPM2 command
  protocol, quote/PCR and key-certification attestation verification), ML-DSA
  (`mldsa`), or an external HSM/TPM bridge (`QAXON_EXTERNAL_SIGNER_CMD`) with
  startup certificate-key self-tests (EC, RSA-PSS, Ed25519, ML-DSA-65).
  Private-PKI enrollment/renewal supports direct CSR POST, RFC 7030 EST
  (`/cacerts`, `/csrattrs`, multipart), ACME v2 http-01, and SCEP with DNS/IP
  SAN/EKU/CRL+online-revocation validation, retries, Basic/mTLS auth and
  keystore enclave auto-enrollment; OCSP responder hosting is available through
  `QAXON_OCSP_RESPONDER_LISTEN` (in-process builder, optional HTTPS mTLS,
  per-client rate limiting, material-rotation cache invalidation).
- Audit events are hash/HMAC-chained with per-event `fsync` in
  `QAXON_AUDIT_LOG` and can be anchored asynchronously (batch POSTs, optional
  application ACK, custom CA/mTLS hot reload) to a remote endpoint with
  `QAXON_AUDIT_REMOTE_URL`.
- Local SHM payload slots, creator enclave/direction metadata, and per-slot
  timestamps/source QoS/GIDs are authenticated-encrypted by default
  (`QAXON_SHM_ENCRYPTION=1`); structural ring header fields and ring/topic names
  remain plaintext.
- QKD mode imports a 256-bit KME key into TLS 1.3 as an external PSK, proves
  possession through the TLS binder, and combines it with an ephemeral hybrid
  X25519+ML-KEM-768 key share for forward secrecy. Pre-session QKD control
  datagrams require a TLS/ML-DSA signature or per-sender HMAC keys in
  production, with default-on persistent replay; shared HMAC keys and
  unauthenticated control are simulator-only for the marked beta profile.
  Production SAE profiles are validated/provisioned (`qaxon_qkd_provision`).
- Both modes restrict ROS 1-RTT traffic to ChaCha20-Poly1305 or AES-256-GCM.
- Gateway mode relays cross-host data through a broker that enforces security
  mode, cipher, domain, gateway version, and enclave permissions.
- Invalid modes, obsolete encryption variables, missing QKD configuration,
  malformed or missing SROS2 artifacts, malformed TLS material, and mismatched
  peer modes fail closed.

## Claims not supported

- **Zero-config classic mode is not an authenticated channel.** Its ephemeral
  self-signed certificate is accepted without a trust root or pinned peer
  identity; without `QAXON_TLS_*` or a keystore, active man-in-the-middle
  protection is not provided. A startup warning identifies this mode.
- **Zero-config classic discovery remains unauthenticated.** When TLS
  credentials are configured, discovery HELLOs are signed, verified, capped at
  16 KiB, and carry OCSP staples when OCSP is required; without TLS material,
  classic HELLO metadata can be spoofed and must be treated as a discovery hint.
  QKD bootstrap HELLOs before a session PSK exists remain hints authenticated by
  the QUIC PSK handshake; QKD key-announcement/ACK/error control datagrams are
  authenticated by TLS/ML-DSA signature or HMAC (or explicitly opt out for
  simulator tests).
- **Default TLS certificate signatures remain classical; ML-DSA is opt-in.**
  Hybrid X25519+ML-KEM-768 and optional composite ML-DSA-65 signatures cover
  key establishment and QAXON control-plane authentication (HELLOs, revocation
  pushes). Standard ML-DSA-65 X.509 chains, TLS 1.3 CertificateVerify, and CMS
  SignedData are implemented and selected explicitly with
  `QAXON_TLS_KEY_PROVIDER=mldsa`; the default PKI flow still generates/uses
  P-256 certificates, and ML-DSA certificate verification does not use the
  OpenSSL CRL/OCSP path (it fails closed if classical revocation material is
  requested). Self-issued ML-DSA trust anchors must present a valid
  self-signature; pinned cross-signed roots are accepted as explicit trust
  anchors without chasing their external issuer.
- **Revocation and rotation bounds.** Configured/delta CRLs, stapled/online
  OCSP, hosted OCSP responder, signed push revocation, event-driven TLS/keystore
  reload, and periodic forced reauthentication are implemented. Pinned-only mode
  without an issuer chain cannot validate CRL/OCSP and fails closed if
  configured. Online revocation URLs are SSRF-filtered by default and require an
  explicit opt-in for private/loopback responders. Hosted OCSP depends on the
  system `openssl` CLI and an operator-maintained CA index.
- **Physical hardware and production infrastructure are external.** QAXON
  includes native PKCS#11 and TPM2 providers (command protocol and attestation
  verification), external signer bridge, startup self-tests, PKI
  EST/ACME/SCEP clients, and CT SCT enforcement, but does not ship physical
  HSM/TPM/QKD hardware or drivers or a production CA/KME/SAE service and
  secrets. Hardware testing uses compiled mock PKCS#11 and software TPM
  transports. Physical hardware, production services, and separate service
  UIDs/namespaces for same-UID isolation remain deployment components;
  `QAXON_HARDEN_PROCESS=1`/`QAXON_DROP_CAPABILITIES=1`/`QAXON_SECCOMP=1` provide
  process hardening, capability dropping, and seccomp deny-list controls, and
  `QAXON_REQUIRE_UID_ISOLATION=1` enforces fail-closed same-UID peer checks at
  daemon local-node registration/restore, broker attach, and session daemon
  connection (directly mapped SHM rings and network/direct-session peers still
  require deployment UID/namespace isolation).
- **Same-UID SHM isolation is not a cryptographic enclave boundary.** Keystore
  key files are readable by processes running as the same Unix user, and those
  processes can map rings or override the enclave selector. Metadata encryption
  and per-enclave keys prevent plaintext disclosure and cross-key mixing;
  explicit keys default to strict `0600` checks while SROS2 keystore keys can
  enforce `QAXON_STRICT_KEY_PERMISSIONS=1`; mutually hostile same-UID processes
  still require separate Unix accounts or OS sandboxes. Structural ring headers
  and ring/topic names remain plaintext.
- **A QKD simulator is not physical QKD.** QuKayDee validates the ETSI API and
  key-lifecycle integration, not a quantum optical channel.
- **Bundled beta SAE credentials are not production identity provisioning.**
  Once the test credentials are distributed with the source, possession no
  longer identifies one exclusive host. Production authentication claims
  require separately provisioned SAE credentials (`qaxon_qkd_provision` /
  production profile, with strict key permissions and CN/expiry validation).
- **The KME path is not made post-quantum by QAXON.** The security of KME HTTPS,
  SAE credentials, KME storage, and the physical QKD network remains outside
  the QAXON transport. `psk_dhe_ke` adds ephemeral X25519+ML-KEM-768 forward
  secrecy, but disclosure of the KME/SAE trust and provisioning chain remains a
  threat boundary.
- **DDS coverage extends beyond standard ROS QoS, with transport limits.**
  Standard topics, services, action topics, named partitions, static data tags,
  and governance protection kinds are enforced with per-endpoint metadata
  propagated through SHM and `QXSYNC03`. QAXON adds per-topic selective SHM
  cryptography (`QAXON_DDS_TOPIC_CRYPTO` with per-topic derived keys: AES-256-GCM,
  ChaCha20-Poly1305, HMAC-only sign, or explicit plaintext), per-sample data
  tags (`publish_with_tags` / `qaxon_session_publish_with_tags`, authenticated
  and encrypted in SHM and rechecked on take), and dynamic partition/data-tag
  QoS (`QAXON_DDS_DYNAMIC_PARTITIONS=1` with runtime session/C APIs). Standard
  ROS 2 QoS has no partition field; per-sample tags are local-SHM-only and work
  in gateway sessions when no remote subscriber matches, while remote/broker
  tagged publication fails closed (the broker also refuses to forward tagged
  samples to remote hosts). Partitions require the dynamic mode (static
  topic-hash namespaces else require endpoint restart).
- **Remote audit anchoring has bounded delivery.** Local audit files are
  hash/HMAC-chained and remotely anchored events carry the same chain; remote
  delivery is asynchronous, bearer-token/HMAC authenticated, bounded, retried
  with exponential backoff, acknowledged by HTTP 2xx, and optionally spooled
  durably to a bounded `0600` file. It fails open for ROS traffic while logging
  local failures.

## Recommended scientific wording

Describe classic mode as providing **hybrid post-quantum key establishment and
encrypted transport against passive capture, under the security assumptions of
ML-KEM-768**. When mutual TLS or pinned identities are configured, describe it
as **mutually authenticated hybrid post-quantum key establishment with
certificate/identity verification**; state the trust anchor, pin, CRL/OCSP/CT
configuration, whether composite ML-DSA-65 control signatures are required, and
whether X.509/TLS/CMS signatures used the default classical path or the opt-in
ML-DSA-65 X.509/TLS/CMS path.

Describe QKD mode as an **ETSI GS QKD 014 integration that imports KME-derived
key material into TLS 1.3 external-PSK `psk_dhe_ke` key establishment combined
with an ephemeral hybrid X25519+ML-KEM-768 key share**. State whether the
evaluation used QuKayDee or physical QKD hardware and whether pre-session
control datagrams used TLS/ML-DSA/HMAC authentication or the simulator opt-out.
A physical-quantum guarantee depends on the QKD devices, KME design, SAE
authentication, and deployment threat model, not only on QAXON. Treat the
bundled `QAXON_QKD_ROLE=1|2` profiles as simulator test fixtures, not evidence
of production credential secrecy.
