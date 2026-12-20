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
  + `QAXON_PKCS11_MODULE`, checked PIN/session lifecycle) or an external
  HSM/TPM bridge (`QAXON_EXTERNAL_SIGNER_CMD`) with startup certificate-key
  self-tests (EC, RSA-PSS, Ed25519); private-PKI enrollment/renewal is supported
  via `QAXON_PKI_ENROLL_URL` with direct CSR POST or RFC 7030 EST, SAN/EKU/CRL
  validation and keystore enclave auto-enrollment; OCSP responder hosting is
  available through `QAXON_OCSP_RESPONDER_LISTEN`.
- Audit events are hash/HMAC-chained in `QAXON_AUDIT_LOG` and can be anchored
  asynchronously to a remote endpoint with `QAXON_AUDIT_REMOTE_URL`.
- Local SHM payload slots, creator enclave/direction metadata, and per-slot
  timestamps/source QoS/GIDs are authenticated-encrypted by default
  (`QAXON_SHM_ENCRYPTION=1`); structural ring header fields and ring/topic names
  remain plaintext.
- QKD mode imports a 256-bit KME key into TLS 1.3 as an external PSK, proves
  possession through the TLS binder, and combines it with an ephemeral hybrid
  X25519+ML-KEM-768 key share for forward secrecy. Pre-session QKD control
  datagrams require a TLS signature or shared HMAC key by default, and
  production SAE profiles are validated/provisioned (`qaxon_qkd_provision`).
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
- **TLS certificate signatures remain classical.** Hybrid X25519+ML-KEM-768 and
  optional composite ML-DSA-65 signatures cover key establishment and QAXON
  control-plane authentication (HELLOs, revocation pushes). SROS2 CMS
  signatures can be augmented with pinned ML-DSA sidecar assertions, but X.509
  certificate chains and TLS CertificateVerify remain classical on the current
  OpenSSL/rustls/webpki stack. A fully post-quantum X.509 identity chain requires
  ML-DSA-capable CA tooling and stable certificate-signature support.
- **Revocation and rotation bounds.** Configured/delta CRLs, stapled/online
  OCSP, hosted OCSP responder, signed push revocation, event-driven TLS/keystore
  reload, and periodic forced reauthentication are implemented. Pinned-only mode
  without an issuer chain cannot validate CRL/OCSP and fails closed if
  configured. Online revocation URLs are SSRF-filtered by default and require an
  explicit opt-in for private/loopback responders. Hosted OCSP depends on the
  system `openssl` CLI and an operator-maintained CA index.
- **HSM/TPM hardware and CA services are external.** QAXON includes a native
  PKCS#11 signing provider and the external signer protocol, startup self-test,
  fail-closed configuration, PKI enrollment/renewal client (CSR POST and EST),
  and provisioning tool, but does not bundle TPM device drivers (use a TPM
  bridge command), a production CA/KME, ACME/SCEP clients, or
  certificate-transparency checking. Keystore SHM keys still come from local
  files. Physical hardware and production CA termination remain deployment
  components.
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
- **DDS coverage has environment limits.** Standard topics, services, action
  topics, named partitions, static data tags, and governance protection kinds
  are enforced with per-endpoint partition/tag metadata propagated through SHM
  and `QXSYNC03` graph sync. ROS 2 does not expose per-sample DDS data tags or
  dynamic partition QoS, so QAXON data tags are static endpoint configuration
  and partition changes require restart.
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
certificate/identity verification**; state the trust anchor, pin, CRL/OCSP
configuration, whether composite ML-DSA-65 control signatures are required, and
that X.509/TLS certificate signatures themselves remain classical.

Describe QKD mode as an **ETSI GS QKD 014 integration that imports KME-derived
key material into TLS 1.3 external-PSK `psk_dhe_ke` key establishment combined
with an ephemeral hybrid X25519+ML-KEM-768 key share**. State whether the
evaluation used QuKayDee or physical QKD hardware and whether pre-session
control datagrams used TLS/ML-DSA/HMAC authentication or the simulator opt-out.
A physical-quantum guarantee depends on the QKD devices, KME design, SAE
authentication, and deployment threat model, not only on QAXON. Treat the
bundled `QAXON_QKD_ROLE=1|2` profiles as simulator test fixtures, not evidence
of production credential secrecy.
