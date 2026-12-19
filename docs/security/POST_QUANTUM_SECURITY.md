# Scope of QAXON's Post-Quantum Security Claims

QAXON exposes two alternative, fail-closed key-establishment modes:

- `classic`: mandatory hybrid X25519+ML-KEM-768;
- `qkd`: QKD-derived TLS 1.3 external PSK, with no X25519 or ML-KEM exchange.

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
  certificate fingerprint in broker handshakes and replay-protected graph sync.
- With a standard SROS2 keystore, governance and permissions XML signatures are
  cryptographically verified against the keystore permissions CA and enforced
  at endpoint creation, graph queries, broker relay planning, service routing,
  and local SHM ring attach.
- Local SHM payload slots are authenticated-encrypted by default
  (`QAXON_SHM_ENCRYPTION=1`); ring headers and metadata remain plaintext.
- QKD mode imports a 256-bit KME key into TLS 1.3 as an external PSK and proves
  possession through the TLS binder.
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
- **UDP discovery announcements are unauthenticated.** Broker and graph-sync
  connections authenticate their peers, but HELLO metadata can be spoofed.
- **Certificate revocation is not checked.** CRL/OCSP and runtime CA rotation are
  not implemented; update configured trust material and restart peers.
- **Same-UID SHM isolation is not a cryptographic enclave boundary.** Keystore
  key files are readable by processes running as the same Unix user. Enclave
  ring checks are enforced by QAXON software policy; use separate Unix users or
  OS sandboxes for hard isolation. SHM headers/metadata are plaintext.
- **A QKD simulator is not physical QKD.** QuKayDee validates the ETSI API and
  key-lifecycle integration, not a quantum optical channel.
- **Bundled beta SAE credentials are not production identity provisioning.**
  Once the test credentials are distributed with the source, possession no
  longer identifies one exclusive host. Production authentication claims
  require separately provisioned SAE credentials.
- **The KME path is not made post-quantum by QAXON.** The security of KME HTTPS,
  SAE credentials, KME storage, and the physical QKD network remains outside
  the QAXON transport.
- **QKD PSK-only mode has no independent Diffie-Hellman forward secrecy.**
  Disclosure of a daemon-pair key can expose recorded traffic from that
  session. TLS certificates are not exchanged in PSK-only QKD handshakes; QKD
  authentication relies on the PSK while keystore policies and SHM keys still
  apply locally.
- **SROS2 coverage has limits.** Standard topics, services, and ROS action
  topics are enforced; DDS partitions and policy extensions outside the parsed
  governance/permissions fields are not, and permissions are not hot-reloaded.

## Recommended scientific wording

Describe classic mode as providing **hybrid post-quantum key establishment and
encrypted transport against passive capture, under the security assumptions of
ML-KEM-768**. When mutual TLS or pinned identities are configured, describe it
as **mutually authenticated hybrid post-quantum key establishment with
certificate/identity verification**; state the trust anchor, pin, and
revocation limitations explicitly.

Describe QKD mode as an **ETSI GS QKD 014 integration that imports KME-derived
key material into TLS 1.3 external-PSK key establishment**. State whether the
evaluation used QuKayDee or physical QKD hardware. A physical-quantum guarantee
depends on the QKD devices, KME design, SAE authentication, and deployment
threat model, not only on QAXON. Treat the bundled `QAXON_QKD_ROLE=1|2` profiles
as simulator test fixtures, not evidence of production credential secrecy.
