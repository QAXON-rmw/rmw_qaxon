# QAXON Cryptography

## Security model

QAXON protects remote ROS 2 traffic inside QUIC or TLS 1.3 over TCP and protects
local shared-memory payload slots with an authenticated cipher. In the default
gateway mode, `qaxon_broker` owns the data connection to each remote host; in
legacy `QAXON_GATEWAY=0` mode each ROS process owns its own connection.

Key establishment, traffic encryption, and peer authentication are separate
properties. The supported deployments are:

| Deployment | Key establishment | Traffic protection | Peer identity |
| --- | --- | --- | --- |
| `classic` with no trust material | Hybrid X25519 + ML-KEM-768 | QUIC AEAD | Not authenticated: ephemeral self-signed certificate accepted without a trust anchor; a startup warning is printed |
| `classic` + `QAXON_TLS_CA_FILE` | Hybrid X25519 + ML-KEM-768 | QUIC or TCP/TLS AEAD | Mutual TLS: CA-verified certificate chain and server name; optional SHA-256 leaf pin |
| `classic` pinned-only (`QAXON_TLS_PINNED_SHA256` + cert/key, no CA) | Hybrid X25519 + ML-KEM-768 | QUIC or TCP/TLS AEAD | Mutual TLS with exact SHA-256 leaf-certificate pin on both sides and certificate validity check |
| `classic` + `ROS_SECURITY_KEYSTORE` | Hybrid X25519 + ML-KEM-768 | QUIC or TCP/TLS AEAD | Mutual TLS with the enclave certificate and identity CA, plus SROS2 permissions |
| `qkd` | External PSK obtained through the KME flow | QUIC AEAD | TLS binder authenticates possession of the same QKD-derived PSK |

Zero-config classic mode supports a post-quantum confidentiality claim against
passive capture under ML-KEM assumptions, but **not** an authenticated-channel
claim against an active man-in-the-middle. Configure mutual TLS or pinned
identities for peer authentication. When TLS credentials are configured,
classic-mode UDP discovery HELLOs carry the sender certificate and a signature
and the listener verifies the chain, pins, CRL, certificate validity, and
certificate-derived daemon id. QKD mode authenticates post-bootstrap HELLOs with
per-peer HMACs from active QKD session keys. Zero-config classic discovery
remains an unauthenticated bootstrap hint. Graph sync and broker connections
independently authenticate the claimed daemon identity against the peer
certificate fingerprint when TLS is enabled.

Select the traffic cipher with `QAXON_QUIC_CIPHER=chacha20|aes256`. ChaCha20-Poly1305 is
the default. The same setting selects the AEAD used by local SHM payload slots
and by the QKD `messages10` application envelope. AES-128-GCM is not offered as
a TLS traffic suite.

## Mutual TLS and pinned identity

Explicit configuration:

| Variable | Purpose |
| --- | --- |
| `QAXON_TLS_CA_FILE` | PEM CA bundle used to verify peers. |
| `QAXON_TLS_CERT_FILE` | PEM certificate chain for this host/process. |
| `QAXON_TLS_KEY_FILE` | PEM private key for this host/process. |
| `QAXON_TLS_SERVER_NAME` | Expected DNS SAN/name used by clients (default `qaxon`). |
| `QAXON_TLS_PINNED_SHA256` | One or more `sha256:<64 hex>` leaf-certificate fingerprint pins. |
| `QAXON_TLS_CRL_FILE` | PEM bundle or single DER CRL checked against every non-root certificate in the peer chain. |
| `QAXON_TLS_OCSP_RESPONSE_FILE` | DER-encoded OCSP response stapled by a server for its own leaf certificate. |
| `QAXON_TLS_REQUIRE_OCSP` | When `1`/`true`/`yes`/`on`, clients reject servers that do not staple a currently valid `GOOD` OCSP response; signed discovery HELLOs must also carry and validate a staple. |
| `QAXON_TLS_ONLINE_REVOCATION` | When `1`, fetch CRLs from certificate CRL distribution points and OCSP responses from AIA OCSP URLs (lazily, cached, fail-closed if no valid revocation material is obtained). |
| `QAXON_TLS_REVOCATION_CACHE_SECS` | Online CRL/OCSP cache lifetime (default `300`, `0` disables caching). |
| `QAXON_TLS_KEY_PASSPHRASE_FILE` / `QAXON_TLS_KEY_PASSPHRASE` | Passphrase source for encrypted PKCS#8 private keys. The file form is checked like private-key files and is preferred. |
| `QAXON_TLS_HELLO_LEGACY_COMPAT` | `1` emits legacy kind-1 signed HELLOs without an OCSP trailer for mixed-version fleets; incompatible with peers requiring OCSP in HELLOs. |
| `QAXON_STRICT_KEY_PERMISSIONS` | When `1`, private key files with any group/other permission bits are rejected instead of warning. |

Behavior:

- `QAXON_TLS_CA_FILE` requires certificate and key. Missing or malformed
  material fails at startup, not at first use.
- QUIC and TCP/TLS servers require a client certificate verified against the CA
  (or matched against the configured pins in pinned-only mode).
- QUIC and TCP/TLS clients verify the server chain and `QAXON_TLS_SERVER_NAME`
  (or the pinned leaf in pinned-only mode). No path falls back to
  `SkipServerVerification` when TLS material or a keystore is configured.
- With a CA, pins narrow the trusted leaf certificates to the listed
  fingerprints. Without a CA, `QAXON_TLS_PINNED_SHA256` plus cert/key enables
  pinned-only mutual TLS; certificate validity dates are still checked.
- SROS2 enclave certificates carry the enclave path in CN and normally have no
  DNS SAN. When using a keystore, a CA-verified chain whose CN starts with `/`
  is accepted after chain and validity verification without requiring a DNS
  SAN.
- Broker, daemon, bulk, direct-session, and per-process legacy paths all use the
  same credential loader. In keystore deployments `rmw_init` selects the
  enclave certificate from `ROS_SECURITY_KEYSTORE`/`QAXON_TLS_ENCLAVE` unless
  explicit `QAXON_TLS_*` credentials are configured.
- Daemon identities are derived from the SHA-256 fingerprint of the leaf
  certificate when TLS is enabled. Broker HELLO, graph sync, and signed UDP
  discovery HELLOs verify that the peer certificate-derived identity matches
  the claimed daemon id. A mismatch closes/ignores the peer and emits a
  `peer_rejected` audit event.
- CRL checking walks the verified leaf-to-anchor chain. Every non-root
  certificate must be covered by a CRL with a valid signature from its issuer,
  a non-future `thisUpdate`, a non-expired `nextUpdate`, and no revoked serial.
  A missing, unrelated, or expired CRL fails closed.
- A server with `QAXON_TLS_OCSP_RESPONSE_FILE` validates the response against
  its own leaf at startup and staples it in the TLS handshake. Clients validate
  any stapled response (signature, `GOOD` status, `thisUpdate`/`nextUpdate`
  freshness), and with `QAXON_TLS_REQUIRE_OCSP=1` reject a missing staple.
  OCSP responses are DER; the server certificate chain must identify its issuer
  for verification. Pinned-only configurations without an issuer chain fail
  closed if CRL/OCSP checking is requested. TLS 1.3 does not staple OCSP for
  client certificates, so `QAXON_TLS_REQUIRE_OCSP` applies to server
  authentication while client certificates are checked with CRLs or online OCSP
  on the verifier side.
- `QAXON_TLS_ONLINE_REVOCATION=1` extends revocation beyond preconfigured local
  files: the verifier extracts HTTP(S) CRL distribution points and OCSP AIA URLs
  from the peer chain, fetches them with bounded timeouts/response sizes
  (caching results for `QAXON_TLS_REVOCATION_CACHE_SECS`), and validates the
  response with the same chain/issuer rules. OCSP requests try SHA-1 and then
  SHA-256 CertIDs. If no valid CRL or OCSP material can be obtained, the
  handshake fails closed. Certificate-controlled URLs are contacted by this
  opt-in mode, so restrict egress or prefer HTTPS/private PKI endpoints.
- Private key files are opened with `O_NOFOLLOW`, must be owned by the current
  Unix user (or be read by root), and world-writable files are rejected.
  Group/world-readable keys emit an `insecure_key_permissions` audit warning;
  `QAXON_STRICT_KEY_PERMISSIONS=1` enforces mode `0600` (or stricter).
  Encrypted PKCS#8 keys are decrypted with `QAXON_TLS_KEY_PASSPHRASE_FILE` or
  `QAXON_TLS_KEY_PASSPHRASE`; encrypted keystore keys derive SHM keys from
  decrypted PKCS#8 material rather than the public ciphertext.
- `qaxon_daemon` and `qaxon_broker` reload listener TLS credentials (CA, cert,
  key, CRLs, OCSP staple, online-revocation settings) when the configured files
  change, and broker TCP/TLS links plus direct session/bulk paths reload their
  TLS configuration as well. On a changed or rejected reload, tracked active
  connections are closed so peers must re-authenticate under the reloaded
  credentials; malformed or removed reloads disable new handshakes fail-closed
  and emit `tls_reload_rejected`.

## SROS2 keystore, governance, and permissions

A standard `ros2 security` keystore is accepted:

```text
keystore/
  public/permissions_ca.cert.pem   # or public/ca.cert.pem
  public/identity_ca.cert.pem
  enclaves/governance.xml
  enclaves/governance.p7s
  enclaves/<enclave>/permissions.xml
  enclaves/<enclave>/permissions.p7s
  enclaves/<enclave>/cert.pem
  enclaves/<enclave>/key.pem
```

Validation is fail-closed:

- `governance.xml` and each `permissions.xml` must exist, be valid XML, and be
  accompanied by a nonempty S/MIME `governance.p7s` / `permissions.p7s`. A
  signed-only `governance.p7s` without the unsigned XML is rejected.
- The `.p7s` signature is cryptographically verified with OpenSSL CMS. The
  signer certificate must be exactly one of the certificates in the keystore
  permissions CA file and must be currently valid. The verified content must
  match the unsigned XML file after S/MIME CRLF normalization. Tampering with
  either file or with the signature fails closed.
- Governance must explicitly require authenticated join access control and
  forbid unauthenticated participants for the active ROS domain. Missing or
  contradictory rules fail closed.
- The enclave certificate must be currently valid, its CN must match the
  enclave path, and its private key must match the certificate. The permission
  grant must cover the current time; `deny_rule` overrides `allow_rule`, and
  `<default>DENY</default>` is the safe default. Domain IDs/ranges, publish,
  and subscribe globs are enforced.
- ROS topics map to DDS `rt<topic>`; services map to `rq<service>Request` and
  `rr<service>Reply`. Actions use their standard ROS action topics and work
  through the same topic policy. Unsupported or malformed permission elements
  fail loading instead of being silently ignored.
- `<partitions><partition>...</partition></partitions>` rules are parsed and
  enforced for publish and subscribe. QAXON endpoints use the DDS default
  partition `""`, so a partition list that does not match `""` (for example
  `robot_*`) denies that direction. `<data_tags>` criteria are rejected
  fail-closed rather than ignored.
- Permission policies, certificates, keys, governance, and public CA files are
  watched with a content fingerprint (`QAXON_SECURITY_RELOAD_MS`, default 250
  ms). A valid change hot-reloads active `EnclavePolicy` handles. Malformed
  governance/permissions/signatures fail the whole keystore closed; malformed,
  expired, CN-mismatched, or mismatched cert/key material is isolated per
  enclave so unrelated valid enclaves keep working while the affected enclave
  fails closed and emits `keystore_reload_rejected` until fixed.

Enforcement points:

- Endpoint creation returns an access error (mapped to the RMW failure path) when
  the enclave may not publish or subscribe that topic/service.
- Publish, take, and service send/receive paths re-check permissions and layer
  the legacy `QAXON_ACL_PUBLISH`/`QAXON_ACL_SUBSCRIBE` globs on top.
- Graph queries (`topic/node/service` lists, endpoint info, counts) hide
  endpoints and topics the enclave may not use.
- `qaxon_broker` computes relay interests with both local and remote enclave
  permissions. A relay is not created if either side is unauthorized; a known
  remote publisher without publish permission suppresses inbound attachment.
- Local SHM rings record the creator enclave and direction. With a keystore
  active, legacy untagged rings are rejected, the creator enclave must be
  permitted for its direction, and every attaching endpoint must be permitted for
  its direction. Guessing a ring name is therefore not enough to share it.
- Permission denials emit `permission_denied` events; `QAXON_AUDIT_LOG` appends
  them to a file in addition to tracing output.

## Local SHM encryption

Local payload slots are sealed by default with ChaCha20-Poly1305 or
AES-256-GCM. Each message span uses a random 96-bit nonce, and its 128-bit tag
and nonce are stored in `SlotMeta`; payload slot sizes are unchanged. The
associated data binds `start_sequence`, total length, and the 32-byte key
identifier recorded in the ring header, so moving ciphertext between slots or
rings fails authentication.

Ring layout v7 also encrypts and authenticates metadata:

- The creator enclave path and direction are sealed in
  `RingBufferHeader::creator_cipher` with a random nonce/tag bound to the ring
  capacity, slot size, layout version, and key id.
- Each slot's logical metadata record (wall-clock timestamp, source QoS tag and
  deadline/lifespan/lease values, and publisher GID) is sealed as seven 64-bit
  words with a separate random nonce/tag in `SlotMeta`. `seq` and `len` remain
  structural lock-free atomics.
- Structural header fields (`capacity`, `slot_size`, `layout_version`,
  `data_offset`, write/read/consumer indices, generation epoch, encryption key
  id, and reader table), payload nonce/tag fields, and shared-memory/topic names
  remain plaintext. File-backed fallback payloads are encrypted at rest.

Key derivation and discovery:

- In keystore mode the key is derived with HKDF-SHA256 from the enclave
  `key.pem`, salted with `QAXON-SHM-v1-salt` and bound to the enclave path and
  cipher. The key id is recorded in the ring header. Late attaching endpoints
  try the available enclave keys in the keystore to find the key whose id
  matches, then authenticate the creator metadata and policy enforces the
  creator/attacher enclave permissions. A creator path is no longer stored in
  plaintext.
- Without a keystore, the key comes from a per-user 32-byte seed file
  (`QAXON_SHM_KEY_FILE` or `/tmp/qaxon_shm_key-<uid>`, created atomically with
  mode `0600`, owner checks, and `O_NOFOLLOW`).

Properties and limits:

- Encrypted and unencrypted rings are mutually rejected when their mode differs.
  Legacy v6 rings are rejected as an incompatible layout while encryption is
  enabled. Tampered metadata fails authentication (timestamps/QoS/GID are not
  trusted), and tampered payloads fail AEAD authentication.
- Direct zero-copy views reject encrypted slots and fall back to an
  authenticated copying path; loaned subscription messages are decrypted into
  per-take buffers.
- Same-UID processes can still read the keystore's enclave key files and can
  map the same shared-memory segments, so enclave isolation on local SHM is a
  software policy boundary plus OS-UID protection, not a cryptographic boundary
  between mutually hostile processes running as the same Unix user. Use separate
  Unix accounts (or separate OS sandboxes/containers) for that threat, mount
  keystores read-only where possible, and enable
  `QAXON_STRICT_KEY_PERMISSIONS=1` with mode-`0600` private keys in production.
- `QAXON_SHM_ENCRYPTION=0` disables payload, creator, and slot metadata
  encryption for diagnostics and benchmarks; it is incompatible with rings
  created while encryption was on.

## Authenticated discovery HELLO, graph sync, and broker identities

UDP discovery HELLOs keep the legacy base packet and optionally append an
authentication envelope (`QXHAUTH1` trailer). With TLS credentials configured,
the sender signs the base HELLO with its certificate key and includes its chain
and, when configured, an OCSP staple; receivers verify the signature,
certificate validity, chain/pins, CRL/OCSP, and fingerprint-derived daemon id
before accepting the HELLO. Unsigned or tampered HELLOs are rejected and
audited when mTLS is configured. In QKD mode, once an active session exists,
the sender attaches per-target HMAC-SHA256 tags computed with the QKD session
key; bootstrap HELLOs before the PSK exists remain unsigned hints and are
authenticated by the QUIC PSK handshake. Zero-config classic mode remains
explicitly unauthenticated. Authenticated HELLO packets are capped at 16 KiB;
oversized envelopes are rejected/audited instead of being truncated.
`QAXON_TLS_HELLO_LEGACY_COMPAT=1` can emit the legacy kind-1 signed envelope
for mixed-version peers that do not understand the kind-3 OCSP trailer, at the
cost of not carrying an OCSP staple in HELLOs.

Graph sync uses versioned `QXSYNC02` frames carrying frame kind, domain id,
sender daemon id, monotonic sequence number, and the node payload. On each
connection the receiver requires a strictly increasing nonzero sequence,
rejects legacy unversioned sync requests, and verifies the sender daemon id
against the authenticated peer certificate identity. Replays, out-of-order
frames, and origin mismatches are rejected and audited. Broker connections use
the same certificate-identity check on QUIC and TCP/TLS; `GATEWAY_VERSION` is 7.

## QKD mode

```bash
export QAXON_SECURITY_MODE=qkd
export QAXON_QUIC_CIPHER=chacha20
export QAXON_QKD_KEY_MODE=messages10  # or session
```

For the bundled two-host QuKayDee beta test, compile one workspace with
`-DQAXON_QKD_ROLE=1` and the other with `-DQAXON_QKD_ROLE=2`. A normal build
selects neither SAE. See [`QKD.md`](QKD.md) for the exact `colcon` commands.

For the QUIC bootstrap, the daemon obtains a 256-bit key from its KME. The peer
obtains the matching key by its public `key_ID`. QAXON applies HKDF-SHA256 with
the domain label `QAXON-QKD-TLS13-EXTERNAL-PSK-v1`, then gives the derived value
and a namespaced identity to TLS 1.3. In `messages10` mode, the broker (gateway
mode) or each session (legacy mode) obtains additional KME keys for the
application envelope; those keys are separate from the bootstrap key.

The QKD TLS provider has an empty key-exchange group list. The client sends
`psk_ke`, no `supported_groups`, and no `key_share`. The server selects the
external PSK only after resolving its identity and verifying the TLS binder.
The handshake cannot fall back to X25519, ML-KEM, a certificate-only exchange,
or plaintext. QKD `psk_ke` does not exchange certificates, so PSK authenticates
the peer; keystore permissions and SHM key selection still apply when
`ROS_SECURITY_KEYSTORE` is configured.

The bootstrap key identifier is not secret and is announced before QUIC starts.
Per-message envelopes likewise carry only a key identifier and SAE metadata;
the raw KME keys are never sent between QAXON peers. A spoofed announcement or
ACK can cause retries, but it cannot create the TLS binder without the key.

QKD mode intentionally uses TLS 1.3 `psk_ke`, so it has no independent
Diffie-Hellman forward secrecy. Gateway mode does not change this: the broker
uses the same daemon-pair key as the daemon control connection. Its security
depends on the QKD session key remaining secret and being erased after the
daemon session. Compromise of that key can expose captured traffic from the
same session.

The bundled QuKayDee credentials favor rapid simulator deployment. Because
they are distributed as test fixtures, they do not provide production-grade
exclusive SAE identity; replace them before making that authentication claim.

## QKD message envelope

The `messages10` strategy uses a small `AXQKD001` envelope around each remote
topic, service, and action payload. It contains the wire context, a random
nonce, sender SAE, and KME `key_ID`, followed by AEAD ciphertext. The AEAD
algorithm follows `QAXON_QUIC_CIPHER`: AES-256-GCM or ChaCha20-Poly1305. The
associated data binds the message kind, topic hash, ROS domain, sender SAE, and
key ID, so a frame cannot be replayed into another domain or topic context. The
receiver obtains the matching key from its KME and rejects context mismatches,
authentication failures, and malformed envelopes. QUIC remains the transport
that protects the envelope in transit; classic mode does not add this envelope.
Each KME key protects exactly 10 outgoing messages and each message uses an
independent random nonce.

## Fail-closed behavior

Startup rejects:

- any `QAXON_SECURITY_MODE` other than `classic` or `qkd`;
- any `QAXON_QUIC_CIPHER` other than `chacha20` or `aes256`;
- obsolete `QAXON_SECURITY_PROFILE`, `QAXON_ENCRYPTION_MODE`, or
  `QAXON_ENCRYPTION_KEY` variables;
- QKD mode without a complete KME/SAE configuration;
- TLS material without the required CA/cert/key combination, malformed pins,
  malformed server names, malformed CRLs, or an invalid/missing OCSP staple
  configured for the local certificate;
- missing, unsigned, malformed, expired, or signature-mismatched keystore
  governance/permissions artifacts in keystore mode, unsupported `<data_tags>`,
  or malformed reload updates (fail closed until fixed);
- private key files that are symlinks, world-writable, or (with
  `QAXON_STRICT_KEY_PERMISSIONS=1`) have group/other permissions.

Connection setup rejects:

- peers advertising a different security mode or gateway version;
- classic peers that do not negotiate X25519+ML-KEM-768;
- QKD peers without a locally available daemon-pair key;
- unknown external-PSK identities or incorrect binders;
- CA-invalid, wrong-name, expired, missing, or pin-mismatched certificates;
- peer certificates revoked by a configured CRL, lacking a valid covering CRL,
  or whose stapled OCSP response is invalid/revoked when required;
- peer certificates whose fingerprint-derived daemon id does not match the
  claimed daemon id, including unsigned/tampered discovery HELLOs when mTLS is
  configured.

## Residual limitations and claims not supported

- Revocation supports configured CRL files, server-stapled OCSP, and opt-in
  online CRL distribution-point/AIA OCSP fetching. Delta CRLs, OCSP responder
  service hosting, and push revocation notifications are not implemented.
  Pinned-only mode without an issuer chain cannot validate CRL/OCSP and fails
  closed if configured. Reloading TLS material closes tracked active
  connections; there is no periodic revalidation of an established connection
  when a certificate simply expires or a CRL changes on an untracked peer.
- TLS/keystore hot reload polls file content periodically; there is no
  filesystem notification, and the daemon/broker host identity is process-wide,
  so use a stable host certificate for daemon/broker processes.
- DDS permissions support topics, services, and `<partitions>` criteria against
  QAXON's fixed default partition `""`; `<data_tags>` and other metadata-only
  policy extensions are rejected fail-closed because QAXON does not expose DDS
  partitions or data tags to ROS applications.
- Same-UID processes can read keystore key files, map shared-memory rings, and
  invoke QAXON with any enclave override; separate Unix users/OS sandboxes are
  required for a hard isolation boundary. Mode/ownership checks and
  `QAXON_STRICT_KEY_PERMISSIONS=1` reduce accidental exposure but cannot isolate
  mutually hostile peers with the same Unix identity.
- Subject names are matched by exact CN/SAN rules and daemon ids; there is no
  online PKI, certificate enrollment, or certificate-transparency checking.
- Post-quantum signatures are not used: classic transport key establishment is
  X25519 + ML-KEM-768, but authentication uses classical certificates/pins.
- QKD session keys and bootstrap identity rely on the KME/SAE profile; the
  bundled QuKayDee beta profiles are test fixtures rather than production IAM.
  QKD key-announcement/ACK/error control datagrams and pre-session bootstrap
  HELLOs are unauthenticated hints (spoofable for retries/DoS, not key
  forgery); only the later QUIC PSK handshake authenticates the session.
- QKD `psk_ke` has no independent Diffie-Hellman forward secrecy, and no
  automatic certificate enrollment, HSM/TPM key backing, or tamper-evident
  remote audit anchoring is implemented; encrypted PKCS#8 key files are
  supported, but keys are still files on disk rather than HSM/TPM-backed.
- Optional `QAXON_DIRECT_SESSION`/`QAXON_DIRECT_SERVICE`/legacy direct-bulk
  paths validate peer certificates and bind TLS peers to certificate
  fingerprint-derived host daemon IDs in addition to their session node IDs;
  direct-bulk identifies the local session by the host daemon ID so it matches
  broker certificate authentication. They remain off by default.
- Daemon and broker share a process-host identity derived from the certificate
  selected by `QAXON_TLS_ENCLAVE`/`ROS_SECURITY_ENCLAVE_OVERRIDE` (or explicit
  `QAXON_TLS_*`). If a host runs multiple enclave processes, start or inherit
  the daemon with a stable host certificate/enclave so watchdogs and broker
  restarts keep the same fingerprint-derived daemon id; otherwise remove the
  stale discovery segment before restarting with a new host identity.
- The system OpenSSL library (`libssl-dev`/`libcrypto`) is used to verify
  SROS2 CMS signatures, CRLs, and OCSP responses; it must be provided at build
  time.

## Test coverage

- `security_config` unit tests cover signed governance/permissions parsing,
  tamper and wrong-CA rejection, malformed XML, expired grants, deny/default and
  domain rules, DDS partition parsing plus `<data_tags>` rejection, service
  request/reply topic mapping, certificate validity/CN, pins, keystore hot reload
  and fail-closed tamper behavior, enclave endpoint/ring enforcement, graph
  filtering, service permission behavior, and broker relay authorization.
- `local` unit tests verify SHM payload and metadata ciphertext layout, AEAD
  tamper detection, encrypted creator metadata, multi-slot/peek/service-buffer
  decryption, loans and borrowed buffers, and key-id/mode mismatch rejection.
- `security_env` integration tests cover `QAXON_SHM_ENCRYPTION=0`, key-file
  hardening/symlink rejection, keystore per-enclave SHM key discovery, and audit
  logging.
- `security_tls` integration tests perform real QUIC and TCP/TLS handshakes for
  valid mTLS, wrong CA, wrong server name, expired certificates, missing client
  certificates, pinned-only success, pin mismatch, expired pins, CRL
  valid/revoked/expired/unrelated cases, stapled/required OCSP, online CRL/OCSP
  fetching, runtime TLS CA/certificate hot reload with active-link teardown and
  fail-closed malformed reload, signed discovery HELLO verification/OCSP
  enforcement, and broker-link certificate identity matching/mismatch.
- `peer_discovery` tests cover authenticated HELLO size limits and QKD
  session-key HMAC authentication/rejection.
- `peer_sync` tests cover `QXSYNC02` origin binding, sequence replay rejection,
  legacy frame rejection, and state isolation.
- `.github/scripts/security_test.sh` generates a real `ros2 security` keystore,
  verifies permitted cross-enclave pub/sub and service calls, denied endpoint
  creation, graph filtering, tampered keystore rejection, and malformed mTLS
  startup failure.
- `.github/scripts/functional_test.sh` with `QAXON_TWO_HOST_FUNCTIONAL=1` and
  `.github/scripts/two_host_security_test.sh` validate privileged isolated
  two-host broker relay, QoS filtering, mTLS + CRL + stapled OCSP, and
  unsigned-HELLO rejection in Jazzy CI.
- Existing QUIC, QKD, broker, SHM, graph, and ROS functional/stress suites remain
  covered.
