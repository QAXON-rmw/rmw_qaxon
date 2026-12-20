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
| `QAXON_TLS_CA_FILE` | PEM CA bundle used to verify peers and (when set) private HTTPS CRL/OCSP responders fetched by online revocation. |
| `QAXON_TLS_CERT_FILE` | PEM certificate chain for this host/process. |
| `QAXON_TLS_KEY_FILE` | PEM private key for this host/process. |
| `QAXON_TLS_SERVER_NAME` | Expected DNS SAN/name used by clients (default `qaxon`). |
| `QAXON_TLS_PINNED_SHA256` | One or more `sha256:<64 hex>` leaf-certificate fingerprint pins. |
| `QAXON_TLS_CRL_FILE` | PEM bundle or single DER CRL checked against every non-root certificate in the peer chain. |
| `QAXON_TLS_OCSP_RESPONSE_FILE` | DER-encoded OCSP response stapled by a server for its own leaf certificate. |
| `QAXON_TLS_REQUIRE_OCSP` | When `1`/`true`/`yes`/`on`, clients reject servers that do not staple a currently valid `GOOD` OCSP response; signed discovery HELLOs must also carry and validate a staple. |
| `QAXON_TLS_ONLINE_REVOCATION` | When `1`, fetch CRLs from certificate CRL distribution points and OCSP responses from AIA OCSP URLs (lazily, cached, fail-closed if no valid revocation material is obtained). |
| `QAXON_TLS_REVOCATION_CACHE_SECS` | Online CRL/OCSP success-cache lifetime (default `300`, `0` disables caching). |
| `QAXON_TLS_REVOCATION_NEGATIVE_CACHE_SECS` | Online revocation failure cache lifetime (default `10`, `0` disables negative caching). |
| `QAXON_TLS_REVOCATION_FETCH_TIMEOUT_MS` | Per-fetch timeout for online revocation requests (default `1500`, clamped `100..10000`). |
| `QAXON_TLS_REVOCATION_ALLOW_PRIVATE` | Permit loopback/private/link-local revocation URLs (for local or private-PKI responders); rejected by default as an SSRF mitigation. |
| `QAXON_TLS_REVOCATION_CLIENT_CERT_FILE` / `QAXON_TLS_REVOCATION_CLIENT_KEY_FILE` | Optional mTLS client identity (key `0600`, both required together) for private HTTPS CRL/AIA OCSP responders. |
| `QAXON_REVOCATION_PUSH_FILE` | `QXRPF002` durable file written atomically by daemon revocation pushes so broker/session processes observe the same pushed CRLs/OCSP responses. Entries store the original TLS/HMAC/composite-authenticated push packets and are re-verified on load; tampered or legacy unauthenticated `QXRPF001` files fail closed. |
| `QAXON_REVOCATION_PUSH_KEY_FILE` | Optional shared HMAC-SHA256 key for authenticated revocation pushes when local TLS credentials are unavailable; use mode `0600`. `QAXON_REVOCATION_PUSH_ALLOWED_SENDERS` is required to pin HMAC sender identities; push packets carry a random 128-bit request id, retries wait for authenticated ACKs bound to that request id, and legacy request-id-less packets/ACKs are rejected. |
| `QAXON_REVOCATION_PUSH_TTL_SECS` | Lifetime of in-memory pushed revocation entries (default `3600`). |
| `QAXON_TLS_REVOCATION_HANDSHAKE_WAIT_MS` | Handshake wait budget for online revocation (default `400` ms); single-flight fetches continue in the background, resolved IPs are pinned against DNS rebinding, and URL counts are capped. |
| `QAXON_OCSP_RESPONDER_LISTEN` | Optional `host:port` where `qaxon_daemon`/standalone `qaxon_broker` hosts an in-process OCSP HTTP responder (daemon-spawned brokers disable themselves to avoid a bind race). Requires `QAXON_OCSP_RESPONDER_CA_CERT`, `QAXON_OCSP_RESPONDER_CERT`, `QAXON_OCSP_RESPONDER_KEY`, and `QAXON_OCSP_RESPONDER_INDEX`; optional TLS 1.3, mTLS client CA (`QAXON_OCSP_RESPONDER_TLS_CLIENT_CA`), bearer token auth, and per-client-IP rate limiting (`QAXON_OCSP_RESPONDER_RATE_LIMIT_PER_MIN`, default `120`). Key permissions/matching, responder chain/EKU, request bounds, and nonce echoing are validated; response cache entries are invalidated on CA/index/responder cert/key/chain rotation. Plain HTTP must remain on a private management network. |
| `QAXON_PKI_ENROLL_URL` | Optional HTTPS certificate enrollment/renewal endpoint. QAXON generates a fresh configurable-key-type key (`QAXON_PKI_KEY_TYPE=p256|rsa|ed25519|mldsa44|mldsa65|mldsa87`) and CSR, validates the returned chain/CN/DNS+IP SAN/EKU/key match and CRL/online-revocation status, and installs cert/key transactionally. `QAXON_PKI_PROTOCOL=csr|est|acme|scep` selects direct PKCS#10 POST, RFC 7030 EST (`/cacerts`, `/csrattrs`, multipart), ACME v2 http-01, or SCEP encrypted PKCS#7/CertRep. With a keystore it auto-enrolls the selected enclave's cert/key; SAN mismatch and revoked/rotated-CA certificates fail closed. Certificate Transparency SCT enforcement is configured with `QAXON_CT_LOG_TRUST_FILE`/`QAXON_CT_REQUIRE`. |
| `QAXON_PKI_CA_FILE` / `QAXON_PKI_CERT_FILE` / `QAXON_PKI_KEY_FILE` | Enrollment trust and target files (fall back to `QAXON_TLS_CA_FILE`/`CERT_FILE`/`KEY_FILE`, keystore CA/enclave paths). |
| `QAXON_PKI_TOKEN_FILE` | Optional bearer token file for the enrollment endpoint (mode `0600`, no symlinks). |
| `QAXON_PKI_KEY_TYPE` / `QAXON_PKI_KEY_PASSPHRASE_FILE` | Enrollment key type (`p256` default, `rsa`, `ed25519`, `mldsa44`, `mldsa65`, `mldsa87`) and optional `0600` passphrase file for encrypted PKCS#8 enrollment keys (including ML-DSA). |
| `QAXON_PKI_RENEW_BEFORE_SECS` / `QAXON_PKI_CRL_FILE` | Renewal window (default `30` days) and optional CRL bundle checked against existing/issued certificates. |
| `QAXON_TLS_KEY_PASSPHRASE_FILE` / `QAXON_TLS_KEY_PASSPHRASE` | Passphrase source for encrypted PKCS#8 private keys. The file form is checked like private-key files and is preferred. Inline passphrases preserve leading/trailing whitespace. |
| `QAXON_TLS_KEY_PROVIDER` | `file` (default) or `external`/`command`/`hsm`/`tpm`/`pkcs11`/`mldsa`. `pkcs11`/`hsm` load `QAXON_PKCS11_MODULE` natively (session/login/key-label-or-ID, PIN file `0600`, EC/RSA-PSS/Ed25519, startup key-match self-test); `mldsa` loads an ML-DSA-44/65/87 PKCS#8 key from `QAXON_TLS_PQ_KEY_FILE` (plain or encrypted); other non-file providers delegate to `QAXON_EXTERNAL_SIGNER_CMD`. `QAXON_TLS_KEY_FILE` must not be supplied. |
| `QAXON_EXTERNAL_SIGNER_CMD` | Executable invoked as `<cmd> sign <scheme>`, reading the unhashed message on stdin and writing the raw signature to stdout. Used with TPM/HSM bridge wrappers; startup self-tests RSA-PSS/Ed25519/ECDSA signatures against the certificate public key. |
| `QAXON_EXTERNAL_SIGNER_TIMEOUT_MS` | External signer process timeout (default `3000`, clamped `100..60000`). |
| `QAXON_PKCS11_MODULE` / `TOKEN_LABEL` / `SLOT_ID` / `KEY_LABEL` / `KEY_ID` / `PIN_FILE` | Native PKCS#11 token/session/key selection and optional PIN (file form strict `0600`); read-only sessions, `CKA_TOKEN`/`CKA_PRIVATE`/`CKA_SENSITIVE`/`CKA_SIGN` key-policy checks, combined ECDSA hash-and-sign fallback, and raw/combined RSA-PSS SHA-256/384/512 (`QAXON_PKCS11_RSA_PSS_HASH=sha256|sha384|sha512`, default `sha256`). Loaded modules/key parsing are cached and invalidated on configuration/file changes. |
| `QAXON_PKCS11_ATTESTATION_NONCE_FILE` / `QAXON_PKCS11_ATTESTATION_NONCE` | Required challenge nonce for PKCS#11 key-attestation freshness; must match the QAXON attestation binding extension. `QAXON_PKCS11_ATTESTATION_MAX_AGE_SECS` bounds `issuedAt` (default `86400`), and `QAXON_PKCS11_ATTESTATION_REPLAY_FILE` optionally persists consumed attestation fingerprints across restarts. |
| `QAXON_TPM2_DEVICE` / `QAXON_TPM2_*_PERSISTENT_HANDLE` | TPM2 character device (default `/dev/tpmrm0`) or local software-TPM socket (`tcp://host:port` / `unix:///path`). Optional persistent handles `QAXON_TPM2_PERSISTENT_HANDLE`, `QAXON_TPM2_AK_PERSISTENT_HANDLE`, and `QAXON_TPM2_EK_PERSISTENT_HANDLE` use `TPM2_EvictControl` (`0x81000000-0x81ffffff`). |
| `QAXON_TPM2_AK_CERT_FILE` / `QAXON_TPM2_TRUST_FILE` / `QAXON_TPM2_EK_CERT_FILE` / `QAXON_TPM2_EK_TRUST_FILE` | Pinned AK and EK certificate chains/trust roots. `QAXON_TPM2_REQUIRE_ATTESTATION=1` and `QAXON_TPM2_REQUIRE_EK_CERT=1` require both files of the corresponding pair; EK provisioning validates the certificate public key, runs `TPM2_ActivateCredential`, and uses fresh random nonces. |
| `QAXON_TLS_REAUTH_INTERVAL_SECS` | Periodic forced TLS reauthentication interval for long-lived connections when TLS is configured (default `300`; `0`/`off`/`false` disables). |
| `QAXON_TLS_HELLO_LEGACY_COMPAT` | `1` emits legacy kind-1 signed HELLOs without an OCSP trailer for mixed-version fleets; incompatible with peers requiring OCSP in HELLOs. |
| `QAXON_PQ_SIGNING_KEY_FILE` | Optional ML-DSA-65 PKCS#8 private key used to add a composite ML-DSA trailer to signed discovery HELLOs and revocation pushes (mode `0600`). |
| `QAXON_PQ_TRUST_FILE` | Pinned per-daemon ML-DSA-65 public keys (`<daemon_id> <hex>` lines). `QAXON_PQ_REQUIRE=1` rejects authenticated control messages without a valid pinned ML-DSA signature. |
| `QAXON_DDS_PARTITION` | Comma/semicolon-separated DDS partition list (default `""`). Matched against SROS2 `<partitions>` and mixed into topic/service hashes so different partitions cannot share rings, graph matches, or broker frames. |
| `QAXON_DDS_DATA_TAGS` | Static endpoint data tags `name=pattern;other=value`, evaluated against SROS2 `<data_tags>` criteria. |
| `QAXON_STRICT_KEY_PERMISSIONS` | Explicit `QAXON_TLS_KEY_FILE` and passphrase files default to strict `0600` enforcement; set `0` to restore warn-only for explicit keys or `1` to enforce strict permissions for SROS2 keystore keys as well. |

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
  from the peer chain (with bounded URL counts), fetches them with bounded
  timeouts/response sizes, coalesces duplicate concurrent fetches in background
  workers, caches successes and failures for separate TTLs, and validates
  responses with the same chain/issuer rules. The handshake waits only for a
  bounded budget (`QAXON_TLS_REVOCATION_HANDSHAKE_WAIT_MS`) and fails closed if
  the fetch is still in flight. Resolved addresses are pinned into the reqwest
  DNS resolver to prevent DNS-rebinding SSRF. OCSP requests try SHA-1 and then
  SHA-256 CertIDs. If no valid CRL or OCSP material can be obtained, the
  handshake fails closed. URL validation rejects credentials, non-HTTP(S)
  schemes, control characters, and loopback/private/link-local/metadata
  addresses unless `QAXON_TLS_REVOCATION_ALLOW_PRIVATE=1` is explicitly set for
  private PKI; redirects are disabled. Configured `QAXON_TLS_CA_FILE` is
  added as the trust root for private HTTPS responders, and optional
  `QAXON_TLS_REVOCATION_CLIENT_CERT_FILE/KEY_FILE` supply mTLS client
  credentials (loaded per fetch, fail-closed when misconfigured or rotated to
  malformed material).
- Delta CRLs are supported: X.509 CRL Number and Delta CRL Indicator extensions
  are parsed; a complete issuer-signed base CRL is required, the newest base and
  matching delta are selected, and delta revocations/RemoveFromCRL entries are
  applied on top of the base. A delta without a base fails closed.
- `QAXON_OCSP_RESPONDER_LISTEN` lets `qaxon_daemon` or a standalone
  `qaxon_broker` host an in-process OCSP HTTP responder backed by an OpenSSL
  CA index and responder certificate/key. Responses are built and signed
  directly through the OpenSSL C API (no `openssl` CLI subprocess), copy the
  request nonce, and are parsed/validated before returning. Requests are
  bounded to 64 KiB, concurrency is capped, concurrent request IDs are bounded,
  and per-client-IP rate limits return HTTP 429 with `Retry-After`. Responder
  keys are ownership/mode checked and must match the certificate; a delegated
  responder certificate must chain to the configured CA and carry the
  `id-kp-OCSPSigning` EKU. Daemon-spawned brokers set
  `QAXON_OCSP_RESPONDER_DISABLE=1` so only one process binds. Optional TLS 1.3
  (`QAXON_OCSP_RESPONDER_TLS_CERT/KEY`, hot-reloaded per connection with
  `QAXON_OCSP_RESPONDER_TLS_CLIENT_CA` mTLS trust), bearer token auth
  (`QAXON_OCSP_RESPONDER_AUTH_TOKEN_FILE`; matching
  `QAXON_TLS_OCSP_AUTH_TOKEN_FILE` for online OCSP fetch over HTTPS), and
  response-cache invalidation on responder cert/key/chain/CA/index rotation are
  supported; the managed handle provides graceful shutdown. The
  `qaxon_core::pki` module provides private-PKI enrollment/renewal via
  transactional CSR POST, RFC 7030 EST (`/cacerts`, `/csrattrs`, multipart,
  simpleenroll/simplereenroll, 202 polling, PKCS#7 signer verification), ACME
  v2 (http-01 challenge directory/listener, ES256 JWS, replay-nonce handling,
  account key persistence, optional EAB), and SCEP (RFC 8894 PKCSReq/RenewalReq
  encrypted PKCS#7, CertRep signature/signer-chain/attribute verification)
  with chain/CN/DNS+IP SAN/EKU/key-match/CRL+online-revocation validation,
  install locking/rollback, and keystore enclave auto-enrollment. SCEP key
  transport requires an RSA CA/RA encryption certificate.
- Authenticated revocation pushes travel as signed `0x54` discovery UDP control
  datagrams (TLS certificate signature, optional ML-DSA composite trailer, or
  HMAC-SHA256 with `QAXON_REVOCATION_PUSH_KEY_FILE`). Each push carries a
  random 128-bit request id; large pushes split into individually authenticated
  chunks that retain the composite trailer, and ACKs bind to the push request
  id and per-peer sender identity (preventing ACK replay across pushes with the
  same payload). Legacy request-id-less push/ACK packets are rejected. The
  daemon validates the CRL/OCSP material, installs it in memory, writes the
  authenticated packets to `QAXON_REVOCATION_PUSH_FILE` (`QXRPF002`) atomically
  when configured, audits the event, and closes active peer connections so they
  reauthenticate; local CRL/OCSP file changes are likewise pushed to peers.
  Broker/session processes re-verify the stored push authentication before
  consuming the file (tampered/legacy files fail closed) through the normal TLS
  reload path.
- External/HSM/TPM/PKCS#11 signing is supported through
  `QAXON_TLS_KEY_PROVIDER`: native PKCS#11 (`QAXON_PKCS11_MODULE`) or the
  external command bridge (`QAXON_EXTERNAL_SIGNER_CMD`). QAXON never loads a
  private key file in that mode; it self-tests the signer against the
  certificate public key at startup (including RSA-PSS and Ed25519
  `verify_oneshot`) and uses a custom rustls `SigningKey` for handshakes,
  HELLO/control signatures, and revocation pushes. Missing/slow/mismatched
  signers fail closed. Credential loading is cached keyed by environment/file
  fingerprint so maintenance loops and discovery verification do not re-run
  signer self-tests on every tick. Native PKCS#11 uses read-only sessions,
  enforces token/private/sensitive/sign key attributes, supports combined
  ECDSA hash-and-sign fallback and RSA-PSS SHA-256/384/512, and was validated
  against SoftHSM 2.6.1. Native TPM2 provisioning and software-TPM validation
  are described below.
- Optional ML-DSA-65 composite signatures protect discovery HELLOs and
  revocation pushes: both the classical certificate signature and an ML-DSA-65
  signature over the composite message must verify, with the ML-DSA public key
  pinned per daemon id in `QAXON_PQ_TRUST_FILE`. Multiple pinned keys per
  daemon support overlap key rollover. `QAXON_PQ_CA_TRUST_FILE` additionally
  enables optional/fail-closed ML-DSA sidecar assertions (`permissions.pqsig`,
  `governance.pqsig`) binding signed SROS2 CMS artifacts to a pinned ML-DSA CA
  key per permissions CA fingerprint (`QAXON_PQ_REQUIRE_KEYSTORE=1` requires
  them). In addition, `QAXON_TLS_KEY_PROVIDER=mldsa` supports ML-DSA-44,
  ML-DSA-65, and ML-DSA-87 X.509 certificate chains (custom DER
  parser/builder, chain/signature/SAN/EKU/time verification with
  pathLenConstraints, DNS/IP NameConstraints, issuer CA BasicConstraints and
  keyCertSign enforcement, and explicit trust-anchor policy), TLS 1.3
  `ML_DSA_44`/`ML_DSA_65`/`ML_DSA_87` CertificateVerify in both server and
  client roles, and standard RFC 5652 CMS SignedData/S/MIME signatures
  (`QAXON_TLS_PQ_KEY_FILE`, plain or PBES2-encrypted PKCS#8 using
  `QAXON_TLS_KEY_PASSPHRASE_FILE`/`QAXON_TLS_KEY_PASSPHRASE`). PKI enrollment
  supports `QAXON_PKI_KEY_TYPE=mldsa44|mldsa65|mldsa87` with encrypted PKCS#8
  enrollment keys. CMS supports SHA-256 ML-DSA signers, embedded or detached
  id-data content, optional signingTime attributes, and multiple signers (all
  signers must chain to an allowed signer certificate and verify);
  unsignedAttrs/countersignatures/timestamp tokens are rejected. External Go
  1.27 `crypto/mldsa` + `crypto/x509` interoperability vectors for X.509,
  CertificateVerify, CMS, and S/MIME live in `qaxon_core/tests/data/`. SROS2
  `p7s` artifacts may use standard ML-DSA CMS directly instead of a `.pqsig`
  sidecar. Native PKCS#11 ML-DSA signing is not provided because available
  SoftHSM/PKCS#11 deployments lack ML-DSA mechanisms; selecting `pkcs11` with
  an ML-DSA certificate fails closed and directs operators to the ML-DSA file
  signer or external signer bridge.
- Certificate Transparency (RFC 6962) verifies SCTs presented through all
  three RFC mechanisms: embedded certificate SCT extensions, the
  `signed_certificate_timestamp` TLS extension (type 18; QAXON clients request
  it and the patched rustls exposes TLS 1.2 ServerHello and TLS 1.3
  CertificateEntry SCT lists to the verifier), and OCSP-stapled SCT response
  extensions (`1.3.6.1.4.1.11129.2.4.5`, both `singleExtensions` and
  `responseExtensions`). Enforcement covers server certificates, classical
  signed discovery HELLOs, keystore certificates, direct/TCP/QUIC peer paths,
  and PKI-issued certificates. Each non-empty `QAXON_CT_LOG_TRUST_FILE` line is
  `<log_id_hex> <base64_spki> [operator-label]` (or `operator=NAME`); the
  optional operator label defaults to the log id and groups logs for
  `QAXON_CT_MIN_OPERATORS` diversity. `QAXON_CT_LOG_TRUST_FILE` pins CT log
  SPKIs keyed by log id; the verifier reconstructs the precertificate
  TBSCertificate with the SCT extension removed (RFC 6962 defines the signed
  `PreCert.tbs_certificate` without the poison extension), selects issuers
  using Authority Key Identifier/Subject Key Identifier when available, hashes
  the issuer SPKI, checks the SCT ECDSA/RSA signature, enforces current
  certificate validity, future-timestamp skew
  (`QAXON_CT_MAX_TIMESTAMP_SKEW_SECS`), the configured issuance window
  (`QAXON_CT_MAX_BACKDATE_SECS`, default 86400s: the absolute gap between SCT
  timestamp and certificate notBefore must not exceed it), distinct-log
  `QAXON_CT_MIN_SCTS`, and operator diversity `QAXON_CT_MIN_OPERATORS`, and
  fails closed with `QAXON_CT_REQUIRE=1`. Client-certificate CT enforcement is
  opt-in with `QAXON_CT_REQUIRE_CLIENT=1`. The `ct` module also exposes
  auditing primitives that do not contact logs themselves: Signed Tree Head
  signature/freshness verification and Merkle inclusion/consistency proof
  generation and verification (`verify_signed_tree_head*` and
  `merkle_*`/`verify_merkle_*`).
- Native TPM2 (`QAXON_TLS_KEY_PROVIDER=tpm` + `QAXON_TPM2_DEVICE`) speaks TPM2
  commands directly (`TPM2_CreatePrimary`, `Sign`, `Quote`, `PCR_Read`,
  `ReadPublic`, `Certify`, `EvictControl`, `ActivateCredential`,
  `FlushContext`, with `TPM_RC_RETRY`/`YIELDED` retry handling). Provisioning
  uses dedicated signing, restricted attestation-key (AK), and restricted
  decrypt endorsement-key (EK, AES-128-CFB) templates; optional persistent
  handles use `EvictControl`; AK and EK chains are validated against pinned
  roots and the EK public key is matched to the created EK, followed by
  host-side `MakeCredential` and `ActivateCredential` proof. Attestation uses
  fresh 32-byte random nonces and non-empty nonce enforcement for quote/certify
  verification. A `tcp://` or `unix://` stream transport supports `swtpm`.
  Native PKCS#11 enforces optional token identity pinning (`CK_TOKEN_INFO`
  label/manufacturer/model/serial) and key attestation chains
  (`QAXON_PKCS11_KEY_ATTESTATION_FILE`/`QAXON_PKCS11_ATTESTATION_CA_FILE`,
  `QAXON_PKCS11_REQUIRE_ATTESTATION=1`) with a required QAXON binding extension
  (`1.3.6.1.4.1.55555.1.1`) that covers token serial/manufacturer/model, TLS
  key SPKI SHA-256, challenge nonce, and `issuedAt`; stale/future timestamps
  and replayed certificate fingerprints are rejected (process cache plus
  optional persistent replay file).
- Private key files are opened with `O_NOFOLLOW`, must be owned by the current
  Unix user (or be read by root), and world-writable files are rejected.
  Explicit `QAXON_TLS_KEY_FILE`, passphrase files, and ACME account keys are
  strict (`0600`) by default; SROS2 keystore keys remain warn-by-default for compatibility with
  `ros2 security create_enclave` unless `QAXON_STRICT_KEY_PERMISSIONS=1` is set
  (`0` restores warn-only for explicit keys). Encrypted PKCS#8 keys are
  decrypted with `QAXON_TLS_KEY_PASSPHRASE_FILE` or `QAXON_TLS_KEY_PASSPHRASE`
  (inline whitespace preserved); valid PEM keystore keys are canonicalized to
  decrypted PKCS#8 for SHM derivation, so encrypting a key does not change its
  SHM key, while legacy raw-PEM key ids remain discoverable for attaching rings.
- `qaxon_daemon` and `qaxon_broker` reload listener TLS credentials (CA, cert,
  key, CRLs, OCSP staple, online-revocation settings) on inotify filesystem
  events with a one-second poll fallback, and broker TCP/TLS links plus direct
  session/bulk paths reload their TLS configuration as well. On a changed or
  rejected reload, tracked active connections are closed so peers must
  re-authenticate under the reloaded credentials; malformed or removed reloads
  disable new handshakes fail-closed and emit `tls_reload_rejected`. Long-lived
  TLS connections are also forced through fresh handshakes at
  `QAXON_TLS_REAUTH_INTERVAL_SECS` (default 300 seconds), which revalidates
  certificate expiry and revocation state.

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
  enforced for publish and subscribe against `QAXON_DDS_PARTITION` (comma/
  semicolon-separated list; default DDS partition `""`). Topic and service
  hashes incorporate the canonical partition list, so endpoints in different
  partition namespaces cannot share rings, graph matches, or broker frames.
- `<data_tags><tag><name>...</name><value>pattern</value></tag></data_tags>`
  criteria are parsed and evaluated against static endpoint data tags in
  `QAXON_DDS_DATA_TAGS=name=pattern;other=value`; endpoints without all matching
  tags are denied. Malformed tags fail policy loading closed.
- Endpoint partition/data-tag metadata is stored inline in the daemon SHM node
  table, propagated in `QXSYNC03` graph sync, used by broker relay planning per
  endpoint (not the broker host's inherited environment), and exposed in graph
  RPC endpoint info (`dds_partitions`, `dds_data_tags`). Unknown XML elements in
  governance/permissions are rejected fail-closed; multiple domain rules are
  evaluated per domain with conservative protection-kind combination.
- Governance protection kinds are parsed and enforced: domain-level
  `discovery_protection_kind`, `liveliness_protection_kind`, and
  `rtps_protection_kind`, and topic rules including `enable_discovery_protection`,
  `enable_liveliness_protection`, `enable_read_access_control`,
  `enable_write_access_control`, `metadata_protection_kind`,
  `readability_protection_kind`, `topic_protection_kind`, and
  `data_protection_kind`. `SIGN*` kinds require authenticated TLS/QKD transport;
  `ENCRYPT*` kinds require encrypted SHM/transport available; disabling
  read/write access control or requesting protection unavailable in the current
  profile fails closed.
- Permission policies, certificates, keys, governance, and public CA files are
  watched with inotify and content fingerprints (`QAXON_SECURITY_RELOAD_MS`,
  default 250 ms poll fallback). A valid change hot-reloads active
  `EnclavePolicy` handles. Malformed governance/permissions/signatures fail the
  whole keystore closed; malformed, expired, CN-mismatched, or mismatched
  cert/key material is isolated per enclave so unrelated valid enclaves keep
  working while the affected enclave fails closed and emits
  `keystore_reload_rejected` until fixed.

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

Ring layout v8 also encrypts and authenticates metadata:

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
- HMAC sign-mode tags are 16-byte (128-bit) truncations of HMAC-SHA256, matching
  NIST SP 800-107 guidance (>=112-bit tags) and the fixed slot tag fields; a
  full 256-bit tag would require a ring layout change and is intentionally not
  used.
- Layout v8 `SlotMeta` is 432 bytes per slot on 64-bit targets: 176 bytes of
  sealed metadata/nonces/tags plus the 256-byte per-sample tag cipher block
  (about 59% of the metadata record). Typical depths 8-100 add about 3.4-43 KiB
  per ring, while multi-kilobyte image/point-cloud slots keep overhead well
  below 1%; ring capacity clamping and storage budgeting include the complete
  `SlotMeta` size. A sidecar/compacted tag table is unnecessary at these sizes
  but should be reconsidered if very deep rings with tiny payloads become a
  target workload.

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

Graph sync uses versioned `QXSYNC03` frames carrying frame kind, domain id, per-endpoint DDS partition/data-tag metadata,
sender daemon id, monotonic sequence number, and the node payload. Mixed-fleet
compatibility is fail-closed: `QXSYNC02` and other older frame magics are
rejected, SHM rings require layout `RING_LAYOUT_VERSION=8` (older/newer layouts
fail with `InvalidData`), QKD control requires v2 magic `\x9aQKDCTL2`, signed
HELLOs default to the kind-3 OCSP-aware envelope (legacy kind-1 only via
`QAXON_TLS_HELLO_LEGACY_COMPAT=1`, never satisfying an OCSP-requiring peer),
and revocation pushes/ACKs require the request-id format plus authenticated
`QXRPF002` files. Update all hosts/processes together; see
[`CONFIGURATION.md`](../reference/CONFIGURATION.md#mixed-fleet-compatibility). On each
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

The QKD TLS provider uses TLS 1.3 `psk_dhe_ke`: the client sends the
QKD-derived external PSK and an ephemeral hybrid X25519+ML-KEM-768 key share
(`supported_groups`/`key_share`). The server selects the external PSK only after
resolving its identity and verifying the TLS binder, and requires a matching
key share; there is no certificate-only, classical-PSK-only, or plaintext
fallback. Key exchange combines the PSK with the ephemeral shared secret, so
traffic keys have independent forward secrecy. Certificates are not exchanged
in the QKD PSK handshake; QKD authentication relies on the PSK, while keystore
permissions and SHM key selection still apply locally when
`ROS_SECURITY_KEYSTORE` is configured.

The bootstrap key identifier is not secret and is announced before QUIC starts.
Per-message envelopes likewise carry only a key identifier and SAE metadata;
the raw KME keys are never sent between QAXON peers. Pre-session QKD control
datagrams (key announcement/ACK/error) are authenticated by default with a TLS
certificate signature (`tls_hello_auth_payload`) or HMAC-SHA256 using
per-sender `QAXON_QKD_CONTROL_PEER_KEYS_FILE` keys. The v2 `\x9aQKDCTL2`
envelopes carry a timestamp and 16-byte nonce with a freshness window and
default-on persistent replay journal (override path with
`QAXON_QKD_CONTROL_REPLAY_FILE`), so unsigned, stale, replayed, or
sender-spoofed control datagrams are rejected and audited. Production profiles
(production profile directory or explicit HTTPS) enforce per-sender keys when
HMAC is used and reject the shared `QAXON_QKD_CONTROL_KEY_FILE` +
`QAXON_QKD_CONTROL_ALLOWED_SENDERS` mode and
`QAXON_QKD_ALLOW_UNAUTHENTICATED_CONTROL=1`; those are explicitly
simulator-only for the beta profile or insecure-HTTP tests. Legacy v1 control
magic is rejected fail-closed. A spoofed announcement or ACK cannot create the
TLS binder without the KME key, and the authenticated envelope prevents
spoofing and retry/DoS injection in production deployments. SAE CA/certificate/
key rotations are detected by an inotify watcher and rebuild the KME HTTPS
client immediately (malformed replacements fail closed instead of using stale
credentials).

The bundled QuKayDee beta credentials favor rapid simulator deployment. They
are installed mode `0600`, marked `simulator_only`, announced as non-production,
and can be rejected with `QAXON_QKD_REQUIRE_PRODUCTION=1`. Use the
`qaxon_qkd_provision` tool or a production profile directory (`production=true`,
`kme_base_url`, `local_sae_id`, `ca_cert`, `client_cert`, `client_key`) with
validated certificate CN, expiry, key match, `0600` key mode, owner and symlink
checks.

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
- QKD mode without a complete KME/SAE configuration (including SAE chain/EKU
  validation) or without pre-session control-datagram authentication: TLS
  credentials or per-sender `QAXON_QKD_CONTROL_PEER_KEYS_FILE` in production;
  shared `QAXON_QKD_CONTROL_KEY_FILE` + `QAXON_QKD_CONTROL_ALLOWED_SENDERS` and
  `QAXON_QKD_ALLOW_UNAUTHENTICATED_CONTROL=1` are accepted only on simulator
  profiles; persistent replay storage must also be usable;
- TLS material without the required CA/cert/key combination, malformed pins,
  malformed server names, malformed CRLs, or an invalid/missing OCSP staple
  configured for the local certificate; external key providers without an
  executable signer, with a plaintext `QAXON_TLS_KEY_FILE`, or failing the
  certificate-key self-test;
- missing, unsigned, malformed, expired, or signature-mismatched keystore
  governance/permissions artifacts in keystore mode, malformed or unsupported
  `<data_tags>`/partition/governance protection criteria, or malformed reload
  updates (fail closed until fixed);
- private key files that are symlinks, world-writable, or have group/other
  permissions under strict enforcement (explicit keys default to strict; SROS2
  keystore keys require `QAXON_STRICT_KEY_PERMISSIONS=1`).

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

- **Post-quantum X.509/TLS is opt-in.** The default OpenSSL/rustls/webpki path
  uses classical X.509 certificate-chain and CertificateVerify signatures
  alongside hybrid X25519+ML-KEM-768 key establishment. ML-DSA-44/65/87 X.509
  chains, TLS 1.3 CertificateVerify, and standard CMS SignedData are
  implemented and selected with `QAXON_TLS_KEY_PROVIDER=mldsa`/
  `QAXON_TLS_PQ_KEY_FILE` (or standard ML-DSA SROS2 CMS p7s); ML-DSA
  certificate verification is handled by QAXON's DER verifier rather than
  webpki. ML-DSA revocation checking (CRL/OCSP/stapled OCSP) is not supported
  by the custom verifier: configuring `QAXON_TLS_CRL_FILE`,
  `QAXON_TLS_OCSP_RESPONSE_FILE`, `QAXON_TLS_REQUIRE_OCSP`, or
  `QAXON_TLS_ONLINE_REVOCATION` with an ML-DSA chain is an explicit startup
  error, and runtime verification also fails closed if revocation material is
  presented. Default PKI key generation remains P-256. Self-issued trust
  anchors must present a valid self-signature; pinned cross-signed roots
  (issuer != subject) are accepted as explicit trust anchors without chasing
  their external issuer.
- **Revocation/rotation bounds.** Configured CRLs (including delta CRLs),
  stapled OCSP, opt-in online CRL-DP/AIA fetching, hosted OCSP responder,
  authenticated push revocation, event-driven TLS/keystore reload, and periodic
  forced reauthentication are implemented. Pinned-only mode without an issuer
  chain cannot validate CRL/OCSP and fails closed if configured. Online
  revocation contacts certificate-selected URLs; private/loopback targets
  require `QAXON_TLS_REVOCATION_ALLOW_PRIVATE=1`, and outbound egress should
  still be restricted. OCSP responder hosting depends on the system `openssl`
  CLI and an operator-maintained CA index; it is bounded and fail-closed but
  not a replacement for a hardened dedicated responder service.
- **Same-UID SHM isolation.** Same-UID processes can still read keystore keys,
  map rings, and override the enclave selector; metadata encryption and
  per-enclave keys prevent plaintext disclosure and cross-key mixing, and
  ownership/mode checks warn or enforce (`QAXON_STRICT_KEY_PERMISSIONS`), but
  mutually hostile same-UID processes require separate Unix accounts or OS
  sandboxes. Structural ring headers and ring/topic names remain plaintext.
- **Physical hardware/OS and production services remain external.** QAXON
  implements native PKCS#11/TPM2 providers (tested with compiled mock modules,
  SoftHSM 2.6.1, and swtpm 0.7.3/libtpms 0.9.3), external signer bridge support,
  startup self-tests,
  quote/PCR and key-provenance verification, PKI EST/ACME/SCEP clients, and CT
  enforcement. Physical HSM/TPM2 devices and drivers, production CA/KME/SAE
  services and secrets, and same-UID kernel isolation (use distinct service
  accounts/user namespaces; `QAXON_HARDEN_PROCESS=1` disables dumpable/ptrace
  and sets `no_new_privs`, `QAXON_DROP_CAPABILITIES=1` clears ambient/bounded/
  effective/permitted/inheritable capabilities, `QAXON_SECCOMP=1` installs a
  deny-list seccomp filter, and `QAXON_REQUIRE_UID_ISOLATION=1` requires
  hardened non-root startup with cleared capabilities and enforces fail-closed
  same-UID peer checks at daemon local-node registration/restore, broker attach,
  and session daemon connection; directly mapped SHM rings and
  network/direct-session peers still require deployment-level UID/namespace
  isolation. Secret loaders verify parent/directory ownership, symlink, and
  non-writability (strict `0700` directories with
  `QAXON_STRICT_KEY_PERMISSIONS=1`). These remain deployment components. OCSP
  response generation still
  invokes the system `openssl` CLI. ML-DSA revocation is not supported by the
  custom ML-DSA verifier: revocation configuration with ML-DSA chains is
  rejected at startup and revocation material fails closed at runtime.
- **DDS-Security coverage.** Standard ROS topics, services, action topics,
  named partitions (`QAXON_DDS_PARTITION`), static data tags
  (`QAXON_DDS_DATA_TAGS`), governance protection kinds, and SROS2 permission
  criteria are enforced. QAXON adds per-topic selective SHM cryptography
  (`QAXON_DDS_TOPIC_CRYPTO`: legacy encrypt, per-topic AES-256-GCM/ChaCha20,
  HMAC-SHA256 sign mode truncated to the fixed 128-bit tag per NIST SP 800-107,
  or explicit plaintext with `QAXON_DDS_ALLOW_PLAINTEXT=1`, using per-topic
  derived ring keys). Patterns match ROS names and DDS `rt*`/`rq*Request`/
  `rr*Reply` names; service request and reply rings resolve separate policies
  and distinct key domains, and governance requirements are checked for both.
  Ring recreation after key/policy rotation requires destroying local endpoints
  and calling `recreate_topic_ring_storage`/`recreate_service_ring_storage`
  before recreating them; mismatched live rings fail closed. The broker attaches
  to a per-topic ring by probing the segment's authenticated mode/key policy
  (its process environment need not carry the publisher's pattern). Dynamic
  partition/data-tag QoS (`QAXON_DDS_DYNAMIC_PARTITIONS=1`) is stored per
  session/endpoint (`Session::set_dds_*_qos`, per-endpoint publisher/
  subscription setters and C ABI getters/setters), keeps the topic hash stable,
  updates daemon SHM metadata/generation immediately, and rejects local
  partition mismatches on take. Per-sample DDS data tags
  (`Session::publish_with_tags` / `qaxon_session_publish_with_tags`) are stored
  authenticated/encrypted in SHM and rechecked on take; they extend static
  endpoint tags (same-name per-sample values override for that sample) and both
  are enforced against signed permissions. Tags remain local-SHM-only: gateway
  local-only publishes work when no remote subscriber matches, while
  remote/broker transports and service request/reply topics fail closed with an
  explicit API error rather than degrading tags. Standard ROS 2 QoS/rmw C++ has
  no partition/per-sample-tag field, so these extensions are exposed only via
  the Rust API and QAXON C ABI (`rmw_qaxon/include/rmw_qaxon/internal.hpp`);
  static environment defaults remain the ROS-facing fallback.
- **QKD external trust boundaries.** QKD uses KME-derived PSKs with TLS 1.3
  `psk_dhe_ke` forward secrecy and authenticated pre-session control datagrams.
  Physical QKD hardware, KME HTTPS security, SAE credential provisioning, and
  the bundled QuKayDee simulator profiles remain external trust boundaries; the
  bundled beta profiles are test fixtures, not production identity.
- **Zero-config classic mode.** Kept for local experiments and benchmarks with a
  startup warning; it is not an authenticated or MITM-resistant profile.
- **Audit anchoring availability.** `QAXON_AUDIT_LOG` is a hash/HMAC-chained
  tamper-evident file with per-event `fsync` and a chunked long-line tail parser;
  `QAXON_AUDIT_REMOTE_URL` anchors batched events to an HTTPS/opt-in-HTTP
  endpoint with optional custom CA/mTLS (hot-reloaded), bearer token, HMAC
  signature, and optional application-level batch ACK
  (`QAXON_AUDIT_REMOTE_REQUIRE_ACK=1`). Remote delivery is asynchronous and
  bounded so audit endpoints cannot stall ROS traffic; a permanently
  unreachable remote anchor loses queued events after the local bounded spool
  fills while local logging continues.
- Optional `QAXON_DIRECT_SESSION`/`QAXON_DIRECT_SERVICE`/legacy direct-bulk
  paths validate peer certificates (host certificate fingerprint or the
  authenticated enclave CN in keystore mode) in addition to session node IDs;
  direct-bulk identifies the local session by the host daemon ID so it matches
  broker certificate authentication. They remain off by default.
- Daemon and broker share a process-host identity derived from the certificate
  selected by `QAXON_TLS_ENCLAVE`/`ROS_SECURITY_ENCLAVE_OVERRIDE` (or explicit
  `QAXON_TLS_*`). If a host runs multiple enclave processes, start or inherit
  the daemon with a stable host certificate/enclave so watchdogs and broker
  restarts keep the same fingerprint-derived daemon id; otherwise remove the
  stale discovery segment before restarting with a new host identity.
- The system OpenSSL library (`libssl-dev`/`libcrypto`) is used to verify
  SROS2 CMS signatures, CRLs, and OCSP responses and to generate hosted OCSP
  responses; it must be provided at build/run time.

## Test coverage

- `security_config` unit tests cover signed governance/permissions parsing,
  tamper and wrong-CA rejection, malformed XML, expired grants, deny/default and
  domain rules, named DDS partition hashing/partition criteria, `<data_tags>`
  execution, governance protection kinds/data protection kinds, delta CRL
  parsing/validation, SSRF URL guards, revocation push parsing/rejection,
  service request/reply topic mapping, certificate validity/CN, pins, keystore
  inotify hot reload and fail-closed tamper behavior, enclave endpoint/ring
  enforcement, graph filtering, service permission behavior, and broker relay
  authorization.
- `local` unit tests verify SHM payload and metadata ciphertext layout, AEAD
  tamper detection, encrypted creator metadata, multi-slot/peek/service-buffer
  decryption, loans and borrowed buffers, and key-id/mode mismatch rejection.
- `security_env` integration tests cover `QAXON_SHM_ENCRYPTION=0`, key-file
  hardening/symlink rejection, keystore per-enclave SHM key discovery and
  encrypted-vs-plain key-seed equivalence, tamper-evident local and remote audit
  anchoring, and authenticated pre-session QKD control datagrams.
- `security_ct`, `security_ct_paths`, `security_pq_x509`, `security_pki`,
  `security_dds`, `security_audit`, `security_env`, and `security_hardening`
  integration tests cover CT SCT enforcement (including real-shaped poison
  precertificates, cross-signed issuer selection, classical HELLOs, direct peer
  verification, and keystore loading), ML-DSA-44/65/87 X.509/TLS/CMS/QUIC
  handshakes, discovery HELLO authentication, encrypted keys, chain hardening,
  revoked-config startup rejection, Go 1.27 interoperability vectors, and
  keystore p7s, ACME/EST/SCEP enrollment, flaky-server retry/backoff and
  online CRL/OCSP revocation rejection, per-topic crypto/per-sample
  tags/per-endpoint dynamic partitions with signed keystore policies, C API
  DDS getters/setters, daemon match re-sync, service request/reply crypto
  domains and ring recreation after key rotation, remote audit
  durability/hardening, QKD persistent replay/peer keys, process hard-failure
  checks, daemonization/restart hardening, and live daemon/broker same-UID
  peer rejection. Optional
  env-gated TPM2/PKCS#11 tests exercise `load_tpm2_tls_signer` against
  `swtpm` (`QAXON_TEST_SWTPM_BIN`) and native signing/attestation against
  `SoftHSM` (`QAXON_TEST_SOFTHSM2_MODULE`/`QAXON_TEST_SOFTHSM2_UTIL`).
- `security_tls` integration tests perform real QUIC and TCP/TLS handshakes for
  valid mTLS, wrong CA, wrong server name, expired certificates, missing client
  certificates, pinned-only success, pin mismatch, expired pins, CRL
  valid/revoked/expired/unrelated cases, delta CRLs, stapled/required OCSP,
  online CRL/OCSP fetching, hosted OCSP responder GOOD/REVOKED cases, signed
  push revocation (in-memory and propagated through the push file), composite
  ML-DSA HELLO/push signatures and `QAXON_PQ_REQUIRE`, external HSM signer
  handshake/self-test/fail-closed cases, PKI enrollment/renewal/wrong-CA
  rejection, encrypted-key inline whitespace passphrases, runtime TLS
  inotify event generation, runtime CA/certificate hot reload with active-link
  teardown and fail-closed malformed reload, signed discovery HELLO
  verification/OCSP enforcement, periodic reauthentication teardown, and
  broker-link certificate identity matching/mismatch.
- `qkd` tests cover beta/explicit/production profile parsing, SAE credential
  validation/key permissions, production profile provisioning, and QKD control
  envelope HMAC/TLS verification.
- `peer_discovery` tests cover authenticated HELLO size limits and QKD
  session-key HMAC authentication/rejection.
