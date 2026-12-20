# QAXON configuration reference

Normal same-host and LAN use requires only:

```bash
export RMW_IMPLEMENTATION=rmw_qaxon
```

All other settings are optional. Restart Qaxon nodes after changing transport or
security settings; `qaxon_daemon`/`qaxon_broker` listener TLS material and
keystore permissions/certificates are inotify-event driven (with content
fingerprint/poll fallback) and hot-reloaded at runtime.
In gateway mode the daemon restarts `qaxon_broker` automatically when its domain
set changes.

## Runtime variables

| Variable | Default | Description |
| --- | --- | --- |
| `RMW_IMPLEMENTATION` | — | Set to `rmw_qaxon` to select Qaxon. |
| `QAXON_DAEMON_PATH` | automatic | Path to `qaxon_daemon`; Qaxon otherwise searches the installation, `PATH`, and local build outputs. |
| `QAXON_DAEMON_PORT` | `7402`, then `7404-7420` | TCP/UDP port for the daemon QUIC control connection and local graph queries. The default candidate list skips ports that are already bound and skips the multicast port; an explicitly set port is used as-is. |
| `QAXON_DAEMON_PORT_RANGE` | — | Inclusive alternative daemon port range, such as `7500-7520`; used when `QAXON_DAEMON_PORT` is unset. |
| `QAXON_DAEMON_MULTICAST_PORT` | `7403` | UDP port for daemon HELLO and QKD bootstrap control messages. |
| `QAXON_DAEMON_PEERS` | — | Comma/semicolon/whitespace-separated static `host:port` peers when multicast is blocked. Hostnames are resolved; only the host is used for the HELLO destination; HELLO goes to `QAXON_DAEMON_MULTICAST_PORT`. The port component is required by the parser. |
| `QAXON_DAEMON_PEERS_FILE` | — | File with one `host:port` peer per line (`#` comments allowed), merged with `QAXON_DAEMON_PEERS`. Useful for long 16-host lists. |
| `QAXON_MDNS` | `1` | Advertise and browse the `_qaxon._udp.local.` mDNS/DNS-SD service. Discovered peers are fed into the same unicast HELLO list as `QAXON_DAEMON_PEERS`. Set `0` where UDP 5353 is blocked or another responder owns the name. AP client isolation still requires a seed/relay. |
| `QAXON_DAEMON_PEER_CACHE` | `/tmp/qaxon_daemon-<uid>.peers` | Peer cache written after a successful HELLO and reused at daemon startup when no static peers are configured. Set to `off` to disable. |
| `QAXON_DAEMON_PID_FILE` | `/tmp/qaxon_daemon.pid` | Daemon PID file. |
| `QAXON_ADVERTISE_ADDRS` | automatic | Comma-separated IPv4 addresses advertised to peers by per-process QUIC sessions and by `qaxon_broker`. When unset, static `QAXON_DAEMON_PEERS`/`QAXON_DAEMON_PEERS_FILE` are used to select the local source address the kernel routes to each peer, so a multi-homed host does not advertise its Ethernet/Docker/bridge addresses. Set explicitly behind NAT or when the route is ambiguous. |
| `QAXON_GATEWAY` | `1` | Any value other than `0` routes cross-host data through `qaxon_broker`; `0` selects the legacy per-process QUIC endpoints. |
| `QAXON_BROKER_TRANSPORT` | `quic` | Broker data-plane transport: `quic` (default), `tcp_tls` (TLS 1.3 over one TCP connection per host), or `tcp_plain` (unencrypted TCP; requires `QAXON_ALLOW_INSECURE_BROKER=1`). Every communicating host must use the same value; mismatches are logged and ignored. `tcp_tls`/`tcp_plain` require `QAXON_SECURITY_MODE=classic` and use `QAXON_BROKER_PORT`/`QAXON_ADVERTISE_ADDRS` like QUIC. |
| `QAXON_ALLOW_INSECURE_BROKER` | unset | Must be `1` to enable `tcp_plain`. This mode has no confidentiality, integrity, authentication, or MITM protection; use only on a trusted isolated network or as a benchmark diagnostic. |
| `QAXON_DIRECT_BULK` | `1` | Legacy large-frame path for TCP brokers: send frames at or above `QAXON_DIRECT_BULK_THRESHOLD` directly from the publisher session to the remote broker. It is ignored while `QAXON_BROKER_QUIC_BULK=1` (the default) because the broker-level QUIC bulk link is loss-tolerant even when control is TCP. Set `QAXON_BROKER_QUIC_BULK=0` to use the legacy path. |
| `QAXON_DIRECT_BULK_THRESHOLD` | `262144` | Minimum payload bytes for the direct large-frame path. |
| `QAXON_DIRECT_BULK_RELIABLE` | `0` | Allow the direct TCP path when any matching remote subscription requests RELIABLE QoS. The direct path has no acknowledgment or retry, so a full remote ring can drop a frame even on a reliable subscription. Leave `0` unless that tradeoff is acceptable. Applies to both broker-direct and session-direct delivery. |
| `QAXON_DIRECT_SESSION` | `0` | Enable the subscriber-session direct listener for TCP and QUIC transports. Each session advertises an ephemeral TCP or UDP listener through discovery, and publishers send directly to a remote subscriber process when that host has no local publisher for the topic. This also enables the direct service request/response path with broker fallback. Off by default because it opens a listener and bypasses the broker hop. Keep every host on the same value, and make the advertised address/port reachable when a firewall or NAT sits between hosts. |
| `QAXON_DIRECT_SERVICE` | follows `QAXON_DIRECT_SESSION` | Enable direct service request/response delivery over the session listener even when the legacy large-frame direct path is disabled. Applies to TCP, TLS, and QUIC. A request targets one matching remote host (round-robin across matching hosts, the same policy as the broker); a response is sent to one direct session per matching client host, which shares the response ring with every client on that host. If any required host is not direct-capable, or a send fails, the whole call falls back to the SHM/broker path. Classic mode only; QKD stays on the broker. `0` disables it. |
| `QAXON_TCP_BULK_STREAMS` | `4` | Striped TCP/TLS bulk connections per host, clamped to 1-16. Large frames are split across these connections so image-sized traffic cannot block service/action frames on the control connection. Set to `1` to restore the old single-stream behavior. |
| `QAXON_BROKER_PORT` | `0` | Broker data UDP (QUIC) or TCP (`tcp_tls`/`tcp_plain`) port; `0` picks an ephemeral port. Set a fixed port when a firewall or NAT must forward broker traffic. |
| `QAXON_BROKER_QUIC_BULK` | `1` | Run a separate QUIC bulk endpoint/connection per peer alongside the control link. This is the preferred large-frame path and fixes TCP/TLS bulk delivery over lossy Wi-Fi. Set `0` to disable it and use the legacy direct-bulk path. |
| `QAXON_BROKER_BULK_PORT` | `0` | UDP port for the QUIC bulk endpoint; `0` picks an ephemeral port. Advertised through the host registry and daemon HELLO. |
| `QAXON_QUIC_BULK_THRESHOLD` | `262144` | Minimum frame bytes eligible for the QUIC bulk link on QUIC control links. On TCP/TLS control links, pub/sub frames below it also use the bulk link; service/action frames stay on control. |
| `QAXON_QUIC_BULK_MIN_INTERVAL_MS` | `100` | A topic uses the bulk link only when its previous send was at least this long ago. High-rate camera/sensor streams stay on control and use persistent best-effort stripes; low-rate 1 MiB frames use bulk. |
| `QAXON_QUIC_BEST_EFFORT_STRIPES` | `4` | Persistent QUIC streams per large best-effort `(domain, topic)`, clamped to 1-16. Whole frames are distributed round-robin so a lost packet on one stream cannot head-of-line block the rest. Set `1` to fall back to the older chunked bulk/single-stream behavior. Reliable topics always use one ordered stream. |
| `QAXON_QUIC_BULK_MIN_BYTES` | `819200` | On TCP/TLS control links, large frames (at or above `QAXON_QUIC_BULK_THRESHOLD`) use the QUIC bulk link only when they also reach this size. Smaller large frames (for example a 691 KiB robot camera frame) stay on the lower-latency TCP control link. Frames that compress well also stay on control. Small pub/sub frames are not affected by this minimum. |
| `QAXON_TCP_BULK_RTT_MS` | `10` | On TCP/TLS control links, a large frame also requires the TCP large-frame path's smoothed RTT plus variance to reach this value. Below it, the frame stays on the striped TCP path (about 1 ms for 1 MiB on a wired link). Above it, the QUIC bulk link avoids TCP collapse on shaped Wi-Fi. Unknown RTT prefers bulk. |
| `QAXON_BROKER_PATH` | automatic | Path to the `qaxon_broker` binary; the daemon otherwise looks next to itself. |
| `QAXON_BROKER_PEERS` | — | Comma-separated static `daemon-id=addr` broker peers, such as `2=10.0.0.2:5000`. Normally unnecessary because the daemon exchanges broker endpoints. |
| `QAXON_BROKER_IDLE_TTL_SECS` | `30` | Seconds a daemon waits before reaping a broker with no compatible peer. |
| `QAXON_QUIC_PORT` | `0` | Legacy `QAXON_GATEWAY=0` only: fixed session QUIC UDP port; `0` lets the OS choose. Ignored by gateway-mode sessions. |
| `QAXON_QUIC_PORT_RANGE` | — | Legacy `QAXON_GATEWAY=0` only: inclusive session QUIC UDP range, such as `17500-17599`; used when `QAXON_QUIC_PORT` is unset. |
| `QAXON_MAX_MESSAGE_SIZE` | QoS/default | Overrides the topic slot size. Messages larger than one slot span multiple slots up to the ring capacity. There is no per-type table: `QAXON_TOPIC_RING_MB` and the QoS history determine the ring depth. |
| `QAXON_TOPIC_RING_MB` | `16` | Data budget used to derive a topic ring's slot size and depth. Shallow KEEP_LAST streams get larger slots (a 5-deep ring gets ~3.2 MiB slots) so camera frames usually fit one slot; deep histories keep the slot floor and more slots. A configured `max_message_size` below 64 KiB keeps the requested QoS depth instead. The first endpoint to create the ring owns its layout; endpoints with a different QoS depth attach to it. |
| `QAXON_DIRECT_CDR` | `1` | Serialize directly into the contiguous payload span and deserialize directly from it, including multi-slot messages up to the ring capacity. Remote, transient-local, filtered, or lifespan subscriptions automatically use the copying path. Set `0` for an A/B comparison or to force the old path. |
| `QAXON_STREAM_MAX_DEPTH` | `16` | Largest KEEP_LAST depth treated as a streaming QoS. Reliable streams in this class use a two-frame outbound queue and skip the backpressure wait for frame-sized payloads. |
| `QAXON_STALE_BACKLOG_MS` | `100` | A KEEP_LAST **frame-stream** subscriber (depth at most `QAXON_STREAM_MAX_DEPTH` and samples at least `QAXON_STREAM_FRAME_BYTES`) that has more than one sample queued and whose oldest pending sample is older than this jumps to the newest retained sample. Deep histories such as `/tf` (depth 100) and small control/state messages keep sequential history, so tf2/AMCL see every retained transform. `0` disables the age guard. |
| `QAXON_SERVICE_MAX_MESSAGE_SIZE` | selected by type | Overrides the service request/response slot capacity. Ordinary services default to 32 KiB, `rcl_interfaces` to 64 KiB, and known large map services to 4-16 MiB. Increase this for a custom service whose request or response exceeds those defaults. |
| `QAXON_RING_BUFFER_SIZE_MB` | `256` | Maximum data budget per topic ring. The slot count is also capped at 4096 and by available storage. |
| `QAXON_SHM_MAX_SLOT_MB` | automatic | Slots larger than this are stored file-backed even when `/dev/shm` has room. The automatic default is `8` on hosts with less than 1 GiB `/dev/shm`; on larger hosts it is disabled (`0`) so Gazebo/camera/point-cloud rings stay in RAM. Set to `0` or `off` to always disable the limit. |
| `QAXON_SHM_MAX_RING_MB` | automatic | Total ring size above which a small-slot but deep ring is stored file-backed. Automatic default: `32` below 1 GiB `/dev/shm`, disabled on larger hosts. Set to `0` or `off` to disable this limit. |
| `QAXON_SERVICE_RING_DEPTH` | `8` | Maximum request/response ring depth for services. rclcpp often requests depth 1000 for parameter services; honoring that creates a very large ring per service. Raise only if an application needs many concurrent service calls. |
| `QAXON_SHM_FALLBACK_DIR` | `/tmp/qaxon_shm-<uid>` | Directory for file-backed rings and the discovery registry. Set to `off`, `none`, `0`, or `false` to disable the fallback. Every local QAXON process must use the same directory. |
| `QAXON_COMPRESSION` | enabled | zstd compression for remote payloads over 1 KiB; use `0`, `false`, `no`, or `off` to disable. Large frames are probed with a 64 KiB prefix and sent uncompressed when the prefix is high-entropy, avoiding a full compression pass for raw camera/lidar data. |
| `QAXON_COMPRESSION_LEVEL` | `1` | zstd compression level. |
| `QAXON_SECURITY_MODE` | `classic` | Strictly `classic` or `qkd`; peers with different modes do not connect. |
| `QAXON_QUIC_CIPHER` | `chacha20` | `chacha20` or `aes256` for QUIC 1-RTT traffic, the QKD `messages10` envelope, and local SHM payload AEAD. |
| `ROS_SECURITY_KEYSTORE` | — | Standard SROS2 keystore root. Loads the selected enclave's `cert.pem`/`key.pem` for mutual TLS and per-enclave SHM keys, verifies `enclaves/governance.xml` with `governance.p7s` and each enclave's `permissions.xml` with `permissions.p7s` using `public/permissions_ca.cert.pem`, and enforces permissions at endpoint creation, graph queries, broker relay planning, DDS partition criteria, and SHM ring attach. Artifacts are content-fingerprinted and hot-reloaded; malformed/missing/unsigned/tampered updates fail closed (including active policies) until restored. |
| `ROS_SECURITY_ENCLAVE_OVERRIDE` | — | Selects the enclave path for the RMW session (and is propagated to `QAXON_TLS_ENCLAVE` for keystore TLS credentials) when a tool does not pass `--ros-args --enclave`. |
| `QAXON_TLS_CA_FILE` | — | PEM CA bundle enabling mutual TLS on QUIC, TCP/TLS, broker, daemon, direct, and graph-sync connections. Requires `QAXON_TLS_CERT_FILE` and `QAXON_TLS_KEY_FILE`. The online revocation fetch client also trusts this bundle when set, allowing private HTTPS CRL/OCSP responders. |
| `QAXON_TLS_CERT_FILE` | — | PEM certificate chain for this process/enclave when `QAXON_TLS_CA_FILE` or `QAXON_TLS_PINNED_SHA256` is set. In keystore mode the enclave `cert.pem` is used unless `QAXON_TLS_*` is explicit. |
| `QAXON_TLS_KEY_FILE` | — | PEM private key matching `QAXON_TLS_CERT_FILE`. Opened with `O_NOFOLLOW`; owner checks apply, world-writable keys are rejected, and group/other permission bits are rejected by default for explicit keys (`QAXON_STRICT_KEY_PERMISSIONS=0` restores warn-only; `1` enforces strict permissions for keystore keys too). Must be unset when `QAXON_TLS_KEY_PROVIDER` selects an external signer. |
| `QAXON_TLS_KEY_PROVIDER` | `file` | `file`, `external`, `command`, `hsm`, `tpm`, `pkcs11`, or `mldsa`/`ml-dsa`/`pq`. `pkcs11`/`hsm` use the native PKCS#11 signer when `QAXON_PKCS11_MODULE` is set; `tpm` uses the native TPM2 `/dev/tpmrm0` provider when `QAXON_TPM2_DEVICE` is set; `mldsa` loads an ML-DSA-65 X.509 key and performs TLS 1.3 `ML_DSA_65` CertificateVerify; otherwise non-file providers delegate TLS/control-plane signing to `QAXON_EXTERNAL_SIGNER_CMD`. QAXON never reads a standard private key file for external/HSM/mldsa providers and self-tests the signer against the certificate public key at startup (EC, RSA-PSS, Ed25519, ML-DSA-65). |
| `QAXON_TLS_PQ_KEY_FILE` | `QAXON_PQ_SIGNING_KEY_FILE` | ML-DSA-65 PKCS#8 key file (mode `0600`) used when `QAXON_TLS_KEY_PROVIDER=mldsa` with an ML-DSA X.509 certificate. Chains, certificate signatures, and TLS 1.3 CertificateVerify use ML-DSA-65 (`0x0905`). |
| `QAXON_EXTERNAL_SIGNER_CMD` | — | Executable invoked as `<cmd> sign <scheme>`, reading the unhashed message from stdin and writing the raw signature to stdout. Used with TPM/HSM bridge wrappers and as the fallback for external providers; missing, slow, or mismatched signers fail closed. |
| `QAXON_EXTERNAL_SIGNER_TIMEOUT_MS` | `3000` | External signer process timeout, clamped `100..60000` ms. |
| `QAXON_PKCS11_MODULE` | — | Path to a PKCS#11 module loaded natively (`dlopen`) for `QAXON_TLS_KEY_PROVIDER=pkcs11`/`hsm`. QAXON opens a session, logs in with the optional PIN, selects the key by label/ID, and signs with `CKM_ECDSA`/`CKM_RSA_PKCS_PSS`/`CKM_EDDSA` (ECDSA raw signatures converted to DER). |
| `QAXON_PKCS11_TOKEN_LABEL` / `QAXON_PKCS11_SLOT_ID` | first token | Optional token label or numeric slot selector. |
| `QAXON_PKCS11_KEY_LABEL` / `QAXON_PKCS11_KEY_ID` | — | Required private-key object selector (label or hex ID); zero or multiple matches fail closed. |
| `QAXON_PKCS11_PIN_FILE` / `QAXON_PKCS11_PIN` | — | Optional PKCS#11 user PIN. The file form is permission/ownership checked as mode `0600`; inline PIN is retained for test/dev wrappers only. Sessions are logged out and closed on drop; a failed token/session operation triggers one fail-closed session reopen/re-login retry; the startup self-test proves the selected key matches the certificate. Mechanisms are probed via `C_GetMechanismList` (ECDSA `CKM_ECDSA`, RSA-PSS `CKM_RSA_PKCS_PSS` or `CKM_SHA256_RSA_PKCS_PSS`, Ed25519 `CKM_EDDSA`). |
| `QAXON_PKCS11_EXPECT_TOKEN_LABEL` / `_MANUFACTURER` / `_MODEL` / `_SERIAL` | — | Optional pinned PKCS#11 token identity fields read from `CK_TOKEN_INFO`; a mismatch fails startup. |
| `QAXON_PKCS11_KEY_ATTESTATION_FILE` / `QAXON_PKCS11_ATTESTATION_CA_FILE` | — | Optional PEM key-provenance attestation certificate (same public key as the TLS certificate, subject contains the token serial) and pinned attestation CA bundle. The certificate chain must verify; set both together. |
| `QAXON_PKCS11_REQUIRE_ATTESTATION` | `false` | `1` fails closed unless PKCS#11 token attestation material is configured and verifies. |
| `QAXON_TPM2_DEVICE` / `QAXON_TPM2_AK_CERT_FILE` / `QAXON_TPM2_TRUST_FILE` / `QAXON_TPM2_REQUIRE_ATTESTATION` | `/dev/tpmrm0` / — / — / `false` | Native TPM2 transport/device for `QAXON_TLS_KEY_PROVIDER=tpm` (direct TPM2 command marshaling, no `tpm2_*` CLI), optional pinned attestation-key certificate chain and trust roots, and fail-closed requirement for TPM2 key-provenance certification/attestation. |
| `QAXON_TLS_SERVER_NAME` | `qaxon` | Expected DNS SAN for certificate-validated peers. SROS2 enclave certificates (CN starting `/`, no DNS SAN) are accepted after chain validation when a CA is configured. |
| `QAXON_TLS_PINNED_SHA256` | — | Comma/semicolon/whitespace-separated `sha256:<64 hex>` leaf-certificate fingerprint pins. With a CA, pins narrow trusted CA-issued certificates. Without a CA, requires cert/key and enables pinned-only mutual TLS. |
| `QAXON_TLS_ENCLAVE` | — | Enclave path whose `cert.pem`/`key.pem` and `key.pem`-derived SHM key are used in keystore mode. `rmw_init` sets it from the selected enclave when unset. |
| `QAXON_TLS_CRL_FILE` | — | PEM bundle or DER CRL enforced in every TLS verifier (CA, SROS2 CN-fallback, and pinned-only paths). Every non-root peer-chain certificate must be covered by a currently valid issuer-signed CRL; revoked/expired/missing/unrelated CRLs fail closed. |
| `QAXON_TLS_OCSP_RESPONSE_FILE` | — | DER OCSP response stapled by a TLS server for its own leaf certificate. Validated at startup (signature, `GOOD` status, `thisUpdate`/`nextUpdate`) and checked by clients during handshakes. |
| `QAXON_TLS_REQUIRE_OCSP` | unset | `1`/`true`/`yes`/`on` makes TLS clients reject servers that do not staple a valid OCSP response; signed discovery HELLOs must also carry and validate a staple. |
| `QAXON_TLS_ONLINE_REVOCATION` | unset | `1` fetches CRLs/OCSP from certificate HTTP(S) distribution points and AIA responder URLs (bounded timeouts, single-flight, positive/negative caches, SHA-1/SHA-256 OCSP CertIDs, fail-closed if neither yields valid revocation material). URLs with credentials/non-HTTP(S) schemes and loopback/private/link-local/metadata addresses are rejected by default. |
| `QAXON_TLS_REVOCATION_ALLOW_PRIVATE` | unset | `1` permits loopback/private/link-local revocation URLs for trusted local/private-PKI responders (SSRF guard opt-in). |
| `QAXON_TLS_REVOCATION_CLIENT_CERT_FILE` / `QAXON_TLS_REVOCATION_CLIENT_KEY_FILE` | — | Optional mutual-TLS client certificate/key pair (mode `0600`) for private HTTPS CRL/AIA OCSP responders. Both must be set together, require an `https://` revocation URL, and are loaded per fetch so rotations are picked up without restart. |
| `QAXON_TLS_REVOCATION_NEGATIVE_CACHE_SECS` | `10` | Cache lifetime for failed online CRL/OCSP fetches (`0` disables negative caching). |
| `QAXON_TLS_REVOCATION_FETCH_TIMEOUT_MS` | `1500` | Per-fetch timeout for online revocation requests, clamped `100..10000` ms. |
| `QAXON_TLS_REVOCATION_HANDSHAKE_WAIT_MS` | `400` | Maximum handshake wait per revocation verification budget; slow fetches continue single-flight in the background and populate the cache while the current handshake fails closed. Resolved addresses are pinned for the request to close DNS-rebinding SSRF gaps; URL counts are capped. `0` makes online revocation cache-only (fully asynchronous prewarm). |
| `QAXON_CT_REQUIRE` / `QAXON_CT_LOG_TRUST_FILE` | `false` / — | Certificate Transparency enforcement: pinned CT log public keys (`<log_id_hex> <base64 SPKI>` lines, log id must equal SHA-256(SPKI)); `QAXON_CT_REQUIRE=1` requires valid embedded RFC 6962 SCTs for server certificates and PKI-issued certificates. |
| `QAXON_CT_MIN_SCTS` / `QAXON_CT_REQUIRE_CLIENT` / `QAXON_CT_MAX_TIMESTAMP_SKEW_SECS` | `1` / `false` / `300` | Minimum distinct valid trusted SCTs, opt-in enforcement for client certificates, and accepted future-timestamp skew (seconds). |
| `QAXON_REVOCATION_PUSH_FILE` | — | Runtime file written atomically by daemon revocation pushes so broker/session processes share pushed CRLs/OCSP responses; included in TLS reload fingerprint/events. Format `QXRPF002` stores the original authenticated push packets and re-verifies TLS/HMAC/composite authentication on load (missing trust material or tampering fails closed); legacy unauthenticated `QXRPF001` files are rejected. |
| `QAXON_REVOCATION_PUSH_KEY_FILE` | — | Optional shared HMAC-SHA256 key file (mode `0600`) for authenticating revocation pushes when local TLS credentials are unavailable. |
| `QAXON_REVOCATION_PUSH_ALLOWED_SENDERS` | — | Comma-separated daemon IDs allowed to send HMAC revocation pushes/ACKs. Required for shared-key HMAC verification because a symmetric key authenticates group membership but not a peer id; TLS-signed pushes are identity-bound by certificate fingerprint. |
| `QAXON_REVOCATION_PUSH_TTL_SECS` / `QAXON_REVOCATION_PUSH_RETRY_MS` / `QAXON_REVOCATION_PUSH_MAX_ATTEMPTS` | `3600` / `1000` / `5` | Pushed-entry lifetime, UDP retransmit interval, and retry bound until all known peers return an authenticated ACK. Push packets carry a random 128-bit request id used as the chunk message id and ACK key, so ACKs/retransmissions cannot be replayed against another push instance; legacy push/ACK packets without a request id are rejected. Large pushes split into individually authenticated, size-bounded chunks (16 KiB payload chunks, retaining the optional ML-DSA composite trailer) and reassemble with replay/conflict checks; the full packet is still signature-verified before installation. |
| `QAXON_REVOCATION_PUSH_RETRY_FILE` | — | Optional `0600` durable retry queue (`QXRPQ001`) persisting unacknowledged push payloads across daemon restarts; entries are re-encoded and retried until ACK/expiry. |
| `QAXON_OCSP_RESPONDER_LISTEN` | — | Optional `host:port` for hosted OCSP responder in `qaxon_daemon`/standalone `qaxon_broker` (daemon-spawned brokers inherit `QAXON_OCSP_RESPONDER_DISABLE=1` so only one process binds). Requires `QAXON_OCSP_RESPONDER_CA_CERT`, `QAXON_OCSP_RESPONDER_CERT`, `QAXON_OCSP_RESPONDER_KEY`, `QAXON_OCSP_RESPONDER_INDEX`; optional `QAXON_OCSP_RESPONDER_CHAIN`, `QAXON_OCSP_RESPONDER_CACHE_SECS` (default `30`), `QAXON_OCSP_RESPONDER_RATE_LIMIT_PER_MIN` (default `120`), `QAXON_OCSP_RESPONDER_TLS_CERT/KEY`, `QAXON_OCSP_RESPONDER_TLS_CLIENT_CA`, and `QAXON_OCSP_RESPONDER_AUTH_TOKEN_FILE`. Responses are generated in-process via the OpenSSL API from the CA index (no CLI subprocess); the responder key must be mode `0600`/owned, match its certificate, and the responder certificate must chain to the CA and carry `id-kp-OCSPSigning` EKU unless it is the CA itself. The managed responder has graceful shutdown, enforces per-client-IP rate limits (HTTP 429 with `Retry-After: 60`), and invalidates its response cache when index or responder CA/cert/key/chain material rotates; see HTTPS/auth variables below. Without TLS/auth it speaks private HTTP and must be firewalled. |
| `QAXON_OCSP_RESPONDER_TLS_CERT` / `QAXON_OCSP_RESPONDER_TLS_KEY` | — | Optional TLS 1.3 certificate/key pair turning the hosted responder into HTTPS. The key is mode `0600`/ownership checked, matches the certificate, and certificate/key changes are hot-reloaded per connection (invalid replacements fail closed). |
| `QAXON_OCSP_RESPONDER_TLS_CLIENT_CA` | — | Optional PEM CA bundle that requires and verifies client certificates (mTLS) on the HTTPS OCSP listener; requires `QAXON_OCSP_RESPONDER_TLS_CERT/KEY`. Client-CA rotations are hot-reloaded with the TLS material. |
| `QAXON_OCSP_RESPONDER_AUTH_TOKEN_FILE` / `QAXON_TLS_OCSP_AUTH_TOKEN_FILE` | — | Optional `0600` bearer-token file requiring `Authorization: Bearer ...` on incoming OCSP requests, and the matching token QAXON's online revocation client sends to HTTPS OCSP responders (never sent over plain HTTP). |
| `QAXON_PKI_ENROLL_URL` | — | Optional certificate enrollment/renewal endpoint (HTTPS; HTTP only with `QAXON_PKI_ALLOW_INSECURE_HTTP=1` for tests). QAXON generates a fresh P-256 key/CSR, verifies chain/CN/SAN/EKU/key match and configured CRL/online revocation, and installs key/cert transactionally with an install lock and rollback. `QAXON_PKI_PROTOCOL=csr` (direct PKCS#10 POST), `est` (RFC 7030 simpleenroll/simplereenroll, `/cacerts`, `/csrattrs`, multipart, 202 polling), `acme` (ACME v2 directory URL, http-01 challenge dir/listener, account key persistence, optional EAB), or `scep` (RFC 8894 PKCSReq/RenewalReq with encrypted PKCS#7 and CertRep verification). Secret target and ACME key directories enforce owner/symlink and non-world-writable checks (strict `0700` with `QAXON_STRICT_KEY_PERMISSIONS=1`); the ACME challenge directory must be owner-controlled and not world-writable. |
| `QAXON_PKI_CA_FILE` | `QAXON_TLS_CA_FILE`/keystore CA | CA bundle used to verify enrolled certificates. |
| `QAXON_PKI_CERT_FILE` / `QAXON_PKI_KEY_FILE` | `QAXON_TLS_CERT_FILE`/`QAXON_TLS_KEY_FILE` or keystore enclave paths | Target certificate/key paths for PKI enrollment and renewal. When omitted with `ROS_SECURITY_KEYSTORE`, enrollment targets `<keystore>/enclaves/<enclave>/cert.pem` and `key.pem` and defaults CN to the enclave path. |
| `QAXON_PKI_TOKEN_FILE` | — | Optional bearer token file for the enrollment endpoint (mode `0600`, no symlinks). |
| `QAXON_PKI_SUBJECT_CN` / `QAXON_PKI_SAN_DNS` | `QAXON_TLS_SERVER_NAME`/`qaxon` (or enclave path) | Requested CSR subject CN and comma/semicolon-separated DNS SAN list; every requested SAN must be present in the issued certificate. |
| `QAXON_PKI_RENEW_BEFORE_SECS` / `QAXON_PKI_CRL_FILE` | `2592000` / `QAXON_TLS_CRL_FILE` | Renewal window and optional CRL bundle used to reject/trigger renewal of revoked certificates. Existing certificates are revalidated against the current CA, so CA rotation or revocation triggers re-enrollment. |
| `QAXON_PKI_SAN_IPS` | — | Optional comma/semicolon-separated IP SANs added to the CSR and required in the issued certificate (in addition to `QAXON_PKI_SAN_DNS`). |
| `QAXON_PKI_USERNAME` / `QAXON_PKI_PASSWORD_FILE` | — | Optional HTTP Basic credentials for enrollment/EST (password file mode `0600`); otherwise `QAXON_PKI_TOKEN_FILE` is sent as a bearer token. |
| `QAXON_PKI_CLIENT_CERT_FILE` / `QAXON_PKI_CLIENT_KEY_FILE` | — | Optional TLS client identity for mutual-TLS enrollment endpoints (key mode `0600`). |
| `QAXON_PKI_MAX_RETRIES` / `QAXON_PKI_RETRY_BACKOFF_MS` | `3` / `500` | Bounded retries with exponential backoff for transient network errors and HTTP 408/425/429/5xx enrollment responses (non-retryable 4xx fail immediately). |
| `QAXON_PKI_ONLINE_REVOCATION` | `QAXON_TLS_ONLINE_REVOCATION` | When enabled, validate issued/existing certificates against online CRL-DP/AIA OCSP material (using the pinned-IP SSRF-safe fetch path) in addition to configured CRLs. |
| `QAXON_PKI_EST_FETCH_CACERTS` / `QAXON_PKI_EST_MULTIPART` / `QAXON_PKI_EST_CHALLENGE_PASSWORD_FILE` | `false` / `false` / — | EST: fetch `/cacerts` and verify PKCS#7 signers, send base64 multipart requests/responses, and include a checked `challengePassword` attribute in the CSR. `/csrattrs` is fetched by default and validated (`QAXON_PKI_EST_FETCH_CSRATTRS=0` disables). |
| `QAXON_PKI_ACME_ACCOUNT_KEY_FILE` / `QAXON_PKI_ACME_CONTACT_EMAIL` / `QAXON_PKI_ACME_CHALLENGE_DIR` / `QAXON_PKI_ACME_HTTP01_LISTEN` | `<key>.acme-account.key` / — / — / — | ACME v2 ES256 account key (created `0600` if missing), optional contact email, and http-01 challenge webroot directory or built-in HTTP listener address. At least one challenge provisioning path is required. |
| `QAXON_PKI_ACME_EAB_KID` / `QAXON_PKI_ACME_EAB_HMAC_FILE` / `QAXON_PKI_ACME_POLL_INTERVAL_MS` / `QAXON_PKI_ACME_POLL_TIMEOUT_SECS` | — / — / `200` / `30` | Optional External Account Binding (HMAC file `0600`) and authorization/order polling controls. |
| `QAXON_PKI_SCEP_CHALLENGE_FILE` / `QAXON_PKI_SCEP_CA_IDENTIFIER` / `QAXON_PKI_SCEP_FETCH_CAPS` | — / — / `false` | SCEP challengePassword file (`0600`), optional CA identifier for `GetCACaps`, and optional capability probe. SCEP key transport requires an RSA CA/RA encryption certificate. |
| `QAXON_PKI_REQUEST_TIMEOUT_MS` / `QAXON_PKI_CHECK_INTERVAL_SECS` | `5000` / `3600` | Enrollment HTTP timeout and daemon renewal watcher interval. |
| `QAXON_PQ_SIGNING_KEY_FILE` | — | Optional ML-DSA-65 PKCS#8 signing key (mode `0600`) for composite signatures on discovery HELLOs and revocation pushes. |
| `QAXON_PQ_TRUST_FILE` | — | Pinned ML-DSA-65 public keys, one `<daemon_id> <hex-public-key>` per line; multiple lines for one daemon implement overlap key rollover and verification accepts any pinned key. |
| `QAXON_PQ_REQUIRE` | unset | `1` rejects authenticated HELLO/revocation control messages without a valid pinned ML-DSA-65 signature. |
| `QAXON_PQ_CA_TRUST_FILE` / `QAXON_PQ_REQUIRE_KEYSTORE` | — / unset | Optional ML-DSA sidecar trust pins (`<sha256-permissions-CA> <hex-public-key>` per line) for `permissions.pqsig`/`governance.pqsig` artifact assertions, plus a fail-closed requirement switch when no pins are present. X.509/TLS CertificateVerify signatures remain classical. |
| `QAXON_DDS_PARTITION` | `""` | Comma/semicolon-separated default DDS partition names for a process. Matched against SROS2 `<partitions>` and mixed into topic/service hashes; per-endpoint metadata is propagated through daemon SHM and `QXSYNC03` graph sync and exposed in graph RPC endpoint info; malformed or oversized metadata fails endpoint creation explicitly. With `QAXON_DDS_DYNAMIC_PARTITIONS=1` partitions are matched dynamically (topic hashes stay stable) and session overrides using `Session::set_dds_partition_qos` / `qaxon_session_set_dds_partition_qos` plus per-endpoint setters (`set_publisher_dds_partition_qos`/`set_subscription_dds_partition_qos` and C ABI equivalents) update only that session/endpoint and immediately re-sync daemon graph metadata/matches. |
| `QAXON_DDS_DATA_TAGS` | — | Default endpoint DDS data tags `name=value;other=value`, evaluated per endpoint against signed `<data_tags>` permission criteria (daemon/broker no longer rely on their own inherited env); exposed in graph RPC endpoint info. Runtime session/endpoint updates use `Session::set_dds_data_tags_qos`, `set_publisher_dds_data_tags_qos`, `set_subscription_dds_data_tags_qos`, and matching C ABI setters; C getters return the effective session/default or per-endpoint map. Per-sample tags extend endpoint tags (same-name per-sample values override for that sample) and both are enforced for publish/subscribe. |
| `QAXON_DDS_TOPIC_CRYPTO` / `QAXON_DDS_ALLOW_PLAINTEXT` | `legacy encrypt` / `false` | Per-topic selective SHM cryptography: `pattern=mode;...` where mode is `encrypt`, `aes256-gcm`, `chacha20-poly1305`, `sign` (HMAC-SHA256 authenticated-only, truncated to the fixed 128-bit slot tag), or `none`/`plaintext` (requires `QAXON_DDS_ALLOW_PLAINTEXT=1`). Patterns match ROS names and DDS `rt*`, `rq*Request`, and `rr*Reply` names; service request and reply rings resolve separate policies and per-topic derived keys, and governance encryption/authentication requirements are enforced per request/reply topic. HMAC tags use 128-bit truncation (NIST SP 800-107 allows >=112 bits) to fit the fixed 16-byte layout. After a key/policy rotation destroy local endpoints and call `Session::recreate_topic_ring_storage`/`recreate_service_ring_storage` (C/Rust only) before recreating endpoints. The broker auto-detects the per-topic ring policy from the segment rather than relying on its inherited environment. |
| `QAXON_DDS_DYNAMIC_PARTITIONS` | `false` | Enables dynamic DDS partition/data-tag QoS updates without recreating endpoints. Runtime overrides are scoped per session or endpoint; there is no process-global dynamic override. Multiple endpoints in one process may hold distinct partitions/tags and are matched separately; local SHM delivery rejects a partition mismatch. Per-sample tags remain local-SHM-only: publishing them over remote/broker transport or to service request/reply topics fails closed with an explicit error. Standard ROS 2 QoS has no partition/per-sample-tag fields, so these APIs are exposed only through the Rust API and QAXON C ABI (`rmw_qaxon/include/rmw_qaxon/internal.hpp`), not standard rmw C++ methods. |
| `QAXON_HARDEN_PROCESS` / `QAXON_MLOCK_SECRETS` / `QAXON_REQUIRE_UID_ISOLATION` | `false` / `false` / `false` | Process hardening for daemon/broker: `PR_SET_DUMPABLE=0`, `PR_SET_NO_NEW_PRIVS=1`, optional `mlockall`; requiring UID isolation refuses root, requires yama ptrace_scope >= 1, hardened flags, and cleared capabilities. Same-UID kernel isolation still requires distinct service UIDs/namespaces. |
| `QAXON_DROP_CAPABILITIES` / `QAXON_SECCOMP` | `false` / `false` | Linux defense-in-depth sandbox controls: drop ambient/bounded/effective/permitted/inheritable capabilities via `capset`, and install a seccomp deny-list filter returning `EPERM` for ptrace/`process_vm_*`, namespace/module/mount/`keyctl`/BPF-like syscalls. Fail closed if requested and unsupported. `QAXON_REQUIRE_UID_ISOLATION=1` requires cleared capabilities (enable `QAXON_DROP_CAPABILITIES=1` if needed). `qaxon_daemon --isolation-report` prints the applied flags. |
| `QAXON_TLS_KEY_PASSPHRASE_FILE` | — | File containing the passphrase for encrypted PKCS#8 private keys (`cert.pem`/`key.pem` or explicit TLS key). Opened with owner/symlink/mode checks; use mode `0600`. |
| `QAXON_TLS_KEY_PASSPHRASE` | — | Inline passphrase fallback for encrypted private keys; prefer `QAXON_TLS_KEY_PASSPHRASE_FILE` to keep secrets out of the environment. |
| `QAXON_TLS_HELLO_LEGACY_COMPAT` | unset | `1` emits legacy kind-1 signed discovery HELLOs without the OCSP trailer for mixed-version fleets; peers requiring OCSP in HELLOs will reject them. |
| `QAXON_TLS_REVOCATION_CACHE_SECS` | `300` | Success-cache lifetime for online CRL/OCSP fetches in seconds (`0` disables caching). |
| `QAXON_TLS_REAUTH_INTERVAL_SECS` | `300` | Periodic forced TLS reauthentication interval when TLS is configured (`0`/`off`/`false` disables); closes tracked connections so peers re-handshake and revalidate expiry/revocation. |
| `QAXON_STRICT_KEY_PERMISSIONS` | explicit keys strict | Explicit `QAXON_TLS_KEY_FILE` and passphrase files reject group/other bits by default; `0` restores warn-only for explicit keys and `1` enforces `0600`/stricter files and `0700`/stricter secret directories for SROS2 keystores, PKI targets, ACME keys, audit/QKD paths as well. Secret directory owners, symlinks, and world-writable modes are always rejected; group-readable/writable secret directories are audited and rejected under strict mode. |
| `QAXON_SECURITY_RELOAD_MS` | `250` | Poll fallback interval in milliseconds (`0`-`60000`) for keystore files; inotify events trigger reloads immediately. `qaxon_daemon`/`qaxon_broker` TLS and direct paths also watch TLS files with inotify plus a one-second fallback. Malformed or removed files fail closed until valid. |
| `QAXON_SHM_ENCRYPTION` | `1` | Encrypt local SHM payload spans, creator enclave/direction metadata, and per-slot timestamps/source QoS/GIDs with ChaCha20-Poly1305 or AES-256-GCM (`QAXON_QUIC_CIPHER`) in layout v8 (including per-sample data tags when present). `0`/`off`/`false`/`no`/`none` disables the legacy default for diagnostics; explicit per-topic policies require protection unless plaintext is explicitly allowed. Structural ring header fields, key id, and ring/topic names remain plaintext. Encrypted/plaintext or key-mismatched rings are rejected. |
| `QAXON_SHM_KEY_FILE` | `/tmp/qaxon_shm_key-<uid>` | Per-user 32-byte SHM key seed used outside keystore mode. Created atomically with mode `0600` and owner checks; symlinks and non-owned files are rejected. In keystore mode per-enclave keys are derived from `enclaves/<enclave>/key.pem` and attaching endpoints discover the matching key by the ring header key id. |
| `QAXON_AUDIT_LOG` | — | Optional append-only hash/HMAC-chained audit log (`verify_audit_log`) for peer rejections, graph-sync rejections, failed TLS/keystore reloads, insecure key permissions, SHM/tamper/key denials, permission denials, PKI/revocation push events. Each line is written under `flock` and `fsync`ed (`sync_data`) before returning; restart continuation scans backwards in bounded chunks to support long lines and trailing whitespace. |
| `QAXON_AUDIT_HMAC_KEY_FILE` | — | Optional HMAC-SHA256 key file (mode `0600`) used to authenticate audit-log chain hashes and remote-anchor request signatures. |
| `QAXON_AUDIT_REMOTE_URL` | — | Optional HTTPS audit anchoring endpoint; posts chained JSON events with optional bearer token and HMAC headers asynchronously and fail-safe for ROS traffic. HTTP requires `QAXON_AUDIT_REMOTE_ALLOW_INSECURE_HTTP=1` for tests. |
| `QAXON_AUDIT_REMOTE_TOKEN_FILE` | — | Optional bearer token file (mode `0600`) for the remote audit endpoint. |
| `QAXON_AUDIT_REMOTE_TIMEOUT_MS` | `2000` | Remote audit HTTP timeout, clamped `100..10000` ms. |
| `QAXON_AUDIT_REMOTE_SPOOL_FILE` | — | Optional `0600` durable spool file (JSONL, appended and `fsync`ed synchronously in `audit_event` before enqueueing; compacted atomically on delivery/overflow under a shared queue lock) for bounded remote audit delivery across restarts. Failed events retry with exponential backoff; events are removed only after HTTP 2xx (and, with `QAXON_AUDIT_REMOTE_REQUIRE_ACK=1`, an `X-QAXON-Audit-Ack` response header equal to `X-QAXON-Audit-Batch-Id`). |
| `QAXON_AUDIT_REMOTE_SPOOL_MAX_EVENTS` / `QAXON_AUDIT_REMOTE_RETRY_MAX_MS` | `4096` / `30000` | Bounded spool capacity (oldest dropped with `audit_remote_spool_overflow`) and maximum retry backoff. |
| `QAXON_AUDIT_REMOTE_CA_FILE` / `QAXON_AUDIT_REMOTE_CLIENT_CERT_FILE` / `QAXON_AUDIT_REMOTE_CLIENT_KEY_FILE` | — | Optional custom CA bundle and mutual-TLS client identity for the remote audit HTTPS endpoint (key mode `0600`). Material is content-fingerprinted and re-loaded by the retry worker after rotation; malformed replacements fail closed and keep events queued. Requests carry `X-QAXON-Audit-Id`, `X-QAXON-Audit-Batch-Id`, `X-QAXON-Audit-Batch-Count`, `X-QAXON-Audit-Hash`, and `X-QAXON-Audit-Prev` for endpoint idempotency and batch acknowledgement. |
| `QAXON_AUDIT_REMOTE_BATCH_SIZE` / `QAXON_AUDIT_REMOTE_REQUIRE_ACK` | `1` / `false` | Remote audit events per POST (`1..256`, serialized as `{"events":[...]}` when >1) and fail-closed requirement for the endpoint `X-QAXON-Audit-Ack: <batch-id>` application acknowledgement before removing events from the durable spool. |
| `QAXON_BROKER_QUEUE_MB` | `64` | Maximum queued bytes per broker `(host, domain, topic)` outbound queue, clamped to 1-4096 MiB. |
| `QAXON_ACL_PUBLISH` | — | Comma-separated allowed publish globs; unset means unrestricted. |
| `QAXON_ACL_SUBSCRIBE` | — | Comma-separated allowed subscribe globs; unset means unrestricted. |
| `QAXON_QUIC_SEND_WINDOW` | `16777216` | QUIC connection send window in bytes, minimum 1 MiB. |
| `QAXON_QUIC_STREAM_WINDOW` | `67108864` | Per-stream QUIC receive window in bytes, minimum 1 MiB. |
| `QAXON_QUIC_MAX_UDP_PAYLOAD` | `1200` | Maximum QUIC UDP payload, clamped to 1200-65527; the default avoids common Wi-Fi fragmentation. Ignored by `QAXON_BROKER_TRANSPORT=tcp_tls`. |
| `QAXON_QUIC_CONGESTION` | `no` | Congestion controller for QUIC data and control links: `no` (unthrottled local-link default), `bbr`, or `cubic`. Use BBR/Cubic on a shared or lossy uplink. |
| `QAXON_TOPIC_WRITE_TIMEOUT_MS` | `30000` | Legacy `QAXON_GATEWAY=0` only: per-write timeout for the session QUIC pipelines, clamped to 100-600000 ms. The broker uses a fixed 10 s frame write timeout. |
| `QAXON_GRAPH_DISCOVERY_WAIT_MS` | `3000` | Legacy `QAXON_GATEWAY=0` only: first graph-query wait for short-lived ROS CLI commands; `0` disables it. Gateway sessions use the daemon's local SHM graph directly. |
| `QAXON_WAIT_POLL_MS` | `100` | Maximum epoll slice before polling shared-memory readiness, clamped to 0-1000 ms. The eventfd hub shares the owner descriptor across multiple handles in one process; this fallback only covers a genuinely missed wake, so it no longer dominates the unshaped 8-client service p50. |
| `QAXON_RELIABLE_BACKPRESSURE_MS` | `100` | Bounded wait before a reliable publisher or broker injection overwrites an unread KEEP_LAST ring slot, clamped to 0-5000 ms. Reliable non-stream topics wait at every size, and a full non-stream broker queue leaves the sample in the ring so the publisher sees the pressure. The wait tracks every live reader cursor and takes the slowest one; entries idle for five seconds are reaped. Best-effort and frame-sized stream topics never wait. Set `0` to restore overwrite-only behavior. |
| `QAXON_STREAM_FRAME_BYTES` | `4096` | Frame-size threshold for latest-wins stream behavior. Reliable non-stream topics wait for ring room at every size; frame-sized payloads on a short KEEP_LAST stream never wait, so a slow display or YOLO node cannot throttle a camera regardless of message type. |
| `QAXON_SENSOR_LATEST_WINS` | `1` | A KEEP_LAST frame-stream subscriber (depth at most `QAXON_STREAM_MAX_DEPTH` and samples at least `QAXON_STREAM_FRAME_BYTES`) jumps to the newest retained sample when the oldest one exceeds `QAXON_STALE_BACKLOG_MS`, instead of replaying a stale backlog. Deep and small-message histories (for example `/tf`, bond and state topics) stay sequential. Set `0` to keep sequential reads for recorders. |
| `QAXON_EVENT_CALLBACK_POLL_US` | `1000` | Fallback polling interval for on-new message/request/response and QoS event callbacks when an executor does not wait on the endpoint, clamped to 50-1,000,000 us. The normal `rmw_wait` path claims and invokes the callback without polling; the dispatcher sleeps 100 ms when idle. |
| `QAXON_TRACE` | `0` | Set to `1` for per-event Rust tracing on stderr and ROS-level trace lines in the C++ layer. |
| `QAXON_TRACE_FDS` | `0` | Set to `1` to trace C++ file-descriptor creation and destruction. |

`QAXON_GATEWAY=1` requires homogeneous broker versions across communicating
hosts: a peer advertising a different gateway version is ignored and cross-host
delivery fails closed. Keep every host on the same Qaxon release. `QAXON_GATEWAY=0`
hosts are also incompatible with gateway-mode hosts, by design. `GATEWAY_VERSION`
is 7 in this release (authenticated graph sync, certificate-bound peer identities,
and the `QXSYNC03` graph-sync frame, which also carries per-endpoint DDS partition/data-tag metadata).

### SROS2 keystore and mutual TLS

A standard `ros2 security create_keystore` layout is supported. The keystore
must contain:

- `enclaves/governance.xml` and its S/MIME signature `enclaves/governance.p7s`;
- `public/permissions_ca.cert.pem` (or `public/ca.cert.pem`) as the signing CA;
- per-enclave `permissions.xml`, `permissions.p7s`, `cert.pem`, and `key.pem`;
- governance that explicitly sets `allow_unauthenticated_participants=false`
  and `enable_join_access_control=true` for the ROS domain.

Signatures are verified cryptographically. The signer certificate must equal the
keystore permissions CA certificate and be currently valid, and the signed
content must match the XML file after S/MIME CRLF normalization. Destroying or
editing either XML file or `.p7s` fails session/daemon/broker startup closed.
The unsigned XML files are required; a signed-only `governance.p7s` without
`governance.xml` is rejected.

`QAXON_TLS_CA_FILE/CERT_FILE/KEY_FILE` with a CA enables mutual TLS on all QUIC
and TCP/TLS paths. When `ROS_SECURITY_KEYSTORE` is set and no explicit TLS
variables are set, the selected enclave's certificate/key and the keystore
identity CA are used. `QAXON_TLS_PINNED_SHA256` can narrow CA-issued peer
certificates to exact leaf fingerprints or, without a CA, pin certificates
directly. Peer daemon identities are derived from certificate fingerprints and
verified against the identity claimed in broker/graph-sync handshakes. With no
trust material configured, zero-config classic mode remains unauthenticated and
logs a startup warning.

In keystore mode, permissions are enforced at endpoint creation (topics and
services), on each publish/subscribe/take path, in graph queries, in broker
relay planning on both local and remote endpoints, and for every local SHM ring
creator and attacher. Legacy untagged rings are rejected. Actions use the same
ROS action topics (`rt/...`, `rq/...Request`, `rr/...Reply`), so policies that
allow them work without a special-case parser. `<partitions>` criteria are
enforced against `QAXON_DDS_PARTITION` (default `""`, comma/semicolon list);
topic/service hashes incorporate the partition list so different partitions
cannot share rings, graph matches, or broker frames. `<data_tags>` criteria are
evaluated against static tags in `QAXON_DDS_DATA_TAGS` (or per-sample tags supplied to `Session::publish_with_tags` / `qaxon_session_publish_with_tags`, stored encrypted/authenticated in SHM and rechecked on take); missing/mismatched tags
deny access and malformed tags fail policy loading closed. Governance
protection kinds (discovery/liveliness/rtps and topic metadata/readability/
topic/data kinds) are parsed and enforced; `SIGN*` requires authenticated
transport, `ENCRYPT*` requires SHM/transport encryption, and disabling read/
write access control or requesting unavailable protection fails closed.
Keystore files are inotify watched and content-fingerprinted with a
`QAXON_SECURITY_RELOAD_MS` fallback; malformed governance/permissions/
signatures fail the whole keystore closed, while malformed/expired/mismatched
cert/key material fails only the affected enclave closed so unrelated valid
enclaves continue.

`QAXON_TLS_CRL_FILE` and `QAXON_TLS_OCSP_RESPONSE_FILE` add revocation checks:
CRLs (including delta CRLs with base/CRL-number validation) must cover every
non-root peer-chain certificate, and server-stapled OCSP responses are
validated on both sides (`QAXON_TLS_REQUIRE_OCSP=1` requires the staple on
clients). `qaxon_daemon` and `qaxon_broker` listener TLS credentials, broker
TCP/TLS link configurations, and direct session/bulk TLS contexts reload on
inotify events (with poll fallback) when files or CA/cert/key change;
changed/rejected reloads close tracked active connections, malformed/removed
reloads disable new handshakes fail-closed, and `QAXON_TLS_REAUTH_INTERVAL_SECS`
periodically forces fresh handshakes. Signed discovery HELLOs are mandatory in
classic mode whenever TLS is configured, carry an OCSP staple when configured,
and are capped at 16 KiB; unsigned/tampered/oversized HELLOs are rejected and
audited. Optional composite ML-DSA-65 signatures (`QAXON_PQ_SIGNING_KEY_FILE`,
`QAXON_PQ_TRUST_FILE`, `QAXON_PQ_REQUIRE`) layer PQ authentication over HELLOs
and revocation pushes. `QAXON_TLS_ONLINE_REVOCATION=1` adds single-flight,
positive/negative-cached, SSRF-filtered CRL distribution-point and AIA OCSP
checks; `QAXON_OCSP_RESPONDER_LISTEN` hosts a bounded OCSP responder; signed
push revocation updates propagate over UDP and `QAXON_REVOCATION_PUSH_FILE`.
Encrypted PKCS#8 private keys are supported via
`QAXON_TLS_KEY_PASSPHRASE_FILE` or `QAXON_TLS_KEY_PASSPHRASE` (inline
whitespace preserved); native PKCS#11/TPM2 providers, ML-DSA-65 X.509/TLS/CMS,
external HSM/TPM bridges (`QAXON_EXTERNAL_SIGNER_CMD`), and private-PKI
enrollment/renewal (`QAXON_PKI_ENROLL_URL`, EST/ACME/SCEP) are supported. Keystore certificates must have
a CN matching the selected enclave path (and a matching private key) in both
session policy loading and TLS credential loading.

### Local SHM encryption and audit

`local.rs` seals each message payload span in place with ChaCha20-Poly1305 or
AES-256-GCM before publishing and authenticates ciphertext on read/peek/service
access. Layout v7 also encrypts/authenticates the creator enclave/direction and
each slot's logical metadata (timestamp, source QoS, publisher GID) with
separate random nonces/tags; structural header fields, key id, and ring/topic
names remain plaintext. Keys are never written to the ring, and payload sizes do
not change. Direct zero-copy views reject encrypted slots and fall back to an
authenticated copying path; loaned messages are decrypted into per-take buffers.
Set `QAXON_SHM_ENCRYPTION=0` only for diagnostics; rings created under one mode
(and legacy v6/v7 layouts) are rejected by v8. `QAXON_AUDIT_LOG` appends structured
`peer_rejected`, `graph_sync_rejected`, `tls_reload_rejected`,
`keystore_reload_rejected`, `insecure_key_permissions`, `permission_denied`,
PKI/revocation-push events with a verifiable hash/HMAC chain; optional
`QAXON_AUDIT_REMOTE_URL` anchors the same chained events asynchronously to a
remote service.

`QAXON_BROKER_DAEMON_ID` and `QAXON_BROKER_DOMAINS` are injected by the daemon
when it spawns the broker, so they are normally set only internally.

### Broker transport

The broker defaults to QUIC (`QAXON_BROKER_TRANSPORT=quic`): one connection per
remote host with persistent per-topic streams and small best-effort datagrams.
`QAXON_BROKER_TRANSPORT=tcp_tls` selects TLS 1.3 over one TCP connection per
host, with length-prefixed topic frames multiplexed on that connection. TCP/TLS
uses the same self-signed certificate policy and `QAXON_QUIC_CIPHER` suite
selection as QUIC, but it has no streams or unreliable datagrams, so a large
frame can head-of-line block smaller topics on the same host link.

`QAXON_BROKER_TRANSPORT=tcp_plain` uses the same TCP framing without TLS and is
intended for isolated benchmarks or trusted networks only. It requires the
explicit `QAXON_ALLOW_INSECURE_BROKER=1` interlock and is rejected with QKD.

Both TCP transports read an uncompressed classic-mode frame directly into the
destination subscriber-ring slot on the receiving broker, avoiding an
intermediate payload buffer. The publisher side can also bypass its local ring
and broker queue with `QAXON_DIRECT_BULK`; the direct connection is opened only
when the topic has remote subscribers and no local subscriber, and any failure
falls back to the normal broker relay.

Both sides must advertise the same transport in the daemon HELLO and broker
registry; mismatches are logged and ignored, so a mixed-transport fleet does
not silently fall back. TCP transports support `QAXON_SECURITY_MODE=classic`
only. QKD's external-PSK handshake remains QUIC-only and TCP startup fails
closed in QKD mode.

### Shared-memory sizing

A large Nav2/Gazebo/rtabmap launch creates a ring for every topic and every
service, so `/dev/shm` can fill even when each individual ring looks small.
Qaxon uses POSIX shared memory for normal control topics, services, and small
rings. On a host with less than 1 GiB `/dev/shm`, slots larger than 8 MiB
(`QAXON_SHM_MAX_SLOT_MB`) and rings larger than 32 MiB total
(`QAXON_SHM_MAX_RING_MB`) are stored file-backed immediately, even if `/dev/shm`
currently has room. The total-size limit catches small-slot/high-depth topics
such as `/rosout`, while the slot limit catches large image, point-cloud,
costmap, and rtabmap rings. Together they prevent a few topics from consuming
all shared memory and making the many small service rings fail during bringup.

On a host with at least 1 GiB `/dev/shm`, both limits are disabled by default
so large sensor rings stay in RAM. This is the faster configuration for a
single-host Gazebo/RViz workload. The limits remain available for constrained
containers or for deliberately reserving shared memory for services.

Service rings are additionally capped at depth 8 (`QAXON_SERVICE_RING_DEPTH`).
rclcpp asks for depth 1000 on parameter services; at 64 KiB per slot that
created a ~16 MiB request ring and a ~16 MiB response ring for every service on
every node, which was a major source of the original exhaustion.

If the daemon's discovery registry or a remaining small ring cannot be
allocated in `/dev/shm`, it also switches that segment to a file-backed
`MAP_SHARED` mapping in `QAXON_SHM_FALLBACK_DIR` (default
`/tmp/qaxon_shm-<uid>`). Look for warnings like:

```text
[rmw_qaxon] 67108864 byte slots use file-backed storage in /tmp/qaxon_shm-1000
(QAXON_SHM_MAX_SLOT_MB=8); increase it or set it to 0 to allow /dev/shm for
large topics.

[rmw_qaxon] /dev/shm is too small for a ring allocation (...); using
file-backed shared memory in /tmp/qaxon_shm-1000. Increase the container
--shm-size for best performance.
```

This keeps the launch working inside containers that still use Docker's 64 MiB
default `/dev/shm`, at the cost of lower throughput for large image/point-cloud
topics. For production and benchmarking, give the container more shared memory
(`--shm-size=2g` or larger) and raise `QAXON_SHM_MAX_SLOT_MB` so the large
topics stay in RAM.

Before expecting the fallback path, make sure the launch shell actually loads a
build that contains it. Rebuilding does not affect already-running nodes, and
multiple workspaces can leave an older `librmw_qaxon.so` earlier in
`LD_LIBRARY_PATH`. From the same shell/container that launches ROS:

```bash
source /opt/ros/<distro>/setup.bash
source /path/to/the/new/install/setup.bash
ros2 pkg prefix rmw_qaxon
strings "$(ros2 pkg prefix rmw_qaxon)/lib/librmw_qaxon.so" | grep QAXON_SHM_FALLBACK_DIR
```

The `strings` command must print a line. If it prints nothing, that node is
still using the pre-fallback library. Check every discovered copy:

```bash
find /home /opt -name librmw_qaxon.so -printf '%TY-%Tm-%Td %TH:%TM %p\n' 2>/dev/null
```

Restart every node after rebuilding; a running process keeps its old library
mapped. Also verify that no earlier `source .../setup.bash` for another QAXON
workspace comes later in the launch script and overrides the new prefix.

If allocation still fails:

- remove stale segments from a crashed run (`pkill -x qaxon_daemon`,
  `pkill -x qaxon_broker`, `rm -f /dev/shm/qaxon_*`,
  `rm -rf "/tmp/qaxon_shm-$(id -u)"`, `/tmp/qaxon_daemon.pid`);
- check that the fallback directory and `/tmp` have free space; set
  `QAXON_SHM_FALLBACK_DIR` to a larger filesystem if necessary;
- lower `QAXON_RING_BUFFER_SIZE_MB` and/or `QAXON_SERVICE_MAX_MESSAGE_SIZE`;
- only raise `QAXON_MAX_MESSAGE_SIZE` for topics that actually need huge
  payloads; it no longer affects service rings.

`rcl_interfaces` parameter services now use 64 KiB slots with a two-slot floor,
and ordinary services use 32 KiB slots with a four-slot floor. Previously every
parameter service could reserve about 4 MiB and every unknown service about
16 MiB, which exhausted typical `/dev/shm` allocations during bringup.

## Gateway and broker

With the default `QAXON_GATEWAY=1`, sessions only touch shared memory. The
daemon starts one `qaxon_broker` per host once a compatible peer appears, and
the broker keeps one QUIC data connection per remote host. The daemon keeps its
own QUIC connection for graph synchronization, so a host pair has one control
connection and one data connection.

Useful behavior to remember:

- A local-only host never needs a broker.
- Run the daemon at user login instead of paying the first-call startup cost:
  install `share/rmw_qaxon/systemd/user/qaxon-daemon.service` under
  `~/.config/systemd/user/`, put
  `QAXON_DAEMON_PATH=/opt/ros/<distro>/lib/rmw_qaxon/qaxon_daemon` in
  `~/.config/qaxon/daemon.env`, then `systemctl --user enable --now qaxon-daemon`.
  The service is a convenience; session watchdogs still recover a daemon that
  crashes outside systemd. The unit enables process hardening, capability
  dropping, seccomp, namespace/address-family restrictions, and an empty
  capability bounding set.
- For a dedicated system account install
  `share/rmw_qaxon/systemd/system/qaxon-daemon.system.service` as
  `qaxon-daemon.service`, create a `qaxon` service account with
  `useradd --system --home-dir /var/lib/qaxon --shell /usr/sbin/nologin qaxon`,
  place mode-`0600` environment/keystore configuration under `/etc/qaxon` or
  `/var/lib/qaxon`, and set `QAXON_DAEMON_PID_FILE` consistently for sessions if
  you override the default. Give each interacting ROS/QAXON session a distinct
  UID or OS sandbox when same-UID isolation is required.
- A crashed daemon is respawned by a session watchdog. The replacement reuses
  the existing discovery segment, so live node registrations and topic/service
  rings survive; a replacement broker reattaches those rings and peers update
  the host's broker endpoint. Deleting the discovery segment while nodes are
  live still requires restarting those nodes.
- The broker attaches only to rings that a session already created; it never
  creates or replaces a shared-memory segment.
- `QAXON_BROKER_PORT=0` advertises an ephemeral port. For firewalled or NATed
  deployments set a fixed port and allow it in both directions.
- `QAXON_ADVERTISE_ADDRS` controls the addresses the broker advertises. The
  daemon also learns the peer address from the HELLO source.
- `QAXON_BROKER_PEERS` is only needed when daemon discovery cannot exchange
  broker endpoints; `QAXON_DAEMON_PEERS` is usually sufficient.
- The broker inherits `ROS_DOMAIN_ID`, `QAXON_SECURITY_MODE`,
  `QAXON_QUIC_CIPHER`, `QAXON_QKD_KEY_MODE`, and the daemon's QKD profile.

## QKD variables

A build made with `-DQAXON_QKD_ROLE=1` or `2` installs the corresponding beta
profile, so manual QKD variables are normally unnecessary for beta testing.
Setting any of `QAXON_QKD_KME_BASE_URL`, `QAXON_QKD_LOCAL_SAE_ID`,
`QAXON_QKD_CA_CERT`, `QAXON_QKD_CLIENT_CERT`, or `QAXON_QKD_CLIENT_KEY` disables
profile lookup and selects the explicit configuration, which then requires the
complete KME/SAE set and validates the SAE certificate CN/expiry/key match and
strict `0600` private-key ownership/mode. Production profile directories
(`production=true`, `kme_base_url`, `local_sae_id`, `ca_cert`, `client_cert`,
`client_key`) are created by `qaxon_qkd_provision`; the bundled beta profile is
marked `simulator_only` and rejected by `QAXON_QKD_REQUIRE_PRODUCTION=1`, which
also rejects insecure-HTTP, shared-HMAC, and unauthenticated control settings.
QKD TLS 1.3 uses `psk_dhe_ke` with an ephemeral hybrid X25519+ML-KEM-768 key
share for forward secrecy. Pre-session UDP control datagrams use the v2
`\x9aQKDCTL2` scalar envelope (timestamp + 16-byte nonce) with default-on
persistent replay storage. Production profiles require TLS-signed control
datagrams or per-sender `QAXON_QKD_CONTROL_PEER_KEYS_FILE` HMAC keys; the shared
`QAXON_QKD_CONTROL_KEY_FILE` + `QAXON_QKD_CONTROL_ALLOWED_SENDERS` mode and
`QAXON_QKD_ALLOW_UNAUTHENTICATED_CONTROL=1` are simulator-only. KME SAE
CA/certificate/key rotations are watched with inotify and rebuild the HTTPS
client immediately; invalid replacements fail closed.

| Variable | Default | Description |
| --- | --- | --- |
| `QAXON_QKD_KME_BASE_URL` | selected profile | Local KME URL ending at `/api/v1/keys`. |
| `QAXON_QKD_LOCAL_SAE_ID` | selected profile | SAE identity represented by this host. |
| `QAXON_QKD_PEER_SAE_ID` | discovered | Remote SAE fallback for static-peer deployments. |
| `QAXON_QKD_CA_CERT` | selected profile | PEM CA certificate used to verify the KME. |
| `QAXON_QKD_CLIENT_CERT` | selected profile | PEM client certificate for KME mutual TLS. |
| `QAXON_QKD_CLIENT_KEY` | selected profile | Private key matching the KME client certificate. |
| `QAXON_QKD_PROFILE_DIR` | automatic | Restricts profile lookup to this directory; Qaxon otherwise checks `$HOME/.config/qaxon/qkd`, the ROS package installation, and the daemon executable's prefix. |
| `QAXON_QKD_KEY_MODE` | `messages10` | `session` uses the daemon-pair key for QUIC only; `messages10` also applies the per-message AEAD envelope and rotates the KME key every 10 outgoing messages. All hosts must agree. |
| `QAXON_QKD_REQUEST_TIMEOUT_MS` | `3000` | KME HTTPS timeout, clamped to 100-60000 ms. |
| `QAXON_QKD_MAX_IN_FLIGHT` | `4` | Maximum concurrent KME requests per process, clamped to 1-32. Set to `1` for low-rate simulators. |
| `QAXON_QKD_ALLOW_INSECURE_HTTP` | `false` | Allows HTTP only for isolated local tests. `https` normally requires the CA, client certificate, and client key. |
| `QAXON_QKD_CONTROL_KEY_FILE` | — | Shared HMAC-SHA256 key file (mode `0600`, >=16 bytes) for beta/insecure-HTTP simulator deployments only when TLS credentials are unavailable; shared HMAC keys are rejected in production QKD profiles (use per-sender keys or TLS signing). Control envelopes use v2 magic `\x9aQKDCTL2` with a timestamp and 16-byte nonce; v1/unsigned envelopes are rejected unless the simulator opt-out is enabled. |
| `QAXON_QKD_CONTROL_ALLOWED_SENDERS` / `QAXON_QKD_CONTROL_MAX_SKEW_SECS` | — / `300` | Required peer daemon-ID allow-list when using a shared HMAC key, and accepted timestamp skew window (clamped `30..3600`). |
| `QAXON_QKD_CONTROL_PEER_KEYS_FILE` | — | `0600` per-sender HMAC key map (`<daemon_id> <hex-key>` per line, >=16-byte keys). When configured, sender IDs are cryptographically bound to their own key (no shared-key allow-list needed) and encoding requires the local sender's key. Required for HMAC control authentication in production profiles. |
| `QAXON_QKD_CONTROL_REPLAY_FILE` | `$XDG_RUNTIME_DIR/qaxon-qkd-control-replay-<uid>` or `/tmp/qaxon-qkd-<uid>/control-replay` | Persistent nonce replay journal (mode `0600`, pruned/compacted under flock, bounded to 16384 entries) enabled by default so captured control datagrams cannot replay across daemon restarts; a private `0700` parent directory is created when needed. Startup validates the replay parent. |
| `QAXON_QKD_ALLOW_UNAUTHENTICATED_CONTROL` | `false` | Explicit simulator-only opt-out for unauthenticated QKD control datagrams; production profiles and `QAXON_QKD_REQUIRE_PRODUCTION=1` reject it. |
| `QAXON_QKD_REQUIRE_PRODUCTION` | `false` | `1` rejects the bundled QuKayDee beta simulator profile and insecure-HTTP config, enforces per-sender HMAC keys (or TLS control signing), persistent replay storage, and rejects unauthenticated control opt-outs. Explicit HTTPS/production profile configurations enable these production controls by default. |

See [`QKD.md`](../security/QKD.md) for deployment and [`CRYPTOGRAPHY.md`](../security/CRYPTOGRAPHY.md)
for the trust boundaries.

## Advanced and test overrides

These are intended for isolated tests and diagnostics. Changing them without
matching every communicating host isolates that host.

| Variable | Default | Description |
| --- | --- | --- |
| `QAXON_DAEMON_SHM` | `/qaxon_daemon` | Discovery SHM object name. |
| `QAXON_BROKER_HOSTS_SHM` | `/qaxon_broker_hosts` | Broker host-record SHM object name. |
| `QAXON_BROKER_WAKE_SHM` | `/qaxon_broker_wake` | Broker futex wake-word SHM object name. |
| `QAXON_BROKER_DEBUG` | `0` | Set to `1` for broker relay, peer, injection, and per-second send diagnostics on stderr. |
| `QAXON_BROKER_DEBUG_TOPIC` | — | Decimal topic hash to probe in the per-second broker diagnostics; only used with `QAXON_BROKER_DEBUG=1`. |
| `QAXON_OCSP_RESPONDER_CACHE_SECS` | `30` | Generated OCSP response cache lifetime; `0` disables caching. Cache entries are invalidated on CA index metadata changes and on CA/responder cert/key/chain content changes (in-process OpenSSL response builder, no CLI subprocess). |
| `QAXON_OCSP_RESPONDER_CHAIN` | — | Optional extra responder chain certificate embedded in generated OCSP responses. |
| `QAXON_OCSP_RESPONDER_RATE_LIMIT_PER_MIN` | `120` | Per-client-IP OCSP request budget in a 60-second window (clamped `1..1000000`); excess requests receive HTTP 429 with `Retry-After: 60`. |
| `QAXON_PKI_ALLOW_INSECURE_HTTP` | `false` | Test-only HTTP opt-in for `QAXON_PKI_ENROLL_URL`. |
| `QAXON_PKI_PROTOCOL` | `csr` | `csr` (direct PKCS#10 POST), `est` (RFC 7030), `acme` (ACME v2), or `scep` (RFC 8894). |
| `QAXON_PKI_CRL_FILE` | `QAXON_TLS_CRL_FILE` | Optional CRL bundle used to reject/trigger renewal of revoked host certificates. |
| `QAXON_OCSP_RESPONDER_DISABLE` | unset | Internal flag set on daemon-spawned broker processes so only the daemon binds the configured responder address. |

The daemon rejects the obsolete `QAXON_SECURITY_PROFILE`, `QAXON_ENCRYPTION_MODE`,
and `QAXON_ENCRYPTION_KEY` variables at startup instead of silently ignoring
them.

## Mixed-fleet compatibility

QAXON fails closed across incompatible peer versions and has no silent
downgrade for security-sensitive layouts. Upgrade all hosts and ROS processes
together unless a compatibility switch is explicitly listed:

| Surface | Current version / marker | Older or mismatched peer behavior |
| --- | --- | --- |
| Local SHM ring layout | `RING_LAYOUT_VERSION=8` | Rings with older (including v6/v7) or newer layout versions are rejected with `InvalidData`; recreate endpoints/rings after upgrading. |
| Daemon graph sync | `QXSYNC03` authenticated frames | Legacy unversioned frames and `QXSYNC02` (or other magic) frames are rejected before state mutation; sequence/origin checks remain mandatory. |
| QKD control envelope | v2 magic `\x9aQKDCTL2` | Older v1/unsigned envelopes are rejected as unauthenticated (unless the simulator-only `QAXON_QKD_ALLOW_UNAUTHENTICATED_CONTROL=1` opt-out is explicitly active on a beta/insecure-HTTP profile). |
| Signed discovery HELLO | `QXHAUTH1` kind-3 OCSP trailer by default when a staple is configured | Older peers that only understand kind-1 can receive legacy HELLOs only when `QAXON_TLS_HELLO_LEGACY_COMPAT=1` is set; that mode omits the OCSP trailer and is rejected by verifiers requiring OCSP. |
| Revocation push | 128-bit per-push request id header, kind-3 composite chunk/ACK support, ACK bound to request id, file format `QXRPF002` | Legacy pushes/ACKs without a request id and legacy unauthenticated `QXRPF001` push files are rejected fail-closed; restart/upgrade all daemons together. |
| OCSP responder | In-process response builder; response cache keyed by material fingerprint + index metadata | Operators no longer need/provide `QAXON_OPENSSL_BIN`; old CLI-only responder configs should remove it and configure TLS/mTLS/rate-limit controls as needed. |

## Access-control example

```bash
export QAXON_ACL_PUBLISH="/robot1/*,/diagnostics"
export QAXON_ACL_SUBSCRIBE="/robot1/*"
```

ACL globs match the ROS topic name, with a hex topic-hash fallback for topics
whose names are not yet registered. Only allow rules exist; there is no deny
list. Service endpoints use the same rules with the bare service name: a server
needs `Subscribe` (request receive) and `Publish` (response send), while a
client needs `Publish` (request send) and `Subscribe` (response receive); request
and response take/send calls re-check the ACL as well.

## Bundled rustls fork

Qaxon vendors the pinned `qaxon-rustls` fork under
`third_party/qaxon-rustls/rustls`. A normal Qaxon clone includes it; no second
clone, SSH key, or `CARGO_NET_GIT_FETCH_WITH_CLI` setting is required. The
exact fork revision and update procedure are documented in
[`THIRD_PARTY_RUSTLS.md`](../development/THIRD_PARTY_RUSTLS.md).

## Docker networking

Use at least `--shm-size=1g`. Host networking is the simplest option when a
container communicates with another physical computer:

```bash
docker run -it --rm --network host --shm-size=1g rmw_qaxon:humble
```

When bridge/NAT networking is required, publish the daemon ports (UDP `7402`
and `7403` by default) and the broker's UDP port, then set
`QAXON_ADVERTISE_ADDRS` to an address reachable by the peer. Either use host
networking or set a fixed `QAXON_BROKER_PORT` so the broker port can be
forwarded; an ephemeral broker port cannot be published reliably.

## Benchmark harness

`benchmarks/` under the repository root contains a two-container harness that
compares Qaxon's non-shared-memory path against `rmw_cyclonedds_cpp`. See
[`../benchmarks/README.md`](../../benchmarks/README.md).
