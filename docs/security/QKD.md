# Native QKD Mode

## Purpose

QKD mode replaces the classic certificate-authenticated key exchange with a
daemon-pair key from the KME used as a TLS 1.3 external PSK, combined with an
ephemeral hybrid X25519+ML-KEM-768 key share (`psk_dhe_ke`) for forward
secrecy. `session` uses that exchange only and lets QUIC derive its traffic
keys. `messages10` additionally seals every remote ROS message in an AEAD
envelope and rotates its KME key after 10 outgoing messages. QKD bytes are
never sent on the wire and are not used as a one-time pad.

In the default gateway mode (`QAXON_GATEWAY=1`), the daemon establishes the
bootstrap key and `qaxon_broker` applies the `messages10` envelope for cross-host
data. In legacy `QAXON_GATEWAY=0` mode each session applies its own envelope.
Both variants share the same `/qaxon_qkd_keys` store and the same KME/SAE
configuration.

## Beta build for two hosts

The repository includes the two QuKayDee identities used by the beta test, but
neither identity is selected by default. A normal build:

```bash
colcon build --packages-select rmw_qaxon
```

installs no SAE profile. QAXON consequently starts in its default `classic`
mode, and requesting `qkd` fails closed unless another profile or explicit QKD
configuration is available.

For a two-machine QKD beta test, compile the first host with:

```bash
colcon build --packages-select rmw_qaxon \
  --cmake-args -DQAXON_QKD_ROLE=1
```

Compile the second host with:

```bash
colcon build --packages-select rmw_qaxon \
  --cmake-args -DQAXON_QKD_ROLE=2
```

After sourcing each workspace, select QKD with:

```bash
export RMW_IMPLEMENTATION=rmw_qaxon
export QAXON_SECURITY_MODE=qkd
export QAXON_QKD_KEY_MODE=messages10
```

The bundled beta profile is marked `simulator_only` and is a test fixture, not
production identity. Pre-session key-announcement/ACK/error UDP control
datagrams require authentication: configure TLS credentials so QAXON signs
control datagrams with its certificate (and optional ML-DSA composite key), or
(in production profiles) configure per-sender
`QAXON_QKD_CONTROL_PEER_KEYS_FILE` keys. The shared
`QAXON_QKD_CONTROL_KEY_FILE` (mode `0600`, at least 16 bytes) **and**
`QAXON_QKD_CONTROL_ALLOWED_SENDERS` pair is accepted only on the beta or
insecure-HTTP simulator profiles; production validation rejects shared HMAC
keys. Control envelopes use v2 magic `\x9aQKDCTL2` with a timestamp plus
16-byte random nonce; receivers enforce a freshness window
(`QAXON_QKD_CONTROL_MAX_SKEW_SECS`, default 300 seconds) and replay protection.
Persistent replay storage is enabled by default at
`$XDG_RUNTIME_DIR/qaxon-qkd-control-replay-<uid>` (or
`/tmp/qaxon-qkd-<uid>/control-replay`) and can be overridden with
`QAXON_QKD_CONTROL_REPLAY_FILE`; legacy v1/unsigned envelopes are rejected
outside the explicit simulator opt-out. SAE certificates must chain to the
configured QKD CA and carry `id-kp-clientAuth` EKU; production profile
provisioning enforces strict `0600` key permissions. TLS 1.3 external PSKs
require `psk_dhe_ke` with the hybrid X25519+ML-KEM-768 group; there is no
legacy `psk_ke` fallback. SAE CA/certificate/key changes are watched via
inotify and reload the KME HTTPS client immediately, failing closed on invalid
replacements. For the bundled simulator demo only,
`QAXON_QKD_ALLOW_UNAUTHENTICATED_CONTROL=1` is an explicit opt-out;
`QAXON_QKD_REQUIRE_PRODUCTION=1` rejects the bundled profile, insecure-HTTP
configuration, shared HMAC keys, and unauthenticated control settings.

Or select the standard mode with:

```bash
export RMW_IMPLEMENTATION=rmw_qaxon
export QAXON_SECURITY_MODE=classic
```

Changing mode requires restarting the QAXON nodes and daemon. All communicating
hosts must use the same mode, QKD key strategy, traffic cipher, and gateway
version. There is no negotiation for the key strategy: a `messages10` sender
wraps frames that a `session` receiver does not unwrap.

On one ordinary host, all ROS processes share one QAXON daemon and local topic
traffic uses the shared-memory ring. That path has no peer SAE and therefore
does not consume a QKD message key. The QKD role (`QAXON_QKD_ROLE=1` or `2`)
identifies the SAE/KME profile used by a daemon when it talks to a *different*
daemon. To exercise both roles on one physical machine, run two isolated
containers/IPC namespaces (or two separate hosts) with one profile in each;
two daemons cannot share the same QKD store.

The selected build profile is installed under `share/rmw_qaxon/qkd`. QAXON
discovers it from the sourced ROS/colcon prefix or from `QAXON_DAEMON_PATH`;
the daemon can also resolve it relative to its installed executable. No KME
URL, SAE ID, or certificate-path variable is needed at runtime. The profiles
are intentionally limited to `sae-1`/`kme-1` and `sae-2`/`kme-2` on the
configured QuKayDee beta account.

These bundled simulator credentials prioritize rapid beta deployment over
identity secrecy. They must be replaced for production or for any evaluation
whose authentication claim assumes an SAE private key known only to one host.
Use `qaxon_qkd_provision --output-dir DIR --kme-url URL --sae-id ID --ca-cert
CA.pem --client-cert SAE.crt --client-key SAE.key` to create a validated
production profile directory with `0600` private key and a `production=true`
profile descriptor.

## Custom or production deployment

Each host needs an ETSI GS QKD 014 KME endpoint, one SAE identity, the KME CA
certificate, its SAE certificate and private key, and a key stream shared with
the peer SAE. Setting any of the explicit KME/SAE variables below disables
profile lookup and selects the complete explicit configuration:

```bash
export QAXON_SECURITY_MODE=qkd
export QAXON_QKD_KME_BASE_URL="https://kme-1.example/api/v1/keys"
export QAXON_QKD_LOCAL_SAE_ID="sae-1"
export QAXON_QKD_CA_CERT="$HOME/.config/qaxon/qkd/server-ca.crt"
export QAXON_QKD_CLIENT_CERT="$HOME/.config/qaxon/qkd/sae-1.crt"
export QAXON_QKD_CLIENT_KEY="$HOME/.config/qaxon/qkd/sae-1.key"
```

`QAXON_QKD_MAX_IN_FLIGHT` limits simultaneous KME requests per process (default
`4`, range `1..32`). Set it to `1` for low-rate API simulators. Message-key
rotation in `messages10` is fixed at 10 outgoing messages and is not
configurable. Every message receives a fresh random nonce and uses the AEAD
selected by `QAXON_QUIC_CIPHER` (ChaCha20-Poly1305 by default). Select one of the
only two supported strategies with `QAXON_QKD_KEY_MODE=session|messages10`; the
default is `messages10`.

Alternatively, `QAXON_QKD_PROFILE_DIR` may point to a directory containing
`profile`, the KME CA, and the matching SAE certificate and key. Setting
`QAXON_QKD_PROFILE_DIR` restricts lookup to that directory; if any explicit
`QAXON_QKD_KME_BASE_URL`, `QAXON_QKD_LOCAL_SAE_ID`, or certificate/key variable is
also set, the explicit configuration wins.

For gateway-mode firewalls, allow the daemon control ports (UDP `7402`/`7403`)
and the broker's UDP port. The broker uses an ephemeral port by default, so set
`QAXON_BROKER_PORT` to a fixed value and forward/allow it on both hosts when the
network is not flat.

## Establishment flow

1. Daemons discover each other and advertise `qkd` plus their SAE IDs.
2. The daemon with the lower daemon ID asks its KME for a key targeting the
   remote SAE (`enc_keys`).
3. It sends only the returned `key_ID` and its SAE ID to the peer over the
   discovery control socket.
4. The peer asks its KME for that identifier (`dec_keys`) and stores the
   matching 256-bit value.
5. The peer acknowledges the public identifier. Announcements and ACKs are
   retried through discovery heartbeats.
6. Each side derives a TLS-specific PSK with HKDF-SHA256.
7. QUIC starts a TLS 1.3 external-PSK `psk_dhe_ke` handshake carrying an
   ephemeral hybrid X25519+ML-KEM-768 key share; the server requires a matching
   key share and cannot fall back to certificate-only or classical-PSK-only.
8. The TLS binder proves that both peers hold the same KME key while the
   ephemeral share adds forward secrecy. QUIC derives unique handshake and
   1-RTT traffic keys for each connection.
9. In `messages10`, the sender requests a KME key, uses it for 10 outgoing
   message envelopes with independent nonces, and then rotates it. The receiver
   retrieves each new key with `dec_keys` before AEAD verification. In
   `session`, this application-envelope step is omitted.

The public UDP control exchange is bootstrap metadata, not a secret transport.
By default its datagrams carry an authenticated, timestamped, nonce-protected
v2 (`\x9aQKDCTL2`) envelope: TLS certificate signature (with optional composite
ML-DSA-65 trailer), or HMAC-SHA256 using per-sender
`QAXON_QKD_CONTROL_PEER_KEYS_FILE` keys in production (or the shared
`QAXON_QKD_CONTROL_KEY_FILE` + `QAXON_QKD_CONTROL_ALLOWED_SENDERS` simulator
option). Replay state is persisted by default, and unsigned, stale, replayed,
tampered, or sender-spoofed control datagrams are rejected and audited.
Spoofing cannot produce a valid TLS binder even with the simulator opt-out,
although it can cause denial of service. Mixed-version peers sending legacy v1
control envelopes fail closed and must be upgraded together with the rest of
the fleet. KME HTTPS uses mutual TLS, SAE certificate chain/EKU validation,
and remains a separate trust boundary.

## Failure behavior

QKD mode stops remote setup when:

- either KME is unavailable;
- the SAE or key-stream configuration is wrong;
- the peer does not advertise QKD mode;
- the peer cannot retrieve the announced `key_ID`;
- the TLS external-PSK identity is unknown;
- binder verification or the `psk_dhe_ke` key share fails;
- pre-session control authentication is missing or invalid.

There is no fallback to certificate-only TLS, classical-PSK-only, a file PSK,
or plaintext. If a required
message key cannot be obtained or verified, that message is rejected. The KME
is therefore intentionally on the remote publish/service path. A new
daemon-pair session still requires the bootstrap KME exchange.

QKD mode uses TLS 1.3 `psk_dhe_ke`, so recorded traffic is not compromised by
disclosure of the daemon-pair KME key alone; the ephemeral hybrid
X25519+ML-KEM-768 secret contributes independent forward secrecy. The KME, SAE
credentials, and pre-session control authentication remain trust boundaries;
the daemon-pair key should still be erased at session end. Classic mode uses
hybrid X25519+ML-KEM-768 with classical certificate authentication and can
layer optional composite ML-DSA-65 signatures over QAXON control datagrams.

## Local test KME

HTTP is accepted only when explicitly enabled:

```bash
export QAXON_QKD_ALLOW_INSECURE_HTTP=1
export QAXON_QKD_KME_BASE_URL="http://127.0.0.1:8080/api/v1/keys"
```

Use this solely for isolated automated tests. It does not represent a secure or
physical-QKD deployment.

## Security interpretation

QuKayDee and similar services reproduce KME/SAE APIs and key lifecycle but do
not turn a normal Internet link into a physical quantum channel. Claims for a
paper must distinguish:

- API-level QKD integration validated with a simulator;
- physical QKD security, which requires real QKD hardware and a justified KME
  trust model;
- post-quantum software key establishment in classic mode through ML-KEM.
