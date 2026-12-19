# QAXON security roadmap

This document is the implementation plan for moving QAXON from encrypted but
unauthenticated transport to real SROS2-compatible identity, permissions, and
enclave enforcement.

It is deliberately not a claim that SROS2 is implemented today. The current
limits are documented in [`CRYPTOGRAPHY.md`](CRYPTOGRAPHY.md) and
[`POST_QUANTUM_SECURITY.md`](POST_QUANTUM_SECURITY.md).

## Current state

- `classic` mode uses hybrid X25519+ML-KEM-768 key establishment and QUIC
  traffic protection, but the peer certificate is accepted without a trust
  anchor or pinned identity. This is encrypted transport, not an authenticated
  channel.
- `qkd` mode authenticates possession of an external PSK through the TLS
  binder. It has no independent Diffie-Hellman forward secrecy and is not a
  replacement for SROS2.
- Discovery and peer graph sync carry node names, topics, QoS, and the
  `rmw_init_options_t` enclave string, and `rmw_get_node_names_with_enclaves`
  reports it. Discovery is still unauthenticated, and enclave identity is
  informational rather than an enforced SROS2 authorization boundary.
- There are publish/subscribe ACL environment variables, but no keystore,
  governance, permissions XML, enclave certificates, or per-topic
  authorization.
- Local SHM traffic relies on the Unix account and SHM/file permissions. It is
  not encrypted.

## Goals

1. Load a standard `ros2 security` keystore and carry the enclave identity
   through `rmw_init_options`, sessions, discovery, and broker handshakes.
2. Authenticate peers with mutual TLS 1.3 and fail closed when trust material is
   missing or invalid.
3. Enforce SROS2 permissions for publishers, subscriptions, services, actions,
   and graph queries.
4. Authenticate discovery and graph sync so a rogue daemon cannot inject nodes,
   topics, or matches.
5. Preserve the current performance profile for authenticated local links and
   make the security mode visible in diagnostics.

## Non-goals

- Do not claim local SHM is encrypted. It remains protected by host isolation,
  user permissions, and enclave-aware access checks.
- Do not claim QKD replaces SROS2 identity or permissions.
- Do not implement a partial permissions parser that accepts an XML file but
  does not enforce it.
- Do not silently fall back to the unauthenticated self-signed verifier when a
  CA or keystore is configured.

## Milestones

### 0. Threat model and claim matrix

Write down the trust boundaries and the exact claims per mode before changing
code:

- authenticated vs unauthenticated;
- forward secrecy properties;
- local SHM vs remote QUIC/TCP;
- broker, daemon, and direct-session identities;
- what happens after certificate, CA, or enclave revocation.

Exit criterion: `CRYPTOGRAPHY.md` has one table per mode with supported and
unsupported claims, and the test plan maps every claim to a negative test.

### 1. Authenticated mutual TLS (first shippable step)

This is useful even before full SROS2 permissions: it removes the active MITM
gap for deployments that provide their own PKI.

Configuration:

| Variable | Purpose |
| --- | --- |
| `QAXON_TLS_CA_FILE` | PEM CA bundle used to verify peers. |
| `QAXON_TLS_CERT_FILE` | PEM certificate chain for this host/process. |
| `QAXON_TLS_KEY_FILE` | PEM private key for this host/process. |
| `QAXON_TLS_SERVER_NAME` | Expected SAN/name used by clients (default `qaxon`). |

Behavior:

- If `QAXON_TLS_CA_FILE` is unset, keep the current zero-config behavior and
  document it as unauthenticated.
- If it is set, require all three of CA, certificate, and key. Start-fail with a
  clear error if any is missing.
- QUIC and TCP/TLS servers verify client certificates against the CA.
- QUIC and TCP/TLS clients verify the server name against the CA.
- Broker, daemon, bulk, direct-session, and per-process legacy paths all use the
  same credential loader; no path may fall back to
  `SkipServerVerification`.
- QKD mode keeps its external-PSK handshake and uses the same certificate
  identity where TLS certificates are still present.

Tests:

- valid CA/server/client round trip on QUIC and TCP/TLS;
- wrong CA, wrong server name, expired cert, missing client cert, and a client
  cert signed by a different CA all reject;
- a broker with CA configured cannot connect to a peer without client auth;
- `QAXON_TLS_CA_FILE` with missing cert/key fails at startup, not at first use.

### 2. Enclave identity propagation

Status: identity propagation through `rmw_init_options`, SHM discovery, peer
graph sync, and `rmw_get_node_names_with_enclaves` is implemented; enclave
authorization enforcement remains part of the permissions work below.

- Read the enclave from `rmw_init_options_t` in `rmw_init`.
- Store it in the session and include it in the local discovery node entry.
- Add an enclave field to the discovery/SHM node record and the peer-sync wire
  format. This is a gateway protocol change; gate it with a version/capability
  bump and reject mixed peers that cannot carry identity.
- Return the real enclave from `rmw_get_node_names_with_enclaves`.
- Include the enclave in broker HELLO and graph-sync records.

Tests:

- two nodes in different enclaves report different enclave strings locally and
  across hosts;
- a daemon restart preserves the enclave;
- a mixed-version peer is rejected or degrades to an explicit unauthenticated
  capability, never silently.

### 3. Keystore, governance, and permissions

- Parse the standard SROS2 keystore layout and permissions XML.
- Load governance and permissions per enclave at `rmw_init`.
- Enforce permissions at endpoint creation:
  - publish/subscribe topic globs and types;
  - service server/client names and request/response types;
  - action goal/result/feedback topics;
  - parameter and built-in topics where the policy allows them.
- Filter graph responses so a node cannot discover an endpoint it is not
  allowed to use.
- Enforce permissions again in the broker; the broker must not relay a sample
  between enclaves that are not authorized just because both endpoints exist.
- Local SHM: require the ring creator and every attaching endpoint to pass the
  enclave permission check. Unix UID alone is not sufficient for
  same-user-different-enclave isolation.
- Replace or layer the existing `QAXON_ACL_PUBLISH` / `QAXON_ACL_SUBSCRIBE`
  variables on top of the permission engine.

Tests:

- allowed publish/subscribe/service/action works;
- denied endpoint creation returns `RMW_RET_UNAUTHORIZED`;
- a denied graph query does not reveal the endpoint;
- a broker cannot relay an unauthorized cross-host topic;
- a process cannot attach to another enclave's ring by guessing the name;
- malformed permissions fail closed.

### 4. Authenticated discovery and graph sync

- Bind daemon HELLO and peer sync to the authenticated identity.
- Sign or MAC graph-sync records, or carry them only over the authenticated
  channel with replay protection.
- Reject a graph entry whose origin identity does not match the connection.
- Add replay windows and sequence numbers to graph sync.
- Add an audit event for rejected peers, graph entries, and permission checks.

### 5. Post-quantum identity

Key establishment is already hybrid in classic mode. Add an optional
post-quantum signature to the identity layer:

- ML-DSA or a composite certificate for peer authentication; or
- a pinned public-key verifier for constrained deployments.

Keep the hybrid KEX. QKD remains an additive key-establishment option, not a
replacement for certificate identity or permissions.

## Compatibility and rollout

- Security is a protocol/ABI change. Bundle it with the capability negotiation
  work so mixed-version peers fail explicitly rather than silently.
- Keep the zero-config unauthenticated mode for local experiments, but make it
  an explicit `QAXON_SECURITY_MODE=classic` behavior with a startup warning when
  no trust material is configured.
- Provide a `ros2 security`-compatible keystore generator wrapper and document
  how to mount the keystore into containers.
- Do not enable authenticated mode by default until the SROS2 demo and negative
  tests pass on every supported distro.

## Why this is worth doing

- It closes the active MITM gap in classic mode.
- It makes `ros2 security` deployments possible without changing application
  code.
- It turns the current topic ACL environment variables into a real, reviewable
  permission model.
- It gives the broker and discovery the identity they need to make safe relay
  decisions in multi-tenant fleets.

## What not to claim until all of this lands

Do not describe QAXON as SROS2-compatible, authenticated, or permission-enforcing
until the keystore, mutual authentication, enclave propagation, permissions, and
their negative tests are all present. Encrypted transport alone is not
authentication, and QKD is not an authorization system.
