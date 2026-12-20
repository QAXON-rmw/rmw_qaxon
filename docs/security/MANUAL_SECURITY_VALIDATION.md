# Manual validation of classic and QKD modes

This procedure makes the selected QAXON security mode, SAE identity, KME
authentication, QKD negotiation, QUIC connection, and ROS message delivery
visible in the terminal.

## What the script proves

For `classic`, a successful two-host run shows:

- `qaxon_daemon: security mode classic`;
- with `ROS_SECURITY_KEYSTORE` or `QAXON_TLS_*` configured, mutual-TLS peer
  authentication and certificate-derived daemon identity (otherwise a startup
  warning identifies unauthenticated zero-config classic mode);
- discovery of the remote QAXON daemon;
- a successful daemon-to-daemon QUIC connection;
- the daemon spawning `qaxon_broker` (gateway mode is the default);
- ROS messages arriving at the remote listener.

For `qkd`, it additionally shows:

- the installed SAE role;
- successful mutual-TLS authentication to the QuKayDee KME;
- `QKD session ... established` or `imported QKD key`;
- a successful QUIC connection after QKD key negotiation;
- the broker relaying the remote data path.

Receiving messages on one PC alone is not proof of the remote security path:
same-host QAXON traffic uses shared memory. Use two physical hosts for the
end-to-end checks below.

Gateway mode is the default. If you need to compare with the legacy path,
`QAXON_GATEWAY=0` selects per-process QUIC endpoints, but gateway-on and
gateway-off hosts do not interoperate. Rebuild/restart both endpoints with the
same choice before running the test.

## 1. Build the required variant

### Normal classic build

```bash
cd "$HOME/qaxon_ws"
colcon build --packages-select rmw_qaxon
```

This installs no SAE identity. `classic` is QAXON's runtime default.

### QKD host 1

```bash
cd "$HOME/qaxon_ws"
colcon build --packages-select rmw_qaxon \
  --cmake-args -DQAXON_QKD_ROLE=1
```

### QKD host 2

```bash
cd "$HOME/qaxon_ws"
colcon build --packages-select rmw_qaxon \
  --cmake-args -DQAXON_QKD_ROLE=2
```

## 2. Prepare both terminals

Run this on both machines:

```bash
source /opt/ros/humble/setup.bash
source "$HOME/qaxon_ws/install/setup.bash"
cd "$HOME/qaxon_ws/src/rmw_qaxon"
```

If the repository itself is the colcon workspace (for example
`$HOME/rmw_qaxon/install/setup.bash` exists), the validation script can load
that local installation automatically. Sourcing it explicitly is still useful
for normal `ros2` commands outside the script.

Use the same `ROS_DOMAIN_ID` on both machines:

```bash
export ROS_DOMAIN_ID=90
```

The quick `startup` check uses a separate temporary port and can coexist with an
already running QAXON daemon. The `listener` and `talker` end-to-end checks
refuse to kill or reuse an existing daemon. Before those checks, stop your
current ROS nodes and then stop that daemon:

```bash
pgrep -a qaxon_daemon
pkill -x qaxon_daemon
pkill -x qaxon_broker
```

`pkill` stops every QAXON daemon/broker owned by the current user, so run it only
after closing other QAXON work. A broker is normally killed automatically when
its daemon exits; the explicit `pkill` handles a leftover process after an
unclean shutdown.

## 3. Run talker and listener together on one machine

For a visible classic demonstration with one command:

```bash
./scripts/validate_security_mode.sh classic demo
```

The script launches both ROS nodes, prints `Publishing` and `I heard`, and
finishes automatically. It can reuse an already running daemon when its mode
matches.

On a QKD build, use the installed role:

```bash
./scripts/validate_security_mode.sh qkd demo 1  # host built as SAE 1
./scripts/validate_security_mode.sh qkd demo 2  # host built as SAE 2
```

The QKD demo also verifies the installed profile and KME mutual TLS. The ROS
messages themselves use shared memory because both nodes are on one host, so
this local command is not proof of remote QKD transport or of the broker data
path.

## 4. Optional daemon-only startup checks

Check a normal/classic installation:

```bash
./scripts/validate_security_mode.sh classic startup
```

Expected evidence:

```text
[ OK ] Normal installation contains no SAE profile
qaxon_daemon: security mode classic
== STARTUP CHECK PASSED ==
```

Check QKD host 1:

```bash
./scripts/validate_security_mode.sh qkd startup 1
```

Check QKD host 2:

```bash
./scripts/validate_security_mode.sh qkd startup 2
```

Expected QKD evidence includes:

```text
[ OK ] Installed profile: SAE 1
[ OK ] KME accepted the SAE certificate over mutual TLS
qaxon_daemon: QKD mode enabled for SAE sae-1
qaxon_daemon: security mode qkd
== STARTUP CHECK PASSED ==
```

The SAE number is `2` on the second host.

## 5. End-to-end classic test

Start the listener on the first host:

```bash
./scripts/validate_security_mode.sh classic listener
```

Within 60 seconds, start the talker on the second host:

```bash
./scripts/validate_security_mode.sh classic talker
```

The listener must finish with:

```text
[ OK ] Remote QAXON daemon discovered
[ OK ] Daemon-to-daemon QUIC connection established
[ OK ] Listener received ROS messages from the remote host
== END-TO-END classic TEST PASSED ==
```

In the daemon log, the default gateway path also shows a supervised broker:

```text
qaxon_daemon: spawned qaxon_broker
qaxon_broker: daemon <id> listening on 0.0.0.0:<port>
```

The broker's UDP port is ephemeral unless `QAXON_BROKER_PORT` is set, so allow
it through the firewall or set a fixed port on both hosts.

## 5b. Local SROS2 keystore, permissions, and mTLS validation

The automated single-host check generates a real `ros2 security` keystore and
verifies the full local security path:

```bash
source /opt/ros/${ROS_DISTRO}/setup.bash
source install/setup.bash
./.github/scripts/security_test.sh
```

Expected final line:

```text
== all rmw_qaxon security tests passed ==
```

The script checks:

- signed `governance.xml`/`permissions.p7s` loading for `/talker`, `/listener`,
  and `/restricted` enclaves;
- permitted cross-enclave publish/subscribe and service request/reply using
  per-enclave certificates and HKDF-derived SHM keys;
- denied endpoint creation for unauthorized topics and graph filtering that
  hides unauthorized endpoints;
- tampered `permissions.xml`, missing `permissions.p7s`, `QAXON_TLS_CA_FILE`
  without cert/key, and malformed `QAXON_TLS_PINNED_SHA256` all fail closed;
- encrypted creator/slot SHM metadata and per-enclave key discovery are covered
  by `security_env`/Rust unit tests, and inotify TLS/keystore reload,
  delta-CRL/OCSP, hosted OCSP responder, signed revocation push, PKI
  enrollment/renewal, external HSM signer, composite ML-DSA, periodic
  reauthentication, and authenticated discovery HELLOs by `security_tls`.

For an explicit-certificate deployment without a keystore, set the same
variables on every host and enclave process:

```bash
export QAXON_TLS_CA_FILE=/path/to/ca.pem
export QAXON_TLS_CERT_FILE=/path/to/host.crt
export QAXON_TLS_KEY_FILE=/path/to/host.key
export QAXON_TLS_SERVER_NAME=qaxon
# Optional leaf pins, or pinned-only mode without QAXON_TLS_CA_FILE:
# export QAXON_TLS_PINNED_SHA256=sha256:<64 hex chars>
```

A mismatched CA, wrong server name, expired certificate, missing client
certificate, or mismatched pin must fail the QUIC/TCP connection and emit a
`peer_rejected` audit event when `QAXON_AUDIT_LOG` is set. Add revocation and
rotation settings as needed:

```bash
# PEM bundle or DER CRL covering every non-root certificate in the peer chain
export QAXON_TLS_CRL_FILE=/path/to/crl.pem
# Server-side DER OCSP staple for this host's leaf certificate
export QAXON_TLS_OCSP_RESPONSE_FILE=/path/to/this-host.ocsp.der
# Client-side requirement that servers staple a valid OCSP response
export QAXON_TLS_REQUIRE_OCSP=1
# Optional online CRL distribution-point / AIA OCSP fetching (cached)
export QAXON_TLS_ONLINE_REVOCATION=1
export QAXON_TLS_REVOCATION_CACHE_SECS=300
# Optional private/loopback responder opt-in (SSRF guard is on by default)
# export QAXON_TLS_REVOCATION_ALLOW_PRIVATE=1
# Optional periodic forced reauthentication (default 300 s; 0 disables)
export QAXON_TLS_REAUTH_INTERVAL_SECS=300
```

External HSM/TPM/PKCS#11 bridges can replace the on-disk private key:

```bash
export QAXON_TLS_CA_FILE=/path/to/ca.pem
export QAXON_TLS_CERT_FILE=/path/to/host.crt
export QAXON_TLS_KEY_PROVIDER=hsm   # or tpm/pkcs11/external
export QAXON_EXTERNAL_SIGNER_CMD=/path/to/hsm-bridge
# Or native PKCS#11:
# export QAXON_TLS_KEY_PROVIDER=pkcs11
# export QAXON_PKCS11_MODULE=/usr/lib/.../libpkcs11.so
# export QAXON_PKCS11_KEY_LABEL=qaxon-host
# export QAXON_PKCS11_PIN_FILE=$HOME/.config/qaxon/pkcs11.pin
# never set QAXON_TLS_KEY_FILE in this mode
```

The bridge receives `sign <scheme>` and raw message bytes on stdin and returns
the raw signature on stdout; QAXON self-tests it against the certificate at
startup. Optional composite ML-DSA-65 control signatures use
`QAXON_PQ_SIGNING_KEY_FILE` and a pinned `QAXON_PQ_TRUST_FILE`; set
`QAXON_PQ_REQUIRE=1` to reject classical-only control messages. Hosted OCSP
uses `QAXON_OCSP_RESPONDER_LISTEN` plus the CA/cert/key/index variables;
private-PKI renewal uses `QAXON_PKI_ENROLL_URL` and `QAXON_PKI_CA_FILE`.

CRL/OCSP failures, a missing required OCSP staple, or unsigned discovery HELLOs
in an mTLS deployment must reject/ignore the peer and emit audit events. TLS
listener files are content-fingerprinted and reloaded by `qaxon_daemon`,
`qaxon_broker`, and direct paths; changed/rejected reloads close tracked active
connections so peers re-authenticate, and malformed/removed reloads fail closed
for new handshakes. Keystore permissions/certificates reload similarly
(`QAXON_SECURITY_RELOAD_MS`, default 250 ms); cert/key errors fail only the
affected enclave while governance/permissions/signature errors fail globally.

The Rust `security_tls` integration test exercises these handshakes,
inotify/periodic reload, delta-CRL/OCSP/hosted responder/push revocation, PKI
enrollment/renewal, external signer, composite ML-DSA, and direct/enclave
identity cases in-process;
the single-host script does not exercise cross-host broker connections because
same-host traffic uses SHM. For a privileged two-host check in isolated
network/mount/IPC namespaces, run:

```bash
source /opt/ros/${ROS_DISTRO}/setup.bash
source install/setup.bash
QAXON_TWO_HOST_FUNCTIONAL=1 .github/scripts/functional_test.sh
./.github/scripts/two_host_security_test.sh
```

The first creates two namespaces joined by a veth pair and validates cross-host
broker relay plus QoS filtering. The second generates a per-host CA, signed
certificates, CRL, and stapled OCSP responses, validates cross-host mTLS broker
relay with `QAXON_TLS_REQUIRE_OCSP=1`, and checks that an unsigned discovery
HELLO is rejected and audited. Both require `unshare`/`nsenter`/`ip` and
`CAP_SYS_ADMIN` (for example `docker run --privileged` with the workspace
mounted and built).

## 6. End-to-end QKD test

Pre-session QKD control datagrams are authenticated by default. Production
profiles require TLS credentials (QAXON signs control datagrams with its
certificate) or per-sender `QAXON_QKD_CONTROL_PEER_KEYS_FILE` keys on both
hosts; persistent replay storage is enabled by default. The bundled beta
profile is `simulator_only`; on that demo it may use shared
`QAXON_QKD_CONTROL_KEY_FILE` (`0600`, at least 16 random bytes) plus
`QAXON_QKD_CONTROL_ALLOWED_SENDERS` (both peer daemon IDs), or the validation
script sets `QAXON_QKD_ALLOW_UNAUTHENTICATED_CONTROL=1` when no key file is
supplied. For a production SAE profile use `qaxon_qkd_provision` and
`QAXON_QKD_REQUIRE_PRODUCTION=1`; all hosts must run the same v2 control,
`QXSYNC03`, layout v8, and revocation-push revision because mixed versions fail
closed.

The first host must have been built with `QAXON_QKD_ROLE=1`; run:

```bash
./scripts/validate_security_mode.sh qkd listener 1
```

Within 60 seconds, on the host built with `QAXON_QKD_ROLE=2`, run:

```bash
./scripts/validate_security_mode.sh qkd talker 2
```

Both terminals must show:

```text
[ OK ] KME accepted the SAE certificate over mutual TLS
[ OK ] Remote QAXON daemon discovered
[ OK ] Daemon-to-daemon QUIC connection established
[ OK ] QKD key was negotiated through the KME flow
== END-TO-END qkd TEST PASSED ==
```

The message itself still crosses the `qaxon_broker` data connection. In
`messages10` mode the broker also seals and opens the per-message QKD envelope;
in `session` mode QUIC carries the payload with no extra envelope.

The daemon log also contains one side of the key exchange:

```text
qaxon_daemon: QKD session ... established with daemon ...
```

or:

```text
qaxon_daemon: imported QKD key ... for daemon ...
```

Only the public `key_ID` is printed; the QKD key itself is never logged.

## 7. Networks without multicast discovery

By default, QAXON uses multicast `239.255.0.2:7403` and daemon UDP port `7402`.
If multicast is blocked, specify the other host's reachable IP on both
machines. `QAXON_DAEMON_PEERS` requires a `host:port` entry, but the port is only
used by the parser: HELLO is sent to `QAXON_DAEMON_MULTICAST_PORT` (default
`7403`). The daemon then uses the QUIC port advertised in the HELLO.

Also allow the broker's UDP port in gateway mode. It is ephemeral unless you
set `QAXON_BROKER_PORT`; set the same fixed port on both hosts for a firewalled
or NATed deployment.

First host, where the second host is `192.168.1.22`:

```bash
QAXON_TEST_PEER=192.168.1.22:7403 \
  ./scripts/validate_security_mode.sh qkd listener 1
```

Second host, where the first host is `192.168.1.21`:

```bash
QAXON_TEST_PEER=192.168.1.21:7403 \
  ./scripts/validate_security_mode.sh qkd talker 2
```

Replace the addresses with the real host addresses. The same option works for
the classic test. In QKD mode the script also assigns the expected remote SAE
automatically (`sae-2` from host 1 and `sae-1` from host 2); no additional QKD
environment variable is required.

## 8. Negative tests

These checks demonstrate fail-closed behavior.

### QKD requested from a normal build

On a normal build with no SAE:

```bash
./scripts/validate_security_mode.sh qkd startup 1
```

Expected result:

```text
[FAIL] No installed QKD profile. Run: cd ... && colcon build --packages-select rmw_qaxon --cmake-args -DQAXON_QKD_ROLE=1
```

### Wrong SAE selected

On a host compiled with role 1:

```bash
./scripts/validate_security_mode.sh qkd startup 2
```

Expected result:

```text
[FAIL] This installation contains SAE 1, not SAE 2
```

### Mismatched modes

Run `classic listener` on one host and `qkd talker 2` on the other. QAXON must
log an incompatible security profile and the script must fail without reporting
a QUIC/QKD end-to-end success. This demonstrates that QKD does not silently
fall back to classic.

## Logs and troubleshooting

Each run prints the directory containing its complete logs, for example:

```text
/tmp/qaxon-security-qkd.ABC123/daemon.log
/tmp/qaxon-security-qkd.ABC123/listener.log
```

The broker inherits the daemon's stderr, so its `spawned qaxon_broker` and
`qaxon_broker: daemon ... listening` lines appear in `daemon.log`. For more
detail set `QAXON_BROKER_DEBUG=1` and keep the daemon in `--foreground` mode.

Common causes of failure:

- the workspace was not sourced after rebuilding;
- both hosts were built with the same SAE;
- an old `qaxon_daemon` is still running;
- different `ROS_DOMAIN_ID` values are in use;
- UDP ports `7402` or `7403` are blocked;
- the broker's UDP port is blocked (set `QAXON_BROKER_PORT` and allow it);
- multicast is unavailable and `QAXON_TEST_PEER` was not set;
- one host runs `QAXON_GATEWAY=0` and the other uses the default gateway mode;
- the QuKayDee account, certificates, or key stream have expired.
