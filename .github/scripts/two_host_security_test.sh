#!/usr/bin/env bash
# Privileged two-host mTLS + CRL + stapled OCSP + authenticated HELLO +
# per-topic crypto + dynamic partitions + QAXON C-ABI tag/QoS probe test.
#
# Creates two isolated mount/IPC/network namespaces connected by a veth pair,
# gives each simulated host its own CA-signed certificate, CRL, and stapled
# OCSP response, and verifies cross-host pub/sub through qaxon_broker as well
# as rejection of an unsigned discovery HELLO.
#
# Requires CAP_SYS_ADMIN (for example a privileged container running ros:jazzy).
set -eo pipefail

: "${ROS_DISTRO:?ROS_DISTRO must be set}"
if ! command -v ros2 >/dev/null 2>&1; then
  source "/opt/ros/${ROS_DISTRO}/setup.bash"
fi
[[ -f "install/setup.bash" ]] || {
  echo "::error::install/setup.bash not found; build rmw_qaxon before running this test"
  exit 1
}
source "install/setup.bash"

for required_cmd in unshare nsenter ip mount openssl python3 timeout cc; do
  command -v "$required_cmd" >/dev/null 2>&1 ||
    { echo "::error::two-host security test requires '$required_cmd' on PATH"; exit 1; }
done

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
helper="${script_dir}/qaxon_stress_nodes.py"
log_dir="$(mktemp -d "${QAXON_TWO_HOST_LOG_ROOT:-/tmp}/qaxon_two_host_sec_logs.XXXXXX")"
cert_dir="$(mktemp -d "${QAXON_TWO_HOST_CERT_ROOT:-/var/tmp}/qaxon_two_host_certs.XXXXXX")"
holders=()
procs=()

# Return PIDs matching an exact process name whose /proc state is live.
# Containers with a non-reaping PID 1 keep killed daemons as zombies, and
# pgrep still matches those by comm.
live_pids() {
  local name="$1" pid stat state
  while read -r pid; do
    [[ -n "$pid" ]] || continue
    stat="$(cat "/proc/$pid/stat" 2>/dev/null)" || continue
    state="${stat##*) }"
    state="${state%% *}"
    if [[ "$state" != "Z" && "$state" != "X" ]]; then
      printf '%s\n' "$pid"
    fi
  done < <(pgrep -x "$name" 2>/dev/null || true)
  return 0
}

cleanup() {
  for pid in "${procs[@]:-}"; do
    kill -9 "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  for pid in "${holders[@]:-}"; do
    kill -9 "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  pkill -f "qaxon_stress_nodes.py" 2>/dev/null || true
  pkill -x qaxon_broker 2>/dev/null || true
  pkill -x qaxon_daemon 2>/dev/null || true
  if [[ "${QAXON_KEEP_TEST_ARTIFACTS:-0}" != "1" ]]; then
    rm -rf "$log_dir" "$cert_dir" 2>/dev/null || true
  else
    echo "kept test artifacts: logs=${log_dir} certs=${cert_dir}" >&2
  fi
}
trap cleanup EXIT

fail() {
  echo "::error::two-host security test failed: $1"
  echo "--- logs in ${log_dir} ---"
  for log in "$log_dir"/*.log; do
    [[ -f "$log" ]] || continue
    echo "== $(basename "$log") =="
    tail -n 40 "$log" || true
  done
  if [[ -f "${cert_dir}/audit_b.log" ]]; then
    echo "== audit_b.log =="
    tail -n 80 "${cert_dir}/audit_b.log" || true
  fi
  exit 1
}

echo "== rmw_qaxon two-host mTLS/CRL/OCSP/HELLO validation (${ROS_DISTRO}) =="

if ! unshare --mount --ipc --net true >/dev/null 2>&1; then
  echo "::error::two-host security test requires CAP_SYS_ADMIN and mount/IPC/network namespace privileges" >&2
  echo "hint: run inside a privileged Linux namespace/container, for example:" >&2
  echo "  docker run --privileged --rm -v \"$PWD\":/ws -w /ws ros:jazzy bash -lc 'source /opt/ros/jazzy/setup.bash && source install/setup.bash && ./.github/scripts/two_host_security_test.sh'" >&2
  exit 1
fi
echo "  [ok] privileged namespace preflight"

# --- certificate, CRL, and OCSP fixture generation -------------------------
ca_config="${cert_dir}/ca.cnf"
cat >"${cert_dir}/leaf.ext" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=DNS:qaxon
EOF
cat >"$ca_config" <<EOF
[ ca ]
default_ca = CA_default
[ CA_default ]
dir = ${cert_dir}
database = \$dir/index.txt
new_certs_dir = \$dir/newcerts
certificate = \$dir/ca.pem
private_key = \$dir/ca.key
crlnumber = \$dir/crlnumber
default_md = sha256
default_crl_days = 7
policy = policy_any
[ policy_any ]
commonName = supplied
EOF
mkdir -p "${cert_dir}/newcerts"
echo 01 >"${cert_dir}/crlnumber"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "${cert_dir}/ca.key" -out "${cert_dir}/ca.pem" -days 30 \
  -subj "/CN=QAXON Two Host Test CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" \
  >"${log_dir}/ca.log" 2>&1 || fail "CA generation failed"
for host in a b; do
  if [[ "$host" == "a" ]]; then serial="0x1001"; else serial="0x1002"; fi
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "${cert_dir}/host${host}.key" -out "${cert_dir}/host${host}.csr" \
    -subj "/CN=host${host}" >"${log_dir}/host${host}.log" 2>&1 ||
    fail "host ${host} CSR generation failed"
  openssl x509 -req -in "${cert_dir}/host${host}.csr" \
    -CA "${cert_dir}/ca.pem" -CAkey "${cert_dir}/ca.key" \
    -set_serial "$serial" -out "${cert_dir}/host${host}.pem" -days 30 \
    -sha256 -extfile "${cert_dir}/leaf.ext" \
    >>"${log_dir}/host${host}.log" 2>&1 ||
    fail "host ${host} certificate signing failed"
done
chmod 600 "${cert_dir}/ca.key" "${cert_dir}/hosta.key" "${cert_dir}/hostb.key"

serial_a="$(openssl x509 -in "${cert_dir}/hosta.pem" -noout -serial | cut -d= -f2)"
serial_b="$(openssl x509 -in "${cert_dir}/hostb.pem" -noout -serial | cut -d= -f2)"
expiry="$(date -u -d '+30 days' +%y%m%d%H%M%SZ)"
{
  printf 'V\t%s\t\t%s\tunknown\t/CN=hosta\n' "$expiry" "$serial_a"
  printf 'V\t%s\t\t%s\tunknown\t/CN=hostb\n' "$expiry" "$serial_b"
} >"${cert_dir}/index.txt"

openssl ca -gencrl -config "$ca_config" -out "${cert_dir}/crl.pem" -batch \
  >"${log_dir}/crl.log" 2>&1 || fail "CRL generation failed"
for host in a b; do
  openssl ocsp -issuer "${cert_dir}/ca.pem" -cert "${cert_dir}/host${host}.pem" \
    -reqout "${cert_dir}/req${host}.der" -no_nonce \
    >"${log_dir}/ocsp_${host}_req.log" 2>&1 ||
    fail "OCSP request for host ${host} failed"
  openssl ocsp -index "${cert_dir}/index.txt" -rsigner "${cert_dir}/ca.pem" \
    -rkey "${cert_dir}/ca.key" -CA "${cert_dir}/ca.pem" \
    -reqin "${cert_dir}/req${host}.der" \
    -respout "${cert_dir}/host${host}.ocsp.der" -ndays 1 \
    >"${log_dir}/ocsp_${host}_resp.log" 2>&1 ||
    fail "OCSP response for host ${host} failed"
done
echo "  [ok] generated CA, host certificates, CRL, and stapled OCSP responses"

# --- isolated namespaces and veth pair --------------------------------------
ready_a="${log_dir}/ready_a"
ready_b="${log_dir}/ready_b"
: >"$ready_a"
: >"$ready_b"
unshare --mount --ipc --net bash -c '
  set -e
  mount --make-rprivate /
  mount -t tmpfs -o size=2g tmpfs /dev/shm
  chmod 1777 /dev/shm
  mount -t tmpfs -o size=512m tmpfs /tmp
  chmod 1777 /tmp
  echo ready >&3
  exec sleep 86400
' 3>"$ready_a" >"${log_dir}/holder_a.log" 2>&1 &
holder_a=$!
holders+=("$holder_a")
unshare --mount --ipc --net bash -c '
  set -e
  mount --make-rprivate /
  mount -t tmpfs -o size=2g tmpfs /dev/shm
  chmod 1777 /dev/shm
  mount -t tmpfs -o size=512m tmpfs /tmp
  chmod 1777 /tmp
  echo ready >&3
  exec sleep 86400
' 3>"$ready_b" >"${log_dir}/holder_b.log" 2>&1 &
holder_b=$!
holders+=("$holder_b")

waited=0
while [[ ! -s "$ready_a" || ! -s "$ready_b" ]]; do
  if ! kill -0 "$holder_a" 2>/dev/null || ! kill -0 "$holder_b" 2>/dev/null; then
    cat "${log_dir}/holder_a.log" "${log_dir}/holder_b.log" >&2 || true
    fail "privileged unshare/nsenter is required for this test"
  fi
  sleep 0.1
  waited=$((waited + 1))
  ((waited < 100)) || fail "timed out creating two-host namespaces"
done

ip_a="10.253.212.1"
ip_b="10.253.212.2"
veth_a="qxsa$$"
veth_b="qxsb$$"
ip link add "$veth_a" type veth peer name "$veth_b" \
  >"${log_dir}/veth.log" 2>&1 || fail "could not create veth pair"
ip link set "$veth_a" netns "$holder_a" ||
  fail "could not move veth A into namespace A"
ip link set "$veth_b" netns "$holder_b" ||
  fail "could not move veth B into namespace B"
nsenter -t "$holder_a" -m -i -n -- bash -c \
  'set -e; ip link set lo up; ip addr add "$1" dev "$2"; ip link set "$2" up' \
  _ "${ip_a}/30" "$veth_a" || fail "could not configure host A network"
nsenter -t "$holder_b" -m -i -n -- bash -c \
  'set -e; ip link set lo up; ip addr add "$1" dev "$2"; ip link set "$2" up' \
  _ "${ip_b}/30" "$veth_b" || fail "could not configure host B network"

domain=215
qaxon_daemon_path="${QAXON_DAEMON_PATH:-$PWD/install/rmw_qaxon/lib/qaxon_daemon}"
audit_b="${cert_dir}/audit_b.log"
: >"$audit_b"
unset ROS_SECURITY_KEYSTORE ROS_SECURITY_ENCLAVE_OVERRIDE QAXON_TLS_ENCLAVE \
  QAXON_TLS_PINNED_SHA256 QAXON_TLS_SERVER_NAME QAXON_TLS_REQUIRE_OCSP || true

listener_log="${log_dir}/listener.log"
talker_log="${log_dir}/talker.log"

nsenter -t "$holder_b" -m -i -n -- env \
  RMW_IMPLEMENTATION=rmw_qaxon \
  ROS_DOMAIN_ID="$domain" \
  QAXON_DAEMON_PATH="$qaxon_daemon_path" \
  QAXON_MDNS=0 \
  QAXON_DAEMON_PEER_CACHE=off \
  QAXON_DAEMON_PID_FILE=/tmp/qaxon_daemon_b.pid \
  QAXON_DAEMON_PORT=7402 \
  QAXON_DAEMON_MULTICAST_PORT=7403 \
  QAXON_BROKER_PORT=7900 \
  QAXON_BROKER_BULK_PORT=7901 \
  QAXON_ADVERTISE_ADDRS="$ip_b" \
  QAXON_DAEMON_PEERS="${ip_a}:7403" \
  QAXON_TLS_CA_FILE="${cert_dir}/ca.pem" \
  QAXON_TLS_CERT_FILE="${cert_dir}/hostb.pem" \
  QAXON_TLS_KEY_FILE="${cert_dir}/hostb.key" \
  QAXON_TLS_CRL_FILE="${cert_dir}/crl.pem" \
  QAXON_TLS_OCSP_RESPONSE_FILE="${cert_dir}/hostb.ocsp.der" \
  QAXON_TLS_REQUIRE_OCSP=1 \
  QAXON_AUDIT_LOG="$audit_b" \
  timeout 25 python3 "$helper" sub --topic /qaxon_two_host/secure \
  --count 5 --timeout 22 --require-count --print \
  >"$listener_log" 2>&1 &
listener_pid=$!
procs+=("$listener_pid")
sleep 4

if ! nsenter -t "$holder_a" -m -i -n -- env \
    RMW_IMPLEMENTATION=rmw_qaxon \
    ROS_DOMAIN_ID="$domain" \
    QAXON_DAEMON_PATH="$qaxon_daemon_path" \
    QAXON_MDNS=0 \
    QAXON_DAEMON_PEER_CACHE=off \
    QAXON_DAEMON_PID_FILE=/tmp/qaxon_daemon_a.pid \
    QAXON_DAEMON_PORT=7402 \
    QAXON_DAEMON_MULTICAST_PORT=7403 \
    QAXON_BROKER_PORT=7900 \
    QAXON_BROKER_BULK_PORT=7901 \
    QAXON_ADVERTISE_ADDRS="$ip_a" \
    QAXON_DAEMON_PEERS="${ip_b}:7403" \
    QAXON_TLS_CA_FILE="${cert_dir}/ca.pem" \
    QAXON_TLS_CERT_FILE="${cert_dir}/hosta.pem" \
    QAXON_TLS_KEY_FILE="${cert_dir}/hosta.key" \
    QAXON_TLS_CRL_FILE="${cert_dir}/crl.pem" \
    QAXON_TLS_OCSP_RESPONSE_FILE="${cert_dir}/hosta.ocsp.der" \
    QAXON_TLS_REQUIRE_OCSP=1 \
    timeout 15 python3 "$helper" pub --topic /qaxon_two_host/secure \
    --count 60 --rate 10 --wait-subscribers 1 --timeout 12 \
    >"$talker_log" 2>&1; then
  fail "cross-host mTLS publisher failed"
fi
wait "$listener_pid" || fail "cross-host mTLS subscriber timed out"
grep -q "SUB_COUNT 5" "$listener_log" ||
  fail "cross-host mTLS pub/sub did not deliver"
[[ -n "$(live_pids qaxon_daemon)" ]] ||
  fail "no qaxon_daemon running for two-host security test"
[[ -n "$(live_pids qaxon_broker)" ]] ||
  fail "no qaxon_broker relayed the two-host mTLS sample"
echo "  [ok] two-host mTLS + CRL + stapled OCSP broker relay"

# Send an unsigned discovery HELLO from host A to host B; with mTLS configured
# the listener must reject it and audit the rejection.
cat >"${cert_dir}/send_unsigned_hello.py" <<'PY'
import socket
import struct
import sys

target = sys.argv[1]
payload = bytearray([0xdd])
payload += struct.pack("<Q", 0x1122334455667788)
payload += struct.pack("<H", 1)
payload += struct.pack("<Q", 1)
payload += struct.pack("<H", 1) + struct.pack("<I", 215)
payload += struct.pack("<H", 0)
payload += bytes([0])  # classic
payload += bytes([7])  # gateway version
payload += struct.pack("<H", 0)  # broker port
payload += struct.pack("<H", 0)  # bulk port
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.sendto(payload, (target, 7403))
PY
nsenter -t "$holder_a" -n -- python3 "${cert_dir}/send_unsigned_hello.py" "$ip_b" ||
  fail "could not send unsigned discovery probe"
waited=0
while ! grep -q "unauthenticated discovery HELLO rejected" "$audit_b" 2>/dev/null; do
  sleep 0.1
  waited=$((waited + 1))
  ((waited < 80)) || fail "unsigned discovery HELLO was not rejected/audited"
done
echo "  [ok] unsigned discovery HELLO rejected"


# --- additional QAXON extension coverage over the isolated two-host broker ---
probe_bin="${cert_dir}/qaxon_c_abi_probe"
cc -std=c11 -Wall -Wextra -Werror -o "$probe_bin" \
  "${script_dir}/qaxon_c_abi_probe.c" \
  -I "${QAXON_INSTALL_PREFIX:-$PWD/install/rmw_qaxon}/include" \
  -L "${QAXON_INSTALL_PREFIX:-$PWD/install/rmw_qaxon}/lib" \
  -Wl,-rpath,"${QAXON_INSTALL_PREFIX:-$PWD/install/rmw_qaxon}/lib" \
  -lrmw_qaxon >"${log_dir}/probe_build.log" 2>&1 ||
  fail "could not build QAXON C-ABI probe"

# Per-topic selective SHM cryptography with independent local keys on each host.
crypto_sub_log="${log_dir}/crypto_sub.log"
crypto_pub_log="${log_dir}/crypto_pub.log"
nsenter -t "$holder_b" -m -i -n -- env \
  RMW_IMPLEMENTATION=rmw_qaxon ROS_DOMAIN_ID="$domain" \
  QAXON_DAEMON_PATH="$qaxon_daemon_path" QAXON_MDNS=0 \
  QAXON_DAEMON_PEER_CACHE=off QAXON_DAEMON_PID_FILE=/tmp/qaxon_daemon_b.pid \
  QAXON_DAEMON_PORT=7402 QAXON_DAEMON_MULTICAST_PORT=7403 \
  QAXON_BROKER_PORT=7900 QAXON_BROKER_BULK_PORT=7901 \
  QAXON_ADVERTISE_ADDRS="$ip_b" QAXON_DAEMON_PEERS="${ip_a}:7403" \
  QAXON_TLS_CA_FILE="${cert_dir}/ca.pem" \
  QAXON_TLS_CERT_FILE="${cert_dir}/hostb.pem" \
  QAXON_TLS_KEY_FILE="${cert_dir}/hostb.key" \
  QAXON_TLS_CRL_FILE="${cert_dir}/crl.pem" \
  QAXON_TLS_OCSP_RESPONSE_FILE="${cert_dir}/hostb.ocsp.der" \
  QAXON_TLS_REQUIRE_OCSP=1 \
  QAXON_DDS_TOPIC_CRYPTO="rt/qaxon_two_host/crypto=aes256-gcm" \
  timeout 20 python3 "$helper" sub --topic /qaxon_two_host/crypto \
  --count 5 --timeout 18 --require-count --print >"$crypto_sub_log" 2>&1 &
crypto_sub_pid=$!
procs+=("$crypto_sub_pid")
sleep 4
if ! nsenter -t "$holder_a" -m -i -n -- env \
    RMW_IMPLEMENTATION=rmw_qaxon ROS_DOMAIN_ID="$domain" \
    QAXON_DAEMON_PATH="$qaxon_daemon_path" QAXON_MDNS=0 \
    QAXON_DAEMON_PEER_CACHE=off QAXON_DAEMON_PID_FILE=/tmp/qaxon_daemon_a.pid \
    QAXON_DAEMON_PORT=7402 QAXON_DAEMON_MULTICAST_PORT=7403 \
    QAXON_BROKER_PORT=7900 QAXON_BROKER_BULK_PORT=7901 \
    QAXON_ADVERTISE_ADDRS="$ip_a" QAXON_DAEMON_PEERS="${ip_b}:7403" \
    QAXON_TLS_CA_FILE="${cert_dir}/ca.pem" \
    QAXON_TLS_CERT_FILE="${cert_dir}/hosta.pem" \
    QAXON_TLS_KEY_FILE="${cert_dir}/hosta.key" \
    QAXON_TLS_CRL_FILE="${cert_dir}/crl.pem" \
    QAXON_TLS_OCSP_RESPONSE_FILE="${cert_dir}/hosta.ocsp.der" \
    QAXON_TLS_REQUIRE_OCSP=1 \
    QAXON_DDS_TOPIC_CRYPTO="rt/qaxon_two_host/crypto=aes256-gcm" \
    timeout 15 python3 "$helper" pub --topic /qaxon_two_host/crypto \
    --count 30 --rate 10 --wait-subscribers 1 --timeout 12 \
    >"$crypto_pub_log" 2>&1; then
  fail "per-topic crypto cross-host publisher failed"
fi
wait "$crypto_sub_pid" || fail "per-topic crypto cross-host subscriber timed out"
grep -q "SUB_COUNT 5" "$crypto_sub_log" ||
  fail "per-topic crypto cross-host pub/sub did not deliver"
echo "  [ok] per-topic selective SHM crypto cross-host relay"

# Dynamic partition metadata: mismatched partitions must not match or relay,
# while shared partitions must deliver across hosts.
part_sub_mismatch_log="${log_dir}/partition_mismatch_sub.log"
part_pub_mismatch_log="${log_dir}/partition_mismatch_pub.log"
nsenter -t "$holder_b" -m -i -n -- env \
  RMW_IMPLEMENTATION=rmw_qaxon ROS_DOMAIN_ID="$domain" \
  QAXON_DAEMON_PATH="$qaxon_daemon_path" QAXON_MDNS=0 \
  QAXON_DAEMON_PEER_CACHE=off QAXON_DAEMON_PID_FILE=/tmp/qaxon_daemon_b.pid \
  QAXON_DAEMON_PORT=7402 QAXON_DAEMON_MULTICAST_PORT=7403 \
  QAXON_BROKER_PORT=7900 QAXON_BROKER_BULK_PORT=7901 \
  QAXON_ADVERTISE_ADDRS="$ip_b" QAXON_DAEMON_PEERS="${ip_a}:7403" \
  QAXON_TLS_CA_FILE="${cert_dir}/ca.pem" \
  QAXON_TLS_CERT_FILE="${cert_dir}/hostb.pem" \
  QAXON_TLS_KEY_FILE="${cert_dir}/hostb.key" \
  QAXON_TLS_CRL_FILE="${cert_dir}/crl.pem" \
  QAXON_TLS_OCSP_RESPONSE_FILE="${cert_dir}/hostb.ocsp.der" \
  QAXON_TLS_REQUIRE_OCSP=1 \
  QAXON_DDS_DYNAMIC_PARTITIONS=1 QAXON_DDS_PARTITION=red \
  timeout 10 python3 "$helper" sub --topic /qaxon_two_host/partition \
  --count 1 --timeout 6 >"$part_sub_mismatch_log" 2>&1 &
part_sub_mismatch_pid=$!
procs+=("$part_sub_mismatch_pid")
sleep 3
nsenter -t "$holder_a" -m -i -n -- env \
  RMW_IMPLEMENTATION=rmw_qaxon ROS_DOMAIN_ID="$domain" \
  QAXON_DAEMON_PATH="$qaxon_daemon_path" QAXON_MDNS=0 \
  QAXON_DAEMON_PEER_CACHE=off QAXON_DAEMON_PID_FILE=/tmp/qaxon_daemon_a.pid \
  QAXON_DAEMON_PORT=7402 QAXON_DAEMON_MULTICAST_PORT=7403 \
  QAXON_BROKER_PORT=7900 QAXON_BROKER_BULK_PORT=7901 \
  QAXON_ADVERTISE_ADDRS="$ip_a" QAXON_DAEMON_PEERS="${ip_b}:7403" \
  QAXON_TLS_CA_FILE="${cert_dir}/ca.pem" \
  QAXON_TLS_CERT_FILE="${cert_dir}/hosta.pem" \
  QAXON_TLS_KEY_FILE="${cert_dir}/hosta.key" \
  QAXON_TLS_CRL_FILE="${cert_dir}/crl.pem" \
  QAXON_TLS_OCSP_RESPONSE_FILE="${cert_dir}/hosta.ocsp.der" \
  QAXON_TLS_REQUIRE_OCSP=1 \
  QAXON_DDS_DYNAMIC_PARTITIONS=1 QAXON_DDS_PARTITION=blue \
  timeout 8 python3 "$helper" pub --topic /qaxon_two_host/partition \
  --count 20 --rate 10 --timeout 6 >"$part_pub_mismatch_log" 2>&1 || true
wait "$part_sub_mismatch_pid" || true
grep -q "SUB_COUNT 0" "$part_sub_mismatch_log" ||
  fail "mismatched dynamic partitions leaked cross-host samples"

part_sub_match_log="${log_dir}/partition_match_sub.log"
part_pub_match_log="${log_dir}/partition_match_pub.log"
nsenter -t "$holder_b" -m -i -n -- env \
  RMW_IMPLEMENTATION=rmw_qaxon ROS_DOMAIN_ID="$domain" \
  QAXON_DAEMON_PATH="$qaxon_daemon_path" QAXON_MDNS=0 \
  QAXON_DAEMON_PEER_CACHE=off QAXON_DAEMON_PID_FILE=/tmp/qaxon_daemon_b.pid \
  QAXON_DAEMON_PORT=7402 QAXON_DAEMON_MULTICAST_PORT=7403 \
  QAXON_BROKER_PORT=7900 QAXON_BROKER_BULK_PORT=7901 \
  QAXON_ADVERTISE_ADDRS="$ip_b" QAXON_DAEMON_PEERS="${ip_a}:7403" \
  QAXON_TLS_CA_FILE="${cert_dir}/ca.pem" \
  QAXON_TLS_CERT_FILE="${cert_dir}/hostb.pem" \
  QAXON_TLS_KEY_FILE="${cert_dir}/hostb.key" \
  QAXON_TLS_CRL_FILE="${cert_dir}/crl.pem" \
  QAXON_TLS_OCSP_RESPONSE_FILE="${cert_dir}/hostb.ocsp.der" \
  QAXON_TLS_REQUIRE_OCSP=1 \
  QAXON_DDS_DYNAMIC_PARTITIONS=1 QAXON_DDS_PARTITION=blue \
  timeout 18 python3 "$helper" sub --topic /qaxon_two_host/partition \
  --count 5 --timeout 15 --require-count --print >"$part_sub_match_log" 2>&1 &
part_sub_match_pid=$!
procs+=("$part_sub_match_pid")
sleep 3
if ! nsenter -t "$holder_a" -m -i -n -- env \
    RMW_IMPLEMENTATION=rmw_qaxon ROS_DOMAIN_ID="$domain" \
    QAXON_DAEMON_PATH="$qaxon_daemon_path" QAXON_MDNS=0 \
    QAXON_DAEMON_PEER_CACHE=off QAXON_DAEMON_PID_FILE=/tmp/qaxon_daemon_a.pid \
    QAXON_DAEMON_PORT=7402 QAXON_DAEMON_MULTICAST_PORT=7403 \
    QAXON_BROKER_PORT=7900 QAXON_BROKER_BULK_PORT=7901 \
    QAXON_ADVERTISE_ADDRS="$ip_a" QAXON_DAEMON_PEERS="${ip_b}:7403" \
    QAXON_TLS_CA_FILE="${cert_dir}/ca.pem" \
    QAXON_TLS_CERT_FILE="${cert_dir}/hosta.pem" \
    QAXON_TLS_KEY_FILE="${cert_dir}/hosta.key" \
    QAXON_TLS_CRL_FILE="${cert_dir}/crl.pem" \
    QAXON_TLS_OCSP_RESPONSE_FILE="${cert_dir}/hosta.ocsp.der" \
    QAXON_TLS_REQUIRE_OCSP=1 \
    QAXON_DDS_DYNAMIC_PARTITIONS=1 QAXON_DDS_PARTITION=blue \
    timeout 12 python3 "$helper" pub --topic /qaxon_two_host/partition \
    --count 30 --rate 10 --wait-subscribers 1 --timeout 10 \
    >"$part_pub_match_log" 2>&1; then
  fail "matching dynamic partition cross-host publisher failed"
fi
wait "$part_sub_match_pid" || fail "matching dynamic partition subscriber timed out"
grep -q "SUB_COUNT 5" "$part_sub_match_log" ||
  fail "matching dynamic partitions did not deliver cross-host samples"
echo "  [ok] dynamic DDS partition matching across hosts"

# Per-sample tags and C-ABI per-endpoint QoS probes.
probe_local_log="${log_dir}/probe_tags_local.log"
if ! nsenter -t "$holder_a" -m -i -n -- env \
    RMW_IMPLEMENTATION=rmw_qaxon ROS_DOMAIN_ID="$domain" \
    QAXON_DAEMON_PATH="$qaxon_daemon_path" QAXON_MDNS=0 \
    QAXON_DAEMON_PEER_CACHE=off QAXON_DAEMON_PID_FILE=/tmp/qaxon_daemon_a.pid \
    QAXON_DAEMON_PORT=7402 QAXON_DAEMON_MULTICAST_PORT=7403 \
    QAXON_BROKER_PORT=7900 QAXON_BROKER_BULK_PORT=7901 \
    QAXON_ADVERTISE_ADDRS="$ip_a" QAXON_DAEMON_PEERS="${ip_b}:7403" \
    QAXON_TLS_CA_FILE="${cert_dir}/ca.pem" \
    QAXON_TLS_CERT_FILE="${cert_dir}/hosta.pem" \
    QAXON_TLS_KEY_FILE="${cert_dir}/hosta.key" \
    QAXON_TLS_CRL_FILE="${cert_dir}/crl.pem" \
    QAXON_TLS_OCSP_RESPONSE_FILE="${cert_dir}/hosta.ocsp.der" \
    QAXON_TLS_REQUIRE_OCSP=1 \
    timeout 15 "$probe_bin" tags-local /qaxon_two_host/tags_local "$domain" \
    >"$probe_local_log" 2>&1; then
  fail "local per-sample tags C-ABI probe failed: $(cat "$probe_local_log")"
fi
grep -q "TAGS_LOCAL_OK" "$probe_local_log" ||
  fail "local per-sample tags C-ABI probe missing success marker"
echo "  [ok] per-sample DDS tags authenticated SHM C-ABI path"

remote_tag_sub_log="${log_dir}/remote_tag_sub.log"
nsenter -t "$holder_b" -m -i -n -- env \
  RMW_IMPLEMENTATION=rmw_qaxon ROS_DOMAIN_ID="$domain" \
  QAXON_DAEMON_PATH="$qaxon_daemon_path" QAXON_MDNS=0 \
  QAXON_DAEMON_PEER_CACHE=off QAXON_DAEMON_PID_FILE=/tmp/qaxon_daemon_b.pid \
  QAXON_DAEMON_PORT=7402 QAXON_DAEMON_MULTICAST_PORT=7403 \
  QAXON_BROKER_PORT=7900 QAXON_BROKER_BULK_PORT=7901 \
  QAXON_ADVERTISE_ADDRS="$ip_b" QAXON_DAEMON_PEERS="${ip_a}:7403" \
  QAXON_TLS_CA_FILE="${cert_dir}/ca.pem" \
  QAXON_TLS_CERT_FILE="${cert_dir}/hostb.pem" \
  QAXON_TLS_KEY_FILE="${cert_dir}/hostb.key" \
  QAXON_TLS_CRL_FILE="${cert_dir}/crl.pem" \
  QAXON_TLS_OCSP_RESPONSE_FILE="${cert_dir}/hostb.ocsp.der" \
  QAXON_TLS_REQUIRE_OCSP=1 \
  timeout 12 python3 "$helper" sub --topic /qaxon_two_host/tagged \
  --count 1 --timeout 10 >"$remote_tag_sub_log" 2>&1 &
remote_tag_sub_pid=$!
procs+=("$remote_tag_sub_pid")
sleep 4
probe_remote_log="${log_dir}/probe_tags_remote.log"
if ! nsenter -t "$holder_a" -m -i -n -- env \
    RMW_IMPLEMENTATION=rmw_qaxon ROS_DOMAIN_ID="$domain" \
    QAXON_DAEMON_PATH="$qaxon_daemon_path" QAXON_MDNS=0 \
    QAXON_DAEMON_PEER_CACHE=off QAXON_DAEMON_PID_FILE=/tmp/qaxon_daemon_a.pid \
    QAXON_DAEMON_PORT=7402 QAXON_DAEMON_MULTICAST_PORT=7403 \
    QAXON_BROKER_PORT=7900 QAXON_BROKER_BULK_PORT=7901 \
    QAXON_ADVERTISE_ADDRS="$ip_a" QAXON_DAEMON_PEERS="${ip_b}:7403" \
    QAXON_TLS_CA_FILE="${cert_dir}/ca.pem" \
    QAXON_TLS_CERT_FILE="${cert_dir}/hosta.pem" \
    QAXON_TLS_KEY_FILE="${cert_dir}/hosta.key" \
    QAXON_TLS_CRL_FILE="${cert_dir}/crl.pem" \
    QAXON_TLS_OCSP_RESPONSE_FILE="${cert_dir}/hosta.ocsp.der" \
    QAXON_TLS_REQUIRE_OCSP=1 \
    timeout 15 "$probe_bin" tags-remote-deny /qaxon_two_host/tagged "$domain" \
    >"$probe_remote_log" 2>&1; then
  fail "per-sample tags remote fail-closed probe failed: $(cat "$probe_remote_log")"
fi
grep -q "TAGS_REMOTE_DENIED" "$probe_remote_log" ||
  fail "per-sample tags remote fail-closed probe missing denial marker"
wait "$remote_tag_sub_pid" || true
echo "  [ok] per-sample tags fail closed across remote/broker transport"

probe_qos_log="${log_dir}/probe_capi_qos.log"
if ! nsenter -t "$holder_a" -m -i -n -- env \
    RMW_IMPLEMENTATION=rmw_qaxon ROS_DOMAIN_ID="$domain" \
    QAXON_DAEMON_PATH="$qaxon_daemon_path" QAXON_MDNS=0 \
    QAXON_DAEMON_PEER_CACHE=off QAXON_DAEMON_PID_FILE=/tmp/qaxon_daemon_a.pid \
    QAXON_DAEMON_PORT=7402 QAXON_DAEMON_MULTICAST_PORT=7403 \
    QAXON_BROKER_PORT=7900 QAXON_BROKER_BULK_PORT=7901 \
    QAXON_ADVERTISE_ADDRS="$ip_a" QAXON_DAEMON_PEERS="${ip_b}:7403" \
    QAXON_TLS_CA_FILE="${cert_dir}/ca.pem" \
    QAXON_TLS_CERT_FILE="${cert_dir}/hosta.pem" \
    QAXON_TLS_KEY_FILE="${cert_dir}/hosta.key" \
    QAXON_TLS_CRL_FILE="${cert_dir}/crl.pem" \
    QAXON_TLS_OCSP_RESPONSE_FILE="${cert_dir}/hosta.ocsp.der" \
    QAXON_TLS_REQUIRE_OCSP=1 \
    QAXON_DDS_DYNAMIC_PARTITIONS=1 \
    timeout 15 "$probe_bin" capi-qos /qaxon_two_host/capi_qos "$domain" \
    >"$probe_qos_log" 2>&1; then
  fail "C-ABI per-endpoint DDS QoS probe failed: $(cat "$probe_qos_log")"
fi
grep -q "CAPI_QOS_OK" "$probe_qos_log" ||
  fail "C-ABI per-endpoint DDS QoS probe missing success marker"
echo "  [ok] C-ABI session/endpoint DDS QoS getters and setters"

echo "== all rmw_qaxon two-host security tests passed =="
