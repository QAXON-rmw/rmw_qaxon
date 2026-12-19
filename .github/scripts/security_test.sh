#!/usr/bin/env bash
# Live SROS2 keystore, enclave permission, graph filtering, SHM isolation, and
# fail-closed credential validation for rmw_qaxon.
#
# Assumes ROS 2 and the built rmw_qaxon workspace are sourced, or sources them
# from the conventional paths when run standalone. Requires the `sros2` package
# (`ros2 security`).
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

if ! ros2 security --help >/dev/null 2>&1; then
  echo "::error::sros2 is not installed (install ros-${ROS_DISTRO}-sros2)"
  exit 1
fi

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
helper="${script_dir}/qaxon_stress_nodes.py"
log_dir="$(mktemp -d)"
pids=()

export RMW_IMPLEMENTATION=rmw_qaxon
export ROS_DOMAIN_ID="${QAXON_SECURITY_DOMAIN_ID:-214}"
export QAXON_DAEMON_PATH="${QAXON_DAEMON_PATH:-$PWD/install/rmw_qaxon/lib/qaxon_daemon}"

cleanup() {
  for pid in "${pids[@]:-}"; do
    kill -9 "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  pkill -f "qaxon_stress_nodes.py" 2>/dev/null || true
  pkill -x qaxon_broker 2>/dev/null || true
  pkill -x qaxon_daemon 2>/dev/null || true
  pkill -f "ros2cli.daemon.daemonize.*--ros-domain-id ${ROS_DOMAIN_ID}" \
    2>/dev/null || true
  rm -f /tmp/qaxon_daemon.pid /tmp/qaxon_daemon-*.start.lock \
    /dev/shm/qaxon_daemon /dev/shm/qaxon_domain_*_topic_* \
    /dev/shm/qaxon_topic_* /dev/shm/qaxon_broker_* 2>/dev/null || true
  rm -rf "/tmp/qaxon_shm-$(id -u)" 2>/dev/null || true
  rm -rf "$log_dir" 2>/dev/null || true
}
trap cleanup EXIT

fail() {
  echo "::error::rmw_qaxon security test failed: $1"
  echo "--- logs in ${log_dir} ---"
  for log in "$log_dir"/*.log; do
    [[ -f "$log" ]] || continue
    echo "== $(basename "$log") =="
    tail -n 30 "$log" || true
  done
  exit 1
}

reset_state() {
  for pid in "${pids[@]:-}"; do
    kill -9 "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  pids=()
  pkill -f "qaxon_stress_nodes.py" 2>/dev/null || true
  pkill -x qaxon_broker 2>/dev/null || true
  pkill -x qaxon_daemon 2>/dev/null || true
  pkill -f "ros2cli.daemon.daemonize.*--ros-domain-id ${ROS_DOMAIN_ID}" \
    2>/dev/null || true
  rm -f /tmp/qaxon_daemon.pid /tmp/qaxon_daemon-*.start.lock \
    /tmp/qaxon_daemon-*.peers \
    /dev/shm/qaxon_daemon /dev/shm/qaxon_domain_*_topic_* \
    /dev/shm/qaxon_topic_* /dev/shm/qaxon_broker_* 2>/dev/null || true
  rm -rf "/tmp/qaxon_shm-$(id -u)" 2>/dev/null || true
  sleep 0.5
}

wait_for_log() {
  local file="$1"
  local pattern="$2"
  local timeout="${3:-10}"
  local ticks=0
  local limit=$((timeout * 10))
  while ((ticks < limit)); do
    if [[ -f "$file" ]] && grep -qE -- "$pattern" "$file" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
    ticks=$((ticks + 1))
  done
  return 1
}

echo "== rmw_qaxon SROS2 keystore + mTLS security validation (${ROS_DISTRO}) =="

keystore="$log_dir/keystore"
ros2 security create_keystore "$keystore" >"$log_dir/create_keystore.log" 2>&1 ||
  fail "ros2 security create_keystore failed"
for enclave in /talker /listener /restricted; do
  ros2 security create_enclave "$keystore" "$enclave" \
    >"$log_dir/create_enclave_${enclave#/}.log" 2>&1 ||
    fail "ros2 security create_enclave $enclave failed"
done

policy_file="$log_dir/policy.xml"
cat >"$policy_file" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<policy version="0.2.0">
  <enclaves>
    <enclave path="/talker">
      <profiles>
        <profile ns="/" node="*">
          <topics publish="ALLOW" subscribe="ALLOW">
            <topic>/qaxon_security/chat</topic>
            <topic>/rosout</topic>
            <topic>/parameter_events</topic>
          </topics>
          <services reply="ALLOW" request="ALLOW">
            <service>/*</service>
          </services>
        </profile>
      </profiles>
    </enclave>
    <enclave path="/listener">
      <profiles>
        <profile ns="/" node="*">
          <topics publish="ALLOW" subscribe="ALLOW">
            <topic>/qaxon_security/chat</topic>
            <topic>/rosout</topic>
            <topic>/parameter_events</topic>
          </topics>
          <services reply="ALLOW" request="ALLOW">
            <service>/*</service>
          </services>
        </profile>
      </profiles>
    </enclave>
    <enclave path="/restricted">
      <profiles>
        <profile ns="/" node="*">
          <topics publish="ALLOW" subscribe="ALLOW">
            <topic>/qaxon_security/secret</topic>
            <topic>/rosout</topic>
            <topic>/parameter_events</topic>
          </topics>
          <services reply="ALLOW" request="ALLOW">
            <service>/*</service>
          </services>
        </profile>
      </profiles>
    </enclave>
  </enclaves>
</policy>
EOF
for enclave in /talker /listener /restricted; do
  ros2 security create_permission "$keystore" "$enclave" "$policy_file" \
    >"$log_dir/create_permission_${enclave#/}.log" 2>&1 ||
    fail "ros2 security create_permission $enclave failed"
done
echo "  [ok] generated SROS2 keystore with signed governance and permissions"

reset_state
export ROS_SECURITY_KEYSTORE="$keystore"
unset QAXON_TLS_CA_FILE QAXON_TLS_CERT_FILE QAXON_TLS_KEY_FILE \
  QAXON_TLS_PINNED_SHA256 QAXON_TLS_SERVER_NAME QAXON_TLS_ENCLAVE

# 1) Allowed cross-enclave local pub/sub and service use signed policies,
# per-enclave SHM keys, and enclave certificates.
listener_log="$log_dir/listener.log"
ROS_SECURITY_ENCLAVE_OVERRIDE=/listener timeout 18 \
  python3 "$helper" sub --topic /qaxon_security/chat --count 5 --timeout 15 \
  --require-count --print >"$listener_log" 2>&1 &
listener_pid=$!
pids+=("$listener_pid")
sleep 3
if ! ROS_SECURITY_ENCLAVE_OVERRIDE=/talker timeout 12 \
    python3 "$helper" pub --topic /qaxon_security/chat --count 8 --rate 20 \
    --wait-subscribers 1 --timeout 10 >"$log_dir/talker.log" 2>&1; then
  echo "== talker log ==" >&2
  cat "$log_dir/talker.log" >&2 || true
  echo "== listener log ==" >&2
  cat "$listener_log" >&2 || true
  fail "allowed enclave publisher failed"
fi
wait "$listener_pid" || fail "allowed enclave subscriber failed: $(cat "$listener_log")"
grep -q "SUB_COUNT 5" "$listener_log" ||
  fail "allowed enclave pub/sub did not deliver: $(cat "$listener_log")"
echo "  [ok] enclave-permitted pub/sub across different enclaves"

srv_log="$log_dir/service_server.log"
ROS_SECURITY_ENCLAVE_OVERRIDE=/listener python3 "$helper" service-server \
  --service /qaxon_security/add_two_ints >"$srv_log" 2>&1 &
srv_pid=$!
pids+=("$srv_pid")
wait_for_log "$srv_log" "SERVICE_READY" 10 ||
  fail "permitted service server did not start: $(cat "$srv_log")"
result="$(ROS_SECURITY_ENCLAVE_OVERRIDE=/talker python3 "$helper" service-client \
  --service /qaxon_security/add_two_ints --a 7 --b 35 --timeout 10)" ||
  fail "permitted service call failed: $result"
[[ "$result" == *"SERVICE_RESULT 42"* ]] ||
  fail "unexpected permitted service result: $result"
kill -TERM "$srv_pid" 2>/dev/null || true
wait "$srv_pid" 2>/dev/null || true
echo "  [ok] enclave-permitted service request/reply"

# 2) Endpoint creation and graph visibility are denied for unauthorized topics.
for kind in publish subscribe; do
  deny_log="$log_dir/deny_${kind}.log"
  ROS_SECURITY_ENCLAVE_OVERRIDE=/restricted timeout 10 \
    python3 "$helper" deny-probe --kind "$kind" --topic /qaxon_security/chat \
    >"$deny_log" 2>&1 ||
    fail "restricted enclave was allowed to $kind /qaxon_security/chat: $(cat "$deny_log")"
  grep -q "DENIED" "$deny_log" ||
    fail "denied probe did not report DENIED: $(cat "$deny_log")"
done
ROS_SECURITY_ENCLAVE_OVERRIDE=/talker timeout 10 \
  python3 "$helper" deny-probe --kind publish --topic /qaxon_security/secret \
  >"$log_dir/deny_secret.log" 2>&1 ||
  fail "talker enclave was allowed to publish the secret topic"
echo "  [ok] denied endpoint creation fails closed"

secret_pub_log="$log_dir/secret_pub.log"
ROS_SECURITY_ENCLAVE_OVERRIDE=/restricted timeout 20 \
  python3 "$helper" pub --topic /qaxon_security/secret --count 30 --rate 1 \
  --timeout 20 >"$secret_pub_log" 2>&1 &
secret_pid=$!
pids+=("$secret_pid")
wait_for_log "$secret_pub_log" "PUB 0" 10 ||
  fail "restricted publisher did not start: $(cat "$secret_pub_log")"
ROS_SECURITY_ENCLAVE_OVERRIDE=/listener timeout 10 \
  python3 "$helper" check-topic --topic /qaxon_security/secret --expect absent \
  --timeout 5 >"$log_dir/graph_hidden.log" 2>&1 ||
  fail "unauthorized topic leaked into listener graph: $(cat "$log_dir/graph_hidden.log")"
ROS_SECURITY_ENCLAVE_OVERRIDE=/restricted timeout 10 \
  python3 "$helper" check-topic --topic /qaxon_security/secret --expect present \
  --timeout 5 >"$log_dir/graph_visible.log" 2>&1 ||
  fail "authorized topic missing from restricted graph: $(cat "$log_dir/graph_visible.log")"
kill -TERM "$secret_pid" 2>/dev/null || true
wait "$secret_pid" 2>/dev/null || true
echo "  [ok] graph filtering hides unauthorized endpoints"

# 3) Tampered signed artifacts and malformed credential configuration fail closed.
bad_keystore="$log_dir/bad_keystore"
cp -a "$keystore" "$bad_keystore"
printf '\n<!-- unsigned tamper -->\n' >>"$bad_keystore/enclaves/listener/permissions.xml"
if ROS_SECURITY_KEYSTORE="$bad_keystore" ROS_SECURITY_ENCLAVE_OVERRIDE=/listener \
    timeout 8 python3 "$helper" sub --topic /qaxon_security/chat --count 1 --timeout 2 \
    >"$log_dir/tampered.log" 2>&1; then
  fail "tampered permissions.xml was accepted"
fi
rm -f "$bad_keystore/enclaves/listener/permissions.p7s"
if ROS_SECURITY_KEYSTORE="$bad_keystore" ROS_SECURITY_ENCLAVE_OVERRIDE=/listener \
    timeout 8 python3 "$helper" sub --topic /qaxon_security/chat --count 1 --timeout 2 \
    >"$log_dir/missing_sig.log" 2>&1; then
  fail "missing permissions.p7s was accepted"
fi

if QAXON_TLS_CA_FILE="$keystore/public/ca.cert.pem" \
    timeout 8 python3 "$helper" sub --topic /qaxon_security/chat --count 1 --timeout 2 \
    >"$log_dir/tls_missing_cert.log" 2>&1; then
  fail "QAXON_TLS_CA_FILE without cert/key was accepted"
fi
if QAXON_TLS_PINNED_SHA256="not-a-pin" \
    timeout 8 python3 "$helper" sub --topic /qaxon_security/chat --count 1 --timeout 2 \
    >"$log_dir/tls_bad_pin.log" 2>&1; then
  fail "malformed QAXON_TLS_PINNED_SHA256 was accepted"
fi
echo "  [ok] tampered keystore and malformed mTLS configuration fail closed"

# 4) Runtime permission reload: an already-running publisher is denied after
# its signed permissions are regenerated without the topic, and the denial is
# audited without restarting the process.
reset_state
hot_keystore="$log_dir/hot_keystore"
cp -a "$keystore" "$hot_keystore"
hot_audit="$log_dir/audit_hot_reload.log"
hot_pub_log="$log_dir/hot_pub.log"
ROS_SECURITY_KEYSTORE="$hot_keystore" ROS_SECURITY_ENCLAVE_OVERRIDE=/restricted \
  QAXON_AUDIT_LOG="$hot_audit" timeout 20 \
  python3 "$helper" pub --topic /qaxon_security/secret --count 180 --rate 10 \
  --timeout 18 >"$hot_pub_log" 2>&1 &
hot_pub_pid=$!
pids+=("$hot_pub_pid")
wait_for_log "$hot_pub_log" "PUB 0" 10 ||
  fail "hot-reload publisher did not start: $(cat "$hot_pub_log")"

revoked_policy="$log_dir/policy_revoked.xml"
sed 's#<topic>/qaxon_security/secret</topic>#<topic>/qaxon_security/revoked</topic>#' \
  "$policy_file" >"$revoked_policy"
ros2 security create_permission "$hot_keystore" /restricted "$revoked_policy" \
  >"$log_dir/create_permission_revoked.log" 2>&1 ||
  fail "could not regenerate revoked permissions"
waited=0
while ! grep -q "permission_denied.*qaxon_security/secret" "$hot_audit" 2>/dev/null; do
  sleep 0.1
  waited=$((waited + 1))
  if ((waited >= 50)); then
    echo "== hot reload publisher log ==" >&2
    tail -n 30 "$hot_pub_log" >&2 || true
    echo "== hot reload audit log ==" >&2
    cat "$hot_audit" >&2 || true
    fail "runtime permission reload did not deny the running publisher"
  fi
done
kill -9 "$hot_pub_pid" 2>/dev/null || true
wait "$hot_pub_pid" 2>/dev/null || true
echo "  [ok] runtime permission hot reload denies active endpoints"

echo "== all rmw_qaxon security tests passed =="
