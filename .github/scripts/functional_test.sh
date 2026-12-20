#!/usr/bin/env bash
# Functional test for rmw_qaxon, shared by every per-distro CI workflow and by
# local Docker runs. Exercises the transport end to end — publish/subscribe,
# a service round trip, and graph introspection — not just a single message.
#
# Assumes ROS 2 and the built rmw_qaxon workspace are already sourced, or sources
# them from the conventional paths when run standalone.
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

export RMW_IMPLEMENTATION=rmw_qaxon
export ROS_DOMAIN_ID=211
export QAXON_DAEMON_PATH="${QAXON_DAEMON_PATH:-$PWD/install/rmw_qaxon/lib/qaxon_daemon}"

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
log_dir="$(mktemp -d)"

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

two_host_holders=()
two_host_procs=()
cleanup() {
  for pid in "${two_host_procs[@]:-}"; do
    kill -9 "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  for pid in "${two_host_holders[@]:-}"; do
    kill -9 "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  pkill -x qaxon_broker 2>/dev/null || true
  pkill -x qaxon_daemon 2>/dev/null || true
  pkill -f demo_nodes_cpp 2>/dev/null || true
  pkill -f "ros2cli.daemon.daemonize.*--ros-domain-id ${ROS_DOMAIN_ID}" \
    2>/dev/null || true
  pkill -f "ros2cli.daemon.daemonize.*--ros-domain-id 213" \
    2>/dev/null || true
}
trap cleanup EXIT
fail() { echo "::error::rmw_qaxon functional test failed: $1"; exit 1; }

reset_state() {
  pkill -f demo_nodes_cpp 2>/dev/null || true
  pkill -x qaxon_broker 2>/dev/null || true
  pkill -x qaxon_daemon 2>/dev/null || true
  pkill -f "ros2cli.daemon.daemonize.*--ros-domain-id ${ROS_DOMAIN_ID}" \
    2>/dev/null || true
  rm -f /tmp/qaxon_daemon.pid /tmp/qaxon_daemon-*.start.lock \
    /dev/shm/qaxon_daemon /dev/shm/qaxon_domain_*_topic_* \
    /dev/shm/qaxon_topic_* /dev/shm/qaxon_broker_* 2>/dev/null || true
  rm -rf /tmp/qaxon_shm-* 2>/dev/null || true
  sleep 1
}

echo "== rmw_qaxon functional test (${ROS_DISTRO}, RMW=${RMW_IMPLEMENTATION}) =="

# 1) Publish / subscribe over shared memory.
reset_state
timeout 15 ros2 run demo_nodes_cpp listener > "$log_dir/listener.log" 2>&1 &
listener_pid=$!
sleep 3
timeout 8 ros2 run demo_nodes_cpp talker > "$log_dir/talker.log" 2>&1 || true
wait "$listener_pid" 2>/dev/null || true
grep -q "I heard: \[Hello World:" "$log_dir/listener.log" || fail "pub/sub: listener received no messages"
echo "  [ok] publish/subscribe"

# 2) Service round trip (AddTwoInts).
reset_state
timeout 18 ros2 run demo_nodes_cpp add_two_ints_server > "$log_dir/server.log" 2>&1 &
sleep 3
timeout 12 ros2 service call /add_two_ints example_interfaces/srv/AddTwoInts "{a: 7, b: 35}" \
  > "$log_dir/service.log" 2>&1 || true
grep -q "sum=42" "$log_dir/service.log" || fail "service: AddTwoInts did not return sum=42"
echo "  [ok] service call"

# 3) Graph introspection (topics and nodes are discoverable).
reset_state
timeout 14 ros2 run demo_nodes_cpp talker > /dev/null 2>&1 &
sleep 4
ros2 topic list > "$log_dir/topics.log" 2>&1 || true
ros2 node list > "$log_dir/nodes.log" 2>&1 || true
grep -q "/chatter" "$log_dir/topics.log" || fail "graph: /chatter not listed by 'ros2 topic list'"
grep -q "/talker" "$log_dir/nodes.log" || fail "graph: /talker not listed by 'ros2 node list'"
echo "  [ok] graph introspection"


two_host_functional() {
  echo "-- two-host isolated broker pass"
  local required_cmd
  for required_cmd in unshare nsenter ip mount; do
    command -v "$required_cmd" >/dev/null 2>&1 ||
      fail "two-host pass requires '$required_cmd' on PATH"
  done

  local domain=213
  local ip_a="10.253.211.1"
  local ip_b="10.253.211.2"
  local veth_a="qxa$$"
  local veth_b="qxb$$"
  local ready_a="$log_dir/two_host_ready_a"
  local ready_b="$log_dir/two_host_ready_b"
  local holder_log_a="$log_dir/two_host_holder_a.log"
  local holder_log_b="$log_dir/two_host_holder_b.log"
  : >"$ready_a"
  : >"$ready_b"

  # Each holder keeps a private mount/IPC/network namespace alive. The mount
  # namespace gets private /dev/shm and /tmp tmpfs mounts so QAXON rings,
  # discovery segments, daemon PID/lock files, and SHM fallbacks cannot leak
  # between the two simulated hosts.
  unshare --mount --ipc --net bash -c '
    set -e
    mount --make-rprivate /
    mount -t tmpfs -o size=2g tmpfs /dev/shm
    chmod 1777 /dev/shm
    mount -t tmpfs -o size=512m tmpfs /tmp
    chmod 1777 /tmp
    echo ready >&3
    exec sleep 86400
  ' 3>"$ready_a" >"$holder_log_a" 2>&1 &
  local holder_a=$!
  two_host_holders+=("$holder_a")
  unshare --mount --ipc --net bash -c '
    set -e
    mount --make-rprivate /
    mount -t tmpfs -o size=2g tmpfs /dev/shm
    chmod 1777 /dev/shm
    mount -t tmpfs -o size=512m tmpfs /tmp
    chmod 1777 /tmp
    echo ready >&3
    exec sleep 86400
  ' 3>"$ready_b" >"$holder_log_b" 2>&1 &
  local holder_b=$!
  two_host_holders+=("$holder_b")

  local waited=0
  while [[ ! -s "$ready_a" || ! -s "$ready_b" ]]; do
    if ! kill -0 "$holder_a" 2>/dev/null || ! kill -0 "$holder_b" 2>/dev/null; then
      cat "$holder_log_a" "$holder_log_b" >&2 || true
      fail "two-host pass requires unshare/nsenter with CAP_SYS_ADMIN (or equivalent)"
    fi
    sleep 0.1
    waited=$((waited + 1))
    if ((waited >= 100)); then
      cat "$holder_log_a" "$holder_log_b" >&2 || true
      fail "timed out creating two-host namespaces"
    fi
  done

  if ! ip link add "$veth_a" type veth peer name "$veth_b" \
      2>"$log_dir/two_host_veth.log"; then
    cat "$log_dir/two_host_veth.log" >&2 || true
    fail "two-host pass could not create a veth pair"
  fi
  if ! ip link set "$veth_a" netns "$holder_a" ||
    ! ip link set "$veth_b" netns "$holder_b"; then
    ip link del "$veth_a" 2>/dev/null || true
    ip link del "$veth_b" 2>/dev/null || true
    fail "two-host pass could not move veth ends into namespaces"
  fi
  if ! nsenter -t "$holder_a" -m -i -n -- bash -c \
      'set -e; ip link set lo up; ip addr add "$1" dev "$2"; ip link set "$2" up' \
      _ "${ip_a}/30" "$veth_a"; then
    fail "two-host pass could not configure host A network namespace"
  fi
  if ! nsenter -t "$holder_b" -m -i -n -- bash -c \
      'set -e; ip link set lo up; ip addr add "$1" dev "$2"; ip link set "$2" up' \
      _ "${ip_b}/30" "$veth_b"; then
    fail "two-host pass could not configure host B network namespace"
  fi

  local qaxon_daemon_path="${QAXON_DAEMON_PATH:-$PWD/install/rmw_qaxon/lib/qaxon_daemon}"
  local listener_log="$log_dir/two_host_listener.log"
  local talker_log="$log_dir/two_host_talker.log"

  nsenter -t "$holder_b" -m -i -n -- env \
    RMW_IMPLEMENTATION=rmw_qaxon \
    ROS_DOMAIN_ID="$domain" \
    QAXON_DAEMON_PATH="$qaxon_daemon_path" \
    QAXON_MDNS=0 \
    QAXON_DAEMON_PID_FILE="/tmp/qaxon_daemon_b.pid" \
    QAXON_DAEMON_PEER_CACHE=off \
    QAXON_DAEMON_PORT=7402 \
    QAXON_DAEMON_MULTICAST_PORT=7403 \
    QAXON_BROKER_PORT=7900 \
    QAXON_BROKER_BULK_PORT=7901 \
    QAXON_ADVERTISE_ADDRS="$ip_b" \
    QAXON_DAEMON_PEERS="${ip_a}:7403" \
    timeout 16 ros2 run demo_nodes_cpp listener \
    >"$listener_log" 2>&1 &
  local listener_pid=$!
  two_host_procs+=("$listener_pid")
  sleep 4

  nsenter -t "$holder_a" -m -i -n -- env \
    RMW_IMPLEMENTATION=rmw_qaxon \
    ROS_DOMAIN_ID="$domain" \
    QAXON_DAEMON_PATH="$qaxon_daemon_path" \
    QAXON_MDNS=0 \
    QAXON_DAEMON_PID_FILE="/tmp/qaxon_daemon_a.pid" \
    QAXON_DAEMON_PEER_CACHE=off \
    QAXON_DAEMON_PORT=7402 \
    QAXON_DAEMON_MULTICAST_PORT=7403 \
    QAXON_BROKER_PORT=7900 \
    QAXON_BROKER_BULK_PORT=7901 \
    QAXON_ADVERTISE_ADDRS="$ip_a" \
    QAXON_DAEMON_PEERS="${ip_b}:7403" \
    timeout 8 ros2 run demo_nodes_cpp talker \
    >"$talker_log" 2>&1 || true

  waited=0
  while ! grep -q "I heard: \[Hello World:" "$listener_log" 2>/dev/null; do
    sleep 0.1
    waited=$((waited + 1))
    if ((waited >= 80)); then
      echo "== two-host listener log ==" >&2
      cat "$listener_log" >&2 || true
      echo "== two-host talker log ==" >&2
      cat "$talker_log" >&2 || true
      fail "two-host pass: listener received no cross-host sample"
    fi
  done
  if [[ "$(live_pids qaxon_daemon | wc -l)" -lt 2 ]]; then
    fail "two-host pass: expected a daemon in each isolated network namespace"
  fi
  if [[ "$(live_pids qaxon_broker | wc -l)" -lt 1 ]]; then
    fail "two-host pass: no qaxon_broker relayed the cross-host sample"
  fi

  # Cross-host QoS metadata: a best-effort publisher must reach a compatible
  # best-effort subscriber on host B while a reliable subscriber on the same
  # host and topic rejects the samples.
  local helper_py="${script_dir}/qaxon_stress_nodes.py"
  local qos_best_log="$log_dir/two_host_qos_best.log"
  local qos_rel_log="$log_dir/two_host_qos_rel.log"
  nsenter -t "$holder_b" -m -i -n -- env \
    RMW_IMPLEMENTATION=rmw_qaxon \
    ROS_DOMAIN_ID="$domain" \
    QAXON_DAEMON_PATH="$qaxon_daemon_path" \
    QAXON_MDNS=0 \
    QAXON_DAEMON_PID_FILE="/tmp/qaxon_daemon_b.pid" \
    QAXON_DAEMON_PEER_CACHE=off \
    QAXON_DAEMON_PORT=7402 \
    QAXON_DAEMON_MULTICAST_PORT=7403 \
    QAXON_BROKER_PORT=7900 \
    QAXON_BROKER_BULK_PORT=7901 \
    QAXON_ADVERTISE_ADDRS="$ip_b" \
    QAXON_DAEMON_PEERS="${ip_a}:7403" \
    timeout 18 python3 "$helper_py" sub --topic /qaxon_stress/two_host_qos \
    --qos best_effort --count 5 --timeout 15 --require-count \
    >"$qos_best_log" 2>&1 &
  local qos_best_pid=$!
  two_host_procs+=("$qos_best_pid")
  nsenter -t "$holder_b" -m -i -n -- env \
    RMW_IMPLEMENTATION=rmw_qaxon \
    ROS_DOMAIN_ID="$domain" \
    QAXON_DAEMON_PATH="$qaxon_daemon_path" \
    QAXON_MDNS=0 \
    QAXON_DAEMON_PID_FILE="/tmp/qaxon_daemon_b.pid" \
    QAXON_DAEMON_PEER_CACHE=off \
    QAXON_DAEMON_PORT=7402 \
    QAXON_DAEMON_MULTICAST_PORT=7403 \
    QAXON_BROKER_PORT=7900 \
    QAXON_BROKER_BULK_PORT=7901 \
    QAXON_ADVERTISE_ADDRS="$ip_b" \
    QAXON_DAEMON_PEERS="${ip_a}:7403" \
    timeout 10 python3 "$helper_py" sub --topic /qaxon_stress/two_host_qos \
    --qos reliable --count 1 --timeout 8 >"$qos_rel_log" 2>&1 &
  local qos_rel_pid=$!
  two_host_procs+=("$qos_rel_pid")
  sleep 2
  if ! nsenter -t "$holder_a" -m -i -n -- env \
      RMW_IMPLEMENTATION=rmw_qaxon \
      ROS_DOMAIN_ID="$domain" \
      QAXON_DAEMON_PATH="$qaxon_daemon_path" \
      QAXON_MDNS=0 \
      QAXON_DAEMON_PID_FILE="/tmp/qaxon_daemon_a.pid" \
      QAXON_DAEMON_PEER_CACHE=off \
      QAXON_DAEMON_PORT=7402 \
      QAXON_DAEMON_MULTICAST_PORT=7403 \
      QAXON_BROKER_PORT=7900 \
      QAXON_BROKER_BULK_PORT=7901 \
      QAXON_ADVERTISE_ADDRS="$ip_a" \
      QAXON_DAEMON_PEERS="${ip_b}:7403" \
      timeout 10 python3 "$helper_py" pub --topic /qaxon_stress/two_host_qos \
      --qos best_effort --count 15 --rate 10 --wait-subscribers 1 --timeout 8 \
      >"$log_dir/two_host_qos_pub.log" 2>&1; then
    echo "== two-host QoS publisher log ==" >&2
    cat "$log_dir/two_host_qos_pub.log" >&2 || true
    echo "== two-host QoS best subscriber log ==" >&2
    cat "$qos_best_log" >&2 || true
    echo "== two-host QoS reliable subscriber log ==" >&2
    cat "$qos_rel_log" >&2 || true
    fail "two-host pass: cross-host QoS publisher failed"
  fi
  wait "$qos_best_pid" || fail "two-host pass: compatible QoS subscriber timed out"
  wait "$qos_rel_pid" || true
  grep -q "SUB_COUNT 5" "$qos_best_log" ||
    fail "two-host pass: incompatible QoS pair filtered out compatible sample"
  grep -q "SUB_COUNT 0" "$qos_rel_log" ||
    fail "two-host pass: reliable subscriber accepted best-effort host sample"

  kill -9 "$listener_pid" 2>/dev/null || true
  wait "$listener_pid" 2>/dev/null || true
  echo "  [ok] two-host broker relay + QoS filtering"
}

if [[ "${QAXON_TWO_HOST_FUNCTIONAL:-0}" == "1" ]]; then
  two_host_functional
fi

echo "== all rmw_qaxon functional tests passed =="
