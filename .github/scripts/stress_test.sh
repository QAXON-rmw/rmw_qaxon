#!/usr/bin/env bash
# Reusable ROS 2 stress scenarios for rmw_qaxon.
#
# Covers publisher/subscriber kill+respawn, service and action kill+respawn,
# daemon SIGKILL recovery, graceful node removal (ghost cleanup), overflow
# topic registration, large multi-slot payloads, parameters, and QoS
# incompatibility filtering.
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

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
helper="${script_dir}/qaxon_stress_nodes.py"

export RMW_IMPLEMENTATION=rmw_qaxon
export ROS_DOMAIN_ID="${QAXON_STRESS_DOMAIN_ID:-212}"
export QAXON_DAEMON_PATH="${QAXON_DAEMON_PATH:-$PWD/install/rmw_qaxon/lib/qaxon_daemon}"

log_dir="$(mktemp -d)"
declare -a pids=()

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
  for pid in "${pids[@]:-}"; do
    kill -9 "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  pkill -f "qaxon_stress_nodes.py" 2>/dev/null || true
  pkill -x qaxon_broker 2>/dev/null || true
  pkill -x qaxon_daemon 2>/dev/null || true
  pkill -f "ros2cli.daemon.daemonize.*--ros-domain-id ${ROS_DOMAIN_ID}" \
    2>/dev/null || true
  rm -rf "$log_dir" 2>/dev/null || true
}
trap cleanup EXIT

fail() {
  echo "::error::rmw_qaxon stress test failed: $1"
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
  sleep 1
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

wait_for_pid_exit() {
  local pid="$1"
  local timeout="${2:-10}"
  local ticks=0
  local limit=$((timeout * 10))
  while ((ticks < limit)); do
    kill -0 "$pid" 2>/dev/null || return 0
    sleep 0.1
    ticks=$((ticks + 1))
  done
  kill -9 "$pid" 2>/dev/null || true
  return 1
}

echo "== rmw_qaxon stress scenarios (${ROS_DISTRO}, RMW=${RMW_IMPLEMENTATION}) =="

# 1) Publisher/subscriber kill and respawn.
echo "-- 1/13 pub/sub kill-respawn"
reset_state
sub1_log="$log_dir/sub1.log"
python3 "$helper" sub --topic /qaxon_stress/kill --count 1000 --timeout 25 --print \
  >"$sub1_log" 2>&1 &
sub1_pid=$!
pids+=("$sub1_pid")
python3 "$helper" pub --topic /qaxon_stress/kill --count 5 --rate 20 --wait-subscribers 1 \
  >"$log_dir/pub1.log" 2>&1 &
pub1_pid=$!
pids+=("$pub1_pid")
wait "$pub1_pid" || fail "initial publisher failed"
wait_for_log "$sub1_log" "GOT id=4" 10 || fail "initial subscriber did not receive messages"

python3 "$helper" pub --topic /qaxon_stress/kill --count 100 --rate 20 --wait-subscribers 1 \
  >"$log_dir/pub_long.log" 2>&1 &
pub_long_pid=$!
pids+=("$pub_long_pid")
wait_for_log "$sub1_log" "GOT id=6" 10 || fail "streaming publisher did not deliver"
kill -9 "$pub_long_pid" 2>/dev/null || true
wait "$pub_long_pid" 2>/dev/null || true
kill -9 "$sub1_pid" 2>/dev/null || true
wait "$sub1_pid" 2>/dev/null || true

sub2_log="$log_dir/sub2.log"
python3 "$helper" sub --topic /qaxon_stress/kill --count 5 --timeout 12 --print --require-count \
  >"$sub2_log" 2>&1 &
sub2_pid=$!
pids+=("$sub2_pid")
sleep 2
python3 "$helper" pub --topic /qaxon_stress/kill --count 5 --rate 20 --wait-subscribers 1 \
  >"$log_dir/pub2.log" 2>&1
wait "$sub2_pid" || fail "respawned subscriber did not receive all messages"
grep -q "SUB_COUNT 5" "$sub2_log" || fail "respawned subscriber count mismatch"
echo "  [ok] pub/sub kill-respawn"

# 2) Service server kill and respawn.
echo "-- 2/13 service kill-respawn"
reset_state
srv1_log="$log_dir/service1.log"
python3 "$helper" service-server --service /qaxon_stress/add_two_ints >"$srv1_log" 2>&1 &
srv1_pid=$!
pids+=("$srv1_pid")
wait_for_log "$srv1_log" "SERVICE_READY" 10 || fail "initial service server did not start"
result="$(python3 "$helper" service-client --service /qaxon_stress/add_two_ints --a 7 --b 35 --timeout 10)" ||
  fail "initial service call failed"
[[ "$result" == *"SERVICE_RESULT 42"* ]] || fail "initial service result: $result"

kill -9 "$srv1_pid" 2>/dev/null || true
wait "$srv1_pid" 2>/dev/null || true
srv2_log="$log_dir/service2.log"
python3 "$helper" service-server --service /qaxon_stress/add_two_ints >"$srv2_log" 2>&1 &
srv2_pid=$!
pids+=("$srv2_pid")
wait_for_log "$srv2_log" "SERVICE_READY" 10 || fail "respawned service server did not start"
result="$(python3 "$helper" service-client --service /qaxon_stress/add_two_ints --a 10 --b 5 --timeout 10)" ||
  fail "respawned service call failed"
[[ "$result" == *"SERVICE_RESULT 15"* ]] || fail "respawned service result: $result"
echo "  [ok] service kill-respawn"

# 3) Action server kill and respawn (when a Fibonacci action interface is installed).
echo "-- 3/13 action kill-respawn"
if ! python3 -c "from action_tutorials_interfaces.action import Fibonacci" >/dev/null 2>&1 &&
   ! python3 -c "from example_interfaces.action import Fibonacci" >/dev/null 2>&1; then
  echo "  [skip] Fibonacci action interface not installed"
else
  reset_state
  act1_log="$log_dir/action1.log"
  python3 "$helper" action-server --action /qaxon_stress/fibonacci >"$act1_log" 2>&1 &
  act1_pid=$!
  pids+=("$act1_pid")
  wait_for_log "$act1_log" "ACTION_READY" 10 || fail "initial action server did not start"
  result="$(python3 "$helper" action-client --action /qaxon_stress/fibonacci --order 5 --timeout 10)" ||
    fail "initial action call failed"
  [[ "$result" == *"ACTION_RESULT [0, 1, 1, 2, 3]"* ]] ||
    fail "initial action result: $result"

  kill -9 "$act1_pid" 2>/dev/null || true
  wait "$act1_pid" 2>/dev/null || true
  act2_log="$log_dir/action2.log"
  python3 "$helper" action-server --action /qaxon_stress/fibonacci >"$act2_log" 2>&1 &
  act2_pid=$!
  pids+=("$act2_pid")
  wait_for_log "$act2_log" "ACTION_READY" 10 || fail "respawned action server did not start"
  result="$(python3 "$helper" action-client --action /qaxon_stress/fibonacci --order 4 --timeout 10)" ||
    fail "respawned action call failed"
  [[ "$result" == *"ACTION_RESULT [0, 1, 1, 2]"* ]] ||
    fail "respawned action result: $result"
  echo "  [ok] action kill-respawn"
fi

# 4) Daemon SIGKILL recovery while pub/sub is active.
echo "-- 4/13 daemon SIGKILL recovery"
reset_state
daemon_sub_log="$log_dir/daemon_sub.log"
python3 "$helper" sub --topic /qaxon_stress/daemon --count 1000 --timeout 30 --print \
  >"$daemon_sub_log" 2>&1 &
daemon_sub_pid=$!
pids+=("$daemon_sub_pid")
python3 "$helper" pub --topic /qaxon_stress/daemon --count 200 --rate 20 --wait-subscribers 1 \
  >"$log_dir/daemon_pub.log" 2>&1 &
daemon_pub_pid=$!
pids+=("$daemon_pub_pid")
wait_for_log "$daemon_sub_log" "GOT id=2" 10 || fail "daemon test stream did not start"
old_daemon_pids="$(live_pids qaxon_daemon)"
old_daemon_pid="${old_daemon_pids%%$'\n'*}"
[[ -n "$old_daemon_pid" ]] || fail "no qaxon_daemon running during recovery test"
kill -9 "$old_daemon_pid" 2>/dev/null || true

new_daemon_pid=""
for _ in $(seq 1 150); do
  live_candidates="$(live_pids qaxon_daemon)"
  candidate="${live_candidates%%$'\n'*}"
  if [[ -n "$candidate" && "$candidate" != "$old_daemon_pid" ]]; then
    new_daemon_pid="$candidate"
    break
  fi
  sleep 0.1
done
[[ -n "$new_daemon_pid" ]] || fail "qaxon_daemon was not respawned after SIGKILL"
wait_for_log "$daemon_sub_log" "GOT id=40" 15 ||
  fail "pub/sub did not continue after daemon respawn"
echo "  [ok] daemon SIGKILL recovery (pid ${old_daemon_pid} -> ${new_daemon_pid})"

# 5) Graceful node removal clears node and topic ghosts.
echo "-- 5/13 ghost node removal"
reset_state
ghost_log="$log_dir/ghost.log"
python3 "$helper" param-node --name qaxon_stress_ghost --value 9 >"$ghost_log" 2>&1 &
ghost_pid=$!
pids+=("$ghost_pid")
wait_for_log "$ghost_log" "PARAM_READY" 10 || fail "ghost helper node did not start"
sleep 2
ros2 node list --no-daemon >"$log_dir/nodes_before.log" 2>&1 || true
grep -q "/qaxon_stress_ghost" "$log_dir/nodes_before.log" ||
  fail "helper node not visible before shutdown"
kill -TERM "$ghost_pid" 2>/dev/null || true
wait_for_pid_exit "$ghost_pid" 10 || fail "helper node did not exit on SIGTERM"
sleep 1
ros2 node list --no-daemon >"$log_dir/nodes_after.log" 2>&1 || true
if grep -q "/qaxon_stress_ghost" "$log_dir/nodes_after.log"; then
  fail "destroyed node remained as a ghost: $(cat "$log_dir/nodes_after.log")"
fi
ros2 topic list --no-daemon >"$log_dir/topics_after.log" 2>&1 || true
if grep -q "/qaxon_stress/ghost_topic" "$log_dir/topics_after.log"; then
  fail "destroyed node's topic remained as a ghost: $(cat "$log_dir/topics_after.log")"
fi
echo "  [ok] ghost node removal"

# 6) Overflow topic registration beyond the inline per-node table.
echo "-- 6/13 overflow topics"
reset_state
export QAXON_MAX_MESSAGE_SIZE=1024
overflow_log="$log_dir/overflow.log"
python3 "$helper" overflow --prefix /qaxon_stress/overflow --count 300 --duration 20 \
  >"$overflow_log" 2>&1 &
overflow_pid=$!
pids+=("$overflow_pid")
wait_for_log "$overflow_log" "OVERFLOW_READY 300" 15 ||
  fail "overflow node did not create 300 topic pairs"
sleep 1
result="$(python3 "$helper" list-topics --prefix /qaxon_stress/overflow --min-count 300 --timeout 10)" ||
  fail "graph query did not report all overflow topics: $result"
[[ "$result" == *"TOPICS_FOUND"* ]] || fail "unexpected overflow query output: $result"
unset QAXON_MAX_MESSAGE_SIZE
echo "  [ok] overflow topics"

# 7) Large multi-slot payload across processes.
echo "-- 7/13 large multi-slot payload"
reset_state
export QAXON_TOPIC_RING_MB=1
large_size=614400
large_sub_log="$log_dir/large_sub.log"
python3 "$helper" sub --topic /qaxon_stress/large --count 3 --timeout 20 --require-count \
  >"$large_sub_log" 2>&1 &
large_sub_pid=$!
pids+=("$large_sub_pid")
python3 "$helper" pub --topic /qaxon_stress/large --count 3 --rate 2 --size "$large_size" \
  --depth 5 --wait-subscribers 1 >"$log_dir/large_pub.log" 2>&1 &
large_pub_pid=$!
pids+=("$large_pub_pid")
wait "$large_pub_pid" || fail "large payload publisher failed"
wait "$large_sub_pid" || fail "large payload subscriber did not receive all samples"
expected_bytes=$((large_size * 3))
grep -q "SUB_COUNT 3 bytes=${expected_bytes}" "$large_sub_log" ||
  fail "large payload byte count mismatch: $(cat "$large_sub_log")"
unset QAXON_TOPIC_RING_MB
echo "  [ok] large multi-slot payload"

# 8) Parameter get/set round trip.
echo "-- 8/13 parameters"
reset_state
param_log="$log_dir/param.log"
python3 "$helper" param-node --name qaxon_stress_params --value 7 >"$param_log" 2>&1 &
param_pid=$!
pids+=("$param_pid")
wait_for_log "$param_log" "PARAM_READY" 10 || fail "parameter node did not start"
sleep 2
get_out="$(timeout 10 ros2 param get /qaxon_stress_params stress_int 2>&1)" ||
  fail "ros2 param get failed: $get_out"
[[ "$get_out" == *"7"* ]] || fail "unexpected initial parameter value: $get_out"
set_out="$(timeout 10 ros2 param set /qaxon_stress_params stress_int 42 2>&1)" ||
  fail "ros2 param set failed: $set_out"
get_out="$(timeout 10 ros2 param get /qaxon_stress_params stress_int 2>&1)" ||
  fail "ros2 param get after set failed: $get_out"
[[ "$get_out" == *"42"* ]] || fail "parameter was not updated: $get_out"
echo "  [ok] parameters"

# 9) QoS incompatibility filtering (same host).
echo "-- 9/13 QoS incompatibility"
reset_state
qos_best_log="$log_dir/qos_best.log"
qos_rel_log="$log_dir/qos_rel.log"
python3 "$helper" sub --topic /qaxon_stress/qos --qos best_effort --count 5 --timeout 12 \
  --require-count >"$qos_best_log" 2>&1 &
qos_best_pid=$!
pids+=("$qos_best_pid")
python3 "$helper" sub --topic /qaxon_stress/qos --qos reliable --count 1 --timeout 7 \
  >"$qos_rel_log" 2>&1 &
qos_rel_pid=$!
pids+=("$qos_rel_pid")
sleep 2
python3 "$helper" pub --topic /qaxon_stress/qos --qos best_effort --count 15 --rate 10 \
  --wait-subscribers 1 --timeout 10 >"$log_dir/qos_pub.log" 2>&1
wait "$qos_best_pid" || fail "compatible best-effort subscriber did not receive samples"
wait "$qos_rel_pid" || true
grep -q "SUB_COUNT 5" "$qos_best_log" ||
  fail "compatible subscriber count mismatch: $(cat "$qos_best_log")"
grep -q "SUB_COUNT 0" "$qos_rel_log" ||
  fail "incompatible reliable subscriber received samples: $(cat "$qos_rel_log")"
echo "  [ok] QoS incompatibility"

# 10) Content filter evaluation (C-introspection typed take path).
echo "-- 10/13 content filter"
reset_state
filter_log="$log_dir/filter.log"
python3 "$helper" sub-int --topic /qaxon_stress/filter --filter "data > 5"   --count 4 --min-value 6 --require-count --timeout 10 >"$filter_log" 2>&1 &
filter_pid=$!
pids+=("$filter_pid")
python3 "$helper" pub-int --topic /qaxon_stress/filter --count 10 --rate 20   --wait-subscribers 1 --timeout 10 >"$log_dir/filter_pub.log" 2>&1 ||
  fail "content filter publisher failed: $(cat "$log_dir/filter_pub.log")"
wait "$filter_pid" || fail "content filter subscriber failed: $(cat "$filter_log")"
grep -qE "FILTER_VALUES \[6, 7, 8, 9\]" "$filter_log" ||
  fail "content filter delivered unexpected values: $(cat "$filter_log")"
echo "  [ok] content filter"

# 11) Per-subscription QoS in one process.
echo "-- 11/13 per-subscription QoS"
reset_state
two_log="$log_dir/two_subs.log"
python3 "$helper" sub-two --topic /qaxon_stress/two_qos --count 5 --timeout 10 \
  --require-count >"$two_log" 2>&1 &
two_pid=$!
pids+=("$two_pid")
sleep 1
python3 "$helper" pub --topic /qaxon_stress/two_qos --qos best_effort --count 5 \
  --rate 20 --wait-subscribers 1 --timeout 10 >"$log_dir/two_pub.log" 2>&1 ||
  fail "per-subscription QoS publisher failed"
wait "$two_pid" || fail "per-subscription QoS subscribers failed: $(cat "$two_log")"
grep -q "TWO_SUB reliable=0 best_effort=5" "$two_log" ||
  fail "per-subscription QoS leaked best-effort samples to reliable subscriber: $(cat "$two_log")"
echo "  [ok] per-subscription QoS"

# 12) Nested/array fields, %N parameters, and fail-closed invalid filters.
echo "-- 12/13 content filter paths and parameters"
reset_state
pose_sub_log="$log_dir/pose_sub.log"
python3 "$helper" sub-pose --topic /qaxon_stress/pose --count 4 --timeout 10 \
  --require-count \
  --filter "pose.position.x >= %0 AND header.frame_id = 'a OR b'" \
  --filter-param 6 >"$pose_sub_log" 2>&1 &
pose_sub_pid=$!
pids+=("$pose_sub_pid")
sleep 1
python3 "$helper" pub-pose --topic /qaxon_stress/pose --count 10 --rate 20 \
  --wait-subscribers 1 --timeout 10 >"$log_dir/pose_pub.log" 2>&1 ||
  fail "nested content filter publisher failed"
wait "$pose_sub_pid" || fail "nested content filter subscriber failed: $(cat "$pose_sub_log")"
grep -q "FILTER_POSES \[6.0, 7.0, 8.0, 9.0\]" "$pose_sub_log" ||
  fail "nested content filter delivered unexpected poses: $(cat "$pose_sub_log")"

array_sub_log="$log_dir/array_sub.log"
python3 "$helper" sub-array --topic /qaxon_stress/array --count 4 --timeout 10 \
  --require-count --filter "data[0] >= %0" --filter-param 6 \
  >"$array_sub_log" 2>&1 &
array_sub_pid=$!
pids+=("$array_sub_pid")
sleep 1
python3 "$helper" pub-array --topic /qaxon_stress/array --count 10 --rate 20 \
  --wait-subscribers 1 --timeout 10 >"$log_dir/array_pub.log" 2>&1 ||
  fail "array content filter publisher failed"
wait "$array_sub_pid" || fail "array content filter subscriber failed: $(cat "$array_sub_log")"
grep -q "FILTER_ARRAYS \[\[6, 1006\], \[7, 1007\], \[8, 1008\], \[9, 1009\]\]" "$array_sub_log" ||
  fail "array content filter delivered unexpected values: $(cat "$array_sub_log")"

invalid_log="$log_dir/filter_invalid.log"
python3 "$helper" sub-int --topic /qaxon_stress/invalid_filter --count 1 --timeout 3 \
  --filter "unknown_field > 1" --expect-reject >"$invalid_log" 2>&1 ||
  fail "unknown content filter path was not rejected: $(cat "$invalid_log")"
grep -q "FILTER_REJECTED" "$invalid_log" ||
  fail "unknown content filter path did not report rejection: $(cat "$invalid_log")"
echo "  [ok] content filter paths and parameters"

# 13) Multiple ROS nodes and duplicate service servers in one process.
echo "-- 13/13 multi-node discovery and single-execution services"
reset_state
multi_node_log="$log_dir/multi_node.log"
python3 "$helper" multi-node --names qaxon_multi_a,qaxon_multi_b \
  --prefix /qaxon_multi --duration 14 >"$multi_node_log" 2>&1 &
multi_node_pid=$!
pids+=("$multi_node_pid")
wait_for_log "$multi_node_log" "MULTI_NODE_READY" 10 ||
  fail "multi-node helper did not start: $(cat "$multi_node_log")"
sleep 2
ros2 node list --no-daemon >"$log_dir/multi_nodes.log" 2>&1 || true
grep -q "/qaxon_multi_a" "$log_dir/multi_nodes.log" ||
  fail "first node missing from discovery: $(cat "$log_dir/multi_nodes.log")"
grep -q "/qaxon_multi_b" "$log_dir/multi_nodes.log" ||
  fail "second node missing from discovery: $(cat "$log_dir/multi_nodes.log")"
topic_list="$(ros2 topic list --no-daemon 2>&1 || true)"
[[ "$topic_list" == *"/qaxon_multi/node1"* ]] ||
  fail "second node's topic missing from discovery: $topic_list"
kill -TERM "$multi_node_pid" 2>/dev/null || true
wait "$multi_node_pid" 2>/dev/null || true

multi_srv_log="$log_dir/multi_srv.log"
python3 "$helper" multi-service-server --service /qaxon_stress/multi_add \
  --calls 4 --timeout 15 >"$multi_srv_log" 2>&1 &
multi_srv_pid=$!
pids+=("$multi_srv_pid")
wait_for_log "$multi_srv_log" "MULTI_SERVICE_READY" 10 ||
  fail "multi-service server did not start: $(cat "$multi_srv_log")"
result="$(python3 "$helper" multi-service-client --service /qaxon_stress/multi_add \
  --calls 4 --timeout 15)" || fail "multi-service client failed: $result"
[[ "$result" == *"MULTI_SERVICE_CLIENT completed=4"* ]] ||
  fail "unexpected multi-service client result: $result"
wait "$multi_srv_pid" || fail "multi-service server failed: $(cat "$multi_srv_log")"
grep -q "MULTI_SERVICE counts=" "$multi_srv_log" ||
  fail "multi-service server missing counts: $(cat "$multi_srv_log")"
counts_line="$(grep -o 'MULTI_SERVICE counts=\[[0-9]*, [0-9]*\]' "$multi_srv_log" | tail -n 1)"
python3 - "$counts_line" <<'PYEOF' || fail "service request executed more or fewer than once: $multi_srv_log"
import re, sys
match = re.search(r"counts=\[(\d+), (\d+)\]", sys.argv[1] or "")
if not match:
    raise SystemExit(1)
if int(match.group(1)) + int(match.group(2)) != 4:
    raise SystemExit(1)
PYEOF
echo "  [ok] multi-node discovery and single-execution services"

echo "== all rmw_qaxon stress scenarios passed =="
