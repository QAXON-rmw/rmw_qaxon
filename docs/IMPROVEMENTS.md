# QAXON improvement backlog

Status of the work to close the remaining gaps against stock RMWs. Each item
was added only after a measured or structural reason; experiments that did not
help are recorded as rejected.

## Landed

- Daemon/broker crash recovery: session watchdog, discovery-segment takeover,
  stale-PID protection, broker endpoint re-redial.
- Service/client eventfd correctness: the SCM hub stores a hub-owned dup and
  returns a dup of the owner eventfd for additional same-process handles.
  Unshaped 8-client service p50: 0.78-0.91 ms -> 0.31 ms on all five transports.
- QUIC congestion selection: `QAXON_QUIC_CONGESTION=no|bbr|cubic`. Cubic is an
  opt-in for multi-hop Wi-Fi; longer A/B runs were not consistently better than
  the unthrottled default, so the default stays `no`.
- Striped QUIC bulk: large low-rate best-effort frames use up to four uni
  streams; high-rate camera streams stay on the persistent stream.
- Typed publisher and subscription loans through message introspection.
  Publisher loans: 500/500 valid on all five transports.
- Service serialization/take buffers are thread-local, removing per-call
  malloc/free for 64 KiB services. The request/response envelope header and
  serialized payload are now written into the ring in one scatter publish, so
  a 64 KiB call no longer builds a temporary envelope `Vec`.
- `rmw_wait` treats any epoll wake as a hint and probes every entity in the
  wait set instead of requiring the eventfd token to belong to this process.
  This preserves wakeups when multiple processes share a topic eventfd and one
  drains the semaphore token first.
- Service/client request and response serialization callbacks are resolved
  once at endpoint creation instead of dispatching the typesupport on every
  call. Type support dispatch also selects the C or C++ library from the
  handle's own identifier instead of asking both.
- Broker prewarm and late-attach replay. The supervisor seeds the broker domain
  set from `ROS_DOMAIN_ID` (default 0) so the broker can start before the first
  local endpoint, and an outbound pub/sub bridge replays the current
  generation's retained samples when it attaches after the publisher's first
  writes. Cold-start fanout improved from 98.3% to 98.7%; with the harness's
  discovery warmup (which the matrix already uses) the 16-host fanout reaches
  100% and the heterogeneous mesh 99.8-99.9%. The mesh workload also waits for
  each host to discover both its upstream publisher and downstream subscriber
  before starting, so an occasional incomplete graph snapshot cannot look like
  permanent delivery loss.
- Reliable SHM backpressure. The ring header now carries a consumer watermark
  that only real reads advance, plus a 32-entry per-reader cursor table.
  Reliable publishers/broker injections wait up to
  `QAXON_RELIABLE_BACKPRESSURE_MS` (default 100 ms) for the slowest live reader
  instead of lapping unread slots. The 64 B reliable Wi-Fi cell moved from
  89-96% to 100% delivery on all five transports; best-effort rings are
  unchanged. Entries idle for five seconds are reaped and re-registered on the
  next read, so a crashed reader cannot block the ring forever.
- On-new message/request/response callbacks. `rmw_wait` claims and invokes the
  endpoint callback before returning a ready entity, and a 200 us fallback
  dispatcher covers event-only executors that do not wait on that endpoint.
  The shared claim prevents duplicate notifications. The focused validation
  took 400/400 published messages through the subscription callback and saw
  201 callbacks for 200 service calls (the extra is the warmup call).
- Zero-config mDNS/DNS-SD discovery (`_qaxon._udp.local.`) alongside the
  existing multicast/broadcast HELLOs. Resolved addresses feed the unicast
  HELLO list, so a network that filters QAXON's custom UDP ports but forwards
  Bonjour still converges. `QAXON_MDNS=0` disables it. Verified with two
  isolated containers: each daemon logged the other's mDNS address and
  completed the HELLO exchange.
- Dynamic message takes on Jazzy+: `rmw_take_dynamic_message`,
  `rmw_take_dynamic_message_with_info`, and `rmw_serialization_support_init`
  load the selected serialization library, wrap the serialized take, and call
  `rosidl_dynamic_typesupport_dynamic_data_deserialize`. Humble has no dynamic
  RMW API. The Jazzy image builds cleanly; runtime coverage is limited to the
  compile path because the benchmark matrix has no dynamic-type workload.
- QoS event callbacks. `rmw_event_set_callback` now registers with the
  dispatcher, and `rmw_wait` includes the event monitor fd and marks ready
  events. Auto-registered publisher/subscription deadline and liveliness
  handles are reused instead of creating a second untriggered event. The
  focused offered-deadline test reports callbacks after 50 ms.
- Per-subscription reliable cursors. `qaxon_session_register_reader` gives each
  ROS subscription its own token in the ring reader table;
  `take_next_reader` advances that token. Two subscriptions on one topic in
  one process now have independent reliable cursors (600/600 each in the
  focused run).
- Separate QUIC bulk connection and TCP/TLS large-frame fix. The broker binds a
  second QUIC endpoint, advertises it as `bulk_port`, and runs a second
  `HostLinkManager` with `bulk=true`. Low-rate frames at or above 256 KiB use
  it when the topic's previous send was at least 100 ms ago; high-rate camera
  streams stay on control. TCP/TLS 1 MiB Wi-Fi moved from 0-10% delivery
  (3.8 s p50) to **20/20 at ~459 ms** on all five QAXON transports. The
  unshaped TCP 1 MiB p50 moved from ~0.8-1.1 ms to ~2.3 ms because the frame
  used QUIC; the RTT gate below restores 1.05-1.52 ms on a clean link.
  `QAXON_BROKER_QUIC_BULK=0` remains the hard opt-out.
- Large reliable sensor streams are latest-wins by QoS. A 1 MiB reliable
  camera topic with a stalled reader kept the publisher at 30 Hz (600/600 in
  20 s) instead of throttling to ~10 Hz (207 samples); the 64 B reliable Wi-Fi
  cells still deliver 100%. Reliable non-stream topics keep the bounded wait
  at every size, and the broker now leaves samples in the ring when a
  non-stream reliable outbound queue is full instead of dropping the oldest.
- TCP large-frame selection uses the TCP path's measured RTT. On a clean wired
  link a 1 MiB frame stays on the four-stream TCP path (p50 1.0-1.5 ms, down
  from ~2.3 ms); on the shaped Wi-Fi profile the RTT gate selects QUIC bulk
  (30/30 at ~459 ms, unchanged). `QAXON_TCP_BULK_RTT_MS` defaults to 10 ms.
- Small pub/sub frames on TCP control links use the QUIC bulk connection.
  Service/action synthetic topics stay on control. The 64 B best-effort Wi-Fi
  cells moved from 92-95% at 11.3-11.5 ms p50 to 97-98% at 8.6-9.1 ms on all
  four TCP variants; reliable 64 B stayed at 100% and fell from 11.5 to
  8.6-9.6 ms. The 16-host fanout (100%) and mesh (99.8-100%, all hosts, zero
  discovery timeouts) were unchanged.
- systemd user unit for `qaxon_daemon`.

- Hot-path audit (November 2026):
  - `rmw_wait` keeps one epoll fd and its registrations per wait set. A
    readiness fast path skips epoll entirely when data is already available;
    `strace -c` on a 100 Hz subscriber shows no per-wait `epoll_create1` /
    `close` and only delta `epoll_ctl` calls.
  - Graph snapshots borrow the session's existing discovery mapping instead of
    re-mmaping the multi-megabyte segment per query. Topic names and types are
    fetched as pairs in one FFI call, and the snapshot is released with the
    context.
  - The daemon recomputes its O(nodes^2 x topics^2) match graph only when the
    discovery generation changes (or a pending node activates/departs), not on
    every 10 ms tick. Process liveness uses a fixed `/proc` buffer and a 250 ms
    cache; the daemon integration restart test is serial-safe.
  - Same-host take clones the ring handle, drops the subscription lock before
    copying the payload, computes the oldest sequence once, and prunes
    timestamp/GID metadata every 128 takes instead of every take.
  - Service take/peek uses thread-local envelope buffers, the C bridge avoids a
    per-call `max_len` Vec, timestamp and publisher GID come from one session
    lookup, and GIDs no longer build two formatted Strings per publish.
  - The on-new callback dispatcher starts only when a real callback is
    registered, polls at 1 ms, and sleeps 100 ms when idle.
  - Compression env/level, TCP debug env, and the default no-ACL check are
    cached/off the hot path; empty deadline/liveliness monitor maps skip their
    write locks.
  - Broker drains move the drained payload into the last relay queue instead of
    copying it, wait for a slow reliable reader outside the bridge-wide lock,
    and skip service/action backpressure so a slow client cannot stall the host
    link.
  - PID files are validated as `qaxon_daemon` before any signal, so a stale or
    recycled PID cannot terminate an unrelated process.
  - `derive_interests` inverts its loops to one node-table pass plus a
    topic-indexed remote subscription map. Peer sync writes only the used topic
    prefix and indexes existing entries once; the daemon match pass copies
    subscription hashes rather than full topic entries.
  - Publisher/subscription FastRTPS serialization callbacks are resolved once
    at creation instead of per publish/take. The daemon's max-message and
    compression/TCP-debug decisions are cached, broker pending batches reuse
    their Vec, and per-host send maps are pruned.
  - The 8-client no-stress service p50 moved from 0.31 ms to 0.16-0.17 ms on
    QUIC/plain/session transports (TLS-only 0.31 ms); action-basic none moved
    from 0.44 ms to 0.22-0.34 ms.
  - Camera/YOLO fix: sensor/nav topics are exempt from reliable backpressure
    at every size. A small (64x64) reliable `Image` stream with a 5 Hz slow
    reader kept the publisher at 30 Hz and the fast reader at 300/300 samples;
    before this change a compressed image below 16 KiB could throttle the
    camera to the slow reader's rate. Visual sensor readers more than four
    frames behind jump to the newest retained frame, so a slow inference or
    display node does not replay a stale backlog. `QAXON_SENSOR_LATEST_WINS=0`
    restores sequential reads.
  - Camera/YOLO lag is now handled without any topic or message-type list.
    Short KEEP_LAST QoS streams are latest-wins; frame-sized reliable payloads
    skip the backpressure wait; a reader with more than one queued sample jumps
    to the newest sample once the oldest pending one exceeds
    `QAXON_STALE_BACKLOG_MS` (100 ms); and large reliable frames use a two-frame
    outbound broker queue instead of a seconds-long FIFO. A 64x64 reliable
    `Image` at 30 Hz read by a 300 ms consumer kept the publisher at 360/360
    and bounded reader age below 300 ms (82-276 ms across runs), versus 8.3 s
    with `QAXON_SENSOR_LATEST_WINS=0`. A 64x64 camera plus a 100 ms republisher
    bounded the original topic at 59 ms and the annotated topic at 361 ms.
  - Topic ring sizing no longer has a per-type/per-topic table. Shallow
    KEEP_LAST streams get one large slot per frame (a 5-deep ring gets ~3.2 MiB
    slots) and deep histories keep 64 KiB slots, all within
    `QAXON_TOPIC_RING_MB` (16 MiB). Payload storage is contiguous with a
    separate metadata array, so a whole multi-slot record can be serialized or
    deserialized in place. The C++ take path also keeps its grown receive
    buffer for later takes instead of probing the size again for every large
    image. `get_topic_names_and_types` and
    `get_service_names_and_types` are sorted, so `ros2 topic list` is ordered.
  - Reliable non-stream topics now wait for ring room at every message size;
    the old 16 KiB cutoff no longer turns large reliable data into best-effort
    overwrites. The broker outbound queue gained admission control: when a
    non-stream reliable queue is full, `RingBridge` leaves the sample in the
    local ring and retries after the queue drains, so the publisher observes
    backpressure instead of the broker dropping the oldest sample. Best-effort
    and frame-sized stream topics keep their latest-wins behavior. A focused
    20 KiB reliable queue-wait test covers the publisher side and a broker
    admission test covers the no-drop retry.
  - Direct CDR for contiguous spans. Slot metadata moved to a separate array
    so payload slots form one contiguous region; multi-slot allocations jump
    to the next physical boundary instead of wrapping, keeping every record
    contiguous. `rmw_publish` serializes straight into the reserved span and
    `rmw_take` deserializes straight from it, for both single-slot and
    multi-slot messages. Remote, transient-local, filtered, and lifespan
    subscriptions fall back automatically (`QAXON_DIRECT_CDR=0` restores the
    old path). A 1280x720 30 Hz best-effort camera is 0.88 ms p50 / 1.58 ms
    p99; 1080p moved from **2.1 ms to 1.22 ms p50** and stayed 150/150.
    Publisher CPU over 6 s fell from 0.08-0.09 s to 0.04-0.05 s, while
    180/180 images were delivered.
  - Direct TCP/TLS service path. When `QAXON_DIRECT_SESSION` (or
    `QAXON_DIRECT_SERVICE`) is enabled, clients and servers can exchange service
    request/response envelopes directly over the per-session listener instead
    of taking both broker hops. The receiver injects into the existing service
    request/response ring, and any failure or local endpoint falls back to the
    SHM/broker path. On `qaxon_plain`, services_small moved from 0.304 ms to
    **0.156 ms p50**, services_large from 0.314 ms to **0.220 ms**, and
    actions from 0.387 ms to **0.193 ms**; the 8-client p99 moved from 0.309 ms
    to **0.174 ms**. On `qaxon_tls`, services_large moved 0.461 ms to
    **0.350 ms**, the 8-client p50 0.307 ms to **0.164 ms**, and actions
    0.408 ms to **0.277 ms**.
  - Direct QUIC service path. The same session listener and service-aware
    routing now work over the default QUIC broker transport. After the HELLO
    exchange, each peer/direction keeps one unidirectional stream, so
    successive calls do not open a stream per frame. Service requests target
    the lowest matching host, matching the broker's one-host execution policy;
    responses send to one session per matching client host because all clients
    on a host share the response ring. A missing direct host or any send
    failure falls back to the SHM/broker path. Cross-host none-stress:
    services_large moved from 0.467 ms to **0.328 ms p50** (p99 0.630 ms to
    **0.500 ms**), the 8-client cell from 0.17-0.30 ms to **0.171 ms p50**
    (p95 0.312 ms to **0.201 ms**), services_small p95 from 0.31 ms to
    **0.165 ms** at parity p50, and actions from ~0.28 ms to **~0.25 ms p50**.
    QKD and mTLS profiles stay on the broker path.
  - Service request take peeks only the 40-byte envelope header and copies the
    payload directly from the ring, removing one full-payload copy per request.
    Service request/response subscription handles are cloned before the copy,
    so one service take no longer blocks other service endpoints in the same
    process. A 64 KiB request spanning several ring slots is covered by a unit
    test.

## Open, prioritized

1. **Service/action latency.** A single 64 B service call is 0.16 ms and
   matches the stock RMWs. The direct service path now covers TCP/TLS and QUIC
   when `QAXON_DIRECT_SERVICE`/`QAXON_DIRECT_SESSION` is enabled: plain
   services_small 0.156 ms, services_large 0.220 ms, TLS 8-client p50
   0.164 ms; QUIC services_large 0.328 ms, 8-client p50 0.171 ms, actions
   ~0.25 ms. Small single calls are at parity with the broker. The direct path
   is opt-in and classic-only; QKD/mTLS deployments still use the broker, and
   per-client response channels are not needed while sessions on a host share
   the response ring.
2. **Default QUIC large-frame latency.** The 20 Mbit/s Wi-Fi 1 MiB cell
   (~459 ms) and the 691 KiB robot camera (~300-360 ms) are at link capacity,
   so no transport change can beat them. On a clean link QUIC 1 MiB is
   ~2.4 ms p50 versus TCP 1.05-1.52 ms; AES-256-GCM lowers it to ~2.0 ms,
   while 1400/1450-byte UDP payloads and Cubic/BBR did not change the median.
   The remaining gap is QUIC's user-space packet processing, not queueing.
   `QAXON_QUIC_CIPHER=aes256` is the available opt-in; the default stays
   ChaCha20 for portable hosts. The matrix now exposes
   `BENCH_COMM_LARGE_RATE`, `QAXON_TOPIC_RING_MB`, and
   `QAXON_SERVICE_MAX_MESSAGE_SIZE` for focused A/B runs.
3. **SROS2 parity.** Authentication, access control, enclaves, and per-topic
   authorization are still missing. QKD/PQC is not a substitute. A real
   implementation needs keystore loading, mutual certificate auth, enclave
   identity in the handshake, and permissions enforcement. The staged plan is
   in [`SECURITY_ROADMAP.md`](SECURITY_ROADMAP.md); the first milestone is
   optional mutual TLS for deployments that already have a CA, followed by
   enclave propagation and SROS2 permissions. Do not ship a partial
   permissions parser or an unauthenticated "SROS2" label.
4. **mDNS edge cases.** mDNS cannot cross AP client isolation or a network
   that drops 5353; those need a seed service or relay. C++-typesupport
   content filtering remains limited.
5. **Cold start.** Broker prewarm and late-attach replay cover the transport
   side; auto-start at package install/boot is still a deployment step.
6. **Best-effort scheduler stalls.** A rare 0.4-0.5 s host stall still drops a
   contiguous best-effort block because the destination ring is overwritten.
   Deeper rings would deliver stale samples after the stall, so this is left
   as a best-effort tail rather than hidden by buffering.
7. **Broker reconciliation and per-topic locking.** `derive_interests` rescans
   the node table for every local topic on each 100 ms reconcile, and the
   `RingBridge` mutex is still held across `pump`/inject payload copies. A
   per-topic bridge map with per-topic actors and an inverted planner pass (one
   node-table scan per reconcile) are the next structural wins. Merely changing
   the outer `Mutex` to an `RwLock` was measured and reverted; see below.
8. **Service response path.** Request take copies the payload directly from
   the ring, but responses for several clients share one ring and are scanned by
   GID. A per-client response ring or a native service stream is needed to
   remove the scan and the remaining copy. Removing the copy while keeping the
   shared-ring scan did not move the service p50/p99 in an A/B, so it was
   reverted.

## Rejected after measurement

- Variable-size byte-log ring (layout v3): replaced the fixed-slot span ring
  with one metadata entry per message and a packed byte log. A same-process
  64 KiB service stress passed, but cross-host `services_large` occasionally
  timed out (2 of 32 calls in one run) and the measured medians were
  unchanged (clean-link 1 MiB 2.79-2.87 ms in both layouts, services_large
  ~0.47 ms, small/concurrent/actions within noise). The span ring already
  carries variable sizes up to ring capacity, so the rewrite added a loss
  path without a measured latency win. Reverted.
- Service ring depth 16/32, broker flush batch 2/4/8/16, and a Unix-datagram
  broker wake socket: the 8-client service p50 stayed 0.31 ms (TCP) / 0.46 ms
  (QUIC), and the wake socket worsened fanout/mesh p50 by ~40 us and added no
  service win. Reverted.
- Reconcile interval 500 ms: mesh p99 did not improve over 100 ms and remote
  graph updates would be delayed; reverted.
- Bulk-specific congestion controller and a Cubic control default: explicit
  `no` on the bulk link plus Cubic on control did not reproduce the short
  10-frame robot win over 30 s (250-414 ms p50, worse p90) and one CPU+Wi-Fi
  run delivered 38/40. `QAXON_QUIC_CONGESTION` remains the explicit opt-in;
  the default is unchanged.
- Moving 256-800 KiB QUIC frames from the bulk link to control: a 691 KiB
  robot frame measured 338-368 ms on either path, so the original rule
  (QUIC bulk for every low-rate large frame, TCP bulk only above
  `QAXON_QUIC_BULK_MIN_BYTES`) was kept.
- All-topic slot cap/keep-all/publisher backpressure prototype: mesh delivery
  stayed 98.3-98.7%, median p50 increased, and one run lost two hosts.
  Reverted. That run also mixed in the startup prefix, which was the real mesh
  loss. The reliable-only consumer-watermark wait above is a different design:
  it never blocks best-effort and improved the targeted reliable Wi-Fi cell.
- Best-effort broker FIFO 32: fanout delivery unchanged.
- Best-effort small-topic ring depth 64 without attach replay: fanout delivery
  unchanged, because the broker started at the newest sequence and never read
  the retained prefix.
- QUIC datagrams disabled: fanout delivery 98.1% vs 98.4% with datagrams.
- QUIC bulk on every large frame: camera daemon-restart Wi-Fi stalled at
  860/1800 with a 31 s gap. The per-topic 100 ms guard keeps 30 Hz camera
  traffic on the persistent stream (1755/1800, 600 ms gap).
- Outer `RingBridge` `RwLock` instead of `Mutex`: a clean A/B built from
  `bc14420` versus the lock variant kept `services_small` at ~0.157 ms p50,
  left `services_concurrent` in the same 0.17-0.31 ms band, and did not improve
  actions or p99; reverted. Per-topic actors or a direct session path are
  needed to remove the broker hop itself.
- Service response direct payload copy while keeping the shared response ring:
  `services_large` stayed at ~0.466 ms p50 in both A/B runs and p99 was noise;
  the remaining cost is the broker hop/scan, not the 64 KiB copy. Reverted;
  per-client response rings or native service streams are the structural fix.
