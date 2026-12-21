pub mod dds;
pub mod direct;
pub mod events;
pub mod graph;
pub mod publish;
pub mod routing;
pub mod service;
pub mod subscribe;

// Submodules only add impl Session methods — no types to re-export

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

pub(crate) const SERVICE_REQUEST_PREFIX: &str = "__qaxon_service_request:";
pub(crate) const SERVICE_RESPONSE_PREFIX: &str = "__qaxon_service_response:";
const DAEMON_PID_FILE: &str = "/tmp/qaxon_daemon.pid";

fn daemon_pid_file_path() -> String {
    std::env::var("QAXON_DAEMON_PID_FILE")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| DAEMON_PID_FILE.to_string())
}
const DAEMON_START_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Debug)]
pub(crate) struct GraphEventFd {
    pub original: i32,
    pub signal: i32,
}

impl Drop for GraphEventFd {
    fn drop(&mut self) {
        if self.signal >= 0 {
            let _ = unsafe { libc::close(self.signal) };
            self.signal = -1;
        }
    }
}

pub(crate) fn is_service_topic_metadata(name: &str) -> bool {
    name.starts_with(SERVICE_REQUEST_PREFIX) || name.starts_with(SERVICE_RESPONSE_PREFIX)
}

/// Relay kind for a daemon-registered topic name.
pub(crate) fn classify_topic_name(name: &str) -> crate::broker::bridge::TopicKind {
    if name.starts_with(SERVICE_REQUEST_PREFIX) {
        crate::broker::bridge::TopicKind::ServiceRequest
    } else if name.starts_with(SERVICE_RESPONSE_PREFIX) {
        crate::broker::bridge::TopicKind::ServiceResponse
    } else {
        crate::broker::bridge::TopicKind::PubSub
    }
}

fn max_message_size_override() -> Option<usize> {
    static OVERRIDE: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();
    *OVERRIDE.get_or_init(|| {
        std::env::var("QAXON_MAX_MESSAGE_SIZE")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
    })
}

/// Per-topic ring data budget. Slot size and depth are derived from this and
/// the requested QoS history, so no message type or topic name is special.
fn topic_ring_bytes() -> usize {
    static BYTES: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *BYTES.get_or_init(|| {
        std::env::var("QAXON_TOPIC_RING_MB")
            .ok()
            .and_then(|value| value.trim().parse::<usize>().ok())
            .map(|mb| mb.saturating_mul(1024 * 1024))
            .unwrap_or(16 * 1024 * 1024)
            .max(64 * 1024)
    })
}

/// Whether a QoS history describes a short streaming pipe.
///
/// KEEP_LAST with a small depth is the QoS shape of camera, LiDAR, and
/// inference streams. Those topics are latest-wins: an old sample is worth
/// less than the freshest one, so a slow display must not throttle the
/// publisher or build a stale relay backlog. The rule uses QoS only, not the
/// message type or topic name.
pub(crate) fn is_streaming_history(history: &crate::qos::HistoryKind) -> bool {
    static MAX_DEPTH: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let max_depth = *MAX_DEPTH.get_or_init(|| {
        std::env::var("QAXON_STREAM_MAX_DEPTH")
            .ok()
            .and_then(|value| value.trim().parse::<usize>().ok())
            .unwrap_or(16)
    });
    matches!(history, crate::qos::HistoryKind::KeepLast { depth } if *depth <= max_depth)
}

/// Minimum payload size for a short KEEP_LAST topic to be treated as a frame
/// stream. Small reliable control messages keep bounded backpressure; image,
/// point-cloud, and inference frames are latest-wins.
pub(crate) fn stream_frame_bytes() -> usize {
    static BYTES: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *BYTES.get_or_init(|| {
        std::env::var("QAXON_STREAM_FRAME_BYTES")
            .ok()
            .and_then(|value| value.trim().parse::<usize>().ok())
            .unwrap_or(4 * 1024)
    })
}

pub(crate) fn is_streaming_frame(history: &crate::qos::HistoryKind, bytes: usize) -> bool {
    bytes >= stream_frame_bytes() && is_streaming_history(history)
}

/// Minimum ring depth for transient-local topics.
///
/// Each latched publisher keeps one sample, and `/tf_static` normally has
/// several writers (robot_state_publisher, camera and sensor drivers). A
/// shared two-slot ring lets the newest writer overwrite the older latched
/// transforms, so a late tf2 listener sees only part of the fixed tree.
const TRANSIENT_LOCAL_MIN_DEPTH: usize = 16;

/// Derive the slot size and ring depth for a topic from its QoS history and
/// the per-topic byte budget.
///
/// Shallow KEEP_LAST histories get larger slots so a camera or point-cloud
/// frame usually occupies one contiguous slot and can be serialized directly
/// into the ring. The total ring budget stays approximately
/// `QAXON_TOPIC_RING_MB`; deep histories keep small slots and the requested
/// depth. A configured maximum below the 64 KiB default is treated as an
/// explicit small ring and keeps the requested QoS depth.
pub(crate) fn topic_ring_layout(qos: &QosProfile, configured: usize) -> (usize, usize) {
    let requested_depth = match qos.history {
        crate::qos::HistoryKind::KeepLast { depth } => depth.clamp(2, 4096),
        crate::qos::HistoryKind::KeepAll => 256,
    };
    let requested_depth = if qos.durability == crate::qos::Durability::TransientLocal {
        requested_depth.max(TRANSIENT_LOCAL_MIN_DEPTH)
    } else {
        requested_depth
    };
    let slot_floor = max_message_size_override().unwrap_or(configured).max(64);
    if slot_floor < crate::qos::DEFAULT_MAX_MESSAGE_SIZE {
        return (slot_floor, requested_depth);
    }
    let budget = topic_ring_bytes().min(crate::local::max_ring_data_bytes());
    let max_slots = (budget / slot_floor).clamp(2, 4096);
    let depth = requested_depth.min(max_slots);
    let slot_size = slot_floor.max(budget / depth);
    (slot_size, depth)
}

/// Age after which a subscriber that is more than one message behind jumps to
/// the newest retained sample instead of replaying a stale backlog.
pub(crate) fn stale_backlog_timeout() -> Option<Duration> {
    static TIMEOUT: std::sync::OnceLock<Option<Duration>> = std::sync::OnceLock::new();
    *TIMEOUT.get_or_init(|| {
        let ms = std::env::var("QAXON_STALE_BACKLOG_MS")
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(100);
        (ms > 0).then(|| Duration::from_millis(ms))
    })
}

/// Whether the single-slot direct CDR publish/take path is enabled.
pub(crate) fn direct_cdr_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var("QAXON_DIRECT_CDR")
            .map(|value| value.trim() != "0")
            .unwrap_or(true)
    })
}

pub(crate) fn sensor_latest_wins() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var("QAXON_SENSOR_LATEST_WINS")
            .map(|value| value.trim() != "0")
            .unwrap_or(true)
    })
}

/// Bounded wait before a reliable publisher or broker injection overwrites an
/// unread ring slot. Long enough to absorb a Wi-Fi retransmission burst, short
/// enough that a dead consumer cannot wedge the publisher indefinitely.
pub(crate) fn reliable_backpressure_timeout() -> Duration {
    static TIMEOUT: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
    *TIMEOUT.get_or_init(|| {
        std::env::var("QAXON_RELIABLE_BACKPRESSURE_MS")
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .map(|ms| Duration::from_millis(ms.clamp(0, 5000)))
            .unwrap_or_else(|| Duration::from_millis(100))
    })
}

/// Ensure the qaxon discovery daemon is running on this machine.
/// If not found, spawn it and wait for it to initialize.
fn ensure_daemon_running() -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    // A large launch starts many ROS processes concurrently. Without a
    // cross-process lock, several sessions can all observe "no daemon" and
    // terminate each other's just-spawned daemon before its SHM is ready.
    let lock_path = format!("/tmp/qaxon_daemon-{}.start.lock", unsafe {
        libc::geteuid()
    });
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(lock_path)?;
    let rc = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    ensure_daemon_running_locked()
}

fn collect_child_stderr(
    handle: &mut Option<std::thread::JoinHandle<()>>,
    buffer: &std::sync::Arc<std::sync::Mutex<String>>,
) -> String {
    if let Some(handle) = handle.take() {
        let _ = handle.join();
    }
    buffer.lock().unwrap().clone()
}

fn ensure_daemon_running_locked() -> std::io::Result<()> {
    use crate::daemon::discovery_shm::{is_process_alive, shm_name, ShmDiscovery};

    match open_live_daemon_shm(std::time::Duration::from_millis(0)) {
        Ok(shm) => {
            let pid = shm.header().daemon_pid;
            let st = shm.header().daemon_proc_starttime;
            if is_process_alive(pid, st) {
                return Ok(());
            }
            drop(shm);
            // Keep the segment: the restarted daemon reuses it so live
            // sessions keep their node-table entries and SHM rings.
            terminate_daemon_from_pid_file();
            terminate_orphan_daemon_processes();
        }
        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound => {
            // The segment can still be valid even though its owner died:
            // live sessions keep the mapping and their rings. Never unlink it
            // here, or those sessions are stranded on an orphaned inode while
            // the replacement daemon creates a fresh segment they cannot see.
            if daemon_pid_file_process_alive() {
                if wait_for_live_daemon_shm(DAEMON_START_TIMEOUT)? {
                    return Ok(());
                }
                terminate_daemon_from_pid_file();
            } else {
                // Drop a stale PID file left by an unclean shutdown. The
                // replacement daemon uses the same path and must be able to
                // acquire it.
                let _ = std::fs::remove_file(daemon_pid_file_path());
            }
            terminate_orphan_daemon_processes();
        }
        Err(ref e) if e.kind() == std::io::ErrorKind::InvalidData => {
            if wait_for_live_daemon_shm(DAEMON_START_TIMEOUT)? {
                return Ok(());
            }
            ShmDiscovery::destroy(&shm_name()).ok();
            terminate_daemon_from_pid_file();
            terminate_orphan_daemon_processes();
        }
        Err(e) => {
            return Err(e);
        }
    }

    let daemon_path = find_daemon_binary()?;

    let mut cmd = std::process::Command::new(&daemon_path);
    if let Ok(port) = std::env::var("QAXON_DAEMON_PORT") {
        if !port.trim().is_empty() {
            cmd.arg("--port").arg(port.trim());
        }
    }
    cmd.arg("--pid-file").arg(daemon_pid_file_path());
    cmd.stdout(std::process::Stdio::null());
    cmd.stderr(std::process::Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| std::io::Error::other(format!("spawn daemon {}: {}", daemon_path, e)))?;

    // Drain stderr on a dedicated thread. The pipe has a bounded kernel
    // buffer; if the daemon logs more than that before exiting, polling
    // `try_wait` while nobody reads would block it on write forever.
    let stderr_shared = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let mut stderr_handle = child.stderr.take().map(|mut pipe| {
        let buffer = stderr_shared.clone();
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = std::io::Read::read_to_string(&mut pipe, &mut text);
            *buffer.lock().unwrap() = text;
        })
    });

    let start = std::time::Instant::now();
    loop {
        if start.elapsed() >= DAEMON_START_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            let detail = format!("timed out (no SHM after {:?})", DAEMON_START_TIMEOUT);
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("daemon failed to start ({})", detail),
            ));
        }

        match child.try_wait() {
            Ok(Some(status)) => {
                let stderr_buf = collect_child_stderr(&mut stderr_handle, &stderr_shared);
                if status.success() {
                    let remaining = DAEMON_START_TIMEOUT.saturating_sub(start.elapsed());
                    if wait_for_live_daemon_shm(remaining)? {
                        return Ok(());
                    }
                }
                if stderr_buf.contains("daemon already running") {
                    let remaining = DAEMON_START_TIMEOUT.saturating_sub(start.elapsed());
                    if wait_for_live_daemon_shm(remaining)? {
                        return Ok(());
                    }
                }
                return Err(std::io::Error::other(format!(
                    "daemon failed to start (exited with {}: {})",
                    status,
                    stderr_buf.trim()
                )));
            }
            Ok(None) => {}
            Err(_) => {}
        }

        if open_live_daemon_shm(std::time::Duration::from_millis(0)).is_ok() {
            // The daemon publishes SHM before all sockets are bound. Give
            // it a short stabilization window so a later bind failure
            // (common when another namespace already owns the daemon port)
            // is reported as a daemon startup error instead of as a stale
            // "daemon process is not alive" SHM connection failure.
            std::thread::sleep(std::time::Duration::from_millis(100));
            match child.try_wait() {
                Ok(Some(status)) => {
                    let stderr_buf = collect_child_stderr(&mut stderr_handle, &stderr_shared);
                    if status.success() {
                        return Ok(());
                    }
                    ShmDiscovery::destroy(&shm_name()).ok();
                    if stderr_buf.contains("daemon already running") {
                        let remaining = DAEMON_START_TIMEOUT.saturating_sub(start.elapsed());
                        if wait_for_live_daemon_shm(remaining)? {
                            return Ok(());
                        }
                    }
                    return Err(std::io::Error::other(format!(
                        "daemon failed to start (exited with {}: {})",
                        status,
                        stderr_buf.trim()
                    )));
                }
                Ok(None) => {
                    return Ok(());
                }
                Err(_) => {
                    return Ok(());
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

fn process_exists(pid: i32) -> bool {
    std::path::Path::new(&format!("/proc/{}", pid)).exists()
}

fn daemon_pid_file_process_alive() -> bool {
    crate::daemon::discovery_shm::pid_file_owner(&daemon_pid_file_path()).is_some()
}

fn open_live_daemon_shm(
    timeout: std::time::Duration,
) -> std::io::Result<crate::daemon::discovery_shm::ShmDiscovery> {
    use crate::daemon::discovery_shm::{is_process_alive, shm_name, ShmDiscovery};

    let start = std::time::Instant::now();
    loop {
        let current_err = match ShmDiscovery::open(&shm_name()) {
            Ok(shm) => {
                let pid = shm.header().daemon_pid;
                let st = shm.header().daemon_proc_starttime;
                if is_process_alive(pid, st) {
                    return Ok(shm);
                }
                std::io::Error::new(std::io::ErrorKind::NotFound, "daemon process is not alive")
            }
            Err(ref e)
                if e.kind() == std::io::ErrorKind::NotFound
                    || e.kind() == std::io::ErrorKind::InvalidData =>
            {
                std::io::Error::new(e.kind(), e.to_string())
            }
            Err(e) => {
                return Err(e);
            }
        };

        if start.elapsed() >= timeout {
            return Err(current_err);
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

fn wait_for_live_daemon_shm(timeout: std::time::Duration) -> std::io::Result<bool> {
    match open_live_daemon_shm(timeout) {
        Ok(_) => Ok(true),
        Err(ref e)
            if e.kind() == std::io::ErrorKind::NotFound
                || e.kind() == std::io::ErrorKind::InvalidData
                || e.kind() == std::io::ErrorKind::TimedOut =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

fn terminate_daemon_from_pid_file() {
    use crate::daemon::discovery_shm::{is_process_alive, pid_file_owner, read_proc_starttime};

    let path = daemon_pid_file_path();
    if let Some(pid) = pid_file_owner(&path) {
        let starttime = read_proc_starttime(pid).unwrap_or(0);
        unsafe {
            libc::kill(pid as i32, libc::SIGTERM);
        }
        let start = std::time::Instant::now();
        while is_process_alive(pid, starttime)
            && start.elapsed() < std::time::Duration::from_secs(1)
        {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        if is_process_alive(pid, starttime) {
            unsafe {
                libc::kill(pid as i32, libc::SIGKILL);
            }
        }
    }
    let _ = std::fs::remove_file(path);
}

fn terminate_orphan_daemon_processes() {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return;
    };
    let current_pid = std::process::id() as i32;
    let current_uid = unsafe { libc::geteuid() };
    let mut pids = Vec::new();

    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        if pid <= 0 || pid == current_pid {
            continue;
        }

        let proc_dir = entry.path();
        let Ok(meta) = std::fs::metadata(&proc_dir) else {
            continue;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.uid() != current_uid {
                continue;
            }
        }

        let comm = std::fs::read_to_string(proc_dir.join("comm")).unwrap_or_default();
        let exe_is_daemon = std::fs::read_link(proc_dir.join("exe"))
            .ok()
            .and_then(|path| path.file_name().map(|name| name == "qaxon_daemon"))
            .unwrap_or(false);
        let cmdline = std::fs::read(proc_dir.join("cmdline")).unwrap_or_default();
        let cmdline_args: Vec<String> = cmdline
            .split(|byte| *byte == 0)
            .filter(|arg| !arg.is_empty())
            .map(|arg| String::from_utf8_lossy(arg).to_string())
            .collect();
        let argv0_is_daemon = cmdline_args
            .first()
            .and_then(|arg| std::path::Path::new(arg).file_name())
            .map(|name| name == "qaxon_daemon")
            .unwrap_or(false);

        if comm.trim() != "qaxon_daemon" && !exe_is_daemon && !argv0_is_daemon {
            continue;
        }

        if let Some(pos) = cmdline_args.iter().position(|arg| arg == "--pid-file") {
            if cmdline_args.get(pos + 1).map(String::as_str)
                != Some(daemon_pid_file_path().as_str())
            {
                continue;
            }
        }

        pids.push(pid);
    }

    for pid in &pids {
        unsafe {
            libc::kill(*pid, libc::SIGTERM);
        }
    }

    let start = std::time::Instant::now();
    while start.elapsed() < std::time::Duration::from_secs(1) {
        if pids.iter().all(|pid| !process_exists(*pid)) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    for pid in pids {
        if process_exists(pid) {
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
    }
}

/// Cargo profile directory (`target/debug` or `target/release`) that contains
/// the running executable, when it lives in a Cargo target tree.
///
/// `cargo test` places test binaries in `target/<profile>/deps`, while the
/// daemon is built one level up in `target/<profile>`. Matching the profile
/// keeps a test binary from spawning a stale daemon built for another profile,
/// whose shared-memory layout may not match the current build and would make
/// session creation wait for a handshake that can never succeed.
fn cargo_profile_dir(exe: &std::path::Path) -> Option<std::path::PathBuf> {
    let parent = exe.parent()?;
    let profile_dir = if parent.file_name().is_some_and(|name| name == "deps") {
        parent.parent()?
    } else {
        parent
    };
    matches!(
        profile_dir.file_name().and_then(|name| name.to_str()),
        Some("debug") | Some("release")
    )
    .then(|| profile_dir.to_path_buf())
}

fn daemon_binary_candidates(
    exe: Option<&std::path::Path>,
    library_dir: Option<&std::path::Path>,
    cwd: Option<&std::path::Path>,
    path_env: Option<&str>,
) -> Vec<std::path::PathBuf> {
    let mut candidates = Vec::new();

    if let Some(lib_dir) = library_dir {
        candidates.push(lib_dir.join("qaxon_daemon"));
        candidates.push(lib_dir.join("../bin/qaxon_daemon"));
    }

    let profile_dir = exe.and_then(cargo_profile_dir);
    if let Some(dir) = exe.and_then(|exe| exe.parent()) {
        candidates.push(dir.join("qaxon_daemon"));
    }
    if let Some(profile_dir) = &profile_dir {
        candidates.push(profile_dir.join("qaxon_daemon"));
    }

    if let Some(cwd) = cwd {
        match profile_dir.as_ref().and_then(|dir| dir.file_name()) {
            Some(profile) => {
                candidates.push(cwd.join("target").join(profile).join("qaxon_daemon"));
            }
            None => {
                candidates.push(cwd.join("target/release/qaxon_daemon"));
                candidates.push(cwd.join("target/debug/qaxon_daemon"));
            }
        }
    }

    if let Some(path_env) = path_env {
        for dir in path_env.split(':') {
            if !dir.is_empty() {
                candidates.push(std::path::Path::new(dir).join("qaxon_daemon"));
            }
        }
    }

    let mut seen = std::collections::HashSet::new();
    candidates.retain(|path| seen.insert(path.clone()));
    candidates
}

fn find_daemon_binary() -> std::io::Result<String> {
    if let Ok(path) = std::env::var("CARGO_BIN_EXE_qaxon_daemon") {
        if std::path::Path::new(&path).exists() {
            return Ok(path);
        }
    }

    if let Ok(path) = std::env::var("QAXON_DAEMON_PATH") {
        if std::path::Path::new(&path).exists() {
            return Ok(path);
        }
    }

    let exe = std::env::current_exe().ok();
    let cwd = std::env::current_dir().ok();
    let library_dir = find_own_library_dir().map(std::path::PathBuf::from);
    let path_env = std::env::var("PATH").ok();

    for candidate in daemon_binary_candidates(
        exe.as_deref(),
        library_dir.as_deref(),
        cwd.as_deref(),
        path_env.as_deref(),
    ) {
        if candidate.exists() {
            return Ok(candidate.to_string_lossy().to_string());
        }
    }

    Err(
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "qaxon_daemon binary not found — set QAXON_DAEMON_PATH or ensure it is installed with rmw_qaxon"
        )
    )
}

#[repr(C)]
#[derive(Copy, Clone)]
struct DlInfo {
    dli_fname: *const std::ffi::c_char,
    dli_fbase: *mut std::ffi::c_void,
    dli_sname: *const std::ffi::c_char,
    dli_saddr: *mut std::ffi::c_void,
}

extern "C" {
    fn dladdr(addr: *const std::ffi::c_void, info: *mut DlInfo) -> std::ffi::c_int;
}

fn dladdr_library_dir(fn_ptr: *const std::ffi::c_void) -> Option<String> {
    let mut info: DlInfo = unsafe { std::mem::zeroed() };
    let ret = unsafe { dladdr(fn_ptr, &mut info) };
    if ret == 0 || info.dli_fname.is_null() {
        return None;
    }
    let cstr = unsafe { std::ffi::CStr::from_ptr(info.dli_fname) };
    let path = cstr.to_string_lossy();
    std::path::Path::new(path.as_ref())
        .parent()
        .map(|p| p.to_string_lossy().to_string())
}

fn proc_maps_library_dir() -> Option<String> {
    let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
    for line in maps.lines() {
        if line.contains("librmw_qaxon.so") || line.contains("libqaxon_core") {
            if let Some(idx) = line.find('/') {
                let path = &line[idx..].trim_end();
                if let Some(parent) = std::path::Path::new(path).parent() {
                    return Some(parent.to_string_lossy().to_string());
                }
            }
        }
    }
    None
}

fn find_own_library_dir() -> Option<String> {
    if let Some(d) =
        dladdr_library_dir(crate::c_bridge::qaxon_session_create as *const std::ffi::c_void)
    {
        return Some(d);
    }
    if let Some(d) = proc_maps_library_dir() {
        return Some(d);
    }
    None
}

use crate::events::EventMonitor;
use crate::filter::ContentFilter;
use crate::local::LocalPubSub;
use crate::quic_transport::QuicTransport;
use crate::resource::LeakyBucket;
use crate::security::AclEngine;
use crate::types::{NodeId, QosProfile, RemoteQos, ServiceId, TopicHash};

type RetainedRemoteSamples = HashMap<TopicHash, VecDeque<(u64, Vec<u8>)>>;

pub(crate) fn local_channel_name(domain_id: u32, topic_hash: TopicHash) -> String {
    format!("domain_{}_topic_{}", domain_id, topic_hash)
}

/// Collect all non-loopback local IP addresses (both IPv4 and IPv6).
fn collect_local_ips_non_loopback() -> Vec<std::net::IpAddr> {
    use std::sync::OnceLock;
    static LOCAL_IPS: OnceLock<Vec<std::net::IpAddr>> = OnceLock::new();
    LOCAL_IPS
        .get_or_init(|| {
            let mut ips = Vec::new();
            unsafe {
                let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
                if libc::getifaddrs(&mut ifap) == 0 {
                    let mut cur = ifap;
                    while !cur.is_null() {
                        let ifa = &*cur;
                        if !ifa.ifa_addr.is_null() {
                            let family = (*ifa.ifa_addr).sa_family as i32;
                            if family == libc::AF_INET || family == libc::AF_INET6 {
                                let ip = match family {
                                    libc::AF_INET => {
                                        let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                                        std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                                            sin.sin_addr.s_addr.to_ne_bytes(),
                                        ))
                                    }
                                    libc::AF_INET6 => {
                                        let sin6 = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                                        std::net::IpAddr::V6(std::net::Ipv6Addr::from(
                                            sin6.sin6_addr.s6_addr,
                                        ))
                                    }
                                    _ => unreachable!(),
                                };
                                if !ip.is_loopback() {
                                    ips.push(ip);
                                }
                            }
                        }
                        cur = (*cur).ifa_next;
                    }
                    libc::freeifaddrs(ifap);
                }
            }
            ips
        })
        .clone()
}

pub fn detect_local_ipv4s() -> Vec<[u8; 4]> {
    let mut addrs: Vec<[u8; 4]> = Vec::new();
    for addr in &collect_local_ips_non_loopback() {
        if let std::net::IpAddr::V4(ipv4) = addr {
            if !ipv4.is_unspecified() {
                addrs.push(ipv4.octets());
            }
        }
    }
    if addrs.is_empty() {
        addrs.push([127, 0, 0, 1]);
    }
    addrs
}

/// True unless `QAXON_GATEWAY=0`. Gateway mode keeps per-process QUIC off.
pub fn gateway_enabled() -> bool {
    std::env::var("QAXON_GATEWAY")
        .map(|value| value.trim() != "0")
        .unwrap_or(true)
}

/// Guards the process-global `QAXON_GATEWAY` environment variable, which
/// `gateway_enabled` consults during session creation.  Tests that only read
/// it take [`gateway_env_read`], so they may run concurrently; the single test
/// that mutates it takes [`gateway_env_write`] and thus runs alone.
#[cfg(test)]
static GATEWAY_ENV_LOCK: std::sync::RwLock<()> = std::sync::RwLock::new(());

/// Shared guard for tests that create sessions (reading `QAXON_GATEWAY`) without
/// mutating the environment.
#[cfg(test)]
pub(crate) fn gateway_env_read() -> std::sync::RwLockReadGuard<'static, ()> {
    GATEWAY_ENV_LOCK
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Exclusive guard for the test that mutates `QAXON_GATEWAY`.
#[cfg(test)]
pub(crate) fn gateway_env_write() -> std::sync::RwLockWriteGuard<'static, ()> {
    GATEWAY_ENV_LOCK
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// IPv4 addresses advertised to peers, honoring `QAXON_ADVERTISE_ADDRS`.
///
/// Shared by per-process QUIC sessions and the host broker so a NAT or
/// multi-homed deployment configures the override once.
/// Pick the local IPv4 addresses the kernel would use to reach the configured
/// static daemon peers. A multi-homed host otherwise advertises its Ethernet,
/// Wi-Fi, Docker, and bridge addresses and the peer may try the wrong one.
fn peer_facing_ipv4s() -> Vec<[u8; 4]> {
    use std::net::ToSocketAddrs;

    let mut tokens: Vec<String> = Vec::new();
    if let Ok(value) = std::env::var("QAXON_DAEMON_PEERS") {
        tokens.extend(
            value
                .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
                .map(str::trim)
                .filter(|token| !token.is_empty())
                .map(str::to_string),
        );
    }
    if let Ok(path) = std::env::var("QAXON_DAEMON_PEERS_FILE") {
        if let Ok(text) = std::fs::read_to_string(&path) {
            tokens.extend(
                text.lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty() && !line.starts_with('#'))
                    .map(str::to_string),
            );
        }
    }

    let mut peers = Vec::new();
    for token in tokens {
        match token.to_socket_addrs() {
            Ok(addrs) => {
                for addr in addrs {
                    if addr.is_ipv4() && !peers.contains(&addr) {
                        peers.push(addr);
                    }
                }
            }
            Err(error) => {
                eprintln!("rmw_qaxon: ignoring peer '{token}' for address selection: {error}");
            }
        }
    }

    let mut addrs: Vec<[u8; 4]> = Vec::new();
    for peer in peers {
        let Ok(socket) = std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0)) else {
            continue;
        };
        // UDP connect() sends no packet; it only asks the kernel to select the
        // source address/interface for this destination.
        if socket.connect(peer).is_err() {
            continue;
        }
        if let Ok(std::net::SocketAddr::V4(local)) = socket.local_addr() {
            let octets = local.ip().octets();
            if !addrs.contains(&octets) {
                addrs.push(octets);
            }
        }
    }
    addrs
}

pub fn advertised_ipv4s() -> Vec<[u8; 4]> {
    let Ok(value) = std::env::var("QAXON_ADVERTISE_ADDRS") else {
        let peer_addrs = peer_facing_ipv4s();
        if !peer_addrs.is_empty() {
            return peer_addrs;
        }
        return detect_local_ipv4s();
    };

    let mut addrs = Vec::new();
    for raw in value.split(',') {
        let candidate = raw.trim();
        if candidate.is_empty() {
            continue;
        }
        match candidate.parse::<std::net::Ipv4Addr>() {
            Ok(ip) if !ip.is_unspecified() => addrs.push(ip.octets()),
            _ => eprintln!("rmw_qaxon: ignoring invalid QAXON_ADVERTISE_ADDRS entry '{candidate}'"),
        }
    }

    if addrs.is_empty() {
        detect_local_ipv4s()
    } else {
        addrs.truncate(crate::daemon::discovery_shm::MAX_QUIC_ADDRS);
        addrs
    }
}

use crate::graph_cache::GraphCache;

/// Information about a topic endpoint.
#[derive(Debug, Clone)]
pub struct TopicEndpointInfo {
    /// Node name owning the endpoint.
    pub node_name: String,
    /// Node namespace.
    pub node_namespace: String,
    /// Message type string.
    pub topic_type: String,
    /// Topic name.
    pub topic_name: String,
    /// Globally unique identifier.
    pub gid: [u8; 16],
    /// QoS profile.
    pub qos: QosProfile,
    /// Transport kind string.
    pub transport_kind: String,
    /// Per-endpoint DDS named partitions.
    pub partitions: Vec<String>,
    /// Per-endpoint static DDS data tags (name, value), sorted by name.
    pub data_tags: Vec<(String, String)>,
}

/// Communication session managing pub/sub, services, and remote transport.
///
/// A `Session` owns all publishers, subscriptions, and service endpoints
/// for a single node. It handles local shared-memory communication and
/// optional remote QUIC transport with daemon-based discovery.
pub struct Session {
    /// Unique node identifier.
    pub node_id: NodeId,
    /// ROS domain ID for this session.
    pub domain_id: u32,
    /// Local publishers keyed by topic hash.
    publishers: Mutex<HashMap<TopicHash, Arc<LocalPubSub>>>,
    publisher_counts: Mutex<HashMap<TopicHash, usize>>,
    /// Local subscriptions keyed by topic hash. Shared with the optional
    /// session-direct listener so another publisher can deliver straight into
    /// this process's rings.
    subscriptions: Arc<Mutex<HashMap<TopicHash, Arc<LocalPubSub>>>>,
    /// Subscriptions the optional session-direct listener may inject into.
    /// Includes normal topics plus service request/response rings.
    direct_subscriptions: Arc<Mutex<HashMap<TopicHash, Arc<LocalPubSub>>>>,
    subscription_counts: Mutex<HashMap<TopicHash, usize>>,
    /// Optional QUIC transport for data streams.
    pub quic_transport: Option<Arc<QuicTransport>>,
    /// Remote route table mapping topic hashes to peer addresses.
    pub remote_routes: Arc<Mutex<HashMap<TopicHash, Vec<SocketAddr>>>>,
    /// Service request subscriptions keyed by service ID.
    service_request_subs: Mutex<HashMap<ServiceId, Arc<LocalPubSub>>>,
    service_server_counts: Mutex<HashMap<ServiceId, usize>>,
    /// First request sequence each server should read. Captured when the
    /// request ring is created, before registration makes it reachable, so a
    /// request racing service creation is not skipped.
    service_initial_seqs: Mutex<HashMap<ServiceId, u64>>,
    /// Service response publishers keyed by service ID.
    service_response_pubs: Mutex<HashMap<ServiceId, Arc<LocalPubSub>>>,
    /// Service request publishers keyed by service ID.
    service_request_pubs: Mutex<HashMap<ServiceId, Arc<LocalPubSub>>>,
    service_client_counts: Mutex<HashMap<ServiceId, usize>>,
    /// Service response subscriptions keyed by service ID.
    service_response_subs: Mutex<HashMap<ServiceId, Arc<LocalPubSub>>>,
    /// Registered service-server endpoints: `service_id -> [(server_token, initial_seq)]`.
    service_server_tokens: Mutex<HashMap<ServiceId, Vec<(u64, u64)>>>,
    /// Request sequence -> owning server token per service. Used to make
    /// several same-session servers sharing one request ring execute each
    /// request exactly once.
    service_request_claims: Mutex<HashMap<ServiceId, HashMap<u64, u64>>>,
    /// Monotonic token for service-server endpoints.
    next_service_server_token: AtomicU64,
    /// Round-robin cursor across matching remote servers per service topic.
    service_peer_cursor: Mutex<HashMap<TopicHash, usize>>,
    /// Monotonic per-session service request id returned to rcl/rclcpp.
    service_request_sequence: AtomicU64,
    /// Per-topic bandwidth rate limiters.
    publishers_budget: Mutex<HashMap<TopicHash, LeakyBucket>>,
    /// Access-control list engine.
    acl_engine: Mutex<AclEngine>,
    /// True while the ACL engine has at least one rule. The default no-ACL
    /// deployment can then skip the per-publish name lookup and engine lock.
    acl_active: AtomicBool,
    /// SROS2 keystore permission policy for this session's enclave.
    security_policy: RwLock<Option<Arc<crate::security_config::EnclavePolicy>>>,
    /// Fast path flag matching `security_policy.is_some()`.
    security_active: AtomicBool,
    /// Per-session dynamic DDS partition override. `None` falls back to
    /// `QAXON_DDS_PARTITION`; this never mutates process-global state.
    dds_partition_override: RwLock<Option<Vec<String>>>,
    /// Per-session dynamic DDS static data-tag override. `None` falls back to
    /// `QAXON_DDS_DATA_TAGS`.
    dds_data_tags_override: RwLock<Option<HashMap<String, String>>>,
    /// Maps a subscription reader token to the endpoint GID that registered
    /// it so take-time checks use that exact endpoint's DDS metadata.
    subscription_reader_gids: Mutex<HashMap<(TopicHash, u64), [u8; 16]>>,
    /// Cached graph state.
    graph_cache: GraphCache,
    /// Shared node name readable by the discovery background thread.
    node_name_shared: Arc<RwLock<String>>,
    /// Live ROS nodes registered on this context, in creation order. The
    /// session has one primary discovery slot plus one extra identity slot per
    /// additional node so remote peers see every node, including nodes with no
    /// endpoints. `node_identity_slots` tracks those extra slots.
    live_node_names: Mutex<Vec<(String, String)>>,
    /// Additional discovery slots for live nodes other than the primary slot's
    /// advertised identity: `(name, namespace, slot_index)`.
    node_identity_slots: Mutex<Vec<(String, String, usize)>>,
    /// Monotonic sequence for synthetic node ids assigned to identity slots.
    next_node_identity_seq: AtomicU64,
    /// Monotonic endpoint sequence used to derive distinct GIDs for multiple
    /// publishers/subscriptions of the same topic in one session.
    next_endpoint_gid: AtomicU64,
    /// Known node-to-address mapping.
    known_addrs: Arc<RwLock<HashMap<NodeId, SocketAddr>>>,
    /// Topics advertised to peers via discovery.
    published_topics: Arc<RwLock<Vec<TopicHash>>>,
    /// Subscriptions advertised to peers via discovery.
    subscribed_topics: Arc<RwLock<Vec<TopicHash>>>,
    /// Cache of topic hash → human-readable name, populated from discovery HELLOs.
    pub(crate) topic_name_cache: Arc<RwLock<HashMap<TopicHash, String>>>,
    /// Cache of topic hash → type string, populated from discovery HELLOs.
    pub(crate) topic_type_cache: Arc<RwLock<HashMap<TopicHash, String>>>,
    /// Cache of (node_id, topic_hash) → publisher RemoteQos. Kept separate from
    /// the subscription cache because a node may both publish and subscribe to
    /// the same topic with different QoS; the last-registered entity must not
    /// clobber the other side's policy (lifespan, durability, retention depth).
    pub(crate) publisher_qos_cache: Arc<RwLock<HashMap<(u64, TopicHash), RemoteQos>>>,
    /// Cache of (node_id, topic_hash) → subscription RemoteQos.
    pub(crate) subscription_qos_cache: Arc<RwLock<HashMap<(u64, TopicHash), RemoteQos>>>,
    /// Per-subscription QoS keyed by `(topic_hash, reader_token)` so several
    /// subscriptions to one topic in the same session keep independent QoS
    /// compatibility, lifespan, and backlog decisions.
    pub(crate) subscription_reader_qos: Mutex<HashMap<(TopicHash, u64), RemoteQos>>,
    /// Duplicated graph guard condition eventfds to trigger on topology changes.
    pub(crate) graph_event_fds: Arc<RwLock<Vec<GraphEventFd>>>,
    /// Event monitor for deadline/liveliness.
    event_monitor: Option<Arc<EventMonitor>>,
    event_monitor_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// Per-(topic, seq) publish timestamps for lifespan enforcement.
    message_timestamps: Mutex<HashMap<(TopicHash, u64), Instant>>,
    /// Content filters per topic.
    content_filters: Mutex<HashMap<TopicHash, ContentFilter>>,
    /// Auto-registered QoS event handles per publisher topic, so
    /// `destroy_publisher` can release the monitor state they hold.
    publisher_event_handles: Mutex<HashMap<TopicHash, Vec<crate::events::EventHandle>>>,
    /// Auto-registered QoS event handles per subscription topic, so
    /// `destroy_subscription` can release the monitor state they hold.
    subscription_event_handles: Mutex<HashMap<TopicHash, Vec<crate::events::EventHandle>>>,
    remote_recv_queues: Mutex<HashMap<TopicHash, Arc<crate::subscriber_queue::SubscriberQueue>>>,
    /// Legacy per-process QUIC history retained for TRANSIENT_LOCAL late
    /// joiners and for reliable writers while their first remote match is
    /// being established. Gateway sessions relay through SHM and skip it.
    retained_remote_samples: Mutex<RetainedRemoteSamples>,
    /// Remote nodes that already received the retained history for a topic.
    retained_remote_peers: Arc<Mutex<HashMap<TopicHash, std::collections::HashSet<NodeId>>>>,
    /// Remote retained-history transfers currently running.
    retained_remote_pending: Arc<Mutex<HashMap<TopicHash, std::collections::HashSet<NodeId>>>>,
    /// Forces route synchronization to retry a retained-history transfer after
    /// an asynchronous QUIC failure, even when the daemon graph is unchanged.
    retained_remote_retry: Arc<AtomicBool>,
    /// Whether the first graph query has been made. When false, the first
    /// query waits briefly to let discovery populate remote topology.
    first_graph_query: AtomicBool,
    /// SHM connection to the local discovery daemon
    daemon_shm: Option<crate::daemon::discovery_shm::ShmDiscovery>,
    /// Host-broker wake word (`Some` in gateway mode). Signalled on every
    /// publish so the broker's relay loop reacts immediately instead of
    /// polling the topic rings.
    broker_wake: Option<Arc<crate::broker::wake::BrokerWake>>,
    /// Optional direct large-frame connection to remote brokers. This bypasses
    /// the local SHM ring and broker queue when no local subscriber exists.
    direct_bulk: Mutex<Option<Arc<crate::session::direct::DirectBulk>>>,
    direct_seq: AtomicU64,
    /// Parsed once on the first direct-capable publish.
    direct_config: std::sync::OnceLock<Option<crate::session::direct::DirectConfig>>,
    /// Cached direct routes, invalidated by the discovery graph generation.
    direct_routes: Mutex<HashMap<TopicHash, crate::session::direct::DirectRoute>>,
    /// Optional per-session direct receiver for TCP transports.
    direct_listener: Option<crate::session::direct::DirectListener>,
    /// Optional direct connections to remote subscriber sessions.
    direct_sessions: Mutex<Option<Arc<crate::session::direct::DirectSessionSender>>>,
    /// Direct publisher sequence counter shared by broker and session links.
    /// (The existing `direct_seq` field is reused.)
    /// Slot index in the daemon's node table
    daemon_slot: usize,
    /// True when this session claimed `daemon_slot`. The daemon's own
    /// query-only session maps slot 0 without owning it.
    owns_daemon_slot: bool,
    include_all_domains: bool,
    /// Last seen daemon response_gen for incremental match sync
    daemon_last_response_gen: AtomicU64,
    /// Stops background route synchronization as soon as the ROS context
    /// enters shutdown, before publishers and subscriptions are destroyed.
    shutdown_requested: AtomicBool,
    /// Stops the daemon watchdog when the session shuts down.
    daemon_watchdog_stop: Arc<AtomicBool>,
}

impl Session {
    /// Allocate a distinct 16-byte GID for a local endpoint.
    pub(crate) fn next_endpoint_gid(&self, prefix: &str, topic_hash: TopicHash) -> [u8; 16] {
        let seq = self
            .next_endpoint_gid
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        crate::types::make_gid_with_seq(prefix, self.node_id, topic_hash, seq)
    }

    /// Create a local-only session.
    ///
    /// # Arguments
    /// * `node_id` - Unique node identifier
    pub fn new(node_id: NodeId, domain_id: u32) -> Self {
        let node_name = format!("node_{}", node_id);
        let node_name_shared = Arc::new(RwLock::new(node_name.clone()));
        let event_monitor = EventMonitor::new().map(Arc::new).ok();
        let event_monitor_thread = event_monitor.as_ref().map(|em| em.spawn_monitor());
        let acl_engine = AclEngine::from_env();
        let acl_active = AtomicBool::new(!acl_engine.is_empty());
        Self {
            node_id,
            domain_id,
            publishers: Mutex::new(HashMap::new()),
            publisher_counts: Mutex::new(HashMap::new()),
            subscriptions: Arc::new(Mutex::new(HashMap::new())),
            direct_subscriptions: Arc::new(Mutex::new(HashMap::new())),
            subscription_counts: Mutex::new(HashMap::new()),
            quic_transport: None,
            remote_routes: Arc::new(Mutex::new(HashMap::new())),
            service_request_subs: Mutex::new(HashMap::new()),
            service_server_counts: Mutex::new(HashMap::new()),
            service_initial_seqs: Mutex::new(HashMap::new()),
            service_response_pubs: Mutex::new(HashMap::new()),
            service_request_pubs: Mutex::new(HashMap::new()),
            service_client_counts: Mutex::new(HashMap::new()),
            service_response_subs: Mutex::new(HashMap::new()),
            service_server_tokens: Mutex::new(HashMap::new()),
            service_request_claims: Mutex::new(HashMap::new()),
            next_service_server_token: AtomicU64::new(1),
            service_peer_cursor: Mutex::new(HashMap::new()),
            service_request_sequence: AtomicU64::new(1),
            publishers_budget: Mutex::new(HashMap::new()),
            acl_engine: Mutex::new(acl_engine),
            acl_active,
            security_policy: RwLock::new(None),
            security_active: AtomicBool::new(false),
            dds_partition_override: RwLock::new(None),
            dds_data_tags_override: RwLock::new(None),
            subscription_reader_gids: Mutex::new(HashMap::new()),
            graph_cache: GraphCache::new(&node_name),
            node_name_shared,
            live_node_names: Mutex::new(Vec::new()),
            node_identity_slots: Mutex::new(Vec::new()),
            next_node_identity_seq: AtomicU64::new(1),
            next_endpoint_gid: AtomicU64::new(1),
            known_addrs: Arc::new(RwLock::new(HashMap::new())),
            published_topics: Arc::new(RwLock::new(Vec::new())),
            subscribed_topics: Arc::new(RwLock::new(Vec::new())),
            topic_name_cache: Arc::new(RwLock::new(HashMap::new())),
            topic_type_cache: Arc::new(RwLock::new(HashMap::new())),
            publisher_qos_cache: Arc::new(RwLock::new(HashMap::new())),
            subscription_qos_cache: Arc::new(RwLock::new(HashMap::new())),
            subscription_reader_qos: Mutex::new(HashMap::new()),
            graph_event_fds: Arc::new(RwLock::new(Vec::new())),
            event_monitor,
            event_monitor_thread: Mutex::new(event_monitor_thread),
            message_timestamps: Mutex::new(HashMap::new()),
            content_filters: Mutex::new(HashMap::new()),
            publisher_event_handles: Mutex::new(HashMap::new()),
            subscription_event_handles: Mutex::new(HashMap::new()),
            remote_recv_queues: Mutex::new(HashMap::new()),
            retained_remote_samples: Mutex::new(HashMap::new()),
            retained_remote_peers: Arc::new(Mutex::new(HashMap::new())),
            retained_remote_pending: Arc::new(Mutex::new(HashMap::new())),
            retained_remote_retry: Arc::new(AtomicBool::new(false)),
            first_graph_query: AtomicBool::new(true),
            daemon_shm: None,
            broker_wake: None,
            direct_bulk: Mutex::new(None),
            direct_seq: AtomicU64::new(1),
            direct_config: std::sync::OnceLock::new(),
            direct_routes: Mutex::new(HashMap::new()),
            direct_listener: None,
            direct_sessions: Mutex::new(None),
            daemon_slot: 0,
            owns_daemon_slot: false,
            include_all_domains: false,
            daemon_last_response_gen: AtomicU64::new(0),
            shutdown_requested: AtomicBool::new(false),
            daemon_watchdog_stop: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Create a session with QUIC transport.
    ///
    /// # Arguments
    /// * `node_id` - Unique node identifier
    /// * `port` - QUIC listen port (0 for OS-assigned)
    ///
    /// # Returns
    /// `Ok(Session)` on success, or an I/O error if the QUIC endpoint cannot be created.
    pub fn with_quic(node_id: NodeId, port: u16, domain_id: u32) -> std::io::Result<Self> {
        use crate::daemon::discovery_shm::futex_wake;
        use crate::quic_transport::install_quic_crypto;

        // Reject invalid fail-closed profiles before waiting for a daemon
        // which will reject the same configuration and exit.
        crate::security::validate_pre_daemon_runtime()
            .map_err(|error| std::io::Error::other(format!("remote security setup: {error}")))?;

        // 1. Ensure daemon is running
        ensure_daemon_running()?;
        crate::security::validate_runtime()
            .map_err(|error| std::io::Error::other(format!("remote security setup: {error}")))?;

        // 2. Install crypto provider for rustls
        install_quic_crypto();

        // 3. Create QUIC transport
        let qt = QuicTransport::new(port)?;
        let quic_port = qt.local_addr().as_ref().map(|a| a.port()).unwrap_or(0);
        let quic_addrs = advertised_ipv4s();
        qt.start();

        // 3. Connect to daemon SHM. The daemon may have created the SHM name
        // before finishing header/table initialization, so wait for a live,
        // layout-compatible mapping instead of falling back to local-only mode.
        let shm = open_live_daemon_shm(DAEMON_START_TIMEOUT)
            .map_err(|e| std::io::Error::other(format!("shm connect: {}", e)))?;
        if crate::hardening::uid_isolation_required() && shm.header().daemon_pid != 0 {
            crate::hardening::verify_peer_uid_isolation(
                shm.header().daemon_pid,
                "session local daemon",
            )
            .map_err(std::io::Error::other)?;
        }

        // 4. Find free slot and register. Read the process identity before
        // publishing the claim so the claimed slot does not sit in Claiming
        // while /proc/<pid>/stat is read.
        let pid = std::process::id();
        let proc_starttime = crate::daemon::discovery_shm::read_proc_starttime(pid).unwrap_or(0);
        let slot = shm
            .claim_free_slot()
            .ok_or_else(|| std::io::Error::other("no free slots in daemon"))?;

        {
            let entry = &mut shm.node_table_mut()[slot];
            entry.node_id = node_id;
            entry.domain_id = domain_id;
            entry.pid = pid;
            entry.proc_starttime = proc_starttime;
            entry.quic_port = quic_port;
            let count = quic_addrs
                .len()
                .min(crate::daemon::discovery_shm::MAX_QUIC_ADDRS);
            for (i, addr) in quic_addrs.iter().take(count).enumerate() {
                entry.quic_addrs[i] = *addr;
            }
            entry.quic_addr_count = count as u32;
            entry.pub_count = 0;
            entry.sub_count = 0;
            entry.match_count = 0;
            entry.overflow_of = 0;
            entry.last_seen_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            entry.state.store(1, std::sync::atomic::Ordering::Release); // Pending
        }

        // 5. Notify daemon
        shm.header()
            .generation
            .fetch_add(1, std::sync::atomic::Ordering::Release);
        futex_wake(&shm.header().generation);

        // 6. Wait for daemon ack (poll response_gen)
        let wait_start = std::time::Instant::now();
        let entry = &mut shm.node_table_mut()[slot];
        while wait_start.elapsed() < std::time::Duration::from_secs(1) {
            let gen = entry
                .response_gen
                .load(std::sync::atomic::Ordering::Acquire);
            if gen != 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }

        let mut session = Self::new(node_id, domain_id);
        session.quic_transport = Some(Arc::new(qt));
        session.daemon_shm = Some(shm);
        session.daemon_slot = slot;
        session.owns_daemon_slot = true;
        session.sync_daemon_matches();
        session.start_daemon_watchdog();
        Ok(session)
    }

    /// Create a session that talks to the local daemon and uses only SHM rings.
    /// Cross-host delivery is handled by `qaxon_broker`. This is `with_quic`
    /// without creating a QUIC endpoint or advertising a `quic_port`.
    pub fn with_daemon(node_id: NodeId, domain_id: u32) -> std::io::Result<Self> {
        use crate::daemon::discovery_shm::futex_wake;

        crate::security::validate_pre_daemon_runtime()
            .map_err(|error| std::io::Error::other(format!("remote security setup: {error}")))?;
        ensure_daemon_running()?;
        crate::security::validate_runtime()
            .map_err(|error| std::io::Error::other(format!("remote security setup: {error}")))?;

        let shm = open_live_daemon_shm(DAEMON_START_TIMEOUT)
            .map_err(|e| std::io::Error::other(format!("shm connect: {}", e)))?;
        if crate::hardening::uid_isolation_required() && shm.header().daemon_pid != 0 {
            crate::hardening::verify_peer_uid_isolation(
                shm.header().daemon_pid,
                "session local daemon",
            )
            .map_err(std::io::Error::other)?;
        }
        let mut session = Self::new(node_id, domain_id);
        // The session-direct receiver is advertised through the existing
        // `quic_port`/`quic_addrs` node fields. Gateway and legacy hosts do not
        // interoperate, so a gateway session never exposes a QUIC endpoint here.
        session.direct_listener = crate::session::direct::DirectListener::start(
            node_id,
            domain_id,
            Arc::clone(&session.direct_subscriptions),
        );
        let direct_port = session
            .direct_listener
            .as_ref()
            .map(|listener| listener.port())
            .unwrap_or(0);
        let direct_addrs = if direct_port == 0 {
            Vec::new()
        } else {
            advertised_ipv4s()
        };

        // Read the process identity before publishing the claim so the
        // claimed slot does not sit in Claiming while /proc/<pid>/stat is
        // read.
        let pid = std::process::id();
        let proc_starttime = crate::daemon::discovery_shm::read_proc_starttime(pid).unwrap_or(0);
        let slot = shm
            .claim_free_slot()
            .ok_or_else(|| std::io::Error::other("no free slots in daemon"))?;
        {
            let entry = &mut shm.node_table_mut()[slot];
            entry.node_id = node_id;
            entry.domain_id = domain_id;
            entry.pid = pid;
            entry.proc_starttime = proc_starttime;
            entry.quic_port = direct_port;
            let count = direct_addrs.len().min(entry.quic_addrs.len());
            for (index, addr) in direct_addrs.iter().take(count).enumerate() {
                entry.quic_addrs[index] = *addr;
            }
            entry.quic_addr_count = count as u32;
            entry.pub_count = 0;
            entry.sub_count = 0;
            entry.match_count = 0;
            entry.overflow_of = 0;
            entry.last_seen_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            entry.state.store(1, std::sync::atomic::Ordering::Release);
        }
        shm.header()
            .generation
            .fetch_add(1, std::sync::atomic::Ordering::Release);
        futex_wake(&shm.header().generation);

        let wait_start = std::time::Instant::now();
        {
            let entry = &shm.node_table_mut()[slot];
            while wait_start.elapsed() < std::time::Duration::from_secs(1) {
                if entry
                    .response_gen
                    .load(std::sync::atomic::Ordering::Acquire)
                    != 0
                {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }

        session.quic_transport = None;
        session.daemon_shm = Some(shm);
        session.daemon_slot = slot;
        session.owns_daemon_slot = true;
        // Best-effort: a missing/unopenable wake word only costs the broker its
        // event-driven wakeup, never correctness.
        session.broker_wake = crate::broker::wake::BrokerWake::open_or_create(
            &crate::broker::wake::broker_wake_shm_name(),
        )
        .map(Arc::new)
        .ok();
        session.sync_daemon_matches();
        session.start_daemon_watchdog();
        Ok(session)
    }

    /// Keep a live local daemon for the lifetime of this session. A daemon
    /// crash must not force every ROS node to restart: the restarted daemon
    /// reuses the existing discovery segment, so this session's mapping and
    /// node-table entry remain valid and the new broker reattaches the rings.
    fn start_daemon_watchdog(&mut self) {
        if self.daemon_shm.is_none() {
            return;
        }
        self.daemon_watchdog_stop
            .store(false, std::sync::atomic::Ordering::Release);
        let stop = Arc::clone(&self.daemon_watchdog_stop);
        std::thread::Builder::new()
            .name("qaxon-daemon-watchdog".into())
            .spawn(move || {
                let mut backoff = std::time::Duration::from_secs(1);
                while !stop.load(std::sync::atomic::Ordering::Acquire) {
                    std::thread::sleep(backoff);
                    if stop.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                    if open_live_daemon_shm(std::time::Duration::from_millis(0)).is_ok() {
                        backoff = std::time::Duration::from_secs(1);
                        continue;
                    }
                    eprintln!("qaxon_daemon: watchdog restarting the local daemon");
                    match ensure_daemon_running() {
                        Ok(()) => {
                            backoff = std::time::Duration::from_secs(1);
                        }
                        Err(error) => {
                            eprintln!("qaxon_daemon: watchdog restart failed: {error}");
                            backoff = (backoff * 2).min(std::time::Duration::from_secs(5));
                        }
                    }
                }
            })
            .ok();
    }

    /// Assert liveliness for this node through the event monitor.
    pub fn assert_liveliness(&self) {
        if let Some(ref em) = self.event_monitor {
            em.assert_liveliness(self.node_id);
        }
    }

    pub fn request_shutdown(&self) {
        if self
            .shutdown_requested
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return;
        }
        self.daemon_watchdog_stop
            .store(true, std::sync::atomic::Ordering::Release);
        if let Some(ref transport) = self.quic_transport {
            transport.shutdown();
        }
    }

    pub(crate) fn is_shutdown_requested(&self) -> bool {
        self.shutdown_requested
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Signal all registered graph guard condition eventfds to notify the
    /// ROS 2 graph listener that topology has changed.
    pub(crate) fn signal_graph_eventfds(&self) {
        let mut fds = self.graph_event_fds.write().unwrap();
        if fds.is_empty() {
            return;
        }
        let val = (1u64).to_ne_bytes();
        fds.retain(|fd| {
            let ret =
                unsafe { libc::write(fd.signal, val.as_ptr() as *const libc::c_void, val.len()) };
            if ret == (val.len() as libc::ssize_t) {
                return true;
            }
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            matches!(errno, libc::EAGAIN | libc::EINTR)
        });
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // A session can be dropped without an explicit rmw_shutdown; stop the
        // watchdog so it cannot keep respawning a daemon after the node exits.
        self.daemon_watchdog_stop
            .store(true, std::sync::atomic::Ordering::Release);
        if let Some(ref em) = self.event_monitor {
            em.shutdown();
        }
        if let Ok(mut handle) = self.event_monitor_thread.lock() {
            if let Some(handle) = handle.take() {
                let _ = handle.join();
            }
        }
        self.unregister_from_daemon();
    }
}

#[cfg(test)]
mod tests {
    use crate::make_gid;

    use super::*;
    use crate::events::EventKind;
    use crate::session::service::ServiceResponseTake;
    use crate::types::{
        fxhash, service_request_topic, service_response_topic, AclDirection, AuditDirection,
        Durability, HistoryKind,
    };
    use std::time::Duration;

    fn cleanup_domain_topic_shm(domain_id: u32, topic_hash: TopicHash) {
        let name = local_channel_name(domain_id, topic_hash);
        crate::local::remove_ring_storage(&name);
    }

    fn cleanup_topic_shm(topic_hash: TopicHash) {
        cleanup_domain_topic_shm(0, topic_hash);
    }

    #[test]
    fn deep_history_is_capped_by_the_ring_budget() {
        let qos = QosProfile {
            history: HistoryKind::KeepLast { depth: 1000 },
            ..QosProfile::default_command()
        };
        let (slot, depth) = topic_ring_layout(&qos, 65536);
        assert_eq!(slot, 65536);
        assert!(depth <= 256, "depth {depth} exceeds the 16 MiB budget");
    }

    #[test]
    fn classifies_service_topics_by_name_prefix() {
        use crate::broker::bridge::TopicKind;
        assert_eq!(
            super::classify_topic_name("__qaxon_service_request:/add_two_ints"),
            TopicKind::ServiceRequest
        );
        assert_eq!(
            super::classify_topic_name("__qaxon_service_response:/add_two_ints"),
            TopicKind::ServiceResponse
        );
        assert_eq!(
            super::classify_topic_name("/sensor/image"),
            TopicKind::PubSub
        );
    }

    #[test]
    fn test_service_create_server_registers_topics() {
        let session = Session::new(500, 0);
        let qos = QosProfile::default_sensor();
        session.create_service(0x42, "test_type", &qos).unwrap();
        let res_topic = service_response_topic(0x42);
        let req_topic = service_request_topic(0x42);
        // Service internal topics should NOT pollute get_topic_names()
        let names = session.get_topic_names();
        assert!(
            names.is_empty(),
            "service topics should not appear in topic list"
        );
        // But they should still be in the internal graph cache
        let pubs = session.graph_cache.local_publishers.read().unwrap();
        assert!(
            pubs.contains_key(&res_topic),
            "response topic should be in graph cache"
        );
        let subs = session.graph_cache.local_subscriptions.read().unwrap();
        assert!(
            subs.contains_key(&req_topic),
            "request topic should be tracked as subscription"
        );
    }

    #[test]
    fn daemon_candidates_prefer_matching_build_profile() {
        use std::path::{Path, PathBuf};

        let candidates = daemon_binary_candidates(
            Some(Path::new(
                "/ws/qaxon_core/target/debug/deps/qaxon_core-1234",
            )),
            None,
            Some(Path::new("/ws/qaxon_core")),
            Some("/usr/bin"),
        );
        assert_eq!(
            candidates,
            vec![
                PathBuf::from("/ws/qaxon_core/target/debug/deps/qaxon_daemon"),
                PathBuf::from("/ws/qaxon_core/target/debug/qaxon_daemon"),
                PathBuf::from("/usr/bin/qaxon_daemon")
            ]
        );
        assert!(
            !candidates.contains(&PathBuf::from("/ws/qaxon_core/target/release/qaxon_daemon")),
            "a debug test binary must never pick a release daemon"
        );
    }

    #[test]
    fn daemon_candidates_follow_release_profile() {
        use std::path::{Path, PathBuf};

        let candidates = daemon_binary_candidates(
            Some(Path::new("/ws/target/release/deps/qaxon_core-1")),
            None,
            Some(Path::new("/elsewhere")),
            None,
        );
        assert!(candidates.contains(&PathBuf::from("/ws/target/release/qaxon_daemon")));
        assert!(candidates.contains(&PathBuf::from("/elsewhere/target/release/qaxon_daemon")));
        assert!(
            !candidates
                .iter()
                .any(|path| path.to_string_lossy().contains("target/debug")),
            "a release test binary must never pick a debug daemon"
        );
    }

    #[test]
    fn daemon_candidates_check_install_layout_without_a_profile() {
        use std::path::{Path, PathBuf};

        let candidates = daemon_binary_candidates(
            Some(Path::new("/opt/ros/lib/qaxon_app")),
            Some(Path::new("/opt/ros/lib/rmw_qaxon")),
            Some(Path::new("/home/user")),
            None,
        );
        assert_eq!(
            candidates,
            vec![
                PathBuf::from("/opt/ros/lib/rmw_qaxon/qaxon_daemon"),
                PathBuf::from("/opt/ros/lib/rmw_qaxon/../bin/qaxon_daemon"),
                PathBuf::from("/opt/ros/lib/qaxon_daemon"),
                PathBuf::from("/home/user/target/release/qaxon_daemon"),
                PathBuf::from("/home/user/target/debug/qaxon_daemon")
            ]
        );
    }

    #[test]
    fn test_service_create_client_registers_topics() {
        let session = Session::new(501, 0);
        let qos = QosProfile::default_sensor();
        session.create_client(0x43, "test_type", &qos).unwrap();
        let req_topic = service_request_topic(0x43);
        let res_topic = service_response_topic(0x43);
        // Service internal topics should NOT pollute get_topic_names()
        let names = session.get_topic_names();
        assert!(
            names.is_empty(),
            "service topics should not appear in topic list"
        );
        // But they should still be in the internal graph cache
        let pubs = session.graph_cache.local_publishers.read().unwrap();
        assert!(
            pubs.contains_key(&req_topic),
            "request topic should be in graph cache"
        );
        let subs = session.graph_cache.local_subscriptions.read().unwrap();
        assert!(
            subs.contains_key(&res_topic),
            "response topic should be tracked as subscription"
        );
    }

    #[test]
    fn test_get_service_names_and_types_returns_expected() {
        let session = Session::new(101, 0);
        let qos = QosProfile::default_sensor();
        session.create_service(0x20, "test_type", &qos).unwrap();
        session.create_client(0x20, "test_type", &qos).unwrap();
        let entries = session.get_service_names_and_types();
        assert!(!entries.is_empty());
        for (name, typ) in &entries {
            assert!(!name.is_empty());
            assert!(!typ.is_empty());
        }
    }

    #[test]
    fn test_graphcache_local_entities() {
        let session = Session::new(100, 0);
        let qos = QosProfile::default_sensor();

        session
            .create_publisher("0xdead", "", 0xdead, &qos)
            .unwrap();
        session
            .create_publisher("0xbeef", "", 0xbeef, &qos)
            .unwrap();
        session
            .create_subscription("0xdead", "", 0xdead, &qos)
            .unwrap();
        session
            .create_subscription("0xbeef", "", 0xbeef, &qos)
            .unwrap();

        let names = session.get_node_names();
        assert_eq!(names.len(), 1);

        let topics = session.get_topic_names();
        assert_eq!(topics.len(), 2);
    }

    #[test]
    fn test_session_create_publisher() {
        let session = Session::new(42, 0);
        let qos = QosProfile::default_sensor();
        session
            .create_publisher("0xdead", "", 0xdead, &qos)
            .unwrap();
    }

    #[test]
    fn test_session_publish_subscribe_same_process() {
        cleanup_topic_shm(0xcafe);
        let session = Session::new(1, 0);
        let qos = QosProfile::default_sensor();

        session
            .create_publisher("0xcafe", "", 0xcafe, &qos)
            .unwrap();
        session
            .create_subscription("0xcafe", "", 0xcafe, &qos)
            .unwrap();

        let data = b"hello session";
        let seq = session.publish(0xcafe, data).unwrap();
        assert_eq!(seq, 0);

        let mut out = vec![0u8; 256];
        let n = session.receive(0xcafe, seq, &mut out).unwrap();
        assert_eq!(&out[..n], data);
    }

    #[test]
    fn test_same_topic_subscriptions_fan_out_in_one_session() {
        cleanup_topic_shm(fxhash("/fanout"));
        let session = Session::new(0x4244, 0);
        let qos = QosProfile::default_sensor();
        let topic = "/fanout";
        let topic_hash = fxhash(topic);

        session
            .create_publisher(topic, "std_msgs/msg/UInt8", topic_hash, &qos)
            .unwrap();
        let first = session
            .create_subscription(topic, "std_msgs/msg/UInt8", topic_hash, &qos)
            .unwrap();
        let second = session
            .create_subscription(topic, "std_msgs/msg/UInt8", topic_hash, &qos)
            .unwrap();
        session.publish(topic_hash, &[42]).unwrap();

        let mut first_out = [0u8; 8];
        let mut second_out = [0u8; 8];
        let (first_len, first_seq, _) = session
            .receive_next(topic_hash, first.initial_seq, &mut first_out)
            .unwrap();
        let (second_len, second_seq, _) = session
            .receive_next(topic_hash, second.initial_seq, &mut second_out)
            .unwrap();

        assert_eq!(first_seq, second_seq);
        assert_eq!(&first_out[..first_len], &[42]);
        assert_eq!(&second_out[..second_len], &[42]);
    }

    #[test]
    fn test_clock_stream_uses_the_generic_ring() {
        let topic = "/clock";
        let topic_hash = fxhash(topic);
        cleanup_topic_shm(topic_hash);
        let session = Session::new(0x4242, 0);
        let qos = QosProfile {
            history: HistoryKind::KeepLast { depth: 1 },
            ..QosProfile::default_sensor()
        };

        session
            .create_publisher(topic, "rosgraph_msgs/msg/Clock", topic_hash, &qos)
            .unwrap();
        session
            .create_subscription(topic, "rosgraph_msgs/msg/Clock", topic_hash, &qos)
            .unwrap();

        for i in 0..32u8 {
            session.publish(topic_hash, &[i]).unwrap();
        }

        let mut out = [0u8; 8];
        let (n, actual_seq, _) = session.receive_next(topic_hash, 0, &mut out).unwrap();
        assert_eq!(
            actual_seq, 31,
            "a lagging clock reader takes the newest sample"
        );
        assert_eq!(&out[..n], &[31]);
    }

    #[test]
    fn test_receive_next_skips_to_latest_when_consumer_is_overwritten() {
        let topic = "/fast_volatile";
        let topic_hash = fxhash(topic);
        cleanup_topic_shm(topic_hash);
        let session = Session::new(0x4243, 0);
        let qos = QosProfile {
            history: HistoryKind::KeepLast { depth: 2 },
            max_message_size: 64,
            ..QosProfile::default_sensor()
        };

        session
            .create_publisher(topic, "std_msgs/msg/UInt8", topic_hash, &qos)
            .unwrap();
        session
            .create_subscription(topic, "std_msgs/msg/UInt8", topic_hash, &qos)
            .unwrap();

        for i in 0..5u8 {
            session.publish(topic_hash, &[i]).unwrap();
        }

        let (peek_size, peek_seq, _peek_next) =
            session.peek_next_message_size(topic_hash, 0).unwrap();
        assert_eq!(peek_size, 1);
        assert_eq!(peek_seq, 4);

        let mut out = [0u8; 8];
        let (n, actual_seq, _) = session.receive_next(topic_hash, 0, &mut out).unwrap();
        assert_eq!(actual_seq, 4);
        assert_eq!(&out[..n], &[4]);
    }

    #[test]
    fn test_receive_next_advances_past_span() {
        let topic = "/span_topic";
        let topic_hash = fxhash(topic);
        cleanup_topic_shm(topic_hash);
        let session = Session::new(0x4244, 0);
        let qos = QosProfile {
            max_message_size: 64,
            ..QosProfile::default_command()
        };
        session
            .create_publisher(topic, "std_msgs/msg/UInt8MultiArray", topic_hash, &qos)
            .unwrap();
        session
            .create_subscription(topic, "std_msgs/msg/UInt8MultiArray", topic_hash, &qos)
            .unwrap();

        let data = vec![9u8; 100];
        let seq = session.publish(topic_hash, &data).unwrap();
        assert_eq!(seq, 0);

        let mut out = vec![0u8; 200];
        let (n, actual_seq, next_seq) = session.receive_next(topic_hash, 0, &mut out).unwrap();
        assert_eq!(n, 100);
        assert_eq!(actual_seq, 0);
        assert_eq!(next_seq, 2, "cursor must advance past the two-slot span");
        assert_eq!(&out[..n], &data[..]);
    }

    #[test]
    fn test_receive_next_resolves_mid_span_cursor() {
        let topic = "/span_mid_cursor";
        let topic_hash = fxhash(topic);
        cleanup_topic_shm(topic_hash);
        let session = Session::new(0x4245, 0);
        let qos = QosProfile {
            max_message_size: 64,
            history: HistoryKind::KeepLast { depth: 8 },
            ..QosProfile::default_command()
        };
        session
            .create_publisher(topic, "std_msgs/msg/UInt8MultiArray", topic_hash, &qos)
            .unwrap();
        session
            .create_subscription(topic, "std_msgs/msg/UInt8MultiArray", topic_hash, &qos)
            .unwrap();

        let a = vec![1u8; 100];
        let b = vec![2u8; 10];
        let c = vec![3u8; 10];
        assert_eq!(session.publish(topic_hash, &a).unwrap(), 0);
        assert_eq!(session.publish(topic_hash, &b).unwrap(), 2);
        assert_eq!(session.publish(topic_hash, &c).unwrap(), 3);

        // Cursor 1 is inside A's two-slot span: the take must resolve to the
        // start of the following message instead of misreading continuation
        // data as B.
        let mut out = vec![0u8; 200];
        let (n, actual_seq, next_seq) = session.receive_next(topic_hash, 1, &mut out).unwrap();
        assert_eq!(
            actual_seq, 2,
            "mid-span cursor must resolve to the next start"
        );
        assert_eq!(next_seq, 3);
        assert_eq!(n, 10);
        assert_eq!(&out[..n], &b[..]);
    }

    #[test]
    fn test_subscription_recreate_receives_new_messages() {
        cleanup_topic_shm(fxhash("/camera/image"));
        let session = Session::new(0x101, 0);
        let qos = QosProfile::default_sensor();
        let topic = "/camera/image";
        let topic_hash = fxhash(topic);

        session
            .create_publisher(topic, "sensor_msgs/msg/Image", topic_hash, &qos)
            .unwrap();
        let first = session
            .create_subscription(topic, "sensor_msgs/msg/Image", topic_hash, &qos)
            .unwrap();
        session.publish(topic_hash, b"first").unwrap();
        let mut out = [0u8; 32];
        let n = session
            .receive(topic_hash, first.initial_seq, &mut out)
            .unwrap();
        assert_eq!(&out[..n], b"first");

        session.destroy_subscription(topic_hash).unwrap();
        let second = session
            .create_subscription(topic, "sensor_msgs/msg/Image", topic_hash, &qos)
            .unwrap();
        session.publish(topic_hash, b"second").unwrap();
        let n = session
            .receive(topic_hash, second.initial_seq, &mut out)
            .unwrap();
        assert_eq!(&out[..n], b"second");
    }

    #[test]
    fn test_sessions_share_topic_ring_cross_process() {
        cleanup_topic_shm(fxhash("/isolated"));
        let publisher_session = Session::new(0x201, 0);
        let subscriber_session = Session::new(0x202, 0);
        let qos = QosProfile::default_sensor();
        let topic_hash = fxhash("/isolated");

        publisher_session
            .create_publisher("/isolated", "", topic_hash, &qos)
            .unwrap();
        subscriber_session
            .create_subscription("/isolated", "", topic_hash, &qos)
            .unwrap();
        publisher_session
            .publish(topic_hash, b"local only")
            .unwrap();

        let mut out = [0u8; 32];
        let n = subscriber_session.receive(topic_hash, 0, &mut out).unwrap();
        assert_eq!(&out[..n], b"local only");
    }

    #[test]
    fn test_local_topic_rings_are_isolated_by_ros_domain() {
        let topic_hash = fxhash("/domain_isolation");
        cleanup_domain_topic_shm(301, topic_hash);
        cleanup_domain_topic_shm(302, topic_hash);

        let publisher_domain_a = Session::new(0x301, 301);
        let subscriber_domain_b = Session::new(0x302, 302);
        let publisher_domain_b = Session::new(0x303, 302);
        let qos = QosProfile::default_sensor();

        publisher_domain_a
            .create_publisher("/domain_isolation", "", topic_hash, &qos)
            .unwrap();
        let subscription_b = subscriber_domain_b
            .create_subscription("/domain_isolation", "", topic_hash, &qos)
            .unwrap();
        publisher_domain_a
            .publish(topic_hash, b"wrong domain")
            .unwrap();

        let mut out = [0u8; 32];
        assert!(subscriber_domain_b
            .receive(topic_hash, subscription_b.initial_seq, &mut out)
            .is_err());

        publisher_domain_b
            .create_publisher("/domain_isolation", "", topic_hash, &qos)
            .unwrap();
        publisher_domain_b
            .publish(topic_hash, b"right domain")
            .unwrap();
        let n = subscriber_domain_b
            .receive(topic_hash, subscription_b.initial_seq, &mut out)
            .unwrap();
        assert_eq!(&out[..n], b"right domain");
    }

    #[test]
    fn test_transient_local_late_subscriber_replays_retained_history() {
        cleanup_topic_shm(fxhash("/knowledge_graph"));
        let session = Session::new(0x211, 0);
        let qos = QosProfile {
            durability: Durability::TransientLocal,
            history: HistoryKind::KeepLast { depth: 8 },
            ..QosProfile::default_command()
        };
        let topic = "/knowledge_graph";
        let topic_hash = fxhash(topic);

        session
            .create_publisher(topic, "test_msgs/msg/String", topic_hash, &qos)
            .unwrap();
        session.publish(topic_hash, b"node:worker1").unwrap();
        session.publish(topic_hash, b"node:worker2").unwrap();
        session
            .publish(topic_hash, b"edge:worker1->worker2")
            .unwrap();
        {
            let retained = session.retained_remote_samples.lock().unwrap();
            let history = retained.get(&topic_hash).unwrap();
            assert_eq!(history.len(), 3);
            assert_eq!(history.front().unwrap().1, b"node:worker1");
            assert_eq!(history.back().unwrap().1, b"edge:worker1->worker2");
        }

        let sub = session
            .create_subscription(topic, "test_msgs/msg/String", topic_hash, &qos)
            .unwrap();
        let mut seq = sub.initial_seq;
        let mut out = [0u8; 64];

        let (n, actual, _) = session.receive_next(topic_hash, seq, &mut out).unwrap();
        assert_eq!(actual, 0);
        assert_eq!(&out[..n], b"node:worker1");
        seq = actual + 1;

        let (n, actual, _) = session.receive_next(topic_hash, seq, &mut out).unwrap();
        assert_eq!(actual, 1);
        assert_eq!(&out[..n], b"node:worker2");
        seq = actual + 1;

        let (n, actual, _) = session.receive_next(topic_hash, seq, &mut out).unwrap();
        assert_eq!(actual, 2);
        assert_eq!(&out[..n], b"edge:worker1->worker2");
    }

    #[test]
    fn test_transient_local_cross_session_late_subscriber_replays_retained_history() {
        cleanup_topic_shm(fxhash("/knowledge_graph_cross"));
        let publisher_session = Session::new(0x212, 0);
        let subscriber_session = Session::new(0x213, 0);
        let qos = QosProfile {
            durability: Durability::TransientLocal,
            history: HistoryKind::KeepLast { depth: 8 },
            ..QosProfile::default_command()
        };
        let topic = "/knowledge_graph_cross";
        let topic_hash = fxhash(topic);

        publisher_session
            .create_publisher(topic, "test_msgs/msg/String", topic_hash, &qos)
            .unwrap();
        publisher_session
            .publish(topic_hash, b"node:worker1")
            .unwrap();
        publisher_session
            .publish(topic_hash, b"node:worker2")
            .unwrap();
        publisher_session
            .publish(topic_hash, b"edge:worker1->worker2")
            .unwrap();

        let sub = subscriber_session
            .create_subscription(topic, "test_msgs/msg/String", topic_hash, &qos)
            .unwrap();
        let mut seq = sub.initial_seq;
        let mut out = [0u8; 64];

        let (n, actual, _) = subscriber_session
            .receive_next(topic_hash, seq, &mut out)
            .unwrap();
        assert_eq!(actual, 0);
        assert_eq!(&out[..n], b"node:worker1");
        seq = actual + 1;

        let (n, actual, _) = subscriber_session
            .receive_next(topic_hash, seq, &mut out)
            .unwrap();
        assert_eq!(actual, 1);
        assert_eq!(&out[..n], b"node:worker2");
        seq = actual + 1;

        let (n, actual, _) = subscriber_session
            .receive_next(topic_hash, seq, &mut out)
            .unwrap();
        assert_eq!(actual, 2);
        assert_eq!(&out[..n], b"edge:worker1->worker2");
    }

    #[test]
    fn test_session_multiple_publishers() {
        cleanup_topic_shm(0x2001);
        cleanup_topic_shm(0x2002);
        let session = Session::new(2, 0);
        let qos = QosProfile::default_sensor();

        session
            .create_publisher("topic_2001", "", 0x2001, &qos)
            .unwrap();
        session
            .create_publisher("topic_2002", "", 0x2002, &qos)
            .unwrap();

        session.publish(0x2001, b"data_a").unwrap();
        session.publish(0x2002, b"data_b").unwrap();

        session
            .create_subscription("topic_2001", "", 0x2001, &qos)
            .unwrap();
        session
            .create_subscription("topic_2002", "", 0x2002, &qos)
            .unwrap();

        let mut out = vec![0u8; 256];

        let n = session.receive(0x2001, 0, &mut out).unwrap();
        assert_eq!(&out[..n], b"data_a");

        let n = session.receive(0x2002, 0, &mut out).unwrap();
        assert_eq!(&out[..n], b"data_b");
    }

    #[test]
    fn test_multiple_publishers_same_topic_are_all_reported() {
        let topic_hash = crate::types::fxhash("topic_2003");
        cleanup_topic_shm(topic_hash);
        let session = Session::new(4, 0);
        let qos = QosProfile::default_sensor();

        session
            .create_publisher("topic_2003", "std_msgs/msg/String", topic_hash, &qos)
            .unwrap();
        session
            .create_publisher("topic_2003", "std_msgs/msg/String", topic_hash, &qos)
            .unwrap();

        assert_eq!(session.count_publishers("topic_2003"), 2);
        assert_eq!(session.get_publishers_info("topic_2003").len(), 2);

        session.destroy_publisher(topic_hash).unwrap();
        session.destroy_publisher(topic_hash).unwrap();
        assert_eq!(session.count_publishers("topic_2003"), 0);
    }

    #[test]
    fn destroy_publisher_drops_the_direct_route_cache() {
        let topic_hash = 0x6041;
        cleanup_topic_shm(topic_hash);
        let session = Session::new(6041, 0);
        let qos = QosProfile::default_sensor();
        session
            .create_publisher("direct_cache_topic", "", topic_hash, &qos)
            .unwrap();
        session.direct_routes.lock().unwrap().insert(
            topic_hash,
            crate::session::direct::DirectRoute {
                generation: 1,
                has_local: false,
                hosts: vec![1u64].into(),
                peers: Vec::new().into(),
                reliable: false,
            },
        );
        assert!(session
            .direct_routes
            .lock()
            .unwrap()
            .contains_key(&topic_hash));

        session.destroy_publisher(topic_hash).unwrap();
        assert!(
            !session
                .direct_routes
                .lock()
                .unwrap()
                .contains_key(&topic_hash),
            "destroyed publishers must not keep stale direct routes"
        );
        cleanup_topic_shm(topic_hash);
    }

    #[test]
    fn test_session_eventfds() {
        let session = Session::new(3, 0);
        let qos = QosProfile::default_sensor();

        session
            .create_publisher("topic_3001", "", 0x3001, &qos)
            .unwrap();
        session
            .create_publisher("topic_3002", "", 0x3002, &qos)
            .unwrap();
        session
            .create_subscription("topic_3001", "", 0x3001, &qos)
            .unwrap();
        session
            .create_subscription("topic_3002", "", 0x3002, &qos)
            .unwrap();

        let fds = session.subscription_eventfds();
        assert_eq!(fds.len(), 2);
        assert!(fds[0] >= 0);
        assert!(fds[1] >= 0);
    }

    #[test]
    fn test_service_request_response_roundtrip() {
        let session = Session::new(42, 0);
        let qos = QosProfile::default_command();

        let sid: ServiceId = 0x5e51563;
        cleanup_topic_shm(service_request_topic(sid));
        cleanup_topic_shm(service_response_topic(sid));
        session.create_service(sid, "test_type", &qos).unwrap();
        session.create_client(sid, "test_type", &qos).unwrap();

        let request = b"hello service";
        let request_ring_seq = session.service_initial_seq(sid);
        let request_seq = session.send_request(sid, request).unwrap();
        assert!(request_seq > 0);

        let mut req_buf = vec![0u8; 256];
        let n = session
            .take_request(sid, request_ring_seq, &mut req_buf)
            .unwrap();
        assert_eq!(&req_buf[..n], request);

        let response = b"response data";
        let res_seq = session.send_response(sid, response).unwrap();

        let mut res_buf = vec![0u8; 256];
        let n = session.take_response(sid, res_seq, &mut res_buf).unwrap();
        assert_eq!(&res_buf[..n], response);
    }

    #[test]
    fn test_service_large_request_copies_payload_across_slots() {
        let session = Session::new(4242, 0);
        let qos = QosProfile::default_command();
        let sid: ServiceId = 0x5e5156b;
        cleanup_topic_shm(service_request_topic(sid));
        cleanup_topic_shm(service_response_topic(sid));
        session.create_service(sid, "test_type", &qos).unwrap();
        session.create_client(sid, "test_type", &qos).unwrap();

        let request = vec![0x5au8; 64 * 1024];
        let ring_seq = session.service_initial_seq(sid);
        session.send_request(sid, &request).unwrap();
        let mut out = vec![0u8; request.len()];
        let n = session.take_request(sid, ring_seq, &mut out).unwrap();
        assert_eq!(n, request.len());
        assert!(out[..n].iter().all(|byte| *byte == 0x5a));
        cleanup_topic_shm(service_request_topic(sid));
        cleanup_topic_shm(service_response_topic(sid));
    }

    #[test]
    fn test_service_multiple_requests() {
        let session = Session::new(43, 0);
        let qos = QosProfile::default_command();

        let sid: ServiceId = 0x5e5156e;
        cleanup_topic_shm(service_request_topic(sid));
        cleanup_topic_shm(service_response_topic(sid));
        session.create_service(sid, "test_type", &qos).unwrap();
        session.create_client(sid, "test_type", &qos).unwrap();

        let first_ring_seq = session.service_initial_seq(sid);
        let seq1 = session.send_request(sid, b"req1").unwrap();
        let seq2 = session.send_request(sid, b"req2").unwrap();
        assert_eq!(seq2, seq1 + 1);

        let mut buf = vec![0u8; 64];

        let n = session.take_request(sid, first_ring_seq, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"req1");

        let n = session
            .take_request(sid, first_ring_seq + 1, &mut buf)
            .unwrap();
        assert_eq!(&buf[..n], b"req2");
    }

    #[test]
    fn test_service_take_recovers_after_request_overwrite() {
        let sid: ServiceId = 0x5e51566;
        cleanup_topic_shm(service_request_topic(sid));
        cleanup_topic_shm(service_response_topic(sid));
        let session = Session::new(0x5e51566, 0);
        let qos = QosProfile::default_command();
        session.create_service(sid, "test_type", &qos).unwrap();
        session.create_client(sid, "test_type", &qos).unwrap();

        let start = session.service_initial_seq(sid);
        for i in 0..16u8 {
            session.send_request(sid, &[i]).unwrap();
        }

        let mut buf = [0u8; 64];
        let n = session
            .take_request(sid, start, &mut buf)
            .expect("service take must not wedge after ring overwrite");
        assert_eq!(
            &buf[..n],
            &[12],
            "take must skip to the oldest surviving request in the four-slot floor"
        );
    }

    #[test]
    fn test_service_rings_are_available_to_the_session_direct_listener() {
        let sid: ServiceId = 0x5e51571;
        cleanup_topic_shm(service_request_topic(sid));
        cleanup_topic_shm(service_response_topic(sid));
        let session = Session::new(0x5e51571, 0);
        let qos = QosProfile::default_command();
        session.create_service(sid, "test_type", &qos).unwrap();
        session.create_client(sid, "test_type", &qos).unwrap();

        let direct = session.direct_subscriptions.lock().unwrap();
        assert!(direct.contains_key(&service_request_topic(sid)));
        assert!(direct.contains_key(&service_response_topic(sid)));
        drop(direct);
        cleanup_topic_shm(service_request_topic(sid));
        cleanup_topic_shm(service_response_topic(sid));
    }

    #[test]
    fn tagged_publish_is_local_only_and_never_uses_direct_transport() {
        use crate::broker::transport::BrokerTransport;
        use crate::daemon::discovery_shm::{ShmDiscovery, TopicEntry};
        use crate::local::LocalPubSub;
        use crate::security_mode::{QuicCipher, SecurityMode};
        use crate::session::direct::{
            DirectConfig, DirectListener, DirectSessionConfig, DirectSessionSender,
        };
        use std::sync::atomic::Ordering;

        let topic_name = format!("/qaxon_tagged_direct_{}", std::process::id());
        let topic_hash = fxhash(&topic_name);
        let domain_id = 42;
        cleanup_domain_topic_shm(domain_id, topic_hash);
        let mut session = Session::new(0x5e51590, domain_id);
        let qos = QosProfile::default_command();
        session
            .create_publisher(&topic_name, "test_msgs/msg/String", topic_hash, &qos)
            .unwrap();

        // Remote subscriber + live direct session sender: nontagged large
        // samples could bypass SHM here, but tagged samples must fail closed
        // before any direct connection is attempted.
        let remote_ring_name = format!("tagged_direct_remote_ring_{}", std::process::id());
        crate::local::remove_ring_storage(&remote_ring_name);
        let remote_ring = Arc::new(LocalPubSub::new(&remote_ring_name, 8, 4096, false).unwrap());
        let mut subscriptions = HashMap::new();
        subscriptions.insert(topic_hash, remote_ring.clone());
        let config = DirectSessionConfig {
            transport: BrokerTransport::Quic,
            security_mode: SecurityMode::Classic,
            cipher: QuicCipher::Aes256Gcm,
        };
        let listener = DirectListener::start_with_config(
            201,
            domain_id,
            Arc::new(Mutex::new(subscriptions)),
            config,
            None,
        )
        .unwrap();
        let shm_name = format!("/qaxon_tagged_direct_{}", std::process::id());
        let _ = ShmDiscovery::destroy(&shm_name);
        let shm = ShmDiscovery::create(&shm_name, 2, 0).unwrap();
        {
            let table = shm.node_table_mut();
            let local = &mut table[0];
            local.state.store(2, Ordering::Release);
            local.domain_id = domain_id;
            local.node_id = 0x5e51590;
            local.pub_count = 1;
            local.published_topics[0] = TopicEntry {
                hash: topic_hash,
                qos_reliability: 1,
                ..Default::default()
            };
            let remote = &mut table[1];
            remote.state.store(2, Ordering::Release);
            remote.domain_id = domain_id;
            remote.node_id = 201;
            remote.daemon_origin = 999;
            remote.quic_port = listener.port();
            remote.quic_addr_count = 1;
            remote.quic_addrs[0] = [127, 0, 0, 1];
            remote.sub_count = 1;
            remote.subscribed_topics[0] = TopicEntry {
                hash: topic_hash,
                qos_reliability: 1,
                ..Default::default()
            };
        }
        session.set_daemon_shm(shm, 0, false);
        session
            .direct_config
            .set(Some(DirectConfig {
                threshold: 0,
                transport: BrokerTransport::Quic,
                allow_reliable: false,
                session_direct: true,
                bulk_direct: false,
                service_direct: true,
            }))
            .ok()
            .unwrap();
        *session.direct_sessions.lock().unwrap() = Some(Arc::new(
            DirectSessionSender::new(session.node_id, domain_id, config).unwrap(),
        ));
        let tags = vec![("zone".to_string(), "A".to_string())];
        let error = session
            .publish_with_tags(topic_hash, b"tagged-remote", &tags)
            .unwrap_err();
        assert!(error.contains("local-only"), "unexpected error: {error}");
        let mut out = [0u8; 64];
        assert!(
            remote_ring.receive(0, &mut out).is_err(),
            "tagged publish must not bypass SHM through direct transport"
        );

        // Remove the remote subscriber: the same gateway-style setup may now
        // publish tags locally even though the broker wake word is present.
        {
            let mut session_without_remote = Session::new(0x5e51591, domain_id);
            session_without_remote
                .create_publisher(&topic_name, "test_msgs/msg/String", topic_hash, &qos)
                .unwrap();
            let subscription = session_without_remote
                .create_subscription(&topic_name, "test_msgs/msg/String", topic_hash, &qos)
                .unwrap();
            let wake_name = format!("/qaxon_tagged_wake_{}", std::process::id());
            let wake = crate::broker::wake::BrokerWake::open_or_create(&wake_name).unwrap();
            session_without_remote.broker_wake = Some(Arc::new(wake));
            let seq = session_without_remote
                .publish_with_tags(topic_hash, b"tagged-local", &tags)
                .unwrap();
            assert_eq!(
                session_without_remote
                    .message_data_tags_for_seq(topic_hash, seq)
                    .unwrap(),
                tags
            );
            let (size, actual_seq, _) = session_without_remote
                .receive_next_for_reader(
                    topic_hash,
                    subscription.initial_seq,
                    &mut out,
                    subscription.reader_token,
                )
                .unwrap();
            assert_eq!(&out[..size], b"tagged-local");
            assert_eq!(actual_seq, seq);
            drop(session_without_remote);
            let c_name = std::ffi::CString::new(wake_name).unwrap();
            unsafe {
                libc::shm_unlink(c_name.as_ptr());
            }
        }

        drop(listener);
        drop(session);
        let _ = ShmDiscovery::destroy(&shm_name);
        crate::local::remove_ring_storage(&remote_ring_name);
        cleanup_domain_topic_shm(domain_id, topic_hash);
    }

    #[test]
    fn direct_service_request_uses_the_remote_session_listener() {
        use crate::broker::transport::BrokerTransport;
        use crate::daemon::discovery_shm::{ShmDiscovery, TopicEntry};
        use crate::local::LocalPubSub;
        use crate::security_mode::{QuicCipher, SecurityMode};
        use crate::session::direct::{
            DirectConfig, DirectListener, DirectSessionConfig, DirectSessionSender,
        };
        use std::sync::atomic::Ordering;

        let sid: ServiceId = 0x5e51580;
        let req_topic = service_request_topic(sid);
        let res_topic = service_response_topic(sid);
        cleanup_domain_topic_shm(42, req_topic);
        cleanup_domain_topic_shm(42, res_topic);
        let mut session = Session::new(0x5e51580, 42);
        let qos = QosProfile::default_command();
        session.create_client(sid, "test_type", &qos).unwrap();

        let ring_name = format!("direct_service_request_ring_{}", std::process::id());
        crate::local::remove_ring_storage(&ring_name);
        let ring = Arc::new(LocalPubSub::new(&ring_name, 8, 4096, false).unwrap());
        let mut subscriptions = HashMap::new();
        subscriptions.insert(req_topic, ring.clone());
        let config = DirectSessionConfig {
            transport: BrokerTransport::Quic,
            security_mode: SecurityMode::Classic,
            cipher: QuicCipher::Aes256Gcm,
        };
        let listener = DirectListener::start_with_config(
            200,
            42,
            Arc::new(Mutex::new(subscriptions)),
            config,
            None,
        )
        .unwrap();

        let shm_name = format!("/qaxon_direct_service_request_{}", std::process::id());
        let _ = ShmDiscovery::destroy(&shm_name);
        let shm = ShmDiscovery::create(&shm_name, 2, 0).unwrap();
        {
            let table = shm.node_table_mut();
            let local = &mut table[0];
            local.state.store(2, Ordering::Release);
            local.domain_id = 42;
            local.node_id = 0x5e51580;
            local.pub_count = 1;
            local.published_topics[0] = TopicEntry {
                hash: req_topic,
                qos_reliability: 1,
                ..Default::default()
            };
            let remote = &mut table[1];
            remote.state.store(2, Ordering::Release);
            remote.domain_id = 42;
            remote.node_id = 200;
            remote.daemon_origin = 999;
            remote.quic_port = listener.port();
            remote.quic_addr_count = 1;
            remote.quic_addrs[0] = [127, 0, 0, 1];
            remote.sub_count = 1;
            remote.subscribed_topics[0] = TopicEntry {
                hash: req_topic,
                qos_reliability: 1,
                ..Default::default()
            };
        }
        session.set_daemon_shm(shm, 0, false);
        session
            .direct_config
            .set(Some(DirectConfig {
                threshold: 0,
                transport: BrokerTransport::Quic,
                allow_reliable: false,
                session_direct: true,
                bulk_direct: false,
                service_direct: true,
            }))
            .ok()
            .unwrap();
        *session.direct_sessions.lock().unwrap() = Some(Arc::new(
            DirectSessionSender::new(session.node_id, 42, config).unwrap(),
        ));

        let gid = make_gid("c", session.node_id, req_topic);
        let request_sequence = session
            .send_request_with_gid(sid, gid, b"direct-request")
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut out = vec![0u8; 4096];
        let len = loop {
            match ring.receive(0, &mut out) {
                Ok(len) => break len,
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("direct service request was not delivered: {error}"),
            }
        };
        assert_eq!(len, 40 + b"direct-request".len());
        assert_eq!(out[8], 1);
        assert_eq!(&out[16..32], &gid);
        assert_eq!(
            i64::from_le_bytes(out[32..40].try_into().unwrap()),
            request_sequence as i64
        );
        assert_eq!(&out[40..40 + b"direct-request".len()], b"direct-request");

        drop(listener);
        drop(session);
        let _ = ShmDiscovery::destroy(&shm_name);
        crate::local::remove_ring_storage(&ring_name);
        cleanup_domain_topic_shm(42, req_topic);
        cleanup_domain_topic_shm(42, res_topic);
    }

    #[test]
    fn direct_service_response_falls_back_to_the_local_ring() {
        use crate::broker::transport::BrokerTransport;
        use crate::daemon::discovery_shm::{ShmDiscovery, TopicEntry};
        use crate::session::direct::DirectConfig;
        use std::sync::atomic::Ordering;

        let sid: ServiceId = 0x5e51581;
        let req_topic = service_request_topic(sid);
        let res_topic = service_response_topic(sid);
        cleanup_domain_topic_shm(42, req_topic);
        cleanup_domain_topic_shm(42, res_topic);
        let mut session = Session::new(0x5e51581, 42);
        let qos = QosProfile::default_command();
        session.create_service(sid, "test_type", &qos).unwrap();

        // Force a non-direct target: a matching client host with no advertised
        // listener. The response must use the normal SHM/broker fallback.
        let shm_name = format!("/qaxon_direct_service_response_{}", std::process::id());
        let _ = ShmDiscovery::destroy(&shm_name);
        let shm = ShmDiscovery::create(&shm_name, 2, 0).unwrap();
        {
            let table = shm.node_table_mut();
            let local = &mut table[0];
            local.state.store(2, Ordering::Release);
            local.domain_id = 42;
            local.node_id = 0x5e51581;
            local.pub_count = 1;
            local.published_topics[0] = TopicEntry {
                hash: res_topic,
                qos_reliability: 1,
                ..Default::default()
            };
            let remote = &mut table[1];
            remote.state.store(2, Ordering::Release);
            remote.domain_id = 42;
            remote.node_id = 200;
            remote.daemon_origin = 999;
            remote.quic_port = 0;
            remote.sub_count = 1;
            remote.subscribed_topics[0] = TopicEntry {
                hash: res_topic,
                qos_reliability: 1,
                ..Default::default()
            };
        }
        session.set_daemon_shm(shm, 0, false);
        session
            .direct_config
            .set(Some(DirectConfig {
                threshold: 0,
                transport: BrokerTransport::Quic,
                allow_reliable: false,
                session_direct: true,
                bulk_direct: false,
                service_direct: true,
            }))
            .ok()
            .unwrap();

        let gid = make_gid("c", session.node_id, res_topic);
        session
            .send_response_with_info(sid, gid, 77, b"fallback-response")
            .unwrap();
        let mut out = vec![0u8; 256];
        match session
            .take_response_for_client(sid, 0, gid, &mut out)
            .unwrap()
        {
            ServiceResponseTake::Taken {
                size,
                request_sequence,
                ..
            } => {
                assert_eq!(size, b"fallback-response".len());
                assert_eq!(request_sequence, 77);
                assert_eq!(&out[..size], b"fallback-response");
            }
            other => panic!("expected a local fallback response, got {other:?}"),
        }

        drop(session);
        let _ = ShmDiscovery::destroy(&shm_name);
        cleanup_domain_topic_shm(42, req_topic);
        cleanup_domain_topic_shm(42, res_topic);
    }

    #[test]
    fn test_service_responses_filter_by_client_gid() {
        let sid: ServiceId = 0x5e5156c;
        cleanup_topic_shm(service_request_topic(sid));
        cleanup_topic_shm(service_response_topic(sid));

        let server = Session::new(0x901, 0);
        let client_a = Session::new(0x902, 0);
        let client_b = Session::new(0x903, 0);
        let qos = QosProfile::default_command();

        server.create_service(sid, "test_type", &qos).unwrap();
        client_a.create_client(sid, "test_type", &qos).unwrap();
        client_b.create_client(sid, "test_type", &qos).unwrap();

        let request_start = server.service_initial_seq(sid);
        let client_a_response_start = client_a.client_initial_seq(sid);
        let client_b_response_start = client_b.client_initial_seq(sid);
        let seq_a = client_a.send_request(sid, b"req-a").unwrap() as i64;
        let seq_b = client_b.send_request(sid, b"req-b").unwrap() as i64;

        let mut request_buf = [0u8; 64];
        let (n, gid_a, request_seq_a) = server
            .take_request_with_info(sid, request_start, &mut request_buf)
            .unwrap();
        assert_eq!(&request_buf[..n], b"req-a");
        assert_eq!(request_seq_a, seq_a);

        let (n, gid_b, request_seq_b) = server
            .take_request_with_info(sid, request_start + 1, &mut request_buf)
            .unwrap();
        assert_eq!(&request_buf[..n], b"req-b");
        assert_eq!(request_seq_b, seq_b);
        assert_ne!(gid_a, gid_b);

        server
            .send_response_with_info(sid, gid_b, request_seq_b, b"resp-b")
            .unwrap();
        server
            .send_response_with_info(sid, gid_a, request_seq_a, b"resp-a")
            .unwrap();

        let mut response_buf = [0u8; 64];
        match client_a
            .take_response_for_client(sid, client_a_response_start, gid_a, &mut response_buf)
            .unwrap()
        {
            ServiceResponseTake::Taken {
                size,
                request_sequence,
                ..
            } => {
                assert_eq!(request_sequence, seq_a);
                assert_eq!(&response_buf[..size], b"resp-a");
            }
            other => panic!("expected client A response, got {:?}", other),
        }

        match client_b
            .take_response_for_client(sid, client_b_response_start, gid_b, &mut response_buf)
            .unwrap()
        {
            ServiceResponseTake::Taken {
                size,
                request_sequence,
                ..
            } => {
                assert_eq!(request_sequence, seq_b);
                assert_eq!(&response_buf[..size], b"resp-b");
            }
            other => panic!("expected client B response, got {:?}", other),
        }
    }

    #[test]
    fn test_service_request_span_advances_next_seq() {
        use crate::session::service::ServiceRequestTake;

        let sid: ServiceId = 0x5e51577;
        cleanup_topic_shm(service_request_topic(sid));
        cleanup_topic_shm(service_response_topic(sid));
        let session = Session::new(0x5e51577, 0);
        let qos = QosProfile {
            max_message_size: 64,
            ..QosProfile::default_command()
        };
        session.create_service(sid, "test_type", &qos).unwrap();
        session.create_client(sid, "test_type", &qos).unwrap();

        let start = session.service_initial_seq(sid);
        let request = vec![7u8; 200];
        session.send_request(sid, &request).unwrap();

        let mut buf = vec![0u8; 512];
        match session
            .take_request_for_server(sid, start, &mut buf)
            .unwrap()
        {
            ServiceRequestTake::Taken { size, next_seq, .. } => {
                assert_eq!(size, request.len());
                assert_eq!(&buf[..size], &request[..]);
                assert_eq!(
                    next_seq,
                    start + 3,
                    "cursor must advance past the three-slot request span"
                );
            }
            _ => panic!("expected a taken request"),
        }
    }

    #[test]
    fn test_service_response_scanner_keeps_cursor_on_in_progress_slot() {
        let sid: ServiceId = 0x5e51568;
        cleanup_topic_shm(service_request_topic(sid));
        cleanup_topic_shm(service_response_topic(sid));

        let session = Session::new(0x905, 0);
        let qos = QosProfile::default_command();
        session.create_service(sid, "test_type", &qos).unwrap();
        session.create_client(sid, "test_type", &qos).unwrap();

        let start_seq = session.client_initial_seq(sid);
        let response_pub = session
            .service_response_pubs
            .lock()
            .unwrap()
            .get(&sid)
            .cloned()
            .unwrap();
        let (_ptr, _cap) = response_pub
            .borrow_buffer(32)
            .expect("borrow should reserve one response slot");

        let mut out = [0u8; 64];
        let client_gid = make_gid("pub", session.node_id, service_request_topic(sid));
        assert_eq!(
            session
                .take_response_for_client(sid, start_seq, client_gid, &mut out)
                .unwrap(),
            ServiceResponseTake::NoMatch {
                next_seq: start_seq,
            },
            "in-progress response slots must not be skipped"
        );
    }

    #[test]
    fn test_direct_publish_and_take_single_slot() {
        let topic = 0x5e55_0010;
        cleanup_topic_shm(topic);
        let session = Session::new(0x5e55_0010, 0);
        let qos = QosProfile::default_sensor();
        session
            .create_publisher("/direct_stream", "test_msgs/msg/Frame", topic, &qos)
            .unwrap();
        session
            .create_subscription("/direct_stream", "test_msgs/msg/Frame", topic, &qos)
            .unwrap();

        let gid = make_gid("pub", session.node_id, topic);
        let seq = session
            .publish_direct(topic, gid, 5, |buffer| {
                buffer[..5].copy_from_slice(b"hello");
                Ok(5)
            })
            .unwrap()
            .expect("single-slot direct publish");
        assert_eq!(seq, 0);

        let taken = session
            .take_direct(topic, 0, 0, |bytes| {
                assert_eq!(bytes, b"hello");
                Ok(true)
            })
            .unwrap();
        match taken {
            super::subscribe::DirectTake::Taken {
                actual_seq,
                next_seq,
                size,
            } => {
                assert_eq!(actual_seq, 0);
                assert_eq!(next_seq, 1);
                assert_eq!(size, 5);
            }
            _ => panic!("direct take should deliver the sample"),
        }
        cleanup_topic_shm(topic);
    }

    #[test]
    fn test_direct_publish_and_take_multi_slot() {
        let topic = 0x5e55_0011;
        cleanup_topic_shm(topic);
        let session = Session::new(0x5e55_0011, 0);
        let mut qos = QosProfile::default_sensor();
        qos.max_message_size = 128;
        session
            .create_publisher("/direct_span", "test_msgs/msg/Frame", topic, &qos)
            .unwrap();
        session
            .create_subscription("/direct_span", "test_msgs/msg/Frame", topic, &qos)
            .unwrap();

        let gid = make_gid("pub", session.node_id, topic);
        let seq = session
            .publish_direct(topic, gid, 200, |buffer| {
                for (index, byte) in buffer.iter_mut().enumerate() {
                    *byte = (index % 251) as u8;
                }
                Ok(200)
            })
            .unwrap()
            .expect("multi-slot direct publish");
        assert_eq!(seq, 0);

        let taken = session
            .take_direct(topic, 0, 0, |bytes| {
                assert_eq!(bytes.len(), 200);
                assert!(bytes
                    .iter()
                    .enumerate()
                    .all(|(index, byte)| *byte == (index % 251) as u8));
                Ok(true)
            })
            .unwrap();
        match taken {
            super::subscribe::DirectTake::Taken { size, next_seq, .. } => {
                assert_eq!(size, 200);
                assert_eq!(next_seq, 2, "next cursor must skip both slots");
            }
            _ => panic!("multi-slot direct take should deliver the sample"),
        }
        cleanup_topic_shm(topic);
    }

    #[test]
    fn test_stream_topic_skips_reliable_backpressure() {
        let topic = 0x5e55_0001;
        cleanup_topic_shm(topic);
        let session = Session::new(700, 0);
        let mut qos = QosProfile::default_sensor();
        qos.reliability = crate::qos::Reliability::Reliable;
        qos.history = HistoryKind::KeepLast { depth: 2 };
        // Explicit small slots keep the requested two-slot ring, so only the
        // frame-sized stream rule can prevent the backpressure wait.
        qos.max_message_size = 4096;
        session
            .create_publisher("/generic_stream", "test_msgs/msg/Frame", topic, &qos)
            .unwrap();
        let _sub = session
            .create_subscription("/generic_stream", "test_msgs/msg/Frame", topic, &qos)
            .unwrap();
        let data = vec![7u8; 4096];
        let start = Instant::now();
        for _ in 0..5 {
            session.publish(topic, &data).unwrap();
        }
        assert!(
            start.elapsed() < std::time::Duration::from_millis(50),
            "sensor publish was throttled by a slow reader: {:?}",
            start.elapsed()
        );
        cleanup_topic_shm(topic);
    }

    #[test]
    fn test_control_topic_keeps_reliable_backpressure() {
        let topic = 0x5e55_0002;
        cleanup_topic_shm(topic);
        let session = Session::new(701, 0);
        let mut qos = QosProfile::default_sensor();
        qos.reliability = crate::qos::Reliability::Reliable;
        qos.history = HistoryKind::KeepLast { depth: 2 };
        // An explicit small maximum keeps the requested two-slot ring instead
        // of the generic stream budget.
        qos.max_message_size = 1024;
        session
            .create_publisher("/control_topic", "test_msgs/msg/Control", topic, &qos)
            .unwrap();
        let _sub = session
            .create_subscription("/control_topic", "test_msgs/msg/Control", topic, &qos)
            .unwrap();
        let data = vec![7u8; 1_000];
        // The ring only applies backpressure after a reader has consumed at
        // least once; otherwise a brand-new subscriber's initial cursor would
        // block the publisher before it ever reads.
        session.publish(topic, &data).unwrap();
        let mut first = vec![0u8; 2_048];
        session.receive_next(topic, 0, &mut first).unwrap();
        let start = Instant::now();
        for _ in 0..3 {
            session.publish(topic, &data).unwrap();
        }
        assert!(
            start.elapsed() >= std::time::Duration::from_millis(50),
            "a full reliable control ring should still wait: {:?}",
            start.elapsed()
        );
        cleanup_topic_shm(topic);
    }

    #[test]
    fn test_large_non_stream_reliable_topic_waits_for_room() {
        let topic = 0x5e55_0004;
        cleanup_topic_shm(topic);
        let session = Session::new(0x5e55_0004, 0);
        let mut qos = QosProfile::default_sensor();
        qos.reliability = crate::qos::Reliability::Reliable;
        qos.history = HistoryKind::KeepLast { depth: 20 };
        qos.max_message_size = 4096;
        session
            .create_publisher("/reliable_large", "test_msgs/msg/Frame", topic, &qos)
            .unwrap();
        session
            .create_subscription("/reliable_large", "test_msgs/msg/Frame", topic, &qos)
            .unwrap();

        let data = vec![9u8; 20 * 1024];
        session.publish(topic, &data).unwrap();
        let mut first = vec![0u8; data.len()];
        session.receive_next(topic, 0, &mut first).unwrap();
        // The ring is 20 x 4 KiB and each message spans five slots, so four
        // more messages fill it behind the reader.
        for _ in 0..4 {
            session.publish(topic, &data).unwrap();
        }
        let start = Instant::now();
        session.publish(topic, &data).unwrap();
        assert!(
            start.elapsed() >= std::time::Duration::from_millis(50),
            "a non-stream reliable topic must not drop a large sample silently: {:?}",
            start.elapsed()
        );
        cleanup_topic_shm(topic);
    }

    #[test]
    fn test_slow_stream_reader_jumps_to_newest_frame() {
        let topic = 0x5e55_0003;
        cleanup_topic_shm(topic);
        let session = Session::new(702, 0);
        let mut qos = QosProfile::default_sensor();
        qos.reliability = crate::qos::Reliability::Reliable;
        qos.history = HistoryKind::KeepLast { depth: 10 };
        session
            .create_publisher("/generic_stream", "test_msgs/msg/Frame", topic, &qos)
            .unwrap();
        let _sub = session
            .create_subscription("/generic_stream", "test_msgs/msg/Frame", topic, &qos)
            .unwrap();
        let data = vec![3u8; 4_096];
        for _ in 0..6 {
            session.publish(topic, &data).unwrap();
            // Give consecutive samples distinct publish timestamps beyond the
            // stale-backlog window used by the latest-wins guard.
            std::thread::sleep(std::time::Duration::from_millis(40));
        }
        let mut out = vec![0u8; 8_192];
        let (_size, actual_seq, _next_seq) = session.receive_next(topic, 0, &mut out).unwrap();
        assert_eq!(
            actual_seq, 5,
            "a reader five frames behind must take the newest retained image"
        );
        cleanup_topic_shm(topic);
    }

    #[test]
    fn test_small_reliable_reader_keeps_history() {
        let topic = 0x5e55_0005;
        cleanup_topic_shm(topic);
        let session = Session::new(703, 0);
        let mut qos = QosProfile::default_sensor();
        qos.reliability = crate::qos::Reliability::Reliable;
        qos.history = HistoryKind::KeepLast { depth: 10 };
        session
            .create_publisher("/small_reliable", "test_msgs/msg/State", topic, &qos)
            .unwrap();
        let _sub = session
            .create_subscription("/small_reliable", "test_msgs/msg/State", topic, &qos)
            .unwrap();
        let data = vec![7u8; 128];
        for _ in 0..6 {
            session.publish(topic, &data).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(40));
        }
        let mut out = vec![0u8; 512];
        let (_size, actual_seq, _next_seq) = session.receive_next(topic, 0, &mut out).unwrap();
        assert_eq!(
            actual_seq, 0,
            "a reliable control/state reader must not skip retained history"
        );
        cleanup_topic_shm(topic);
    }

    #[test]
    fn multi_publisher_transient_local_keeps_all_latched_samples() {
        let topic = 0x5e55_0200;
        cleanup_topic_shm(topic);
        let qos = QosProfile {
            durability: Durability::TransientLocal,
            history: HistoryKind::KeepLast { depth: 1 },
            ..QosProfile::default_sensor()
        };
        let first = Session::new(801, 0);
        first
            .create_publisher("/tf_static", "tf2_msgs/msg/TFMessage", topic, &qos)
            .unwrap();
        first.publish(topic, b"first").unwrap();

        // A second process joins the live ring. Its first publisher must not
        // reset the generation and hide the first writer's latched sample.
        let second = Session::new(802, 0);
        second
            .create_publisher("/tf_static", "tf2_msgs/msg/TFMessage", topic, &qos)
            .unwrap();
        second.publish(topic, b"second").unwrap();

        let late = Session::new(803, 0);
        let handle = late
            .create_subscription("/tf_static", "tf2_msgs/msg/TFMessage", topic, &qos)
            .unwrap();
        assert_eq!(
            handle.initial_seq, 0,
            "both latched writers must be visible"
        );

        let mut out = vec![0u8; 64];
        let (n, _seq, next) = late
            .receive_next(topic, handle.initial_seq, &mut out)
            .unwrap();
        assert_eq!(&out[..n], b"first");
        let (n, _seq, _next) = late.receive_next(topic, next, &mut out).unwrap();
        assert_eq!(&out[..n], b"second");
        cleanup_topic_shm(topic);
    }

    #[test]
    fn test_session_bandwidth_budget_enforced() {
        let session = Session::new(500, 0);
        let mut qos = QosProfile::default_sensor();
        qos.bandwidth_limit = Some(100);
        qos.max_message_size = 65536;

        session
            .create_publisher("0xb00d", "", 0xb00d, &qos)
            .unwrap();

        let result = session.publish(0xb00d, b"hello worl");
        assert!(result.is_ok(), "first message should succeed");

        let result = session.publish(0xb00d, b"hello worl");
        assert!(result.is_ok(), "second message should succeed");

        let big = vec![0u8; 80];
        let result = session.publish(0xb00d, &big);
        assert!(result.is_ok(), "third message (100 total) should succeed");

        let result = session.publish(0xb00d, b"x");
        assert!(result.is_err(), "should exceed bandwidth budget");
    }

    #[test]
    fn test_session_custom_max_message_size() {
        cleanup_topic_shm(0xabcd);
        let session = Session::new(600, 0);
        let mut qos = QosProfile::default_sensor();
        qos.max_message_size = 128;
        qos.bandwidth_limit = None;

        session
            .create_publisher("0xabcd", "", 0xabcd, &qos)
            .unwrap();
        session
            .create_subscription("0xabcd", "", 0xabcd, &qos)
            .unwrap();

        let small_msg = b"fits";
        let seq = session.publish(0xabcd, small_msg).unwrap();

        let mut out = vec![0u8; 128];
        let n = session.receive(0xabcd, seq, &mut out).unwrap();
        assert_eq!(&out[..n], small_msg);

        // A message larger than one slot now spans multiple slots; it is
        // accepted as long as it fits in the ring's total capacity.
        let big_msg = vec![0u8; 200];
        let big_seq = session.publish(0xabcd, &big_msg).unwrap();
        let mut big_out = vec![0u8; 256];
        let n = session.receive(0xabcd, big_seq, &mut big_out).unwrap();
        assert_eq!(n, big_msg.len());
        assert_eq!(&big_out[..n], &big_msg[..]);

        // Only a message exceeding the whole ring capacity is rejected.
        let oversized = vec![0u8; 700];
        let result = session.publish(0xabcd, &oversized);
        assert!(
            result.is_err(),
            "message exceeding the whole ring capacity should fail"
        );
    }

    #[test]
    fn test_topic_ring_layout_uses_a_generic_budget() {
        let shallow = QosProfile {
            history: HistoryKind::KeepLast { depth: 1 },
            ..QosProfile::default_sensor()
        };
        let (slot, depth) = topic_ring_layout(&shallow, 65536);
        assert!(slot >= 2 * 1024 * 1024, "shallow streams get large slots");
        assert_eq!(depth, 2);
        assert!(slot * depth >= 8 * 1024 * 1024);

        let deep = QosProfile {
            history: HistoryKind::KeepLast { depth: 1000 },
            ..QosProfile::default_sensor()
        };
        let (slot, depth) = topic_ring_layout(&deep, 65536);
        assert_eq!(slot, 65536);
        assert!(depth <= 4096);
        assert!(slot * depth <= 64 * 1024 * 1024);

        // A configured maximum below the default is an explicit small ring and
        // keeps the requested QoS depth.
        let mut small = QosProfile::default_sensor();
        small.max_message_size = 1024;
        small.history = HistoryKind::KeepLast { depth: 2 };
        let (slot, depth) = topic_ring_layout(&small, small.max_message_size);
        assert_eq!(slot, 1024);
        assert_eq!(depth, 2);
    }

    #[test]
    fn transient_local_ring_keeps_multiple_latched_writers() {
        let qos = QosProfile {
            durability: Durability::TransientLocal,
            ..QosProfile::default_sensor()
        };
        let (_slot, depth) = topic_ring_layout(&qos, 65536);
        assert!(
            depth >= TRANSIENT_LOCAL_MIN_DEPTH,
            "latched topics need room for every static TF writer, got depth {depth}"
        );
    }

    #[test]
    fn test_large_frames_fit_a_generic_ring() {
        let qos = QosProfile {
            history: HistoryKind::KeepLast { depth: 1 },
            ..QosProfile::default_sensor()
        };
        let (slot, depth) = topic_ring_layout(&qos, 65536);
        let frame = vec![0u8; 2 * 1024 * 1024];
        let needed_slots = frame.len().div_ceil(slot);
        assert!(
            needed_slots <= depth,
            "a 2 MiB frame must fit in the generic ring: {needed_slots} > {depth}"
        );
    }

    #[test]
    fn test_session_unlimited_bandwidth() {
        let session = Session::new(501, 0);
        let qos = QosProfile {
            history: HistoryKind::KeepLast { depth: 256 },
            ..QosProfile::default_sensor()
        };

        session
            .create_publisher("0xfeed", "", 0xfeed, &qos)
            .unwrap();

        for _ in 0..100 {
            let big = vec![0u8; 1000];
            let result = session.publish(0xfeed, &big);
            assert!(result.is_ok(), "unlimited budget should never drop");
        }
    }

    #[test]
    fn test_session_bandwidth_and_memory_limits() {
        cleanup_topic_shm(0x1337);
        use std::sync::Arc;
        use std::thread;

        let session = Session::new(700, 0);
        let mut qos = QosProfile::default_sensor();
        qos.bandwidth_limit = Some(100);
        qos.max_message_size = 64;

        session
            .create_publisher("0x1337", "", 0x1337, &qos)
            .unwrap();
        session
            .create_subscription("0x1337", "", 0x1337, &qos)
            .unwrap();

        let session_arc = Arc::new(session);
        let session_pub = session_arc.clone();
        let session_sub = session_arc.clone();

        let producer = thread::spawn(move || {
            let mut sent = 0u64;
            for _ in 0..50 {
                let msg = b"small_msg_";
                match session_pub.publish(0x1337, msg) {
                    Ok(seq) => {
                        sent = seq + 1;
                    }
                    Err(_) => { /* dropped by budget */ }
                }
                thread::yield_now();
            }
            sent
        });

        let consumer = thread::spawn(move || {
            let mut received = 0u64;
            let mut out = vec![0u8; 64];
            for seq in 0..50 {
                let mut timeout_count = 0u32;
                loop {
                    match session_sub.receive(0x1337, seq, &mut out) {
                        Ok(_) => {
                            received = seq + 1;
                            break;
                        }
                        Err(_) => {
                            thread::yield_now();
                            thread::park_timeout(std::time::Duration::from_millis(50));
                            timeout_count += 1;
                            if timeout_count > 10 {
                                break;
                            }
                        }
                    }
                }
            }
            received
        });

        let sent = producer.join().unwrap();
        let received = consumer.join().unwrap();

        assert!(sent > 0, "should have sent at least some messages");
        assert!(received > 0, "should have received at least some messages");
        assert!(received <= sent, "received should not exceed sent");
        assert!(
            sent < 50 || received < 50,
            "bandwidth limit should cause some drops"
        );
    }

    #[test]
    fn test_acl_globs_match_topic_names() {
        let allowed = "/robot1/cmd_vel";
        let denied = "/other/cmd_vel";
        cleanup_topic_shm(fxhash(allowed));
        cleanup_topic_shm(fxhash(denied));

        let session = Session::new(0x777, 0);
        let qos = QosProfile::default_sensor();
        session.add_acl(AclDirection::Publish, "/robot1/*", true);
        session.add_acl(AclDirection::Subscribe, "/robot1/*", true);

        session
            .create_publisher(allowed, "t", fxhash(allowed), &qos)
            .unwrap();
        assert!(
            session
                .create_publisher(denied, "t", fxhash(denied), &qos)
                .is_err(),
            "endpoint creation must enforce publish ACLs"
        );
        assert!(
            session.publish(fxhash(allowed), b"ok").is_ok(),
            "name-glob ACL must allow matching topic"
        );
        assert!(
            session.publish(fxhash(denied), b"no").is_err(),
            "name-glob ACL must deny non-matching topic"
        );

        assert!(session
            .create_subscription(allowed, "t", fxhash(allowed), &qos)
            .is_ok());
        assert!(session
            .create_subscription(denied, "t", fxhash(denied), &qos)
            .is_err());
    }

    #[test]
    fn test_service_send_request_acl_denied() {
        let session = Session::new(700, 0);
        let qos = QosProfile::default_sensor();
        session.create_client(0x60, "test_type", &qos).unwrap();
        // Add allow rule for a different topic so the request topic is denied
        session.add_acl(AclDirection::Publish, "other_topic", true);
        let result = session.send_request(0x60, b"test");
        assert!(result.is_err(), "ACL should deny publish on request topic");
    }

    #[test]
    fn test_service_endpoint_creation_enforces_both_acl_directions() {
        let allowed_id: ServiceId = 0x5e5151a1;
        let denied_id: ServiceId = 0x5e5151a2;
        cleanup_topic_shm(service_request_topic(allowed_id));
        cleanup_topic_shm(service_response_topic(allowed_id));
        cleanup_topic_shm(service_request_topic(denied_id));
        cleanup_topic_shm(service_response_topic(denied_id));
        let session = Session::new(0x781, 0);
        let qos = QosProfile::default_sensor();
        session.add_acl(AclDirection::Subscribe, "/allowed_srv", true);
        session.add_acl(AclDirection::Publish, "/allowed_srv", true);
        assert!(
            session
                .create_named_service(allowed_id, "/allowed_srv", "t", &qos)
                .is_ok(),
            "matching subscribe+publish ACL must allow a service server"
        );
        assert!(
            session
                .create_named_client(allowed_id, "/allowed_srv", "t", &qos)
                .is_ok(),
            "matching publish+subscribe ACL must allow a service client"
        );
        assert!(
            session
                .create_named_service(denied_id, "/denied_srv", "t", &qos)
                .is_err(),
            "service server creation must be denied without matching ACLs"
        );
        assert!(
            session
                .create_named_client(denied_id, "/denied_srv", "t", &qos)
                .is_err(),
            "service client creation must be denied without matching ACLs"
        );
    }

    #[test]
    fn test_service_receive_and_response_acl_enforced() {
        let sid: ServiceId = 0x5e5151a3;
        cleanup_topic_shm(service_request_topic(sid));
        cleanup_topic_shm(service_response_topic(sid));
        let session = Session::new(0x782, 0);
        let qos = QosProfile::default_sensor();
        session
            .create_named_service(sid, "/guarded_srv", "t", &qos)
            .unwrap();
        session
            .create_named_client(sid, "/guarded_srv", "t", &qos)
            .unwrap();
        session.add_acl(AclDirection::Subscribe, "/other_srv", true);
        session.add_acl(AclDirection::Publish, "/other_srv", true);
        let mut out = [0u8; 16];
        assert!(
            session.take_request(sid, 0, &mut out).is_err(),
            "service request take must respect the subscribe ACL"
        );
        assert!(
            session.take_response(sid, 0, &mut out).is_err(),
            "service response take must respect the subscribe ACL"
        );
        assert!(
            session.send_response(sid, b"x").is_err(),
            "service response publish must respect the publish ACL"
        );
    }

    #[test]
    fn test_destroy_service_cleans_up() {
        let session = Session::new(901, 0);
        let qos = QosProfile::default_sensor();
        session.create_service(0x81, "test_type", &qos).unwrap();
        session.destroy_service(0x81).unwrap();
        let req_fd = session.service_request_eventfd(0x81);
        assert!(req_fd.is_none(), "eventfd should be removed after destroy");
    }

    #[test]
    fn test_destroy_client_cleans_up() {
        let session = Session::new(902, 0);
        let qos = QosProfile::default_sensor();
        session.create_client(0x82, "test_type", &qos).unwrap();
        session.destroy_client(0x82).unwrap();
        let res_fd = session.service_response_eventfd(0x82);
        assert!(res_fd.is_none(), "eventfd should be removed after destroy");
    }

    #[test]
    fn test_destroy_client_removes_mirrored_request_sub() {
        // A client-side session that calls a server-side helper (which invokes
        // ensure_request_sub) must not keep the request channel's Arc alive
        // after the client is destroyed.
        let sid: ServiceId = 0x5e5156f;
        cleanup_topic_shm(service_request_topic(sid));
        cleanup_topic_shm(service_response_topic(sid));

        let session = Session::new(910, 0);
        let qos = QosProfile::default_sensor();
        session.create_client(sid, "test_type", &qos).unwrap();
        // Server-side helper: populates service_request_subs.
        let _ = session.service_request_data_available(sid, 0);
        assert!(
            session
                .service_request_subs
                .lock()
                .unwrap()
                .contains_key(&sid),
            "ensure_request_sub should have populated the mirrored entry"
        );
        session.destroy_client(sid).unwrap();
        assert!(
            session.service_request_subs.lock().unwrap().is_empty(),
            "destroying the last client must drop the mirrored request sub"
        );
    }

    #[test]
    fn test_destroy_service_removes_mirrored_response_sub() {
        // A server-side session that calls a client-side helper (which invokes
        // ensure_response_sub) must not keep the response channel's Arc alive
        // after the service is destroyed.
        let sid: ServiceId = 0x5e5156d;
        cleanup_topic_shm(service_request_topic(sid));
        cleanup_topic_shm(service_response_topic(sid));

        let session = Session::new(911, 0);
        let qos = QosProfile::default_sensor();
        session.create_service(sid, "test_type", &qos).unwrap();
        // Client-side helper: populates service_response_subs.
        let _ = session.service_response_data_available(sid, 0);
        assert!(
            session
                .service_response_subs
                .lock()
                .unwrap()
                .contains_key(&sid),
            "ensure_response_sub should have populated the mirrored entry"
        );
        session.destroy_service(sid).unwrap();
        assert!(
            session.service_response_subs.lock().unwrap().is_empty(),
            "destroying the last service must drop the mirrored response sub"
        );
    }

    #[test]
    fn test_destroying_one_role_keeps_the_other_working() {
        let sid: ServiceId = 0x5e5156a;
        cleanup_topic_shm(service_request_topic(sid));
        cleanup_topic_shm(service_response_topic(sid));

        let session = Session::new(912, 0);
        let qos = QosProfile::default_sensor();
        session.create_service(sid, "test_type", &qos).unwrap();
        session.create_client(sid, "test_type", &qos).unwrap();

        session.destroy_client(sid).unwrap();
        assert!(
            session.send_response(sid, b"server still works").is_ok(),
            "destroying the client must not break the server"
        );

        session.destroy_service(sid).unwrap();
        assert!(
            session.send_response(sid, b"gone").is_err(),
            "last destroy should remove the response publisher"
        );
    }

    #[test]
    fn test_duplicate_clients_are_reference_counted() {
        let sid: ServiceId = 0x5e51570;
        cleanup_topic_shm(service_request_topic(sid));
        cleanup_topic_shm(service_response_topic(sid));

        let session = Session::new(903, 0);
        let qos = QosProfile::default_sensor();
        session.create_client(sid, "test_type", &qos).unwrap();
        session.create_client(sid, "test_type", &qos).unwrap();

        session.destroy_client(sid).unwrap();
        assert!(
            session.send_request(sid, b"still alive").is_ok(),
            "destroying one duplicate client must not invalidate the other"
        );

        session.destroy_client(sid).unwrap();
        assert!(
            session.send_request(sid, b"gone").is_err(),
            "last client destroy should remove the request publisher"
        );
    }

    #[test]
    fn test_duplicate_services_are_reference_counted() {
        let sid: ServiceId = 0x5e51567;
        cleanup_topic_shm(service_request_topic(sid));
        cleanup_topic_shm(service_response_topic(sid));

        let session = Session::new(904, 0);
        let qos = QosProfile::default_sensor();
        session.create_service(sid, "test_type", &qos).unwrap();
        session.create_service(sid, "test_type", &qos).unwrap();

        session.destroy_service(sid).unwrap();
        assert!(
            session.send_response(sid, b"still alive").is_ok(),
            "destroying one duplicate service must not invalidate the other"
        );

        session.destroy_service(sid).unwrap();
        assert!(
            session.send_response(sid, b"gone").is_err(),
            "last service destroy should remove the response publisher"
        );
    }

    #[test]
    fn test_graphcache_and_audit_integration() {
        use crate::security::AuditLog;
        use std::sync::Arc;

        // Part 1: GraphCache with remote topology
        let session = Session::new(5001, 0);
        let qos = QosProfile::default_sensor();

        session
            .create_publisher("topic_5001", "", 0x5001, &qos)
            .unwrap();
        session
            .create_publisher("topic_5002", "", 0x5002, &qos)
            .unwrap();
        session
            .create_subscription("topic_5002", "", 0x5002, &qos)
            .unwrap();

        let topics = session.get_topic_names();
        assert!(topics.contains(&"topic_5001".to_string()));
        assert!(topics.contains(&"topic_5002".to_string()));

        let nodes = session.get_node_names();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0], "node_5001");

        // Part 2: Audit log
        let audit = Arc::new(AuditLog::new(4096));
        audit.log(AuditDirection::Send, "face", 16);
        let entries = audit.recent();
        assert!(!entries.is_empty());
        assert_eq!(entries[0].0, AuditDirection::Send);
        assert_eq!(entries[0].2, 16);
    }

    #[test]
    fn test_get_topic_names_excludes_service_internal_topics() {
        let session = Session::new(100, 0);
        let qos = QosProfile::default_sensor();
        // Create a real publisher (should appear in topic list)
        session
            .create_publisher("/chatter", "", fxhash("/chatter"), &qos)
            .unwrap();
        // Create a service with a realistic hash (matches what qaxon_session_create_service does)
        let service_name = "/node/describe_parameters";
        let service_id = fxhash(service_name);
        session
            .create_service(service_id, "test_srv", &qos)
            .unwrap();

        let names = session.get_topic_names();
        // Only the real topic should appear
        assert_eq!(
            names,
            vec!["/chatter"],
            "only real topics should be listed, got: {:?}",
            names
        );
        // Verify the service internal topics would have had hex names
        let req_topic = service_request_topic(service_id);
        let res_topic = service_response_topic(service_id);
        // These should be in local_publishers/subscriptions but hidden from get_topic_names
        let pubs = session.graph_cache.local_publishers.read().unwrap();
        assert!(
            pubs.contains_key(&res_topic),
            "service pub should be in graph cache"
        );
        let subs = session.graph_cache.local_subscriptions.read().unwrap();
        assert!(
            subs.contains_key(&req_topic),
            "service sub should be in graph cache"
        );
    }

    #[test]
    fn test_count_publishers_and_subscribers() {
        let session = Session::new(1, 0);
        let qos = QosProfile::default_sensor();
        let gid = [0u8; 16];
        let h1 = fxhash("test_topic");
        let h2 = fxhash("test_topic2");
        session
            .graph_cache
            .register_publisher(h1, "test_topic", "", 1, qos, gid);
        session
            .graph_cache
            .register_publisher(h2, "test_topic2", "", 2, qos, gid);
        session
            .graph_cache
            .register_subscription(h1, "test_topic", "", 1, qos, gid);
        assert_eq!(session.count_publishers("test_topic"), 1);
        assert_eq!(session.count_publishers("test_topic2"), 1);
        assert_eq!(session.count_subscribers("test_topic"), 1);
        assert_eq!(session.count_publishers("other"), 0);
        assert_eq!(session.count_subscribers("other"), 0);
    }

    #[test]
    fn test_by_node_queries() {
        let session = Session::new(1, 0);
        let qos = QosProfile::default_sensor();
        let gid = [0u8; 16];
        let service_id = 0x7157;
        cleanup_topic_shm(service_request_topic(service_id));
        cleanup_topic_shm(service_response_topic(service_id));
        session
            .graph_cache
            .register_publisher(fxhash("t1"), "t1", "", 1, qos, gid);
        session
            .graph_cache
            .register_subscription(fxhash("t2"), "t2", "", 1, qos, gid);
        session
            .create_service(service_id, "std_srvs/srv/Empty", &qos)
            .unwrap();
        session
            .create_client(service_id, "std_srvs/srv/Empty", &qos)
            .unwrap();
        let pubs = session.get_publishers_by_node("node_1", "");
        assert_eq!(pubs.len(), 1);
        assert_eq!(pubs[0].0, "t1");
        let subs = session.get_subscribers_by_node("node_1", "");
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0].0, "t2");
        let svcs = session.get_services_by_node("node_1", "");
        assert_eq!(svcs.len(), 1);
        let clients = session.get_clients_by_node("node_1", "");
        assert_eq!(clients.len(), 1);
        assert!(session.get_publishers_by_node("node_999", "").is_empty());
    }

    #[test]
    fn test_lifespan_enforcement_drops_expired() {
        cleanup_topic_shm(0xcafe);
        let session = Session::new(502, 0);
        let qos = QosProfile {
            lifespan: Some(Duration::from_millis(50)),
            ..QosProfile::default_sensor()
        };

        session
            .create_publisher("0xcafe", "", 0xcafe, &qos)
            .unwrap();
        session
            .create_subscription("0xcafe", "", 0xcafe, &qos)
            .unwrap();

        let seq = session.publish(0xcafe, b"hello").unwrap();
        std::thread::sleep(Duration::from_millis(60));

        let mut out = vec![0u8; 64];
        let result = session.receive(0xcafe, seq, &mut out);
        assert!(result.is_err(), "expired message should be rejected");
        assert!(result.unwrap_err().contains("lifespan"));
    }

    #[test]
    fn test_lifespan_enforcement_allows_fresh() {
        cleanup_topic_shm(0xdead);
        let session = Session::new(503, 0);
        let qos = QosProfile {
            lifespan: Some(Duration::from_secs(10)),
            ..QosProfile::default_sensor()
        };

        session
            .create_publisher("0xdead", "", 0xdead, &qos)
            .unwrap();
        session
            .create_subscription("0xdead", "", 0xdead, &qos)
            .unwrap();

        let seq = session.publish(0xdead, b"fresh").unwrap();
        let mut out = vec![0u8; 64];
        let n = session.receive(0xdead, seq, &mut out).unwrap();
        assert_eq!(&out[..n], b"fresh");
    }

    #[test]
    fn test_lifespan_none_allows_any_age() {
        cleanup_topic_shm(0xbeef);
        let session = Session::new(504, 0);
        let qos = QosProfile {
            lifespan: None,
            ..QosProfile::default_sensor()
        };

        session
            .create_publisher("0xbeef", "", 0xbeef, &qos)
            .unwrap();
        session
            .create_subscription("0xbeef", "", 0xbeef, &qos)
            .unwrap();

        let seq = session.publish(0xbeef, b"old").unwrap();
        std::thread::sleep(Duration::from_millis(100));

        let mut out = vec![0u8; 64];
        let n = session.receive(0xbeef, seq, &mut out).unwrap();
        assert_eq!(&out[..n], b"old");
    }

    #[test]
    fn test_publisher_deadline_event_handle_is_auto_registered() {
        let session = Session::new(504, 0);
        let mut qos = QosProfile::default_command();
        qos.deadline = Some(Duration::from_millis(50));
        session
            .create_publisher("deadline_topic", "", 0xdead, &qos)
            .unwrap();
        let handle = session
            .publisher_event_handle(0xdead, EventKind::DeadlineMissed)
            .expect("deadline event handle");
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while session.event_count(handle) == 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(session.event_count(handle) > 0);
        cleanup_topic_shm(0xdead);
    }

    #[test]
    fn test_deadline_monitor_triggers_on_miss() {
        let session = Session::new(505, 0);
        let event_monitor = session.event_monitor.as_ref().unwrap();
        let handle = event_monitor.create_event(EventKind::DeadlineMissed);
        event_monitor.register_deadline_monitor(handle, 0xfeed, 0, Duration::from_millis(50));

        std::thread::sleep(Duration::from_millis(60));
        event_monitor.check_deadlines();

        let result = event_monitor.take_event(handle);
        assert!(result.is_some(), "deadline should have been missed");
        let (count, _, _, _) = result.unwrap();
        assert!(count > 0, "deadline miss count should be positive");
    }

    #[test]
    fn test_deadline_monitor_no_trigger_when_fresh() {
        let session = Session::new(506, 0);
        let event_monitor = session.event_monitor.as_ref().unwrap();
        let handle = event_monitor.create_event(EventKind::DeadlineMissed);
        event_monitor.register_deadline_monitor(handle, 0xfeed, 0, Duration::from_secs(10));

        std::thread::sleep(Duration::from_millis(10));
        event_monitor.check_deadlines();

        let result = event_monitor.take_event(handle);
        assert!(result.is_none(), "deadline should not be missed");
    }

    #[test]
    fn test_liveliness_monitor_triggers_on_expiry() {
        let session = Session::new(507, 0);
        let event_monitor = session.event_monitor.as_ref().unwrap();
        let handle = event_monitor.create_event(EventKind::LivelinessLost);
        event_monitor.register_liveliness_monitor(handle, 999, Duration::from_millis(50));

        std::thread::sleep(Duration::from_millis(60));
        event_monitor.check_liveliness();

        let result = event_monitor.take_event(handle);
        assert!(result.is_some(), "liveliness should have been lost");
        let (count, _, _, _) = result.unwrap();
        assert!(count > 0, "liveliness loss count should be positive");
    }

    #[test]
    fn test_liveliness_monitor_reset_on_assert() {
        let session = Session::new(508, 0);
        let event_monitor = session.event_monitor.as_ref().unwrap();
        let handle = event_monitor.create_event(EventKind::LivelinessLost);
        event_monitor.register_liveliness_monitor(handle, 999, Duration::from_millis(100));

        std::thread::sleep(Duration::from_millis(60));
        event_monitor.assert_liveliness(999);
        std::thread::sleep(Duration::from_millis(30));
        event_monitor.check_liveliness();

        let result = event_monitor.take_event(handle);
        assert!(
            result.is_none(),
            "liveliness should not be lost after assert"
        );
    }

    #[test]
    fn gateway_enabled_defaults_true_and_honors_zero() {
        let _gateway_guard = gateway_env_write();
        std::env::remove_var("QAXON_GATEWAY");
        assert!(super::gateway_enabled());
        std::env::set_var("QAXON_GATEWAY", "0");
        assert!(!super::gateway_enabled());
        std::env::set_var("QAXON_GATEWAY", "1");
        assert!(super::gateway_enabled());
        std::env::remove_var("QAXON_GATEWAY");
    }

    #[test]
    #[ignore = "spawns and leaks a real host daemon; daemon_integration covers daemon-backed sessions"]
    fn with_daemon_skips_quic_endpoint_and_uses_daemon_shm() {
        if find_daemon_binary().is_err() {
            eprintln!(
                "skipping with_daemon_skips_quic_endpoint_and_uses_daemon_shm: \
                 qaxon_daemon binary not found"
            );
            return;
        }
        let session =
            Session::with_daemon(0x4_2001, 0).expect("with_daemon should reach the local daemon");
        assert!(
            session.quic_transport.is_none(),
            "gateway sessions must not create a per-process QUIC endpoint"
        );
        assert!(
            session.daemon_shm.is_some(),
            "gateway sessions must register with the local daemon over SHM"
        );
        assert!(
            session.daemon_slot < crate::daemon::discovery_shm::MAX_NODES,
            "claim_free_slot must return a valid daemon slot"
        );
    }
    #[test]
    fn streaming_frames_are_latest_wins() {
        let stream = HistoryKind::KeepLast { depth: 5 };
        let deep = HistoryKind::KeepLast { depth: 100 };
        assert!(super::is_streaming_frame(&stream, 4096));
        assert!(!super::is_streaming_frame(&stream, 4095));
        assert!(!super::is_streaming_frame(&deep, 4096));
    }

    #[test]
    fn incompatible_local_publisher_qos_is_not_delivered() {
        let topic = "/qaxon_incompatible_local_qos";
        let hash = fxhash(topic);
        cleanup_topic_shm(hash);
        let publisher_qos = QosProfile::default_sensor(); // best effort
        let subscription_qos = QosProfile::default_command(); // reliable

        let session = Session::new(0x9001, 0);
        session
            .create_publisher(topic, "std_msgs/msg/String", hash, &publisher_qos)
            .unwrap();
        let handle = session
            .create_subscription(topic, "std_msgs/msg/String", hash, &subscription_qos)
            .unwrap();
        let compatible = Session::new(0x9002, 0);
        let compatible_handle = compatible
            .create_subscription(topic, "std_msgs/msg/String", hash, &publisher_qos)
            .unwrap();
        session.publish(hash, b"payload").unwrap();
        let mut out = [0u8; 64];
        let error = session
            .receive_next(hash, handle.initial_seq, &mut out)
            .unwrap_err();
        assert!(
            error.contains("qos incompatible"),
            "unexpected error: {error}"
        );

        // A compatible (best-effort) subscriber still receives the sample.
        let (size, _start, _next) = compatible
            .receive_next(hash, compatible_handle.initial_seq, &mut out)
            .unwrap();
        assert_eq!(size, b"payload".len());
        assert_eq!(&out[..size], b"payload");
        drop(session);
        drop(compatible);
        cleanup_topic_shm(hash);
    }

    #[test]
    fn same_session_subscriptions_keep_independent_qos() {
        let topic = "/qaxon_dual_subscription_qos";
        let hash = fxhash(topic);
        cleanup_topic_shm(hash);
        let session = Session::new(0x9003, 0);
        let publisher_qos = QosProfile::default_sensor(); // best effort
        let reliable_qos = QosProfile::default_command(); // reliable
        session
            .create_publisher(topic, "std_msgs/msg/String", hash, &publisher_qos)
            .unwrap();
        let (_reliable_handle, reliable_token) = session
            .create_subscription_with_reader(topic, "std_msgs/msg/String", hash, &reliable_qos)
            .unwrap();
        let (best_effort_handle, best_effort_token) = session
            .create_subscription_with_reader(topic, "std_msgs/msg/String", hash, &publisher_qos)
            .unwrap();
        assert_ne!(reliable_token, best_effort_token);
        session.publish(hash, b"dual").unwrap();
        let mut out = [0u8; 64];
        let err = session
            .receive_next_for_reader(hash, 0, &mut out, reliable_token)
            .unwrap_err();
        assert!(err.contains("qos incompatible"), "unexpected error: {err}");
        let (size, _start, _next) = session
            .receive_next_for_reader(hash, 0, &mut out, best_effort_token)
            .unwrap();
        assert_eq!(&out[..size], b"dual");
        session.unregister_subscription_reader(hash, reliable_token);
        session.unregister_subscription_reader(hash, best_effort_token);
        let _ = best_effort_handle;
        drop(session);
        cleanup_topic_shm(hash);
    }

    #[test]
    fn same_session_service_servers_claim_requests_once() {
        use crate::session::service::ServiceRequestTake;
        let service_id = 0x5e55_0001u64;
        let session = Session::new(0x9004, 0);
        let qos = QosProfile::default_command();
        let (token_a, initial_a) = session
            .create_named_service_with_token(
                service_id,
                "/qaxon_dual_service",
                "example_interfaces/srv/AddTwoInts",
                &qos,
                None,
            )
            .unwrap();
        let (token_b, initial_b) = session
            .create_named_service_with_token(
                service_id,
                "/qaxon_dual_service",
                "example_interfaces/srv/AddTwoInts",
                &qos,
                None,
            )
            .unwrap();
        assert_ne!(token_a, token_b);
        let client_topic = crate::session::local_channel_name(0, service_request_topic(service_id));
        session
            .create_named_client(
                service_id,
                "/qaxon_dual_service",
                "example_interfaces/srv/AddTwoInts",
                &qos,
            )
            .unwrap();
        session.send_request(service_id, b"first").unwrap();
        session.send_request(service_id, b"second").unwrap();
        let mut out = [0u8; 64];
        let first = session
            .take_request_for_server_token(service_id, initial_a, &mut out, token_a)
            .unwrap();
        let first_seq = match first {
            ServiceRequestTake::Taken { size, next_seq, .. } => {
                assert_eq!(&out[..size], b"first");
                next_seq
            }
            other => panic!("expected first request, got {other:?}"),
        };
        let second = session
            .take_request_for_server_token(service_id, initial_b, &mut out, token_b)
            .unwrap();
        match second {
            ServiceRequestTake::Taken { size, .. } => assert_eq!(&out[..size], b"second"),
            other => panic!("second server must receive only the unclaimed request: {other:?}"),
        }
        let exhausted = session
            .take_request_for_server_token(service_id, first_seq, &mut out, token_a)
            .unwrap();
        assert!(
            matches!(exhausted, ServiceRequestTake::NoData { .. }),
            "first server must not re-execute the request claimed by the second"
        );
        drop(session);
        crate::local::remove_ring_storage(&client_topic);
        crate::local::remove_ring_storage(&crate::session::local_channel_name(
            0,
            service_response_topic(service_id),
        ));
    }
}
