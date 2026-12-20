//! Subprocess tests for fail-closed process hardening startup, sandbox
//! controls, daemonization, and restart behavior.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use qaxon_core::daemon::discovery_shm::{futex_wake, read_proc_starttime, ShmDiscovery, SlotState};

fn base_command(binary: &str) -> Command {
    let mut command = Command::new(binary);
    for var in [
        "QAXON_HARDEN_PROCESS",
        "QAXON_MLOCK_SECRETS",
        "QAXON_REQUIRE_UID_ISOLATION",
        "QAXON_DROP_CAPABILITIES",
        "QAXON_SECCOMP",
        "QAXON_STRICT_KEY_PERMISSIONS",
    ] {
        command.env_remove(var);
    }
    command
}

fn assert_strict_startup_rejected(binary: &str, args: &[&str]) {
    let output = base_command(binary)
        .args(args)
        .env("QAXON_REQUIRE_UID_ISOLATION", "1")
        .output()
        .expect("spawn hardening test subprocess");
    assert!(
        !output.status.success(),
        "{binary} must reject QAXON_REQUIRE_UID_ISOLATION=1 without QAXON_HARDEN_PROCESS=1"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("QAXON_REQUIRE_UID_ISOLATION")
            || stderr.contains("process hardening failed"),
        "unexpected stderr from {binary}: {stderr}"
    );
}

#[test]
fn daemon_and_broker_reject_uid_isolation_without_process_hardening() {
    assert_strict_startup_rejected(env!("CARGO_BIN_EXE_qaxon_daemon"), &["--foreground"]);
    assert_strict_startup_rejected(env!("CARGO_BIN_EXE_qaxon_broker"), &[]);
}

#[test]
fn daemon_isolation_report_reflects_hardening_and_sandbox_controls() {
    let output = base_command(env!("CARGO_BIN_EXE_qaxon_daemon"))
        .arg("--isolation-report")
        .env("QAXON_HARDEN_PROCESS", "1")
        .env("QAXON_DROP_CAPABILITIES", "1")
        .env("QAXON_SECCOMP", "1")
        .output()
        .expect("spawn daemon isolation report");
    assert!(
        output.status.success(),
        "hardened daemon isolation report failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    for expected in [
        "dumpable=0",
        "no_new_privs=1",
        "seccomp_mode=Some(2)",
        "cap_eff=0x0",
        "cap_prm=0x0",
        "cap_amb=0x0",
    ] {
        assert!(
            stdout.contains(expected),
            "isolation report missing {expected}: {stdout}"
        );
    }
}

#[test]
fn broker_applies_hardening_before_configuration_validation() {
    let output = base_command(env!("CARGO_BIN_EXE_qaxon_broker"))
        .env("QAXON_HARDEN_PROCESS", "1")
        .env("QAXON_DROP_CAPABILITIES", "1")
        .env("QAXON_SECCOMP", "1")
        .output()
        .expect("spawn broker hardening subprocess");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("process hardening failed"),
        "broker hardening failed unexpectedly: {stderr}"
    );
    assert!(
        stderr.contains("QAXON_BROKER_DAEMON_ID is required"),
        "broker did not reach configuration validation: {stderr}"
    );
}

#[test]
fn mlock_secret_failure_is_fail_closed() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let mut command = base_command(env!("CARGO_BIN_EXE_qaxon_daemon"));
    command
        .arg("--isolation-report")
        .env("QAXON_HARDEN_PROCESS", "1")
        .env("QAXON_MLOCK_SECRETS", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        use std::os::unix::process::CommandExt;
        command.pre_exec(|| {
            let limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = command.output().expect("spawn mlock failure subprocess");
    assert!(
        !output.status.success(),
        "QAXON_MLOCK_SECRETS=1 must fail closed when mlockall cannot lock memory"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("mlockall"),
        "unexpected mlock failure error: {stderr}"
    );
}

#[test]
fn uid_isolation_requires_hardened_non_root_process() {
    let mut command = base_command(env!("CARGO_BIN_EXE_qaxon_daemon"));
    command
        .arg("--isolation-report")
        .env("QAXON_HARDEN_PROCESS", "1")
        .env("QAXON_DROP_CAPABILITIES", "1")
        .env("QAXON_SECCOMP", "1")
        .env("QAXON_REQUIRE_UID_ISOLATION", "1");
    let output = command.output().expect("spawn uid isolation subprocess");
    if unsafe { libc::geteuid() } == 0 {
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("root"),
            "root uid isolation failure should mention root: {stderr}"
        );
        return;
    }
    let ptrace_scope = std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .ok()
        .and_then(|value| value.trim().parse::<u32>().ok());
    if ptrace_scope.unwrap_or(0) >= 1 {
        assert!(
            output.status.success(),
            "uid isolation should pass on a hardened non-root process: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("dumpable=0"));
        assert!(stdout.contains("seccomp_mode=Some(2)"));
    } else {
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("ptrace_scope"),
            "uid isolation failure should mention ptrace_scope: {stderr}"
        );
    }
}

struct DaemonGuard {
    pid_file: PathBuf,
    shm_name: String,
    root: PathBuf,
    child_pid: Option<u32>,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.child_pid.take() {
            unsafe {
                libc::kill(pid as i32, libc::SIGKILL);
            }
        }
        if let Some(pid) = std::fs::read_to_string(&self.pid_file)
            .ok()
            .and_then(|text| text.trim().parse::<u32>().ok())
        {
            unsafe {
                libc::kill(pid as i32, libc::SIGKILL);
            }
        }
        let _ = qaxon_core::daemon::discovery_shm::ShmDiscovery::destroy(&self.shm_name);
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

fn alive(pid: u32) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let Some(rest) = stat.rsplit_once(')').map(|(_, rest)| rest) else {
        return false;
    };
    !matches!(rest.split_whitespace().next(), Some("Z"))
}

fn wait_for_child_pid(pid_file: &Path, previous: Option<u32>) -> Option<u32> {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Some(pid) = std::fs::read_to_string(pid_file)
            .ok()
            .and_then(|text| text.trim().parse::<u32>().ok())
        {
            if Some(pid) != previous && alive(pid) {
                return Some(pid);
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    None
}

fn status_field(pid: u32, label: &str) -> Option<String> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let line = status.lines().find(|line| line.starts_with(label))?;
    Some(line.split_once(':')?.1.trim().to_string())
}

fn start_daemon(pid_file: &Path, shm_name: &str) -> u32 {
    let output = base_command(env!("CARGO_BIN_EXE_qaxon_daemon"))
        .args([
            "--port",
            &free_port().to_string(),
            "--pid-file",
            &pid_file.to_string_lossy(),
        ])
        .env("QAXON_DAEMON_SHM", shm_name)
        .env("QAXON_OCSP_RESPONDER_DISABLE", "1")
        .env("QAXON_HARDEN_PROCESS", "1")
        .env("QAXON_DROP_CAPABILITIES", "1")
        .env("QAXON_SECCOMP", "1")
        .output()
        .expect("spawn daemon");
    assert!(
        output.status.success(),
        "daemon parent failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    wait_for_child_pid(pid_file, None).expect("daemon did not write its daemonized child PID")
}

fn assert_hardened_process(pid: u32) {
    assert_eq!(status_field(pid, "NoNewPrivs:").as_deref(), Some("1"));
    assert_eq!(status_field(pid, "Seccomp:").as_deref(), Some("2"));
    assert_eq!(
        status_field(pid, "CapEff:").as_deref(),
        Some("0000000000000000")
    );
    assert_eq!(
        status_field(pid, "CapPrm:").as_deref(),
        Some("0000000000000000")
    );
    let uid = status_field(pid, "Uid:").expect("Uid field");
    if unsafe { libc::geteuid() } != 0 {
        assert_ne!(uid.split_whitespace().next(), Some("0"));
    }
}

#[test]
fn hardening_survives_daemonization_and_restart() {
    let root = std::env::temp_dir().join(format!(
        "qaxon_hardening_daemon_{}_{}",
        std::process::id(),
        free_port()
    ));
    std::fs::create_dir_all(&root).expect("create temp root");
    let pid_file = root.join("daemon.pid");
    let shm_name = format!("/qaxon_hardening_test_{}", std::process::id());
    let mut guard = DaemonGuard {
        pid_file: pid_file.clone(),
        shm_name: shm_name.clone(),
        root,
        child_pid: None,
    };

    let first_pid = start_daemon(&pid_file, &shm_name);
    guard.child_pid = Some(first_pid);
    assert_hardened_process(first_pid);
    unsafe {
        libc::kill(first_pid as i32, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while alive(first_pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(!alive(first_pid), "daemon did not stop after SIGTERM");

    let second_pid = start_daemon(&pid_file, &shm_name);
    guard.child_pid = Some(second_pid);
    assert_ne!(second_pid, first_pid);
    assert_hardened_process(second_pid);
    unsafe {
        libc::kill(second_pid as i32, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while alive(second_pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        !alive(second_pid),
        "restarted daemon did not stop after SIGTERM"
    );
    guard.child_pid = None;
}

struct ChildGuard(Option<Child>);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[test]
fn daemon_rejects_same_uid_pending_local_node_registration() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let ptrace_scope = std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .ok()
        .and_then(|value| value.trim().parse::<u32>().ok())
        .unwrap_or(0);
    if ptrace_scope < 1 {
        return;
    }
    let root = std::env::temp_dir().join(format!(
        "qaxon_hardening_uid_peer_{}_{}",
        std::process::id(),
        free_port()
    ));
    std::fs::create_dir_all(&root).expect("create temp root");
    let pid_file = root.join("daemon.pid");
    let audit_log = root.join("audit.log");
    let shm_name = format!("/qaxon_hardening_uid_peer_{}", std::process::id());
    let _ = ShmDiscovery::destroy(&shm_name);
    let child = base_command(env!("CARGO_BIN_EXE_qaxon_daemon"))
        .args([
            "--foreground",
            "--port",
            &free_port().to_string(),
            "--pid-file",
            &pid_file.to_string_lossy(),
        ])
        .env("QAXON_DAEMON_SHM", &shm_name)
        .env("QAXON_OCSP_RESPONDER_DISABLE", "1")
        .env("QAXON_HARDEN_PROCESS", "1")
        .env("QAXON_DROP_CAPABILITIES", "1")
        .env("QAXON_SECCOMP", "1")
        .env("QAXON_REQUIRE_UID_ISOLATION", "1")
        .env("QAXON_AUDIT_LOG", &audit_log)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn daemon");
    let mut guard = ChildGuard(Some(child));
    let deadline = Instant::now() + Duration::from_secs(10);
    let shm = loop {
        if let Ok(shm) = ShmDiscovery::open(&shm_name) {
            if shm.header().daemon_pid != 0 {
                break shm;
            }
        }
        if let Some(status) = guard
            .0
            .as_mut()
            .and_then(|child| child.try_wait().ok())
            .flatten()
        {
            panic!("daemon exited before SHM ready: {status}");
        }
        assert!(Instant::now() < deadline, "daemon SHM was not created");
        std::thread::sleep(Duration::from_millis(25));
    };
    let slot = shm.claim_free_slot().expect("free node slot");
    {
        let table = shm.node_table_mut();
        let entry = &mut table[slot];
        entry.node_id = 0x9001;
        entry.domain_id = 7;
        entry.pid = std::process::id();
        entry.proc_starttime = read_proc_starttime(std::process::id()).unwrap_or(0);
        entry.state.store(
            SlotState::Pending as u8,
            std::sync::atomic::Ordering::Release,
        );
    }
    shm.header()
        .generation
        .fetch_add(1, std::sync::atomic::Ordering::Release);
    futex_wake(&shm.header().generation);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let state = shm.node_table()[slot]
            .state
            .load(std::sync::atomic::Ordering::Acquire);
        let audit = std::fs::read_to_string(&audit_log).unwrap_or_default();
        if audit.contains("same_uid_peer") && state != SlotState::Pending as u8 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "daemon did not reject same-UID pending registration (state={state}, audit={audit})"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    let audit = std::fs::read_to_string(&audit_log).unwrap_or_default();
    assert!(
        audit.contains("same_uid_peer"),
        "same-UID rejection must be audited: {audit}"
    );
    if let Some(mut child) = guard.0.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = ShmDiscovery::destroy(&shm_name);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn broker_rejects_same_uid_daemon_peer() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let ptrace_scope = std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .ok()
        .and_then(|value| value.trim().parse::<u32>().ok())
        .unwrap_or(0);
    if ptrace_scope < 1 {
        return;
    }
    let shm_name = format!("/qaxon_hardening_broker_peer_{}", std::process::id());
    let _ = ShmDiscovery::destroy(&shm_name);
    let mut shm = ShmDiscovery::create(&shm_name, 8, 8).expect("create discovery shm");
    shm.header_mut().daemon_pid = std::process::id();
    shm.header_mut().daemon_proc_starttime = read_proc_starttime(std::process::id()).unwrap_or(0);
    let output = base_command(env!("CARGO_BIN_EXE_qaxon_broker"))
        .env("QAXON_DAEMON_SHM", &shm_name)
        .env("QAXON_BROKER_DAEMON_ID", "1")
        .env("QAXON_BROKER_PORT", free_port().to_string())
        .env("QAXON_BROKER_BULK_PORT", free_port().to_string())
        .env("QAXON_BROKER_QUIC_BULK", "0")
        .env("QAXON_HARDEN_PROCESS", "1")
        .env("QAXON_DROP_CAPABILITIES", "1")
        .env("QAXON_SECCOMP", "1")
        .env("QAXON_REQUIRE_UID_ISOLATION", "1")
        .output()
        .expect("spawn broker");
    let _ = ShmDiscovery::destroy(&shm_name);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("same-UID") || stderr.contains("shares UID"),
        "broker did not reject same-UID daemon: {stderr}"
    );
}
