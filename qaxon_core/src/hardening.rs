//! Process hardening and same-UID isolation checks.
//!
//! Kernel-enforced same-UID isolation (separate service accounts / user
//! namespaces) is a deployment responsibility, but QAXON can harden its
//! processes by disabling core dumps/ptrace (`PR_SET_DUMPABLE=0`), enabling
//! `PR_SET_NO_NEW_PRIVS`, optionally locking memory, and auditing the process
//! isolation posture. `QAXON_REQUIRE_UID_ISOLATION=1` makes same-UID peer
//! detection fail closed.

use std::path::Path;

fn env_flag(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

/// Snapshot of process isolation controls relevant to same-UID attacks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessIsolationReport {
    pub uid: u32,
    pub euid: u32,
    pub gid: u32,
    pub egid: u32,
    pub dumpable: i32,
    pub no_new_privs: i32,
    pub ptrace_scope: Option<u32>,
    pub seccomp_mode: Option<u32>,
}

impl ProcessIsolationReport {
    pub fn hardened(&self) -> bool {
        self.dumpable == 0 && self.no_new_privs == 1 && self.ptrace_scope.unwrap_or(0) >= 1
    }

    pub fn summary(&self) -> String {
        format!(
            "uid={} euid={} gid={} egid={} dumpable={} no_new_privs={} ptrace_scope={:?} seccomp_mode={:?}",
            self.uid,
            self.euid,
            self.gid,
            self.egid,
            self.dumpable,
            self.no_new_privs,
            self.ptrace_scope,
            self.seccomp_mode
        )
    }
}

fn read_proc_value(path: &str) -> Option<u32> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| text.trim().parse().ok())
}

/// Read the current process isolation posture.
pub fn process_isolation_report() -> Result<ProcessIsolationReport, String> {
    let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
    let no_new_privs = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
    if dumpable < 0 || no_new_privs < 0 {
        return Err(format!(
            "read process isolation flags: {}",
            std::io::Error::last_os_error()
        ));
    }
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let seccomp_mode = status.lines().find_map(|line| {
        line.strip_prefix("Seccomp:")
            .and_then(|value| value.trim().parse().ok())
    });
    Ok(ProcessIsolationReport {
        uid: unsafe { libc::getuid() },
        euid: unsafe { libc::geteuid() },
        gid: unsafe { libc::getgid() },
        egid: unsafe { libc::getegid() },
        dumpable,
        no_new_privs,
        ptrace_scope: read_proc_value("/proc/sys/kernel/yama/ptrace_scope"),
        seccomp_mode,
    })
}

/// Apply explicit process hardening controls. `no_new_privs` and
/// `disable_dumpable` are irreversible for the current process (the test suite
/// restores dumpable explicitly when testing).
pub fn harden_process(
    disable_dumpable: bool,
    no_new_privs: bool,
    lock_memory: bool,
) -> Result<(), String> {
    if disable_dumpable {
        let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if rc != 0 {
            return Err(format!(
                "prctl(PR_SET_DUMPABLE,0) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    if no_new_privs {
        let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if rc != 0 {
            return Err(format!(
                "prctl(PR_SET_NO_NEW_PRIVS,1) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    if lock_memory {
        let rc = unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) };
        if rc != 0 {
            return Err(format!(
                "mlockall(MCL_CURRENT|MCL_FUTURE) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

/// True when fail-closed same-UID peer rejection is requested.
pub fn uid_isolation_required() -> bool {
    env_flag("QAXON_REQUIRE_UID_ISOLATION")
}

/// Apply process hardening when `QAXON_HARDEN_PROCESS=1`. Returns true when
/// hardening was applied.
pub fn harden_process_from_env() -> Result<bool, String> {
    if !env_flag("QAXON_HARDEN_PROCESS") {
        if env_flag("QAXON_REQUIRE_UID_ISOLATION") {
            let report = process_isolation_report()?;
            if report.dumpable != 0 || report.no_new_privs != 1 {
                return Err(format!(
                    "QAXON_REQUIRE_UID_ISOLATION=1 requires QAXON_HARDEN_PROCESS=1 and successful process hardening ({})",
                    report.summary()
                ));
            }
        }
        return Ok(false);
    }
    let lock_memory = env_flag("QAXON_MLOCK_SECRETS");
    harden_process(true, true, lock_memory)?;
    let report = process_isolation_report()?;
    if env_flag("QAXON_REQUIRE_UID_ISOLATION") {
        if report.euid == 0 {
            return Err("QAXON_REQUIRE_UID_ISOLATION=1 refuses to run the service as root".into());
        }
        if report.ptrace_scope.unwrap_or(0) < 1 {
            return Err(
                "QAXON_REQUIRE_UID_ISOLATION=1 requires yama ptrace_scope >= 1 (kernel.yama.ptrace_scope)"
                    .into(),
            );
        }
    }
    crate::security_config::audit_event(
        "process_hardened",
        &format!(
            "dumpable=0 no_new_privs=1 mlockall={} {}",
            lock_memory,
            report.summary()
        ),
    );
    Ok(true)
}

/// Read the real UID of another process from `/proc/<pid>/status`.
pub fn process_uid(pid: u32) -> Result<u32, String> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|error| format!("read /proc/{pid}/status: {error}"))?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let real = rest
                .split_whitespace()
                .next()
                .ok_or_else(|| format!("/proc/{pid}/status has an empty Uid line"))?;
            return real
                .parse::<u32>()
                .map_err(|_| format!("/proc/{pid}/status has an invalid Uid value"));
        }
    }
    Err(format!("/proc/{pid}/status has no Uid line"))
}

/// Check whether a peer process shares the caller's real UID. With
/// `QAXON_REQUIRE_UID_ISOLATION=1`, a same-UID peer is rejected (fail closed);
/// otherwise the same-UID observation is audited with `same_uid_peer`.
pub fn verify_peer_uid_isolation(pid: u32, context: &str) -> Result<(), String> {
    let own_uid = unsafe { libc::getuid() };
    let peer_uid = process_uid(pid)?;
    if peer_uid != own_uid {
        return Ok(());
    }
    let detail = format!(
        "{context}: peer pid {pid} shares UID {peer_uid} with this process; same-UID kernel isolation requires distinct service UIDs/namespaces"
    );
    crate::security_config::audit_event("same_uid_peer", &detail);
    if env_flag("QAXON_REQUIRE_UID_ISOLATION") {
        return Err(detail);
    }
    Ok(())
}

/// Verify that a secret directory/file is owned by the current service UID and
/// rejects group/other access. Complements `read_private_key_bytes`.
pub fn verify_private_path(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| format!("stat private path {}: {error}", path.display()))?;
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "private path {} must not be a symlink",
            path.display()
        ));
    }
    let euid = unsafe { libc::geteuid() };
    if metadata.uid() != euid && euid != 0 {
        return Err(format!(
            "private path {} is owned by uid {}, expected {euid}",
            path.display(),
            metadata.uid()
        ));
    }
    let mode = metadata.mode() & 0o777;
    if metadata.is_dir() {
        if mode & 0o077 != 0 {
            return Err(format!(
                "private directory {} has mode {mode:04o}; restrict to 0700 or stricter",
                path.display()
            ));
        }
    } else if mode & 0o077 != 0 {
        return Err(format!(
            "private file {} has mode {mode:04o}; restrict to 0600 or stricter",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn isolation_report_and_dumpable_hardening_work() {
        let report = process_isolation_report().unwrap();
        assert_eq!(report.uid, unsafe { libc::getuid() });
        assert_eq!(report.euid, unsafe { libc::geteuid() });
        let original_dumpable = report.dumpable;
        if original_dumpable != 0 {
            harden_process(true, false, false).unwrap();
            assert_eq!(process_isolation_report().unwrap().dumpable, 0);
            // Restore dumpable so later tests (and core-dump diagnostics) are
            // unaffected; PR_SET_NO_NEW_PRIVS is left untouched.
            let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) };
            assert_eq!(rc, 0);
            assert_eq!(process_isolation_report().unwrap().dumpable, 1);
        }
    }

    #[test]
    fn peer_uid_detection_and_requirement_are_enforced() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let pid = std::process::id();
        assert_eq!(process_uid(pid).unwrap(), unsafe { libc::getuid() });
        std::env::remove_var("QAXON_REQUIRE_UID_ISOLATION");
        verify_peer_uid_isolation(pid, "unit-test").unwrap();
        std::env::set_var("QAXON_REQUIRE_UID_ISOLATION", "1");
        assert!(verify_peer_uid_isolation(pid, "unit-test").is_err());
        std::env::remove_var("QAXON_REQUIRE_UID_ISOLATION");
    }

    #[test]
    fn private_path_permissions_are_enforced() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("qaxon_hardening_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        verify_private_path(&dir).unwrap();
        let secret = dir.join("secret");
        std::fs::write(&secret, b"x").unwrap();
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        verify_private_path(&secret).unwrap();
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(verify_private_path(&secret).is_err());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(verify_private_path(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
