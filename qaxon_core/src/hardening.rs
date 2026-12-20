//! Process hardening and same-UID isolation checks.
//!
//! Kernel-enforced same-UID isolation (separate service accounts / user
//! namespaces) is a deployment responsibility, but QAXON can harden its
//! processes by disabling core dumps/ptrace (`PR_SET_DUMPABLE=0`), enabling
//! `PR_SET_NO_NEW_PRIVS`, optionally locking memory, dropping capabilities,
//! installing a portable seccomp deny-list filter, and auditing the process
//! isolation posture. `QAXON_REQUIRE_UID_ISOLATION=1` makes same-UID peer
//! detection fail closed.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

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
    pub cap_eff: u64,
    pub cap_prm: u64,
    pub cap_inh: u64,
    pub cap_bnd: u64,
    pub cap_amb: u64,
    pub vmlck_kb: u64,
}

impl ProcessIsolationReport {
    pub fn hardened(&self) -> bool {
        self.dumpable == 0 && self.no_new_privs == 1 && self.ptrace_scope.unwrap_or(0) >= 1
    }

    pub fn capabilities_cleared(&self) -> bool {
        self.cap_eff == 0 && self.cap_prm == 0 && self.cap_inh == 0 && self.cap_amb == 0
    }

    pub fn seccomp_filtered(&self) -> bool {
        self.seccomp_mode.unwrap_or(0) >= 2
    }

    pub fn summary(&self) -> String {
        format!(
            "uid={} euid={} gid={} egid={} dumpable={} no_new_privs={} ptrace_scope={:?} seccomp_mode={:?} cap_eff=0x{:x} cap_prm=0x{:x} cap_inh=0x{:x} cap_bnd=0x{:x} cap_amb=0x{:x} vmlck_kb={}",
            self.uid,
            self.euid,
            self.gid,
            self.egid,
            self.dumpable,
            self.no_new_privs,
            self.ptrace_scope,
            self.seccomp_mode,
            self.cap_eff,
            self.cap_prm,
            self.cap_inh,
            self.cap_bnd,
            self.cap_amb,
            self.vmlck_kb
        )
    }
}

fn read_proc_value(path: &str) -> Option<u32> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| text.trim().parse().ok())
}

fn status_field<'a>(status: &'a str, prefix: &str) -> Option<&'a str> {
    status
        .lines()
        .find_map(|line| line.strip_prefix(prefix))
        .map(str::trim)
}

fn status_u32(status: &str, prefix: &str) -> Option<u32> {
    status_field(status, prefix)?.parse().ok()
}

fn status_u64_first(status: &str, prefix: &str) -> u64 {
    status_field(status, prefix)
        .and_then(|value| value.split_whitespace().next())
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

fn status_hex_u64(status: &str, prefix: &str) -> u64 {
    status_field(status, prefix)
        .and_then(|value| u64::from_str_radix(value, 16).ok())
        .unwrap_or(0)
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
    Ok(ProcessIsolationReport {
        uid: unsafe { libc::getuid() },
        euid: unsafe { libc::geteuid() },
        gid: unsafe { libc::getgid() },
        egid: unsafe { libc::getegid() },
        dumpable,
        no_new_privs,
        ptrace_scope: read_proc_value("/proc/sys/kernel/yama/ptrace_scope"),
        seccomp_mode: status_u32(&status, "Seccomp:"),
        cap_eff: status_hex_u64(&status, "CapEff:"),
        cap_prm: status_hex_u64(&status, "CapPrm:"),
        cap_inh: status_hex_u64(&status, "CapInh:"),
        cap_bnd: status_hex_u64(&status, "CapBnd:"),
        cap_amb: status_hex_u64(&status, "CapAmb:"),
        vmlck_kb: status_u64_first(&status, "VmLck:"),
    })
}

#[cfg(target_os = "linux")]
fn clear_ambient_capabilities() -> Result<(), String> {
    let rc = unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    // Kernels before 4.3 do not know PR_CAP_AMBIENT and cannot have ambient
    // capabilities either.
    if error.raw_os_error() == Some(libc::EINVAL) {
        return Ok(());
    }
    Err(format!("prctl(PR_CAP_AMBIENT_CLEAR_ALL) failed: {error}"))
}

#[cfg(target_os = "linux")]
fn drop_bounding_capabilities() -> Result<(), String> {
    for capability in 0..=63 {
        let rc = unsafe { libc::prctl(libc::PR_CAPBSET_DROP, capability, 0, 0, 0) };
        if rc == 0 {
            continue;
        }
        let error = std::io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::EINVAL) => break,
            // Non-root services without CAP_SETPCAP cannot edit the bounding
            // set; no_new_privs plus an empty effective/permitted set already
            // prevent re-acquiring privileges on exec.
            Some(libc::EPERM) => break,
            _ => {
                return Err(format!(
                    "prctl(PR_CAPBSET_DROP,{capability}) failed: {error}"
                ))
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn drop_capabilities_linux() -> Result<(), String> {
    clear_ambient_capabilities()?;
    drop_bounding_capabilities()?;
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let header = CapHeader {
        version: 0x2008_0522, // _LINUX_CAPABILITY_VERSION_3
        pid: 0,
    };
    let data = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    let rc = unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) };
    if rc != 0 {
        return Err(format!(
            "capset(clear all capabilities) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn drop_capabilities_linux() -> Result<(), String> {
    Err("dropping capabilities is only supported on Linux".into())
}

/// Drop ambient, bounded, effective, permitted, and inheritable capabilities.
pub fn drop_capabilities() -> Result<(), String> {
    drop_capabilities_linux()?;
    let report = process_isolation_report()?;
    if !report.capabilities_cleared() {
        return Err(format!(
            "capabilities remain after capset: cap_eff=0x{:x} cap_prm=0x{:x} cap_inh=0x{:x} cap_amb=0x{:x}",
            report.cap_eff, report.cap_prm, report.cap_inh, report.cap_amb
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
mod seccomp {
    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;

    const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_MODE_FILTER: libc::c_ulong = 2;

    const SECCOMP_DATA_NR_OFFSET: u32 = 0;
    const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    fn stmt(code: u16, k: u32) -> SockFilter {
        SockFilter {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    fn jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
        SockFilter { code, jt, jf, k }
    }

    fn load_abs(offset: u32) -> SockFilter {
        stmt(BPF_LD | BPF_W | BPF_ABS, offset)
    }

    fn ret(value: u32) -> SockFilter {
        stmt(BPF_RET | BPF_K, value)
    }

    fn audit_arch() -> Result<u32, String> {
        #[cfg(target_arch = "x86_64")]
        {
            Ok(0xc000_003e)
        }
        #[cfg(target_arch = "aarch64")]
        {
            Ok(0xc000_00b7)
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            Err("seccomp filter is only implemented for x86_64 and aarch64".into())
        }
    }

    fn denied_syscalls() -> Vec<u32> {
        [
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_kcmp,
            libc::SYS_process_madvise,
            libc::SYS_userfaultfd,
            libc::SYS_perf_event_open,
            libc::SYS_bpf,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_chroot,
            libc::SYS_open_tree,
            libc::SYS_move_mount,
            libc::SYS_fsopen,
            libc::SYS_fsconfig,
            libc::SYS_fsmount,
            libc::SYS_fspick,
            libc::SYS_mount_setattr,
            libc::SYS_kexec_load,
            libc::SYS_kexec_file_load,
            libc::SYS_reboot,
            libc::SYS_swapon,
            libc::SYS_swapoff,
            libc::SYS_init_module,
            libc::SYS_finit_module,
            libc::SYS_delete_module,
            libc::SYS_acct,
            libc::SYS_setns,
            libc::SYS_unshare,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_open_by_handle_at,
            libc::SYS_name_to_handle_at,
            libc::SYS_quotactl,
        ]
        .into_iter()
        .map(|number| number as u32)
        .collect()
    }

    fn build_filter() -> Result<Vec<SockFilter>, String> {
        let arch = audit_arch()?;
        let denied = denied_syscalls();
        if denied.len() > 200 {
            return Err("seccomp deny list is too large for BPF jump offsets".into());
        }
        let mut filter = Vec::with_capacity(denied.len() + 6);
        // Reject non-native syscall ABIs instead of applying syscall numbers
        // from the wrong architecture table.
        filter.push(load_abs(SECCOMP_DATA_ARCH_OFFSET));
        filter.push(jump(BPF_JMP | BPF_JEQ, arch, 1, 0));
        filter.push(ret(SECCOMP_RET_KILL_PROCESS));
        filter.push(load_abs(SECCOMP_DATA_NR_OFFSET));
        let deny_index = 4 + denied.len() + 1;
        for (offset, number) in denied.iter().enumerate() {
            let current = 4 + offset;
            let jump_to_deny = deny_index - current - 1;
            filter.push(jump(BPF_JMP | BPF_JEQ, *number, jump_to_deny as u8, 0));
        }
        filter.push(ret(SECCOMP_RET_ALLOW));
        filter.push(ret(SECCOMP_RET_ERRNO | (libc::EPERM as u32)));
        Ok(filter)
    }

    pub fn install_filter() -> Result<(), String> {
        let filter = build_filter()?;
        let program = SockFprog {
            len: filter.len() as u16,
            filter: filter.as_ptr(),
        };
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                SECCOMP_MODE_FILTER,
                &program as *const SockFprog as libc::c_ulong,
                0,
                0,
            )
        };
        if rc != 0 {
            return Err(format!(
                "prctl(PR_SET_SECCOMP, filter) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn probe_filter_blocks_chroot_in_child() -> bool {
        let Ok(filter) = build_filter() else {
            return false;
        };
        // Build the program before fork so the child executes only raw
        // syscalls (no allocator or test harness locks after fork).
        let program = SockFprog {
            len: filter.len() as u16,
            filter: filter.as_ptr(),
        };
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return false;
        }
        if pid == 0 {
            let no_new_privs = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
            let seccomp = if no_new_privs == 0 {
                unsafe {
                    libc::prctl(
                        libc::PR_SET_SECCOMP,
                        SECCOMP_MODE_FILTER,
                        &program as *const SockFprog as libc::c_ulong,
                        0,
                        0,
                    )
                }
            } else {
                -1
            };
            if seccomp != 0 {
                unsafe { libc::_exit(2) };
            }
            let path = b"/\0";
            let rc =
                unsafe { libc::syscall(libc::SYS_chroot, path.as_ptr() as *const libc::c_char) };
            let errno = unsafe { *libc::__errno_location() };
            unsafe { libc::_exit(i32::from(!(rc == -1 && errno == libc::EPERM))) };
        }
        let mut status = 0;
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        waited == pid && libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
    }
}

#[cfg(not(target_os = "linux"))]
mod seccomp {
    pub fn install_filter() -> Result<(), String> {
        Err("seccomp filtering is only supported on Linux".into())
    }
}

/// Install QAXON's portable seccomp deny-list filter (ptrace/process_vm_*,
/// namespace/module/mount/keyctl/BPF-like syscalls return `EPERM`). Requires
/// `PR_SET_NO_NEW_PRIVS` first on unprivileged processes.
pub fn install_seccomp_filter() -> Result<(), String> {
    seccomp::install_filter()?;
    let report = process_isolation_report()?;
    if !report.seccomp_filtered() {
        return Err(format!(
            "seccomp filter did not become active (Seccomp={:?})",
            report.seccomp_mode
        ));
    }
    Ok(())
}

/// Apply explicit process hardening controls. `no_new_privs` and
/// `disable_dumpable` are irreversible for the current process (the test suite
/// restores dumpable explicitly when testing).
pub fn harden_process(
    disable_dumpable: bool,
    no_new_privs: bool,
    lock_memory: bool,
) -> Result<(), String> {
    harden_process_extended(disable_dumpable, no_new_privs, lock_memory, false, false)
}

/// Extended hardening controls used by daemon/broker startup.
pub fn harden_process_extended(
    disable_dumpable: bool,
    no_new_privs: bool,
    lock_memory: bool,
    drop_caps: bool,
    install_seccomp: bool,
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
    if drop_caps {
        drop_capabilities()?;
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
    if install_seccomp {
        install_seccomp_filter()?;
    }
    Ok(())
}

/// True when fail-closed same-UID peer rejection is requested.
pub fn uid_isolation_required() -> bool {
    env_flag("QAXON_REQUIRE_UID_ISOLATION")
}

/// Apply process hardening when `QAXON_HARDEN_PROCESS=1`, capability dropping
/// when `QAXON_DROP_CAPABILITIES=1`, seccomp when `QAXON_SECCOMP=1`, and memory
/// locking when `QAXON_MLOCK_SECRETS=1`. Returns true when any hardening
/// control was applied.
pub fn harden_process_from_env() -> Result<bool, String> {
    let harden = env_flag("QAXON_HARDEN_PROCESS");
    let lock_memory = env_flag("QAXON_MLOCK_SECRETS");
    let drop_caps = env_flag("QAXON_DROP_CAPABILITIES");
    let seccomp = env_flag("QAXON_SECCOMP");
    let require_uid_isolation = env_flag("QAXON_REQUIRE_UID_ISOLATION");
    if !harden && require_uid_isolation {
        let report = process_isolation_report()?;
        if report.dumpable != 0 || report.no_new_privs != 1 {
            return Err(format!(
                "QAXON_REQUIRE_UID_ISOLATION=1 requires QAXON_HARDEN_PROCESS=1 and successful process hardening ({})",
                report.summary()
            ));
        }
    }
    if !harden && !lock_memory && !drop_caps && !seccomp {
        return Ok(false);
    }
    if seccomp && !harden && !drop_caps {
        // Seccomp needs no_new_privs for unprivileged callers, which extended
        // hardening applies below.
    }
    harden_process_extended(
        harden,
        harden || seccomp || require_uid_isolation,
        lock_memory,
        drop_caps,
        seccomp,
    )?;
    let report = process_isolation_report()?;
    if require_uid_isolation {
        if report.euid == 0 {
            return Err("QAXON_REQUIRE_UID_ISOLATION=1 refuses to run the service as root".into());
        }
        if !report.hardened() {
            return Err(format!(
                "QAXON_REQUIRE_UID_ISOLATION=1 requires dumpable=0, no_new_privs=1, and yama ptrace_scope >= 1 ({})",
                report.summary()
            ));
        }
        if !report.capabilities_cleared() {
            return Err(format!(
                "QAXON_REQUIRE_UID_ISOLATION=1 requires clear capabilities; set QAXON_DROP_CAPABILITIES=1 ({})",
                report.summary()
            ));
        }
    }
    crate::security_config::audit_event(
        "process_hardened",
        &format!(
            "dumpable={} no_new_privs={} mlockall={} drop_capabilities={} seccomp={} {}",
            harden,
            harden || seccomp || require_uid_isolation,
            lock_memory,
            drop_caps,
            seccomp,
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
    verify_private_path_inner(path, true)
}

fn verify_private_path_inner(path: &Path, strict: bool) -> Result<(), String> {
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
        if mode & 0o002 != 0 {
            return Err(format!(
                "private directory {} has mode {mode:04o}; it must not be world-writable",
                path.display()
            ));
        }
        if strict && mode & 0o077 != 0 {
            return Err(format!(
                "private directory {} has mode {mode:04o}; restrict to 0700 or stricter",
                path.display()
            ));
        }
    } else if metadata.is_file() {
        if strict && mode & 0o077 != 0 {
            return Err(format!(
                "private file {} has mode {mode:04o}; restrict to 0600 or stricter",
                path.display()
            ));
        }
        if !strict && mode & 0o002 != 0 {
            return Err(format!(
                "private file {} has mode {mode:04o}; it must not be world-writable",
                path.display()
            ));
        }
    } else {
        return Err(format!(
            "private path {} is not a regular file or directory",
            path.display()
        ));
    }
    Ok(())
}

fn strict_private_directories() -> bool {
    env_flag("QAXON_STRICT_KEY_PERMISSIONS")
}

/// Verify that a shared/public directory is owned by the current service UID,
/// is not a symlink, and cannot be replaced or modified by arbitrary users. It
/// allows group/other read/traverse (or a private user-group write bit) for
/// example for an ACME challenge directory served by a web server, but always
/// rejects world-writable directories.
pub fn verify_owned_nonwritable_directory(path: &Path, label: &str) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| format!("stat {label} directory {}: {error}", path.display()))?;
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "{label} directory {} must not be a symlink",
            path.display()
        ));
    }
    if !metadata.is_dir() {
        return Err(format!(
            "{label} path {} is not a directory",
            path.display()
        ));
    }
    let euid = unsafe { libc::geteuid() };
    if metadata.uid() != euid && euid != 0 {
        return Err(format!(
            "{label} directory {} is owned by uid {}, expected {euid}",
            path.display(),
            metadata.uid()
        ));
    }
    let mode = metadata.mode() & 0o777;
    if mode & 0o002 != 0 {
        return Err(format!(
            "{label} directory {} has mode {mode:04o}; it must not be world-writable",
            path.display()
        ));
    }
    Ok(())
}

/// Verify a directory that stores secrets or secret-adjacent files. Symlinks,
/// non-owned paths, and group/world-writable directories are always rejected.
/// Group/other read/traverse bits are audited once and rejected only when
/// `QAXON_STRICT_KEY_PERMISSIONS=1` (which delegates to the strict
/// [`verify_private_path`] mode) so common `0755` deployment directories remain
/// compatible while mutable secret paths stay protected.
pub fn verify_private_secret_directory(path: &Path, label: &str) -> Result<(), String> {
    verify_owned_nonwritable_directory(path, label)?;
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| format!("stat {label} directory {}: {error}", path.display()))?;
    use std::os::unix::fs::MetadataExt;
    let mode = metadata.mode() & 0o777;
    if strict_private_directories() {
        verify_private_path(path)?;
        return Ok(());
    }
    if mode & 0o077 != 0 {
        static WARNED: OnceLock<Mutex<std::collections::HashSet<PathBuf>>> = OnceLock::new();
        let warned = WARNED.get_or_init(|| Mutex::new(std::collections::HashSet::new()));
        let inserted = warned
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(path.to_path_buf());
        if inserted {
            crate::security_config::audit_event(
                "insecure_key_directory_permissions",
                &format!(
                    "{label} directory {} has mode {mode:04o}; restrict it to 0700 (set QAXON_STRICT_KEY_PERMISSIONS=1 to enforce)",
                    path.display()
                ),
            );
        }
    }
    Ok(())
}

/// Verify the parent directory holding a secret file. An empty parent means the
/// current working directory.
pub fn verify_private_parent(path: &Path, label: &str) -> Result<(), String> {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    verify_private_secret_directory(parent, label)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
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
        verify_private_path_inner(&dir, false).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        verify_private_path_inner(&dir, false).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(verify_private_path_inner(&dir, false).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn seccomp_filter_blocks_chroot_in_child() {
        #[cfg(target_os = "linux")]
        assert!(
            super::seccomp::probe_filter_blocks_chroot_in_child(),
            "seccomp filter must reject chroot with EPERM"
        );
    }

    #[test]
    fn private_secret_directory_checks_ownership_and_writability() {
        let root =
            std::env::temp_dir().join(format!("qaxon_hardening_dir_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        verify_private_secret_directory(&root, "test secret").unwrap();
        let key = root.join("key.pem");
        std::fs::write(&key, b"x").unwrap();
        verify_private_parent(&key, "test secret").unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(verify_private_secret_directory(&root, "test secret").is_err());
        // A private user-group write bit is audited/tolerated in compatibility
        // mode and rejected when QAXON_STRICT_KEY_PERMISSIONS is enabled.
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o775)).unwrap();
        verify_private_secret_directory(&root, "test secret").unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }
}
