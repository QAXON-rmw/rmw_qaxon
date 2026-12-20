//! Subprocess tests for fail-closed process hardening startup.

use std::process::Command;

fn assert_strict_startup_rejected(binary: &str, args: &[&str]) {
    let output = Command::new(binary)
        .args(args)
        .env_remove("QAXON_HARDEN_PROCESS")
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
