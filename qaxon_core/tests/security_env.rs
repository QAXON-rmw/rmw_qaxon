//! Process-isolated security configuration tests.
//!
//! These tests mutate process-wide environment variables, so they all run in
//! one sequential test function inside a dedicated integration-test binary.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use qaxon_core::local::{remove_ring_storage, LocalPubSub};
use qaxon_core::qos::QosProfile;
use qaxon_core::security_config::{audit_event, load_shm_key};
use qaxon_core::session::Session;
use qaxon_core::types::{fxhash, AclDirection};

fn temp_path(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "qaxon_security_env_{}_{}",
        std::process::id(),
        label
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn shm_encryption_opt_out_key_hardening_and_audit_log() {
    let root = temp_path("all");
    let ring_name = "qaxon_env_test_ring";

    // 1. Encryption is on by default and the key material is deterministic.
    std::env::remove_var("QAXON_SHM_ENCRYPTION");
    std::env::remove_var("ROS_SECURITY_KEYSTORE");
    std::env::set_var("QAXON_SHM_KEY_FILE", root.join("shm_key"));
    remove_ring_storage(ring_name);
    let key_a = load_shm_key(None).unwrap().expect("encryption default-on");
    let key_b = load_shm_key(None).unwrap().unwrap();
    assert_eq!(key_a.key, key_b.key);
    assert_eq!(key_a.key_id, key_b.key_id);
    let key_path = root.join("shm_key");
    let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let encrypted = LocalPubSub::new(ring_name, 4, 64, false).unwrap();
    assert!(encrypted.is_encrypted());
    drop(encrypted);
    remove_ring_storage(ring_name);

    // A pre-existing owner-writable key file with loose permissions is tightened.
    std::fs::write(&key_path, [7u8; 32]).unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let tightened = load_shm_key(None).unwrap().unwrap();
    assert_ne!(tightened.key, key_a.key);
    let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // A symlink key path must be rejected instead of following it.
    let target = root.join("key_target");
    std::fs::write(&target, [9u8; 32]).unwrap();
    let link = root.join("key_link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    std::env::set_var("QAXON_SHM_KEY_FILE", &link);
    assert!(
        load_shm_key(None).is_err(),
        "symlinked SHM key files must be rejected"
    );
    std::env::set_var("QAXON_SHM_KEY_FILE", &key_path);

    // 2. Explicit opt-out stores plaintext and rejects encrypted rings.
    std::env::set_var("QAXON_SHM_ENCRYPTION", "0");
    assert!(load_shm_key(None).unwrap().is_none());
    let plain = LocalPubSub::new(ring_name, 4, 64, false).unwrap();
    assert!(!plain.is_encrypted());
    let seq = plain.publish(b"plaintext-payload").unwrap();
    let (start, len, ptr) = plain.receive_view_resolved(seq).unwrap();
    let raw = unsafe { std::slice::from_raw_parts(ptr, len) };
    assert_eq!(raw, b"plaintext-payload");
    plain.commit_view(start, len);
    drop(plain);
    std::env::set_var("QAXON_SHM_ENCRYPTION", "1");
    assert!(LocalPubSub::open_existing(ring_name, false).is_err());
    remove_ring_storage(ring_name);
    std::env::remove_var("QAXON_SHM_ENCRYPTION");
    std::env::remove_var("QAXON_SHM_KEY_FILE");

    // 3. Permission denials are written to QAXON_AUDIT_LOG.
    let audit_path = root.join("audit.log");
    std::env::set_var("QAXON_AUDIT_LOG", &audit_path);
    audit_event("test_event", "detail");
    let denied_topic = format!("/qaxon_audit_denied_{}", std::process::id());
    let session = Session::new(0xa11d1, 0);
    assert!(session.add_acl(AclDirection::Publish, "/qaxon_audit_allowed/*", true));
    let err = session
        .create_publisher(
            &denied_topic,
            "std_msgs/msg/String",
            fxhash(&denied_topic),
            &QosProfile::default_command(),
        )
        .unwrap_err();
    assert!(err.contains("access denied"));
    // A peer identity rejection with TLS configured also emits an audit event.
    std::env::set_var("QAXON_TLS_CA_FILE", root.join("missing_ca.pem"));
    assert!(qaxon_core::security_config::verify_peer_certificate_der(
        None,
        7,
        "audit unit context"
    )
    .is_err());
    std::env::remove_var("QAXON_TLS_CA_FILE");
    let log = std::fs::read_to_string(&audit_path).unwrap();
    assert!(log.contains("test_event detail"), "audit log: {log}");
    assert!(log.contains("peer_rejected"), "audit log: {log}");
    assert!(log.contains("permission_denied"), "audit log: {log}");
    assert!(log.contains(&denied_topic), "audit log: {log}");
    std::env::remove_var("QAXON_AUDIT_LOG");

    let _ = std::fs::remove_dir_all(&root);
}
