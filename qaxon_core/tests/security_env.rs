//! Process-isolated security configuration tests.
//!
//! These tests mutate process-wide environment variables, so they all run in
//! one sequential test function inside a dedicated integration-test binary.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use qaxon_core::local::{remove_ring_storage, LocalPubSub, RingBuffer};
use qaxon_core::qos::QosProfile;
use qaxon_core::security_config::{audit_event, load_shm_key, load_shm_key_for_id};
use qaxon_core::session::Session;
use qaxon_core::types::{fxhash, AclDirection, SourceQos};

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

    // 4. Keystore deployments derive a distinct SHM key per enclave and
    // rediscover the right key when attaching without any plaintext creator
    // enclave in the ring header.
    let keystore = root.join("keystore");
    for (enclave, seed) in [("talker", [0x11u8; 32]), ("listener", [0x22u8; 32])] {
        let dir = keystore.join("enclaves").join(enclave);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("key.pem"), seed).unwrap();
    }
    std::env::set_var("ROS_SECURITY_KEYSTORE", &keystore);
    let talker_key_path = keystore.join("enclaves/talker/key.pem");
    std::fs::set_permissions(&talker_key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::env::set_var("QAXON_STRICT_KEY_PERMISSIONS", "1");
    let talker_key = load_shm_key(Some("/talker")).unwrap().unwrap();
    std::fs::set_permissions(&talker_key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        load_shm_key(Some("/talker")).is_err(),
        "strict key permissions must reject group/world-readable private keys"
    );
    std::fs::set_permissions(&talker_key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::env::remove_var("QAXON_STRICT_KEY_PERMISSIONS");
    let listener_key = load_shm_key(Some("/listener")).unwrap().unwrap();
    assert_ne!(talker_key.key, listener_key.key);
    assert_ne!(talker_key.key_id, listener_key.key_id);
    let discovered = load_shm_key_for_id(&talker_key.key_id).unwrap().unwrap();
    assert_eq!(discovered.key, talker_key.key);
    assert!(load_shm_key_for_id(&listener_key.key_id).unwrap().is_some());
    let mut missing_id = talker_key.key_id;
    missing_id[0] ^= 0xff;
    assert!(load_shm_key_for_id(&missing_id).unwrap().is_none());

    let ring_name = format!("qaxon_env_ks_ring_{}", std::process::id());
    remove_ring_storage(&ring_name);
    let source_qos = SourceQos {
        tag: qaxon_core::types::SOURCE_QOS_VALID | 1,
        deadline_ns: 42,
        lifespan_ns: 43,
        lease_ns: 44,
    };
    let source_gid = [0x5Au8; 16];
    {
        let ring = RingBuffer::create_with_creator(
            &ring_name,
            4,
            64,
            false,
            Some(("/talker", AclDirection::Publish)),
        )
        .unwrap();
        assert_eq!(ring.creator_enclave(), "/talker");
        assert_eq!(ring.creator_direction(), Some(AclDirection::Publish));
        let header = unsafe { &*ring.header_ptr() };
        assert_eq!(header.encryption_key_id, talker_key.key_id);
        assert!(!header
            .creator_cipher
            .windows(b"/talker".len())
            .any(|window| window == b"/talker"));
        assert_eq!(
            ring.write_with_source_and_gid(b"keystore-secret", Some(source_qos), Some(source_gid))
                .unwrap(),
            0
        );
    }
    {
        let attached = LocalPubSub::open_existing(&ring_name, false).unwrap();
        assert_eq!(attached.creator_enclave(), "/talker");
        assert_eq!(attached.creator_direction(), Some(AclDirection::Publish));
        assert_eq!(attached.source_qos_at(0), Some(source_qos));
        assert_eq!(attached.source_gid_at(0), Some(source_gid));
        let mut out = [0u8; 64];
        let n = attached.receive(0, &mut out).unwrap();
        assert_eq!(&out[..n], b"keystore-secret");
    }
    remove_ring_storage(&ring_name);
    std::env::remove_var("ROS_SECURITY_KEYSTORE");

    let _ = std::fs::remove_dir_all(&root);
}
