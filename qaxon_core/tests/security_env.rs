//! Process-isolated security configuration tests.
//!
//! These tests mutate process-wide environment variables, so they all run in
//! one sequential test function inside a dedicated integration-test binary.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use qaxon_core::local::{remove_ring_storage, LocalPubSub, RingBuffer};
use qaxon_core::qos::QosProfile;
use qaxon_core::security_config::{
    audit_event, load_shm_key, load_shm_key_for_id, verify_audit_log,
};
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

fn spawn_audit_http_server() -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let captured = requests.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let captured = captured.clone();
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut data = Vec::new();
                let mut buf = [0u8; 4096];
                let header_end = loop {
                    if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => data.extend_from_slice(&buf[..n]),
                    }
                };
                let header = String::from_utf8_lossy(&data[..header_end]).to_string();
                let mut content_length = 0usize;
                for line in header.lines().skip(1) {
                    if let Some((name, value)) = line.split_once(':') {
                        if name.trim().eq_ignore_ascii_case("content-length") {
                            content_length = value.trim().parse().unwrap_or(0);
                        }
                    }
                }
                while data.len() < header_end + content_length {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => data.extend_from_slice(&buf[..n]),
                    }
                }
                captured
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&data).to_string());
                let response =
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            });
        }
    });
    (format!("http://{addr}/audit"), requests)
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

    // 3. Permission denials are written to QAXON_AUDIT_LOG and anchored to a
    // remote audit endpoint with a tamper-evident hash chain.
    let (audit_url, audit_requests) = spawn_audit_http_server();
    let audit_token_path = root.join("audit_token");
    std::fs::write(&audit_token_path, b"test-audit-token\n").unwrap();
    std::fs::set_permissions(&audit_token_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::env::set_var("QAXON_AUDIT_REMOTE_URL", &audit_url);
    std::env::set_var("QAXON_AUDIT_REMOTE_ALLOW_INSECURE_HTTP", "1");
    std::env::set_var("QAXON_AUDIT_REMOTE_TOKEN_FILE", &audit_token_path);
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
    let lines = verify_audit_log(&audit_path).unwrap();
    assert!(lines >= 3, "verified audit lines: {lines}");
    let mut tampered = log.clone();
    tampered.push_str("0 tampered injected line prev=00 hash=00\n");
    let tampered_path = root.join("audit_tampered.log");
    std::fs::write(&tampered_path, tampered).unwrap();
    assert!(verify_audit_log(&tampered_path).is_err());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let captured = audit_requests.lock().unwrap();
        if captured.len() >= 3 {
            let joined = captured.join("\n");
            assert!(
                joined
                    .to_ascii_lowercase()
                    .contains("authorization: bearer test-audit-token"),
                "remote audit request missing bearer token: {joined}"
            );
            assert!(
                joined.contains("\"kind\":\"test_event\"")
                    && joined.contains("\"hash\":\"")
                    && joined.contains("\"prev\":\""),
                "remote audit request missing chained event fields: {joined}"
            );
            break;
        }
        drop(captured);
        assert!(
            std::time::Instant::now() < deadline,
            "remote audit events were not delivered"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    std::env::remove_var("QAXON_AUDIT_LOG");
    std::env::remove_var("QAXON_AUDIT_REMOTE_URL");
    std::env::remove_var("QAXON_AUDIT_REMOTE_ALLOW_INSECURE_HTTP");
    std::env::remove_var("QAXON_AUDIT_REMOTE_TOKEN_FILE");

    // 4. Keystore deployments derive a distinct SHM key per enclave and
    // rediscover the right key when attaching without any plaintext creator
    // enclave in the ring header.
    let keystore = root.join("keystore");
    for (enclave, seed) in [("talker", [0x11u8; 32]), ("listener", [0x22u8; 32])] {
        let dir = keystore.join("enclaves").join(enclave);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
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

    // 5. Encrypted and plaintext PKCS#8 keystore keys derive the same canonical
    // SHM key (no re-encoding edge when a key is encrypted at rest).
    use openssl::ec::{EcGroup, EcKey};
    use openssl::nid::Nid;
    use openssl::pkey::PKey;
    use openssl::symm::Cipher;
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let ec = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let plain_ks = root.join("ks_plain");
    let enc_ks = root.join("ks_encrypted");
    for (ks, encrypted) in [(&plain_ks, false), (&enc_ks, true)] {
        let dir = ks.join("enclaves/talker");
        std::fs::create_dir_all(&dir).unwrap();
        let pem = if encrypted {
            ec.private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), b" shm-pass ")
                .unwrap()
        } else {
            ec.private_key_to_pem_pkcs8().unwrap()
        };
        let key_path = dir.join("key.pem");
        std::fs::write(&key_path, pem).unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::env::set_var("ROS_SECURITY_KEYSTORE", &plain_ks);
    let plain_shm_key = load_shm_key(Some("/talker")).unwrap().unwrap();
    std::env::set_var("ROS_SECURITY_KEYSTORE", &enc_ks);
    std::env::set_var("QAXON_TLS_KEY_PASSPHRASE", " shm-pass ");
    let encrypted_shm_key = load_shm_key(Some("/talker")).unwrap().unwrap();
    assert_eq!(
        plain_shm_key.key, encrypted_shm_key.key,
        "encrypting a keystore key must not change its SHM key"
    );
    assert_eq!(plain_shm_key.key_id, encrypted_shm_key.key_id);
    assert_eq!(
        load_shm_key_for_id(&encrypted_shm_key.key_id)
            .unwrap()
            .unwrap()
            .key,
        plain_shm_key.key
    );
    std::env::remove_var("QAXON_TLS_KEY_PASSPHRASE");
    std::env::remove_var("ROS_SECURITY_KEYSTORE");

    // 6. Pre-session QKD control datagrams require authentication by default
    // (shared HMAC key or TLS signature) and reject tampering/unsigned input.
    let qkd_control_key = root.join("qkd_control.key");
    std::fs::write(&qkd_control_key, [0x5au8; 32]).unwrap();
    std::fs::set_permissions(&qkd_control_key, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        qaxon_core::qkd::encode_qkd_control(7, b"\x51payload").is_err(),
        "QKD control must fail closed without authentication material"
    );
    assert!(
        qaxon_core::qkd::decode_qkd_control(b"raw-unsigned").is_err(),
        "unsigned raw QKD control must be rejected by default"
    );
    std::env::set_var("QAXON_QKD_CONTROL_KEY_FILE", &qkd_control_key);
    std::env::set_var("QAXON_QKD_CONTROL_ALLOWED_SENDERS", "7,9");
    qaxon_core::qkd::clear_qkd_control_replay_cache();
    let control = qaxon_core::qkd::encode_qkd_control(7, b"\x51payload").unwrap();
    assert_eq!(
        qaxon_core::qkd::decode_qkd_control(&control).unwrap(),
        (b"\x51payload".to_vec(), 7)
    );
    assert!(
        qaxon_core::qkd::decode_qkd_control(&control)
            .unwrap_err()
            .contains("replay"),
        "replayed QKD control datagram must be rejected"
    );
    assert_eq!(
        qaxon_core::qkd::QKD_CONTROL_MAGIC,
        b"\x9aQKDCTL2",
        "control envelope must stay on v2 magic"
    );
    let mut legacy_v1 = control.clone();
    legacy_v1[..8].copy_from_slice(b"\x9aQKDCTL1");
    assert!(
        qaxon_core::qkd::decode_qkd_control(&legacy_v1)
            .unwrap_err()
            .contains("unauthenticated"),
        "older QKD control v1 peers must be rejected unless explicitly in simulator opt-out"
    );
    let mut tampered_control = control.clone();
    let last = tampered_control.len() - 1;
    tampered_control[last] ^= 0x01;
    assert!(qaxon_core::qkd::decode_qkd_control(&tampered_control).is_err());
    // A correctly HMAC-authenticated but stale timestamp must fail freshness.
    let base_len = control.len() - 33;
    let mut stale = control.clone();
    let stale_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .saturating_sub(100_000);
    stale[16..24].copy_from_slice(&stale_ts.to_le_bytes());
    let hmac_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &[0x5au8; 32]);
    let tag = ring::hmac::sign(&hmac_key, &stale[..base_len]);
    stale[base_len + 1..].copy_from_slice(tag.as_ref());
    assert!(
        qaxon_core::qkd::decode_qkd_control(&stale)
            .unwrap_err()
            .contains("freshness"),
        "stale QKD control datagram must be rejected"
    );
    let outsider = qaxon_core::qkd::encode_qkd_control(42, b"\x51payload").unwrap();
    assert!(
        qaxon_core::qkd::decode_qkd_control(&outsider)
            .unwrap_err()
            .contains("ALLOWED_SENDERS"),
        "HMAC sender identity outside the allow-list must be rejected"
    );
    assert!(qaxon_core::qkd::decode_qkd_control(b"raw-unsigned")
        .unwrap_err()
        .contains("unauthenticated"));
    // Per-sender HMAC keys cryptographically bind the sender id, and a
    // configured replay file persists nonces across daemon restarts.
    let peer_keys = root.join("qkd_peer_keys");
    let peer_hex: String = (0..32).map(|_| "6b").collect();
    std::fs::write(&peer_keys, format!("7 {peer_hex}\n")).unwrap();
    std::fs::set_permissions(&peer_keys, std::fs::Permissions::from_mode(0o600)).unwrap();
    let replay_file = root.join("qkd_replay");
    std::env::set_var("QAXON_QKD_CONTROL_PEER_KEYS_FILE", &peer_keys);
    std::env::set_var("QAXON_QKD_CONTROL_REPLAY_FILE", &replay_file);
    qaxon_core::qkd::clear_qkd_control_replay_cache();
    let peer_control = qaxon_core::qkd::encode_qkd_control(7, b"\x51payload").unwrap();
    assert_eq!(
        qaxon_core::qkd::decode_qkd_control(&peer_control).unwrap(),
        (b"\x51payload".to_vec(), 7)
    );
    // Simulate daemon restart: memory cache cleared, replay file persists.
    qaxon_core::qkd::clear_qkd_control_replay_cache();
    assert!(
        qaxon_core::qkd::decode_qkd_control(&peer_control)
            .unwrap_err()
            .contains("replay"),
        "persistent QKD replay cache must reject nonces across restarts"
    );
    let mut spoofed_sender = peer_control.clone();
    spoofed_sender[8..16].copy_from_slice(&8u64.to_le_bytes());
    assert!(
        qaxon_core::qkd::decode_qkd_control(&spoofed_sender).is_err(),
        "per-peer key pinning must reject a spoofed sender id"
    );
    assert!(
        qaxon_core::qkd::encode_qkd_control(8, b"\x51payload").is_err(),
        "encoding with an unpinned local sender id must fail closed"
    );
    // Production controls: per-sender keys satisfy HMAC control auth, while
    // shared keys and unauthenticated opt-outs are simulator-only.
    std::env::set_var("QAXON_QKD_REQUIRE_PRODUCTION", "1");
    assert!(
        qaxon_core::qkd::validate_control_auth_config().is_ok(),
        "per-sender control keys must satisfy production controls"
    );
    assert!(qaxon_core::qkd::validate_control_auth_config_for_profile(false).is_ok());
    std::env::remove_var("QAXON_QKD_CONTROL_PEER_KEYS_FILE");
    std::env::set_var("QAXON_QKD_CONTROL_KEY_FILE", &qkd_control_key);
    std::env::set_var("QAXON_QKD_CONTROL_ALLOWED_SENDERS", "7,9");
    assert!(
        qaxon_core::qkd::validate_control_auth_config().is_err(),
        "shared HMAC keys must be rejected in production"
    );
    assert!(
        qaxon_core::qkd::encode_qkd_control(7, b"\x51payload").is_err(),
        "production shared HMAC control encoding must fail closed"
    );
    std::env::set_var("QAXON_QKD_ALLOW_UNAUTHENTICATED_CONTROL", "1");
    assert!(
        qaxon_core::qkd::validate_control_auth_config().is_err()
            && qaxon_core::qkd::decode_qkd_control(b"raw-unsigned").is_err(),
        "unauthenticated control must be rejected under production controls"
    );
    std::env::remove_var("QAXON_QKD_REQUIRE_PRODUCTION");
    assert!(
        qaxon_core::qkd::validate_control_auth_config_for_profile(true).is_ok(),
        "beta/insecure-HTTP simulator profile may use shared HMAC keys"
    );
    assert_eq!(
        qaxon_core::qkd::decode_qkd_control(b"raw-unsigned").unwrap(),
        (b"raw-unsigned".to_vec(), 0)
    );
    // Persistent replay storage is enabled by default even without an explicit
    // QAXON_QKD_CONTROL_REPLAY_FILE.
    std::env::remove_var("QAXON_QKD_CONTROL_REPLAY_FILE");
    std::env::remove_var("QAXON_QKD_CONTROL_ALLOWED_SENDERS");
    std::env::remove_var("QAXON_QKD_CONTROL_KEY_FILE");
    std::env::set_var("QAXON_QKD_CONTROL_PEER_KEYS_FILE", &peer_keys);
    std::env::remove_var("QAXON_QKD_ALLOW_UNAUTHENTICATED_CONTROL");
    qaxon_core::qkd::clear_qkd_control_replay_cache();
    let default_replay_control =
        qaxon_core::qkd::encode_qkd_control(7, b"\x51default-replay").unwrap();
    assert!(qaxon_core::qkd::decode_qkd_control(&default_replay_control).is_ok());
    qaxon_core::qkd::clear_qkd_control_replay_cache();
    assert!(
        qaxon_core::qkd::decode_qkd_control(&default_replay_control)
            .unwrap_err()
            .contains("replay"),
        "default persistent replay file must reject replayed control datagrams across cache clears"
    );
    std::env::remove_var("QAXON_QKD_CONTROL_PEER_KEYS_FILE");
    std::env::set_var("QAXON_QKD_ALLOW_UNAUTHENTICATED_CONTROL", "1");
    assert_eq!(
        qaxon_core::qkd::decode_qkd_control(b"raw-unsigned").unwrap(),
        (b"raw-unsigned".to_vec(), 0)
    );
    std::env::remove_var("QAXON_QKD_ALLOW_UNAUTHENTICATED_CONTROL");

    let _ = std::fs::remove_dir_all(&root);
}
