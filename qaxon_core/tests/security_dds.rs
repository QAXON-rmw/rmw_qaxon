//! Per-topic selective cryptography, per-sample DDS data tags, and dynamic
//! DDS partition QoS tests.

use std::collections::HashMap;
use std::sync::Mutex;

use qaxon_core::local::{remove_ring_storage, LocalPubSub};
use qaxon_core::qos::QosProfile;
use qaxon_core::security_config::{
    dds_partitions_checked, partitioned_fxhash, set_runtime_dds_data_tags,
    set_runtime_dds_partitions, TopicCryptoMode, TopicCryptoPolicy,
};
use qaxon_core::session::Session;
use qaxon_core::types::{fxhash, AclDirection};

static TEST_LOCK: Mutex<()> = Mutex::new(());

const ENV_NAMES: &[&str] = &[
    "QAXON_DDS_TOPIC_CRYPTO",
    "QAXON_DDS_ALLOW_PLAINTEXT",
    "QAXON_SHM_ENCRYPTION",
    "QAXON_DDS_DYNAMIC_PARTITIONS",
    "QAXON_DDS_PARTITION",
    "QAXON_DDS_DATA_TAGS",
    "QAXON_QUIC_CIPHER",
    "QAXON_SHM_KEY_FILE",
    "ROS_SECURITY_KEYSTORE",
    "QAXON_TLS_ENCLAVE",
];

fn clear_env() {
    for name in ENV_NAMES {
        std::env::remove_var(name);
    }
    let _ = set_runtime_dds_partitions(None);
    let _ = set_runtime_dds_data_tags(None);
}

fn unique_name(tag: &str) -> String {
    format!("qaxon_dds_test_{}_{}", std::process::id(), tag)
}

#[test]
fn per_topic_crypto_policies_protect_rings_selectively() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_env();
    std::env::set_var(
        "QAXON_DDS_TOPIC_CRYPTO",
        "*/aes=aes256-gcm;*/chacha=chacha20-poly1305;*/signed=sign;*/plain=none",
    );
    assert!(TopicCryptoPolicy::for_topic("/plain").is_err());
    std::env::set_var("QAXON_DDS_ALLOW_PLAINTEXT", "1");
    assert_eq!(
        TopicCryptoPolicy::for_topic("/aes").unwrap().mode,
        TopicCryptoMode::EncryptAes256Gcm
    );
    assert_eq!(
        TopicCryptoPolicy::for_topic("/chacha").unwrap().mode,
        TopicCryptoMode::EncryptChaCha20Poly1305
    );
    assert_eq!(
        TopicCryptoPolicy::for_topic("/signed").unwrap().mode,
        TopicCryptoMode::SignHmacSha256
    );
    assert_eq!(
        TopicCryptoPolicy::for_topic("/plain").unwrap().mode,
        TopicCryptoMode::Plaintext
    );
    assert_eq!(
        TopicCryptoPolicy::for_topic("/unmatched").unwrap().mode,
        TopicCryptoMode::LegacyEncrypt
    );
    std::env::set_var("QAXON_DDS_TOPIC_CRYPTO", "bad-entry");
    assert!(TopicCryptoPolicy::for_topic("/x").is_err());
    clear_env();

    let payload = b"qaxon per-topic selective cryptography payload";
    for (tag, policy, expected_mode, expected_cipher) in [
        (
            "aes",
            TopicCryptoPolicy {
                mode: TopicCryptoMode::EncryptAes256Gcm,
            },
            1u32,
            1u32,
        ),
        (
            "chacha",
            TopicCryptoPolicy {
                mode: TopicCryptoMode::EncryptChaCha20Poly1305,
            },
            1u32,
            2u32,
        ),
        (
            "signed",
            TopicCryptoPolicy {
                mode: TopicCryptoMode::SignHmacSha256,
            },
            2u32,
            0u32,
        ),
    ] {
        let name = unique_name(tag);
        remove_ring_storage(&name);
        let pubsub =
            LocalPubSub::new_with_creator_and_crypto(&name, 8, 4096, false, None, policy).unwrap();
        let writer = LocalPubSub::open_existing_with_policy(&name, false, policy).unwrap();
        let header = unsafe { &*writer.header_ptr() };
        assert_eq!(header.crypto_mode, expected_mode, "{tag} mode");
        assert_eq!(header.crypto_cipher, expected_cipher, "{tag} cipher");
        assert_ne!(header.encryption_key_id, [0u8; 32]);
        let seq = pubsub.publish_with_gid(payload, [1u8; 16]).unwrap();
        assert_eq!(seq, 0);
        let raw = unsafe { std::slice::from_raw_parts(writer.data_ptr(), payload.len()) };
        if expected_mode == 1 {
            assert_ne!(raw, payload, "{tag} payload must be encrypted at rest");
        } else {
            // Sign mode keeps plaintext in SHM but authenticates it.
            assert_eq!(raw, payload);
        }
        let mut out = vec![0u8; payload.len()];
        let n = writer.receive(0, &mut out).unwrap();
        assert_eq!(&out[..n], payload);
        // Same ring cannot be reopened with a different crypto policy.
        let other = TopicCryptoPolicy {
            mode: if policy.mode == TopicCryptoMode::SignHmacSha256 {
                TopicCryptoMode::EncryptAes256Gcm
            } else {
                TopicCryptoMode::SignHmacSha256
            },
        };
        assert!(LocalPubSub::open_existing_with_policy(&name, false, other).is_err());
        drop(writer);
        drop(pubsub);
        remove_ring_storage(&name);
    }

    // Explicit plaintext requires the opt-in flag and leaves bytes in clear.
    clear_env();
    let plain_policy = TopicCryptoPolicy {
        mode: TopicCryptoMode::Plaintext,
    };
    let name = unique_name("plain");
    remove_ring_storage(&name);
    assert!(
        LocalPubSub::new_with_creator_and_crypto(&name, 8, 4096, false, None, plain_policy)
            .is_err()
    );
    std::env::set_var("QAXON_DDS_ALLOW_PLAINTEXT", "1");
    let plain = LocalPubSub::new_with_creator_and_crypto(&name, 8, 4096, false, None, plain_policy)
        .unwrap();
    let header = unsafe { &*plain.header_ptr() };
    assert_eq!(header.crypto_mode, 0);
    assert_eq!(header.encryption_key_id, [0u8; 32]);
    plain.publish(payload).unwrap();
    let raw = unsafe { std::slice::from_raw_parts(plain.data_ptr(), payload.len()) };
    assert_eq!(raw, payload);
    drop(plain);
    remove_ring_storage(&name);
    clear_env();
}

#[test]
fn per_sample_tags_roundtrip_and_validate() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_env();
    let topic = format!("/qaxon_tagged_{}", std::process::id());
    let session = Session::new(701, 0);
    let qos = QosProfile::default_sensor();
    let hash = partitioned_fxhash(&topic);
    session
        .create_publisher(&topic, "std_msgs/msg/String", hash, &qos)
        .unwrap();
    let subscription = session
        .create_subscription(&topic, "std_msgs/msg/String", hash, &qos)
        .unwrap();
    let tags = vec![
        ("zone".to_string(), "A".to_string()),
        ("class".to_string(), "sensor".to_string()),
    ];
    let seq = session
        .publish_with_tags(hash, b"tagged-sample", &tags)
        .unwrap();
    let stored = session.message_data_tags_for_seq(hash, seq).unwrap();
    assert_eq!(
        stored,
        vec![
            ("class".to_string(), "sensor".to_string()),
            ("zone".to_string(), "A".to_string())
        ]
    );
    let mut out = vec![0u8; 64];
    let (size, actual_seq, _next) = session
        .receive_next_for_reader(
            hash,
            subscription.initial_seq,
            &mut out,
            subscription.reader_token,
        )
        .unwrap();
    assert_eq!(&out[..size], b"tagged-sample");
    assert_eq!(actual_seq, seq);
    // Duplicate tag names and oversized tag payloads are rejected.
    let duplicate = vec![
        ("zone".to_string(), "A".to_string()),
        ("zone".to_string(), "B".to_string()),
    ];
    assert!(session
        .publish_with_tags(hash, b"duplicate", &duplicate)
        .is_err());
    let oversized: Vec<(String, String)> = (0..32)
        .map(|index| (format!("tag{index}"), "x".repeat(32)))
        .collect();
    assert!(session
        .publish_with_tags(hash, b"oversized", &oversized)
        .is_err());
    drop(session);
    remove_ring_storage(&format!("domain_0_topic_{hash}"));
    clear_env();
}

#[test]
fn dynamic_dds_partition_qos_updates_existing_endpoints_and_matching() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_env();
    std::env::set_var("QAXON_DDS_DYNAMIC_PARTITIONS", "1");
    std::env::set_var("QAXON_DDS_PARTITION", "A");
    let topic = format!("/qaxon_dynamic_{}", std::process::id());
    let session = Session::new(702, 0);
    let qos = QosProfile::default_sensor();
    let hash = partitioned_fxhash(&topic);
    // Dynamic mode keeps the data-plane topic hash independent of partitions.
    assert_eq!(hash, fxhash(&topic));
    session
        .create_publisher(&topic, "std_msgs/msg/String", hash, &qos)
        .unwrap();
    session
        .create_subscription(&topic, "std_msgs/msg/String", hash, &qos)
        .unwrap();
    let info = session.get_publishers_info(&topic);
    assert_eq!(info.len(), 1);
    assert_eq!(info[0].partitions, vec!["A".to_string()]);
    // Changing partitions at runtime requires dynamic mode and updates existing
    // endpoint graph metadata while keeping the ring usable.
    session
        .set_dds_partition_qos(&["B".to_string(), "C".to_string()])
        .unwrap();
    assert_eq!(
        dds_partitions_checked().unwrap(),
        vec!["B".to_string(), "C".to_string()]
    );
    let info = session.get_publishers_info(&topic);
    assert_eq!(info.len(), 1);
    assert_eq!(info[0].partitions, vec!["B".to_string(), "C".to_string()]);
    let seq = session.publish(hash, b"still-works").unwrap();
    let mut out = vec![0u8; 64];
    let (size, _, _) = session.receive_next(hash, seq, &mut out).unwrap();
    assert_eq!(&out[..size], b"still-works");
    let mut tags = HashMap::new();
    tags.insert("zone".to_string(), "B".to_string());
    session.set_dds_data_tags_qos(tags).unwrap();
    let info = session.get_publishers_info(&topic);
    assert_eq!(
        info[0].data_tags,
        vec![("zone".to_string(), "B".to_string())]
    );
    // DDS partition matching intersects writer/reader partition lists.
    let mut writer = qaxon_core::daemon::discovery_shm::TopicEntry::default();
    let mut reader = qaxon_core::daemon::discovery_shm::TopicEntry::default();
    writer.set_dds_partitions(&["A".into()]).unwrap();
    reader.set_dds_partitions(&["B".into()]).unwrap();
    assert!(!qaxon_core::daemon::discovery_shm::topic_entry_qos_compatible(&writer, &reader));
    reader
        .set_dds_partitions(&["C".into(), "B".into()])
        .unwrap();
    assert!(!qaxon_core::daemon::discovery_shm::topic_entry_qos_compatible(&writer, &reader));
    writer
        .set_dds_partitions(&["C".into(), "D".into()])
        .unwrap();
    assert!(qaxon_core::daemon::discovery_shm::topic_entry_qos_compatible(&writer, &reader));
    let _ = AclDirection::Publish;
    drop(session);
    remove_ring_storage(&format!("domain_0_topic_{hash}"));
    clear_env();
}
