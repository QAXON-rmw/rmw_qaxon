//! Per-topic selective cryptography, per-sample DDS data tags, and dynamic
//! DDS partition QoS tests.

use std::collections::HashMap;
use std::sync::Mutex;

use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkcs7::{Pkcs7, Pkcs7Flags};
use openssl::pkey::{PKey, Private};
use openssl::stack::Stack;
use openssl::x509::extension::BasicConstraints;
use openssl::x509::{X509Builder, X509NameBuilder, X509};
use qaxon_core::local::{remove_ring_storage, LocalPubSub};
use qaxon_core::qos::QosProfile;
use qaxon_core::security_config::{partitioned_fxhash, TopicCryptoMode, TopicCryptoPolicy};
use qaxon_core::session::Session;
use qaxon_core::types::{
    fxhash, service_request_topic, service_response_topic, AclDirection,
    RING_CIPHER_CHACHA20POLY1305, RING_CIPHER_DEFAULT, RING_CRYPTO_ENCRYPT, RING_CRYPTO_SIGN,
};
use std::time::{SystemTime, UNIX_EPOCH};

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
        assert!(
            LocalPubSub::open_existing_auto_policy(&name, false).is_ok(),
            "a broker-like opener without topic env must derive the ring policy"
        );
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
fn dynamic_dds_partition_and_data_tag_qos_are_per_endpoint_and_per_session() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_env();
    std::env::set_var("QAXON_DDS_DYNAMIC_PARTITIONS", "1");
    let topic = format!("/qaxon_dynamic_{}", std::process::id());
    let qos = QosProfile::default_sensor();
    let hash = partitioned_fxhash(&topic);
    // Dynamic mode keeps the data-plane topic hash independent of partitions.
    assert_eq!(hash, fxhash(&topic));

    let session = Session::new(702, 0);
    let pub_a = session
        .create_publisher_with_gid(&topic, "std_msgs/msg/String", hash, &qos)
        .unwrap();
    let pub_b = session
        .create_publisher_with_gid(&topic, "std_msgs/msg/String", hash, &qos)
        .unwrap();
    assert_ne!(pub_a, pub_b, "distinct publishers need distinct GIDs");
    session
        .set_publisher_dds_partition_qos(hash, pub_a, &["A".to_string()])
        .unwrap();
    session
        .set_publisher_dds_partition_qos(hash, pub_b, &["B".to_string()])
        .unwrap();
    let mut tags_a = HashMap::new();
    tags_a.insert("zone".to_string(), "A".to_string());
    session
        .set_publisher_dds_data_tags_qos(hash, pub_a, tags_a.clone())
        .unwrap();
    let mut tags_b = HashMap::new();
    tags_b.insert("zone".to_string(), "B".to_string());
    session
        .set_publisher_dds_data_tags_qos(hash, pub_b, tags_b.clone())
        .unwrap();

    let (sub_handle_a, token_a) = session
        .create_subscription_with_reader(&topic, "std_msgs/msg/String", hash, &qos)
        .unwrap();
    let (sub_handle_b, token_b) = session
        .create_subscription_with_reader(&topic, "std_msgs/msg/String", hash, &qos)
        .unwrap();
    let sub_a = session
        .subscription_gid_for_reader(&topic, token_a)
        .unwrap();
    let sub_b = session
        .subscription_gid_for_reader(&topic, token_b)
        .unwrap();
    assert_ne!(sub_a, sub_b);
    session
        .set_subscription_dds_partition_qos(hash, sub_a, &["A".to_string()])
        .unwrap();
    session
        .set_subscription_dds_partition_qos(hash, sub_b, &["B".to_string()])
        .unwrap();
    session
        .set_subscription_dds_data_tags_qos(hash, sub_a, tags_a)
        .unwrap();
    session
        .set_subscription_dds_data_tags_qos(hash, sub_b, tags_b)
        .unwrap();

    // Endpoint setters do not mutate session default or any process-global
    // state.
    assert_eq!(session.dds_partition_qos().unwrap(), vec![String::new()]);
    let info = session.get_publishers_info(&topic);
    assert_eq!(info.len(), 2);
    type EndpointSnapshot = (Vec<String>, Vec<(String, String)>);
    let mut seen: Vec<EndpointSnapshot> = info
        .into_iter()
        .map(|entry| (entry.partitions, entry.data_tags))
        .collect();
    seen.sort_by(|left, right| left.0.cmp(&right.0));
    assert_eq!(
        seen,
        vec![
            (
                vec!["A".to_string()],
                vec![("zone".to_string(), "A".to_string())]
            ),
            (
                vec!["B".to_string()],
                vec![("zone".to_string(), "B".to_string())]
            ),
        ]
    );
    let subs = session.get_subscriptions_info(&topic);
    assert_eq!(subs.len(), 2);
    let mut sub_parts: Vec<Vec<String>> = subs.into_iter().map(|s| s.partitions).collect();
    sub_parts.sort();
    assert_eq!(
        sub_parts,
        vec![vec!["A".to_string()], vec!["B".to_string()]]
    );

    // A second session in the same process has its own default metadata and
    // remains unaffected by session-wide updates on the first session.
    let other_session = Session::new(703, 0);
    let other_pub = other_session
        .create_publisher_with_gid(&topic, "std_msgs/msg/String", hash, &qos)
        .unwrap();
    assert_eq!(
        other_session
            .publisher_dds_metadata(hash, other_pub)
            .unwrap()
            .partitions,
        vec![String::new()]
    );
    session.set_dds_partition_qos(&["C".to_string()]).unwrap();
    assert_eq!(session.dds_partition_qos().unwrap(), vec!["C".to_string()]);
    assert_eq!(
        session
            .publisher_dds_metadata(hash, pub_a)
            .unwrap()
            .partitions,
        vec!["C".to_string()]
    );
    assert_eq!(
        other_session.dds_partition_qos().unwrap(),
        vec![String::new()]
    );
    assert_eq!(
        other_session
            .publisher_dds_metadata(hash, other_pub)
            .unwrap()
            .partitions,
        vec![String::new()]
    );

    // Reset to endpoint-specific partitions for the delivery check.
    for (hash_gid, partition) in [(pub_a, "A"), (pub_b, "B")] {
        session
            .set_publisher_dds_partition_qos(hash, hash_gid, &[partition.to_string()])
            .unwrap();
    }
    for (hash_gid, partition) in [(sub_a, "A"), (sub_b, "B")] {
        session
            .set_subscription_dds_partition_qos(hash, hash_gid, &[partition.to_string()])
            .unwrap();
    }
    let seq = session
        .publish_with_gid(hash, b"partition-a", pub_a)
        .unwrap();
    let mut out = vec![0u8; 64];
    let (size, actual, _) = session
        .receive_next_for_reader(hash, sub_handle_a.initial_seq, &mut out, token_a)
        .unwrap();
    assert_eq!(actual, seq);
    assert_eq!(&out[..size], b"partition-a");
    let mismatch = session
        .receive_next_for_reader(hash, sub_handle_b.initial_seq, &mut out, token_b)
        .unwrap_err();
    assert!(
        mismatch.contains("partition mismatch"),
        "unexpected error: {mismatch}"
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
    drop(other_session);
    drop(session);
    remove_ring_storage(&format!("domain_0_topic_{hash}"));
    clear_env();
}

#[test]
fn per_sample_tags_fail_closed_for_services() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_env();
    let session = Session::new(704, 0);
    let qos = QosProfile::default_sensor();
    let service_id = 0x0051_5144;
    let service_name = format!("/qaxon_tagged_service_{}", std::process::id());
    session
        .create_named_service(service_id, &service_name, "std_srvs/srv/Empty", &qos)
        .unwrap();
    let req_topic = qaxon_core::types::service_request_topic(service_id);
    let tags = vec![("zone".to_string(), "A".to_string())];
    let error = session
        .publish_with_tags(req_topic, b"request", &tags)
        .unwrap_err();
    assert!(
        error.contains("service request/reply"),
        "unexpected service tag error: {error}"
    );
    drop(session);
    // Service creation used fxhash(service_name) for its ring service_id
    // only through the caller-provided service_id.
    let service_topic_channel = format!(
        "domain_0_topic_{}",
        qaxon_core::types::service_request_topic(service_id)
    );
    remove_ring_storage(&service_topic_channel);
    let response_channel = format!(
        "domain_0_topic_{}",
        qaxon_core::types::service_response_topic(service_id)
    );
    remove_ring_storage(&response_channel);
    clear_env();
}

#[test]
fn c_api_dds_qos_getters_and_per_endpoint_setters() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_env();
    std::env::set_var("QAXON_DDS_DYNAMIC_PARTITIONS", "1");
    let session_id = qaxon_core::c_bridge::qaxon_session_create(0);
    assert!(session_id > 0);
    let topic = unique_name("capi_dds");
    let topic_c = std::ffi::CString::new(topic.as_str()).unwrap();
    let type_c = std::ffi::CString::new("std_msgs/msg/String").unwrap();
    let mut pub_gid = [0u8; 16];
    let created = qaxon_core::c_bridge::qaxon_session_create_publisher_with_qos_and_gid(
        session_id as u64,
        topic_c.as_ptr(),
        type_c.as_ptr(),
        1,
        0,
        1,
        10,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        pub_gid.as_mut_ptr(),
    );
    assert_eq!(created, 0);
    assert_ne!(pub_gid, [0u8; 16]);

    let default_parts =
        qaxon_core::c_bridge::qaxon_session_get_dds_partition_qos(session_id as u64);
    assert!(!default_parts.is_null());
    let default_parts_str = unsafe { std::ffi::CStr::from_ptr(default_parts) }
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(default_parts_str, "");
    qaxon_core::c_bridge::qaxon_session_free_string(default_parts);

    let parts = std::ffi::CString::new("B,A").unwrap();
    assert_eq!(
        qaxon_core::c_bridge::qaxon_session_set_dds_partition_qos(
            session_id as u64,
            parts.as_ptr()
        ),
        0
    );
    let got_parts = qaxon_core::c_bridge::qaxon_session_get_dds_partition_qos(session_id as u64);
    assert_eq!(
        unsafe { std::ffi::CStr::from_ptr(got_parts) }
            .to_str()
            .unwrap(),
        "A,B"
    );
    qaxon_core::c_bridge::qaxon_session_free_string(got_parts);

    let endpoint_parts = qaxon_core::c_bridge::qaxon_session_get_publisher_dds_partition_qos(
        session_id as u64,
        topic_c.as_ptr(),
        pub_gid.as_ptr(),
    );
    assert_eq!(
        unsafe { std::ffi::CStr::from_ptr(endpoint_parts) }
            .to_str()
            .unwrap(),
        "A,B"
    );
    qaxon_core::c_bridge::qaxon_session_free_string(endpoint_parts);

    let override_parts = std::ffi::CString::new("Z").unwrap();
    assert_eq!(
        qaxon_core::c_bridge::qaxon_session_set_publisher_dds_partition_qos(
            session_id as u64,
            topic_c.as_ptr(),
            pub_gid.as_ptr(),
            override_parts.as_ptr(),
        ),
        0
    );
    let endpoint_override = qaxon_core::c_bridge::qaxon_session_get_publisher_dds_partition_qos(
        session_id as u64,
        topic_c.as_ptr(),
        pub_gid.as_ptr(),
    );
    assert_eq!(
        unsafe { std::ffi::CStr::from_ptr(endpoint_override) }
            .to_str()
            .unwrap(),
        "Z"
    );
    qaxon_core::c_bridge::qaxon_session_free_string(endpoint_override);
    let session_parts =
        qaxon_core::c_bridge::qaxon_session_get_dds_partition_qos(session_id as u64);
    assert_eq!(
        unsafe { std::ffi::CStr::from_ptr(session_parts) }
            .to_str()
            .unwrap(),
        "A,B"
    );
    qaxon_core::c_bridge::qaxon_session_free_string(session_parts);

    let tags = std::ffi::CString::new("zone=Z;class=sensor").unwrap();
    assert_eq!(
        qaxon_core::c_bridge::qaxon_session_set_publisher_dds_data_tags_qos(
            session_id as u64,
            topic_c.as_ptr(),
            pub_gid.as_ptr(),
            tags.as_ptr(),
        ),
        0
    );
    let got_tags = qaxon_core::c_bridge::qaxon_session_get_publisher_dds_data_tags_qos(
        session_id as u64,
        topic_c.as_ptr(),
        pub_gid.as_ptr(),
    );
    assert_eq!(
        unsafe { std::ffi::CStr::from_ptr(got_tags) }
            .to_str()
            .unwrap(),
        "class=sensor;zone=Z"
    );
    qaxon_core::c_bridge::qaxon_session_free_string(got_tags);

    // Subscription endpoint getters/setters via reader-token GID lookup.
    let mut initial_seq = 0u64;
    let mut reader_token = 0u64;
    let sub_ret = qaxon_core::c_bridge::qaxon_session_create_subscription_with_qos_reader(
        session_id as u64,
        topic_c.as_ptr(),
        type_c.as_ptr(),
        1,
        0,
        1,
        10,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        &mut initial_seq,
        &mut reader_token,
    );
    assert!(sub_ret > 0);
    assert!(reader_token != 0);
    let mut sub_gid = [0u8; 16];
    assert_eq!(
        qaxon_core::c_bridge::qaxon_session_subscription_gid_for_reader(
            session_id as u64,
            topic_c.as_ptr(),
            reader_token,
            sub_gid.as_mut_ptr(),
        ),
        0
    );
    let sub_parts = std::ffi::CString::new("Q").unwrap();
    assert_eq!(
        qaxon_core::c_bridge::qaxon_session_set_subscription_dds_partition_qos(
            session_id as u64,
            topic_c.as_ptr(),
            sub_gid.as_ptr(),
            sub_parts.as_ptr(),
        ),
        0
    );
    let sub_got = qaxon_core::c_bridge::qaxon_session_get_subscription_dds_partition_qos(
        session_id as u64,
        topic_c.as_ptr(),
        sub_gid.as_ptr(),
    );
    assert_eq!(
        unsafe { std::ffi::CStr::from_ptr(sub_got) }
            .to_str()
            .unwrap(),
        "Q"
    );
    qaxon_core::c_bridge::qaxon_session_free_string(sub_got);

    assert_eq!(
        qaxon_core::c_bridge::qaxon_session_destroy(session_id as u64),
        0
    );
    remove_ring_storage(&format!("domain_0_topic_{}", partitioned_fxhash(&topic)));
    clear_env();
}

#[test]
fn per_topic_crypto_matches_dds_rt_rq_patterns_and_service_key_domains() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_env();
    let suffix = std::process::id();
    let topic = format!("/qaxon_crypto_topic_{suffix}");
    let service_name = format!("/qaxon_crypto_service_{suffix}");
    // DDS wildcard patterns (rt*/rq*/rr*) match before exact rules.
    std::env::set_var(
        "QAXON_DDS_TOPIC_CRYPTO",
        "rt*=sign;rq*=aes256-gcm;rr*=chacha20-poly1305",
    );
    assert_eq!(
        TopicCryptoPolicy::for_topic(&topic).unwrap().mode,
        TopicCryptoMode::SignHmacSha256
    );
    assert_eq!(
        TopicCryptoPolicy::for_service_topic(&service_name, true)
            .unwrap()
            .mode,
        TopicCryptoMode::EncryptAes256Gcm
    );
    assert_eq!(
        TopicCryptoPolicy::for_service_topic(&service_name, false)
            .unwrap()
            .mode,
        TopicCryptoMode::EncryptChaCha20Poly1305
    );
    std::env::set_var(
        "QAXON_DDS_TOPIC_CRYPTO",
        format!(
            "rq{service_name}Request=sign;rr{service_name}Reply=chacha20-poly1305;rt{topic}=aes256-gcm"
        ),
    );
    assert_eq!(
        TopicCryptoPolicy::for_topic(&topic).unwrap().mode,
        TopicCryptoMode::EncryptAes256Gcm
    );
    assert_eq!(
        TopicCryptoPolicy::for_service_topic(&service_name, true)
            .unwrap()
            .mode,
        TopicCryptoMode::SignHmacSha256
    );
    assert_eq!(
        TopicCryptoPolicy::for_service_topic(&service_name, false)
            .unwrap()
            .mode,
        TopicCryptoMode::EncryptChaCha20Poly1305
    );
    let qos = QosProfile::default_sensor();
    let session = Session::new(705, 0);
    let service_id = 0x0051_5199;
    session
        .create_named_service(service_id, &service_name, "std_srvs/srv/Empty", &qos)
        .unwrap();
    let req_channel = format!("domain_0_topic_{}", service_request_topic(service_id));
    let res_channel = format!("domain_0_topic_{}", service_response_topic(service_id));
    let sign_policy = TopicCryptoPolicy {
        mode: TopicCryptoMode::SignHmacSha256,
    };
    let chacha_policy = TopicCryptoPolicy {
        mode: TopicCryptoMode::EncryptChaCha20Poly1305,
    };
    let req_ring = LocalPubSub::open_existing_with_policy(&req_channel, false, sign_policy)
        .expect("request ring must use the rq* sign policy");
    let req_header = unsafe { &*req_ring.header_ptr() };
    assert_eq!(req_header.crypto_mode, RING_CRYPTO_SIGN);
    assert_eq!(req_header.crypto_cipher, RING_CIPHER_DEFAULT);
    let req_key_id = req_header.encryption_key_id;
    let res_ring = LocalPubSub::open_existing_with_policy(&res_channel, false, chacha_policy)
        .expect("reply ring must use the rr* chacha policy");
    let res_header = unsafe { &*res_ring.header_ptr() };
    assert_eq!(res_header.crypto_mode, RING_CRYPTO_ENCRYPT);
    assert_eq!(res_header.crypto_cipher, RING_CIPHER_CHACHA20POLY1305);
    assert_ne!(
        req_key_id, res_header.encryption_key_id,
        "service request/reply rings must use distinct key domains"
    );
    assert!(
        LocalPubSub::open_existing_with_policy(&req_channel, false, chacha_policy).is_err(),
        "request ring must reject the reply policy"
    );
    assert!(
        LocalPubSub::open_existing_with_policy(&res_channel, false, sign_policy).is_err(),
        "reply ring must reject the request policy"
    );
    drop(req_ring);
    drop(res_ring);
    drop(session);
    remove_ring_storage(&req_channel);
    remove_ring_storage(&res_channel);
    clear_env();
}

#[test]
fn key_rotation_requires_recreating_ring_after_destroying_endpoints() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_env();
    let root = std::env::temp_dir().join(format!("qaxon_dds_key_rotation_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let key_path = root.join("shm.key");
    std::fs::write(&key_path, [0x11u8; 32]).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::env::set_var("QAXON_SHM_KEY_FILE", &key_path);
    let topic = format!("/qaxon_key_rotation_{}", std::process::id());
    let hash = partitioned_fxhash(&topic);
    let channel = format!("domain_0_topic_{hash}");
    let qos = QosProfile::default_sensor();
    let session = Session::new(706, 0);
    session
        .create_publisher(&topic, "std_msgs/msg/String", hash, &qos)
        .unwrap();
    let subscription = session
        .create_subscription(&topic, "std_msgs/msg/String", hash, &qos)
        .unwrap();
    let seq = session.publish(hash, b"before-rotation").unwrap();
    let mut out = vec![0u8; 64];
    let (size, actual, _) = session
        .receive_next(hash, subscription.initial_seq, &mut out)
        .unwrap();
    assert_eq!(actual, seq);
    assert_eq!(&out[..size], b"before-rotation");
    let policy = TopicCryptoPolicy::legacy();
    let old_ring = LocalPubSub::open_existing_with_policy(&channel, false, policy).unwrap();
    let old_key_id = unsafe { (*old_ring.header_ptr()).encryption_key_id };
    drop(old_ring);
    assert!(
        session.recreate_topic_ring_storage(&topic).is_err(),
        "active endpoints must block ring recreation"
    );
    session.destroy_subscription(hash).unwrap();
    session.destroy_publisher(hash).unwrap();
    session.recreate_topic_ring_storage(&topic).unwrap();
    std::fs::write(&key_path, [0x22u8; 32]).unwrap();
    session
        .create_publisher(&topic, "std_msgs/msg/String", hash, &qos)
        .unwrap();
    let subscription = session
        .create_subscription(&topic, "std_msgs/msg/String", hash, &qos)
        .unwrap();
    let seq = session.publish(hash, b"after-rotation").unwrap();
    let (size, actual, _) = session
        .receive_next(hash, subscription.initial_seq, &mut out)
        .unwrap();
    assert_eq!(actual, seq);
    assert_eq!(&out[..size], b"after-rotation");
    let new_ring = LocalPubSub::open_existing_with_policy(&channel, false, policy).unwrap();
    let new_key_id = unsafe { (*new_ring.header_ptr()).encryption_key_id };
    assert_ne!(
        old_key_id, new_key_id,
        "recreated ring must derive key material from the rotated key seed"
    );
    drop(new_ring);
    drop(session);
    remove_ring_storage(&channel);
    let _ = std::fs::remove_dir_all(&root);
    clear_env();
}

fn make_test_cert(cn: &str, ca: bool) -> (PKey<Private>, X509) {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
    let name = name.build();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&key).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    builder
        .set_not_before(&Asn1Time::from_unix(now - 86400).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::from_unix(now + 365 * 86400).unwrap())
        .unwrap();
    if ca {
        let bc = BasicConstraints::new().critical().ca().build().unwrap();
        builder.append_extension(bc).unwrap();
    }
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    (key, builder.build())
}

fn sign_smime_test(content: &[u8], cert: &X509, key: &PKey<Private>) -> Vec<u8> {
    let certs = Stack::new().unwrap();
    let flags = Pkcs7Flags::TEXT | Pkcs7Flags::DETACHED;
    let p7 = Pkcs7::sign(cert, key, &certs, content, flags).unwrap();
    p7.to_smime(content, flags).unwrap()
}

#[test]
fn signed_keystore_enforces_endpoint_and_per_sample_tags() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_env();
    let topic = format!("/qaxon_keystore_tagged_{}", std::process::id());
    let dds_topic = format!("rt{topic}");
    let root =
        std::env::temp_dir().join(format!("qaxon_dds_keystore_tagged_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("public")).unwrap();
    std::fs::create_dir_all(root.join("private")).unwrap();
    std::fs::create_dir_all(root.join("enclaves")).unwrap();
    let (ca_key, ca_cert) = make_test_cert("sros2CA", true);
    let ca_pem = ca_cert.to_pem().unwrap();
    std::fs::write(root.join("public/ca.cert.pem"), &ca_pem).unwrap();
    std::fs::write(root.join("public/identity_ca.cert.pem"), &ca_pem).unwrap();
    std::fs::write(root.join("public/permissions_ca.cert.pem"), &ca_pem).unwrap();
    std::fs::write(
        root.join("private/ca.key.pem"),
        ca_key.private_key_to_pem_pkcs8().unwrap(),
    )
    .unwrap();
    let governance = r#"<dds><domain_access_rules><domain_rule><domains><id>0</id></domains><allow_unauthenticated_participants>false</allow_unauthenticated_participants><enable_join_access_control>true</enable_join_access_control></domain_rule></domain_access_rules></dds>"#;
    std::fs::write(root.join("enclaves/governance.xml"), governance).unwrap();
    std::fs::write(
        root.join("enclaves/governance.p7s"),
        sign_smime_test(governance.as_bytes(), &ca_cert, &ca_key),
    )
    .unwrap();
    for enclave in ["talker", "listener"] {
        let dir = root.join("enclaves").join(enclave);
        std::fs::create_dir_all(&dir).unwrap();
        let (key, cert) = make_test_cert(&format!("/{enclave}"), false);
        std::fs::write(dir.join("cert.pem"), cert.to_pem().unwrap()).unwrap();
        std::fs::write(dir.join("key.pem"), key.private_key_to_pem_pkcs8().unwrap()).unwrap();
        let permissions = format!(
            r#"<dds><permissions><grant name="/{enclave}"><subject_name>CN=/{enclave}</subject_name><validity><not_before>2020-01-01T00:00:00</not_before><not_after>2099-01-01T00:00:00</not_after></validity><allow_rule><domains><id>0</id></domains><publish><topics><topic>{dds_topic}</topic></topics><data_tags><tag><name>zone</name><value>a*</value></tag></data_tags></publish><subscribe><topics><topic>{dds_topic}</topic></topics><data_tags><tag><name>zone</name><value>a*</value></tag></data_tags></subscribe></allow_rule><default>DENY</default></grant></permissions></dds>"#
        );
        std::fs::write(dir.join("permissions.xml"), &permissions).unwrap();
        std::fs::write(
            dir.join("permissions.p7s"),
            sign_smime_test(permissions.as_bytes(), &ca_cert, &ca_key),
        )
        .unwrap();
    }
    std::env::set_var("ROS_SECURITY_KEYSTORE", &root);
    std::env::set_var("QAXON_DDS_DATA_TAGS", "zone=alpha");
    let qos = QosProfile::default_sensor();
    let hash = partitioned_fxhash(&topic);
    let talker = Session::new(707, 0);
    talker.set_enclave_checked("/talker").unwrap();
    let listener = Session::new(708, 0);
    listener.set_enclave_checked("/listener").unwrap();
    talker
        .create_publisher(&topic, "std_msgs/msg/String", hash, &qos)
        .unwrap();
    let subscription = listener
        .create_subscription(&topic, "std_msgs/msg/String", hash, &qos)
        .unwrap();
    let extension_tag = vec![("class".to_string(), "sensor".to_string())];
    let seq = talker
        .publish_with_tags(hash, b"tagged-keystore", &extension_tag)
        .unwrap();
    let mut out = vec![0u8; 64];
    let (size, actual, _) = listener
        .receive_next_for_reader(
            hash,
            subscription.initial_seq,
            &mut out,
            subscription.reader_token,
        )
        .unwrap();
    assert_eq!(actual, seq);
    assert_eq!(&out[..size], b"tagged-keystore");
    // Same-name per-sample override is checked against the signed tag rule.
    let override_tag = vec![("zone".to_string(), "beta".to_string())];
    let error = talker
        .publish_with_tags(hash, b"denied", &override_tag)
        .unwrap_err();
    assert!(
        error.contains("per-sample DDS data tags"),
        "unexpected keystore tag error: {error}"
    );
    drop(listener);
    drop(talker);
    remove_ring_storage(&format!("domain_0_topic_{hash}"));
    let _ = std::fs::remove_dir_all(&root);
    clear_env();
}
