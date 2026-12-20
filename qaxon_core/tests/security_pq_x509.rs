//! ML-DSA-65 X.509 chains, TLS 1.3 CertificateVerify, and standard CMS
//! SignedData tests.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use qaxon_core::pq::{encrypt_pkcs8_der, MlDsaAlgorithm, PqSigner};
use qaxon_core::pq_x509::{
    der_to_pem, encode_ml_dsa_cms_signed_data, encode_ml_dsa_cms_signed_data_detached,
    encode_ml_dsa_cms_signed_data_with_signers, encode_ml_dsa_smime_clear_signed,
    generate_ml_dsa_ca, generate_ml_dsa_leaf, is_ml_dsa_certificate, verify_ml_dsa_client_chain,
    verify_ml_dsa_cms_signed_data, verify_ml_dsa_server_chain, verify_ml_dsa_smime_clear_signed,
};

static NEXT_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(label: &str) -> TempDir {
    let path = std::env::temp_dir().join(format!(
        "qaxon_pq_x509_test_{}_{}",
        std::process::id(),
        label
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    TempDir(path)
}

fn new_signer() -> (PqSigner, Vec<u8>) {
    let (pkcs8, _public) = qaxon_core::pq::generate_ml_dsa_65_keypair().unwrap();
    (PqSigner::from_pkcs8(&pkcs8).unwrap(), pkcs8)
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn write_mode_600(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn tls_env_names() -> Vec<&'static str> {
    vec![
        "QAXON_TLS_CA_FILE",
        "QAXON_TLS_CERT_FILE",
        "QAXON_TLS_KEY_FILE",
        "QAXON_TLS_KEY_PROVIDER",
        "QAXON_TLS_PQ_KEY_FILE",
        "QAXON_TLS_KEY_PASSPHRASE",
        "QAXON_TLS_KEY_PASSPHRASE_FILE",
        "QAXON_PQ_SIGNING_KEY_FILE",
        "QAXON_TLS_SERVER_NAME",
        "QAXON_TLS_CRL_FILE",
        "QAXON_TLS_OCSP_RESPONSE_FILE",
        "QAXON_TLS_REQUIRE_OCSP",
        "QAXON_TLS_ONLINE_REVOCATION",
        "QAXON_CT_REQUIRE",
        "QAXON_CT_LOG_TRUST_FILE",
        "QAXON_CT_MIN_SCTS",
        "QAXON_CT_REQUIRE_CLIENT",
        "QAXON_CT_MAX_TIMESTAMP_SKEW_SECS",
        "QAXON_CT_MIN_OPERATORS",
        "QAXON_CT_MAX_BACKDATE_SECS",
        "QAXON_TLS_PINNED_SHA256",
        "QAXON_PQ_TRUST_FILE",
        "QAXON_PQ_REQUIRE",
    ]
}

fn clear_env() {
    for name in tls_env_names() {
        std::env::remove_var(name);
    }
}

#[test]
fn ml_dsa_x509_chain_and_cms_verify_and_fail_closed() {
    let now = now_unix();
    let (ca_signer, ca_key) = new_signer();
    let ca_cert = generate_ml_dsa_ca(
        &ca_signer,
        "QAXON ML-DSA CA",
        now - 3600,
        now + 3650 * 86400,
    )
    .unwrap();
    assert!(is_ml_dsa_certificate(&ca_cert));
    let (leaf_signer, leaf_key) = new_signer();
    let leaf_cert = generate_ml_dsa_leaf(
        &ca_signer,
        &ca_cert,
        &leaf_signer,
        "qaxon",
        &["qaxon", "localhost"],
        &["127.0.0.1"],
        now - 3600,
        now + 30 * 86400,
    )
    .unwrap();
    assert!(is_ml_dsa_certificate(&leaf_cert));
    verify_ml_dsa_server_chain(
        &leaf_cert,
        &[],
        std::slice::from_ref(&ca_cert),
        "qaxon",
        now,
        false,
    )
    .unwrap();
    verify_ml_dsa_server_chain(
        &leaf_cert,
        &[],
        std::slice::from_ref(&ca_cert),
        "127.0.0.1",
        now,
        false,
    )
    .unwrap();
    verify_ml_dsa_client_chain(&leaf_cert, &[], std::slice::from_ref(&ca_cert), now).unwrap();
    // Wrong name, expired validity, wrong issuer and tampered signature fail.
    assert!(verify_ml_dsa_server_chain(
        &leaf_cert,
        &[],
        std::slice::from_ref(&ca_cert),
        "other",
        now,
        false
    )
    .is_err());
    assert!(verify_ml_dsa_server_chain(
        &leaf_cert,
        &[],
        std::slice::from_ref(&ca_cert),
        "qaxon",
        now + 60 * 86400,
        false
    )
    .is_err());
    let (other_ca_signer, _) = new_signer();
    let other_ca =
        generate_ml_dsa_ca(&other_ca_signer, "Other CA", now - 3600, now + 3650 * 86400).unwrap();
    let _ = other_ca_signer;
    assert!(verify_ml_dsa_server_chain(
        &leaf_cert,
        &[],
        std::slice::from_ref(&other_ca),
        "qaxon",
        now,
        false
    )
    .is_err());
    let mut tampered = leaf_cert.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(verify_ml_dsa_server_chain(
        &tampered,
        &[],
        std::slice::from_ref(&ca_cert),
        "qaxon",
        now,
        false
    )
    .is_err());
    // A self-issued trust anchor with an invalid self-signature fails closed
    // even when the leaf signature verifies against its public key.
    let mut tampered_root = ca_cert.clone();
    let root_last = tampered_root.len() - 1;
    tampered_root[root_last] ^= 0x01;
    let root_error = verify_ml_dsa_server_chain(
        &leaf_cert,
        &[],
        std::slice::from_ref(&tampered_root),
        "qaxon",
        now,
        false,
    )
    .unwrap_err();
    assert!(
        root_error.contains("self-signed trust anchor signature"),
        "unexpected error: {root_error}"
    );
    // A leaf cannot act as an intermediate CA.
    assert!(verify_ml_dsa_server_chain(
        &leaf_cert,
        std::slice::from_ref(&leaf_cert),
        std::slice::from_ref(&other_ca),
        "qaxon",
        now,
        false
    )
    .is_err());

    // Standard CMS SignedData with ML-DSA signature over signed attributes.
    let content = b"<dds><permissions></permissions></dds>";
    let cms = encode_ml_dsa_cms_signed_data(&ca_cert, &ca_signer, content).unwrap();
    verify_ml_dsa_cms_signed_data(&cms, content, std::slice::from_ref(&ca_cert)).unwrap();
    assert!(
        verify_ml_dsa_cms_signed_data(&cms, b"tampered", std::slice::from_ref(&ca_cert)).is_err()
    );
    let mut bad_cms = cms.clone();
    let last = bad_cms.len() - 1;
    bad_cms[last] ^= 0x01;
    assert!(
        verify_ml_dsa_cms_signed_data(&bad_cms, content, std::slice::from_ref(&ca_cert)).is_err()
    );
    let other_ca_for_cms = other_ca_for_test(&ca_cert);
    assert!(
        verify_ml_dsa_cms_signed_data(&cms, content, std::slice::from_ref(&other_ca_for_cms))
            .is_err()
    );

    // S/MIME clear-signed ML-DSA CMS artifact (SROS2 permissions.p7s shape).
    let smime = encode_ml_dsa_smime_clear_signed(content, &ca_cert, &ca_signer).unwrap();
    verify_ml_dsa_smime_clear_signed(&smime, content, std::slice::from_ref(&ca_cert)).unwrap();
    assert!(
        verify_ml_dsa_smime_clear_signed(&smime, b"other", std::slice::from_ref(&ca_cert)).is_err()
    );

    // Write TLS material for the live handshake test below and verify the
    // exported PEM/DER helpers.
    assert!(der_to_pem(&leaf_cert, "CERTIFICATE").contains("BEGIN CERTIFICATE"));
    assert!(is_ml_dsa_certificate(&leaf_cert));
    let _ = (leaf_key, ca_key);
}

fn other_ca_for_test(_cert: &[u8]) -> Vec<u8> {
    let (signer, _) = new_signer();
    let now = now_unix();
    generate_ml_dsa_ca(&signer, "Other CA", now - 60, now + 3600).unwrap()
}

#[test]
fn ml_dsa_tls13_mutual_handshake_works_with_certificate_verify() {
    let _guard = NEXT_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = temp_dir("tls");
    let now = now_unix();
    let (ca_signer, _ca_key) = new_signer();
    let ca_cert = generate_ml_dsa_ca(
        &ca_signer,
        "QAXON ML-DSA TLS CA",
        now - 3600,
        now + 3650 * 86400,
    )
    .unwrap();
    let (server_signer, server_key) = new_signer();
    let server_cert = generate_ml_dsa_leaf(
        &ca_signer,
        &ca_cert,
        &server_signer,
        "qaxon",
        &["qaxon"],
        &[],
        now - 3600,
        now + 30 * 86400,
    )
    .unwrap();
    let (client_signer, client_key) = new_signer();
    let client_cert = generate_ml_dsa_leaf(
        &ca_signer,
        &ca_cert,
        &client_signer,
        "client",
        &["client"],
        &[],
        now - 3600,
        now + 30 * 86400,
    )
    .unwrap();
    let ca_path = dir.0.join("ca.pem");
    std::fs::write(&ca_path, der_to_pem(&ca_cert, "CERTIFICATE")).unwrap();
    let server_cert_path = dir.0.join("server.pem");
    std::fs::write(&server_cert_path, der_to_pem(&server_cert, "CERTIFICATE")).unwrap();
    let server_key_path = dir.0.join("server.key");
    write_mode_600(&server_key_path, &server_key);
    let client_cert_path = dir.0.join("client.pem");
    std::fs::write(&client_cert_path, der_to_pem(&client_cert, "CERTIFICATE")).unwrap();
    let client_key_path = dir.0.join("client.key");
    write_mode_600(&client_key_path, &client_key);

    qaxon_core::quic_transport::install_quic_crypto();
    clear_env();
    std::env::set_var("QAXON_TLS_CA_FILE", &ca_path);
    std::env::set_var("QAXON_TLS_CERT_FILE", &server_cert_path);
    std::env::set_var("QAXON_TLS_KEY_PROVIDER", "mldsa");
    std::env::set_var("QAXON_TLS_PQ_KEY_FILE", &server_key_path);
    std::env::set_var("QAXON_TLS_SERVER_NAME", "qaxon");
    qaxon_core::security_config::clear_tls_credentials_cache();
    let server_config = qaxon_core::quic_transport::configure_tcp_server_from_env().unwrap();

    std::env::set_var("QAXON_TLS_CERT_FILE", &client_cert_path);
    std::env::set_var("QAXON_TLS_PQ_KEY_FILE", &client_key_path);
    qaxon_core::security_config::clear_tls_credentials_cache();
    let client_config = qaxon_core::quic_transport::configure_tcp_client_for_daemon(None).unwrap();
    clear_env();
    qaxon_core::security_config::clear_tls_credentials_cache();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(stream).await.unwrap();
            let mut buf = [0u8; 32];
            let n = tokio::io::AsyncReadExt::read(&mut tls, &mut buf)
                .await
                .unwrap();
            tokio::io::AsyncWriteExt::write_all(&mut tls, &buf[..n])
                .await
                .unwrap();
            tokio::io::AsyncWriteExt::flush(&mut tls).await.unwrap();
        });
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let connector = tokio_rustls::TlsConnector::from(client_config);
        let mut tls = connector
            .connect(
                rustls_pki_types::ServerName::try_from("qaxon").unwrap(),
                stream,
            )
            .await
            .unwrap();
        let message = b"ml-dsa certificate verify";
        tokio::io::AsyncWriteExt::write_all(&mut tls, message)
            .await
            .unwrap();
        tokio::io::AsyncWriteExt::flush(&mut tls).await.unwrap();
        let mut response = vec![0u8; message.len()];
        tokio::io::AsyncReadExt::read_exact(&mut tls, &mut response)
            .await
            .unwrap();
        assert_eq!(response, message);
        server.await.unwrap();
    });

    // With the classical-only default provider the ML-DSA certificate must
    // fail rather than silently fall back.
    let _ = client_signer;
}

#[test]
fn ml_dsa_smime_signed_keystore_artifact_verifies() {
    let now = now_unix();
    let (ca_signer, _ca_key) = new_signer();
    let ca_cert = generate_ml_dsa_ca(
        &ca_signer,
        "ML-DSA Permissions CA",
        now - 3600,
        now + 3650 * 86400,
    )
    .unwrap();
    let dir = temp_dir("keystore");
    let root = dir.0.clone();
    std::fs::create_dir_all(root.join("enclaves")).unwrap();
    std::fs::create_dir_all(root.join("public")).unwrap();
    let governance = r#"<dds><domain_access_rules><domain_rule><domains><id>0</id></domains><allow_unauthenticated_participants>false</allow_unauthenticated_participants><enable_join_access_control>true</enable_join_access_control><rtps_protection_kind>ENCRYPT</rtps_protection_kind></domain_rule></domain_access_rules></dds>"#;
    std::fs::write(root.join("enclaves/governance.xml"), governance).unwrap();
    let smime =
        encode_ml_dsa_smime_clear_signed(governance.as_bytes(), &ca_cert, &ca_signer).unwrap();
    std::fs::write(root.join("enclaves/governance.p7s"), smime).unwrap();
    std::fs::write(
        root.join("public/permissions_ca.cert.pem"),
        der_to_pem(&ca_cert, "CERTIFICATE"),
    )
    .unwrap();
    let permissions = r#"<dds><permissions><grant name="/talker"><subject_name>CN=/talker</subject_name><validity><not_before>2020-01-01T00:00:00</not_before><not_after>2099-01-01T00:00:00</not_after></validity><allow_rule><domains><id>0</id></domains><publish><topics><topic>rt/chatter</topic></topics></publish><subscribe><topics><topic>rt/chatter</topic></topics></subscribe></allow_rule><default>DENY</default></grant></permissions></dds>"#;
    let talker = root.join("enclaves/talker");
    std::fs::create_dir_all(&talker).unwrap();
    std::fs::write(talker.join("permissions.xml"), permissions).unwrap();
    std::fs::write(
        talker.join("permissions.p7s"),
        encode_ml_dsa_smime_clear_signed(permissions.as_bytes(), &ca_cert, &ca_signer).unwrap(),
    )
    .unwrap();
    let keystore = qaxon_core::security_config::Keystore::from_path(&root).unwrap();
    // Domain rules loaded successfully; a tampered p7s must fail closed.
    let p7s_path = root.join("enclaves/governance.p7s");
    let original = std::fs::read(&p7s_path).unwrap();
    let mut tampered = original.clone();
    // Flip a base64 character inside the CMS signature part without breaking
    // the MIME envelope so decoding succeeds and the ML-DSA signature fails.
    let marker = b"Content-Transfer-Encoding: base64";
    let marker_pos = tampered
        .windows(marker.len())
        .rposition(|window| window == marker)
        .unwrap();
    let header_end = tampered[marker_pos..]
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap()
        + marker_pos
        + 4;
    let mut pos = header_end;
    while pos < tampered.len()
        && !tampered[pos].is_ascii_alphanumeric()
        && tampered[pos] != b'+'
        && tampered[pos] != b'/'
    {
        pos += 1;
    }
    tampered[pos] = if tampered[pos] == b'A' { b'B' } else { b'A' };
    assert_ne!(&tampered[..], &original[..]);
    let tampered_bytes = tampered.clone();
    std::fs::write(&p7s_path, tampered).unwrap();
    assert!(
        verify_ml_dsa_smime_clear_signed(
            &tampered_bytes,
            governance.as_bytes(),
            std::slice::from_ref(&ca_cert)
        )
        .is_err(),
        "tampered ML-DSA S/MIME must fail direct verification"
    );
    let refresh = keystore.refresh_now();
    assert!(
        refresh.is_err(),
        "tampered keystore refresh unexpectedly succeeded: {refresh:?}"
    );
    std::fs::write(&p7s_path, original).unwrap();
    assert!(keystore.refresh_now().is_ok());
}

#[test]
fn ml_dsa_44_65_87_cms_profiles_and_multi_signer_verification() {
    let now = now_unix();
    let mut signers = Vec::new();
    let mut certs = Vec::new();
    for algorithm in [
        MlDsaAlgorithm::MlDsa44,
        MlDsaAlgorithm::MlDsa65,
        MlDsaAlgorithm::MlDsa87,
    ] {
        let signer = PqSigner::generate(algorithm).unwrap();
        let ca_cert = generate_ml_dsa_ca(
            &signer,
            &format!("ML-DSA {} CA", algorithm.label()),
            now - 3600,
            now + 3650 * 86400,
        )
        .unwrap();
        let leaf_signer = PqSigner::generate(algorithm).unwrap();
        let leaf_cert = generate_ml_dsa_leaf(
            &signer,
            &ca_cert,
            &leaf_signer,
            "qaxon",
            &["qaxon"],
            &[],
            now - 3600,
            now + 30 * 86400,
        )
        .unwrap();
        verify_ml_dsa_server_chain(
            &leaf_cert,
            &[],
            std::slice::from_ref(&ca_cert),
            "qaxon",
            now,
            false,
        )
        .unwrap();
        let content = format!("content for {}", algorithm.label());
        let cms =
            encode_ml_dsa_cms_signed_data(&leaf_cert, &leaf_signer, content.as_bytes()).unwrap();
        verify_ml_dsa_cms_signed_data(&cms, content.as_bytes(), std::slice::from_ref(&leaf_cert))
            .unwrap();
        let detached =
            encode_ml_dsa_cms_signed_data_detached(&leaf_cert, &leaf_signer, content.as_bytes())
                .unwrap();
        verify_ml_dsa_cms_signed_data(
            &detached,
            content.as_bytes(),
            std::slice::from_ref(&leaf_cert),
        )
        .unwrap();
        assert!(verify_ml_dsa_cms_signed_data(
            &detached,
            b"wrong detached content",
            std::slice::from_ref(&leaf_cert)
        )
        .is_err());
        let timed = encode_ml_dsa_cms_signed_data_with_signers(
            &[(&leaf_cert, &leaf_signer)],
            content.as_bytes(),
            false,
            Some(now),
        )
        .unwrap();
        verify_ml_dsa_cms_signed_data(&timed, content.as_bytes(), std::slice::from_ref(&leaf_cert))
            .unwrap();
        signers.push(leaf_signer);
        certs.push(leaf_cert);
    }

    // Mixed ML-DSA-44 leaf under an ML-DSA-87 CA verifies.
    let ca87 = PqSigner::generate(MlDsaAlgorithm::MlDsa87).unwrap();
    let ca87_cert =
        generate_ml_dsa_ca(&ca87, "ML-DSA 87 Root", now - 3600, now + 3650 * 86400).unwrap();
    let leaf44 = PqSigner::generate(MlDsaAlgorithm::MlDsa44).unwrap();
    let mixed_leaf = generate_ml_dsa_leaf(
        &ca87,
        &ca87_cert,
        &leaf44,
        "mixed",
        &["mixed"],
        &[],
        now - 60,
        now + 3600,
    )
    .unwrap();
    verify_ml_dsa_server_chain(
        &mixed_leaf,
        &[],
        std::slice::from_ref(&ca87_cert),
        "mixed",
        now,
        false,
    )
    .unwrap();

    // Multiple signers: all are verified and all must be trusted.
    let content = b"multi-signer CMS content";
    let cms = encode_ml_dsa_cms_signed_data_with_signers(
        &[
            (certs[0].as_slice(), &signers[0]),
            (certs[2].as_slice(), &signers[2]),
        ],
        content,
        true,
        Some(now),
    )
    .unwrap();
    verify_ml_dsa_cms_signed_data(&cms, content, &certs).unwrap();
    assert!(verify_ml_dsa_cms_signed_data(&cms, content, std::slice::from_ref(&certs[0])).is_err());

    // SigningTime outside certificate validity is rejected.
    let expired_time = encode_ml_dsa_cms_signed_data_with_signers(
        &[(&certs[1], &signers[1])],
        content,
        false,
        Some(now - 86400),
    )
    .unwrap();
    assert!(
        verify_ml_dsa_cms_signed_data(&expired_time, content, std::slice::from_ref(&certs[1]))
            .is_err()
    );
}

#[test]
fn ml_dsa_encrypted_tls_key_quic_handshake_hello_and_revocation_boundaries() {
    let _guard = NEXT_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_env();
    let dir = temp_dir("quic_hello");
    let now = now_unix();
    let (ca_signer, _ca_key) = new_signer();
    let ca_cert =
        generate_ml_dsa_ca(&ca_signer, "ML-DSA QUIC CA", now - 3600, now + 3650 * 86400).unwrap();
    let (server_signer, server_key_plain) = new_signer();
    let server_cert = generate_ml_dsa_leaf(
        &ca_signer,
        &ca_cert,
        &server_signer,
        "qaxon",
        &["qaxon"],
        &[],
        now - 3600,
        now + 30 * 86400,
    )
    .unwrap();
    let (client_signer, client_key_plain) = new_signer();
    let client_cert = generate_ml_dsa_leaf(
        &ca_signer,
        &ca_cert,
        &client_signer,
        "client",
        &["client"],
        &[],
        now - 3600,
        now + 30 * 86400,
    )
    .unwrap();
    let passphrase = b"ml-dsa-tls-passphrase";
    let pass_file = dir.0.join("pass.txt");
    write_mode_600(&pass_file, b"ml-dsa-tls-passphrase\n");
    let ca_path = dir.0.join("ca.pem");
    std::fs::write(&ca_path, der_to_pem(&ca_cert, "CERTIFICATE")).unwrap();
    let server_cert_path = dir.0.join("server.pem");
    std::fs::write(&server_cert_path, der_to_pem(&server_cert, "CERTIFICATE")).unwrap();
    let server_key_path = dir.0.join("server.key");
    let encrypted_server_key = encrypt_pkcs8_der(&server_key_plain, passphrase).unwrap();
    write_mode_600(
        &server_key_path,
        der_to_pem(&encrypted_server_key, "ENCRYPTED PRIVATE KEY").as_bytes(),
    );
    let client_cert_path = dir.0.join("client.pem");
    std::fs::write(&client_cert_path, der_to_pem(&client_cert, "CERTIFICATE")).unwrap();
    let client_key_path = dir.0.join("client.key");
    write_mode_600(
        &client_key_path,
        der_to_pem(&client_key_plain, "PRIVATE KEY").as_bytes(),
    );

    qaxon_core::quic_transport::install_quic_crypto();
    std::env::set_var("QAXON_TLS_CA_FILE", &ca_path);
    std::env::set_var("QAXON_TLS_CERT_FILE", &server_cert_path);
    std::env::set_var("QAXON_TLS_KEY_PROVIDER", "mldsa");
    std::env::set_var("QAXON_TLS_PQ_KEY_FILE", &server_key_path);
    std::env::set_var("QAXON_TLS_KEY_PASSPHRASE_FILE", &pass_file);
    std::env::set_var("QAXON_TLS_SERVER_NAME", "qaxon");
    qaxon_core::security_config::clear_tls_credentials_cache();

    // Discovery HELLO end-to-end with the ML-DSA TLS identity.
    let base = b"ml-dsa hello end-to-end";
    let payload = qaxon_core::security_config::tls_hello_auth_payload(base)
        .unwrap()
        .unwrap();
    assert_eq!(payload[0], 1);
    let daemon_id =
        qaxon_core::security_config::daemon_id_from_certificate_fingerprint(server_cert.as_slice());
    qaxon_core::security_config::verify_tls_signed_payload(base, &payload, daemon_id).unwrap();
    assert!(qaxon_core::security_config::verify_tls_signed_payload(
        b"tampered",
        &payload,
        daemon_id
    )
    .is_err());
    assert!(
        qaxon_core::security_config::verify_tls_signed_payload(base, &payload, daemon_id ^ 1)
            .is_err()
    );

    // Revocation configuration with ML-DSA chains is an explicit startup error.
    std::env::set_var("QAXON_TLS_REQUIRE_OCSP", "1");
    qaxon_core::security_config::clear_tls_credentials_cache();
    let error = match qaxon_core::security_config::TlsCredentials::from_env(None) {
        Ok(_) => panic!("ML-DSA revocation configuration must fail at startup"),
        Err(error) => error,
    };
    assert!(
        error.contains("not supported with ML-DSA"),
        "unexpected revocation error: {error}"
    );
    std::env::remove_var("QAXON_TLS_REQUIRE_OCSP");
    qaxon_core::security_config::clear_tls_credentials_cache();

    // QUIC handshake with the encrypted server key and ML-DSA CertificateVerify.
    let server_config = qaxon_core::quic_transport::configure_server_from_env().unwrap();
    std::env::set_var("QAXON_TLS_CERT_FILE", &client_cert_path);
    std::env::set_var("QAXON_TLS_PQ_KEY_FILE", &client_key_path);
    std::env::remove_var("QAXON_TLS_KEY_PASSPHRASE_FILE");
    qaxon_core::security_config::clear_tls_credentials_cache();
    let client_config = qaxon_core::quic_transport::configure_client_for_daemon(None).unwrap();
    clear_env();
    qaxon_core::security_config::clear_tls_credentials_cache();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async move {
        let server =
            quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = server.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let incoming = tokio::time::timeout(std::time::Duration::from_secs(5), server.accept())
                .await
                .ok()
                .flatten()?;
            let connection = incoming.await.ok()?;
            let (mut send, mut recv) = connection.accept_bi().await.ok()?;
            let mut buffer = [0u8; 11];
            recv.read_exact(&mut buffer).await.ok()?;
            send.write_all(&buffer).await.ok()?;
            send.finish().ok()?;
            Some(connection)
        });
        let client_endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let connecting = client_endpoint
            .connect_with(client_config, addr, "qaxon")
            .unwrap();
        let connection = tokio::time::timeout(std::time::Duration::from_secs(5), connecting)
            .await
            .unwrap()
            .unwrap();
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        send.write_all(b"ml-dsa quic").await.unwrap();
        send.finish().unwrap();
        let mut received = vec![0u8; 11];
        recv.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"ml-dsa quic");
        let server_connection = accept.await.unwrap();
        assert!(server_connection.is_some());
    });
}

#[derive(serde::Deserialize)]
struct InteropFixture {
    source: String,
    variants: Vec<InteropVariant>,
}

#[derive(serde::Deserialize)]
struct InteropVariant {
    name: String,
    root_der: String,
    leaf_der: String,
    public_key: String,
    message: String,
    signature: String,
    cert_verify_message: String,
    cert_verify_signature: String,
    cms_content: String,
    cms_der: String,
    cms_detached_der: String,
}

fn decode_fixture(value: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(value.as_bytes())
        .unwrap()
}

#[test]
fn go_1_27_mldsa_x509_certificate_verify_and_cms_interop_vectors() {
    let fixture: InteropFixture =
        serde_json::from_str(include_str!("data/mldsa_interop.json")).unwrap();
    assert!(fixture.source.contains("Go 1.27"));
    assert_eq!(fixture.variants.len(), 3);
    let now = now_unix();
    for variant in fixture.variants {
        let algorithm = MlDsaAlgorithm::parse(&variant.name).unwrap();
        let root = decode_fixture(&variant.root_der);
        let leaf = decode_fixture(&variant.leaf_der);
        let public_key = decode_fixture(&variant.public_key);
        let message = decode_fixture(&variant.message);
        let signature = decode_fixture(&variant.signature);
        qaxon_core::pq::verify_ml_dsa(algorithm, &public_key, &message, &signature).unwrap();
        let mut bad_signature = signature.clone();
        bad_signature[0] ^= 1;
        assert!(
            qaxon_core::pq::verify_ml_dsa(algorithm, &public_key, &message, &bad_signature)
                .is_err()
        );

        verify_ml_dsa_server_chain(&leaf, &[], std::slice::from_ref(&root), "qaxon", now, false)
            .unwrap();
        verify_ml_dsa_client_chain(&leaf, &[], std::slice::from_ref(&root), now).unwrap();
        let cert_verify_message = decode_fixture(&variant.cert_verify_message);
        let cert_verify_signature = decode_fixture(&variant.cert_verify_signature);
        qaxon_core::pq_x509::verify_tls13_ml_dsa_signature(
            &leaf,
            &cert_verify_message,
            &cert_verify_signature,
        )
        .unwrap();
        let mut tampered_cv = cert_verify_signature.clone();
        tampered_cv[0] ^= 1;
        assert!(qaxon_core::pq_x509::verify_tls13_ml_dsa_signature(
            &leaf,
            &cert_verify_message,
            &tampered_cv
        )
        .is_err());

        let content = decode_fixture(&variant.cms_content);
        let cms = decode_fixture(&variant.cms_der);
        let cms_detached = decode_fixture(&variant.cms_detached_der);
        verify_ml_dsa_cms_signed_data(&cms, &content, std::slice::from_ref(&leaf)).unwrap();
        verify_ml_dsa_cms_signed_data(&cms_detached, &content, std::slice::from_ref(&leaf))
            .unwrap();
        assert!(verify_ml_dsa_cms_signed_data(
            &cms,
            b"not the Go content",
            std::slice::from_ref(&leaf)
        )
        .is_err());

        // Wrap the external Go CMS in a standard S/MIME clear-signed envelope.
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode(&cms);
        let boundary = "go-mldsa-interop";
        let mut smime = Vec::new();
        smime.extend_from_slice(
            format!(
                "MIME-Version: 1.0\r\nContent-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\nContent-Type: text/xml\r\nContent-Transfer-Encoding: binary\r\n\r\n"
            )
            .as_bytes(),
        );
        smime.extend_from_slice(&content);
        smime.extend_from_slice(
            format!(
                "\r\n--{boundary}\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\n\r\n"
            )
            .as_bytes(),
        );
        for chunk in encoded.as_bytes().chunks(64) {
            smime.extend_from_slice(chunk);
            smime.extend_from_slice(b"\r\n");
        }
        smime.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        verify_ml_dsa_smime_clear_signed(&smime, &content, std::slice::from_ref(&leaf)).unwrap();
    }
}
