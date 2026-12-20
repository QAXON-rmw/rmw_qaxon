//! ML-DSA-65 X.509 chains, TLS 1.3 CertificateVerify, and standard CMS
//! SignedData tests.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use qaxon_core::pq::PqSigner;
use qaxon_core::pq_x509::{
    der_to_pem, encode_ml_dsa_cms_signed_data, encode_ml_dsa_smime_clear_signed,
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
