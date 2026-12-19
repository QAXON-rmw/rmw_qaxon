//! Mutual-TLS and pinned-identity handshake tests.
//!
//! The test mutates process-wide `QAXON_TLS_*` variables while building each
//! rustls/quinn configuration; all scenarios run sequentially in one test.

use std::path::{Path, PathBuf};

use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use openssl::x509::{X509Builder, X509NameBuilder, X509};
use qaxon_core::broker::link::{BrokerConfig, HostLinkManager};
use qaxon_core::security_config::{
    daemon_id_from_certificate_fingerprint, sha256_fingerprint, TlsCredentials,
};
use qaxon_core::security_mode::{QuicCipher, SecurityMode};
use rustls_pki_types::ServerName;
use std::net::UdpSocket;
use std::sync::Arc;
use tokio::io::AsyncReadExt;

static NEXT_SERIAL: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(label: &str) -> TempDir {
    let path =
        std::env::temp_dir().join(format!("qaxon_tls_test_{}_{}", std::process::id(), label));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    TempDir(path)
}

fn new_key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

fn make_ca(cn: &str) -> (PKey<Private>, X509) {
    let key = new_key();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
    let name = name.build();
    let serial = BigNum::from_u32(NEXT_SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
        .unwrap()
        .to_asn1_integer()
        .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&Asn1Time::from_unix(now - 86400).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::from_unix(now + 3650 * 86400).unwrap())
        .unwrap();
    let bc = BasicConstraints::new().critical().ca().build().unwrap();
    builder.append_extension(bc).unwrap();
    let ku = KeyUsage::new()
        .critical()
        .key_cert_sign()
        .crl_sign()
        .build()
        .unwrap();
    builder.append_extension(ku).unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    (key, builder.build())
}

fn make_leaf(
    ca_key: &PKey<Private>,
    ca_cert: &X509,
    cn: &str,
    san: &str,
    not_before_days: i64,
    not_after_days: i64,
) -> (PKey<Private>, X509) {
    let key = new_key();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
    let name = name.build();
    let serial = BigNum::from_u32(NEXT_SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
        .unwrap()
        .to_asn1_integer()
        .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(ca_cert.subject_name()).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&Asn1Time::from_unix(now + not_before_days * 86400).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::from_unix(now + not_after_days * 86400).unwrap())
        .unwrap();
    let bc = BasicConstraints::new().build().unwrap();
    builder.append_extension(bc).unwrap();
    let ku = KeyUsage::new()
        .critical()
        .digital_signature()
        .build()
        .unwrap();
    builder.append_extension(ku).unwrap();
    let eku = ExtendedKeyUsage::new()
        .server_auth()
        .client_auth()
        .build()
        .unwrap();
    builder.append_extension(eku).unwrap();
    let san_ext = SubjectAlternativeName::new()
        .dns(san)
        .build(&builder.x509v3_context(Some(ca_cert), None))
        .unwrap();
    builder.append_extension(san_ext).unwrap();
    builder.sign(ca_key, MessageDigest::sha256()).unwrap();
    (key, builder.build())
}

struct CertFiles {
    cert: PathBuf,
    key: PathBuf,
}

fn write_cert_pair(dir: &Path, label: &str, key: &PKey<Private>, cert: &X509) -> CertFiles {
    let cert_path = dir.join(format!("{label}.cert.pem"));
    let key_path = dir.join(format!("{label}.key.pem"));
    std::fs::write(&cert_path, cert.to_pem().unwrap()).unwrap();
    std::fs::write(&key_path, key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    CertFiles {
        cert: cert_path,
        key: key_path,
    }
}

const TLS_ENV: &[&str] = &[
    "QAXON_TLS_CA_FILE",
    "QAXON_TLS_CERT_FILE",
    "QAXON_TLS_KEY_FILE",
    "QAXON_TLS_PINNED_SHA256",
    "QAXON_TLS_SERVER_NAME",
    "ROS_SECURITY_KEYSTORE",
    "QAXON_TLS_ENCLAVE",
];

fn clear_tls_env() {
    for name in TLS_ENV {
        std::env::remove_var(name);
    }
}

struct Side<'a> {
    ca: Option<&'a Path>,
    files: &'a CertFiles,
    pin: Option<String>,
    server_name: Option<&'a str>,
}

fn apply_env(side: &Side<'_>) {
    clear_tls_env();
    if let Some(ca) = side.ca {
        std::env::set_var("QAXON_TLS_CA_FILE", ca);
    }
    std::env::set_var("QAXON_TLS_CERT_FILE", &side.files.cert);
    std::env::set_var("QAXON_TLS_KEY_FILE", &side.files.key);
    if let Some(pin) = side.pin.as_ref() {
        std::env::set_var("QAXON_TLS_PINNED_SHA256", pin);
    }
    if let Some(name) = side.server_name {
        std::env::set_var("QAXON_TLS_SERVER_NAME", name);
    }
}

fn pin_of(der: &[u8]) -> String {
    let fp = sha256_fingerprint(der);
    let mut hex = String::from("sha256:");
    for byte in fp {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

fn build_quic_server(side: &Side<'_>) -> quinn::ServerConfig {
    apply_env(side);
    let (cert, key) = qaxon_core::quic_transport::generate_self_signed_certs();
    let config = qaxon_core::quic_transport::configure_server(cert, key).unwrap();
    clear_tls_env();
    config
}

fn build_quic_client(side: &Side<'_>) -> quinn::ClientConfig {
    apply_env(side);
    let config = qaxon_core::quic_transport::configure_client_for_daemon(None).unwrap();
    clear_tls_env();
    config
}

fn build_tcp_server(side: &Side<'_>) -> std::sync::Arc<rustls::ServerConfig> {
    apply_env(side);
    let (cert, key) = qaxon_core::quic_transport::generate_self_signed_certs();
    let config = qaxon_core::quic_transport::configure_tcp_server(cert, key).unwrap();
    clear_tls_env();
    config
}

fn build_tcp_client(side: &Side<'_>) -> std::sync::Arc<rustls::ClientConfig> {
    apply_env(side);
    let config = qaxon_core::quic_transport::configure_tcp_client_for_daemon(None).unwrap();
    clear_tls_env();
    config
}

async fn quic_accepts(
    server: quinn::ServerConfig,
    client: quinn::ClientConfig,
    name: &str,
) -> bool {
    let server = quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = server.local_addr().unwrap();
    let accept = tokio::spawn(async move {
        let Some(incoming) = server.accept().await else {
            return false;
        };
        incoming.await.is_ok()
    });
    let client_endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let ok = match client_endpoint.connect_with(client, addr, name) {
        Ok(connecting) => matches!(
            tokio::time::timeout(std::time::Duration::from_secs(3), connecting).await,
            Ok(Ok(_))
        ),
        Err(_) => false,
    };
    let server_ok = if ok {
        matches!(accept.await, Ok(true))
    } else {
        accept.abort();
        false
    };
    ok && server_ok
}

async fn tcp_accepts(
    server: std::sync::Arc<rustls::ServerConfig>,
    client: std::sync::Arc<rustls::ClientConfig>,
    name: &str,
) -> bool {
    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    let acceptor = tokio_rustls::TlsAcceptor::from(server);
    let server_task = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        match acceptor.accept(server_io).await {
            Ok(mut stream) => {
                let mut byte = [0u8; 1];
                match stream.read_exact(&mut byte).await {
                    Ok(_) => stream.write_all(b"y").await.is_ok(),
                    Err(error) => {
                        eprintln!("tcp server read error: {error}");
                        false
                    }
                }
            }
            Err(error) => {
                eprintln!("tcp server accept error: {error}");
                false
            }
        }
    });
    let connector = tokio_rustls::TlsConnector::from(client);
    let server_name = ServerName::try_from(name.to_string()).unwrap();
    let client_ok = match connector.connect(server_name, client_io).await {
        Ok(mut stream) => {
            use tokio::io::AsyncWriteExt;
            let mut response = [0u8; 1];
            match stream.write_all(b"x").await {
                Ok(()) => stream.read_exact(&mut response).await.is_ok() && response == [b'y'],
                Err(error) => {
                    eprintln!("tcp client write error: {error}");
                    false
                }
            }
        }
        Err(error) => {
            eprintln!("tcp client connect error: {error}");
            false
        }
    };
    let server_ok = matches!(server_task.await, Ok(true));
    client_ok && server_ok
}

#[test]
fn mtls_quic_and_tcp_positive_and_negative_cases() {
    qaxon_core::quic_transport::install_quic_crypto();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let dir = temp_dir("all");
    let root = dir.0.as_path();

    let (ca1_key, ca1_cert) = make_ca("CA1");
    let (ca2_key, ca2_cert) = make_ca("CA2");
    let ca1_path = root.join("ca1.pem");
    let ca2_path = root.join("ca2.pem");
    std::fs::write(&ca1_path, ca1_cert.to_pem().unwrap()).unwrap();
    std::fs::write(&ca2_path, ca2_cert.to_pem().unwrap()).unwrap();
    let (srv_key, srv_cert) = make_leaf(&ca1_key, &ca1_cert, "qaxon-server", "qaxon", -1, 30);
    let (cli_key, cli_cert) = make_leaf(&ca1_key, &ca1_cert, "qaxon-client", "qaxon", -1, 30);
    let (other_key, other_cert) = make_leaf(&ca2_key, &ca2_cert, "qaxon-other", "qaxon", -1, 30);
    let (expired_key, expired_cert) =
        make_leaf(&ca1_key, &ca1_cert, "qaxon-expired", "qaxon", -30, -1);
    let (wrong_name_key, wrong_name_cert) =
        make_leaf(&ca1_key, &ca1_cert, "qaxon-wrong", "other-name", -1, 30);
    let (pinned_other_key, pinned_other_cert) =
        make_leaf(&ca1_key, &ca1_cert, "qaxon-pinned-other", "qaxon", -1, 30);

    let srv = write_cert_pair(root, "srv", &srv_key, &srv_cert);
    let cli = write_cert_pair(root, "cli", &cli_key, &cli_cert);
    let other = write_cert_pair(root, "other", &other_key, &other_cert);
    let expired = write_cert_pair(root, "expired", &expired_key, &expired_cert);
    let wrong_name = write_cert_pair(root, "wrong_name", &wrong_name_key, &wrong_name_cert);
    let pinned_other = write_cert_pair(root, "pinned_other", &pinned_other_key, &pinned_other_cert);

    let server_valid = Side {
        ca: Some(&ca1_path),
        files: &srv,
        pin: None,
        server_name: None,
    };
    let client_valid = Side {
        ca: Some(&ca1_path),
        files: &cli,
        pin: None,
        server_name: None,
    };

    // Direct configuration-validation errors.
    clear_tls_env();
    std::env::set_var("QAXON_TLS_CA_FILE", &ca1_path);
    assert!(TlsCredentials::from_env(None).is_err());
    clear_tls_env();
    std::env::set_var("QAXON_TLS_CERT_FILE", &cli.cert);
    std::env::set_var("QAXON_TLS_KEY_FILE", &cli.key);
    assert!(TlsCredentials::from_env(None).is_err());
    clear_tls_env();

    // Valid mTLS + hybrid QUIC round trip.
    let server_cfg = build_quic_server(&server_valid);
    let client_cfg = build_quic_client(&client_valid);
    assert!(
        runtime.block_on(quic_accepts(server_cfg, client_cfg, "qaxon")),
        "valid mTLS QUIC handshake must succeed"
    );

    // Valid mTLS + TCP/TLS round trip.
    let tcp_server = build_tcp_server(&server_valid);
    let tcp_client = build_tcp_client(&client_valid);
    assert!(
        runtime.block_on(tcp_accepts(tcp_server, tcp_client, "qaxon")),
        "valid mTLS TCP/TLS handshake must succeed"
    );

    // Wrong CA (client certificate signed by CA2) is rejected.
    let client_other_ca = Side {
        ca: Some(&ca1_path),
        files: &other,
        pin: None,
        server_name: None,
    };
    let server_cfg = build_quic_server(&server_valid);
    let client_cfg = build_quic_client(&client_other_ca);
    assert!(!runtime.block_on(quic_accepts(server_cfg, client_cfg, "qaxon")));
    let tcp_server = build_tcp_server(&server_valid);
    let tcp_client = build_tcp_client(&client_other_ca);
    assert!(!runtime.block_on(tcp_accepts(tcp_server, tcp_client, "qaxon")));

    // Wrong server name is rejected.
    let server_wrong_name = Side {
        ca: Some(&ca1_path),
        files: &wrong_name,
        pin: None,
        server_name: None,
    };
    let server_cfg = build_quic_server(&server_wrong_name);
    let client_cfg = build_quic_client(&client_valid);
    assert!(!runtime.block_on(quic_accepts(server_cfg, client_cfg, "qaxon")));

    // Expired server certificate is rejected.
    let server_expired = Side {
        ca: Some(&ca1_path),
        files: &expired,
        pin: None,
        server_name: None,
    };
    let server_cfg = build_quic_server(&server_expired);
    let client_cfg = build_quic_client(&client_valid);
    assert!(!runtime.block_on(quic_accepts(server_cfg, client_cfg, "qaxon")));

    // A client without a certificate is rejected by an mTLS server.
    let server_cfg = build_quic_server(&server_valid);
    clear_tls_env();
    let unauth_client = qaxon_core::quic_transport::configure_client_for_daemon(None).unwrap();
    assert!(!runtime.block_on(quic_accepts(server_cfg, unauth_client, "qaxon")));

    // Pinned-only (no CA) succeeds with matching pins on both sides.
    let server_pinned = Side {
        ca: None,
        files: &srv,
        pin: Some(pin_of(cli_cert.to_der().unwrap().as_slice())),
        server_name: None,
    };
    let client_pinned = Side {
        ca: None,
        files: &cli,
        pin: Some(pin_of(srv_cert.to_der().unwrap().as_slice())),
        server_name: None,
    };
    let server_cfg = build_quic_server(&server_pinned);
    let client_cfg = build_quic_client(&client_pinned);
    assert!(
        runtime.block_on(quic_accepts(server_cfg, client_cfg, "qaxon")),
        "pinned-only QUIC handshake must succeed with matching pins"
    );
    let tcp_server = build_tcp_server(&server_pinned);
    let tcp_client = build_tcp_client(&client_pinned);
    assert!(
        runtime.block_on(tcp_accepts(tcp_server, tcp_client, "qaxon")),
        "pinned-only TCP/TLS handshake must succeed with matching pins"
    );

    // Pinned-only rejects a certificate that does not match the pin.
    let server_pinned_mismatch = Side {
        ca: None,
        files: &srv,
        pin: Some(pin_of(pinned_other_cert.to_der().unwrap().as_slice())),
        server_name: None,
    };
    let server_cfg = build_quic_server(&server_pinned_mismatch);
    let client_cfg = build_quic_client(&client_pinned);
    assert!(!runtime.block_on(quic_accepts(server_cfg, client_cfg, "qaxon")));

    // Pinned-only still rejects an expired pinned certificate.
    let server_expired_pinned = Side {
        ca: None,
        files: &expired,
        pin: Some(pin_of(cli_cert.to_der().unwrap().as_slice())),
        server_name: None,
    };
    let client_valid_pin = Side {
        ca: None,
        files: &cli,
        pin: Some(pin_of(expired_cert.to_der().unwrap().as_slice())),
        server_name: None,
    };
    let server_cfg = build_quic_server(&server_expired_pinned);
    let client_cfg = build_quic_client(&client_valid_pin);
    assert!(!runtime.block_on(quic_accepts(server_cfg, client_cfg, "qaxon")));

    clear_tls_env();
    let _ = pinned_other;

    // Broker QUIC HELLO: matching certificate-derived daemon identities connect;
    // a peer certificate whose fingerprint does not match the claimed daemon id
    // is rejected at the authenticated broker link.
    let server_id = daemon_id_from_certificate_fingerprint(srv_cert.to_der().unwrap().as_slice());
    let client_id = daemon_id_from_certificate_fingerprint(cli_cert.to_der().unwrap().as_slice());
    assert_ne!(server_id, client_id);
    runtime.block_on(broker_identity_checks(
        &server_valid,
        &client_valid,
        server_id,
        client_id,
    ));
}

async fn broker_identity_checks(
    server_side: &Side<'_>,
    client_side: &Side<'_>,
    server_id: u64,
    client_id: u64,
) {
    let broker_server = build_quic_server(server_side);
    let broker_client = build_quic_server(client_side);
    let server_endpoint = broker_endpoint(broker_server);
    let server_addr = server_endpoint.local_addr().unwrap();
    let server_manager = broker_manager(server_endpoint, server_id);
    server_manager.spawn_accept();
    let client_endpoint = broker_endpoint(broker_client);
    let client_manager = broker_manager(client_endpoint, client_id);
    apply_env(client_side);
    let connected = client_manager
        .ensure_connected(
            server_id,
            vec![format!("127.0.0.1:{}", server_addr.port()).parse().unwrap()],
        )
        .await;
    clear_tls_env();
    assert!(
        connected.is_ok(),
        "matching mTLS broker identity must connect"
    );
    assert!(client_manager.is_connected(server_id));
    assert!(server_manager.is_connected(client_id));

    // Responder certificate is the client certificate (fingerprint id
    // `client_id`) while its HELLO claims `server_id`; the dialer must reject it.
    let rogue_server_cfg = build_quic_server(client_side);
    let rogue_endpoint = broker_endpoint(rogue_server_cfg);
    let rogue_addr = rogue_endpoint.local_addr().unwrap();
    let rogue_manager = broker_manager(rogue_endpoint, server_id);
    rogue_manager.spawn_accept();
    let dialer_endpoint = broker_endpoint(build_quic_server(client_side));
    let dialer_manager = broker_manager(dialer_endpoint, client_id);
    apply_env(client_side);
    let rejected = dialer_manager
        .ensure_connected(
            server_id,
            vec![format!("127.0.0.1:{}", rogue_addr.port()).parse().unwrap()],
        )
        .await;
    clear_tls_env();
    assert!(
        rejected.is_err(),
        "broker certificate identity mismatch must be rejected"
    );
    assert!(!dialer_manager.is_connected(server_id));
}

fn broker_endpoint(server: quinn::ServerConfig) -> quinn::Endpoint {
    qaxon_core::quic_transport::install_quic_crypto();
    let socket = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap()
}

fn broker_manager(endpoint: quinn::Endpoint, local_daemon_id: u64) -> Arc<HostLinkManager> {
    HostLinkManager::new(
        endpoint,
        BrokerConfig {
            local_daemon_id,
            local_domains: &[0],
            security_mode: SecurityMode::Classic,
            cipher: QuicCipher::ChaCha20Poly1305,
            transport: qaxon_core::broker::BrokerTransport::Quic,
            bulk: false,
            qkd_message_crypto: None,
        },
    )
}
