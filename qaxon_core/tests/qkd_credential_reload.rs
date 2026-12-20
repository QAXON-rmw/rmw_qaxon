//! Event-driven QKD KME credential reload and certificate-rotation checks.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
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
use qaxon_core::qkd::{EtsiQkdClient, QkdConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

static NEXT_SERIAL: AtomicU32 = AtomicU32::new(0x7000);

fn new_key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

fn make_ca(cn: &str) -> (PKey<Private>, X509) {
    let key = new_key();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
    let name = name.build();
    let serial = BigNum::from_u32(NEXT_SERIAL.fetch_add(1, Ordering::Relaxed))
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
        .set_not_before(&Asn1Time::from_unix(now - 3600).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::from_unix(now + 365 * 86400).unwrap())
        .unwrap();
    builder
        .append_extension(BasicConstraints::new().critical().ca().build().unwrap())
        .unwrap();
    builder
        .append_extension(
            KeyUsage::new()
                .critical()
                .key_cert_sign()
                .crl_sign()
                .build()
                .unwrap(),
        )
        .unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    (key, builder.build())
}

fn make_leaf(
    ca_key: &PKey<Private>,
    ca_cert: &X509,
    cn: &str,
    san: &str,
    server: bool,
) -> (PKey<Private>, X509) {
    let key = new_key();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
    let name = name.build();
    let serial = BigNum::from_u32(NEXT_SERIAL.fetch_add(1, Ordering::Relaxed))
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
        .set_not_before(&Asn1Time::from_unix(now - 3600).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::from_unix(now + 30 * 86400).unwrap())
        .unwrap();
    builder
        .append_extension(BasicConstraints::new().build().unwrap())
        .unwrap();
    builder
        .append_extension(
            KeyUsage::new()
                .critical()
                .digital_signature()
                .build()
                .unwrap(),
        )
        .unwrap();
    let mut eku = ExtendedKeyUsage::new();
    if server {
        eku.server_auth();
    } else {
        eku.client_auth();
    }
    builder.append_extension(eku.build().unwrap()).unwrap();
    let san_ext = SubjectAlternativeName::new()
        .dns(san)
        .build(&builder.x509v3_context(Some(ca_cert), None))
        .unwrap();
    builder.append_extension(san_ext).unwrap();
    builder.sign(ca_key, MessageDigest::sha256()).unwrap();
    (key, builder.build())
}

fn server_tls_config(
    ca_cert: &X509,
    server_key: &PKey<Private>,
    server_cert: &X509,
) -> Arc<rustls::ServerConfig> {
    qaxon_core::quic_transport::install_quic_crypto();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_cert.to_der().unwrap()))
        .unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .unwrap();
    let chain = vec![CertificateDer::from(server_cert.to_der().unwrap())];
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        server_key.private_key_to_pkcs8().unwrap(),
    ));
    Arc::new(
        rustls::ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key_der)
            .unwrap(),
    )
}

fn spawn_https_kme(
    listener: TcpListener,
    config: Arc<RwLock<Arc<rustls::ServerConfig>>>,
) -> (Arc<AtomicBool>, std::thread::JoinHandle<()>) {
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = stop.clone();
    let handle = std::thread::spawn(move || {
        while !stop_thread.load(Ordering::Acquire) {
            let (tcp, _) = match listener.accept() {
                Ok(pair) => pair,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                }
                Err(_) => break,
            };
            let config = config.read().unwrap().clone();
            std::thread::spawn(move || {
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = tcp.set_write_timeout(Some(Duration::from_secs(2)));
                let Ok(connection) = rustls::ServerConnection::new(config) else {
                    return;
                };
                let mut stream = rustls::StreamOwned::new(connection, tcp);
                let mut request = Vec::new();
                let mut chunk = [0u8; 2048];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => request.extend_from_slice(&chunk[..n]),
                    }
                    if request.len() > 64 * 1024 {
                        return;
                    }
                }
                let key = BASE64.encode([0x44u8; 32]);
                let body =
                    format!("{{\"keys\":[{{\"key_ID\":\"rotated-key\",\"key\":\"{key}\"}}]}}");
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(body.as_bytes());
                let _ = stream.flush();
                let _ = stream.conn.send_close_notify();
            });
        }
    });
    (stop, handle)
}

#[test]
fn kme_credentials_reload_on_inotify_and_fail_closed_on_bad_rotation() {
    let root = std::env::temp_dir().join(format!("qaxon_qkd_reload_int_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let ca_path = root.join("ca.pem");
    let cert_path = root.join("sae.crt");
    let key_path = root.join("sae.key");

    let (ca1_key, ca1_cert) = make_ca("QKD Rotate CA 1");
    let (sae1_key, sae1_cert) = make_leaf(&ca1_key, &ca1_cert, "sae-prod-1", "sae-prod-1", false);
    let (srv1_key, srv1_cert) = make_leaf(&ca1_key, &ca1_cert, "kme-1", "localhost", true);
    let write_creds = |ca: &X509, cert: &X509, key: &PKey<Private>| {
        std::fs::write(&ca_path, ca.to_pem().unwrap()).unwrap();
        std::fs::write(&cert_path, cert.to_pem().unwrap()).unwrap();
        std::fs::write(&key_path, key.private_key_to_pem_pkcs8().unwrap()).unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    };
    write_creds(&ca1_cert, &sae1_cert, &sae1_key);

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_config = Arc::new(RwLock::new(server_tls_config(
        &ca1_cert, &srv1_key, &srv1_cert,
    )));
    let (stop, server_handle) = spawn_https_kme(listener, server_config.clone());

    let config = QkdConfig {
        kme_base_url: reqwest::Url::parse(&format!("https://localhost:{port}/api/v1/keys"))
            .unwrap(),
        local_sae_id: "sae-prod-1".into(),
        ca_certificate: Some(ca_path.clone()),
        client_certificate: Some(cert_path.clone()),
        client_private_key: Some(key_path.clone()),
        request_timeout: Duration::from_secs(3),
        allow_insecure_http: false,
        simulator_only: false,
    };
    let client = EtsiQkdClient::new(&config).unwrap();
    // Let the inotify watcher install directory watches for these files.
    std::thread::sleep(Duration::from_millis(120));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let first = runtime
        .block_on(client.get_encryption_key("sae-peer"))
        .expect("initial QKD HTTPS KME request");
    assert_eq!(first.key_id, "rotated-key");
    assert_eq!(first.key, [0x44u8; 32]);

    let (ca2_key, ca2_cert) = make_ca("QKD Rotate CA 2");
    let (sae2_key, sae2_cert) = make_leaf(&ca2_key, &ca2_cert, "sae-prod-1", "sae-prod-1", false);
    let (srv2_key, srv2_cert) = make_leaf(&ca2_key, &ca2_cert, "kme-2", "localhost", true);
    *server_config.write().unwrap() = server_tls_config(&ca2_cert, &srv2_key, &srv2_cert);

    let generation_before = qaxon_core::qkd::qkd_credential_change_generation();
    write_creds(&ca2_cert, &sae2_cert, &sae2_key);
    let deadline = Instant::now() + Duration::from_millis(500);
    while qaxon_core::qkd::qkd_credential_change_generation() == generation_before {
        assert!(
            Instant::now() < deadline,
            "QKD credential watcher did not fire promptly on certificate rotation"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let rotated = runtime
        .block_on(client.get_encryption_key("sae-peer"))
        .expect("rotated QKD credentials must reload without waiting for a poll interval");
    assert_eq!(rotated.key_id, "rotated-key");

    // Malformed replacement key material must fail closed instead of using the
    // previously successful KME client.
    let generation_before_bad = qaxon_core::qkd::qkd_credential_change_generation();
    std::fs::write(&key_path, b"not-a-private-key").unwrap();
    let deadline = Instant::now() + Duration::from_millis(500);
    while qaxon_core::qkd::qkd_credential_change_generation() == generation_before_bad {
        assert!(
            Instant::now() < deadline,
            "QKD credential watcher did not fire on malformed key replacement"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        runtime
            .block_on(client.get_encryption_key("sae-peer"))
            .is_err(),
        "malformed rotated KME credentials must fail closed"
    );
    // Restore valid credentials and ensure recovery is also event-driven.
    let generation_before_restore = qaxon_core::qkd::qkd_credential_change_generation();
    write_creds(&ca2_cert, &sae2_cert, &sae2_key);
    let deadline = Instant::now() + Duration::from_millis(500);
    while qaxon_core::qkd::qkd_credential_change_generation() == generation_before_restore {
        assert!(
            Instant::now() < deadline,
            "QKD credential watcher did not fire on restored credentials"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        runtime
            .block_on(client.get_encryption_key("sae-peer"))
            .is_ok(),
        "restored valid KME credentials must reload promptly"
    );

    stop.store(true, Ordering::Release);
    let _ = server_handle.join();
    let _ = std::fs::remove_dir_all(&root);
}
