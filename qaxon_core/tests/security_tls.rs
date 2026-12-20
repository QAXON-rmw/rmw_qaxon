//! Mutual-TLS and pinned-identity handshake tests.
//!
//! The test mutates process-wide `QAXON_TLS_*` variables while building each
//! rustls/quinn configuration; all scenarios run sequentially in one test.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkcs7::{Pkcs7, Pkcs7Flags};
use openssl::pkey::{PKey, Private};
use openssl::stack::Stack;
use openssl::symm::Cipher;
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName, SubjectKeyIdentifier,
};
use openssl::x509::{X509Builder, X509Extension, X509NameBuilder, X509};
use qaxon_core::broker::link::{BrokerConfig, HostLinkManager};
use qaxon_core::broker::transport::BrokerTransport;
use qaxon_core::daemon::peer_discovery::{
    decode_hello_daemon_auth, encode_hello_daemon_authenticated, verify_hello_packet, HelloAuth,
    HelloAuthVerifier, HelloDaemon,
};
use qaxon_core::ocsp_responder::{spawn_ocsp_responder, OcspResponderConfig};
use qaxon_core::security_config::{
    apply_revocation_push, certificate_common_name, clear_pushed_revocations,
    clear_revocation_fetch_cache, daemon_id_from_certificate_fingerprint, encode_revocation_push,
    reload_quic_server_tls, sha256_fingerprint, tls_file_change_generation, tls_source_fingerprint,
    verify_direct_peer_certificate_der, verify_revocation_push, TlsCredentials,
};
use qaxon_core::security_mode::{QuicCipher, SecurityMode};
use rustls_pki_types::ServerName;
use std::net::UdpSocket;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

static NEXT_PKI_SERIAL: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0x4000);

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
    let ski = SubjectKeyIdentifier::new()
        .build(&builder.x509v3_context(None, None))
        .unwrap();
    builder.append_extension(ski).unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    (key, builder.build())
}

fn sign_smime(content: &[u8], cert: &X509, key: &PKey<Private>) -> Vec<u8> {
    let certs = Stack::new().unwrap();
    let flags = Pkcs7Flags::TEXT | Pkcs7Flags::DETACHED;
    let p7 = Pkcs7::sign(cert, key, &certs, content, flags).unwrap();
    p7.to_smime(content, flags).unwrap()
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn make_leaf(
    ca_key: &PKey<Private>,
    ca_cert: &X509,
    cn: &str,
    san: &str,
    not_before_days: i64,
    not_after_days: i64,
) -> (PKey<Private>, X509) {
    make_leaf_with_urls(
        ca_key,
        ca_cert,
        cn,
        san,
        not_before_days,
        not_after_days,
        None,
        None,
    )
}

#[allow(deprecated, clippy::too_many_arguments)]
fn make_leaf_with_urls(
    ca_key: &PKey<Private>,
    ca_cert: &X509,
    cn: &str,
    san: &str,
    not_before_days: i64,
    not_after_days: i64,
    crl_url: Option<&str>,
    ocsp_url: Option<&str>,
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
    if let Some(url) = crl_url {
        let ext = X509Extension::new(
            None,
            Some(&builder.x509v3_context(Some(ca_cert), None)),
            "crlDistributionPoints",
            &format!("URI:{url}"),
        )
        .unwrap();
        builder.append_extension(ext).unwrap();
    }
    if let Some(url) = ocsp_url {
        let ext = X509Extension::new(
            None,
            Some(&builder.x509v3_context(Some(ca_cert), None)),
            "authorityInfoAccess",
            &format!("OCSP;URI:{url}"),
        )
        .unwrap();
        builder.append_extension(ext).unwrap();
    }
    builder.sign(ca_key, MessageDigest::sha256()).unwrap();
    (key, builder.build())
}

fn make_leaf_for_key(
    ca_key: &PKey<Private>,
    ca_cert: &X509,
    key: &PKey<Private>,
    cn: &str,
    san: &str,
) -> X509 {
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
    builder.set_pubkey(key).unwrap();
    builder
        .set_not_before(&Asn1Time::from_unix(now - 86400).unwrap())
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
    builder
        .append_extension(
            ExtendedKeyUsage::new()
                .server_auth()
                .client_auth()
                .build()
                .unwrap(),
        )
        .unwrap();
    let san_ext = SubjectAlternativeName::new()
        .dns(san)
        .build(&builder.x509v3_context(Some(ca_cert), None))
        .unwrap();
    builder.append_extension(san_ext).unwrap();
    builder.sign(ca_key, MessageDigest::sha256()).unwrap();
    builder.build()
}

#[allow(deprecated)]
fn make_ocsp_signer_cert(
    ca_key: &PKey<Private>,
    ca_cert: &X509,
    cn: &str,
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
        .set_not_before(&Asn1Time::from_unix(now - 86400).unwrap())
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
    let eku = X509Extension::new(
        None,
        Some(&builder.x509v3_context(Some(ca_cert), None)),
        "extendedKeyUsage",
        "OCSPSigning",
    )
    .unwrap();
    builder.append_extension(eku).unwrap();
    builder.sign(ca_key, MessageDigest::sha256()).unwrap();
    (key, builder.build())
}

fn send_plain_ocsp_request(addr: std::net::SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
    let header = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/ocsp-request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        request.len()
    );
    stream.write_all(header.as_bytes()).unwrap();
    stream.write_all(request).unwrap();
    stream.flush().unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    response
}

fn http_response_head(response: &[u8]) -> String {
    let end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap_or(response.len());
    String::from_utf8_lossy(&response[..end]).to_string()
}

fn http_response_body(response: &[u8]) -> Vec<u8> {
    let Some(pos) = response.windows(4).position(|window| window == b"\r\n\r\n") else {
        return Vec::new();
    };
    response[pos + 4..].to_vec()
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
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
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
    "QAXON_TLS_CRL_FILE",
    "QAXON_TLS_OCSP_RESPONSE_FILE",
    "QAXON_TLS_REQUIRE_OCSP",
    "QAXON_TLS_ONLINE_REVOCATION",
    "QAXON_TLS_REVOCATION_CACHE_SECS",
    "QAXON_TLS_REVOCATION_NEGATIVE_CACHE_SECS",
    "QAXON_TLS_REVOCATION_FETCH_TIMEOUT_MS",
    "QAXON_TLS_REVOCATION_HANDSHAKE_WAIT_MS",
    "QAXON_TLS_REVOCATION_ALLOW_PRIVATE",
    "QAXON_TLS_REVOCATION_CLIENT_CERT_FILE",
    "QAXON_TLS_REVOCATION_CLIENT_KEY_FILE",
    "QAXON_TLS_REAUTH_INTERVAL_SECS",
    "QAXON_REVOCATION_PUSH_ALLOWED_SENDERS",
    "QAXON_PKCS11_MODULE",
    "QAXON_PKCS11_TOKEN_LABEL",
    "QAXON_PKCS11_SLOT_ID",
    "QAXON_PKCS11_KEY_LABEL",
    "QAXON_PKCS11_KEY_ID",
    "QAXON_PKCS11_PIN_FILE",
    "QAXON_PKCS11_PIN",
    "QAXON_PQ_CA_TRUST_FILE",
    "QAXON_PQ_REQUIRE_KEYSTORE",
    "QAXON_PKI_PROTOCOL",
    "QAXON_PKI_CRL_FILE",
    "QAXON_OCSP_RESPONDER_DISABLE",
    "QAXON_OCSP_RESPONDER_TLS_CERT",
    "QAXON_OCSP_RESPONDER_TLS_KEY",
    "QAXON_OCSP_RESPONDER_TLS_CLIENT_CA",
    "QAXON_OCSP_RESPONDER_AUTH_TOKEN_FILE",
    "QAXON_OCSP_RESPONDER_RATE_LIMIT_PER_MIN",
    "QAXON_TLS_OCSP_AUTH_TOKEN_FILE",
    "QAXON_TLS_HELLO_LEGACY_COMPAT",
    "QAXON_TLS_KEY_PASSPHRASE",
    "QAXON_TLS_KEY_PASSPHRASE_FILE",
    "QAXON_TLS_KEY_PROVIDER",
    "QAXON_EXTERNAL_SIGNER_CMD",
    "QAXON_EXTERNAL_SIGNER_TIMEOUT_MS",
    "QAXON_REVOCATION_PUSH_FILE",
    "QAXON_REVOCATION_PUSH_KEY_FILE",
    "QAXON_REVOCATION_PUSH_TTL_SECS",
    "QAXON_PQ_SIGNING_KEY_FILE",
    "QAXON_PQ_TRUST_FILE",
    "QAXON_PQ_REQUIRE",
    "QAXON_PKI_ENROLL_URL",
    "QAXON_PKI_CA_FILE",
    "QAXON_PKI_CERT_FILE",
    "QAXON_PKI_KEY_FILE",
    "QAXON_PKI_TOKEN_FILE",
    "QAXON_PKI_SUBJECT_CN",
    "QAXON_PKI_SAN_DNS",
    "QAXON_PKI_RENEW_BEFORE_SECS",
    "QAXON_PKI_REQUEST_TIMEOUT_MS",
    "QAXON_PKI_CHECK_INTERVAL_SECS",
    "QAXON_PKI_ALLOW_INSECURE_HTTP",
    "QAXON_PKI_PROTOCOL",
    "QAXON_PKI_CRL_FILE",
    "QAXON_PKI_SAN_IPS",
    "QAXON_PKI_USERNAME",
    "QAXON_PKI_PASSWORD_FILE",
    "QAXON_PKI_CLIENT_CERT_FILE",
    "QAXON_PKI_CLIENT_KEY_FILE",
    "QAXON_PKI_MAX_RETRIES",
    "QAXON_PKI_RETRY_BACKOFF_MS",
    "QAXON_PKI_ONLINE_REVOCATION",
    "QAXON_CT_REQUIRE",
    "QAXON_CT_LOG_TRUST_FILE",
    "QAXON_CT_MIN_SCTS",
    "QAXON_CT_REQUIRE_CLIENT",
    "QAXON_CT_MAX_TIMESTAMP_SKEW_SECS",
    "QAXON_CT_MIN_OPERATORS",
    "QAXON_CT_MAX_BACKDATE_SECS",
    "QAXON_TLS_PQ_KEY_FILE",
    "QAXON_PKI_EST_FETCH_CACERTS",
    "QAXON_PKI_EST_FETCH_CSRATTRS",
    "QAXON_PKI_EST_MULTIPART",
    "QAXON_PKI_EST_CHALLENGE_PASSWORD_FILE",
    "QAXON_PKI_ACME_ACCOUNT_KEY_FILE",
    "QAXON_PKI_ACME_CONTACT_EMAIL",
    "QAXON_PKI_ACME_CHALLENGE_DIR",
    "QAXON_PKI_ACME_HTTP01_LISTEN",
    "QAXON_PKI_ACME_EAB_KID",
    "QAXON_PKI_ACME_EAB_HMAC_FILE",
    "QAXON_PKI_ACME_POLL_INTERVAL_MS",
    "QAXON_PKI_ACME_POLL_TIMEOUT_SECS",
    "QAXON_PKI_SCEP_CHALLENGE_FILE",
    "QAXON_PKI_SCEP_CA_IDENTIFIER",
    "QAXON_PKI_SCEP_FETCH_CAPS",
    "QAXON_PKCS11_EXPECT_TOKEN_LABEL",
    "QAXON_PKCS11_EXPECT_TOKEN_MANUFACTURER",
    "QAXON_PKCS11_EXPECT_TOKEN_MODEL",
    "QAXON_PKCS11_EXPECT_TOKEN_SERIAL",
    "QAXON_PKCS11_KEY_ATTESTATION_FILE",
    "QAXON_PKCS11_ATTESTATION_CA_FILE",
    "QAXON_PKCS11_REQUIRE_ATTESTATION",
    "QAXON_PKCS11_ATTESTATION_NONCE",
    "QAXON_PKCS11_ATTESTATION_NONCE_FILE",
    "QAXON_PKCS11_ATTESTATION_MAX_AGE_SECS",
    "QAXON_PKCS11_ATTESTATION_REPLAY_FILE",
    "QAXON_PKCS11_RSA_PSS_HASH",
    "QAXON_TPM2_DEVICE",
    "QAXON_TPM2_AK_CERT_FILE",
    "QAXON_TPM2_TRUST_FILE",
    "QAXON_TPM2_REQUIRE_ATTESTATION",
    "QAXON_TPM2_EK_CERT_FILE",
    "QAXON_TPM2_EK_TRUST_FILE",
    "QAXON_TPM2_REQUIRE_EK_CERT",
    "QAXON_TPM2_PERSISTENT_HANDLE",
    "QAXON_TPM2_AK_PERSISTENT_HANDLE",
    "QAXON_TPM2_EK_PERSISTENT_HANDLE",
    "QAXON_DDS_TOPIC_CRYPTO",
    "QAXON_DDS_ALLOW_PLAINTEXT",
    "QAXON_DDS_DYNAMIC_PARTITIONS",
    "QAXON_DDS_PARTITION",
    "QAXON_DDS_DATA_TAGS",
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
    apply_env_with_revocation(side, None, None, false);
}

fn apply_env_with_revocation(
    side: &Side<'_>,
    crl: Option<&Path>,
    ocsp: Option<&Path>,
    require_ocsp: bool,
) {
    apply_env_full(side, crl, ocsp, require_ocsp, false);
}

fn apply_env_full(
    side: &Side<'_>,
    crl: Option<&Path>,
    ocsp: Option<&Path>,
    require_ocsp: bool,
    online_revocation: bool,
) {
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
    if let Some(crl) = crl {
        std::env::set_var("QAXON_TLS_CRL_FILE", crl);
    }
    if let Some(ocsp) = ocsp {
        std::env::set_var("QAXON_TLS_OCSP_RESPONSE_FILE", ocsp);
    }
    if require_ocsp {
        std::env::set_var("QAXON_TLS_REQUIRE_OCSP", "1");
    }
    if online_revocation {
        std::env::set_var("QAXON_TLS_ONLINE_REVOCATION", "1");
    }
}

fn build_quic_server_revocation(
    side: &Side<'_>,
    crl: Option<&Path>,
    ocsp: Option<&Path>,
) -> Result<quinn::ServerConfig, String> {
    apply_env_with_revocation(side, crl, ocsp, false);
    let (cert, key) = qaxon_core::quic_transport::generate_self_signed_certs();
    let config = qaxon_core::quic_transport::configure_server(cert, key);
    clear_tls_env();
    config
}

fn build_quic_client_revocation(
    side: &Side<'_>,
    crl: Option<&Path>,
    require_ocsp: bool,
) -> Result<quinn::ClientConfig, String> {
    apply_env_with_revocation(side, crl, None, require_ocsp);
    let config = qaxon_core::quic_transport::configure_client_for_daemon(None);
    clear_tls_env();
    config
}

fn build_quic_client_online(side: &Side<'_>) -> Result<quinn::ClientConfig, String> {
    apply_env_full(side, None, None, false, true);
    // The in-process revocation HTTP responder binds to loopback; SSRF
    // protection rejects localhost/private targets unless explicitly allowed.
    std::env::set_var("QAXON_TLS_REVOCATION_ALLOW_PRIVATE", "1");
    let config = qaxon_core::quic_transport::configure_client_for_daemon(None);
    clear_tls_env();
    config
}

fn build_quic_server_online(side: &Side<'_>) -> Result<quinn::ServerConfig, String> {
    apply_env_with_revocation(side, None, None, false);
    let (cert, key) = qaxon_core::quic_transport::generate_self_signed_certs();
    let config = qaxon_core::quic_transport::configure_server(cert, key);
    clear_tls_env();
    config
}

fn build_tcp_server_revocation(
    side: &Side<'_>,
    crl: Option<&Path>,
    ocsp: Option<&Path>,
) -> Result<std::sync::Arc<rustls::ServerConfig>, String> {
    apply_env_with_revocation(side, crl, ocsp, false);
    let (cert, key) = qaxon_core::quic_transport::generate_self_signed_certs();
    let config = qaxon_core::quic_transport::configure_tcp_server(cert, key);
    clear_tls_env();
    config
}

fn build_tcp_client_revocation(
    side: &Side<'_>,
    crl: Option<&Path>,
    require_ocsp: bool,
) -> Result<std::sync::Arc<rustls::ClientConfig>, String> {
    apply_env_with_revocation(side, crl, None, require_ocsp);
    let config = qaxon_core::quic_transport::configure_tcp_client_for_daemon(None);
    clear_tls_env();
    config
}

fn serial_hex(cert: &X509) -> String {
    cert.serial_number()
        .to_bn()
        .unwrap()
        .to_hex_str()
        .unwrap()
        .to_string()
}

fn utc_stamp(epoch_secs: i64) -> String {
    let output = Command::new("date")
        .args(["-u", "-d", &format!("@{epoch_secs}"), "+%y%m%d%H%M%SZ"])
        .output()
        .expect("run date");
    assert!(output.status.success(), "date failed");
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}

fn now_epoch() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn run_openssl(args: &[&str], cwd: &Path) {
    let output = Command::new("openssl")
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("run openssl CLI");
    assert!(
        output.status.success(),
        "openssl {:?} failed: {}\n{}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn write_ca_pem(dir: &Path, label: &str, key: &PKey<Private>, cert: &X509) -> (PathBuf, PathBuf) {
    let cert_path = dir.join(format!("{label}.ca.pem"));
    let key_path = dir.join(format!("{label}.ca.key"));
    std::fs::write(&cert_path, cert.to_pem().unwrap()).unwrap();
    std::fs::write(&key_path, key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    (cert_path, key_path)
}

fn write_crl_file(
    dir: &Path,
    label: &str,
    ca_cert_path: &Path,
    ca_key_path: &Path,
    leaf: &X509,
    revoked: bool,
    expired: bool,
) -> PathBuf {
    let work = dir.join(format!("crl_{label}"));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(work.join("newcerts")).unwrap();
    let config = work.join("ca.cnf");
    let crl_pem = work.join("crl.pem");
    let db = work.join("index.txt");
    let serial = serial_hex(leaf);
    let now = now_epoch();
    let expiry = utc_stamp(now + 365 * 86400);
    let line = if revoked {
        format!(
            "R\t{expiry}\t{}\t{serial}\tunknown\t/CN=leaf\n",
            utc_stamp(now - 60)
        )
    } else {
        format!("V\t{expiry}\t\t{serial}\tunknown\t/CN=leaf\n")
    };
    std::fs::write(&db, line).unwrap();
    std::fs::write(work.join("crlnumber"), "01\n").unwrap();
    let config_text = format!(
        "[ ca ]\ndefault_ca = CA_default\n[ CA_default ]\ndir = {}\ndatabase = $dir/index.txt\nnew_certs_dir = $dir/newcerts\ncertificate = {}\nprivate_key = {}\ncrlnumber = $dir/crlnumber\ndefault_md = sha256\ndefault_crl_days = 7\npolicy = policy_any\n[ policy_any ]\ncommonName = supplied\n",
        work.display(),
        ca_cert_path.display(),
        ca_key_path.display()
    );
    std::fs::write(&config, config_text).unwrap();
    let config_arg = config.to_string_lossy().into_owned();
    let out_arg = crl_pem.to_string_lossy().into_owned();
    let mut args = vec![
        "ca",
        "-gencrl",
        "-config",
        &config_arg,
        "-out",
        &out_arg,
        "-batch",
    ];
    let last_arg;
    let next_arg;
    if expired {
        last_arg = utc_stamp(now - 7200);
        next_arg = utc_stamp(now - 3600);
        args.extend(["-crl_lastupdate", &last_arg, "-crl_nextupdate", &next_arg]);
    }
    run_openssl(&args, &work);
    let target = dir.join(format!("{label}.crl.pem"));
    std::fs::copy(&crl_pem, &target).unwrap();
    target
}

#[allow(clippy::too_many_arguments)]
fn write_delta_crl_bundle(
    dir: &Path,
    label: &str,
    ca_cert_path: &Path,
    ca_key_path: &Path,
    leaf: &X509,
    revoked_in_delta: bool,
    base_number: u64,
    delta_number: u64,
) -> (PathBuf, PathBuf) {
    let serial = serial_hex(leaf);
    let now = now_epoch();
    let expiry = utc_stamp(now + 365 * 86400);
    let make_crl = |suffix: &str, index_line: &str, crl_number: u64, delta: bool| -> PathBuf {
        let work = dir.join(format!("delta_{label}_{suffix}"));
        let _ = std::fs::remove_dir_all(&work);
        std::fs::create_dir_all(work.join("newcerts")).unwrap();
        let config = work.join("ca.cnf");
        let crl_pem = work.join("crl.pem");
        let index = work.join("index.txt");
        std::fs::write(&index, index_line).unwrap();
        std::fs::write(work.join("crlnumber"), format!("{crl_number:02X}\n")).unwrap();
        let extra_section = if delta {
            format!(
                "[ delta_ext ]\nauthorityKeyIdentifier = keyid:always\n2.5.29.27 = ASN1:INTEGER:{base_number}\n2.5.29.20 = ASN1:INTEGER:{delta_number}\n"
            )
        } else {
            String::new()
        };
        let config_text = format!(
            "[ ca ]\ndefault_ca = CA_default\n[ CA_default ]\ndir = {}\ndatabase = $dir/index.txt\nnew_certs_dir = $dir/newcerts\ncertificate = {}\nprivate_key = {}\ncrlnumber = $dir/crlnumber\ndefault_md = sha256\ndefault_crl_days = 7\npolicy = policy_any\n{extra_section}[ policy_any ]\ncommonName = supplied\n",
            work.display(),
            ca_cert_path.display(),
            ca_key_path.display()
        );
        std::fs::write(&config, config_text).unwrap();
        let config_arg = config.to_string_lossy().into_owned();
        let out_arg = crl_pem.to_string_lossy().into_owned();
        let mut args = vec![
            "ca",
            "-gencrl",
            "-config",
            &config_arg,
            "-out",
            &out_arg,
            "-batch",
        ];
        if delta {
            args.extend(["-crlexts", "delta_ext"]);
        }
        run_openssl(&args, &work);
        crl_pem
    };
    let base_line = format!("V\t{expiry}\t\t{serial}\tunknown\t/CN=leaf\n");
    let delta_line = if revoked_in_delta {
        format!(
            "R\t{expiry}\t{}\t{serial}\tunknown\t/CN=leaf\n",
            utc_stamp(now - 60)
        )
    } else {
        base_line.clone()
    };
    let base = make_crl("base", &base_line, base_number, false);
    let delta = make_crl("delta", &delta_line, delta_number, true);
    let base_out = dir.join(format!("{label}_base.crl.pem"));
    let delta_out = dir.join(format!("{label}_delta.crl.pem"));
    std::fs::copy(&base, &base_out).unwrap();
    std::fs::copy(&delta, &delta_out).unwrap();
    (base_out, delta_out)
}

fn write_ocsp_file(
    dir: &Path,
    label: &str,
    ca_cert_path: &Path,
    ca_key_path: &Path,
    leaf_cert_path: &Path,
    leaf: &X509,
    revoked: bool,
) -> PathBuf {
    let work = dir.join(format!("ocsp_{label}"));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).unwrap();
    let serial = serial_hex(leaf);
    let now = now_epoch();
    let expiry = utc_stamp(now + 365 * 86400);
    let line = if revoked {
        format!(
            "R\t{expiry}\t{}\t{serial}\tunknown\t/CN=leaf\n",
            utc_stamp(now - 60)
        )
    } else {
        format!("V\t{expiry}\t\t{serial}\tunknown\t/CN=leaf\n")
    };
    std::fs::write(work.join("index.txt"), line).unwrap();
    let ca_cert = ca_cert_path.to_string_lossy().into_owned();
    let ca_key = ca_key_path.to_string_lossy().into_owned();
    let leaf_path = leaf_cert_path.to_string_lossy().into_owned();
    run_openssl(
        &[
            "ocsp",
            "-issuer",
            &ca_cert,
            "-cert",
            &leaf_path,
            "-reqout",
            "req.der",
            "-no_nonce",
        ],
        &work,
    );
    run_openssl(
        &[
            "ocsp",
            "-index",
            "index.txt",
            "-rsigner",
            &ca_cert,
            "-rkey",
            &ca_key,
            "-CA",
            &ca_cert,
            "-reqin",
            "req.der",
            "-respout",
            "resp.der",
            "-ndays",
            "1",
        ],
        &work,
    );
    let target = dir.join(format!("{label}.ocsp.der"));
    std::fs::copy(work.join("resp.der"), &target).unwrap();
    target
}

fn spawn_pki_server(
    ca_cert_path: &Path,
    ca_key_path: &Path,
    valid_days: i64,
    expected_token: Option<String>,
) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let ca_cert_path = ca_cert_path.to_path_buf();
    let ca_key_path = ca_key_path.to_path_buf();
    let requests = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let requests_thread = requests.clone();
    std::thread::spawn(move || {
        let ca_cert = X509::from_pem(&std::fs::read(&ca_cert_path).unwrap()).unwrap();
        let ca_key = PKey::private_key_from_pem(&std::fs::read(&ca_key_path).unwrap()).unwrap();
        for stream in listener.incoming() {
            let Ok(stream) = stream else { break };
            let expected_token = expected_token.clone();
            let ca_cert = &ca_cert;
            let ca_key = &ca_key;
            let requests = requests_thread.clone();
            let pki_cert_builder = move |mut stream: std::net::TcpStream| {
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
                let mut request = Vec::new();
                let mut buffer = [0u8; 4096];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut buffer) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            request.extend_from_slice(&buffer[..n]);
                            if request.len() > 1024 * 1024 {
                                return;
                            }
                        }
                    }
                }
                let header_end = request.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                let header = String::from_utf8_lossy(&request[..header_end]).to_string();
                let mut content_length = 0usize;
                for line in header.lines().skip(1) {
                    if let Some((name, value)) = line.split_once(':') {
                        if name.trim().eq_ignore_ascii_case("content-length") {
                            content_length = value.trim().parse().unwrap_or(0);
                        }
                    }
                }
                while request.len() < header_end + content_length {
                    match stream.read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => request.extend_from_slice(&buffer[..n]),
                    }
                }
                let body = &request
                    [header_end..header_end + content_length.min(request.len() - header_end)];
                if let Some(token) = expected_token.as_deref() {
                    let expected = format!("authorization: bearer {token}");
                    if !header.to_ascii_lowercase().contains(&expected) {
                        let response = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(response.as_bytes());
                        return;
                    }
                }
                let req = match openssl::x509::X509Req::from_pem(body) {
                    Ok(req) => req,
                    Err(_) => {
                        let response = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(response.as_bytes());
                        return;
                    }
                };
                let _ = requests.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let serial_digits =
                    NEXT_PKI_SERIAL.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let serial = BigNum::from_u32(serial_digits)
                    .unwrap()
                    .to_asn1_integer()
                    .unwrap();
                let now = now_epoch();
                let mut builder = X509Builder::new().unwrap();
                builder.set_version(2).unwrap();
                builder.set_serial_number(&serial).unwrap();
                builder.set_subject_name(req.subject_name()).unwrap();
                builder.set_issuer_name(ca_cert.subject_name()).unwrap();
                builder.set_pubkey(&req.public_key().unwrap()).unwrap();
                builder
                    .set_not_before(&Asn1Time::from_unix(now - 60).unwrap())
                    .unwrap();
                builder
                    .set_not_after(&Asn1Time::from_unix(now + valid_days * 86400).unwrap())
                    .unwrap();
                builder
                    .append_extension(BasicConstraints::new().build().unwrap())
                    .unwrap();
                builder
                    .append_extension(
                        KeyUsage::new()
                            .critical()
                            .digital_signature()
                            .key_encipherment()
                            .build()
                            .unwrap(),
                    )
                    .unwrap();
                builder
                    .append_extension(
                        ExtendedKeyUsage::new()
                            .server_auth()
                            .client_auth()
                            .build()
                            .unwrap(),
                    )
                    .unwrap();
                let san = SubjectAlternativeName::new()
                    .dns("qaxon")
                    .ip("127.0.0.1")
                    .build(&builder.x509v3_context(Some(ca_cert), None))
                    .unwrap();
                builder.append_extension(san).unwrap();
                builder.sign(ca_key, MessageDigest::sha256()).unwrap();
                let cert_pem = builder.build().to_pem().unwrap();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/x-pem-file\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    cert_pem.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.write_all(&cert_pem);
                let _ = stream.flush();
            };
            pki_cert_builder(stream);
        }
    });
    (format!("http://{addr}/enroll"), requests)
}

fn write_ocsp_index_file(path: &Path, leaf: &X509, revoked: bool) {
    let serial = serial_hex(leaf);
    let now = now_epoch();
    let expiry = utc_stamp(now + 365 * 86400);
    let line = if revoked {
        format!(
            "R\t{expiry}\t{}\t{serial}\tunknown\t/CN=leaf\n",
            utc_stamp(now - 60)
        )
    } else {
        format!("V\t{expiry}\t\t{serial}\tunknown\t/CN=leaf\n")
    };
    std::fs::write(path, line).unwrap();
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

async fn quic_endpoint_accepts(
    server: &quinn::Endpoint,
    client: quinn::ClientConfig,
    name: &str,
) -> bool {
    let addr = server.local_addr().unwrap();
    let accept_endpoint = server.clone();
    let accept = tokio::spawn(async move {
        let Ok(Some(incoming)) =
            tokio::time::timeout(std::time::Duration::from_secs(3), accept_endpoint.accept()).await
        else {
            return false;
        };
        matches!(
            tokio::time::timeout(std::time::Duration::from_secs(3), incoming).await,
            Ok(Ok(_))
        )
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

type RevocationRoutes = Arc<std::sync::Mutex<HashMap<String, Vec<u8>>>>;

fn spawn_revocation_http_server() -> (String, RevocationRoutes) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let routes: RevocationRoutes = Arc::new(std::sync::Mutex::new(HashMap::new()));
    let routes_thread = routes.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                break;
            };
            let routes = routes_thread.clone();
            std::thread::spawn(move || {
                let mut request = Vec::new();
                let mut buffer = [0u8; 4096];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut buffer) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            request.extend_from_slice(&buffer[..n]);
                            if request.len() > 64 * 1024 {
                                return;
                            }
                        }
                    }
                }
                let request_line = String::from_utf8_lossy(&request);
                let path = request_line
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                let body = routes.lock().unwrap().get(path).cloned();
                let (status, body) = match body {
                    Some(body) => ("200 OK", body),
                    None => ("404 Not Found", Vec::new()),
                };
                let header = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&body);
            });
        }
    });
    (format!("http://{addr}"), routes)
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
    std::env::set_var("QAXON_TLS_REQUIRE_OCSP", "1");
    assert!(
        TlsCredentials::from_env(None).is_err(),
        "requiring OCSP without TLS trust material must fail closed"
    );
    clear_tls_env();

    // Encrypted PKCS#8 private keys require the configured passphrase file
    // and still yield a usable mTLS credential.
    let encrypted_key_path = root.join("srv_encrypted.key.pem");
    std::fs::write(
        &encrypted_key_path,
        srv_key
            .private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), b"test-key-pass")
            .unwrap(),
    )
    .unwrap();
    std::fs::set_permissions(&encrypted_key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let passphrase_path = root.join("key_passphrase");
    std::fs::write(&passphrase_path, b"test-key-pass\n").unwrap();
    std::fs::set_permissions(&passphrase_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    clear_tls_env();
    std::env::set_var("QAXON_TLS_CA_FILE", &ca1_path);
    std::env::set_var("QAXON_TLS_CERT_FILE", &srv.cert);
    std::env::set_var("QAXON_TLS_KEY_FILE", &encrypted_key_path);
    std::env::set_var("QAXON_TLS_KEY_PASSPHRASE_FILE", &passphrase_path);
    assert!(TlsCredentials::from_env(None).is_ok());
    let (ephemeral_cert, ephemeral_key) = qaxon_core::quic_transport::generate_self_signed_certs();
    let encrypted_server_cfg =
        qaxon_core::quic_transport::configure_server(ephemeral_cert, ephemeral_key).unwrap();
    clear_tls_env();
    let encrypted_client_cfg = build_quic_client(&client_valid);
    assert!(
        runtime.block_on(quic_accepts(
            encrypted_server_cfg,
            encrypted_client_cfg,
            "qaxon"
        )),
        "encrypted PKCS#8 TLS key with passphrase file must work"
    );
    std::fs::write(&passphrase_path, b"wrong-passphrase\n").unwrap();
    clear_tls_env();
    std::env::set_var("QAXON_TLS_CA_FILE", &ca1_path);
    std::env::set_var("QAXON_TLS_CERT_FILE", &srv.cert);
    std::env::set_var("QAXON_TLS_KEY_FILE", &encrypted_key_path);
    std::env::set_var("QAXON_TLS_KEY_PASSPHRASE_FILE", &passphrase_path);
    assert!(
        TlsCredentials::from_env(None).is_err(),
        "an encrypted key with the wrong passphrase must fail closed"
    );
    let inline_key_path = root.join("srv_inline.key.pem");
    std::fs::write(
        &inline_key_path,
        srv_key
            .private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), b" spaced-pass ")
            .unwrap(),
    )
    .unwrap();
    std::fs::set_permissions(&inline_key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    clear_tls_env();
    std::env::set_var("QAXON_TLS_CA_FILE", &ca1_path);
    std::env::set_var("QAXON_TLS_CERT_FILE", &srv.cert);
    std::env::set_var("QAXON_TLS_KEY_FILE", &inline_key_path);
    std::env::set_var("QAXON_TLS_KEY_PASSPHRASE", " spaced-pass ");
    assert!(
        TlsCredentials::from_env(None).is_ok(),
        "inline passphrases must preserve leading/trailing whitespace"
    );
    clear_tls_env();

    // Direct paths accept either host cert fingerprints or, in keystore mode,
    // an enclave CN matching the authenticated discovery enclave.
    let (direct_key, direct_cert) = make_leaf(&ca1_key, &ca1_cert, "/talker", "qaxon", -1, 30);
    let direct_der = direct_cert.to_der().unwrap();
    apply_env(&client_valid);
    std::env::set_var("ROS_SECURITY_KEYSTORE", root.join("dummy_keystore"));
    assert!(verify_direct_peer_certificate_der(
        Some(direct_der.as_slice()),
        0xdead_beef,
        Some("/talker"),
        "direct enclave test"
    )
    .is_ok());
    assert!(verify_direct_peer_certificate_der(
        Some(direct_der.as_slice()),
        0xdead_beef,
        Some("/other"),
        "direct enclave test"
    )
    .is_err());
    let direct_host_id = daemon_id_from_certificate_fingerprint(direct_der.as_slice());
    assert!(verify_direct_peer_certificate_der(
        Some(direct_der.as_slice()),
        direct_host_id,
        Some("/other"),
        "direct host test"
    )
    .is_ok());
    clear_tls_env();
    let _ = direct_key;

    // Keystore TLS credentials must reject a certificate whose CN does not
    // match the selected enclave.
    let keystore_root = root.join("tls_keystore");
    std::fs::create_dir_all(keystore_root.join("public")).unwrap();
    std::fs::create_dir_all(keystore_root.join("enclaves/talker")).unwrap();
    std::fs::write(
        keystore_root.join("public/identity_ca.cert.pem"),
        ca1_cert.to_pem().unwrap(),
    )
    .unwrap();
    let wrong_cn = make_leaf(&ca1_key, &ca1_cert, "/other", "qaxon", -1, 30);
    std::fs::write(
        keystore_root.join("enclaves/talker/cert.pem"),
        wrong_cn.1.to_pem().unwrap(),
    )
    .unwrap();
    std::fs::write(
        keystore_root.join("enclaves/talker/key.pem"),
        wrong_cn.0.private_key_to_pem_pkcs8().unwrap(),
    )
    .unwrap();
    clear_tls_env();
    std::env::set_var("ROS_SECURITY_KEYSTORE", &keystore_root);
    std::env::set_var("QAXON_TLS_ENCLAVE", "/talker");
    assert!(
        TlsCredentials::from_env(None).is_err(),
        "keystore certificate CN must match the selected enclave"
    );
    let right_cn = make_leaf(&ca1_key, &ca1_cert, "/talker", "qaxon", -1, 30);
    std::fs::write(
        keystore_root.join("enclaves/talker/cert.pem"),
        right_cn.1.to_pem().unwrap(),
    )
    .unwrap();
    std::fs::write(
        keystore_root.join("enclaves/talker/key.pem"),
        right_cn.0.private_key_to_pem_pkcs8().unwrap(),
    )
    .unwrap();
    assert!(TlsCredentials::from_env(None).is_ok());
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

    // CRL enforcement: valid CRLs cover the CA-signed chain; revoked peer,
    // expired CRL, and a CRL from an unrelated CA all fail closed.
    let (ca1_cert_path, ca1_key_path) = write_ca_pem(root, "ca1", &ca1_key, &ca1_cert);
    let (ca2_cert_path, ca2_key_path) = write_ca_pem(root, "ca2", &ca2_key, &ca2_cert);
    let valid_crl = write_crl_file(
        root,
        "valid",
        &ca1_cert_path,
        &ca1_key_path,
        &srv_cert,
        false,
        false,
    );
    let revoked_srv_crl = write_crl_file(
        root,
        "revoked_srv",
        &ca1_cert_path,
        &ca1_key_path,
        &srv_cert,
        true,
        false,
    );
    let revoked_cli_crl = write_crl_file(
        root,
        "revoked_cli",
        &ca1_cert_path,
        &ca1_key_path,
        &cli_cert,
        true,
        false,
    );
    let expired_crl = write_crl_file(
        root,
        "expired",
        &ca1_cert_path,
        &ca1_key_path,
        &srv_cert,
        false,
        true,
    );
    let unrelated_crl = write_crl_file(
        root,
        "unrelated",
        &ca2_cert_path,
        &ca2_key_path,
        &other_cert,
        false,
        false,
    );

    let server_crl = build_quic_server_revocation(&server_valid, Some(&valid_crl), None).unwrap();
    let client_crl = build_quic_client_revocation(&client_valid, Some(&valid_crl), false).unwrap();
    assert!(
        runtime.block_on(quic_accepts(server_crl, client_crl, "qaxon")),
        "valid CRLs covering the chain must allow QUIC mTLS"
    );
    let tcp_server_crl =
        build_tcp_server_revocation(&server_valid, Some(&valid_crl), None).unwrap();
    let tcp_client_crl =
        build_tcp_client_revocation(&client_valid, Some(&valid_crl), false).unwrap();
    assert!(
        runtime.block_on(tcp_accepts(tcp_server_crl, tcp_client_crl, "qaxon")),
        "valid CRLs covering the chain must allow TCP/TLS"
    );

    let server_crl = build_quic_server_revocation(&server_valid, Some(&valid_crl), None).unwrap();
    let client_revoked =
        build_quic_client_revocation(&client_valid, Some(&revoked_srv_crl), false).unwrap();
    assert!(
        !runtime.block_on(quic_accepts(server_crl, client_revoked, "qaxon")),
        "a server certificate revoked by CRL must be rejected"
    );

    let server_revoked =
        build_quic_server_revocation(&server_valid, Some(&revoked_cli_crl), None).unwrap();
    let client_valid_crl =
        build_quic_client_revocation(&client_valid, Some(&valid_crl), false).unwrap();
    assert!(
        !runtime.block_on(quic_accepts(server_revoked, client_valid_crl, "qaxon")),
        "a client certificate revoked by CRL must be rejected"
    );

    let server_valid_crl =
        build_quic_server_revocation(&server_valid, Some(&valid_crl), None).unwrap();
    let client_expired =
        build_quic_client_revocation(&client_valid, Some(&expired_crl), false).unwrap();
    assert!(
        !runtime.block_on(quic_accepts(server_valid_crl, client_expired, "qaxon")),
        "an expired CRL must be rejected"
    );
    let server_valid_crl =
        build_quic_server_revocation(&server_valid, Some(&valid_crl), None).unwrap();
    let client_unrelated =
        build_quic_client_revocation(&client_valid, Some(&unrelated_crl), false).unwrap();
    assert!(
        !runtime.block_on(quic_accepts(server_valid_crl, client_unrelated, "qaxon")),
        "a CRL from an unrelated CA does not cover the peer chain"
    );

    // Delta CRL handling: base + delta is accepted when clean, rejects a
    // serial revoked only in the delta, and rejects a delta without a base.
    let (delta_ok_key, delta_ok_cert) =
        make_leaf(&ca1_key, &ca1_cert, "qaxon-delta-ok", "qaxon", -1, 30);
    let delta_ok_files = write_cert_pair(root, "delta_ok", &delta_ok_key, &delta_ok_cert);
    let (delta_ok_base, delta_ok_delta) = write_delta_crl_bundle(
        root,
        "delta_ok",
        &ca1_cert_path,
        &ca1_key_path,
        &delta_ok_cert,
        false,
        1,
        2,
    );
    let delta_ok_bundle = root.join("delta_ok_bundle.crl.pem");
    std::fs::write(
        &delta_ok_bundle,
        [
            std::fs::read(&delta_ok_base).unwrap(),
            std::fs::read(&delta_ok_delta).unwrap(),
        ]
        .concat(),
    )
    .unwrap();
    let delta_ok_side = Side {
        ca: Some(&ca1_path),
        files: &delta_ok_files,
        pin: None,
        server_name: None,
    };
    let delta_ok_server = build_quic_server_revocation(&delta_ok_side, None, None).unwrap();
    let delta_ok_client =
        build_quic_client_revocation(&client_valid, Some(&delta_ok_bundle), false).unwrap();
    assert!(
        runtime.block_on(quic_accepts(delta_ok_server, delta_ok_client, "qaxon")),
        "a valid base + delta CRL bundle must allow the handshake"
    );

    let (delta_bad_key, delta_bad_cert) =
        make_leaf(&ca1_key, &ca1_cert, "qaxon-delta-bad", "qaxon", -1, 30);
    let delta_bad_files = write_cert_pair(root, "delta_bad", &delta_bad_key, &delta_bad_cert);
    let (delta_bad_base, delta_bad_delta) = write_delta_crl_bundle(
        root,
        "delta_bad",
        &ca1_cert_path,
        &ca1_key_path,
        &delta_bad_cert,
        true,
        1,
        2,
    );
    let delta_bad_bundle = root.join("delta_bad_bundle.crl.pem");
    std::fs::write(
        &delta_bad_bundle,
        [
            std::fs::read(&delta_bad_base).unwrap(),
            std::fs::read(&delta_bad_delta).unwrap(),
        ]
        .concat(),
    )
    .unwrap();
    let delta_bad_side = Side {
        ca: Some(&ca1_path),
        files: &delta_bad_files,
        pin: None,
        server_name: None,
    };
    let delta_bad_server = build_quic_server_revocation(&delta_bad_side, None, None).unwrap();
    let delta_bad_client =
        build_quic_client_revocation(&client_valid, Some(&delta_bad_bundle), false).unwrap();
    assert!(
        !runtime.block_on(quic_accepts(delta_bad_server, delta_bad_client, "qaxon")),
        "a certificate revoked by the delta CRL must be rejected"
    );
    let delta_only_server = build_quic_server_revocation(&delta_bad_side, None, None).unwrap();
    let delta_only_client =
        build_quic_client_revocation(&client_valid, Some(&delta_bad_delta), false).unwrap();
    assert!(
        !runtime.block_on(quic_accepts(delta_only_server, delta_only_client, "qaxon")),
        "a delta CRL without its complete base CRL must fail closed"
    );

    // OCSP stapling and the client-side requirement flag.
    let good_ocsp = write_ocsp_file(
        root,
        "srv_good",
        &ca1_cert_path,
        &ca1_key_path,
        &srv.cert,
        &srv_cert,
        false,
    );
    let revoked_ocsp = write_ocsp_file(
        root,
        "srv_revoked",
        &ca1_cert_path,
        &ca1_key_path,
        &srv.cert,
        &srv_cert,
        true,
    );
    let tampered_ocsp = root.join("srv_tampered.ocsp.der");
    let mut ocsp_bytes = std::fs::read(&good_ocsp).unwrap();
    ocsp_bytes[0] ^= 0x01;
    std::fs::write(&tampered_ocsp, &ocsp_bytes).unwrap();
    assert!(
        build_quic_server_revocation(&server_valid, None, Some(&tampered_ocsp)).is_err(),
        "a tampered stapled OCSP response must fail configuration validation"
    );
    assert!(
        build_quic_server_revocation(&server_valid, None, Some(&revoked_ocsp)).is_err(),
        "a revoked stapled OCSP response must fail configuration validation"
    );

    let server_ocsp =
        build_quic_server_revocation(&server_valid, Some(&valid_crl), Some(&good_ocsp)).unwrap();
    let client_require_ocsp =
        build_quic_client_revocation(&client_valid, Some(&valid_crl), true).unwrap();
    assert!(
        runtime.block_on(quic_accepts(server_ocsp, client_require_ocsp, "qaxon")),
        "a valid stapled OCSP response satisfies the client requirement"
    );
    let tcp_server_ocsp =
        build_tcp_server_revocation(&server_valid, Some(&valid_crl), Some(&good_ocsp)).unwrap();
    let tcp_client_require_ocsp =
        build_tcp_client_revocation(&client_valid, Some(&valid_crl), true).unwrap();
    assert!(
        runtime.block_on(tcp_accepts(
            tcp_server_ocsp,
            tcp_client_require_ocsp,
            "qaxon"
        )),
        "a valid stapled OCSP response satisfies the TCP/TLS client requirement"
    );
    let server_no_ocsp =
        build_quic_server_revocation(&server_valid, Some(&valid_crl), None).unwrap();
    let client_require_ocsp =
        build_quic_client_revocation(&client_valid, Some(&valid_crl), true).unwrap();
    assert!(
        !runtime.block_on(quic_accepts(server_no_ocsp, client_require_ocsp, "qaxon")),
        "a server without an OCSP staple must fail when the client requires OCSP"
    );

    // Online revocation: fetch CRL distribution points and AIA OCSP responses.
    let (http_base, routes) = spawn_revocation_http_server();
    let client_online = build_quic_client_online(&client_valid).unwrap();

    let crl_url = format!("{http_base}/crl");
    let (online_key, online_cert) = make_leaf_with_urls(
        &ca1_key,
        &ca1_cert,
        "qaxon-online-crl",
        "qaxon",
        -1,
        30,
        Some(&crl_url),
        None,
    );
    let online_files = write_cert_pair(root, "online_crl", &online_key, &online_cert);
    let online_valid_crl = write_crl_file(
        root,
        "online_valid",
        &ca1_cert_path,
        &ca1_key_path,
        &online_cert,
        false,
        false,
    );
    routes
        .lock()
        .unwrap()
        .insert("/crl".into(), std::fs::read(&online_valid_crl).unwrap());
    let online_crl_side = Side {
        ca: Some(&ca1_path),
        files: &online_files,
        pin: None,
        server_name: None,
    };
    let server_online_crl = build_quic_server_online(&online_crl_side).unwrap();
    assert!(
        runtime.block_on(quic_accepts(
            server_online_crl,
            client_online.clone(),
            "qaxon"
        )),
        "online CRL distribution-point fetch must accept a non-revoked chain"
    );

    let revoked_url = format!("{http_base}/crl_revoked");
    let (revoked_key, revoked_cert) = make_leaf_with_urls(
        &ca1_key,
        &ca1_cert,
        "qaxon-online-revoked",
        "qaxon",
        -1,
        30,
        Some(&revoked_url),
        None,
    );
    let revoked_files = write_cert_pair(root, "online_revoked_srv", &revoked_key, &revoked_cert);
    let online_revoked_crl = write_crl_file(
        root,
        "online_revoked",
        &ca1_cert_path,
        &ca1_key_path,
        &revoked_cert,
        true,
        false,
    );
    routes.lock().unwrap().insert(
        "/crl_revoked".into(),
        std::fs::read(&online_revoked_crl).unwrap(),
    );
    let online_revoked_side = Side {
        ca: Some(&ca1_path),
        files: &revoked_files,
        pin: None,
        server_name: None,
    };
    let server_online_revoked = build_quic_server_online(&online_revoked_side).unwrap();
    assert!(
        !runtime.block_on(quic_accepts(
            server_online_revoked,
            client_online.clone(),
            "qaxon"
        )),
        "online CRL fetch must reject a revoked certificate"
    );

    let ocsp_url = format!("{http_base}/ocsp");
    let (ocsp_online_key, ocsp_online_cert) = make_leaf_with_urls(
        &ca1_key,
        &ca1_cert,
        "qaxon-online-ocsp",
        "qaxon",
        -1,
        30,
        None,
        Some(&ocsp_url),
    );
    let ocsp_online_files =
        write_cert_pair(root, "online_ocsp_srv", &ocsp_online_key, &ocsp_online_cert);
    let online_ocsp_response = write_ocsp_file(
        root,
        "online_ocsp",
        &ca1_cert_path,
        &ca1_key_path,
        &ocsp_online_files.cert,
        &ocsp_online_cert,
        false,
    );
    routes.lock().unwrap().insert(
        "/ocsp".into(),
        std::fs::read(&online_ocsp_response).unwrap(),
    );
    let online_ocsp_side = Side {
        ca: Some(&ca1_path),
        files: &ocsp_online_files,
        pin: None,
        server_name: None,
    };
    let server_online_ocsp = build_quic_server_online(&online_ocsp_side).unwrap();
    assert!(
        runtime.block_on(quic_accepts(
            server_online_ocsp,
            client_online.clone(),
            "qaxon"
        )),
        "online AIA OCSP fetch must accept a GOOD certificate"
    );

    let server_no_material = build_quic_server_revocation(&server_valid, None, None).unwrap();
    assert!(
        !runtime.block_on(quic_accepts(server_no_material, client_online, "qaxon")),
        "online revocation mode must fail closed without CRL/OCSP material"
    );

    // OCSP responder hosting: the client fetches from the hosted responder via
    // the server certificate AIA OCSP URL and rejects once the CA index marks
    // the leaf revoked.
    let responder_dir = root.join("responder_test");
    std::fs::create_dir_all(&responder_dir).unwrap();
    let responder_index = responder_dir.join("index.txt");
    std::fs::write(&responder_index, b"").unwrap();
    std::env::set_var("QAXON_OCSP_RESPONDER_LISTEN", "127.0.0.1:1");
    std::env::set_var("QAXON_OCSP_RESPONDER_DISABLE", "1");
    assert!(
        qaxon_core::ocsp_responder::spawn_from_env()
            .unwrap()
            .is_none(),
        "daemon-spawned broker must not bind the daemon's OCSP responder"
    );
    std::env::remove_var("QAXON_OCSP_RESPONDER_DISABLE");
    std::env::remove_var("QAXON_OCSP_RESPONDER_LISTEN");
    let responder_config = OcspResponderConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        ca_cert: ca1_cert_path.clone(),
        responder_cert: ca1_cert_path.clone(),
        responder_key: ca1_key_path.clone(),
        index_file: responder_index.clone(),
        chain_cert: None,
        cache_secs: 0,
        tls_cert: None,
        tls_key: None,
        tls_client_ca: None,
        auth_token_file: None,
        rate_limit_per_min: 120,
    };
    let (responder_addr, _responder_handle) = spawn_ocsp_responder(responder_config).unwrap();
    let responder_url = format!("http://{responder_addr}/");
    let (responder_leaf_key, responder_leaf_cert) = make_leaf_with_urls(
        &ca1_key,
        &ca1_cert,
        "qaxon-hosted-ocsp",
        "qaxon",
        -1,
        30,
        None,
        Some(&responder_url),
    );
    let responder_leaf_files = write_cert_pair(
        root,
        "hosted_ocsp_srv",
        &responder_leaf_key,
        &responder_leaf_cert,
    );
    write_ocsp_index_file(&responder_index, &responder_leaf_cert, false);
    clear_revocation_fetch_cache();
    let responder_client = build_quic_client_online(&client_valid).unwrap();
    let responder_side = Side {
        ca: Some(&ca1_path),
        files: &responder_leaf_files,
        pin: None,
        server_name: None,
    };
    let responder_server = build_quic_server_revocation(&responder_side, None, None).unwrap();
    assert!(
        runtime.block_on(quic_accepts(
            responder_server,
            responder_client.clone(),
            "qaxon"
        )),
        "hosted OCSP responder must serve a GOOD response over AIA"
    );
    write_ocsp_index_file(&responder_index, &responder_leaf_cert, true);
    clear_revocation_fetch_cache();
    let responder_server_revoked =
        build_quic_server_revocation(&responder_side, None, None).unwrap();
    assert!(
        !runtime.block_on(quic_accepts(
            responder_server_revoked,
            responder_client,
            "qaxon"
        )),
        "hosted OCSP responder must report REVOKED and fail the handshake"
    );
    // HTTPS + bearer-token auth on the hosted responder, with the server TLS
    // certificate validated by the QAXON TLS client configuration.
    let (ocsp_tls_key, ocsp_tls_cert) =
        make_leaf(&ca1_key, &ca1_cert, "qaxon-ocsp-tls", "qaxon", -1, 30);
    let ocsp_tls_files = write_cert_pair(root, "ocsp_tls", &ocsp_tls_key, &ocsp_tls_cert);
    let ocsp_tls_index = responder_dir.join("index_tls.txt");
    std::fs::write(&ocsp_tls_index, b"").unwrap();
    write_ocsp_index_file(&ocsp_tls_index, &ocsp_tls_cert, false);
    let ocsp_token = root.join("ocsp_token");
    std::fs::write(&ocsp_token, b"supersecret-token\n").unwrap();
    std::fs::set_permissions(&ocsp_token, std::fs::Permissions::from_mode(0o600)).unwrap();
    let tls_responder_config = OcspResponderConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        ca_cert: ca1_cert_path.clone(),
        responder_cert: ca1_cert_path.clone(),
        responder_key: ca1_key_path.clone(),
        index_file: ocsp_tls_index.clone(),
        chain_cert: None,
        cache_secs: 0,
        tls_cert: Some(ocsp_tls_files.cert.clone()),
        tls_key: Some(ocsp_tls_files.key.clone()),
        tls_client_ca: Some(ca1_cert_path.clone()),
        auth_token_file: Some(ocsp_token.clone()),
        rate_limit_per_min: 120,
    };
    let (tls_responder_addr, tls_responder_handle) =
        spawn_ocsp_responder(tls_responder_config).unwrap();
    let ocsp_req_path = responder_dir.join("tls_req.der");
    let ocsp_req_status = Command::new("openssl")
        .args([
            "ocsp",
            "-issuer",
            ca1_cert_path.to_str().unwrap(),
            "-cert",
            ocsp_tls_files.cert.to_str().unwrap(),
            "-reqout",
            ocsp_req_path.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(ocsp_req_status.success());
    let ocsp_request = std::fs::read(&ocsp_req_path).unwrap();
    apply_env(&client_valid);
    let ocsp_client_cfg =
        qaxon_core::quic_transport::configure_tcp_client_for_daemon(None).unwrap();
    clear_tls_env();
    let send_https_ocsp = |authorized: bool| {
        let request = ocsp_request.clone();
        let client_cfg = ocsp_client_cfg.clone();
        async move {
            let tcp = tokio::net::TcpStream::connect(tls_responder_addr)
                .await
                .unwrap();
            let connector = tokio_rustls::TlsConnector::from(client_cfg);
            let mut stream = connector
                .connect(ServerName::try_from("qaxon").unwrap(), tcp)
                .await
                .unwrap();
            let auth = if authorized {
                "Authorization: Bearer supersecret-token\r\n"
            } else {
                ""
            };
            let header = format!(
                "POST / HTTP/1.1\r\nHost: qaxon\r\nContent-Type: application/ocsp-request\r\nContent-Length: {}\r\n{auth}Connection: close\r\n\r\n",
                request.len()
            );
            stream.write_all(header.as_bytes()).await.unwrap();
            stream.write_all(&request).await.unwrap();
            stream.flush().await.unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await.unwrap();
            String::from_utf8_lossy(&response).to_string()
        }
    };
    let authorized_response = runtime.block_on(send_https_ocsp(true));
    assert!(
        authorized_response.starts_with("HTTP/1.1 200 OK")
            && authorized_response.contains("application/ocsp-response"),
        "authenticated HTTPS OCSP request failed: {authorized_response}"
    );
    let unauthorized_response = runtime.block_on(send_https_ocsp(false));
    assert!(
        unauthorized_response.starts_with("HTTP/1.1 401 Unauthorized"),
        "unauthenticated HTTPS OCSP request must fail closed: {unauthorized_response}"
    );
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls_pki_types::CertificateDer::from(
            ca1_cert.to_der().unwrap(),
        ))
        .unwrap();
    let no_client_cfg = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let rejected_without_client_cert = runtime.block_on(async move {
        let tcp = match tokio::net::TcpStream::connect(tls_responder_addr).await {
            Ok(tcp) => tcp,
            Err(_) => return true,
        };
        let connector = tokio_rustls::TlsConnector::from(no_client_cfg);
        match connector
            .connect(ServerName::try_from("qaxon").unwrap(), tcp)
            .await
        {
            Err(_) => true,
            Ok(mut stream) => {
                let _ = stream
                    .write_all(b"GET / HTTP/1.1\r\nHost: qaxon\r\n\r\n")
                    .await;
                let mut buf = [0u8; 256];
                !matches!(stream.read(&mut buf).await, Ok(n) if n > 0)
            }
        }
    });
    assert!(
        rejected_without_client_cert,
        "OCSP responder mTLS must reject a client without a certificate"
    );
    // Reload the HTTPS responder certificate/key in place; new handshakes use
    // the replacement certificate.
    let (ocsp_tls_key2, ocsp_tls_cert2) =
        make_leaf(&ca1_key, &ca1_cert, "qaxon-ocsp-tls2", "qaxon", -1, 30);
    std::fs::write(&ocsp_tls_files.cert, ocsp_tls_cert2.to_pem().unwrap()).unwrap();
    std::fs::write(
        &ocsp_tls_files.key,
        ocsp_tls_key2.private_key_to_pem_pkcs8().unwrap(),
    )
    .unwrap();
    std::fs::set_permissions(&ocsp_tls_files.key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let reloaded_response = runtime.block_on(send_https_ocsp(true));
    assert!(
        reloaded_response.starts_with("HTTP/1.1 200 OK"),
        "reloaded HTTPS OCSP responder certificate failed: {reloaded_response}"
    );
    drop(tls_responder_handle);

    // OCSP responder cache invalidates when the responder signing certificate
    // and key rotate, while serving the same request from cache in between.
    let (signer1_key, signer1_cert) =
        make_ocsp_signer_cert(&ca1_key, &ca1_cert, "qaxon-ocsp-signer-1");
    let signer1 = write_cert_pair(root, "ocsp_signer_rotate", &signer1_key, &signer1_cert);
    let cache_index = responder_dir.join("index_cache.txt");
    write_ocsp_index_file(&cache_index, &ocsp_tls_cert, false);
    let cache_config = OcspResponderConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        ca_cert: ca1_cert_path.clone(),
        responder_cert: signer1.cert.clone(),
        responder_key: signer1.key.clone(),
        index_file: cache_index.clone(),
        chain_cert: None,
        cache_secs: 60,
        tls_cert: None,
        tls_key: None,
        tls_client_ca: None,
        auth_token_file: None,
        rate_limit_per_min: 120,
    };
    let (cache_addr, cache_handle) = spawn_ocsp_responder(cache_config).unwrap();
    let first = send_plain_ocsp_request(cache_addr, &ocsp_request);
    assert!(
        http_response_head(&first).starts_with("HTTP/1.1 200 OK"),
        "in-process delegated OCSP responder failed: {}",
        http_response_head(&first)
    );
    let second = send_plain_ocsp_request(cache_addr, &ocsp_request);
    assert_eq!(
        http_response_body(&first),
        http_response_body(&second),
        "identical OCSP requests within the cache TTL should be served from cache"
    );
    let (signer2_key, signer2_cert) =
        make_ocsp_signer_cert(&ca1_key, &ca1_cert, "qaxon-ocsp-signer-2");
    std::fs::write(&signer1.cert, signer2_cert.to_pem().unwrap()).unwrap();
    std::fs::write(
        &signer1.key,
        signer2_key.private_key_to_pem_pkcs8().unwrap(),
    )
    .unwrap();
    std::fs::set_permissions(&signer1.key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let rotated = send_plain_ocsp_request(cache_addr, &ocsp_request);
    assert!(
        http_response_head(&rotated).starts_with("HTTP/1.1 200 OK"),
        "rotated OCSP responder signer failed: {}",
        http_response_head(&rotated)
    );
    assert_ne!(
        http_response_body(&first),
        http_response_body(&rotated),
        "responder certificate/key rotation must invalidate cached OCSP responses"
    );
    let rotated_resp_path = responder_dir.join("rotated_resp.der");
    std::fs::write(&rotated_resp_path, http_response_body(&rotated)).unwrap();
    let verify_output = Command::new("openssl")
        .args([
            "ocsp",
            "-respin",
            rotated_resp_path.to_str().unwrap(),
            "-reqin",
            ocsp_req_path.to_str().unwrap(),
            "-CAfile",
            ca1_cert_path.to_str().unwrap(),
            "-verify_other",
            ca1_cert_path.to_str().unwrap(),
            "-no_nonce",
        ])
        .output()
        .unwrap();
    let verify_text = format!(
        "{}{}",
        String::from_utf8_lossy(&verify_output.stdout),
        String::from_utf8_lossy(&verify_output.stderr)
    );
    assert!(
        verify_output.status.success() && verify_text.contains("Response verify OK"),
        "rotated OCSP response must verify under the new delegated signer: {verify_text}"
    );
    // Malformed rotated key material must fail closed instead of serving stale cache.
    std::fs::write(&signer1.key, b"not-a-private-key").unwrap();
    let malformed = send_plain_ocsp_request(cache_addr, &ocsp_request);
    assert!(
        http_response_head(&malformed).starts_with("HTTP/1.1 500 Internal Server Error"),
        "malformed rotated OCSP signer key must fail closed: {}",
        http_response_head(&malformed)
    );
    drop(cache_handle);

    // Per-client OCSP rate limiting rejects requests beyond the configured
    // one-minute window budget.
    let rate_config = OcspResponderConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        ca_cert: ca1_cert_path.clone(),
        responder_cert: ca1_cert_path.clone(),
        responder_key: ca1_key_path.clone(),
        index_file: ocsp_tls_index.clone(),
        chain_cert: None,
        cache_secs: 60,
        tls_cert: None,
        tls_key: None,
        tls_client_ca: None,
        auth_token_file: None,
        rate_limit_per_min: 2,
    };
    let (rate_addr, rate_handle) = spawn_ocsp_responder(rate_config).unwrap();
    for attempt in 0..2 {
        let response = send_plain_ocsp_request(rate_addr, &ocsp_request);
        assert!(
            http_response_head(&response).starts_with("HTTP/1.1 200 OK"),
            "OCSP request {attempt} within rate limit failed: {}",
            http_response_head(&response)
        );
    }
    let limited = send_plain_ocsp_request(rate_addr, &ocsp_request);
    let limited_head = http_response_head(&limited);
    assert!(
        limited_head.starts_with("HTTP/1.1 429 Too Many Requests")
            && limited_head.contains("Retry-After: 60"),
        "OCSP responder must enforce a per-client rate limit: {limited_head}"
    );
    drop(rate_handle);

    // Online revocation over a private HTTPS CRL responder: trust comes from
    // the configured QAXON_TLS_CA_FILE and optional mTLS client credentials.
    let https_listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    https_listener.set_nonblocking(true).unwrap();
    let https_port = https_listener.local_addr().unwrap().port();
    let https_crl_url = format!("https://localhost:{https_port}/crl");
    let (https_leaf_key, https_leaf_cert) = make_leaf_with_urls(
        &ca1_key,
        &ca1_cert,
        "qaxon-https-crl-leaf",
        "qaxon",
        -1,
        30,
        Some(&https_crl_url),
        None,
    );
    let https_leaf_files =
        write_cert_pair(root, "https_crl_leaf", &https_leaf_key, &https_leaf_cert);
    let https_valid_crl = write_crl_file(
        root,
        "https_online_valid",
        &ca1_cert_path,
        &ca1_key_path,
        &https_leaf_cert,
        false,
        false,
    );
    let https_crl_bytes = std::fs::read(&https_valid_crl).unwrap();
    let (https_srv_key, https_srv_cert) = make_leaf(
        &ca1_key,
        &ca1_cert,
        "qaxon-https-crl-server",
        "localhost",
        -1,
        30,
    );
    let https_srv_files = write_cert_pair(root, "https_crl_srv", &https_srv_key, &https_srv_cert);
    let https_srv_side = Side {
        ca: Some(&ca1_path),
        files: &https_srv_files,
        pin: None,
        server_name: None,
    };
    apply_env(&https_srv_side);
    let (dummy_cert, dummy_key) = qaxon_core::quic_transport::generate_self_signed_certs();
    let https_tls =
        qaxon_core::quic_transport::configure_tcp_server(dummy_cert, dummy_key).unwrap();
    clear_tls_env();
    let https_crl_server = runtime.spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(https_tls);
        let listener = tokio::net::TcpListener::from_std(https_listener).unwrap();
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let crl = https_crl_bytes.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut request = Vec::new();
                let mut chunk = [0u8; 4096];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    match tls.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => request.extend_from_slice(&chunk[..n]),
                    }
                    if request.len() > 64 * 1024 {
                        return;
                    }
                }
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    crl.len()
                );
                let _ = tls.write_all(header.as_bytes()).await;
                let _ = tls.write_all(&crl).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    let https_online_side = Side {
        ca: Some(&ca1_path),
        files: &https_leaf_files,
        pin: None,
        server_name: None,
    };
    let https_server = build_quic_server_online(&https_online_side).unwrap();
    apply_env_full(&client_valid, None, None, false, true);
    std::env::set_var("QAXON_TLS_REVOCATION_ALLOW_PRIVATE", "1");
    let https_client_cfg = qaxon_core::quic_transport::configure_client_for_daemon(None).unwrap();
    clear_tls_env();
    std::env::set_var("QAXON_TLS_CA_FILE", &ca1_path);
    std::env::set_var("QAXON_TLS_REVOCATION_ALLOW_PRIVATE", "1");
    std::env::set_var("QAXON_TLS_REVOCATION_CLIENT_CERT_FILE", &cli.cert);
    std::env::set_var("QAXON_TLS_REVOCATION_CLIENT_KEY_FILE", &cli.key);
    clear_revocation_fetch_cache();
    let https_authorized = runtime.block_on(quic_accepts(
        https_server.clone(),
        https_client_cfg.clone(),
        "qaxon",
    ));
    clear_revocation_fetch_cache();
    assert!(
        https_authorized,
        "online CRL fetch from a private HTTPS responder must trust QAXON_TLS_CA_FILE and present the mTLS client identity"
    );
    // Missing revocation client identity must fail the mTLS responder fetch closed.
    std::env::remove_var("QAXON_TLS_REVOCATION_CLIENT_CERT_FILE");
    std::env::remove_var("QAXON_TLS_REVOCATION_CLIENT_KEY_FILE");
    clear_revocation_fetch_cache();
    assert!(
        !runtime.block_on(quic_accepts(
            https_server.clone(),
            https_client_cfg.clone(),
            "qaxon"
        )),
        "HTTPS revocation fetch without required client credentials must fail closed"
    );
    clear_revocation_fetch_cache();
    // Missing custom CA trust must fail closed instead of trusting a private CA.
    std::env::set_var("QAXON_TLS_REVOCATION_CLIENT_CERT_FILE", &cli.cert);
    std::env::set_var("QAXON_TLS_REVOCATION_CLIENT_KEY_FILE", &cli.key);
    std::env::remove_var("QAXON_TLS_CA_FILE");
    clear_revocation_fetch_cache();
    assert!(
        !runtime.block_on(quic_accepts(https_server, https_client_cfg, "qaxon")),
        "HTTPS revocation fetch without QAXON_TLS_CA_FILE must not trust a private responder"
    );
    clear_revocation_fetch_cache();
    clear_tls_env();
    https_crl_server.abort();

    // Push revocation updates: a signed CRL push is accepted only from a
    // trusted TLS identity, applies to unconfigured CRL handshakes, and is
    // persisted to QAXON_REVOCATION_PUSH_FILE for other local processes.
    let push_file = root.join("pushed_revocations.bin");
    let push_sender_id =
        daemon_id_from_certificate_fingerprint(cli_cert.to_der().unwrap().as_slice());
    let _ = std::fs::remove_file(&push_file);
    clear_pushed_revocations();
    apply_env(&client_valid);
    let good_push =
        encode_revocation_push(push_sender_id, 1, &std::fs::read(&valid_crl).unwrap()).unwrap();
    let revoked_push =
        encode_revocation_push(push_sender_id, 1, &std::fs::read(&revoked_srv_crl).unwrap())
            .unwrap();
    let mut tampered_push = good_push.clone();
    let last = tampered_push.len() - 1;
    tampered_push[last] ^= 0x40;
    clear_tls_env();
    apply_env(&server_valid);
    assert!(
        verify_revocation_push(&tampered_push, Some(push_sender_id)).is_err(),
        "tampered revocation push must be rejected"
    );
    assert!(
        verify_revocation_push(&good_push, Some(push_sender_id ^ 1)).is_err(),
        "revocation push sender id mismatch must be rejected"
    );
    std::env::set_var("QAXON_REVOCATION_PUSH_FILE", &push_file);
    let applied = apply_revocation_push(&good_push, Some(push_sender_id)).unwrap();
    assert_eq!(applied.kind, 1);
    assert_eq!(
        applied.request_id,
        qaxon_core::security_config::revocation_push_request_id(&good_push).unwrap()
    );
    clear_tls_env();
    let push_server = build_quic_server(&server_valid);
    let push_client = build_quic_client(&client_valid);
    assert!(
        runtime.block_on(quic_accepts(push_server, push_client, "qaxon")),
        "a valid pushed CRL must allow a clean handshake"
    );
    clear_pushed_revocations();
    // File-backed pushes are authenticated again when loaded; supply the same
    // TLS trust profile that verified the original network push.
    let file_server = build_quic_server(&server_valid);
    let file_client = build_quic_client(&client_valid);
    apply_env(&server_valid);
    std::env::set_var("QAXON_REVOCATION_PUSH_FILE", &push_file);
    let file_clean_ok = runtime.block_on(quic_accepts(file_server, file_client, "qaxon"));
    clear_tls_env();
    assert!(
        file_clean_ok,
        "the authenticated push file must keep the clean CRL effective after clearing in-memory state"
    );
    // Tampering with the durable push file must fail closed.
    let mut tampered_file = std::fs::read(&push_file).unwrap();
    let tampered_last = tampered_file.len() - 1;
    tampered_file[tampered_last] ^= 0x01;
    std::fs::write(&push_file, &tampered_file).unwrap();
    let tamper_server = build_quic_server(&server_valid);
    let tamper_client = build_quic_client(&client_valid);
    apply_env(&server_valid);
    std::env::set_var("QAXON_REVOCATION_PUSH_FILE", &push_file);
    let tampered_file_ok = runtime.block_on(quic_accepts(tamper_server, tamper_client, "qaxon"));
    clear_tls_env();
    assert!(
        !tampered_file_ok,
        "a tampered durable revocation push file must fail the handshake closed"
    );
    // Legacy unauthenticated file format versions are rejected.
    std::fs::write(&push_file, b"QXRPF001\x00\x00").unwrap();
    let legacy_file_server = build_quic_server(&server_valid);
    let legacy_file_client = build_quic_client(&client_valid);
    apply_env(&server_valid);
    std::env::set_var("QAXON_REVOCATION_PUSH_FILE", &push_file);
    let legacy_file_ok = runtime.block_on(quic_accepts(
        legacy_file_server,
        legacy_file_client,
        "qaxon",
    ));
    clear_tls_env();
    assert!(
        !legacy_file_ok,
        "legacy unauthenticated push files must be rejected fail-closed"
    );
    let _ = std::fs::remove_file(&push_file);
    apply_env(&server_valid);
    apply_revocation_push(&revoked_push, Some(push_sender_id)).unwrap();
    clear_tls_env();
    let revoked_server = build_quic_server(&server_valid);
    let revoked_client = build_quic_client(&client_valid);
    apply_env(&server_valid);
    std::env::set_var("QAXON_REVOCATION_PUSH_FILE", &push_file);
    let revoked_file_ok = runtime.block_on(quic_accepts(revoked_server, revoked_client, "qaxon"));
    clear_tls_env();
    assert!(
        !revoked_file_ok,
        "a pushed CRL revoking the server must reject the handshake via the push file"
    );
    clear_pushed_revocations();
    let _ = std::fs::remove_file(&push_file);
    std::env::remove_var("QAXON_REVOCATION_PUSH_FILE");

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
    runtime.block_on(broker_reload_closes_active_link(
        &server_valid,
        &client_valid,
        server_id,
        client_id,
        &valid_crl,
    ));
    runtime.block_on(broker_periodic_reauth_closes_link(
        &server_valid,
        &client_valid,
        server_id,
        client_id,
    ));

    // Authenticated UDP discovery HELLO: a TLS-signed HELLO verifies the chain,
    // binds the certificate fingerprint to the claimed daemon id, and rejects
    // tampered or unsigned HELLOs when mTLS is configured.
    let hello = HelloDaemon {
        daemon_id: server_id,
        quic_port: 7402,
        domains: vec![0],
        generation: 7,
        qkd_sae_id: None,
        security_mode: SecurityMode::Classic,
        gateway_version: 7,
        broker_port: 48000,
        bulk_port: 48001,
        transport: BrokerTransport::Quic,
    };
    apply_env(&server_valid);
    let signed_hello = encode_hello_daemon_authenticated(&hello);
    assert_ne!(
        signed_hello.len(),
        qaxon_core::daemon::peer_discovery::encode_hello_daemon(&hello).len()
    );
    let verifier = HelloAuthVerifier {
        local_daemon_id: client_id,
        security_mode: SecurityMode::Classic,
        require_tls_auth: true,
    };
    assert_eq!(
        verify_hello_packet(&signed_hello, &verifier).unwrap(),
        hello
    );
    clear_tls_env();

    // OCSP-required HELLOs carry and validate the signer's staple; a verifier
    // with QAXON_TLS_REQUIRE_OCSP=1 rejects a signed HELLO without one.
    apply_env_with_revocation(&server_valid, Some(&valid_crl), Some(&good_ocsp), true);
    let ocsp_signed_hello = encode_hello_daemon_authenticated(&hello);
    assert_eq!(
        verify_hello_packet(&ocsp_signed_hello, &verifier).unwrap(),
        hello
    );
    clear_tls_env();
    apply_env_with_revocation(&server_valid, Some(&valid_crl), None, true);
    let no_ocsp_signed_hello = encode_hello_daemon_authenticated(&hello);
    assert!(
        verify_hello_packet(&no_ocsp_signed_hello, &verifier).is_err(),
        "an OCSP-required verifier must reject a signed HELLO without a staple"
    );
    clear_tls_env();

    // Legacy compatibility mode emits the kind-1 signed HELLO so older peers
    // that do not understand kind-3 OCSP trailers can still discover this node.
    apply_env_with_revocation(&server_valid, Some(&valid_crl), Some(&good_ocsp), false);
    std::env::set_var("QAXON_TLS_HELLO_LEGACY_COMPAT", "1");
    let legacy_signed_hello = encode_hello_daemon_authenticated(&hello);
    let decoded_legacy = decode_hello_daemon_auth(&legacy_signed_hello).unwrap();
    assert!(matches!(
        decoded_legacy.auth,
        HelloAuth::Tls { ref ocsp_response, .. } if ocsp_response.is_empty()
    ));
    assert_eq!(
        verify_hello_packet(&legacy_signed_hello, &verifier).unwrap(),
        hello
    );
    clear_tls_env();
    apply_env_with_revocation(&server_valid, Some(&valid_crl), Some(&good_ocsp), true);
    std::env::set_var("QAXON_TLS_HELLO_LEGACY_COMPAT", "1");
    let legacy_required_hello = encode_hello_daemon_authenticated(&hello);
    assert!(
        verify_hello_packet(&legacy_required_hello, &verifier).is_err(),
        "legacy compatibility mode cannot satisfy a verifier requiring OCSP"
    );
    clear_tls_env();

    apply_env(&server_valid);
    let mut tampered_hello = signed_hello.clone();
    tampered_hello[15] ^= 0x01;
    assert!(verify_hello_packet(&tampered_hello, &verifier).is_err());
    let unsigned_hello = qaxon_core::daemon::peer_discovery::encode_hello_daemon(&hello);
    assert!(verify_hello_packet(&unsigned_hello, &verifier).is_err());
    let mut wrong_id_hello = hello.clone();
    wrong_id_hello.daemon_id = client_id;
    let wrong_id_signed = encode_hello_daemon_authenticated(&wrong_id_hello);
    assert!(verify_hello_packet(&wrong_id_signed, &verifier).is_err());
    let relaxed = HelloAuthVerifier {
        require_tls_auth: false,
        ..verifier.clone()
    };
    assert!(verify_hello_packet(&unsigned_hello, &relaxed).is_ok());
    clear_tls_env();

    // Composite ML-DSA-65 signatures on discovery HELLOs and revocation
    // pushes: both the classical certificate signature and pinned ML-DSA
    // signature must verify, and QAXON_PQ_REQUIRE=1 rejects classical-only
    // messages.
    let (pq_priv_srv, pq_pub_srv) = qaxon_core::pq::generate_ml_dsa_65_keypair().unwrap();
    let (pq_priv_cli, pq_pub_cli) = qaxon_core::pq::generate_ml_dsa_65_keypair().unwrap();
    let pq_key_path = root.join("pq_srv.key");
    let pq_cli_key_path = root.join("pq_cli.key");
    let pq_trust_path = root.join("pq_trust.txt");
    std::fs::write(&pq_key_path, &pq_priv_srv).unwrap();
    std::fs::set_permissions(&pq_key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&pq_cli_key_path, &pq_priv_cli).unwrap();
    std::fs::set_permissions(&pq_cli_key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(
        &pq_trust_path,
        format!(
            "{}\n",
            qaxon_core::pq::trust_entry_line(server_id, &pq_pub_srv)
        ),
    )
    .unwrap();
    apply_env(&server_valid);
    std::env::set_var("QAXON_PQ_SIGNING_KEY_FILE", &pq_key_path);
    std::env::set_var("QAXON_PQ_TRUST_FILE", &pq_trust_path);
    let pq_hello = encode_hello_daemon_authenticated(&hello);
    let pq_decoded = decode_hello_daemon_auth(&pq_hello).unwrap();
    assert!(matches!(
        pq_decoded.auth,
        HelloAuth::Tls { ref pq_trailer, .. } if !pq_trailer.is_empty()
    ));
    assert_eq!(
        verify_hello_packet(&pq_hello, &verifier).unwrap(),
        hello,
        "composite classical + ML-DSA HELLO must verify"
    );
    let mut pq_tampered = pq_hello.clone();
    let pq_last = pq_tampered.len() - 1;
    pq_tampered[pq_last] ^= 0x01;
    assert!(
        verify_hello_packet(&pq_tampered, &verifier).is_err(),
        "tampered ML-DSA HELLO trailer must be rejected"
    );
    // A different pinned key for the claimed daemon id must reject the
    // embedded ML-DSA public key even when the ML-DSA signature is valid.
    std::fs::write(
        &pq_trust_path,
        format!(
            "{}\n",
            qaxon_core::pq::trust_entry_line(server_id, &pq_pub_cli)
        ),
    )
    .unwrap();
    assert!(
        verify_hello_packet(&pq_hello, &verifier).is_err(),
        "ML-DSA public key must match the pinned trust entry"
    );
    // ML-DSA key rollover: pinning two keys for one daemon accepts messages
    // signed by either until the old pin is removed.
    let (pq_priv_old, pq_pub_old) = qaxon_core::pq::generate_ml_dsa_65_keypair().unwrap();
    let pq_old_key_path = root.join("pq_srv_old.key");
    std::fs::write(&pq_old_key_path, &pq_priv_old).unwrap();
    std::fs::set_permissions(&pq_old_key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(
        &pq_trust_path,
        format!(
            "{}\n{}\n",
            qaxon_core::pq::trust_entry_line(server_id, &pq_pub_old),
            qaxon_core::pq::trust_entry_line(server_id, &pq_pub_srv)
        ),
    )
    .unwrap();
    assert!(
        verify_hello_packet(&pq_hello, &verifier).is_ok(),
        "new ML-DSA key must verify while old pin is also present"
    );
    std::env::set_var("QAXON_PQ_SIGNING_KEY_FILE", &pq_old_key_path);
    let old_key_hello = encode_hello_daemon_authenticated(&hello);
    assert!(
        verify_hello_packet(&old_key_hello, &verifier).is_ok(),
        "overlap pin must accept a HELLO signed with the old ML-DSA key"
    );
    std::env::set_var("QAXON_PQ_SIGNING_KEY_FILE", &pq_key_path);
    std::fs::write(
        &pq_trust_path,
        format!(
            "{}\n",
            qaxon_core::pq::trust_entry_line(server_id, &pq_pub_srv)
        ),
    )
    .unwrap();
    // Requiring PQ rejects a classical-only signed HELLO fail-closed.
    std::env::set_var("QAXON_PQ_REQUIRE", "1");
    std::env::remove_var("QAXON_PQ_SIGNING_KEY_FILE");
    let classical_only_hello = encode_hello_daemon_authenticated(&hello);
    assert!(
        verify_hello_packet(&classical_only_hello, &verifier).is_err(),
        "QAXON_PQ_REQUIRE=1 must reject a missing ML-DSA signature"
    );
    std::env::set_var("QAXON_PQ_SIGNING_KEY_FILE", &pq_key_path);
    assert!(verify_hello_packet(&pq_hello, &verifier).is_ok());
    // QKD bootstrap control datagrams use the same TLS/ML-DSA signed
    // envelope when TLS credentials are configured.
    let qkd_control = qaxon_core::qkd::encode_qkd_control(server_id, b"\x51control").unwrap();
    assert_eq!(
        qaxon_core::qkd::decode_qkd_control(&qkd_control).unwrap(),
        (b"\x51control".to_vec(), server_id)
    );
    let mut qkd_control_bad = qkd_control.clone();
    let qkd_last = qkd_control_bad.len() - 1;
    qkd_control_bad[qkd_last] ^= 0x01;
    assert!(qaxon_core::qkd::decode_qkd_control(&qkd_control_bad).is_err());
    // Composite revocation push uses the same pinned ML-DSA trust binding.
    let pq_push =
        encode_revocation_push(server_id, 1, &std::fs::read(&valid_crl).unwrap()).unwrap();
    assert!(
        verify_revocation_push(&pq_push, Some(server_id)).is_ok(),
        "composite ML-DSA revocation push must verify"
    );
    let mut pq_push_tampered = pq_push.clone();
    let pq_push_last = pq_push_tampered.len() - 1;
    pq_push_tampered[pq_push_last] ^= 0x01;
    assert!(
        verify_revocation_push(&pq_push_tampered, Some(server_id)).is_err(),
        "tampered composite revocation push must be rejected"
    );
    // Large composite pushes split into chunks that retain the ML-DSA trailer.
    let pq_large_payload: Vec<u8> = (0..70_000).map(|i| (i % 251) as u8).collect();
    let pq_large_push = encode_revocation_push(server_id, 1, &pq_large_payload).unwrap();
    let pq_chunks =
        qaxon_core::security_config::split_revocation_push_packets(&pq_large_push).unwrap();
    assert!(pq_chunks.len() > 1);
    let mut pq_reassembled = Vec::new();
    for chunk_packet in &pq_chunks {
        let chunk_len = u16::from_le_bytes([chunk_packet[33], chunk_packet[34]]) as usize;
        assert_eq!(
            chunk_packet[35 + chunk_len],
            3,
            "PQ-configured push chunks must carry the composite TLS auth kind"
        );
        let chunk = qaxon_core::security_config::verify_revocation_push_chunk(
            chunk_packet,
            Some(server_id),
        )
        .unwrap();
        assert_eq!(chunk.offset as usize, pq_reassembled.len());
        pq_reassembled.extend_from_slice(&chunk.data);
    }
    assert_eq!(pq_reassembled, pq_large_push);
    assert!(
        verify_revocation_push(&pq_reassembled, Some(server_id)).is_ok(),
        "reassembled composite push chunks must verify"
    );
    let mut pq_chunk_tampered = pq_chunks[0].clone();
    let pq_chunk_last = pq_chunk_tampered.len() - 1;
    pq_chunk_tampered[pq_chunk_last] ^= 0x40;
    assert!(
        qaxon_core::security_config::verify_revocation_push_chunk(
            &pq_chunk_tampered,
            Some(server_id)
        )
        .is_err(),
        "tampered composite ML-DSA push chunk trailer must be rejected"
    );
    clear_tls_env();
    let _ = pq_pub_cli;

    // Private-PKI enrollment and renewal: a CSR is signed by the CA, verified
    // against QAXON_PKI_CA_FILE, installed atomically (key 0600), and only
    // renewed when within QAXON_PKI_RENEW_BEFORE_SECS of expiry.
    let pki_dir = root.join("pki_test");
    std::fs::create_dir_all(&pki_dir).unwrap();
    let (pki_url, pki_requests) = spawn_pki_server(
        &ca1_cert_path,
        &ca1_key_path,
        30,
        Some("pki-secret-token".into()),
    );
    let token_path = pki_dir.join("token");
    std::fs::write(&token_path, b"pki-secret-token\n").unwrap();
    std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let pki_cert = pki_dir.join("host.crt");
    let pki_key = pki_dir.join("host.key");
    clear_tls_env();
    std::env::set_var("QAXON_PKI_ENROLL_URL", &pki_url);
    std::env::set_var("QAXON_PKI_ALLOW_INSECURE_HTTP", "1");
    std::env::set_var("QAXON_PKI_CA_FILE", &ca1_cert_path);
    std::env::set_var("QAXON_PKI_CERT_FILE", &pki_cert);
    std::env::set_var("QAXON_PKI_KEY_FILE", &pki_key);
    std::env::set_var("QAXON_PKI_TOKEN_FILE", &token_path);
    std::env::set_var("QAXON_PKI_SUBJECT_CN", "qaxon");
    std::env::set_var("QAXON_PKI_SAN_DNS", "qaxon");
    std::env::set_var("QAXON_PKI_RENEW_BEFORE_SECS", "60");
    assert!(
        qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap(),
        "missing host certificate must trigger enrollment"
    );
    assert_eq!(pki_requests.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(
        std::fs::metadata(&pki_key).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let enrolled_cert = X509::from_pem(&std::fs::read(&pki_cert).unwrap()).unwrap();
    let enrolled_serial = serial_hex(&enrolled_cert);
    assert_eq!(
        certificate_common_name(enrolled_cert.to_der().unwrap().as_slice()).as_deref(),
        Some("qaxon")
    );
    std::env::set_var("QAXON_TLS_CA_FILE", &ca1_cert_path);
    std::env::set_var("QAXON_TLS_CERT_FILE", &pki_cert);
    std::env::set_var("QAXON_TLS_KEY_FILE", &pki_key);
    assert!(
        TlsCredentials::from_env(None).unwrap().is_some(),
        "enrolled certificate/key must load through the TLS credential loader"
    );
    std::env::remove_var("QAXON_TLS_CA_FILE");
    std::env::remove_var("QAXON_TLS_CERT_FILE");
    std::env::remove_var("QAXON_TLS_KEY_FILE");
    assert!(
        !qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap(),
        "a fresh certificate outside the renewal window must not be re-enrolled"
    );
    assert_eq!(pki_requests.load(std::sync::atomic::Ordering::SeqCst), 1);
    // Certificate is valid for 30 days; request renewal with a >30-day
    // renewal window so renewal is deterministic without clock edges.
    let (pki_url_2, pki_requests_2) = spawn_pki_server(
        &ca1_cert_path,
        &ca1_key_path,
        30,
        Some("pki-secret-token".into()),
    );
    std::env::set_var("QAXON_PKI_ENROLL_URL", &pki_url_2);
    std::env::set_var("QAXON_PKI_RENEW_BEFORE_SECS", "2678400");
    // 2678400s = 31 days > 30-day cert lifetime, so renewal must happen.
    assert!(
        qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap(),
        "certificate inside the renewal window must renew"
    );
    assert_eq!(pki_requests_2.load(std::sync::atomic::Ordering::SeqCst), 1);
    let renewed_cert = X509::from_pem(&std::fs::read(&pki_cert).unwrap()).unwrap();
    assert_ne!(serial_hex(&renewed_cert), enrolled_serial);
    // Wrong CA signing must fail closed and leave the existing files intact.
    let (wrong_url, _) = spawn_pki_server(
        &ca2_cert_path,
        &ca2_key_path,
        30,
        Some("pki-secret-token".into()),
    );
    std::env::set_var("QAXON_PKI_ENROLL_URL", &wrong_url);
    let bad_cert = pki_dir.join("bad.crt");
    let bad_key = pki_dir.join("bad.key");
    std::env::set_var("QAXON_PKI_CERT_FILE", &bad_cert);
    std::env::set_var("QAXON_PKI_KEY_FILE", &bad_key);
    assert!(
        qaxon_core::pki::maybe_enroll_or_renew_from_env().is_err(),
        "a certificate signed by an unrelated CA must be rejected"
    );
    assert!(!bad_cert.exists() && !bad_key.exists());
    // SAN mismatch must fail closed even when chain/CN/key match.
    let (good_url_3, _) = spawn_pki_server(
        &ca1_cert_path,
        &ca1_key_path,
        30,
        Some("pki-secret-token".into()),
    );
    let san_cert = pki_dir.join("san_bad.crt");
    let san_key = pki_dir.join("san_bad.key");
    std::env::set_var("QAXON_PKI_ENROLL_URL", &good_url_3);
    std::env::set_var("QAXON_PKI_CERT_FILE", &san_cert);
    std::env::set_var("QAXON_PKI_KEY_FILE", &san_key);
    std::env::set_var("QAXON_PKI_SUBJECT_CN", "qaxon");
    std::env::set_var("QAXON_PKI_SAN_DNS", "wrong.example");
    assert!(
        qaxon_core::pki::maybe_enroll_or_renew_from_env().is_err(),
        "issued certificate missing a requested SAN must be rejected"
    );
    assert!(!san_cert.exists() && !san_key.exists());
    // Requested SAN IPs are carried in the CSR and verified in the issued cert.
    let ip_cert = pki_dir.join("ip_ok.crt");
    let ip_key = pki_dir.join("ip_ok.key");
    std::env::set_var("QAXON_PKI_CERT_FILE", &ip_cert);
    std::env::set_var("QAXON_PKI_KEY_FILE", &ip_key);
    std::env::set_var("QAXON_PKI_SAN_DNS", "qaxon");
    std::env::set_var("QAXON_PKI_SAN_IPS", "127.0.0.1");
    assert!(
        qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap(),
        "SAN IP request should enroll when the issued certificate contains it"
    );
    let ip_bad_cert = pki_dir.join("ip_bad.crt");
    let ip_bad_key = pki_dir.join("ip_bad.key");
    std::env::set_var("QAXON_PKI_CERT_FILE", &ip_bad_cert);
    std::env::set_var("QAXON_PKI_KEY_FILE", &ip_bad_key);
    std::env::set_var("QAXON_PKI_SAN_IPS", "10.99.0.1");
    assert!(
        qaxon_core::pki::maybe_enroll_or_renew_from_env().is_err(),
        "issued certificate missing a requested SAN IP must be rejected"
    );
    assert!(!ip_bad_cert.exists() && !ip_bad_key.exists());
    std::env::remove_var("QAXON_PKI_SAN_IPS");
    // Keystore enclave auto-enrollment derives cert/key targets and the CN
    // from ROS_SECURITY_KEYSTORE + enclave selection.
    let auto_ks = pki_dir.join("auto_keystore");
    std::fs::create_dir_all(auto_ks.join("public")).unwrap();
    std::fs::copy(&ca1_cert_path, auto_ks.join("public/identity_ca.cert.pem")).unwrap();
    clear_tls_env();
    std::env::set_var("QAXON_PKI_ENROLL_URL", &good_url_3);
    std::env::set_var("QAXON_PKI_ALLOW_INSECURE_HTTP", "1");
    std::env::set_var("QAXON_PKI_TOKEN_FILE", &token_path);
    std::env::set_var("QAXON_PKI_RENEW_BEFORE_SECS", "60");
    std::env::set_var("ROS_SECURITY_KEYSTORE", &auto_ks);
    std::env::set_var("QAXON_TLS_ENCLAVE", "/talker");
    assert!(
        qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap(),
        "keystore enclave with missing certificate must auto-enroll"
    );
    let auto_cert = auto_ks.join("enclaves/talker/cert.pem");
    let auto_key = auto_ks.join("enclaves/talker/key.pem");
    assert!(auto_cert.is_file() && auto_key.is_file());
    assert_eq!(
        std::fs::metadata(&auto_key).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(
        TlsCredentials::from_env(None).unwrap().is_some(),
        "auto-enrolled keystore certificate must load through TLS credentials"
    );
    clear_tls_env();

    // External HSM/TPM signer provider: QAXON never reads a TLS private key
    // file, delegates every signature to QAXON_EXTERNAL_SIGNER_CMD, validates
    // the signer against the certificate at startup, and uses the custom
    // rustls SigningKey for the real QUIC handshake.
    let signer_script = root.join("external_signer.sh");
    let signer_counter = root.join("external_signer.count");
    std::fs::write(
        &signer_script,
        b"#!/bin/sh\nset -e\nif [ \"$1\" != \"sign\" ]; then exit 2; fi\nif [ -n \"$QAXON_TEST_EXTERNAL_COUNTER\" ]; then echo x >> \"$QAXON_TEST_EXTERNAL_COUNTER\"; fi\ncase \"$2\" in\n  ecdsa_nistp256_sha256) exec openssl dgst -sha256 -sign \"$QAXON_TEST_EXTERNAL_KEY\" ;;\n  *) echo unsupported-scheme >&2; exit 3 ;;\nesac\n",
    )
    .unwrap();
    std::fs::set_permissions(&signer_script, std::fs::Permissions::from_mode(0o700)).unwrap();
    clear_tls_env();
    std::env::set_var("QAXON_TLS_CA_FILE", &ca1_path);
    std::env::set_var("QAXON_TLS_CERT_FILE", &srv.cert);
    std::env::set_var("QAXON_TLS_KEY_PROVIDER", "hsm");
    std::env::set_var("QAXON_EXTERNAL_SIGNER_CMD", &signer_script);
    std::env::set_var("QAXON_EXTERNAL_SIGNER_TIMEOUT_MS", "2000");
    std::env::set_var("QAXON_TEST_EXTERNAL_KEY", &srv.key);
    std::env::set_var("QAXON_TEST_EXTERNAL_COUNTER", &signer_counter);
    let loaded = TlsCredentials::from_env(None).unwrap().unwrap();
    assert!(
        loaded.key.is_none(),
        "HSM provider must not load a key file"
    );
    assert!(loaded.external_signer.is_some());
    let _ = loaded
        .sign_message(b"external hsm control signature")
        .unwrap();
    let invocations_before = std::fs::read_to_string(&signer_counter)
        .unwrap_or_default()
        .lines()
        .count();
    for _ in 0..5 {
        assert!(TlsCredentials::from_env(None).unwrap().is_some());
    }
    let invocations_after = std::fs::read_to_string(&signer_counter)
        .unwrap_or_default()
        .lines()
        .count();
    assert_eq!(
        invocations_before, invocations_after,
        "cached TLS credential loads must not re-run the external signer self-test"
    );
    let hsm_server = qaxon_core::quic_transport::configure_server_from_env().unwrap();
    // A mismatched HSM key must fail the startup self-test (fail closed).
    std::env::set_var("QAXON_TEST_EXTERNAL_KEY", &cli.key);
    assert!(
        TlsCredentials::from_env(None).is_err(),
        "external signer using a key that does not match the certificate must be rejected"
    );
    // Supplying a plaintext key file with a non-file provider is rejected.
    std::env::set_var("QAXON_TEST_EXTERNAL_KEY", &srv.key);
    std::env::set_var("QAXON_TLS_KEY_FILE", &srv.key);
    assert!(TlsCredentials::from_env(None).is_err());
    std::env::remove_var("QAXON_TLS_KEY_FILE");
    clear_tls_env();
    let hsm_client = build_quic_client(&client_valid);
    assert!(
        runtime.block_on(quic_accepts(hsm_server, hsm_client, "qaxon")),
        "external HSM signer must complete a real mTLS QUIC handshake"
    );
    // Missing signer command fails closed.
    clear_tls_env();
    std::env::set_var("QAXON_TLS_CA_FILE", &ca1_path);
    std::env::set_var("QAXON_TLS_CERT_FILE", &srv.cert);
    std::env::set_var("QAXON_TLS_KEY_PROVIDER", "tpm");
    assert!(TlsCredentials::from_env(None).is_err());
    clear_tls_env();

    // External signer self-test/control verification for RSA-PSS and Ed25519
    // certificates (including Ed25519 verify_oneshot semantics).
    let rsa_key = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    let rsa_cert = make_leaf_for_key(&ca1_key, &ca1_cert, &rsa_key, "qaxon-rsa", "qaxon");
    let rsa_files = write_cert_pair(root, "rsa_ext", &rsa_key, &rsa_cert);
    let ed_key = PKey::generate_ed25519().unwrap();
    let ed_cert = make_leaf_for_key(&ca1_key, &ca1_cert, &ed_key, "qaxon-ed", "qaxon");
    let ed_files = write_cert_pair(root, "ed_ext", &ed_key, &ed_cert);
    let multi_signer_script = root.join("external_signer_multi.sh");
    std::fs::write(
        &multi_signer_script,
        b"#!/bin/sh\nset -e\ncase \"$2\" in\n  rsa_pss_sha256) exec openssl dgst -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest -sign \"$QAXON_TEST_EXTERNAL_RSA_KEY\" ;;\n  ed25519) tmp=$(mktemp) || exit 4; trap 'rm -f \"$tmp\"' EXIT; cat > \"$tmp\"; openssl pkeyutl -sign -inkey \"$QAXON_TEST_EXTERNAL_ED_KEY\" -rawin -in \"$tmp\" ;;\n  *) echo unsupported-scheme >&2; exit 3 ;;\nesac\n",
    )
    .unwrap();
    std::fs::set_permissions(&multi_signer_script, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::env::set_var("QAXON_TLS_CA_FILE", &ca1_path);
    std::env::set_var("QAXON_TLS_KEY_PROVIDER", "external");
    std::env::set_var("QAXON_EXTERNAL_SIGNER_CMD", &multi_signer_script);
    std::env::set_var("QAXON_TEST_EXTERNAL_RSA_KEY", &rsa_files.key);
    std::env::set_var("QAXON_TEST_EXTERNAL_ED_KEY", &ed_files.key);
    for (files, cert, expected_scheme) in [
        (
            &rsa_files,
            &rsa_cert,
            rustls::SignatureScheme::RSA_PSS_SHA256,
        ),
        (&ed_files, &ed_cert, rustls::SignatureScheme::ED25519),
    ] {
        std::env::set_var("QAXON_TLS_CERT_FILE", &files.cert);
        let credentials = TlsCredentials::from_env(None).unwrap().unwrap();
        assert_eq!(credentials.external_scheme, Some(expected_scheme));
        let hello_id = daemon_id_from_certificate_fingerprint(cert.to_der().unwrap().as_slice());
        let base = b"external signer composite hello base";
        let payload = qaxon_core::security_config::tls_hello_auth_payload(base)
            .unwrap()
            .unwrap();
        qaxon_core::security_config::verify_tls_signed_payload(base, &payload, hello_id)
            .expect("RSA-PSS/Ed25519 external signer control envelope must verify");
    }
    clear_tls_env();

    // Optional ML-DSA SROS2 CMS sidecar assertions and HMAC revocation-push
    // sender pinning/ACK behavior.
    let cms_root = root.join("cms_pq_test");
    std::fs::create_dir_all(cms_root.join("public")).unwrap();
    std::fs::create_dir_all(cms_root.join("enclaves/talker")).unwrap();
    std::fs::write(
        cms_root.join("public/permissions_ca.cert.pem"),
        ca1_cert.to_pem().unwrap(),
    )
    .unwrap();
    std::fs::write(
        cms_root.join("public/identity_ca.cert.pem"),
        ca1_cert.to_pem().unwrap(),
    )
    .unwrap();
    let gov_xml = b"<dds><domain_access_rules><domain_rule><domains><id>0</id></domains><allow_unauthenticated_participants>false</allow_unauthenticated_participants><enable_join_access_control>true</enable_join_access_control></domain_rule></domain_access_rules></dds>";
    std::fs::write(cms_root.join("enclaves/governance.xml"), gov_xml).unwrap();
    std::fs::write(
        cms_root.join("enclaves/governance.p7s"),
        sign_smime(gov_xml, &ca1_cert, &ca1_key),
    )
    .unwrap();
    let perms_xml = b"<dds><permissions><grant name=\"/talker\"><subject_name>CN=/talker</subject_name><validity><not_before>2020-01-01T00:00:00</not_before><not_after>2099-01-01T00:00:00</not_after></validity><allow_rule><domains><id>0</id></domains><publish><topics><topic>rt/chatter</topic></topics></publish><subscribe><topics><topic>rt/chatter</topic></topics></subscribe></allow_rule><default>DENY</default></grant></permissions></dds>";
    std::fs::write(cms_root.join("enclaves/talker/permissions.xml"), perms_xml).unwrap();
    std::fs::write(
        cms_root.join("enclaves/talker/permissions.p7s"),
        sign_smime(perms_xml, &ca1_cert, &ca1_key),
    )
    .unwrap();
    let (cms_key, cms_cert) = make_leaf(&ca1_key, &ca1_cert, "/talker", "qaxon", -1, 30);
    std::fs::write(
        cms_root.join("enclaves/talker/cert.pem"),
        cms_cert.to_pem().unwrap(),
    )
    .unwrap();
    let cms_key_path = cms_root.join("enclaves/talker/key.pem");
    std::fs::write(&cms_key_path, cms_key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    std::fs::set_permissions(&cms_key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (mldsa_priv, mldsa_pub) = qaxon_core::pq::generate_ml_dsa_65_keypair().unwrap();
    let mldsa_signer = qaxon_core::pq::PqSigner::from_pkcs8(&mldsa_priv).unwrap();
    let gov_p7s_bytes = std::fs::read(cms_root.join("enclaves/governance.p7s")).unwrap();
    std::fs::write(
        cms_root.join("enclaves/governance.pqsig"),
        qaxon_core::pq::sign_sros2_cms_sidecar(
            &mldsa_signer,
            "governance.xml",
            gov_xml,
            &gov_p7s_bytes,
        )
        .unwrap(),
    )
    .unwrap();
    let perms_p7s_bytes = std::fs::read(cms_root.join("enclaves/talker/permissions.p7s")).unwrap();
    std::fs::write(
        cms_root.join("enclaves/talker/permissions.pqsig"),
        qaxon_core::pq::sign_sros2_cms_sidecar(
            &mldsa_signer,
            "permissions.xml",
            perms_xml,
            &perms_p7s_bytes,
        )
        .unwrap(),
    )
    .unwrap();
    let pq_ca_trust = cms_root.join("pq_ca_trust.txt");
    std::fs::write(
        &pq_ca_trust,
        format!(
            "{} {}\n",
            hex_encode(&sha256_fingerprint(ca1_cert.to_der().unwrap().as_slice())),
            hex_encode(&mldsa_pub)
        ),
    )
    .unwrap();
    std::env::set_var("QAXON_PQ_CA_TRUST_FILE", &pq_ca_trust);
    let cms_keystore = qaxon_core::security_config::Keystore::from_path(&cms_root).unwrap();
    assert!(cms_keystore.load_enclave("/talker", 0).is_ok());
    let pqsig_path = cms_root.join("enclaves/talker/permissions.pqsig");
    let pqsig_original = std::fs::read(&pqsig_path).unwrap();
    let mut pqsig_bad = pqsig_original.clone();
    let last = pqsig_bad.len() - 1;
    pqsig_bad[last] ^= 0x01;
    std::fs::write(&pqsig_path, pqsig_bad).unwrap();
    assert!(
        qaxon_core::security_config::Keystore::from_path(&cms_root).is_err(),
        "tampered ML-DSA SROS2 CMS sidecar must fail closed"
    );
    std::fs::remove_file(&pqsig_path).unwrap();
    assert!(qaxon_core::security_config::Keystore::from_path(&cms_root).is_err());
    std::fs::write(&pqsig_path, &pqsig_original).unwrap();
    std::env::remove_var("QAXON_PQ_CA_TRUST_FILE");
    clear_tls_env();
    // HMAC revocation push sender pinning, datagram size bound, and ACK.
    let push_hmac_key = root.join("push_hmac.key");
    std::fs::write(&push_hmac_key, [0x5au8; 32]).unwrap();
    std::fs::set_permissions(&push_hmac_key, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::env::set_var("QAXON_REVOCATION_PUSH_KEY_FILE", &push_hmac_key);
    let hmac_push = encode_revocation_push(7, 1, b"payload").unwrap();
    assert!(verify_revocation_push(&hmac_push, None).is_err());
    std::env::set_var("QAXON_REVOCATION_PUSH_ALLOWED_SENDERS", "7,9");
    assert!(verify_revocation_push(&hmac_push, None).is_ok());
    assert!(verify_revocation_push(&hmac_push, Some(8)).is_err());
    std::env::set_var("QAXON_REVOCATION_PUSH_ALLOWED_SENDERS", "8");
    assert!(verify_revocation_push(&hmac_push, None).is_err());
    std::env::set_var("QAXON_REVOCATION_PUSH_ALLOWED_SENDERS", "7,9");
    let push_ts = u64::from_le_bytes(hmac_push[10..18].try_into().unwrap());
    let push_hash = qaxon_core::security_config::sha256_fingerprint(b"payload");
    // Older peers that omit the 128-bit push request id or use the legacy ACK
    // layout are rejected fail-closed by the hardened verifier.
    let mut legacy_push = Vec::new();
    legacy_push.push(qaxon_core::security_config::MSG_REVOCATION_PUSH);
    legacy_push.extend_from_slice(&7u64.to_le_bytes());
    legacy_push.push(1u8);
    legacy_push.extend_from_slice(&push_ts.to_le_bytes());
    legacy_push.extend_from_slice(&(b"payload".len() as u32).to_le_bytes());
    legacy_push.extend_from_slice(b"payload");
    let legacy_hmac_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &[0x5au8; 32]);
    let legacy_tag = ring::hmac::sign(&legacy_hmac_key, &legacy_push);
    legacy_push.push(2u8);
    legacy_push.extend_from_slice(legacy_tag.as_ref());
    assert!(
        verify_revocation_push(&legacy_push, Some(7)).is_err(),
        "legacy revocation push without a request id must be rejected"
    );
    let mut legacy_ack = Vec::new();
    legacy_ack.push(qaxon_core::security_config::MSG_REVOCATION_PUSH_ACK);
    legacy_ack.extend_from_slice(&9u64.to_le_bytes());
    legacy_ack.push(1u8);
    legacy_ack.extend_from_slice(&push_ts.to_le_bytes());
    legacy_ack.extend_from_slice(&push_hash);
    let legacy_ack_tag = ring::hmac::sign(&legacy_hmac_key, &legacy_ack);
    legacy_ack.push(2u8);
    legacy_ack.extend_from_slice(legacy_ack_tag.as_ref());
    assert!(
        qaxon_core::security_config::verify_revocation_push_ack(&legacy_ack, Some(9)).is_err(),
        "legacy revocation push ACK without a request id must be rejected"
    );
    let ack =
        qaxon_core::security_config::encode_revocation_push_ack(9, 1, push_ts, push_hash).unwrap();
    assert!(qaxon_core::security_config::verify_revocation_push_ack(&ack, Some(9)).is_ok());
    assert!(qaxon_core::security_config::verify_revocation_push_ack(&ack, Some(8)).is_err());
    let mut ack_bad = ack.clone();
    let last = ack_bad.len() - 1;
    ack_bad[last] ^= 0x01;
    assert!(qaxon_core::security_config::verify_revocation_push_ack(&ack_bad, Some(9)).is_err());
    qaxon_core::security_config::clear_revocation_push_acks();
    let verified_ack =
        qaxon_core::security_config::verify_revocation_push_ack(&ack, Some(9)).unwrap();
    qaxon_core::security_config::record_revocation_push_ack(&verified_ack);
    assert!(qaxon_core::security_config::revocation_push_was_acked(
        &push_hash
    ));
    // Per-peer ACK tracking requires all known peers to acknowledge.
    let ack7 =
        qaxon_core::security_config::encode_revocation_push_ack(7, 1, push_ts, push_hash).unwrap();
    let verified_ack7 =
        qaxon_core::security_config::verify_revocation_push_ack(&ack7, Some(7)).unwrap();
    qaxon_core::security_config::record_revocation_push_ack(&verified_ack7);
    assert!(qaxon_core::security_config::revocation_push_was_acked_by_all(&push_hash, &[7, 9]));
    assert!(
        !qaxon_core::security_config::revocation_push_was_acked_by_all(&push_hash, &[7, 9, 11])
    );
    assert_eq!(
        qaxon_core::security_config::revocation_push_acked_receivers(&push_hash)
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>(),
        [7u64, 9].into_iter().collect()
    );
    // Request ids bind ACKs to one push instance: an ACK for the first packet
    // cannot acknowledge a second packet carrying the same payload.
    let verified_push = verify_revocation_push(&hmac_push, Some(7)).unwrap();
    let second_push = encode_revocation_push(7, 1, b"payload").unwrap();
    let second_verified = verify_revocation_push(&second_push, Some(7)).unwrap();
    assert_ne!(verified_push.request_id, second_verified.request_id);
    qaxon_core::security_config::clear_revocation_push_acks();
    let request_ack = qaxon_core::security_config::encode_revocation_push_ack_with_request_id(
        9,
        1,
        verified_push.timestamp,
        qaxon_core::security_config::sha256_fingerprint(&verified_push.payload),
        verified_push.request_id,
    )
    .unwrap();
    let verified_request_ack =
        qaxon_core::security_config::verify_revocation_push_ack(&request_ack, Some(9)).unwrap();
    assert_eq!(verified_request_ack.request_id, verified_push.request_id);
    qaxon_core::security_config::record_revocation_push_ack(&verified_request_ack);
    assert!(
        qaxon_core::security_config::revocation_push_was_acked_by_request(
            &verified_push.request_id
        )
    );
    assert!(
        !qaxon_core::security_config::revocation_push_was_acked_by_request(
            &second_verified.request_id
        )
    );
    assert!(
        !qaxon_core::security_config::revocation_push_was_acked_by_all_request(
            &second_verified.request_id,
            &[9]
        )
    );
    // Large revocation pushes are split into individually authenticated
    // chunks that reassemble to the original signed packet.
    let large_payload: Vec<u8> = (0..70_000).map(|i| (i % 251) as u8).collect();
    let large_push = encode_revocation_push(7, 1, &large_payload).unwrap();
    let chunks = qaxon_core::security_config::split_revocation_push_packets(&large_push).unwrap();
    assert!(chunks.len() > 1);
    let mut reassembled = Vec::new();
    for chunk_packet in &chunks {
        assert!(
            chunk_packet.len() <= qaxon_core::security_config::MAX_REVOCATION_PUSH_DATAGRAM,
            "each chunk must fit in a single UDP datagram"
        );
        let chunk =
            qaxon_core::security_config::verify_revocation_push_chunk(chunk_packet, Some(7))
                .unwrap();
        assert_eq!(chunk.offset as usize, reassembled.len());
        reassembled.extend_from_slice(&chunk.data);
    }
    assert_eq!(reassembled, large_push);
    assert!(verify_revocation_push(&reassembled, Some(7)).is_ok());
    let mut bad_chunk = chunks[0].clone();
    let last = bad_chunk.len() - 1;
    bad_chunk[last] ^= 0x01;
    assert!(
        qaxon_core::security_config::verify_revocation_push_chunk(&bad_chunk, Some(7)).is_err()
    );
    assert!(
        encode_revocation_push(
            7,
            1,
            &vec![0u8; qaxon_core::security_config::MAX_REVOCATION_PUSH_PAYLOAD + 1]
        )
        .is_err(),
        "payloads above the maximum message size must fail closed"
    );
    clear_tls_env();

    // Runtime TLS trust/material reload for a live QUIC server endpoint.
    let (reload_key1, reload_cert1) =
        make_leaf(&ca1_key, &ca1_cert, "qaxon-reload1", "qaxon", -1, 30);
    let (reload_key2, reload_cert2) =
        make_leaf(&ca1_key, &ca1_cert, "qaxon-reload2", "qaxon", -1, 30);
    let reload_files = write_cert_pair(root, "reload", &reload_key1, &reload_cert1);
    let reload_ca = root.join("reload_ca.pem");
    std::fs::write(&reload_ca, ca1_cert.to_pem().unwrap()).unwrap();
    let reload_side = Side {
        ca: Some(&reload_ca),
        files: &reload_files,
        pin: None,
        server_name: None,
    };
    let ca2_client_side = Side {
        ca: Some(&ca1_path),
        files: &other,
        pin: None,
        server_name: None,
    };
    let pin1_client_side = Side {
        ca: None,
        files: &cli,
        pin: Some(pin_of(reload_cert1.to_der().unwrap().as_slice())),
        server_name: None,
    };
    let pin2_client_side = Side {
        ca: None,
        files: &cli,
        pin: Some(pin_of(reload_cert2.to_der().unwrap().as_slice())),
        server_name: None,
    };
    let ca1_client_cfg = build_quic_client(&client_valid);
    let ca2_client_cfg = build_quic_client(&ca2_client_side);
    let pin1_client_cfg = build_quic_client(&pin1_client_side);
    let pin2_client_cfg = build_quic_client(&pin2_client_side);

    apply_env(&reload_side);
    let initial_cfg = qaxon_core::quic_transport::configure_server_from_env().unwrap();
    let endpoint = runtime.block_on(async {
        quinn::Endpoint::server(initial_cfg, "127.0.0.1:0".parse().unwrap()).unwrap()
    });
    let mut tls_state = Some(tls_source_fingerprint(None).unwrap_or(None));
    assert!(
        !runtime.block_on(quic_endpoint_accepts(
            &endpoint,
            ca2_client_cfg.clone(),
            "qaxon"
        )),
        "initial CA must reject a CA2 client"
    );
    assert!(runtime.block_on(quic_endpoint_accepts(
        &endpoint,
        ca1_client_cfg.clone(),
        "qaxon"
    )));
    assert!(runtime.block_on(quic_endpoint_accepts(
        &endpoint,
        pin1_client_cfg.clone(),
        "qaxon"
    )));

    std::fs::write(&reload_ca, ca2_cert.to_pem().unwrap()).unwrap();
    assert!(reload_quic_server_tls(&endpoint, &mut tls_state).unwrap());
    assert!(
        !runtime.block_on(quic_endpoint_accepts(
            &endpoint,
            ca1_client_cfg.clone(),
            "qaxon"
        )),
        "after trusting CA2, a CA1 client must be rejected"
    );
    assert!(
        runtime.block_on(quic_endpoint_accepts(&endpoint, ca2_client_cfg, "qaxon")),
        "after CA hot reload, a CA2 client must be accepted"
    );

    std::fs::write(&reload_ca, ca1_cert.to_pem().unwrap()).unwrap();
    std::fs::write(&reload_files.cert, reload_cert2.to_pem().unwrap()).unwrap();
    std::fs::write(
        &reload_files.key,
        reload_key2.private_key_to_pem_pkcs8().unwrap(),
    )
    .unwrap();
    assert!(reload_quic_server_tls(&endpoint, &mut tls_state).unwrap());
    assert!(
        !runtime.block_on(quic_endpoint_accepts(&endpoint, pin1_client_cfg, "qaxon")),
        "after certificate hot reload, the old pinned certificate must be rejected"
    );
    assert!(runtime.block_on(quic_endpoint_accepts(
        &endpoint,
        pin2_client_cfg.clone(),
        "qaxon"
    )));
    assert!(runtime.block_on(quic_endpoint_accepts(
        &endpoint,
        ca1_client_cfg.clone(),
        "qaxon"
    )));

    std::fs::write(&reload_files.cert, b"not a certificate").unwrap();
    assert!(reload_quic_server_tls(&endpoint, &mut tls_state).is_err());
    assert!(
        !runtime.block_on(quic_endpoint_accepts(
            &endpoint,
            ca1_client_cfg.clone(),
            "qaxon"
        )),
        "a malformed TLS reload must disable new handshakes fail-closed"
    );
    std::fs::write(&reload_files.cert, reload_cert2.to_pem().unwrap()).unwrap();
    assert!(reload_quic_server_tls(&endpoint, &mut tls_state).unwrap());
    assert!(runtime.block_on(quic_endpoint_accepts(&endpoint, ca1_client_cfg, "qaxon")));
    // TLS file changes must bump the inotify generation promptly (event-driven
    // reload) rather than waiting for the one-second poll fallback.
    apply_env(&reload_side);
    let generation_before = tls_file_change_generation();
    std::thread::sleep(std::time::Duration::from_millis(300));
    std::fs::write(&reload_ca, ca2_cert.to_pem().unwrap()).unwrap();
    let generation_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while tls_file_change_generation() == generation_before {
        assert!(
            std::time::Instant::now() < generation_deadline,
            "TLS inotify watcher did not report a file change promptly"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    clear_tls_env();
    for name in [
        "QAXON_TEST_EXTERNAL_KEY",
        "QAXON_TEST_EXTERNAL_COUNTER",
        "QAXON_TEST_EXTERNAL_RSA_KEY",
        "QAXON_TEST_EXTERNAL_ED_KEY",
    ] {
        std::env::remove_var(name);
    }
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

async fn broker_reload_closes_active_link(
    server_side: &Side<'_>,
    client_side: &Side<'_>,
    server_id: u64,
    client_id: u64,
    crl_path: &Path,
) {
    let server_manager = broker_manager(broker_endpoint(build_quic_server(server_side)), server_id);
    server_manager.spawn_accept();
    let server_addr = server_manager.local_addr().unwrap();
    let client_manager = broker_manager(broker_endpoint(build_quic_server(client_side)), client_id);
    apply_env(client_side);
    let connected = client_manager
        .ensure_connected(
            server_id,
            vec![format!("127.0.0.1:{}", server_addr.port()).parse().unwrap()],
        )
        .await;
    clear_tls_env();
    assert!(connected.is_ok(), "initial broker link must connect");
    assert!(server_manager.is_connected(client_id));
    assert!(client_manager.is_connected(server_id));

    apply_env_with_revocation(server_side, Some(crl_path), None, false);
    let reloaded = server_manager.reload_server_tls();
    clear_tls_env();
    assert!(
        reloaded.unwrap(),
        "installing a CRL must trigger a TLS reload"
    );
    assert!(
        !server_manager.is_connected(client_id),
        "a TLS reload must close existing inbound broker links"
    );
    for _ in 0..100 {
        if !client_manager.is_connected(server_id) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(
        !client_manager.is_connected(server_id),
        "the peer must observe the closed link"
    );
}

async fn broker_periodic_reauth_closes_link(
    server_side: &Side<'_>,
    client_side: &Side<'_>,
    server_id: u64,
    client_id: u64,
) {
    let server_manager = broker_manager(broker_endpoint(build_quic_server(server_side)), server_id);
    server_manager.spawn_accept();
    let server_addr = server_manager.local_addr().unwrap();
    let client_manager = broker_manager(broker_endpoint(build_quic_server(client_side)), client_id);
    apply_env(client_side);
    let connected = client_manager
        .ensure_connected(
            server_id,
            vec![format!("127.0.0.1:{}", server_addr.port()).parse().unwrap()],
        )
        .await;
    clear_tls_env();
    assert!(connected.is_ok(), "initial broker link must connect");
    assert!(server_manager.is_connected(client_id));
    std::env::set_var("QAXON_TLS_CA_FILE", server_side.ca.unwrap());
    std::env::set_var("QAXON_TLS_CERT_FILE", &server_side.files.cert);
    std::env::set_var("QAXON_TLS_KEY_FILE", &server_side.files.key);
    std::env::set_var("QAXON_TLS_REAUTH_INTERVAL_SECS", "1");
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let reloaded = server_manager.reload_server_tls();
    clear_tls_env();
    assert!(
        reloaded.unwrap(),
        "periodic reauth should report a reload sweep"
    );
    assert!(
        !server_manager.is_connected(client_id),
        "periodic TLS reauthentication must close existing links"
    );
    for _ in 0..100 {
        if !client_manager.is_connected(server_id) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(
        !client_manager.is_connected(server_id),
        "the peer must observe periodic reauthentication teardown"
    );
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
