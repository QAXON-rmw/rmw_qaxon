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
use openssl::pkey::{PKey, Private};
use openssl::symm::Cipher;
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use openssl::x509::{X509Builder, X509Extension, X509NameBuilder, X509};
use qaxon_core::broker::link::{BrokerConfig, HostLinkManager};
use qaxon_core::broker::transport::BrokerTransport;
use qaxon_core::daemon::peer_discovery::{
    decode_hello_daemon_auth, encode_hello_daemon_authenticated, verify_hello_packet, HelloAuth,
    HelloAuthVerifier, HelloDaemon,
};
use qaxon_core::security_config::{
    daemon_id_from_certificate_fingerprint, reload_quic_server_tls, sha256_fingerprint,
    tls_source_fingerprint, TlsCredentials,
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
    "QAXON_TLS_CRL_FILE",
    "QAXON_TLS_OCSP_RESPONSE_FILE",
    "QAXON_TLS_REQUIRE_OCSP",
    "QAXON_TLS_ONLINE_REVOCATION",
    "QAXON_TLS_REVOCATION_CACHE_SECS",
    "QAXON_TLS_HELLO_LEGACY_COMPAT",
    "QAXON_TLS_KEY_PASSPHRASE",
    "QAXON_TLS_KEY_PASSPHRASE_FILE",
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
    clear_tls_env();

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
    clear_tls_env();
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
