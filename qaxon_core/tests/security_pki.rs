//! End-to-end ACME v2, RFC 7030 EST (/cacerts, /csrattrs, multipart), and
//! SCEP enrollment tests against local mock HTTP services.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::{hash, MessageDigest};
use openssl::nid::Nid;
use openssl::pkcs7::{Pkcs7, Pkcs7Flags};
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::stack::Stack;
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::{X509Builder, X509NameBuilder, X509Req, X509};

static NEXT_SERIAL: AtomicU32 = AtomicU32::new(0x9000);
static TEST_LOCK: Mutex<()> = Mutex::new(());

const PKI_ENV: &[&str] = &[
    "QAXON_PKI_ENROLL_URL",
    "QAXON_PKI_ALLOW_INSECURE_HTTP",
    "QAXON_PKI_CA_FILE",
    "QAXON_PKI_CERT_FILE",
    "QAXON_PKI_KEY_FILE",
    "QAXON_PKI_TOKEN_FILE",
    "QAXON_PKI_SUBJECT_CN",
    "QAXON_PKI_SAN_DNS",
    "QAXON_PKI_SAN_IPS",
    "QAXON_PKI_RENEW_BEFORE_SECS",
    "QAXON_PKI_PROTOCOL",
    "QAXON_PKI_MAX_RETRIES",
    "QAXON_PKI_RETRY_BACKOFF_MS",
    "QAXON_PKI_REQUEST_TIMEOUT_MS",
    "QAXON_PKI_CHECK_INTERVAL_SECS",
    "QAXON_PKI_CRL_FILE",
    "QAXON_PKI_ONLINE_REVOCATION",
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
    "QAXON_CT_REQUIRE",
    "QAXON_CT_LOG_TRUST_FILE",
    "ROS_SECURITY_KEYSTORE",
    "QAXON_TLS_ENCLAVE",
];

fn clear_pki_env() {
    for name in PKI_ENV {
        std::env::remove_var(name);
    }
}

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(label: &str) -> TempDir {
    let path =
        std::env::temp_dir().join(format!("qaxon_pki_test_{}_{}", std::process::id(), label));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    TempDir(path)
}

fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn next_serial() -> openssl::asn1::Asn1Integer {
    BigNum::from_u32(NEXT_SERIAL.fetch_add(1, Ordering::SeqCst))
        .unwrap()
        .to_asn1_integer()
        .unwrap()
}

fn make_ca(ca: bool) -> (PKey<Private>, X509) {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let pkey = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", if ca { "PKI Test CA" } else { "Wrong CA" })
        .unwrap();
    let name = name.build();
    let now = now_epoch();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder.set_serial_number(&next_serial()).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&pkey).unwrap();
    builder
        .set_not_before(&Asn1Time::from_unix(now - 3600).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::from_unix(now + 3650 * 86400).unwrap())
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
    builder.sign(&pkey, MessageDigest::sha256()).unwrap();
    (pkey, builder.build())
}

fn make_rsa_ca() -> (PKey<Private>, X509) {
    let rsa = Rsa::generate(2048).unwrap();
    let pkey = PKey::from_rsa(rsa).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "SCEP RSA CA").unwrap();
    let name = name.build();
    let now = now_epoch();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder.set_serial_number(&next_serial()).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&pkey).unwrap();
    builder
        .set_not_before(&Asn1Time::from_unix(now - 3600).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::from_unix(now + 3650 * 86400).unwrap())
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
    builder.sign(&pkey, MessageDigest::sha256()).unwrap();
    (pkey, builder.build())
}

fn issue_leaf(
    ca_key: &PKey<Private>,
    ca_cert: &X509,
    csr: &X509Req,
    dns: &[&str],
    ips: &[&str],
    days: i64,
) -> X509 {
    let now = now_epoch();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder.set_serial_number(&next_serial()).unwrap();
    builder.set_subject_name(csr.subject_name()).unwrap();
    builder.set_issuer_name(ca_cert.subject_name()).unwrap();
    builder.set_pubkey(&csr.public_key().unwrap()).unwrap();
    builder
        .set_not_before(&Asn1Time::from_unix(now - 3600).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::from_unix(now + days * 86400).unwrap())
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
    let mut san = SubjectAlternativeName::new();
    for name in dns {
        san.dns(name);
    }
    for ip in ips {
        san.ip(ip);
    }
    let san = san
        .build(&builder.x509v3_context(Some(ca_cert), None))
        .unwrap();
    builder.append_extension(san).unwrap();
    builder.sign(ca_key, MessageDigest::sha256()).unwrap();
    builder.build()
}

#[derive(Clone, Debug)]
struct HttpRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct HttpResponse {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn new(status: u16, reason: &'static str) -> Self {
        Self {
            status,
            reason,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }
    fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_string(), value.into()));
        self
    }
    fn body(mut self, body: Vec<u8>) -> Self {
        self.body = body;
        self
    }
    fn json(self, value: serde_json::Value) -> Self {
        self.header("Content-Type", "application/json")
            .body(serde_json::to_vec(&value).unwrap())
    }
}

struct MockServer {
    base: String,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl MockServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(HttpRequest, String) -> HttpResponse + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://{addr}");
        let base_thread = base.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let handler = Arc::new(handler);
        let handle = std::thread::spawn(move || {
            while !stop_thread.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let base = base_thread.clone();
                        let handler = handler.clone();
                        // Handle sequentially to keep state deterministic.
                        if let Some(request) = read_http_request(stream.try_clone().unwrap()) {
                            let response = handler(request, base);
                            write_http_response(stream, response);
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            base,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn read_http_request(mut stream: TcpStream) -> Option<HttpRequest> {
    stream.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    while !buffer.windows(4).any(|window| window == b"\r\n\r\n") {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..n]);
        if buffer.len() > 2 * 1024 * 1024 {
            return None;
        }
    }
    let header_end = buffer.windows(4).position(|window| window == b"\r\n\r\n")? + 4;
    let header_text = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    let mut lines = header_text.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = HashMap::new();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim().to_string();
            if name == "content-length" {
                content_length = value.parse().unwrap_or(0);
            }
            headers.insert(name, value);
        }
    }
    while buffer.len() < header_end + content_length {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..n]);
    }
    let body = buffer
        .get(header_end..header_end + content_length.min(buffer.len() - header_end))
        .unwrap_or(&[])
        .to_vec();
    Some(HttpRequest {
        method,
        target,
        headers,
        body,
    })
}

fn write_http_response(mut stream: TcpStream, response: HttpResponse) {
    let mut head = format!("HTTP/1.1 {} {}\r\n", response.status, response.reason);
    let mut has_content_type = false;
    for (name, value) in &response.headers {
        if name.eq_ignore_ascii_case("content-type") {
            has_content_type = true;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if !has_content_type {
        head.push_str("Content-Type: application/octet-stream\r\n");
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        response.body.len()
    ));
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&response.body);
    let _ = stream.flush();
}

fn extract_boundary(content_type: &str) -> String {
    let lower = content_type.to_ascii_lowercase();
    let pos = lower.find("boundary=").unwrap();
    let rest = content_type[pos + "boundary=".len()..].trim_start();
    if let Some(stripped) = rest.strip_prefix('"') {
        stripped.split('"').next().unwrap().to_string()
    } else {
        rest.split(';').next().unwrap().trim().to_string()
    }
}

fn write_secret(path: &Path, value: &[u8]) {
    std::fs::write(path, value).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn b64url(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

fn b64url_decode(value: &str) -> Vec<u8> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(value.as_bytes())
        .unwrap()
}

fn p7_sign_certs(ca_cert: &X509, ca_key: &PKey<Private>, extra: &[X509]) -> (Vec<u8>, Vec<u8>) {
    let mut certs = Stack::new().unwrap();
    for cert in extra {
        certs.push(cert.clone()).unwrap();
    }
    let p7 = Pkcs7::sign(ca_cert, ca_key, &certs, b"", Pkcs7Flags::BINARY).unwrap();
    let der = p7.to_der().unwrap();
    let mut pem = Vec::new();
    for cert in extra {
        pem.extend_from_slice(&cert.to_pem().unwrap());
    }
    (der, pem)
}

#[test]
fn est_cacerts_csrattrs_multipart_and_reenroll() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_pki_env();
    let dir = temp_dir("est");
    let (ca_key, ca_cert) = make_ca(true);
    let ca_path = dir.0.join("ca.pem");
    std::fs::write(&ca_path, ca_cert.to_pem().unwrap()).unwrap();
    let ca_key_pem = ca_key.private_key_to_pem_pkcs8().unwrap();
    let ca_cert_pem = ca_cert.to_pem().unwrap();
    let paths = Arc::new(Mutex::new(Vec::<String>::new()));
    let paths_thread = paths.clone();
    let (cacerts_p7, _) = p7_sign_certs(&ca_cert, &ca_key, &[]);
    let cacerts_p7 = Arc::new(cacerts_p7);
    let server = MockServer::start(move |request, _base| {
        paths_thread
            .lock()
            .unwrap()
            .push(format!("{} {}", request.method, request.target));
        let path = request.target.split('?').next().unwrap_or("");
        match (request.method.as_str(), path) {
            ("GET", "/est/csrattrs") => {
                // DER SEQUENCE { OID challengePassword } base64-encoded.
                let der = vec![
                    0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x07,
                ];
                HttpResponse::new(200, "OK")
                    .header("Content-Type", "application/csrattrs")
                    .body(
                        base64::engine::general_purpose::STANDARD
                            .encode(der)
                            .into_bytes(),
                    )
            }
            ("GET", "/est/cacerts") => HttpResponse::new(200, "OK")
                .header("Content-Type", "application/pkcs7-mime")
                .body(
                    base64::engine::general_purpose::STANDARD
                        .encode(&*cacerts_p7)
                        .into_bytes(),
                ),
            ("POST", "/est/simpleenroll") | ("POST", "/est/simplereenroll") => {
                let content_type = request
                    .headers
                    .get("content-type")
                    .cloned()
                    .unwrap_or_default();
                if !content_type.starts_with("multipart/mixed") {
                    return HttpResponse::new(400, "Bad Request");
                }
                let boundary = extract_boundary(&content_type);
                let marker = format!("--{boundary}\r\n");
                let body_text = String::from_utf8_lossy(&request.body);
                let part_start = body_text.find("\r\n\r\n").map(|p| p + 4).unwrap_or(0);
                let part_end = body_text[part_start..]
                    .find(&format!("\r\n--{boundary}"))
                    .map(|p| part_start + p)
                    .unwrap_or(body_text.len());
                let _ = marker;
                let csr_der = base64::engine::general_purpose::STANDARD
                    .decode(
                        body_text[part_start..part_end]
                            .chars()
                            .filter(|c| !c.is_whitespace())
                            .collect::<String>(),
                    )
                    .unwrap();
                // challengePassword OID must be present in the CSR attributes.
                assert!(csr_der
                    .windows(9)
                    .any(|w| w == [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x07]));
                let csr = X509Req::from_der(&csr_der).unwrap();
                let ca_cert = X509::from_pem(&ca_cert_pem).unwrap();
                let ca_key = PKey::private_key_from_pem(&ca_key_pem).unwrap();
                let leaf = issue_leaf(&ca_key, &ca_cert, &csr, &["qaxon"], &["127.0.0.1"], 30);
                let (p7_der, _) = p7_sign_certs(&ca_cert, &ca_key, &[leaf]);
                let encoded = base64::engine::general_purpose::STANDARD.encode(&p7_der);
                let mut body = Vec::new();
                body.extend_from_slice(
                    b"--estresp\r\nContent-Type: application/pkcs7-mime\r\n\r\n",
                );
                for chunk in encoded.as_bytes().chunks(64) {
                    body.extend_from_slice(chunk);
                    body.extend_from_slice(b"\r\n");
                }
                body.extend_from_slice(b"--estresp--\r\n");
                HttpResponse::new(200, "OK")
                    .header("Content-Type", "multipart/mixed; boundary=\"estresp\"")
                    .body(body)
            }
            _ => HttpResponse::new(404, "Not Found"),
        }
    });
    let cert_path = dir.0.join("host.crt");
    let key_path = dir.0.join("host.key");
    let challenge = dir.0.join("est.challenge");
    write_secret(&challenge, b"est-secret-challenge\n");
    std::env::set_var("QAXON_PKI_ENROLL_URL", format!("{}/est", server.base));
    std::env::set_var("QAXON_PKI_ALLOW_INSECURE_HTTP", "1");
    std::env::set_var("QAXON_PKI_PROTOCOL", "est");
    std::env::set_var("QAXON_PKI_CA_FILE", &ca_path);
    std::env::set_var("QAXON_PKI_CERT_FILE", &cert_path);
    std::env::set_var("QAXON_PKI_KEY_FILE", &key_path);
    std::env::set_var("QAXON_PKI_SUBJECT_CN", "qaxon");
    std::env::set_var("QAXON_PKI_SAN_DNS", "qaxon");
    std::env::set_var("QAXON_PKI_SAN_IPS", "127.0.0.1");
    std::env::set_var("QAXON_PKI_EST_FETCH_CACERTS", "1");
    std::env::set_var("QAXON_PKI_EST_MULTIPART", "1");
    std::env::set_var("QAXON_PKI_EST_CHALLENGE_PASSWORD_FILE", &challenge);
    assert!(qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap());
    assert!(cert_path.is_file() && key_path.is_file());
    assert_eq!(
        std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    {
        let seen = paths.lock().unwrap();
        assert!(seen.iter().any(|p| p.starts_with("GET /est/csrattrs")));
        assert!(seen.iter().any(|p| p.starts_with("GET /est/cacerts")));
        assert!(seen.iter().any(|p| p.starts_with("POST /est/simpleenroll")));
    }
    // Renewal uses /simplereenroll.
    std::env::set_var("QAXON_PKI_RENEW_BEFORE_SECS", "2678400");
    assert!(qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap());
    assert!(paths
        .lock()
        .unwrap()
        .iter()
        .any(|p| p.starts_with("POST /est/simplereenroll")));
    // 202 Accepted polling.
    clear_pki_env();
}

#[test]
fn acme_v2_http01_enrollment_issues_certificate() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_pki_env();
    let dir = temp_dir("acme");
    let (ca_key, ca_cert) = make_ca(true);
    let ca_path = dir.0.join("ca.pem");
    std::fs::write(&ca_path, ca_cert.to_pem().unwrap()).unwrap();
    let ca_key_pem = ca_key.private_key_to_pem_pkcs8().unwrap();
    let ca_cert_pem = ca_cert.to_pem().unwrap();
    let challenge_dir = dir.0.join("acme-challenges");
    std::fs::create_dir_all(&challenge_dir).unwrap();

    #[derive(Default)]
    struct AcmeState {
        nonce: u64,
        thumbprint: String,
        challenge_triggered: bool,
        finalized: bool,
        cert_pem: Vec<u8>,
    }
    let state = Arc::new(Mutex::new(AcmeState::default()));
    let state_thread = state.clone();
    let challenge_dir_thread = challenge_dir.clone();
    let server = MockServer::start(move |request, base| {
        let mut st = state_thread.lock().unwrap();
        st.nonce += 1;
        let nonce = format!("nonce-{}", st.nonce);
        let path = request.target.split('?').next().unwrap_or("");
        let respond = |resp: HttpResponse| resp.header("Replay-Nonce", nonce.clone());
        match (request.method.as_str(), path) {
            ("GET", "/directory") => {
                respond(HttpResponse::new(200, "OK").json(serde_json::json!({
                    "newNonce": format!("{base}/new-nonce"),
                    "newAccount": format!("{base}/new-account"),
                    "newOrder": format!("{base}/new-order"),
                })))
            }
            ("HEAD", "/new-nonce") => respond(HttpResponse::new(200, "OK")),
            ("POST", "/new-account") => {
                let jws: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let protected: serde_json::Value =
                    serde_json::from_slice(&b64url_decode(jws["protected"].as_str().unwrap()))
                        .unwrap();
                let jwk = &protected["jwk"];
                assert_eq!(jwk["crv"], "P-256");
                assert_eq!(jwk["kty"], "EC");
                let canonical = format!(
                    "{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
                    jwk["x"].as_str().unwrap(),
                    jwk["y"].as_str().unwrap()
                );
                let digest = hash(MessageDigest::sha256(), canonical.as_bytes()).unwrap();
                st.thumbprint = b64url(digest.as_ref());
                respond(
                    HttpResponse::new(201, "Created")
                        .header("Location", format!("{base}/acct/1"))
                        .json(serde_json::json!({"status": "valid"})),
                )
            }
            ("POST", "/new-order") => {
                let jws: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let payload: serde_json::Value =
                    serde_json::from_slice(&b64url_decode(jws["payload"].as_str().unwrap()))
                        .unwrap();
                assert!(payload["identifiers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|id| id["type"] == "dns" && id["value"] == "qaxon"));
                respond(
                    HttpResponse::new(201, "Created")
                        .header("Location", format!("{base}/order/1"))
                        .json(serde_json::json!({
                            "status": "pending",
                            "authorizations": [format!("{base}/authz/1")],
                            "finalize": format!("{base}/finalize/1"),
                        })),
                )
            }
            ("POST", "/authz/1") => {
                let jws: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                assert_eq!(jws["payload"], "");
                let status = if st.challenge_triggered {
                    "valid"
                } else {
                    "pending"
                };
                respond(HttpResponse::new(200, "OK").json(serde_json::json!({
                    "status": status,
                    "challenges": [{
                        "type": "http-01",
                        "url": format!("{base}/challenge/1"),
                        "token": "tok123",
                        "status": if st.challenge_triggered { "valid" } else { "pending" },
                    }],
                })))
            }
            ("POST", "/challenge/1") => {
                let expected = format!("tok123.{}", st.thumbprint);
                let file = challenge_dir_thread.join("tok123");
                assert_eq!(
                    std::fs::read_to_string(&file).unwrap_or_default(),
                    expected,
                    "ACME http-01 challenge file must contain the key authorization"
                );
                st.challenge_triggered = true;
                respond(HttpResponse::new(200, "OK").json(serde_json::json!({"status": "valid"})))
            }
            ("POST", "/finalize/1") => {
                let jws: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let payload: serde_json::Value =
                    serde_json::from_slice(&b64url_decode(jws["payload"].as_str().unwrap()))
                        .unwrap();
                let csr_der = b64url_decode(payload["csr"].as_str().unwrap());
                let csr = X509Req::from_der(&csr_der).unwrap();
                let ca_cert = X509::from_pem(&ca_cert_pem).unwrap();
                let ca_key = PKey::private_key_from_pem(&ca_key_pem).unwrap();
                let leaf = issue_leaf(&ca_key, &ca_cert, &csr, &["qaxon"], &[], 30);
                st.cert_pem = leaf.to_pem().unwrap();
                st.finalized = true;
                respond(
                    HttpResponse::new(200, "OK").json(serde_json::json!({"status": "processing"})),
                )
            }
            ("POST", "/order/1") => {
                let status = if st.finalized { "valid" } else { "pending" };
                let mut body = serde_json::json!({"status": status});
                if st.finalized {
                    body["certificate"] = serde_json::json!(format!("{base}/cert/1"));
                }
                respond(HttpResponse::new(200, "OK").json(body))
            }
            ("POST", "/cert/1") => respond(
                HttpResponse::new(200, "OK")
                    .header("Content-Type", "application/pem-certificate-chain")
                    .body(st.cert_pem.clone()),
            ),
            _ => HttpResponse::new(404, "Not Found"),
        }
    });
    let cert_path = dir.0.join("host.crt");
    let key_path = dir.0.join("host.key");
    let account_key = dir.0.join("account.key");
    std::env::set_var("QAXON_PKI_ENROLL_URL", format!("{}/directory", server.base));
    std::env::set_var("QAXON_PKI_ALLOW_INSECURE_HTTP", "1");
    std::env::set_var("QAXON_PKI_PROTOCOL", "acme");
    std::env::set_var("QAXON_PKI_CA_FILE", &ca_path);
    std::env::set_var("QAXON_PKI_CERT_FILE", &cert_path);
    std::env::set_var("QAXON_PKI_KEY_FILE", &key_path);
    std::env::set_var("QAXON_PKI_SUBJECT_CN", "qaxon");
    std::env::set_var("QAXON_PKI_SAN_DNS", "qaxon");
    std::env::set_var("QAXON_PKI_ACME_ACCOUNT_KEY_FILE", &account_key);
    std::env::set_var("QAXON_PKI_ACME_CHALLENGE_DIR", &challenge_dir);
    std::env::set_var("QAXON_PKI_ACME_POLL_INTERVAL_MS", "20");
    std::env::set_var("QAXON_PKI_ACME_POLL_TIMEOUT_SECS", "5");
    assert!(qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap());
    assert!(cert_path.is_file() && key_path.is_file());
    assert_eq!(
        std::fs::metadata(&account_key)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(!challenge_dir.join("tok123").exists());
    let installed = X509::from_pem(&std::fs::read(&cert_path).unwrap()).unwrap();
    assert!(!installed
        .serial_number()
        .to_bn()
        .unwrap()
        .to_vec()
        .is_empty());
    let store = {
        let mut builder = X509StoreBuilder::new().unwrap();
        builder.add_cert(ca_cert.clone()).unwrap();
        builder.build()
    };
    let mut ctx = openssl::x509::X509StoreContext::new().unwrap();
    assert!(ctx
        .init(&store, &installed, &Stack::new().unwrap(), |ctx| ctx
            .verify_cert())
        .unwrap());
    clear_pki_env();
}

#[test]
fn scep_pkcsreq_enrollment_issues_certificate() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_pki_env();
    let dir = temp_dir("scep");
    let (ca_key, ca_cert) = make_rsa_ca();
    let ca_path = dir.0.join("ca.pem");
    std::fs::write(&ca_path, ca_cert.to_pem().unwrap()).unwrap();
    let ca_key_pem = ca_key.private_key_to_pem_pkcs8().unwrap();
    let ca_cert_pem = ca_cert.to_pem().unwrap();
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_thread = seen.clone();
    let server = MockServer::start(move |request, _base| {
        seen_thread
            .lock()
            .unwrap()
            .push(format!("{} {}", request.method, request.target));
        if request.method != "POST" || !request.target.starts_with("/scep") {
            return HttpResponse::new(404, "Not Found");
        }
        let ca_cert = X509::from_pem(&ca_cert_pem).unwrap();
        let ca_key = PKey::private_key_from_pem(&ca_key_pem).unwrap();
        let envelope = Pkcs7::from_der(&request.body).unwrap();
        let signed_der = envelope
            .decrypt(&ca_key, &ca_cert, Pkcs7Flags::empty())
            .unwrap();
        assert!(signed_der
            .windows(9)
            .any(|w| w == [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x07]));
        let signed = Pkcs7::from_der(&signed_der).unwrap();
        let store = X509StoreBuilder::new().unwrap().build();
        let certs = Stack::new().unwrap();
        let mut csr_der = Vec::new();
        signed
            .verify(
                &certs,
                &store,
                None,
                Some(&mut csr_der),
                Pkcs7Flags::NOVERIFY | Pkcs7Flags::BINARY,
            )
            .unwrap();
        let csr = X509Req::from_der(&csr_der).unwrap();
        let issued = issue_leaf(&ca_key, &ca_cert, &csr, &["qaxon"], &["127.0.0.1"], 30);
        let (response_der, _) = p7_sign_certs(&ca_cert, &ca_key, &[issued]);
        HttpResponse::new(200, "OK")
            .header("Content-Type", "application/x-pki-message")
            .body(response_der)
    });
    let cert_path = dir.0.join("host.crt");
    let key_path = dir.0.join("host.key");
    let challenge = dir.0.join("scep.challenge");
    write_secret(&challenge, b"scep-enroll-secret\n");
    std::env::set_var("QAXON_PKI_ENROLL_URL", format!("{}/scep", server.base));
    std::env::set_var("QAXON_PKI_ALLOW_INSECURE_HTTP", "1");
    std::env::set_var("QAXON_PKI_PROTOCOL", "scep");
    std::env::set_var("QAXON_PKI_CA_FILE", &ca_path);
    std::env::set_var("QAXON_PKI_CERT_FILE", &cert_path);
    std::env::set_var("QAXON_PKI_KEY_FILE", &key_path);
    std::env::set_var("QAXON_PKI_SUBJECT_CN", "qaxon");
    std::env::set_var("QAXON_PKI_SAN_DNS", "qaxon");
    std::env::set_var("QAXON_PKI_SAN_IPS", "127.0.0.1");
    std::env::set_var("QAXON_PKI_SCEP_CHALLENGE_FILE", &challenge);
    assert!(qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap());
    assert!(cert_path.is_file() && key_path.is_file());
    assert_eq!(
        std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(seen
        .lock()
        .unwrap()
        .iter()
        .any(|entry| entry.contains("POST /scep")));
    clear_pki_env();
}
