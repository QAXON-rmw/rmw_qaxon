//! End-to-end ACME v2, RFC 7030 EST (/cacerts, /csrattrs, multipart), and
//! SCEP enrollment tests against local mock HTTP services.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use openssl::asn1::{Asn1Object, Asn1OctetString, Asn1Time};
use openssl::bn::BigNum;
use openssl::cms::{CMSOptions, CmsContentInfo};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::{hash, MessageDigest};
use openssl::nid::Nid;
use openssl::pkcs7::{Pkcs7, Pkcs7Flags};
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::sign::Signer;
use openssl::stack::Stack;
use openssl::x509::extension::{
    BasicConstraints, CrlNumber, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::{
    X509Builder, X509CrlBuilder, X509Extension, X509NameBuilder, X509Req, X509RevokedBuilder, X509,
};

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
    "QAXON_PKI_ACME_OPERATION",
    "QAXON_PKI_ACME_REVOKE_REASON",
    "QAXON_PKI_KEY_TYPE",
    "QAXON_PKI_KEY_PASSPHRASE_FILE",
    "QAXON_PKI_EST_CACERTS_FILE",
    "QAXON_PKI_SCEP_CHALLENGE_FILE",
    "QAXON_PKI_SCEP_CA_IDENTIFIER",
    "QAXON_PKI_SCEP_FETCH_CAPS",
    "QAXON_PKI_SCEP_MAX_POLLS",
    "QAXON_PKI_SCEP_POLL_MS",
    "QAXON_PKI_SCEP_RA_CERT_FILE",
    "QAXON_PKI_SCEP_RA_SIGN_CERT_FILE",
    "QAXON_PKI_SCEP_OPERATION",
    "QAXON_PKI_SCEP_OUT_FILE",
    "QAXON_CT_REQUIRE",
    "QAXON_CT_LOG_TRUST_FILE",
    "QAXON_CT_MIN_SCTS",
    "QAXON_CT_MIN_OPERATORS",
    "QAXON_CT_MAX_TIMESTAMP_SKEW_SECS",
    "QAXON_CT_MAX_BACKDATE_SECS",
    "QAXON_CT_REQUIRE_CLIENT",
    "ROS_SECURITY_KEYSTORE",
    "QAXON_TLS_ENCLAVE",
    "QAXON_TLS_REVOCATION_ALLOW_PRIVATE",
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
    make_ca_named(if ca { "PKI Test CA" } else { "Wrong CA" })
}

fn make_ca_named(common_name: &str) -> (PKey<Private>, X509) {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let pkey = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", common_name).unwrap();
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

#[allow(clippy::too_many_arguments)]
fn build_issued_leaf(
    ca_key: &PKey<Private>,
    ca_cert: &X509,
    csr: &X509Req,
    dns: &[&str],
    ips: &[&str],
    serial: &openssl::asn1::Asn1Integer,
    not_before: i64,
    not_after: i64,
    sct_extension_contents: Option<&[u8]>,
) -> X509 {
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder.set_serial_number(serial).unwrap();
    builder.set_subject_name(csr.subject_name()).unwrap();
    builder.set_issuer_name(ca_cert.subject_name()).unwrap();
    builder.set_pubkey(&csr.public_key().unwrap()).unwrap();
    builder
        .set_not_before(&Asn1Time::from_unix(not_before).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::from_unix(not_after).unwrap())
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
    if let Some(contents) = sct_extension_contents {
        let oid = Asn1Object::from_str("1.3.6.1.4.1.11129.2.4.2").unwrap();
        let octets = Asn1OctetString::new_from_bytes(contents).unwrap();
        let ext = X509Extension::new_from_der(&oid, false, &octets).unwrap();
        builder.append_extension(ext).unwrap();
    }
    builder.sign(ca_key, MessageDigest::sha256()).unwrap();
    builder.build()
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
    let serial = next_serial();
    build_issued_leaf(
        ca_key,
        ca_cert,
        csr,
        dns,
        ips,
        &serial,
        now - 3600,
        now + days * 86400,
        None,
    )
}

fn cert_tbs_without_ct_sct(cert_der: &[u8]) -> Vec<u8> {
    let mut pos = 0;
    let (_, outer, _) = test_read_tlv(cert_der, &mut pos);
    let mut cpos = 0;
    let (_, tbs, _) = test_read_tlv(outer, &mut cpos);
    let mut field_pos = 0;
    let mut rebuilt = Vec::new();
    let total = tbs.len();
    while field_pos < total {
        let (tag, content, raw) = test_read_tlv(tbs, &mut field_pos);
        if tag != 0xa3 {
            rebuilt.extend_from_slice(raw);
            continue;
        }
        let mut wpos = 0;
        let (_, extensions, _) = test_read_tlv(content, &mut wpos);
        let mut epos = 0;
        let mut kept = Vec::new();
        while epos < extensions.len() {
            let (_, ext_content, raw_ext) = test_read_tlv(extensions, &mut epos);
            let mut xpos = 0;
            let (_, oid, _) = test_read_tlv(ext_content, &mut xpos);
            let ct_oid_der = oid_der("1.3.6.1.4.1.11129.2.4.2");
            if oid == &ct_oid_der[2..] {
                continue;
            }
            kept.extend_from_slice(raw_ext);
        }
        if !kept.is_empty() {
            let ext_seq = der_tlv(0x30, &kept);
            rebuilt.extend_from_slice(&der_tlv(0xa3, &ext_seq));
        }
    }
    der_tlv(0x30, &rebuilt)
}

fn issue_leaf_with_sct(
    ca_key: &PKey<Private>,
    ca_cert: &X509,
    csr: &X509Req,
    dns: &[&str],
    ips: &[&str],
    days: i64,
    log_key: &PKey<Private>,
) -> (X509, Vec<u8>) {
    let now = now_epoch();
    let serial = next_serial();
    let precert = build_issued_leaf(
        ca_key,
        ca_cert,
        csr,
        dns,
        ips,
        &serial,
        now - 3600,
        now + days * 86400,
        None,
    );
    let tbs = cert_tbs_without_ct_sct(&precert.to_der().unwrap());
    let issuer_spki = ca_cert.public_key().unwrap().public_key_to_der().unwrap();
    let issuer_key_hash = hash(MessageDigest::sha256(), &issuer_spki).unwrap();
    let log_spki = log_key.public_key_to_der().unwrap();
    let log_id = hash(MessageDigest::sha256(), &log_spki).unwrap();
    let timestamp_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let mut signed = Vec::new();
    signed.push(0u8);
    signed.push(0u8);
    signed.extend_from_slice(&timestamp_ms.to_be_bytes());
    signed.extend_from_slice(&1u16.to_be_bytes());
    signed.extend_from_slice(issuer_key_hash.as_ref());
    signed.extend_from_slice(&tbs);
    signed.extend_from_slice(&0u16.to_be_bytes());
    let mut signer = Signer::new(MessageDigest::sha256(), log_key).unwrap();
    signer.update(&signed).unwrap();
    let signature = signer.sign_to_vec().unwrap();
    let mut sct = Vec::new();
    sct.push(0u8);
    sct.extend_from_slice(log_id.as_ref());
    sct.extend_from_slice(&timestamp_ms.to_be_bytes());
    sct.extend_from_slice(&0u16.to_be_bytes());
    sct.push(4u8);
    sct.push(3u8);
    sct.extend_from_slice(&(signature.len() as u16).to_be_bytes());
    sct.extend_from_slice(&signature);
    let mut entries = Vec::new();
    entries.extend_from_slice(&(sct.len() as u16).to_be_bytes());
    entries.extend_from_slice(&sct);
    let mut tls_list = Vec::new();
    tls_list.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    tls_list.extend_from_slice(&entries);
    let ext_contents = der_tlv(0x04, &tls_list);
    let leaf = build_issued_leaf(
        ca_key,
        ca_cert,
        csr,
        dns,
        ips,
        &serial,
        now - 3600,
        now + days * 86400,
        Some(&ext_contents),
    );
    (leaf, log_spki)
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

fn pem_der(pem: &[u8], label: &str) -> Vec<u8> {
    let text = String::from_utf8_lossy(pem);
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text.find(&begin).unwrap() + begin.len();
    let stop = text[start..].find(&end).unwrap() + start;
    let b64: String = text[start..stop]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .unwrap()
}

#[test]
fn scep_pending_ra_ecdh_and_query_operations() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_pki_env();
    let dir = temp_dir("scep_full");
    let (ca_key, ca_cert) = make_ca_named("SCEP Full CA");
    let (ra_enc_key, ra_enc_cert) = make_ca_named("SCEP RA Encrypt");
    let (ra_sign_key, ra_sign_cert) = make_ca_named("SCEP RA Sign");
    let (_next_ca_key, next_ca_cert) = make_sub_ca(&ca_key, &ca_cert, "SCEP Next CA");
    let next_ca_cert_for_server = next_ca_cert.clone();
    let ca_path = dir.0.join("ca.pem");
    let ra_enc_path = dir.0.join("ra-enc.pem");
    let ra_sign_path = dir.0.join("ra-sign.pem");
    std::fs::write(&ca_path, ca_cert.to_pem().unwrap()).unwrap();
    std::fs::write(&ra_enc_path, ra_enc_cert.to_pem().unwrap()).unwrap();
    std::fs::write(&ra_sign_path, ra_sign_cert.to_pem().unwrap()).unwrap();
    let ca_key_pem = ca_key.private_key_to_pem_pkcs8().unwrap();
    let ca_cert_pem = ca_cert.to_pem().unwrap();
    let ra_enc_key_pem = ra_enc_key.private_key_to_pem_pkcs8().unwrap();
    let ra_enc_cert_pem = ra_enc_cert.to_pem().unwrap();
    let ra_sign_key_pem = ra_sign_key.private_key_to_pem_pkcs8().unwrap();
    let ra_sign_cert_pem = ra_sign_cert.to_pem().unwrap();
    let stored = Arc::new(Mutex::new(None::<(Vec<u8>, X509, Vec<u8>)>));
    let stored_thread = stored.clone();
    let server = MockServer::start(move |request, _base| {
        if request.method == "GET" && request.target.contains("operation=GetNextCACert") {
            let ca_cert = X509::from_pem(&ca_cert_pem).unwrap();
            let ca_key = PKey::private_key_from_pem(&ca_key_pem).unwrap();
            let body = scep_certrep(
                &ca_cert,
                &ca_key,
                std::slice::from_ref(&next_ca_cert_for_server),
                "0",
                b"nonce",
                "tx",
                None,
            );
            return HttpResponse::new(200, "OK")
                .header("Content-Type", "application/x-x509-next-ca-cert")
                .body(body);
        }
        if request.method != "POST" {
            return HttpResponse::new(404, "Not Found");
        }
        let ra_enc_cert = X509::from_pem(&ra_enc_cert_pem).unwrap();
        let ra_enc_key = PKey::private_key_from_pem(&ra_enc_key_pem).unwrap();
        let signed_der = decrypt_scep_request(&request.body, &ra_enc_key, &ra_enc_cert);
        let signed = Pkcs7::from_der(&signed_der).unwrap();
        let requester_cert = signed
            .signed()
            .and_then(|s| s.certificates())
            .and_then(|certs| certs.iter().next())
            .map(|cert| cert.to_owned())
            .expect("request must include requester certificate");
        let attrs = parse_scep_signed_attrs(&signed_der);
        let message_type =
            String::from_utf8(attrs.get(SCEP_MESSAGE_TYPE).unwrap()[0].clone()).unwrap();
        let request_nonce = attrs.get(SCEP_SENDER_NONCE).unwrap()[0].clone();
        let transaction_id =
            String::from_utf8(attrs.get(SCEP_TRANSACTION_ID).unwrap()[0].clone()).unwrap();
        let signer_cert = X509::from_pem(&ra_sign_cert_pem).unwrap();
        let signer_key = PKey::private_key_from_pem(&ra_sign_key_pem).unwrap();
        let ca_cert = X509::from_pem(&ca_cert_pem).unwrap();
        let ca_key = PKey::private_key_from_pem(&ca_key_pem).unwrap();
        match message_type.as_str() {
            "19" | "17" => {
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
                *stored_thread.lock().unwrap() =
                    Some((csr_der, requester_cert, request_nonce.clone()));
                let pending = scep_certrep(
                    &signer_cert,
                    &signer_key,
                    &[],
                    "3",
                    &request_nonce,
                    &transaction_id,
                    None,
                );
                HttpResponse::new(200, "OK")
                    .header("Content-Type", "application/x-pki-message")
                    .body(pending)
            }
            "20" => {
                let (csr_der, requester_cert, _) = stored_thread
                    .lock()
                    .unwrap()
                    .clone()
                    .expect("poll requires pending request");
                let csr = X509Req::from_der(&csr_der).unwrap();
                let issued = issue_leaf(&ca_key, &ca_cert, &csr, &["qaxon"], &["127.0.0.1"], 60);
                *stored_thread.lock().unwrap() =
                    Some((csr_der, requester_cert.clone(), request_nonce.clone()));
                let response = scep_certrep(
                    &signer_cert,
                    &signer_key,
                    &[issued],
                    "0",
                    &request_nonce,
                    &transaction_id,
                    None,
                );
                let mut recipients = Stack::new().unwrap();
                recipients.push(requester_cert).unwrap();
                let envelope = CmsContentInfo::encrypt(
                    &recipients,
                    &response,
                    openssl::symm::Cipher::aes_256_cbc(),
                    CMSOptions::BINARY,
                )
                .unwrap()
                .to_der()
                .unwrap();
                HttpResponse::new(200, "OK")
                    .header("Content-Type", "application/x-pki-message")
                    .body(envelope)
            }
            "21" => {
                let (csr_der, _, _) = stored_thread
                    .lock()
                    .unwrap()
                    .clone()
                    .expect("GetCert requires prior certificate");
                let csr = X509Req::from_der(&csr_der).unwrap();
                let issued = issue_leaf(&ca_key, &ca_cert, &csr, &["qaxon"], &["127.0.0.1"], 60);
                let response = scep_certrep(
                    &signer_cert,
                    &signer_key,
                    &[issued],
                    "0",
                    &request_nonce,
                    &transaction_id,
                    None,
                );
                HttpResponse::new(200, "OK")
                    .header("Content-Type", "application/x-pki-message")
                    .body(response)
            }
            "22" => {
                let (csr_der, _, _) = stored_thread
                    .lock()
                    .unwrap()
                    .clone()
                    .expect("GetCRL requires prior certificate");
                let csr = X509Req::from_der(&csr_der).unwrap();
                let issued = issue_leaf(&ca_key, &ca_cert, &csr, &["qaxon"], &["127.0.0.1"], 60);
                let crl = make_crl(&ca_key, &ca_cert, issued.serial_number());
                let response = scep_certrep_with_crls(
                    &signer_cert,
                    &signer_key,
                    &[],
                    &[crl],
                    "0",
                    &request_nonce,
                    &transaction_id,
                    None,
                );
                HttpResponse::new(200, "OK")
                    .header("Content-Type", "application/x-pki-message")
                    .body(response)
            }
            other => {
                let _ = other;
                HttpResponse::new(400, "Bad Request")
            }
        }
    });
    let cert_path = dir.0.join("host.crt");
    let key_path = dir.0.join("host.key");
    let challenge = dir.0.join("scep.challenge");
    write_secret(&challenge, b"scep-enroll-secret\n");
    let out_path = dir.0.join("scep-query.pem");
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
    std::env::set_var("QAXON_PKI_SCEP_MAX_POLLS", "3");
    std::env::set_var("QAXON_PKI_SCEP_POLL_MS", "10");
    std::env::set_var("QAXON_PKI_SCEP_RA_CERT_FILE", &ra_enc_path);
    std::env::set_var("QAXON_PKI_SCEP_RA_SIGN_CERT_FILE", &ra_sign_path);
    assert!(qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap());
    assert!(cert_path.is_file() && key_path.is_file());

    // GetCert using the existing installed certificate identity.
    std::env::set_var("QAXON_PKI_SCEP_OPERATION", "getcert");
    std::env::set_var("QAXON_PKI_SCEP_OUT_FILE", &out_path);
    assert!(qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap());
    let got_cert = std::fs::read_to_string(&out_path).unwrap();
    assert!(got_cert.contains("BEGIN CERTIFICATE"));
    assert_eq!(
        std::fs::metadata(&out_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // GetCRL.
    std::env::set_var("QAXON_PKI_SCEP_OPERATION", "getcrl");
    assert!(qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap());
    let got_crl = std::fs::read_to_string(&out_path).unwrap();
    assert!(got_crl.contains("BEGIN X509 CRL"), "output: {got_crl}");

    // GetNextCACert.
    std::env::set_var("QAXON_PKI_SCEP_OPERATION", "nextcacert");
    assert!(qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap());
    let got_next = std::fs::read_to_string(&out_path).unwrap();
    let next = X509::stack_from_pem(got_next.as_bytes()).unwrap();
    assert!(next
        .iter()
        .any(|cert| cert.to_der().unwrap() == next_ca_cert.to_der().unwrap()));
    clear_pki_env();
}

#[test]
fn scep_certrep_failure_is_rejected() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_pki_env();
    let dir = temp_dir("scep_fail");
    let (ca_key, ca_cert) = make_ca_named("SCEP Failure CA");
    let ca_path = dir.0.join("ca.pem");
    std::fs::write(&ca_path, ca_cert.to_pem().unwrap()).unwrap();
    let ca_key_pem = ca_key.private_key_to_pem_pkcs8().unwrap();
    let ca_cert_pem = ca_cert.to_pem().unwrap();
    let server = MockServer::start(move |request, _base| {
        let ca_cert = X509::from_pem(&ca_cert_pem).unwrap();
        let ca_key = PKey::private_key_from_pem(&ca_key_pem).unwrap();
        let signed_der = decrypt_scep_request(&request.body, &ca_key, &ca_cert);
        let attrs = parse_scep_signed_attrs(&signed_der);
        let nonce = attrs.get(SCEP_SENDER_NONCE).unwrap()[0].clone();
        let transaction_id =
            String::from_utf8(attrs.get(SCEP_TRANSACTION_ID).unwrap()[0].clone()).unwrap();
        let response = scep_certrep(
            &ca_cert,
            &ca_key,
            &[],
            "2",
            &nonce,
            &transaction_id,
            Some("2"),
        );
        HttpResponse::new(200, "OK")
            .header("Content-Type", "application/x-pki-message")
            .body(response)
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
    std::env::set_var("QAXON_PKI_MAX_RETRIES", "0");
    let error = qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap_err();
    assert!(error.contains("SCEP CertRep failure"), "{error}");
    assert!(error.contains("failInfo=2"), "{error}");
    assert!(!cert_path.exists() && !key_path.exists());
    clear_pki_env();
}

#[test]
fn est_rejects_malformed_csrattrs_and_missing_202_location() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for mode in ["malformed_attrs", "missing_location"] {
        clear_pki_env();
        let dir = temp_dir(&format!("est_neg_{mode}"));
        let (ca_key, ca_cert) = make_ca_named("EST Negative CA");
        let ca_path = dir.0.join("ca.pem");
        std::fs::write(&ca_path, ca_cert.to_pem().unwrap()).unwrap();
        let ca_key_pem = ca_key.private_key_to_pem_pkcs8().unwrap();
        let ca_cert_pem = ca_cert.to_pem().unwrap();
        let mode_owned = mode.to_string();
        let server = MockServer::start(move |request, _base| {
            let path = request.target.split('?').next().unwrap_or("");
            match (request.method.as_str(), path) {
                ("GET", "/est/csrattrs") => {
                    if mode_owned == "malformed_attrs" {
                        HttpResponse::new(200, "OK")
                            .header("Content-Type", "application/csrattrs")
                            .body(b"AAAA".to_vec())
                    } else {
                        HttpResponse::new(200, "OK")
                            .header("Content-Type", "application/csrattrs")
                            .body(
                                base64::engine::general_purpose::STANDARD
                                    .encode([0x30, 0x00])
                                    .into_bytes(),
                            )
                    }
                }
                ("POST", "/est/simpleenroll") => {
                    if mode_owned == "malformed_attrs" {
                        HttpResponse::new(500, "Server Error")
                    } else {
                        let _ = (&ca_key_pem, &ca_cert_pem);
                        HttpResponse::new(202, "Accepted").body(Vec::new())
                    }
                }
                _ => HttpResponse::new(404, "Not Found"),
            }
        });
        let cert_path = dir.0.join("host.crt");
        let key_path = dir.0.join("host.key");
        std::env::set_var("QAXON_PKI_ENROLL_URL", format!("{}/est", server.base));
        std::env::set_var("QAXON_PKI_ALLOW_INSECURE_HTTP", "1");
        std::env::set_var("QAXON_PKI_PROTOCOL", "est");
        std::env::set_var("QAXON_PKI_CA_FILE", &ca_path);
        std::env::set_var("QAXON_PKI_CERT_FILE", &cert_path);
        std::env::set_var("QAXON_PKI_KEY_FILE", &key_path);
        std::env::set_var("QAXON_PKI_SUBJECT_CN", "qaxon");
        std::env::set_var("QAXON_PKI_SAN_DNS", "qaxon");
        std::env::set_var("QAXON_PKI_EST_FETCH_CSRATTRS", "1");
        std::env::set_var("QAXON_PKI_MAX_RETRIES", "0");
        let error = qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap_err();
        if mode == "malformed_attrs" {
            assert!(
                error.contains("csrattrs") || error.contains("DER"),
                "{error}"
            );
        } else {
            assert!(error.contains("Location"), "{error}");
        }
    }
    clear_pki_env();
}

#[test]
fn pki_key_types_encrypted_keys_and_mldsa_enrollment() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_pki_env();
    let dir = temp_dir("key_types");
    let (ca_key, ca_cert) = make_ca(true);
    let ca_path = dir.0.join("ca.pem");
    std::fs::write(&ca_path, ca_cert.to_pem().unwrap()).unwrap();
    let ca_key_pem = ca_key.private_key_to_pem_pkcs8().unwrap();
    let ca_cert_pem = ca_cert.to_pem().unwrap();
    let server = MockServer::start(move |request, _base| {
        if request.method != "POST" {
            return HttpResponse::new(404, "Not Found");
        }
        let csr = X509Req::from_pem(&request.body).unwrap();
        let ca_cert = X509::from_pem(&ca_cert_pem).unwrap();
        let ca_key = PKey::private_key_from_pem(&ca_key_pem).unwrap();
        let leaf = issue_leaf(&ca_key, &ca_cert, &csr, &["qaxon"], &["127.0.0.1"], 90);
        HttpResponse::new(200, "OK")
            .header("Content-Type", "application/x-pem-file")
            .body(leaf.to_pem().unwrap())
    });
    let passphrase = dir.0.join("key.pass");
    write_secret(&passphrase, b"pki-passphrase\n");
    for key_type in ["rsa", "ed25519"] {
        clear_pki_env();
        let cert_path = dir.0.join(format!("{key_type}.crt"));
        let key_path = dir.0.join(format!("{key_type}.key"));
        std::env::set_var("QAXON_PKI_ENROLL_URL", format!("{}/enroll", server.base));
        std::env::set_var("QAXON_PKI_ALLOW_INSECURE_HTTP", "1");
        std::env::set_var("QAXON_PKI_PROTOCOL", "csr");
        std::env::set_var("QAXON_PKI_CA_FILE", &ca_path);
        std::env::set_var("QAXON_PKI_CERT_FILE", &cert_path);
        std::env::set_var("QAXON_PKI_KEY_FILE", &key_path);
        std::env::set_var("QAXON_PKI_SUBJECT_CN", "qaxon");
        std::env::set_var("QAXON_PKI_SAN_DNS", "qaxon");
        std::env::set_var("QAXON_PKI_SAN_IPS", "127.0.0.1");
        std::env::set_var("QAXON_PKI_KEY_TYPE", key_type);
        std::env::set_var("QAXON_PKI_KEY_PASSPHRASE_FILE", &passphrase);
        std::env::set_var("QAXON_PKI_RENEW_BEFORE_SECS", "60");
        assert!(qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap());
        let key_pem = std::fs::read(&key_path).unwrap();
        assert!(
            key_pem
                .windows(b"ENCRYPTED PRIVATE KEY".len())
                .any(|w| w == b"ENCRYPTED PRIVATE KEY"),
            "{key_type} enrollment key must be encrypted at rest"
        );
        assert_eq!(
            std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let cert = X509::from_pem(&std::fs::read(&cert_path).unwrap()).unwrap();
        let installed_key =
            PKey::private_key_from_pem_passphrase(&key_pem, b"pki-passphrase").unwrap();
        assert!(installed_key.public_eq(&cert.public_key().unwrap()));
        assert!(
            !qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap(),
            "{key_type} encrypted key must be parsed on the validity check"
        );
    }

    // ML-DSA-44/65/87 PKCS#10 enrollment with an ML-DSA CA, encrypted
    // ML-DSA PKCS#8 enrollment keys, and CSR verification of the selected
    // parameter set.
    clear_pki_env();
    let (ca_pkcs8, _) = qaxon_core::pq::generate_ml_dsa_65_keypair().unwrap();
    let ca_signer = Arc::new(qaxon_core::pq::PqSigner::from_pkcs8(&ca_pkcs8).unwrap());
    let now = now_epoch();
    let mldsa_ca_der = qaxon_core::pq_x509::generate_ml_dsa_ca(
        &ca_signer,
        "ML-DSA Enrollment CA",
        now - 3600,
        now + 3650 * 86400,
    )
    .unwrap();
    let mldsa_ca_pem = qaxon_core::pq_x509::der_to_pem(&mldsa_ca_der, "CERTIFICATE");
    let mldsa_ca_path = dir.0.join("mldsa-ca.pem");
    std::fs::write(&mldsa_ca_path, &mldsa_ca_pem).unwrap();
    let mldsa_server = MockServer::start(move |request, _base| {
        if request.method != "POST" {
            return HttpResponse::new(404, "Not Found");
        }
        let csr_der = pem_der(&request.body, "CERTIFICATE REQUEST");
        let mut pos = 0;
        let (_, outer, _) = test_read_tlv(&csr_der, &mut pos);
        let mut p = 0;
        let (_, request_info, request_info_raw) = test_read_tlv(outer, &mut p);
        let _alg = test_read_tlv(outer, &mut p);
        let (_, sig_bits, _) = test_read_tlv(outer, &mut p);
        let mut rp = 0;
        let _version = test_read_tlv(request_info, &mut rp);
        let _subject = test_read_tlv(request_info, &mut rp);
        let (_, spki, _) = test_read_tlv(request_info, &mut rp);
        let mut sp = 0;
        let _spki_alg = test_read_tlv(spki, &mut sp);
        let (_, public_bits, _) = test_read_tlv(spki, &mut sp);
        let public_key = &public_bits[1..];
        let signature = &sig_bits[1..];
        let algorithm = qaxon_core::pq::MlDsaAlgorithm::from_public_key_len(public_key.len())
            .expect("supported ML-DSA CSR public key length");
        qaxon_core::pq::verify_ml_dsa(algorithm, public_key, request_info_raw, signature).unwrap();
        let leaf = qaxon_core::pq_x509::generate_ml_dsa_leaf_for_public_key(
            &ca_signer,
            &mldsa_ca_der,
            public_key,
            "qaxon",
            &["qaxon"],
            &["127.0.0.1"],
            now - 3600,
            now + 90 * 86400,
        )
        .unwrap();
        let mut body = qaxon_core::pq_x509::der_to_pem(&leaf, "CERTIFICATE").into_bytes();
        body.extend_from_slice(mldsa_ca_pem.as_bytes());
        HttpResponse::new(200, "OK")
            .header("Content-Type", "application/x-pem-file")
            .body(body)
    });
    let mldsa_passphrase = dir.0.join("mldsa.pass");
    write_secret(&mldsa_passphrase, b"mldsa-passphrase\n");
    for key_type in ["mldsa44", "mldsa65", "mldsa87"] {
        clear_pki_env();
        let cert_path = dir.0.join(format!("{key_type}.crt"));
        let key_path = dir.0.join(format!("{key_type}.key"));
        std::env::set_var(
            "QAXON_PKI_ENROLL_URL",
            format!("{}/enroll", mldsa_server.base),
        );
        std::env::set_var("QAXON_PKI_ALLOW_INSECURE_HTTP", "1");
        std::env::set_var("QAXON_PKI_PROTOCOL", "csr");
        std::env::set_var("QAXON_PKI_CA_FILE", &mldsa_ca_path);
        std::env::set_var("QAXON_PKI_CERT_FILE", &cert_path);
        std::env::set_var("QAXON_PKI_KEY_FILE", &key_path);
        std::env::set_var("QAXON_PKI_SUBJECT_CN", "qaxon");
        std::env::set_var("QAXON_PKI_SAN_DNS", "qaxon");
        std::env::set_var("QAXON_PKI_SAN_IPS", "127.0.0.1");
        std::env::set_var("QAXON_PKI_KEY_TYPE", key_type);
        std::env::set_var("QAXON_PKI_KEY_PASSPHRASE_FILE", &mldsa_passphrase);
        std::env::set_var("QAXON_PKI_RENEW_BEFORE_SECS", "60");
        assert!(
            qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap(),
            "{key_type} enrollment failed"
        );
        let cert_pem = std::fs::read(&cert_path).unwrap();
        let leaf_der = pem_der(&cert_pem, "CERTIFICATE");
        assert!(qaxon_core::pq_x509::is_ml_dsa_certificate(&leaf_der));
        let key_pem = std::fs::read(&key_path).unwrap();
        assert!(
            key_pem
                .windows(b"ENCRYPTED PRIVATE KEY".len())
                .any(|window| window == b"ENCRYPTED PRIVATE KEY"),
            "{key_type} enrollment key must be encrypted at rest"
        );
        let signer =
            qaxon_core::pq::PqSigner::from_pem_or_der(&key_pem, Some(b"mldsa-passphrase")).unwrap();
        let expected_algorithm = match key_type {
            "mldsa44" => qaxon_core::pq::MlDsaAlgorithm::MlDsa44,
            "mldsa65" => qaxon_core::pq::MlDsaAlgorithm::MlDsa65,
            "mldsa87" => qaxon_core::pq::MlDsaAlgorithm::MlDsa87,
            _ => unreachable!(),
        };
        assert_eq!(signer.algorithm(), expected_algorithm);
        assert_eq!(
            std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(
            !qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap(),
            "{key_type} valid ML-DSA certificate/key must pass the validity check"
        );
    }
    clear_pki_env();
}

#[test]
fn acme_account_rollover_deactivation_and_revocation_work() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_pki_env();
    let dir = temp_dir("acme_manage");
    let (_ca_key, ca_cert) = make_ca(true);
    let ca_path = dir.0.join("ca.pem");
    std::fs::write(&ca_path, ca_cert.to_pem().unwrap()).unwrap();
    let cert_path = dir.0.join("host.crt");
    let key_path = dir.0.join("host.key");
    let account_key_path = dir.0.join("account.key");
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let old_key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    write_secret(
        &account_key_path,
        &old_key.private_key_to_pem_pkcs8().unwrap(),
    );
    let old_public = old_key.public_key_to_der().unwrap();
    // Self-signed certificate to revoke.
    let revoke_key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "revoke-me").unwrap();
    let name = name.build();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder.set_serial_number(&next_serial()).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&revoke_key).unwrap();
    builder
        .set_not_before(&Asn1Time::from_unix(now_epoch() - 60).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::from_unix(now_epoch() + 86400).unwrap())
        .unwrap();
    builder.sign(&revoke_key, MessageDigest::sha256()).unwrap();
    let revoke_cert = builder.build();
    let revoke_der = revoke_cert.to_der().unwrap();
    std::fs::write(&cert_path, revoke_cert.to_pem().unwrap()).unwrap();
    write_secret(&key_path, &revoke_key.private_key_to_pem_pkcs8().unwrap());

    let updated_key_seen = Arc::new(AtomicBool::new(false));
    let deactivated = Arc::new(AtomicBool::new(false));
    let revoked = Arc::new(AtomicBool::new(false));
    let state = (
        updated_key_seen.clone(),
        deactivated.clone(),
        revoked.clone(),
    );
    let server = MockServer::start(move |request, base| {
        let nonce = || HttpResponse::new(200, "OK").header("Replay-Nonce", "nonce-1");
        let path = request.target.split('?').next().unwrap_or("");
        match (request.method.as_str(), path) {
            ("GET", "/directory") => HttpResponse::new(200, "OK")
                .header("Replay-Nonce", "nonce-0")
                .json(serde_json::json!({
                    "newNonce": format!("{base}/new-nonce"),
                    "newAccount": format!("{base}/new-account"),
                    "newOrder": format!("{base}/new-order"),
                    "keyChange": format!("{base}/key-change"),
                    "revokeCert": format!("{base}/revoke-cert"),
                })),
            ("HEAD", "/new-nonce") => {
                HttpResponse::new(200, "OK").header("Replay-Nonce", "nonce-1")
            }
            ("POST", "/new-account") => HttpResponse::new(201, "Created")
                .header("Replay-Nonce", "nonce-2")
                .header("Location", format!("{base}/acct/1"))
                .json(serde_json::json!({"status": "valid"})),
            ("POST", "/key-change") => {
                let outer: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let inner: serde_json::Value =
                    serde_json::from_slice(&b64url_decode(outer["payload"].as_str().unwrap()))
                        .unwrap();
                let inner_protected: serde_json::Value =
                    serde_json::from_slice(&b64url_decode(inner["protected"].as_str().unwrap()))
                        .unwrap();
                let inner_payload: serde_json::Value =
                    serde_json::from_slice(&b64url_decode(inner["payload"].as_str().unwrap()))
                        .unwrap();
                assert_eq!(inner_protected["jwk"]["crv"], "P-256");
                assert_eq!(inner_payload["account"], format!("{base}/acct/1"));
                assert_eq!(inner_payload["oldKey"]["crv"], "P-256");
                assert!(!inner["signature"].as_str().unwrap().is_empty());
                state.0.store(true, Ordering::SeqCst);
                HttpResponse::new(200, "OK")
                    .header("Replay-Nonce", "nonce-3")
                    .json(serde_json::json!({"status": "valid"}))
            }
            ("POST", "/acct/1") => {
                let jws: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let payload: serde_json::Value =
                    serde_json::from_slice(&b64url_decode(jws["payload"].as_str().unwrap()))
                        .unwrap();
                assert_eq!(payload["status"], "deactivated");
                state.1.store(true, Ordering::SeqCst);
                HttpResponse::new(200, "OK")
                    .header("Replay-Nonce", "nonce-4")
                    .json(serde_json::json!({"status": "deactivated"}))
            }
            ("POST", "/revoke-cert") => {
                let jws: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let payload: serde_json::Value =
                    serde_json::from_slice(&b64url_decode(jws["payload"].as_str().unwrap()))
                        .unwrap();
                let der = b64url_decode(payload["certificate"].as_str().unwrap());
                assert_eq!(der, revoke_der);
                assert_eq!(payload["reason"], 1);
                state.2.store(true, Ordering::SeqCst);
                HttpResponse::new(200, "OK")
                    .header("Replay-Nonce", "nonce-5")
                    .json(serde_json::json!({"status": "revoked"}))
            }
            _ => nonce(),
        }
    });
    std::env::set_var("QAXON_PKI_ENROLL_URL", format!("{}/directory", server.base));
    std::env::set_var("QAXON_PKI_ALLOW_INSECURE_HTTP", "1");
    std::env::set_var("QAXON_PKI_PROTOCOL", "acme");
    std::env::set_var("QAXON_PKI_CA_FILE", &ca_path);
    std::env::set_var("QAXON_PKI_CERT_FILE", &cert_path);
    std::env::set_var("QAXON_PKI_KEY_FILE", &key_path);
    std::env::set_var("QAXON_PKI_SUBJECT_CN", "qaxon");
    std::env::set_var("QAXON_PKI_SAN_DNS", "qaxon");
    std::env::set_var("QAXON_PKI_ACME_ACCOUNT_KEY_FILE", &account_key_path);

    std::env::set_var("QAXON_PKI_ACME_OPERATION", "rollover");
    assert!(qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap());
    assert!(updated_key_seen.load(Ordering::SeqCst));
    let new_key = PKey::private_key_from_pem(&std::fs::read(&account_key_path).unwrap()).unwrap();
    assert_ne!(new_key.public_key_to_der().unwrap(), old_public);
    assert_eq!(
        std::fs::metadata(&account_key_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    std::env::set_var("QAXON_PKI_ACME_OPERATION", "deactivate");
    assert!(qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap());
    assert!(deactivated.load(Ordering::SeqCst));

    std::env::set_var("QAXON_PKI_ACME_OPERATION", "revoke");
    std::env::set_var("QAXON_PKI_ACME_REVOKE_REASON", "1");
    assert!(qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap());
    assert!(revoked.load(Ordering::SeqCst));
    clear_pki_env();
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
        let csrattrs = seen
            .iter()
            .position(|p| p.starts_with("GET /est/csrattrs"))
            .expect("EST /csrattrs must be fetched");
        let enroll = seen
            .iter()
            .position(|p| p.starts_with("POST /est/simpleenroll"))
            .expect("EST enrollment POST must be sent");
        assert!(
            csrattrs < enroll,
            "EST /csrattrs must be fetched before building/submitting the CSR: {seen:?}"
        );
        assert!(seen.iter().any(|p| p.starts_with("GET /est/cacerts")));
    }
    let cache_path = cert_path.with_extension("est-cacerts.pem");
    assert!(
        cache_path.is_file(),
        "fetched /cacerts material must be persisted"
    );
    let cached = X509::stack_from_pem(&std::fs::read(&cache_path).unwrap()).unwrap();
    assert!(
        cached
            .iter()
            .any(|cert| cert.to_der().unwrap() == ca_cert.to_der().unwrap()),
        "cached /cacerts must contain the fetched CA"
    );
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
    let listener_probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let listener_port = listener_probe.local_addr().unwrap().port();
    drop(listener_probe);
    let eab_secret = b"0123456789abcdef0123456789abcdef";
    let eab_secret_b64 = b64url(eab_secret);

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
                let payload: serde_json::Value =
                    serde_json::from_slice(&b64url_decode(jws["payload"].as_str().unwrap()))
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
                let eab = payload
                    .get("externalAccountBinding")
                    .expect("EAB must be present");
                let eab_protected: serde_json::Value =
                    serde_json::from_slice(&b64url_decode(eab["protected"].as_str().unwrap()))
                        .unwrap();
                assert_eq!(eab_protected["alg"], "HS256");
                assert_eq!(eab_protected["kid"], "eab-kid");
                assert_eq!(eab_protected["url"], format!("{base}/new-account"));
                let eab_payload: serde_json::Value =
                    serde_json::from_slice(&b64url_decode(eab["payload"].as_str().unwrap()))
                        .unwrap();
                assert_eq!(&eab_payload, jwk);
                let sig = b64url_decode(eab["signature"].as_str().unwrap());
                let signing_input = format!(
                    "{}.{}",
                    eab["protected"].as_str().unwrap(),
                    eab["payload"].as_str().unwrap()
                );
                let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, eab_secret);
                ring::hmac::verify(&key, signing_input.as_bytes(), &sig)
                    .expect("EAB HMAC must verify");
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
                let mut stream = TcpStream::connect(("127.0.0.1", listener_port)).unwrap();
                stream
                    .write_all(
                        b"GET /.well-known/acme-challenge/tok123 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
                    )
                    .unwrap();
                let mut response = Vec::new();
                stream.read_to_end(&mut response).unwrap();
                let response = String::from_utf8_lossy(&response);
                let body = response.split("\r\n\r\n").nth(1).unwrap_or("");
                assert_eq!(
                    body, expected,
                    "ACME built-in http-01 listener must serve the key authorization"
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
    let eab_hmac_file = dir.0.join("eab.hmac");
    write_secret(&eab_hmac_file, &eab_secret_b64.into_bytes());
    std::env::set_var("QAXON_PKI_ENROLL_URL", format!("{}/directory", server.base));
    std::env::set_var("QAXON_PKI_ALLOW_INSECURE_HTTP", "1");
    std::env::set_var("QAXON_PKI_PROTOCOL", "acme");
    std::env::set_var("QAXON_PKI_CA_FILE", &ca_path);
    std::env::set_var("QAXON_PKI_CERT_FILE", &cert_path);
    std::env::set_var("QAXON_PKI_KEY_FILE", &key_path);
    std::env::set_var("QAXON_PKI_SUBJECT_CN", "qaxon");
    std::env::set_var("QAXON_PKI_SAN_DNS", "qaxon");
    std::env::set_var("QAXON_PKI_ACME_ACCOUNT_KEY_FILE", &account_key);
    std::env::set_var(
        "QAXON_PKI_ACME_HTTP01_LISTEN",
        format!("127.0.0.1:{listener_port}"),
    );
    std::env::set_var("QAXON_PKI_ACME_EAB_KID", "eab-kid");
    std::env::set_var("QAXON_PKI_ACME_EAB_HMAC_FILE", &eab_hmac_file);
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

const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const OID_DATA: &str = "1.2.840.113549.1.7.1";
const OID_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const OID_ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const OID_RSA_SHA256: &str = "1.2.840.113549.1.1.11";
const SCEP_MESSAGE_TYPE: &str = "2.16.840.1.113733.1.9.2";
const SCEP_PKI_STATUS: &str = "2.16.840.1.113733.1.9.3";
const SCEP_FAIL_INFO: &str = "2.16.840.1.113733.1.9.4";
const SCEP_SENDER_NONCE: &str = "2.16.840.1.113733.1.9.5";
const SCEP_RECIPIENT_NONCE: &str = "2.16.840.1.113733.1.9.6";
const SCEP_TRANSACTION_ID: &str = "2.16.840.1.113733.1.9.7";

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else if len <= 0xffff {
        vec![0x82, (len >> 8) as u8, len as u8]
    } else {
        vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let content: Vec<u8> = parts.iter().flat_map(|part| part.iter().copied()).collect();
    der_tlv(0x30, &content)
}

fn oid_der(oid: &str) -> Vec<u8> {
    let arcs: Vec<u64> = oid.split('.').map(|a| a.parse().unwrap()).collect();
    let mut out = Vec::new();
    fn arc(mut value: u64, out: &mut Vec<u8>) {
        let mut buf = [0u8; 10];
        let mut pos = buf.len();
        pos -= 1;
        buf[pos] = (value & 0x7f) as u8;
        value >>= 7;
        while value > 0 {
            pos -= 1;
            buf[pos] = ((value & 0x7f) as u8) | 0x80;
            value >>= 7;
        }
        out.extend_from_slice(&buf[pos..]);
    }
    arc(arcs[0] * 40 + arcs[1], &mut out);
    for a in &arcs[2..] {
        arc(*a, &mut out);
    }
    der_tlv(0x06, &out)
}

fn test_read_tlv<'a>(data: &'a [u8], pos: &mut usize) -> (u8, &'a [u8], &'a [u8]) {
    let start = *pos;
    let tag = data[*pos];
    *pos += 1;
    let first = data[*pos];
    *pos += 1;
    let len = if first & 0x80 == 0 {
        first as usize
    } else {
        let count = (first & 0x7f) as usize;
        let mut value = 0usize;
        for _ in 0..count {
            value = (value << 8) | data[*pos] as usize;
            *pos += 1;
        }
        value
    };
    let content = &data[*pos..*pos + len];
    *pos += len;
    (tag, content, &data[start..*pos])
}

fn parse_scep_signed_attrs(cms_der: &[u8]) -> HashMap<String, Vec<Vec<u8>>> {
    let mut pos = 0;
    let (_, outer, _) = test_read_tlv(cms_der, &mut pos);
    let mut p = 0;
    let _ = test_read_tlv(outer, &mut p);
    let (_, wrapper, _) = test_read_tlv(outer, &mut p);
    let mut wp = 0;
    let (_, signed_data, _) = test_read_tlv(wrapper, &mut wp);
    let mut sp = 0;
    for _ in 0..3 {
        let _ = test_read_tlv(signed_data, &mut sp);
    }
    if sp < signed_data.len() && signed_data[sp] == 0xa0 {
        let _ = test_read_tlv(signed_data, &mut sp);
    }
    if sp < signed_data.len() && signed_data[sp] == 0xa1 {
        let _ = test_read_tlv(signed_data, &mut sp);
    }
    let (_, signer_infos, _) = test_read_tlv(signed_data, &mut sp);
    let mut ip = 0;
    let (_, signer_info, _) = test_read_tlv(signer_infos, &mut ip);
    let mut sip = 0;
    for _ in 0..3 {
        let _ = test_read_tlv(signer_info, &mut sip);
    }
    let (_, signed_attrs, _) = test_read_tlv(signer_info, &mut sip);
    let mut attrs = HashMap::new();
    let mut ap = 0;
    while ap < signed_attrs.len() {
        let (_, attr, _) = test_read_tlv(signed_attrs, &mut ap);
        let mut xp = 0;
        let (_, oid, _) = test_read_tlv(attr, &mut xp);
        let oid_text = qaxon_core::pq_x509::oid_to_string_public(oid).unwrap();
        let (_, values, _) = test_read_tlv(attr, &mut xp);
        let mut vp = 0;
        let mut parsed = Vec::new();
        while vp < values.len() {
            let (_, value, _) = test_read_tlv(values, &mut vp);
            parsed.push(value.to_vec());
        }
        attrs.insert(oid_text, parsed);
    }
    attrs
}

fn decrypt_scep_request(body: &[u8], key: &PKey<Private>, cert: &X509) -> Vec<u8> {
    if let Ok(envelope) = Pkcs7::from_der(body) {
        if envelope.signed().is_some() {
            return body.to_vec();
        }
        if let Ok(decrypted) = envelope.decrypt(key, cert, Pkcs7Flags::empty()) {
            return decrypted;
        }
    }
    CmsContentInfo::from_der(body)
        .unwrap()
        .decrypt(key, cert)
        .unwrap()
}

fn scep_attr(oid: &str, value: Vec<u8>) -> Vec<u8> {
    der_seq(&[&oid_der(oid), &der_tlv(0x31, &value)])
}

#[allow(clippy::too_many_arguments)]
fn scep_certrep_with_crls(
    ca_cert: &X509,
    ca_key: &PKey<Private>,
    certs: &[X509],
    crls: &[Vec<u8>],
    status: &str,
    recipient_nonce: &[u8],
    transaction_id: &str,
    fail_info: Option<&str>,
) -> Vec<u8> {
    let mut attrs = vec![
        scep_attr(OID_CONTENT_TYPE, oid_der(OID_DATA)),
        scep_attr(
            OID_MESSAGE_DIGEST,
            der_tlv(0x04, hash(MessageDigest::sha256(), b"").unwrap().as_ref()),
        ),
        scep_attr(SCEP_MESSAGE_TYPE, der_tlv(0x13, b"3")),
        scep_attr(SCEP_PKI_STATUS, der_tlv(0x13, status.as_bytes())),
        scep_attr(SCEP_SENDER_NONCE, der_tlv(0x04, b"server-nonce")),
        scep_attr(SCEP_RECIPIENT_NONCE, der_tlv(0x04, recipient_nonce)),
        scep_attr(
            SCEP_TRANSACTION_ID,
            der_tlv(0x13, transaction_id.as_bytes()),
        ),
    ];
    if let Some(fail) = fail_info {
        attrs.push(scep_attr(SCEP_FAIL_INFO, der_tlv(0x13, fail.as_bytes())));
    }
    attrs.sort();
    let attrs_content: Vec<u8> = attrs.iter().flat_map(|a| a.iter().copied()).collect();
    let attrs_set = der_tlv(0x31, &attrs_content);
    let signature = {
        let mut signer = Signer::new(MessageDigest::sha256(), ca_key).unwrap();
        signer.update(&attrs_set).unwrap();
        signer.sign_to_vec().unwrap()
    };
    let sig_alg = if ca_key.id() == openssl::pkey::Id::EC {
        der_seq(&[&oid_der(OID_ECDSA_SHA256)])
    } else {
        der_seq(&[&oid_der(OID_RSA_SHA256), &der_tlv(0x05, &[])])
    };
    let sha256_alg = der_seq(&[&oid_der(OID_SHA256)]);
    let mut cert_content = ca_cert.to_der().unwrap();
    for cert in certs {
        cert_content.extend_from_slice(&cert.to_der().unwrap());
    }
    let certs_wrapper = der_tlv(0xa0, &cert_content);
    let issuer = ca_cert.issuer_name().to_der().unwrap();
    let serial_bytes = ca_cert.serial_number().to_bn().unwrap().to_vec();
    let mut serial_content = if serial_bytes[0] & 0x80 != 0 {
        let mut v = vec![0];
        v.extend_from_slice(&serial_bytes);
        v
    } else {
        serial_bytes
    };
    while serial_content.len() > 1 && serial_content[0] == 0 && serial_content[1] & 0x80 == 0 {
        serial_content.remove(0);
    }
    let serial = der_tlv(0x02, &serial_content);
    let sid = der_seq(&[&issuer, &serial]);
    let version = der_tlv(0x02, &[1]);
    let signer_info = der_seq(&[
        &version,
        &sid,
        &sha256_alg,
        &der_tlv(0xa0, &attrs_content),
        &sig_alg,
        &der_tlv(0x04, &signature),
    ]);
    let signer_infos = der_tlv(0x31, &signer_info);
    let encap = der_seq(&[&oid_der(OID_DATA)]);
    let digest_set = der_tlv(0x31, &sha256_alg);
    let mut signed_parts: Vec<Vec<u8>> = vec![version, digest_set, encap, certs_wrapper];
    if !crls.is_empty() {
        let crl_content: Vec<u8> = crls.iter().flat_map(|crl| crl.iter().copied()).collect();
        signed_parts.push(der_tlv(0xa1, &crl_content));
    }
    signed_parts.push(signer_infos);
    let refs: Vec<&[u8]> = signed_parts.iter().map(Vec::as_slice).collect();
    let signed_data = der_seq(&refs);
    der_seq(&[&oid_der(OID_SIGNED_DATA), &der_tlv(0xa0, &signed_data)])
}

fn scep_certrep(
    ca_cert: &X509,
    ca_key: &PKey<Private>,
    certs: &[X509],
    status: &str,
    recipient_nonce: &[u8],
    transaction_id: &str,
    fail_info: Option<&str>,
) -> Vec<u8> {
    scep_certrep_with_crls(
        ca_cert,
        ca_key,
        certs,
        &[],
        status,
        recipient_nonce,
        transaction_id,
        fail_info,
    )
}

fn make_sub_ca(
    issuer_key: &PKey<Private>,
    issuer_cert: &X509,
    common_name: &str,
) -> (PKey<Private>, X509) {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", common_name).unwrap();
    let name = name.build();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder.set_serial_number(&next_serial()).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(issuer_cert.subject_name()).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&Asn1Time::from_unix(now_epoch() - 3600).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::from_unix(now_epoch() + 3650 * 86400).unwrap())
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
    builder.sign(issuer_key, MessageDigest::sha256()).unwrap();
    (key, builder.build())
}

fn make_crl(
    ca_key: &PKey<Private>,
    ca_cert: &X509,
    serial: &openssl::asn1::Asn1IntegerRef,
) -> Vec<u8> {
    use openssl::x509::X509Extension;
    let mut builder = X509CrlBuilder::new().unwrap();
    builder.set_issuer_name(ca_cert.subject_name()).unwrap();
    builder
        .set_last_update(&Asn1Time::from_unix(now_epoch() - 60).unwrap())
        .unwrap();
    builder
        .set_next_update(&Asn1Time::from_unix(now_epoch() + 86400).unwrap())
        .unwrap();
    let revoked = {
        let mut r = X509RevokedBuilder::new().unwrap();
        r.set_serial_number(serial).unwrap();
        r.set_revocation_date(&Asn1Time::from_unix(now_epoch() - 60).unwrap())
            .unwrap();
        r.build()
    };
    builder.add_revoked(revoked).unwrap();
    let aki_oid = Asn1Object::from_str("2.5.29.35").unwrap();
    let aki_value = Asn1OctetString::new_from_bytes(&[0x30, 0x00]).unwrap();
    builder
        .append_extension(X509Extension::new_from_der(&aki_oid, false, &aki_value).unwrap())
        .unwrap();
    let number = CrlNumber::new(BigNum::from_u32(1).unwrap())
        .unwrap()
        .build()
        .unwrap();
    builder.append_extension(number).unwrap();
    builder.sign(ca_key, MessageDigest::sha256()).unwrap();
    builder.build().unwrap().to_der().unwrap()
}

#[test]
fn est_202_location_polling_csrattrs_gating_and_ca_rotation_cache() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_pki_env();
    let dir = temp_dir("est_202");
    let (old_ca_key, old_ca_cert) = make_ca(true);
    let (new_ca_key, new_ca_cert) = make_ca_named("Rotated PKI CA");
    let ca_path = dir.0.join("ca.pem");
    std::fs::write(&ca_path, old_ca_cert.to_pem().unwrap()).unwrap();
    let new_ca_pem = new_ca_cert.to_pem().unwrap();
    let new_ca_key_pem = new_ca_key.private_key_to_pem_pkcs8().unwrap();
    let (cacerts_p7, _) = p7_sign_certs(
        &old_ca_cert,
        &old_ca_key,
        std::slice::from_ref(&new_ca_cert),
    );
    let cacerts_p7 = Arc::new(cacerts_p7);
    let issued_pem = Arc::new(Mutex::new(Vec::<u8>::new()));
    let issued_for_poll = issued_pem.clone();
    let polls = Arc::new(AtomicU32::new(0));
    let polls_thread = polls.clone();
    let posts = Arc::new(AtomicU32::new(0));
    let posts_thread = posts.clone();
    let paths = Arc::new(Mutex::new(Vec::<String>::new()));
    let paths_thread = paths.clone();
    let server = MockServer::start(move |request, _base| {
        paths_thread
            .lock()
            .unwrap()
            .push(format!("{} {}", request.method, request.target));
        let path = request.target.split('?').next().unwrap_or("");
        match (request.method.as_str(), path) {
            ("GET", "/est/csrattrs") => {
                let der = vec![0x30, 0x00];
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
            ("POST", "/est/simpleenroll") => {
                posts_thread.fetch_add(1, Ordering::SeqCst);
                let csr_der = base64::engine::general_purpose::STANDARD
                    .decode(
                        request
                            .body
                            .iter()
                            .copied()
                            .filter(|b| !b.is_ascii_whitespace())
                            .collect::<Vec<u8>>(),
                    )
                    .unwrap();
                assert!(!csr_der
                    .windows(9)
                    .any(|w| w == [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x07]));
                let csr = X509Req::from_der(&csr_der).unwrap();
                let new_ca_cert = X509::from_pem(&new_ca_pem).unwrap();
                let new_ca_key = PKey::private_key_from_pem(&new_ca_key_pem).unwrap();
                let leaf = issue_leaf(
                    &new_ca_key,
                    &new_ca_cert,
                    &csr,
                    &["qaxon"],
                    &["127.0.0.1"],
                    60,
                );
                let mut body = leaf.to_pem().unwrap();
                body.extend_from_slice(&new_ca_pem);
                *issued_for_poll.lock().unwrap() = body.clone();
                HttpResponse::new(202, "Accepted")
                    .header("Location", "/est/status/1")
                    .header("Retry-After", "0")
                    .body(Vec::new())
            }
            ("GET", "/est/status/1") => {
                let n = polls_thread.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    HttpResponse::new(202, "Accepted")
                        .header("Location", "/est/status/1")
                        .header("Retry-After", "0")
                } else {
                    HttpResponse::new(200, "OK")
                        .header("Content-Type", "application/pem-certificate-chain")
                        .body(issued_pem.lock().unwrap().clone())
                }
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
    std::env::set_var("QAXON_PKI_EST_FETCH_CSRATTRS", "1");
    std::env::set_var("QAXON_PKI_EST_CHALLENGE_PASSWORD_FILE", &challenge);
    std::env::set_var("QAXON_PKI_RENEW_BEFORE_SECS", "60");
    assert!(qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap());
    assert_eq!(
        posts.load(Ordering::SeqCst),
        1,
        "202 must poll Location, not repeat POST"
    );
    assert!(polls.load(Ordering::SeqCst) >= 2);
    let seen = paths.lock().unwrap();
    let csrattrs = seen
        .iter()
        .position(|p| p.starts_with("GET /est/csrattrs"))
        .unwrap();
    let enroll = seen
        .iter()
        .position(|p| p.starts_with("POST /est/simpleenroll"))
        .unwrap();
    assert!(csrattrs < enroll);
    assert!(seen.iter().any(|p| p.starts_with("GET /est/status/1")));
    drop(seen);
    let cache_path = cert_path.with_extension("est-cacerts.pem");
    assert!(cache_path.is_file());
    let cached = X509::stack_from_pem(&std::fs::read(&cache_path).unwrap()).unwrap();
    assert!(cached
        .iter()
        .any(|cert| cert.to_der().unwrap() == new_ca_cert.to_der().unwrap()));
    // The cached /cacerts trust material is reused on the next check, so the
    // installed certificate (signed by the rotated CA) is considered valid.
    assert!(!qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap());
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
        let attrs = parse_scep_signed_attrs(&signed_der);
        let request_nonce = attrs.get(SCEP_SENDER_NONCE).unwrap()[0].clone();
        let transaction_id =
            String::from_utf8(attrs.get(SCEP_TRANSACTION_ID).unwrap()[0].clone()).unwrap();
        let csr = X509Req::from_der(&csr_der).unwrap();
        let issued = issue_leaf(&ca_key, &ca_cert, &csr, &["qaxon"], &["127.0.0.1"], 30);
        let response_der = scep_certrep(
            &ca_cert,
            &ca_key,
            &[issued],
            "0",
            &request_nonce,
            &transaction_id,
            None,
        );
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

#[test]
fn csr_enrollment_enforces_certificate_transparency() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_pki_env();
    let dir = temp_dir("csr_ct");
    let (ca_key, ca_cert) = make_ca(true);
    let log_key = {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
    };
    let log_spki = log_key.public_key_to_der().unwrap();
    let log_id: String = hash(MessageDigest::sha256(), &log_spki)
        .unwrap()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let trust_path = dir.0.join("ct_logs.txt");
    let trust_text = format!(
        "{log_id} {} test-operator\n",
        base64::engine::general_purpose::STANDARD.encode(&log_spki)
    );
    std::fs::write(&trust_path, trust_text).unwrap();
    let ca_path = dir.0.join("ca.pem");
    std::fs::write(&ca_path, ca_cert.to_pem().unwrap()).unwrap();
    let ca_key_pem = ca_key.private_key_to_pem_pkcs8().unwrap();
    let ca_cert_pem = ca_cert.to_pem().unwrap();
    let log_key_pem = log_key.private_key_to_pem_pkcs8().unwrap();
    let include_sct = Arc::new(AtomicBool::new(true));
    let include_sct_server = include_sct.clone();
    let server = MockServer::start(move |request, _base| {
        if request.method != "POST" {
            return HttpResponse::new(404, "Not Found");
        }
        let csr = X509Req::from_pem(&request.body).unwrap();
        let ca_cert = X509::from_pem(&ca_cert_pem).unwrap();
        let ca_key = PKey::private_key_from_pem(&ca_key_pem).unwrap();
        let log_key = PKey::private_key_from_pem(&log_key_pem).unwrap();
        let leaf = if include_sct_server.load(Ordering::SeqCst) {
            issue_leaf_with_sct(
                &ca_key,
                &ca_cert,
                &csr,
                &["qaxon"],
                &["127.0.0.1"],
                30,
                &log_key,
            )
            .0
        } else {
            issue_leaf(&ca_key, &ca_cert, &csr, &["qaxon"], &["127.0.0.1"], 30)
        };
        HttpResponse::new(200, "OK")
            .header("Content-Type", "application/x-pem-file")
            .body(leaf.to_pem().unwrap())
    });
    let cert_path = dir.0.join("host.crt");
    let key_path = dir.0.join("host.key");
    std::env::set_var("QAXON_PKI_ENROLL_URL", format!("{}/enroll", server.base));
    std::env::set_var("QAXON_PKI_ALLOW_INSECURE_HTTP", "1");
    std::env::set_var("QAXON_PKI_PROTOCOL", "csr");
    std::env::set_var("QAXON_PKI_CA_FILE", &ca_path);
    std::env::set_var("QAXON_PKI_CERT_FILE", &cert_path);
    std::env::set_var("QAXON_PKI_KEY_FILE", &key_path);
    std::env::set_var("QAXON_PKI_SUBJECT_CN", "qaxon");
    std::env::set_var("QAXON_PKI_SAN_DNS", "qaxon");
    std::env::set_var("QAXON_PKI_SAN_IPS", "127.0.0.1");
    std::env::set_var("QAXON_PKI_MAX_RETRIES", "0");
    std::env::set_var("QAXON_CT_REQUIRE", "1");
    std::env::set_var("QAXON_CT_LOG_TRUST_FILE", &trust_path);

    assert!(qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap());
    assert!(cert_path.is_file() && key_path.is_file());
    std::fs::remove_file(&cert_path).unwrap();
    std::fs::remove_file(&key_path).unwrap();
    include_sct.store(false, Ordering::SeqCst);
    let error = qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap_err();
    assert!(
        error.contains("SCT") || error.contains("CT"),
        "unexpected CT enrollment error: {error}"
    );
    assert!(!cert_path.exists() && !key_path.exists());
    clear_pki_env();
}

fn run_pki_openssl(args: &[&str], cwd: &Path) {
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

fn pki_utc_stamp(epoch_secs: i64) -> String {
    let output = Command::new("date")
        .args(["-u", "-d", &format!("@{epoch_secs}"), "+%y%m%d%H%M%SZ"])
        .output()
        .expect("run date");
    assert!(output.status.success(), "date failed");
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}

fn pki_serial_hex(cert: &X509) -> String {
    cert.serial_number()
        .to_bn()
        .unwrap()
        .to_hex_str()
        .unwrap()
        .to_string()
}

#[allow(deprecated)]
fn make_pki_leaf_with_urls(
    ca_key: &PKey<Private>,
    ca_cert: &X509,
    csr: &X509Req,
    crl_url: Option<&str>,
    ocsp_url: Option<&str>,
) -> X509 {
    let now = now_epoch();
    let serial = next_serial();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.set_subject_name(csr.subject_name()).unwrap();
    builder.set_issuer_name(ca_cert.subject_name()).unwrap();
    builder.set_pubkey(&csr.public_key().unwrap()).unwrap();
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
    builder.build()
}

fn make_pki_crl(
    work: &Path,
    ca_cert_path: &Path,
    ca_key_path: &Path,
    leaf: &X509,
    revoked: bool,
) -> Vec<u8> {
    let _ = std::fs::remove_dir_all(work);
    std::fs::create_dir_all(work.join("newcerts")).unwrap();
    let now = now_epoch();
    let expiry = pki_utc_stamp(now + 365 * 86400);
    let serial = pki_serial_hex(leaf);
    let line = if revoked {
        format!(
            "R\t{expiry}\t{}\t{serial}\tunknown\t/CN=leaf\n",
            pki_utc_stamp(now - 60)
        )
    } else {
        format!("V\t{expiry}\t\t{serial}\tunknown\t/CN=leaf\n")
    };
    std::fs::write(work.join("index.txt"), line).unwrap();
    std::fs::write(work.join("crlnumber"), "01\n").unwrap();
    let config = format!(
        "[ ca ]\ndefault_ca = CA_default\n[ CA_default ]\ndir = {}\ndatabase = $dir/index.txt\nnew_certs_dir = $dir/newcerts\ncertificate = {}\nprivate_key = {}\ncrlnumber = $dir/crlnumber\ndefault_md = sha256\ndefault_crl_days = 7\npolicy = policy_any\n[ policy_any ]\ncommonName = supplied\n",
        work.display(),
        ca_cert_path.display(),
        ca_key_path.display()
    );
    std::fs::write(work.join("ca.cnf"), config).unwrap();
    let config_arg = work.join("ca.cnf").to_string_lossy().into_owned();
    let out_arg = work.join("crl.pem").to_string_lossy().into_owned();
    run_pki_openssl(
        &[
            "ca",
            "-gencrl",
            "-config",
            &config_arg,
            "-out",
            &out_arg,
            "-batch",
        ],
        work,
    );
    std::fs::read(work.join("crl.pem")).unwrap()
}

fn make_pki_ocsp(
    work: &Path,
    ca_cert_path: &Path,
    ca_key_path: &Path,
    leaf_cert_path: &Path,
    leaf: &X509,
    revoked: bool,
) -> Vec<u8> {
    let _ = std::fs::remove_dir_all(work);
    std::fs::create_dir_all(work).unwrap();
    let serial = pki_serial_hex(leaf);
    let now = now_epoch();
    let expiry = pki_utc_stamp(now + 365 * 86400);
    let line = if revoked {
        format!(
            "R\t{expiry}\t{}\t{serial}\tunknown\t/CN=leaf\n",
            pki_utc_stamp(now - 60)
        )
    } else {
        format!("V\t{expiry}\t\t{serial}\tunknown\t/CN=leaf\n")
    };
    std::fs::write(work.join("index.txt"), line).unwrap();
    let ca_cert = ca_cert_path.to_string_lossy().into_owned();
    let ca_key = ca_key_path.to_string_lossy().into_owned();
    let leaf_path = leaf_cert_path.to_string_lossy().into_owned();
    run_pki_openssl(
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
        work,
    );
    run_pki_openssl(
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
        work,
    );
    std::fs::read(work.join("resp.der")).unwrap()
}

#[test]
fn pki_enrollment_retries_flaky_servers_and_fails_closed_on_revocation() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_pki_env();
    let dir = temp_dir("retry_revocation");
    let (ca_key, ca_cert) = make_ca(true);
    let ca_path = dir.0.join("ca.pem");
    let ca_key_path = dir.0.join("ca.key");
    std::fs::write(&ca_path, ca_cert.to_pem().unwrap()).unwrap();
    std::fs::write(&ca_key_path, ca_key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    std::fs::set_permissions(&ca_key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let ca_key_pem = ca_key.private_key_to_pem_pkcs8().unwrap();
    let ca_cert_pem = ca_cert.to_pem().unwrap();
    let cert_path = dir.0.join("host.crt");
    let key_path = dir.0.join("host.key");
    std::env::set_var("QAXON_PKI_CA_FILE", &ca_path);
    std::env::set_var("QAXON_PKI_CERT_FILE", &cert_path);
    std::env::set_var("QAXON_PKI_KEY_FILE", &key_path);
    std::env::set_var("QAXON_PKI_PROTOCOL", "csr");
    std::env::set_var("QAXON_PKI_ALLOW_INSECURE_HTTP", "1");
    std::env::set_var("QAXON_PKI_SUBJECT_CN", "qaxon");
    std::env::set_var("QAXON_PKI_SAN_DNS", "qaxon");
    std::env::set_var("QAXON_PKI_SAN_IPS", "127.0.0.1");
    std::env::set_var("QAXON_PKI_MAX_RETRIES", "2");
    std::env::set_var("QAXON_PKI_RETRY_BACKOFF_MS", "5");

    // 1) Two transient 503 responses followed by success.
    let attempts = Arc::new(AtomicU32::new(0));
    let attempts_thread = attempts.clone();
    let flaky_ca_key_pem = ca_key_pem.clone();
    let flaky_ca_cert_pem = ca_cert_pem.clone();
    let flaky = MockServer::start(move |request, _base| {
        let attempt = attempts_thread.fetch_add(1, Ordering::SeqCst) + 1;
        if request.method != "POST" {
            return HttpResponse::new(404, "Not Found");
        }
        if attempt <= 2 {
            return HttpResponse::new(503, "Service Unavailable");
        }
        let csr = X509Req::from_pem(&request.body).unwrap();
        let ca_cert = X509::from_pem(&flaky_ca_cert_pem).unwrap();
        let ca_key = PKey::private_key_from_pem(&flaky_ca_key_pem).unwrap();
        let leaf = issue_leaf(&ca_key, &ca_cert, &csr, &["qaxon"], &["127.0.0.1"], 30);
        HttpResponse::new(200, "OK")
            .header("Content-Type", "application/x-pem-file")
            .body(leaf.to_pem().unwrap())
    });
    std::env::set_var("QAXON_PKI_ENROLL_URL", format!("{}/enroll", flaky.base));
    assert!(qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap());
    assert_eq!(attempts.load(Ordering::SeqCst), 3);
    assert!(cert_path.is_file() && key_path.is_file());
    std::fs::remove_file(&cert_path).unwrap();
    std::fs::remove_file(&key_path).unwrap();

    // 2) Persistent failure exhausts bounded retries and installs nothing.
    let failing_attempts = Arc::new(AtomicU32::new(0));
    let failing_attempts_thread = failing_attempts.clone();
    let failing = MockServer::start(move |_request, _base| {
        failing_attempts_thread.fetch_add(1, Ordering::SeqCst);
        HttpResponse::new(503, "Service Unavailable")
    });
    std::env::set_var("QAXON_PKI_ENROLL_URL", format!("{}/enroll", failing.base));
    std::env::set_var("QAXON_PKI_MAX_RETRIES", "1");
    let error = qaxon_core::pki::maybe_enroll_or_renew_from_env().unwrap_err();
    assert!(
        error.contains("HTTP 503"),
        "unexpected retry error: {error}"
    );
    assert_eq!(failing_attempts.load(Ordering::SeqCst), 2);
    assert!(!cert_path.exists() && !key_path.exists());
    drop(failing);

    // 3) Online CRL/OCSP revocation checks reject a revoked issued cert and
    // accept a clean one from the same responders.
    let routes: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
    let routes_thread = routes.clone();
    let revoked = Arc::new(AtomicBool::new(true));
    let revoked_thread = revoked.clone();
    let ocsp_mode = Arc::new(AtomicBool::new(false));
    let ocsp_mode_thread = ocsp_mode.clone();
    let work = dir.0.clone();
    let ca_path_thread = ca_path.clone();
    let ca_key_path_thread = ca_key_path.clone();
    let ca_key_pem_thread = ca_key_pem.clone();
    let ca_cert_pem_thread = ca_cert_pem.clone();
    let responder = MockServer::start(move |request, base| {
        let path = request.target.split('?').next().unwrap_or("");
        if request.method == "POST" && path == "/enroll" {
            let csr = X509Req::from_pem(&request.body).unwrap();
            let ca_cert = X509::from_pem(&ca_cert_pem_thread).unwrap();
            let ca_key = PKey::private_key_from_pem(&ca_key_pem_thread).unwrap();
            let use_ocsp = ocsp_mode_thread.load(Ordering::SeqCst);
            let crl_url = format!("{base}/crl");
            let ocsp_url = format!("{base}/ocsp");
            let leaf = make_pki_leaf_with_urls(
                &ca_key,
                &ca_cert,
                &csr,
                (!use_ocsp).then_some(crl_url.as_str()),
                use_ocsp.then_some(ocsp_url.as_str()),
            );
            let leaf_path = work.join("issued_leaf.pem");
            std::fs::write(&leaf_path, leaf.to_pem().unwrap()).unwrap();
            let is_revoked = revoked_thread.load(Ordering::SeqCst);
            if use_ocsp {
                let response = make_pki_ocsp(
                    &work.join("ocsp_work"),
                    &ca_path_thread,
                    &ca_key_path_thread,
                    &leaf_path,
                    &leaf,
                    is_revoked,
                );
                routes_thread
                    .lock()
                    .unwrap()
                    .insert("/ocsp".into(), response);
            } else {
                let response = make_pki_crl(
                    &work.join("crl_work"),
                    &ca_path_thread,
                    &ca_key_path_thread,
                    &leaf,
                    is_revoked,
                );
                routes_thread
                    .lock()
                    .unwrap()
                    .insert("/crl".into(), response);
            }
            return HttpResponse::new(200, "OK")
                .header("Content-Type", "application/x-pem-file")
                .body(leaf.to_pem().unwrap());
        }
        let body = routes_thread.lock().unwrap().get(path).cloned();
        match body {
            Some(body) => HttpResponse::new(200, "OK").body(body),
            None => HttpResponse::new(404, "Not Found"),
        }
    });
    std::env::set_var("QAXON_PKI_ENROLL_URL", format!("{}/enroll", responder.base));
    std::env::set_var("QAXON_PKI_MAX_RETRIES", "0");
    std::env::set_var("QAXON_PKI_ONLINE_REVOCATION", "1");
    std::env::set_var("QAXON_TLS_REVOCATION_ALLOW_PRIVATE", "1");
    for (use_ocsp, is_revoked) in [(false, true), (false, false), (true, true), (true, false)] {
        ocsp_mode.store(use_ocsp, Ordering::SeqCst);
        revoked.store(is_revoked, Ordering::SeqCst);
        let _ = std::fs::remove_file(&cert_path);
        let _ = std::fs::remove_file(&key_path);
        let result = qaxon_core::pki::maybe_enroll_or_renew_from_env();
        if is_revoked {
            let error = result.expect_err("revoked certificate must be rejected");
            assert!(
                error.to_ascii_lowercase().contains("revok"),
                "unexpected revocation error (ocsp={use_ocsp}): {error}"
            );
            assert!(!cert_path.exists() && !key_path.exists());
        } else {
            assert!(
                result.unwrap(),
                "clean certificate must enroll (ocsp={use_ocsp})"
            );
            assert!(cert_path.is_file() && key_path.is_file());
            std::fs::remove_file(&cert_path).unwrap();
            std::fs::remove_file(&key_path).unwrap();
        }
    }
    drop(responder);
    drop(flaky);
    let _ = std::fs::remove_dir_all(&dir.0);
    clear_pki_env();
}
