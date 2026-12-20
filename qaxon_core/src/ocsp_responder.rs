//! Minimal OCSP responder hosting for QAXON private PKI deployments.
//!
//! QAXON's TLS verifier already consumes DER OCSP staples and AIA OCSP URLs.
//! This module lets `qaxon_daemon` or `qaxon_broker` host an OCSP HTTP
//! responder next to the deployment CA when `QAXON_OCSP_RESPONDER_LISTEN` is
//! configured. Responses are generated from an OpenSSL CA index file with the
//! configured responder certificate/key; requests are bounded, concurrency is
//! capped, and every generated response is structurally validated before it is
//! returned.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use openssl::ocsp::{OcspResponse, OcspResponseStatus};

const MAX_OCSP_REQUEST_BYTES: usize = 64 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_CONCURRENT_REQUESTS: usize = 16;
const IO_TIMEOUT: Duration = Duration::from_secs(3);

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug)]
pub struct OcspResponderConfig {
    /// Address to bind (use port 0 in tests to pick an ephemeral port).
    pub listen: SocketAddr,
    /// CA certificate trusted by OCSP clients (`-CA` for openssl ocsp).
    pub ca_cert: PathBuf,
    /// Responder certificate (`-rsigner`). May equal the CA certificate.
    pub responder_cert: PathBuf,
    /// Responder private key (`-rkey`). May equal the CA key.
    pub responder_key: PathBuf,
    /// OpenSSL CA index file containing serial/status rows.
    pub index_file: PathBuf,
    /// Optional extra chain certificate passed with `-chain`.
    pub chain_cert: Option<PathBuf>,
    /// OpenSSL CLI binary (defaults to `openssl` or `QAXON_OPENSSL_BIN`).
    pub openssl_bin: PathBuf,
    /// Generated-response cache lifetime; 0 disables caching.
    pub cache_secs: u64,
    /// Optional TLS certificate/key for an HTTPS OCSP listener.
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// Optional bearer-token file required for incoming OCSP requests.
    pub auth_token_file: Option<PathBuf>,
}

impl OcspResponderConfig {
    pub fn from_env() -> Result<Option<Self>, String> {
        let Some(listen_raw) = std::env::var("QAXON_OCSP_RESPONDER_LISTEN")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
        else {
            return Ok(None);
        };
        let listen: SocketAddr = listen_raw.parse().map_err(|error| {
            format!("invalid QAXON_OCSP_RESPONDER_LISTEN '{listen_raw}': {error}")
        })?;
        let required = |name: &str| -> Result<PathBuf, String> {
            std::env::var(name)
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
                .ok_or_else(|| {
                    format!("{name} is required when QAXON_OCSP_RESPONDER_LISTEN is set")
                })
        };
        let config = Self {
            listen,
            ca_cert: required("QAXON_OCSP_RESPONDER_CA_CERT")?,
            responder_cert: required("QAXON_OCSP_RESPONDER_CERT")?,
            responder_key: required("QAXON_OCSP_RESPONDER_KEY")?,
            index_file: required("QAXON_OCSP_RESPONDER_INDEX")?,
            chain_cert: std::env::var("QAXON_OCSP_RESPONDER_CHAIN")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .map(PathBuf::from),
            openssl_bin: std::env::var("QAXON_OPENSSL_BIN")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("openssl")),
            cache_secs: std::env::var("QAXON_OCSP_RESPONDER_CACHE_SECS")
                .ok()
                .and_then(|value| value.trim().parse::<u64>().ok())
                .unwrap_or(30)
                .clamp(0, 3600),
            tls_cert: std::env::var("QAXON_OCSP_RESPONDER_TLS_CERT")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .map(PathBuf::from),
            tls_key: std::env::var("QAXON_OCSP_RESPONDER_TLS_KEY")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .map(PathBuf::from),
            auth_token_file: std::env::var("QAXON_OCSP_RESPONDER_AUTH_TOKEN_FILE")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .map(PathBuf::from),
        };
        config.validate()?;
        Ok(Some(config))
    }

    fn validate(&self) -> Result<(), String> {
        for (label, path) in [
            ("CA certificate", &self.ca_cert),
            ("responder certificate", &self.responder_cert),
            ("responder key", &self.responder_key),
            ("CA index", &self.index_file),
        ] {
            if !path.is_file() {
                return Err(format!(
                    "OCSP responder {label} is missing: {}",
                    path.display()
                ));
            }
        }
        if let Some(chain) = &self.chain_cert {
            if !chain.is_file() {
                return Err(format!(
                    "OCSP responder chain certificate is missing: {}",
                    chain.display()
                ));
            }
        }
        match (&self.tls_cert, &self.tls_key) {
            (Some(cert), Some(key)) => {
                if !cert.is_file() {
                    return Err(format!(
                        "OCSP responder TLS certificate is missing: {}",
                        cert.display()
                    ));
                }
                if !key.is_file() {
                    return Err(format!(
                        "OCSP responder TLS key is missing: {}",
                        key.display()
                    ));
                }
                build_tls_server_config(cert, key)?;
            }
            (None, None) => {}
            _ => {
                return Err(
                    "QAXON_OCSP_RESPONDER_TLS_CERT and QAXON_OCSP_RESPONDER_TLS_KEY must be set together"
                        .into(),
                )
            }
        }
        if let Some(token) = &self.auth_token_file {
            read_ocsp_auth_token(token)?;
        }
        self.validate_key_material()
    }

    fn validate_key_material(&self) -> Result<(), String> {
        use openssl::asn1::Asn1Time;
        use openssl::pkey::{PKey, Private};
        use openssl::stack::Stack;
        use openssl::x509::store::X509StoreBuilder;
        use openssl::x509::{X509StoreContext, X509};

        let key_bytes = crate::security_config::read_private_key_bytes(
            &self.responder_key,
            "OCSP responder key",
        )?;
        let key = PKey::<Private>::private_key_from_pem(&key_bytes).map_err(|error| {
            format!(
                "parse OCSP responder key {}: {error}",
                self.responder_key.display()
            )
        })?;
        let ca_pem = std::fs::read(&self.ca_cert).map_err(|error| {
            format!(
                "read OCSP CA certificate {}: {error}",
                self.ca_cert.display()
            )
        })?;
        let ca_certs = X509::stack_from_pem(&ca_pem).map_err(|error| {
            format!(
                "parse OCSP CA certificate {}: {error}",
                self.ca_cert.display()
            )
        })?;
        if ca_certs.is_empty() {
            return Err(format!(
                "OCSP CA certificate {} contains no certificates",
                self.ca_cert.display()
            ));
        }
        let responder_pem = std::fs::read(&self.responder_cert).map_err(|error| {
            format!(
                "read OCSP responder certificate {}: {error}",
                self.responder_cert.display()
            )
        })?;
        let responder_certs = X509::stack_from_pem(&responder_pem).map_err(|error| {
            format!(
                "parse OCSP responder certificate {}: {error}",
                self.responder_cert.display()
            )
        })?;
        let responder = responder_certs.first().ok_or_else(|| {
            format!(
                "OCSP responder certificate {} contains no certificate",
                self.responder_cert.display()
            )
        })?;
        let now = Asn1Time::days_from_now(0)
            .map_err(|error| format!("read current time for OCSP responder: {error}"))?;
        if responder
            .not_before()
            .compare(&now)
            .map_err(|error| format!("compare OCSP responder notBefore: {error}"))?
            == std::cmp::Ordering::Greater
        {
            return Err("OCSP responder certificate is not yet valid".into());
        }
        if responder
            .not_after()
            .compare(&now)
            .map_err(|error| format!("compare OCSP responder notAfter: {error}"))?
            == std::cmp::Ordering::Less
        {
            return Err("OCSP responder certificate has expired".into());
        }
        let public = responder
            .public_key()
            .map_err(|error| format!("read OCSP responder certificate key: {error}"))?;
        if !key.public_eq(&public) {
            return Err(format!(
                "OCSP responder key {} does not match certificate {}",
                self.responder_key.display(),
                self.responder_cert.display()
            ));
        }
        let responder_der = responder
            .to_der()
            .map_err(|error| format!("encode OCSP responder certificate: {error}"))?;
        let is_ca_identity = ca_certs
            .iter()
            .any(|ca| ca.to_der().map(|der| der == responder_der).unwrap_or(false));
        if !is_ca_identity {
            let mut store_builder = X509StoreBuilder::new()
                .map_err(|error| format!("create OCSP responder trust store: {error}"))?;
            for ca in &ca_certs {
                store_builder
                    .add_cert(ca.clone())
                    .map_err(|error| format!("add OCSP CA certificate: {error}"))?;
            }
            let store = store_builder.build();
            let mut chain =
                Stack::new().map_err(|error| format!("create OCSP chain stack: {error}"))?;
            for extra in responder_certs.iter().skip(1) {
                chain
                    .push(extra.clone())
                    .map_err(|error| format!("push OCSP responder chain cert: {error}"))?;
            }
            if let Some(chain_path) = &self.chain_cert {
                let pem = std::fs::read(chain_path).map_err(|error| {
                    format!(
                        "read OCSP responder chain certificate {}: {error}",
                        chain_path.display()
                    )
                })?;
                let certs = X509::stack_from_pem(&pem).map_err(|error| {
                    format!(
                        "parse OCSP responder chain certificate {}: {error}",
                        chain_path.display()
                    )
                })?;
                for cert in certs {
                    chain
                        .push(cert)
                        .map_err(|error| format!("push OCSP responder chain cert: {error}"))?;
                }
            }
            let mut ctx = X509StoreContext::new()
                .map_err(|error| format!("create OCSP responder verify context: {error}"))?;
            let verified = ctx
                .init(&store, responder, &chain, |ctx| ctx.verify_cert())
                .map_err(|error| format!("verify OCSP responder certificate: {error}"))?;
            if !verified {
                return Err(
                    "OCSP responder certificate chain does not verify against the configured CA"
                        .into(),
                );
            }
            let eku_ok = responder.extended_key_usage().is_some_and(|usage| {
                usage.contains(openssl::x509::X509ExtendedKeyUsage::OCSP_SIGN)
            });
            if !eku_ok {
                return Err(
                    "delegated OCSP responder certificate must carry the id-kp-OCSPSigning EKU"
                        .into(),
                );
            }
        }
        Ok(())
    }
}

fn read_ocsp_auth_token(path: &Path) -> Result<Vec<u8>, String> {
    let bytes =
        crate::security_config::read_private_key_bytes(path, "OCSP responder auth token file")?;
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
    if bytes.len() < 8 {
        return Err("OCSP responder auth token file must contain at least 8 bytes".into());
    }
    Ok(bytes.to_vec())
}

fn build_tls_server_config(
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<rustls::ServerConfig>, String> {
    use openssl::asn1::Asn1Time;
    use openssl::pkey::{PKey, Private};
    use openssl::x509::X509;
    crate::quic_transport::install_quic_crypto();
    let cert_pem = std::fs::read(cert_path).map_err(|error| {
        format!(
            "read OCSP responder TLS certificate {}: {error}",
            cert_path.display()
        )
    })?;
    let certs = X509::stack_from_pem(&cert_pem).map_err(|error| {
        format!(
            "parse OCSP responder TLS certificate {}: {error}",
            cert_path.display()
        )
    })?;
    let leaf = certs.first().ok_or_else(|| {
        format!(
            "OCSP responder TLS certificate {} contains no certificate",
            cert_path.display()
        )
    })?;
    let now = Asn1Time::days_from_now(0)
        .map_err(|error| format!("read current time for OCSP TLS certificate: {error}"))?;
    if leaf
        .not_before()
        .compare(&now)
        .map_err(|error| format!("compare OCSP TLS notBefore: {error}"))?
        == std::cmp::Ordering::Greater
    {
        return Err("OCSP responder TLS certificate is not yet valid".into());
    }
    if leaf
        .not_after()
        .compare(&now)
        .map_err(|error| format!("compare OCSP TLS notAfter: {error}"))?
        == std::cmp::Ordering::Less
    {
        return Err("OCSP responder TLS certificate has expired".into());
    }
    let key_bytes =
        crate::security_config::read_private_key_bytes(key_path, "OCSP responder TLS key")?;
    let key = PKey::<Private>::private_key_from_pem(&key_bytes).map_err(|error| {
        format!(
            "parse OCSP responder TLS key {}: {error}",
            key_path.display()
        )
    })?;
    let public = leaf
        .public_key()
        .map_err(|error| format!("read OCSP TLS certificate key: {error}"))?;
    if !key.public_eq(&public) {
        return Err(format!(
            "OCSP responder TLS key {} does not match certificate {}",
            key_path.display(),
            cert_path.display()
        ));
    }
    let chain: Vec<rustls_pki_types::CertificateDer<'static>> = certs
        .iter()
        .map(|cert| {
            cert.to_der()
                .map(rustls_pki_types::CertificateDer::from)
                .map_err(|error| format!("encode OCSP TLS certificate: {error}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let key_der = key
        .private_key_to_pkcs8()
        .map_err(|error| format!("encode OCSP responder TLS key: {error}"))?;
    let key_der =
        rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(key_der));
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key_der)
        .map_err(|error| format!("build OCSP responder TLS config: {error}"))?;
    Ok(Arc::new(config))
}

type OcspTlsReloadState = (Option<[u8; 32]>, Option<Arc<rustls::ServerConfig>>);

struct OcspTlsReload {
    cert: PathBuf,
    key: PathBuf,
    state: Mutex<OcspTlsReloadState>,
}

impl OcspTlsReload {
    fn new(cert: PathBuf, key: PathBuf) -> Result<Self, String> {
        let state = Self {
            cert,
            key,
            state: Mutex::new((None, None)),
        };
        let _ = state.current_config()?;
        Ok(state)
    }

    fn fingerprint(&self) -> Result<[u8; 32], String> {
        let cert = std::fs::read(&self.cert).map_err(|error| {
            format!(
                "read OCSP responder TLS certificate {}: {error}",
                self.cert.display()
            )
        })?;
        let key = std::fs::read(&self.key).map_err(|error| {
            format!(
                "read OCSP responder TLS key {}: {error}",
                self.key.display()
            )
        })?;
        let mut context = ring::digest::Context::new(&ring::digest::SHA256);
        context.update(&crate::security_config::sha256_fingerprint(&cert));
        context.update(&crate::security_config::sha256_fingerprint(&key));
        let digest = context.finish();
        let mut out = [0u8; 32];
        out.copy_from_slice(digest.as_ref());
        Ok(out)
    }

    fn current_config(&self) -> Result<Arc<rustls::ServerConfig>, String> {
        let fingerprint = self.fingerprint()?;
        let mut guard = self.state.lock().unwrap();
        if guard.0 == Some(fingerprint) {
            if let Some(config) = guard.1.as_ref() {
                return Ok(config.clone());
            }
        }
        match build_tls_server_config(&self.cert, &self.key) {
            Ok(config) => {
                guard.0 = Some(fingerprint);
                guard.1 = Some(config.clone());
                Ok(config)
            }
            Err(error) => {
                guard.0 = None;
                guard.1 = None;
                Err(error)
            }
        }
    }
}

/// Generate one DER OCSP response for a DER request using the OpenSSL CLI.
///
/// The generated response is parsed before being returned, so malformed or
/// unsuccessful responder output fails closed.
pub fn generate_ocsp_response(
    config: &OcspResponderConfig,
    request_der: &[u8],
) -> Result<Vec<u8>, String> {
    if request_der.is_empty() || request_der.len() > MAX_OCSP_REQUEST_BYTES {
        return Err("OCSP request is empty or too large".into());
    }
    // Parse the request first so garbage cannot spawn a CLI process.
    openssl::ocsp::OcspRequest::from_der(request_der)
        .map_err(|error| format!("parse OCSP request: {error}"))?;
    let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let work =
        std::env::temp_dir().join(format!("qaxon-ocsp-responder-{}-{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).map_err(|error| format!("create OCSP work dir: {error}"))?;
    let _cleanup = DirGuard(work.clone());
    let request_path = work.join("request.der");
    let response_path = work.join("response.der");
    std::fs::write(&request_path, request_der)
        .map_err(|error| format!("write OCSP request: {error}"))?;
    let mut command = std::process::Command::new(&config.openssl_bin);
    command
        .arg("ocsp")
        .arg("-index")
        .arg(&config.index_file)
        .arg("-rsigner")
        .arg(&config.responder_cert)
        .arg("-rkey")
        .arg(&config.responder_key)
        .arg("-CA")
        .arg(&config.ca_cert)
        .arg("-reqin")
        .arg(&request_path)
        .arg("-respout")
        .arg(&response_path)
        .arg("-ndays")
        .arg("1");
    if let Some(chain) = &config.chain_cert {
        command.arg("-chain").arg(chain);
    }
    let output = command
        .output()
        .map_err(|error| format!("run openssl ocsp responder: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "openssl ocsp responder failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let response = std::fs::read(&response_path)
        .map_err(|error| format!("read generated OCSP response: {error}"))?;
    let parsed = OcspResponse::from_der(&response)
        .map_err(|error| format!("parse generated OCSP response: {error}"))?;
    if parsed.status() != OcspResponseStatus::SUCCESSFUL {
        return Err("generated OCSP response status is not successful".into());
    }
    parsed
        .basic()
        .map_err(|error| format!("read generated OCSP basic response: {error}"))?;
    Ok(response)
}

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct ResponseCache {
    responses: HashMap<Vec<u8>, (Instant, Vec<u8>)>,
    index_mtime: Option<std::time::SystemTime>,
}

impl ResponseCache {
    fn new() -> Self {
        Self {
            responses: HashMap::new(),
            index_mtime: None,
        }
    }
}

fn index_mtime(path: &Path) -> Option<std::time::SystemTime> {
    std::fs::metadata(path)
        .ok()
        .and_then(|meta| meta.modified().ok())
}

fn decode_get_request(path: &str) -> Result<Vec<u8>, String> {
    let encoded = path.split('?').next().unwrap_or("").trim_start_matches('/');
    if encoded.is_empty() {
        return Err("empty OCSP GET request".into());
    }
    let mut normalized = String::with_capacity(encoded.len());
    let bytes = encoded.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3])
                    .map_err(|_| "invalid OCSP URL encoding".to_string())?;
                let value = u8::from_str_radix(hex, 16)
                    .map_err(|_| "invalid OCSP URL encoding".to_string())?;
                normalized.push(value as char);
                index += 3;
            }
            b'+' => {
                normalized.push(' ');
                index += 1;
            }
            byte => {
                normalized.push(byte as char);
                index += 1;
            }
        }
    }
    let cleaned: String = normalized.chars().filter(|c| !c.is_whitespace()).collect();
    let decoded = STANDARD
        .decode(cleaned.as_bytes())
        .or_else(|_| URL_SAFE_NO_PAD.decode(cleaned.as_bytes()))
        .map_err(|_| "invalid base64 OCSP GET request".to_string())?;
    Ok(decoded)
}

fn read_http_request<S: Read + Write>(
    stream: &mut S,
) -> Result<(String, Vec<u8>, Option<String>), String> {
    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break pos;
        }
        if buffer.len() > MAX_HTTP_HEADER_BYTES {
            return Err("HTTP header too large".into());
        }
        let read = stream
            .read(&mut chunk)
            .map_err(|error| format!("read OCSP HTTP request: {error}"))?;
        if read == 0 {
            return Err("OCSP HTTP request ended before headers".into());
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    let header_text = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    let request_line = header_text
        .lines()
        .next()
        .ok_or_else(|| "missing HTTP request line".to_string())?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let mut content_length = 0usize;
    let mut authorization = None;
    for line in header_text.lines().skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| "invalid Content-Length".to_string())?;
            } else if name.trim().eq_ignore_ascii_case("authorization") {
                authorization = Some(value.trim().to_string());
            }
        }
    }
    if content_length > MAX_OCSP_REQUEST_BYTES {
        return Err("OCSP request body too large".into());
    }
    let mut body = buffer[header_end + 4..].to_vec();
    if body.len() > content_length {
        body.truncate(content_length);
    }
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let want = remaining.min(chunk.len());
        let read = stream
            .read(&mut chunk[..want])
            .map_err(|error| format!("read OCSP request body: {error}"))?;
        if read == 0 {
            return Err("OCSP request body truncated".into());
        }
        body.extend_from_slice(&chunk[..read]);
    }
    if method == "GET" {
        return Ok((method, decode_get_request(&target)?, authorization));
    }
    Ok((method, body, authorization))
}

fn write_http_response_with_headers<S: Write>(
    stream: &mut S,
    status: &str,
    content_type: &str,
    body: &[u8],
    extra_headers: &[(&str, &str)],
) {
    let mut header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in extra_headers {
        header.push_str(name);
        header.push_str(": ");
        header.push_str(value);
        header.push_str("\r\n");
    }
    header.push_str("\r\n");
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn write_http_response<S: Write>(stream: &mut S, status: &str, content_type: &str, body: &[u8]) {
    write_http_response_with_headers(stream, status, content_type, body, &[]);
}

fn handle_ocsp_connection<S: Read + Write>(
    stream: &mut S,
    config: OcspResponderConfig,
    active: Arc<AtomicUsize>,
    cache: Arc<Mutex<ResponseCache>>,
    auth_token: Option<Arc<Vec<u8>>>,
) {
    if active.fetch_add(1, Ordering::AcqRel) >= MAX_CONCURRENT_REQUESTS {
        active.fetch_sub(1, Ordering::AcqRel);
        write_http_response(
            stream,
            "503 Service Unavailable",
            "text/plain",
            b"too many concurrent OCSP requests",
        );
        return;
    }
    let _guard = ActiveGuard(&active);
    let (method, request, authorization) = match read_http_request(stream) {
        Ok(values) => values,
        Err(error) => {
            write_http_response(stream, "400 Bad Request", "text/plain", error.as_bytes());
            return;
        }
    };
    if let Some(token) = auth_token.as_deref() {
        let expected = format!("Bearer {}", String::from_utf8_lossy(token));
        let authorized = authorization.as_deref().is_some_and(|value| {
            let left = value.as_bytes();
            let right = expected.as_bytes();
            left.len() == right.len()
                && left
                    .iter()
                    .zip(right)
                    .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                    == 0
        });
        if !authorized {
            write_http_response_with_headers(
                stream,
                "401 Unauthorized",
                "text/plain",
                b"authentication required",
                &[("WWW-Authenticate", "Bearer realm=\"qaxon-ocsp\"")],
            );
            return;
        }
    }
    if method != "POST" && method != "GET" {
        write_http_response(
            stream,
            "405 Method Not Allowed",
            "text/plain",
            b"method not allowed",
        );
        return;
    }
    let response = {
        let cache_key = request.clone();
        let mut cache = cache.lock().unwrap();
        let mtime = index_mtime(&config.index_file);
        if cache.index_mtime != mtime {
            cache.responses.clear();
            cache.index_mtime = mtime;
        }
        if config.cache_secs > 0 {
            if let Some((fetched, response)) = cache.responses.get(&cache_key) {
                if fetched.elapsed() < Duration::from_secs(config.cache_secs) {
                    Some(response.clone())
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        }
    };
    let response = match response {
        Some(response) => Ok(response),
        None => {
            let generated = generate_ocsp_response(&config, &request);
            if let Ok(bytes) = &generated {
                if config.cache_secs > 0 {
                    let mut cache = cache.lock().unwrap();
                    if cache.responses.len() > 1024 {
                        cache.responses.clear();
                    }
                    cache
                        .responses
                        .insert(request.clone(), (Instant::now(), bytes.clone()));
                }
            }
            generated
        }
    };
    match response {
        Ok(bytes) => write_http_response(stream, "200 OK", "application/ocsp-response", &bytes),
        Err(error) => write_http_response(
            stream,
            "500 Internal Server Error",
            "text/plain",
            error.as_bytes(),
        ),
    }
}

/// Handle for a running OCSP responder. Dropping the handle requests shutdown
/// and joins the accept loop so long-lived daemon/broker owners can stop it
/// cleanly.
pub struct OcspResponderHandle {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl OcspResponderHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
    }
}

impl Drop for OcspResponderHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

/// Bind and spawn an OCSP responder. Returns the bound socket address and a
/// shutdown handle.
pub fn spawn_ocsp_responder(
    config: OcspResponderConfig,
) -> Result<(SocketAddr, OcspResponderHandle), String> {
    config.validate()?;
    crate::quic_transport::install_quic_crypto();
    let listener = TcpListener::bind(config.listen)
        .map_err(|error| format!("bind OCSP responder {}: {error}", config.listen))?;
    listener
        .set_nonblocking(true)
        .map_err(|error| format!("set OCSP listener nonblocking: {error}"))?;
    let addr = listener
        .local_addr()
        .map_err(|error| format!("read OCSP responder address: {error}"))?;
    let active = Arc::new(AtomicUsize::new(0));
    let cache = Arc::new(Mutex::new(ResponseCache::new()));
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_thread = shutdown.clone();
    let tls_reload = match (&config.tls_cert, &config.tls_key) {
        (Some(cert), Some(key)) => Some(Arc::new(OcspTlsReload::new(cert.clone(), key.clone())?)),
        _ => None,
    };
    let auth_token = match &config.auth_token_file {
        Some(path) => Some(Arc::new(read_ocsp_auth_token(path)?)),
        None => None,
    };
    let join = std::thread::Builder::new()
        .name("qaxon-ocsp-responder".into())
        .spawn(move || {
            while !shutdown_thread.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
                        let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
                        let active = active.clone();
                        let cache = cache.clone();
                        let config = config.clone();
                        let auth_token = auth_token.clone();
                        let tls_reload = tls_reload.clone();
                        std::thread::spawn(move || {
                            if let Some(reload) = tls_reload {
                                let server_config = match reload.current_config() {
                                    Ok(config) => config,
                                    Err(error) => {
                                        crate::security_config::audit_event(
                                            "ocsp_tls_reload_rejected",
                                            &error,
                                        );
                                        return;
                                    }
                                };
                                let connection = match rustls::ServerConnection::new(server_config)
                                {
                                    Ok(connection) => connection,
                                    Err(error) => {
                                        crate::security_config::audit_event(
                                            "ocsp_tls_handshake_failed",
                                            &format!("{error}"),
                                        );
                                        return;
                                    }
                                };
                                let mut tls = rustls::StreamOwned::new(connection, stream);
                                handle_ocsp_connection(&mut tls, config, active, cache, auth_token);
                                tls.conn.send_close_notify();
                                let _ = tls.flush();
                            } else {
                                let mut stream = stream;
                                handle_ocsp_connection(
                                    &mut stream,
                                    config,
                                    active,
                                    cache,
                                    auth_token,
                                );
                            }
                        });
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => break,
                }
            }
        })
        .map_err(|error| format!("spawn OCSP responder thread: {error}"))?;
    Ok((
        addr,
        OcspResponderHandle {
            addr,
            shutdown,
            join: Some(join),
        },
    ))
}

struct ActiveGuard<'a>(&'a AtomicUsize);
impl<'a> Drop for ActiveGuard<'a> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Validate and spawn the responder when `QAXON_OCSP_RESPONDER_LISTEN` is set.
/// Returns `Ok(None)` when hosting is not configured.
pub fn spawn_from_env() -> Result<Option<(SocketAddr, OcspResponderHandle)>, String> {
    // A daemon that hosts the responder sets this in its spawned broker's
    // environment so the child does not race the parent for the same bind
    // address. Standalone broker deployments still host it themselves.
    if std::env::var("QAXON_OCSP_RESPONDER_DISABLE")
        .ok()
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
    {
        return Ok(None);
    }
    let Some(config) = OcspResponderConfig::from_env()? else {
        return Ok(None);
    };
    spawn_ocsp_responder(config).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spawn_from_env_is_disabled_for_daemon_spawned_broker() {
        std::env::remove_var("QAXON_OCSP_RESPONDER_LISTEN");
        std::env::set_var("QAXON_OCSP_RESPONDER_DISABLE", "1");
        assert!(spawn_from_env().unwrap().is_none());
        std::env::remove_var("QAXON_OCSP_RESPONDER_DISABLE");
        // With no listen address configured it is still a no-op.
        assert!(spawn_from_env().unwrap().is_none());
    }
}
