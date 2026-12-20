//! Private-PKI enrollment and renewal for QAXON TLS host certificates.
//!
//! Enrollment is driven by `QAXON_PKI_ENROLL_URL`: QAXON generates a fresh
//! P-256 key, creates a PKCS#10 CSR, POSTs it to the operator enrollment
//! endpoint (bearer token from `QAXON_PKI_TOKEN_FILE` if configured), verifies
//! the returned certificate chain against `QAXON_PKI_CA_FILE` (or
//! `QAXON_TLS_CA_FILE`/the keystore identity CA), checks CN and key match, and
//! atomically installs the key/certificate files. Existing valid certificates
//! are left alone until they enter `QAXON_PKI_RENEW_BEFORE_SECS` of expiry.

use std::io::Read;
use std::net::IpAddr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;

use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::stack::Stack;
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::{X509Builder, X509NameBuilder, X509ReqBuilder, X509StoreContext, X509};

const MAX_ENROLL_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_TOKEN_BYTES: usize = 16 * 1024;

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn env_flag(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PkiProtocol {
    /// QAXON's direct `application/pkcs10` CSR POST protocol.
    CsrPost,
    /// RFC 7030 EST simple enrollment/re-enrollment endpoint.
    Est,
}

#[derive(Clone, Debug)]
struct PkiConfig {
    protocol: PkiProtocol,
    enroll_url: reqwest::Url,
    ca_file: PathBuf,
    cert_file: PathBuf,
    key_file: PathBuf,
    token_file: Option<PathBuf>,
    subject_cn: String,
    san_dns: Vec<String>,
    renew_before: Duration,
    timeout: Duration,
    check_interval: Duration,
    crl_file: Option<PathBuf>,
    keystore_enclave: Option<String>,
    san_ips: Vec<IpAddr>,
    username: Option<String>,
    password_file: Option<PathBuf>,
    client_cert_file: Option<PathBuf>,
    client_key_file: Option<PathBuf>,
    max_retries: u32,
    retry_backoff: Duration,
    online_revocation: bool,
    revocation_allow_private: bool,
}

impl PkiConfig {
    fn from_env() -> Result<Option<Self>, String> {
        let Some(url_raw) = env_nonempty("QAXON_PKI_ENROLL_URL") else {
            return Ok(None);
        };
        let protocol = match env_nonempty("QAXON_PKI_PROTOCOL")
            .unwrap_or_else(|| "csr".to_string())
            .to_ascii_lowercase()
            .as_str()
        {
            "csr" | "post" | "qaxon" => PkiProtocol::CsrPost,
            "est" | "est-simple" => PkiProtocol::Est,
            other => {
                return Err(format!(
                    "unsupported QAXON_PKI_PROTOCOL '{other}' (supported: csr, est)"
                ))
            }
        };
        let enroll_url = reqwest::Url::parse(&url_raw)
            .map_err(|error| format!("invalid QAXON_PKI_ENROLL_URL '{url_raw}': {error}"))?;
        match enroll_url.scheme() {
            "https" => {}
            "http" if env_flag("QAXON_PKI_ALLOW_INSECURE_HTTP") => {}
            "http" => {
                return Err(
                    "QAXON_PKI_ENROLL_URL must use https (set QAXON_PKI_ALLOW_INSECURE_HTTP=1 only for isolated tests)"
                        .into(),
                )
            }
            other => return Err(format!("unsupported PKI enrollment URL scheme '{other}'")),
        }
        if !enroll_url.username().is_empty() || enroll_url.password().is_some() {
            return Err("QAXON_PKI_ENROLL_URL must not contain credentials".into());
        }
        let keystore = env_nonempty("ROS_SECURITY_KEYSTORE").map(PathBuf::from);
        let explicit_cert =
            env_nonempty("QAXON_PKI_CERT_FILE").or_else(|| env_nonempty("QAXON_TLS_CERT_FILE"));
        let explicit_key =
            env_nonempty("QAXON_PKI_KEY_FILE").or_else(|| env_nonempty("QAXON_TLS_KEY_FILE"));
        let mut keystore_enclave = None;
        let (cert_file, key_file) = match (explicit_cert, explicit_key) {
            (Some(cert), Some(key)) => (PathBuf::from(cert), PathBuf::from(key)),
            (None, None) => {
                let keystore_root = keystore.as_ref().ok_or_else(|| {
                    "PKI enrollment requires QAXON_PKI_CERT_FILE/QAXON_PKI_KEY_FILE, QAXON_TLS_CERT_FILE/QAXON_TLS_KEY_FILE, or ROS_SECURITY_KEYSTORE"
                        .to_string()
                })?;
                let enclave = env_nonempty("QAXON_TLS_ENCLAVE")
                    .or_else(|| env_nonempty("ROS_SECURITY_ENCLAVE_OVERRIDE"))
                    .unwrap_or_else(|| "/".to_string());
                crate::security_config::validate_enclave_name(&enclave)?;
                let normalized = if enclave.trim().is_empty() || enclave.trim() == "/" {
                    "/".to_string()
                } else if enclave.trim().starts_with('/') {
                    enclave.trim().trim_end_matches('/').to_string()
                } else {
                    format!("/{}", enclave.trim().trim_matches('/'))
                };
                let dir = crate::security_config::enclave_dir(keystore_root, &normalized);
                keystore_enclave = Some(normalized);
                (dir.join("cert.pem"), dir.join("key.pem"))
            }
            _ => {
                return Err(
                    "PKI enrollment requires both certificate and key target paths; configure both QAXON_PKI_CERT_FILE/QAXON_PKI_KEY_FILE (or fall back to both QAXON_TLS_CERT_FILE/QAXON_TLS_KEY_FILE)"
                        .into(),
                )
            }
        };
        let ca_file = env_nonempty("QAXON_PKI_CA_FILE")
            .or_else(|| env_nonempty("QAXON_TLS_CA_FILE"))
            .map(PathBuf::from)
            .or_else(|| {
                keystore.as_ref().and_then(|root| {
                    [
                        root.join("public/identity_ca.cert.pem"),
                        root.join("public/ca.cert.pem"),
                    ]
                    .into_iter()
                    .find(|path| path.is_file())
                })
            })
            .ok_or_else(|| {
                "PKI enrollment requires QAXON_PKI_CA_FILE, QAXON_TLS_CA_FILE, or a keystore identity CA"
                    .to_string()
            })?;
        if !ca_file.is_file() {
            return Err(format!("PKI CA file is missing: {}", ca_file.display()));
        }
        let token_file = env_nonempty("QAXON_PKI_TOKEN_FILE").map(PathBuf::from);
        if let Some(path) = &token_file {
            if !path.is_file() {
                return Err(format!("PKI token file is missing: {}", path.display()));
            }
        }
        let crl_file = env_nonempty("QAXON_PKI_CRL_FILE")
            .or_else(|| env_nonempty("QAXON_TLS_CRL_FILE"))
            .map(PathBuf::from);
        if let Some(path) = &crl_file {
            if !path.is_file() {
                return Err(format!("PKI CRL file is missing: {}", path.display()));
            }
        }
        let san_ips: Vec<IpAddr> = match env_nonempty("QAXON_PKI_SAN_IPS") {
            Some(raw) => raw
                .split([',', ';'])
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(|value| {
                    value
                        .parse::<IpAddr>()
                        .map_err(|_| format!("invalid PKI SAN IP address '{value}'"))
                })
                .collect::<Result<Vec<_>, _>>()?,
            None => Vec::new(),
        };
        let username = env_nonempty("QAXON_PKI_USERNAME");
        let password_file = env_nonempty("QAXON_PKI_PASSWORD_FILE").map(PathBuf::from);
        if let Some(path) = &password_file {
            if !path.is_file() {
                return Err(format!("PKI password file is missing: {}", path.display()));
            }
            if username.is_none() {
                return Err("QAXON_PKI_PASSWORD_FILE requires QAXON_PKI_USERNAME".into());
            }
        }
        let client_cert_file = env_nonempty("QAXON_PKI_CLIENT_CERT_FILE").map(PathBuf::from);
        let client_key_file = env_nonempty("QAXON_PKI_CLIENT_KEY_FILE").map(PathBuf::from);
        match (&client_cert_file, &client_key_file) {
            (Some(cert), Some(key)) => {
                if !cert.is_file() {
                    return Err(format!(
                        "PKI client certificate is missing: {}",
                        cert.display()
                    ));
                }
                if !key.is_file() {
                    return Err(format!("PKI client key is missing: {}", key.display()));
                }
            }
            (None, None) => {}
            _ => {
                return Err(
                    "QAXON_PKI_CLIENT_CERT_FILE and QAXON_PKI_CLIENT_KEY_FILE must be set together"
                        .into(),
                )
            }
        }
        let max_retries = std::env::var("QAXON_PKI_MAX_RETRIES")
            .ok()
            .and_then(|value| value.trim().parse::<u32>().ok())
            .unwrap_or(3)
            .clamp(0, 10);
        let retry_backoff_ms = std::env::var("QAXON_PKI_RETRY_BACKOFF_MS")
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(500)
            .clamp(50, 30_000);
        let online_revocation =
            env_flag("QAXON_PKI_ONLINE_REVOCATION") || env_flag("QAXON_TLS_ONLINE_REVOCATION");
        let revocation_allow_private = env_flag("QAXON_TLS_REVOCATION_ALLOW_PRIVATE");
        let explicit_cn =
            env_nonempty("QAXON_PKI_SUBJECT_CN").or_else(|| env_nonempty("QAXON_TLS_SERVER_NAME"));
        let subject_cn = explicit_cn
            .clone()
            .or_else(|| keystore_enclave.clone())
            .unwrap_or_else(|| "qaxon".to_string());
        if subject_cn.is_empty()
            || subject_cn.len() > 255
            || subject_cn.chars().any(|c| c.is_control())
        {
            return Err("invalid QAXON_PKI_SUBJECT_CN".into());
        }
        if keystore_enclave.is_some() && !subject_cn.starts_with('/') {
            return Err(
                "keystore enclave PKI enrollment requires an enclave-path CN beginning with '/'"
                    .into(),
            );
        }
        let san_dns = match env_nonempty("QAXON_PKI_SAN_DNS") {
            Some(raw) => raw
                .split([',', ';'])
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .collect(),
            None if keystore_enclave.is_some() => Vec::new(),
            None => vec![subject_cn.clone()],
        };
        for name in &san_dns {
            if name.len() > 253
                || name.chars().any(|c| c.is_control() || c.is_whitespace())
                || name.starts_with('/')
            {
                return Err(format!("invalid PKI SAN DNS name '{name}'"));
            }
        }
        let renew_before_secs = std::env::var("QAXON_PKI_RENEW_BEFORE_SECS")
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(30 * 24 * 3600)
            .clamp(60, 365 * 24 * 3600);
        let timeout_ms = std::env::var("QAXON_PKI_REQUEST_TIMEOUT_MS")
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(5000)
            .clamp(200, 60_000);
        let check_secs = std::env::var("QAXON_PKI_CHECK_INTERVAL_SECS")
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(3600)
            .clamp(10, 86_400);
        Ok(Some(Self {
            protocol,
            enroll_url,
            ca_file,
            cert_file,
            key_file,
            token_file,
            subject_cn,
            san_dns,
            renew_before: Duration::from_secs(renew_before_secs),
            timeout: Duration::from_millis(timeout_ms),
            check_interval: Duration::from_secs(check_secs),
            crl_file,
            keystore_enclave,
            san_ips,
            username,
            password_file,
            client_cert_file,
            client_key_file,
            max_retries,
            retry_backoff: Duration::from_millis(retry_backoff_ms),
            online_revocation,
            revocation_allow_private,
        }))
    }
}

fn read_token(path: &Path) -> Result<Vec<u8>, String> {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| format!("open PKI token file {}: {error}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("stat PKI token file {}: {error}", path.display()))?;
    if !metadata.file_type().is_file() {
        return Err(format!(
            "PKI token file {} is not a regular file",
            path.display()
        ));
    }
    let euid = unsafe { libc::geteuid() };
    if metadata.uid() != euid && euid != 0 {
        return Err(format!(
            "PKI token file {} is not owned by the current user",
            path.display()
        ));
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "PKI token file {} has permissions {mode:04o}; restrict it to 0600",
            path.display()
        ));
    }
    let mut bytes = Vec::new();
    file.by_ref()
        .take((MAX_TOKEN_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("read PKI token file {}: {error}", path.display()))?;
    if bytes.len() > MAX_TOKEN_BYTES {
        return Err("PKI token file is too large".into());
    }
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
    if bytes.is_empty() || bytes.iter().any(|b| *b == b'\r' || *b == b'\n') {
        return Err("PKI token file is empty or contains multiple lines".into());
    }
    Ok(bytes.to_vec())
}

fn load_ca_certs(path: &Path) -> Result<Vec<X509>, String> {
    let pem = std::fs::read(path)
        .map_err(|error| format!("read PKI CA file {}: {error}", path.display()))?;
    let certs = X509::stack_from_pem(&pem)
        .map_err(|error| format!("parse PKI CA file {}: {error}", path.display()))?;
    if certs.is_empty() {
        return Err(format!(
            "PKI CA file {} contains no certificates",
            path.display()
        ));
    }
    Ok(certs)
}

fn certificate_current(cert: &X509) -> Result<(), String> {
    let now = Asn1Time::days_from_now(0).map_err(|error| format!("read current time: {error}"))?;
    if cert
        .not_before()
        .compare(&now)
        .map_err(|error| format!("compare certificate notBefore: {error}"))?
        == std::cmp::Ordering::Greater
    {
        return Err("certificate is not yet valid".into());
    }
    if cert
        .not_after()
        .compare(&now)
        .map_err(|error| format!("compare certificate notAfter: {error}"))?
        == std::cmp::Ordering::Less
    {
        return Err("certificate has expired".into());
    }
    Ok(())
}

fn certificate_renewal_due(cert: &X509, renew_before: Duration) -> bool {
    let Ok(now) = Asn1Time::days_from_now(0) else {
        return true;
    };
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    let threshold_secs = now_secs.saturating_add(renew_before.as_secs() as i64);
    let Ok(threshold) = Asn1Time::from_unix(threshold_secs) else {
        return true;
    };
    let Ok(ordering) = cert.not_after().compare(&threshold) else {
        return true;
    };
    if ordering != std::cmp::Ordering::Greater {
        return true;
    }
    let Ok(now_ordering) = cert.not_after().compare(&now) else {
        return true;
    };
    now_ordering != std::cmp::Ordering::Greater
}

fn existing_certificate_valid(config: &PkiConfig) -> bool {
    let (Ok(cert_pem), Ok(key_pem)) = (
        std::fs::read(&config.cert_file),
        std::fs::read(&config.key_file),
    ) else {
        return false;
    };
    let Ok(certs) = X509::stack_from_pem(&cert_pem) else {
        return false;
    };
    let Some(leaf) = certs.first() else {
        return false;
    };
    if certificate_current(leaf).is_err() || certificate_renewal_due(leaf, config.renew_before) {
        return false;
    }
    let Ok(key) = PKey::private_key_from_pem(&key_pem) else {
        return false;
    };
    verify_issued_certificate(config, leaf, &certs[1..], &key).is_ok()
}

fn generate_key() -> Result<PKey<Private>, String> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)
        .map_err(|error| format!("create P-256 group: {error}"))?;
    let ec = EcKey::generate(&group).map_err(|error| format!("generate P-256 key: {error}"))?;
    PKey::from_ec_key(ec).map_err(|error| format!("wrap P-256 key: {error}"))
}

fn build_csr(key: &PKey<Private>, config: &PkiConfig) -> Result<Vec<u8>, String> {
    let mut name = X509NameBuilder::new().map_err(|error| format!("create CSR name: {error}"))?;
    name.append_entry_by_text("CN", &config.subject_cn)
        .map_err(|error| format!("set CSR CN: {error}"))?;
    let name = name.build();
    let mut builder =
        X509ReqBuilder::new().map_err(|error| format!("create CSR builder: {error}"))?;
    builder
        .set_version(0)
        .map_err(|error| format!("set CSR version: {error}"))?;
    builder
        .set_subject_name(&name)
        .map_err(|error| format!("set CSR subject: {error}"))?;
    builder
        .set_pubkey(key)
        .map_err(|error| format!("set CSR key: {error}"))?;
    if !config.san_dns.is_empty() || !config.san_ips.is_empty() {
        let mut san = SubjectAlternativeName::new();
        for dns in &config.san_dns {
            san.dns(dns);
        }
        for ip in &config.san_ips {
            san.ip(&ip.to_string());
        }
        let ext = san
            .build(&builder.x509v3_context(None))
            .map_err(|error| format!("build CSR SAN extension: {error}"))?;
        let mut stack =
            Stack::new().map_err(|error| format!("create CSR extension stack: {error}"))?;
        stack
            .push(ext)
            .map_err(|error| format!("push CSR extension: {error}"))?;
        builder
            .add_extensions(&stack)
            .map_err(|error| format!("add CSR extensions: {error}"))?;
    }
    builder
        .sign(key, MessageDigest::sha256())
        .map_err(|error| format!("sign CSR: {error}"))?;
    builder
        .build()
        .to_pem()
        .map_err(|error| format!("encode CSR PEM: {error}"))
}

fn pkcs7_certificates_to_pem(p7: &openssl::pkcs7::Pkcs7) -> Result<Vec<u8>, String> {
    let certs = p7
        .signed()
        .and_then(|signed| signed.certificates())
        .ok_or_else(|| "PKCS#7 response is not a certificates-only signedData".to_string())?;
    let mut out = Vec::new();
    for cert in certs {
        out.extend_from_slice(
            &cert
                .to_pem()
                .map_err(|error| format!("encode PKCS#7 certificate: {error}"))?,
        );
    }
    if out.is_empty() {
        return Err("PKCS#7 response contains no certificates".into());
    }
    Ok(out)
}

fn decode_est_or_pem_response(bytes: &[u8], protocol: PkiProtocol) -> Result<Vec<u8>, String> {
    let looks_pem = bytes
        .windows(b"-----BEGIN".len())
        .any(|window| window == b"-----BEGIN");
    if looks_pem {
        if let Ok(p7) = openssl::pkcs7::Pkcs7::from_pem(bytes) {
            return pkcs7_certificates_to_pem(&p7);
        }
        if bytes
            .windows(b"-----BEGIN CERTIFICATE".len())
            .any(|window| window == b"-----BEGIN CERTIFICATE")
        {
            return Ok(bytes.to_vec());
        }
        return Err("unrecognized PEM PKI response".into());
    }
    if protocol == PkiProtocol::CsrPost {
        return Err("PKI response is not a PEM certificate chain".into());
    }
    let compact: Vec<u8> = bytes
        .iter()
        .copied()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&compact)
        .map_err(|error| format!("decode EST PKCS#7 response as base64: {error}"))?;
    let p7 = openssl::pkcs7::Pkcs7::from_der(&decoded)
        .map_err(|error| format!("parse EST PKCS#7 response: {error}"))?;
    pkcs7_certificates_to_pem(&p7)
}

fn decode_enrollment_response(bytes: &[u8], protocol: PkiProtocol) -> Result<Vec<u8>, String> {
    decode_est_or_pem_response(bytes, protocol)
}

fn request_certificate(config: &PkiConfig, csr_pem: &[u8]) -> Result<Vec<u8>, String> {
    let ca_pem = std::fs::read(&config.ca_file)
        .map_err(|error| format!("read PKI CA file {}: {error}", config.ca_file.display()))?;
    let token = match &config.token_file {
        Some(path) => Some(read_token(path)?),
        None => None,
    };
    let password = match &config.password_file {
        Some(path) => Some(read_token(path)?),
        None => None,
    };
    let username = config.username.clone();
    let identity_pem = match (&config.client_cert_file, &config.client_key_file) {
        (Some(cert_path), Some(key_path)) => {
            let cert = std::fs::read(cert_path).map_err(|error| {
                format!(
                    "read PKI client certificate {}: {error}",
                    cert_path.display()
                )
            })?;
            let key = crate::security_config::read_private_key_bytes(key_path, "PKI client key")?;
            let mut pem = cert;
            if !pem.ends_with(b"\n") {
                pem.push(b'\n');
            }
            pem.extend_from_slice(&key);
            Some(pem)
        }
        _ => None,
    };
    let url = config.enroll_url.to_string();
    let timeout = config.timeout;
    let csr_pem = csr_pem.to_vec();
    let protocol = config.protocol;
    let max_retries = config.max_retries;
    let retry_backoff = config.retry_backoff;
    let worker = std::thread::Builder::new()
        .name("qaxon-pki-enroll".into())
        .spawn(move || -> Result<Vec<u8>, String> {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|error| format!("create PKI runtime: {error}"))?;
            runtime.block_on(async move {
                let mut builder = reqwest::Client::builder()
                    .timeout(timeout)
                    .connect_timeout(timeout.min(Duration::from_secs(3)))
                    .redirect(reqwest::redirect::Policy::none());
                for cert in reqwest::Certificate::from_pem_bundle(&ca_pem)
                    .map_err(|error| format!("load PKI CA for HTTP client: {error}"))?
                {
                    builder = builder.add_root_certificate(cert);
                }
                if let Some(identity_pem) = identity_pem {
                    let identity = reqwest::Identity::from_pem(&identity_pem)
                        .map_err(|error| format!("invalid PKI client identity: {error}"))?;
                    builder = builder.identity(identity);
                }
                let client = builder
                    .build()
                    .map_err(|error| format!("create PKI HTTP client: {error}"))?;
                let (request_url, body, content_type, accept) = match protocol {
                    PkiProtocol::CsrPost => (
                        url,
                        csr_pem,
                        "application/pkcs10",
                        "application/x-pem-file, application/pem-certificate-chain",
                    ),
                    PkiProtocol::Est => {
                        let mut parsed = reqwest::Url::parse(&url)
                            .map_err(|error| format!("invalid EST URL: {error}"))?;
                        let path = parsed.path().trim_end_matches('/').to_string();
                        if !path.ends_with("/simpleenroll") && !path.ends_with("/simplereenroll") {
                            let new_path = format!("{path}/simpleenroll");
                            parsed.set_path(&new_path);
                        }
                        let req = openssl::x509::X509Req::from_pem(&csr_pem)
                            .map_err(|error| format!("parse CSR for EST: {error}"))?;
                        let der = req
                            .to_der()
                            .map_err(|error| format!("encode CSR DER for EST: {error}"))?;
                        (
                            parsed.to_string(),
                            base64::engine::general_purpose::STANDARD
                                .encode(der)
                                .into_bytes(),
                            "application/pkcs10",
                            "application/pkcs7-mime",
                        )
                    }
                };
                let token = match token {
                    Some(token) => Some(
                        String::from_utf8(token)
                            .map_err(|_| "PKI token is not valid UTF-8".to_string())?,
                    ),
                    None => None,
                };
                let password = match password {
                    Some(password) => Some(
                        String::from_utf8(password)
                            .map_err(|_| "PKI password is not valid UTF-8".to_string())?,
                    ),
                    None => None,
                };
                let mut attempt = 0u32;
                loop {
                    let mut request = client
                        .post(&request_url)
                        .header(reqwest::header::CONTENT_TYPE, content_type)
                        .header(reqwest::header::ACCEPT, accept)
                        .body(body.clone());
                    if let (Some(username), Some(password)) =
                        (username.as_deref(), password.as_deref())
                    {
                        request = request.basic_auth(username, Some(password));
                    } else if let Some(token) = token.as_deref() {
                        request = request.bearer_auth(token);
                    }
                    let retry_reason = match request.send().await {
                        Ok(response) => {
                            let status = response.status();
                            if status.is_success() {
                                let content_type = response
                                    .headers()
                                    .get(reqwest::header::CONTENT_TYPE)
                                    .and_then(|value| value.to_str().ok())
                                    .unwrap_or("")
                                    .to_ascii_lowercase();
                                let bytes = response.bytes().await.map_err(|error| {
                                    format!("read PKI enrollment response: {error}")
                                })?;
                                if bytes.is_empty() || bytes.len() > MAX_ENROLL_RESPONSE_BYTES {
                                    return Err(
                                        "PKI enrollment response is empty or too large".into()
                                    );
                                }
                                return if protocol == PkiProtocol::Est
                                    && content_type.contains("pkcs7")
                                {
                                    decode_est_or_pem_response(&bytes, protocol)
                                } else {
                                    decode_enrollment_response(&bytes, protocol)
                                };
                            }
                            let retryable = status.is_server_error()
                                || matches!(status.as_u16(), 408 | 425 | 429);
                            let error = format!("PKI enrollment failed: HTTP {status}");
                            if !retryable {
                                return Err(error);
                            }
                            error
                        }
                        Err(error) => format!("PKI enrollment request failed: {error}"),
                    };
                    if attempt >= max_retries {
                        return Err(retry_reason);
                    }
                    let delay_ms = (retry_backoff.as_millis() as u64)
                        .saturating_mul(1u64 << attempt.min(10))
                        .min(30_000);
                    tracing::warn!(
                        target: "qaxon_pki",
                        event = "pki_enroll_retry",
                        detail = %format!("attempt {} failed: {retry_reason}; retrying in {delay_ms} ms", attempt + 1)
                    );
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    attempt += 1;
                }
            })
        })
        .map_err(|error| format!("spawn PKI enrollment worker: {error}"))?;
    worker
        .join()
        .map_err(|_| "PKI enrollment worker panicked".to_string())?
}

fn verify_issued_certificate(
    config: &PkiConfig,
    leaf: &X509,
    chain_rest: &[X509],
    key: &PKey<Private>,
) -> Result<(), String> {
    certificate_current(leaf)?;
    let cn = leaf.subject_name().entries().find_map(|entry| {
        (entry.object().nid() == Nid::COMMONNAME)
            .then(|| String::from_utf8_lossy(entry.data().as_slice()).to_string())
    });
    if cn.as_deref() != Some(config.subject_cn.as_str()) {
        return Err(format!(
            "issued certificate CN '{}' does not match requested '{}'",
            cn.unwrap_or_default(),
            config.subject_cn
        ));
    }
    if !config.san_dns.is_empty() {
        let present: Vec<String> = leaf
            .subject_alt_names()
            .map(|names| {
                names
                    .iter()
                    .filter_map(|name| name.dnsname().map(|value| value.to_ascii_lowercase()))
                    .collect()
            })
            .unwrap_or_default();
        for required in &config.san_dns {
            let required_lower = required.to_ascii_lowercase();
            if !present.contains(&required_lower) {
                return Err(format!(
                    "issued certificate SAN DNS names {:?} do not include requested '{}'",
                    present, required
                ));
            }
        }
    }
    if !config.san_ips.is_empty() {
        let names = leaf.subject_alt_names();
        let present_ips: Vec<IpAddr> = names
            .as_ref()
            .map(|names| {
                names
                    .iter()
                    .filter_map(|name| name.ipaddress())
                    .filter_map(|bytes| {
                        if bytes.len() == 4 {
                            Some(IpAddr::from([bytes[0], bytes[1], bytes[2], bytes[3]]))
                        } else if bytes.len() == 16 {
                            let mut octets = [0u8; 16];
                            octets.copy_from_slice(bytes);
                            Some(IpAddr::from(octets))
                        } else {
                            None
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        for required in &config.san_ips {
            if !present_ips.contains(required) {
                return Err(format!(
                    "issued certificate SAN IPs {:?} do not include requested '{}'",
                    present_ips, required
                ));
            }
        }
    }
    if let Some(usage) = leaf.extended_key_usage() {
        use openssl::x509::X509ExtendedKeyUsage as Eku;
        if !usage.contains(Eku::SSL_SERVER) || !usage.contains(Eku::SSL_CLIENT) {
            return Err(
                "issued certificate EKU must permit both TLS server and client authentication"
                    .into(),
            );
        }
    }
    let public = leaf
        .public_key()
        .map_err(|error| format!("read issued certificate public key: {error}"))?;
    if !key.public_eq(&public) {
        return Err("issued certificate public key does not match generated private key".into());
    }
    let ca_certs = load_ca_certs(&config.ca_file)?;
    let mut store_builder =
        X509StoreBuilder::new().map_err(|error| format!("create PKI verify store: {error}"))?;
    for ca in &ca_certs {
        store_builder
            .add_cert(ca.clone())
            .map_err(|error| format!("add PKI CA certificate: {error}"))?;
    }
    let store = store_builder.build();
    let mut chain = Stack::new().map_err(|error| format!("create PKI chain stack: {error}"))?;
    for cert in chain_rest {
        chain
            .push(cert.clone())
            .map_err(|error| format!("push PKI chain certificate: {error}"))?;
    }
    let mut ctx =
        X509StoreContext::new().map_err(|error| format!("create PKI verify context: {error}"))?;
    let verified = ctx
        .init(&store, leaf, &chain, |ctx| ctx.verify_cert())
        .map_err(|error| format!("verify issued certificate chain: {error}"))?;
    if !verified {
        return Err("issued certificate chain does not verify against configured CA".into());
    }
    if certificate_revoked_by_crl(config, leaf)? {
        return Err("issued certificate is revoked by configured PKI/TLS CRL".into());
    }
    if config.online_revocation {
        let leaf_der = leaf
            .to_der()
            .map_err(|error| format!("encode issued certificate: {error}"))?;
        let intermediates: Vec<Vec<u8>> = chain_rest
            .iter()
            .map(|cert| cert.to_der())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("encode issued chain certificate: {error}"))?;
        let roots: Vec<Vec<u8>> = ca_certs
            .iter()
            .map(|cert| cert.to_der())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("encode PKI CA certificate: {error}"))?;
        crate::security_config::check_certificate_online_revocation(
            &leaf_der,
            &intermediates,
            &roots,
            config.revocation_allow_private,
        )?;
    }
    Ok(())
}

fn certificate_revoked_by_crl(config: &PkiConfig, leaf: &X509) -> Result<bool, String> {
    let Some(crl_path) = &config.crl_file else {
        return Ok(false);
    };
    let bytes = std::fs::read(crl_path)
        .map_err(|error| format!("read PKI CRL {}: {error}", crl_path.display()))?;
    let mut crls: Vec<Vec<u8>> = Vec::new();
    if bytes
        .windows(b"-----BEGIN".len())
        .any(|window| window == b"-----BEGIN")
    {
        for crl in openssl::x509::X509Crl::from_pem(&bytes).into_iter() {
            crls.push(
                crl.to_der()
                    .map_err(|error| format!("encode PKI CRL: {error}"))?,
            );
        }
        // PEM bundles can contain multiple CRLs; parse each block manually.
        let text = String::from_utf8_lossy(&bytes);
        let mut rest = text.as_ref();
        const BEGIN: &str = "-----BEGIN X509 CRL-----";
        const END: &str = "-----END X509 CRL-----";
        while let Some(start) = rest.find(BEGIN) {
            let after = &rest[start..];
            let Some(end) = after.find(END) else {
                return Err("unterminated PEM CRL block in PKI CRL bundle".into());
            };
            let block = &after[..end + END.len()];
            let crl = openssl::x509::X509Crl::from_pem(block.as_bytes())
                .map_err(|error| format!("parse PKI CRL block: {error}"))?;
            let der = crl
                .to_der()
                .map_err(|error| format!("encode PKI CRL: {error}"))?;
            if !crls.iter().any(|existing| existing == &der) {
                crls.push(der);
            }
            rest = &after[end + END.len()..];
        }
    } else if !bytes.is_empty() {
        openssl::x509::X509Crl::from_der(&bytes)
            .map_err(|error| format!("parse PKI der CRL: {error}"))?;
        crls.push(bytes);
    }
    let ca_certs = load_ca_certs(&config.ca_file)?;
    let now = Asn1Time::days_from_now(0).map_err(|error| format!("read current time: {error}"))?;
    for der in &crls {
        let crl = openssl::x509::X509Crl::from_der(der)
            .map_err(|error| format!("parse PKI CRL: {error}"))?;
        if let Some(next) = crl.next_update() {
            if next
                .compare(&now)
                .map_err(|error| format!("compare PKI CRL nextUpdate: {error}"))?
                == std::cmp::Ordering::Less
            {
                continue;
            }
        }
        let mut signer = None;
        for ca in &ca_certs {
            if let Ok(key) = ca.public_key() {
                if crl.verify(&key).unwrap_or(false) {
                    signer = Some(ca);
                    break;
                }
            }
        }
        if signer.is_none() {
            continue;
        }
        if matches!(crl.get_by_cert(leaf), openssl::x509::CrlStatus::Revoked(_)) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn atomic_install(
    cert_path: &Path,
    key_path: &Path,
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<(), String> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

    let cert_parent = cert_path.parent().filter(|p| !p.as_os_str().is_empty());
    let key_parent = key_path.parent().filter(|p| !p.as_os_str().is_empty());
    for (parent, label) in [(cert_parent, "certificate"), (key_parent, "private key")] {
        if let Some(parent) = parent {
            std::fs::create_dir_all(parent)
                .map_err(|error| format!("create PKI {label} directory: {error}"))?;
        }
    }
    let lock_path = cert_path.with_extension(format!(
        "{}.lock",
        cert_path
            .extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or("cert")
    ));
    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)
        .map_err(|error| format!("open PKI install lock {}: {error}", lock_path.display()))?;
    {
        use std::os::fd::AsRawFd;
        let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(format!(
                "lock PKI install {}: {}",
                lock_path.display(),
                std::io::Error::last_os_error()
            ));
        }
    }
    let sequence = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_for = |path: &Path, tag: &str| {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("pki");
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        parent.join(format!(
            ".{name}.{tag}.tmp.{}.{sequence}",
            std::process::id()
        ))
    };
    let cert_tmp = temp_for(cert_path, "cert");
    let key_tmp = temp_for(key_path, "key");
    let write_file = |path: &Path, bytes: &[u8], mode: u32| -> Result<(), String> {
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|error| format!("open {}: {error}", path.display()))?;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(mode));
        if let Err(error) = file.write_all(bytes).and_then(|_| file.sync_all()) {
            let _ = std::fs::remove_file(path);
            return Err(format!("write {}: {error}", path.display()));
        }
        Ok(())
    };
    let cleanup = || {
        let _ = std::fs::remove_file(&cert_tmp);
        let _ = std::fs::remove_file(&key_tmp);
    };
    if let Err(error) = write_file(&cert_tmp, cert_pem, 0o644) {
        cleanup();
        return Err(error);
    }
    if let Err(error) = write_file(&key_tmp, key_pem, 0o600) {
        cleanup();
        return Err(error);
    }
    let old_key = std::fs::read(key_path).ok();
    let old_cert = std::fs::read(cert_path).ok();
    // Install the private key first, then the certificate that matches it.
    // If the second rename fails, restore the previous key so an existing
    // valid pair is never left with a mismatched key.
    if let Err(error) = std::fs::rename(&key_tmp, key_path) {
        cleanup();
        return Err(format!(
            "install PKI private key {}: {error}",
            key_path.display()
        ));
    }
    if let Err(error) = std::fs::rename(&cert_tmp, cert_path) {
        cleanup();
        match old_key {
            Some(bytes) => {
                let restore_tmp = temp_for(key_path, "restore");
                if write_file(&restore_tmp, &bytes, 0o600).is_ok() {
                    let _ = std::fs::rename(&restore_tmp, key_path);
                }
                let _ = std::fs::remove_file(&restore_tmp);
            }
            None => {
                let _ = std::fs::remove_file(key_path);
            }
        }
        return Err(format!(
            "install PKI certificate {}: {error}",
            cert_path.display()
        ));
    }
    let _ = old_cert;
    let _ = std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600));
    let _ = std::fs::set_permissions(cert_path, std::fs::Permissions::from_mode(0o644));
    for parent in [cert_parent, key_parent].into_iter().flatten() {
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

fn enroll_or_renew(config: &PkiConfig, allow_existing_valid: bool) -> Result<bool, String> {
    let lock_path = config.cert_file.with_extension(format!(
        "{}.renew.lock",
        config
            .cert_file
            .extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or("cert")
    ));
    if let Some(parent) = lock_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("create PKI lock directory {}: {error}", parent.display()))?;
    }
    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)
        .map_err(|error| format!("open PKI renewal lock {}: {error}", lock_path.display()))?;
    {
        use std::os::fd::AsRawFd;
        let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(format!(
                "lock PKI renewal {}: {}",
                lock_path.display(),
                std::io::Error::last_os_error()
            ));
        }
    }
    if allow_existing_valid && existing_certificate_valid(config) {
        return Ok(false);
    }
    let key = generate_key()?;
    let csr = build_csr(&key, config)?;
    let response_pem = request_certificate(config, &csr)?;
    let certs = X509::stack_from_pem(&response_pem)
        .map_err(|error| format!("parse PKI enrollment response: {error}"))?;
    let leaf = certs
        .first()
        .ok_or_else(|| "PKI enrollment response contains no certificates".to_string())?;
    verify_issued_certificate(config, leaf, &certs[1..], &key)?;
    let key_pem = key
        .private_key_to_pem_pkcs8()
        .map_err(|error| format!("encode PKI private key: {error}"))?;
    let mut installed_pem = Vec::new();
    for cert in &certs {
        installed_pem.extend_from_slice(
            &cert
                .to_pem()
                .map_err(|error| format!("encode issued certificate: {error}"))?,
        );
    }
    atomic_install(
        &config.cert_file,
        &config.key_file,
        &installed_pem,
        &key_pem,
    )?;
    crate::security_config::validate_tls_material_files(
        &config.cert_file,
        &config.key_file,
        &config.ca_file,
    )?;
    Ok(true)
}

/// Perform certificate enrollment or renewal when `QAXON_PKI_ENROLL_URL` is
/// configured. Returns `Ok(true)` when files were installed or renewed and
/// `Ok(false)` when no action was needed.
pub fn maybe_enroll_or_renew_from_env() -> Result<bool, String> {
    let Some(config) = PkiConfig::from_env()? else {
        return Ok(false);
    };
    if !enroll_or_renew(&config, true)? {
        return Ok(false);
    }
    crate::security_config::audit_event(
        "pki_certificate_installed",
        &format!(
            "cert={} key={} enclave={}",
            config.cert_file.display(),
            config.key_file.display(),
            config.keystore_enclave.as_deref().unwrap_or("<explicit>")
        ),
    );
    Ok(true)
}

/// Start a background renewal watcher when PKI enrollment is configured.
pub fn start_renewal_watcher_from_env() -> Result<(), String> {
    let Some(config) = PkiConfig::from_env()? else {
        return Ok(());
    };
    std::thread::Builder::new()
        .name("qaxon-pki-renew".into())
        .spawn(move || loop {
            std::thread::sleep(config.check_interval);
            if existing_certificate_valid(&config) {
                continue;
            }
            match enroll_or_renew(&config, true) {
                Ok(true) => crate::security_config::audit_event(
                    "pki_certificate_installed",
                    &format!("renewed cert={}", config.cert_file.display()),
                ),
                Ok(false) => {}
                Err(error) => crate::security_config::audit_event("pki_enroll_failed", &error),
            }
        })
        .map_err(|error| format!("spawn PKI renewal watcher: {error}"))?;
    Ok(())
}

/// Exposed for tests/utilities: verify one certificate against a CA bundle
/// using the same chain rules as enrollment.
#[allow(dead_code)]
pub(crate) fn verify_cert_chain_for_test(
    ca_pem: &[u8],
    cert_pem: &[u8],
    chain_pem: &[u8],
) -> Result<(), String> {
    let ca_certs =
        X509::stack_from_pem(ca_pem).map_err(|error| format!("parse CA bundle: {error}"))?;
    let certs =
        X509::stack_from_pem(cert_pem).map_err(|error| format!("parse certificate: {error}"))?;
    let leaf = certs
        .first()
        .ok_or_else(|| "no certificate in PEM".to_string())?;
    let chain_certs = X509::stack_from_pem(chain_pem).unwrap_or_default();
    let mut store_builder =
        X509StoreBuilder::new().map_err(|error| format!("create store: {error}"))?;
    for ca in ca_certs {
        store_builder
            .add_cert(ca)
            .map_err(|error| format!("add CA: {error}"))?;
    }
    let store = store_builder.build();
    let mut chain = Stack::new().map_err(|error| format!("create chain: {error}"))?;
    for cert in chain_certs {
        let _ = chain.push(cert);
    }
    let mut ctx = X509StoreContext::new().map_err(|error| format!("create context: {error}"))?;
    let ok = ctx
        .init(&store, leaf, &chain, |ctx| ctx.verify_cert())
        .map_err(|error| format!("verify chain: {error}"))?;
    if ok {
        Ok(())
    } else {
        Err("certificate chain verification failed".into())
    }
}

/// Key generation helper shared with tests: create a self-signed certificate
/// authority for private PKI tests or local provisioning.
#[allow(dead_code)]
pub fn generate_test_ca(common_name: &str) -> Result<(PKey<Private>, X509), String> {
    let key = generate_key()?;
    let mut name = X509NameBuilder::new().map_err(|error| format!("CA name: {error}"))?;
    name.append_entry_by_text("CN", common_name)
        .map_err(|error| format!("CA CN: {error}"))?;
    let name = name.build();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    let serial = BigNum::from_u32(1)
        .and_then(|bn| bn.to_asn1_integer())
        .map_err(|error| format!("CA serial: {error}"))?;
    let mut builder = X509Builder::new().map_err(|error| format!("CA builder: {error}"))?;
    builder
        .set_version(2)
        .map_err(|error| format!("CA version: {error}"))?;
    builder
        .set_serial_number(&serial)
        .map_err(|error| format!("CA serial: {error}"))?;
    builder
        .set_subject_name(&name)
        .map_err(|error| format!("CA subject: {error}"))?;
    builder
        .set_issuer_name(&name)
        .map_err(|error| format!("CA issuer: {error}"))?;
    builder
        .set_pubkey(&key)
        .map_err(|error| format!("CA key: {error}"))?;
    let not_before =
        Asn1Time::from_unix(now - 60).map_err(|error| format!("CA notBefore: {error}"))?;
    builder
        .set_not_before(&not_before)
        .map_err(|error| format!("CA notBefore: {error}"))?;
    let not_after =
        Asn1Time::from_unix(now + 3650 * 86400).map_err(|error| format!("CA notAfter: {error}"))?;
    builder
        .set_not_after(&not_after)
        .map_err(|error| format!("CA notAfter: {error}"))?;
    let bc = BasicConstraints::new()
        .critical()
        .ca()
        .build()
        .map_err(|error| format!("CA basic constraints: {error}"))?;
    builder
        .append_extension(bc)
        .map_err(|error| format!("CA bc: {error}"))?;
    let ku = KeyUsage::new()
        .critical()
        .key_cert_sign()
        .crl_sign()
        .build()
        .map_err(|error| format!("CA key usage: {error}"))?;
    builder
        .append_extension(ku)
        .map_err(|error| format!("CA ku: {error}"))?;
    let eku = ExtendedKeyUsage::new()
        .server_auth()
        .client_auth()
        .build()
        .map_err(|error| format!("CA eku: {error}"))?;
    builder
        .append_extension(eku)
        .map_err(|error| format!("CA eku: {error}"))?;
    builder
        .sign(&key, MessageDigest::sha256())
        .map_err(|error| format!("sign CA: {error}"))?;
    Ok((key, builder.build()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::stack::Stack;

    #[test]
    fn est_pkcs7_response_decodes_to_leaf_pem() {
        let leaf_key = generate_key().unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "sae-1").unwrap();
        let name = name.build();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(name.as_ref()).unwrap();
        builder.set_pubkey(&leaf_key).unwrap();
        let now = Asn1Time::days_from_now(0).unwrap();
        let after = Asn1Time::days_from_now(30).unwrap();
        builder.set_not_before(&now).unwrap();
        builder.set_not_after(&after).unwrap();
        builder.sign(&leaf_key, MessageDigest::sha256()).unwrap();
        let leaf = builder.build();
        let certs = Stack::new().unwrap();
        let p7 = openssl::pkcs7::Pkcs7::sign(
            &leaf,
            &leaf_key,
            &certs,
            b"",
            openssl::pkcs7::Pkcs7Flags::BINARY | openssl::pkcs7::Pkcs7Flags::DETACHED,
        )
        .unwrap();
        let der = p7.to_der().unwrap();
        let body = base64::engine::general_purpose::STANDARD.encode(der);
        let pem = decode_enrollment_response(body.as_bytes(), PkiProtocol::Est).unwrap();
        let parsed = X509::stack_from_pem(&pem).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed[0]
                .subject_name()
                .entries()
                .next()
                .unwrap()
                .data()
                .as_slice(),
            b"sae-1"
        );
        // Malformed base64 or non-PKCS#7 input fails closed.
        assert!(decode_enrollment_response(b"not-valid-base64!!", PkiProtocol::Est).is_err());
    }
}
