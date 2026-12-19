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
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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

#[derive(Clone, Debug)]
struct PkiConfig {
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
}

impl PkiConfig {
    fn from_env() -> Result<Option<Self>, String> {
        let Some(url_raw) = env_nonempty("QAXON_PKI_ENROLL_URL") else {
            return Ok(None);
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
        let ca_file = env_nonempty("QAXON_PKI_CA_FILE")
            .or_else(|| env_nonempty("QAXON_TLS_CA_FILE"))
            .map(PathBuf::from)
            .or_else(|| {
                env_nonempty("ROS_SECURITY_KEYSTORE").and_then(|root| {
                    let root = PathBuf::from(root);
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
        let cert_file = env_nonempty("QAXON_PKI_CERT_FILE")
            .or_else(|| env_nonempty("QAXON_TLS_CERT_FILE"))
            .map(PathBuf::from)
            .ok_or_else(|| {
                "PKI enrollment requires QAXON_PKI_CERT_FILE or QAXON_TLS_CERT_FILE".to_string()
            })?;
        let key_file = env_nonempty("QAXON_PKI_KEY_FILE")
            .or_else(|| env_nonempty("QAXON_TLS_KEY_FILE"))
            .map(PathBuf::from)
            .ok_or_else(|| {
                "PKI enrollment requires QAXON_PKI_KEY_FILE or QAXON_TLS_KEY_FILE".to_string()
            })?;
        let token_file = env_nonempty("QAXON_PKI_TOKEN_FILE").map(PathBuf::from);
        if let Some(path) = &token_file {
            if !path.is_file() {
                return Err(format!("PKI token file is missing: {}", path.display()));
            }
        }
        let subject_cn = env_nonempty("QAXON_PKI_SUBJECT_CN")
            .or_else(|| env_nonempty("QAXON_TLS_SERVER_NAME"))
            .unwrap_or_else(|| "qaxon".to_string());
        if subject_cn.is_empty()
            || subject_cn.len() > 64
            || subject_cn.chars().any(|c| c.is_control())
        {
            return Err("invalid QAXON_PKI_SUBJECT_CN".into());
        }
        let san_dns = match env_nonempty("QAXON_PKI_SAN_DNS") {
            Some(raw) => raw
                .split([',', ';'])
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .collect(),
            None => vec![subject_cn.clone()],
        };
        for name in &san_dns {
            if name.len() > 253 || name.chars().any(|c| c.is_control() || c.is_whitespace()) {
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
    let cn = leaf.subject_name().entries().find_map(|entry| {
        (entry.object().nid() == Nid::COMMONNAME)
            .then(|| String::from_utf8_lossy(entry.data().as_slice()).to_string())
    });
    if cn.as_deref() != Some(config.subject_cn.as_str()) {
        return false;
    }
    let Ok(key) = PKey::private_key_from_pem(&key_pem) else {
        return false;
    };
    let Ok(public) = leaf.public_key() else {
        return false;
    };
    if !key.public_eq(&public) {
        return false;
    }
    let Ok(ca_certs) = load_ca_certs(&config.ca_file) else {
        return false;
    };
    let Ok(mut store_builder) = X509StoreBuilder::new() else {
        return false;
    };
    for ca in ca_certs {
        if store_builder.add_cert(ca).is_err() {
            return false;
        }
    }
    let store = store_builder.build();
    let Ok(mut chain) = Stack::new() else {
        return false;
    };
    for intermediate in certs.iter().skip(1) {
        let _ = chain.push(intermediate.clone());
    }
    X509StoreContext::new()
        .and_then(|mut ctx| ctx.init(&store, leaf, &chain, |ctx| ctx.verify_cert()))
        .unwrap_or(false)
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
    if !config.san_dns.is_empty() {
        let mut san = SubjectAlternativeName::new();
        for dns in &config.san_dns {
            san.dns(dns);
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

fn request_certificate(config: &PkiConfig, csr_pem: &[u8]) -> Result<Vec<u8>, String> {
    let ca_pem = std::fs::read(&config.ca_file)
        .map_err(|error| format!("read PKI CA file {}: {error}", config.ca_file.display()))?;
    let token = match &config.token_file {
        Some(path) => Some(read_token(path)?),
        None => None,
    };
    let url = config.enroll_url.to_string();
    let timeout = config.timeout;
    let csr_pem = csr_pem.to_vec();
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
                let client = builder
                    .build()
                    .map_err(|error| format!("create PKI HTTP client: {error}"))?;
                let mut request = client
                    .post(&url)
                    .header(reqwest::header::CONTENT_TYPE, "application/pkcs10")
                    .header(
                        reqwest::header::ACCEPT,
                        "application/x-pem-file, application/pem-certificate-chain",
                    )
                    .body(csr_pem);
                if let Some(token) = token.as_deref() {
                    let token = std::str::from_utf8(token)
                        .map_err(|_| "PKI token is not valid UTF-8".to_string())?;
                    request = request.bearer_auth(token);
                }
                let response = request
                    .send()
                    .await
                    .map_err(|error| format!("PKI enrollment request failed: {error}"))?;
                let status = response.status();
                if !status.is_success() {
                    return Err(format!("PKI enrollment failed: HTTP {status}"));
                }
                let bytes = response
                    .bytes()
                    .await
                    .map_err(|error| format!("read PKI enrollment response: {error}"))?;
                if bytes.is_empty() || bytes.len() > MAX_ENROLL_RESPONSE_BYTES {
                    return Err("PKI enrollment response is empty or too large".into());
                }
                Ok(bytes.to_vec())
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
    let public = leaf
        .public_key()
        .map_err(|error| format!("read issued certificate public key: {error}"))?;
    if !key.public_eq(&public) {
        return Err("issued certificate public key does not match generated private key".into());
    }
    let ca_certs = load_ca_certs(&config.ca_file)?;
    let mut store_builder =
        X509StoreBuilder::new().map_err(|error| format!("create PKI verify store: {error}"))?;
    for ca in ca_certs {
        store_builder
            .add_cert(ca)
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
    Ok(())
}

fn atomic_install(
    cert_path: &Path,
    key_path: &Path,
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<(), String> {
    use std::io::Write;
    for (path, label) in [(cert_path, "certificate"), (key_path, "private key")] {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|error| format!("create PKI {label} directory: {error}"))?;
            }
        }
    }
    let cert_tmp = cert_path.with_extension(format!(
        "{}.tmp",
        cert_path
            .extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or("cert")
    ));
    let key_tmp = key_path.with_extension(format!(
        "{}.tmp",
        key_path
            .extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or("key")
    ));
    let write_file = |path: &Path, bytes: &[u8], mode: u32| -> Result<(), String> {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|error| format!("open {}: {error}", path.display()))?;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(mode));
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|error| format!("write {}: {error}", path.display()))?;
        Ok(())
    };
    write_file(&cert_tmp, cert_pem, 0o644)?;
    write_file(&key_tmp, key_pem, 0o600)?;
    std::fs::rename(&key_tmp, key_path)
        .map_err(|error| format!("install PKI private key {}: {error}", key_path.display()))?;
    if let Err(error) = std::fs::rename(&cert_tmp, cert_path) {
        let _ = std::fs::remove_file(&key_tmp);
        return Err(format!(
            "install PKI certificate {}: {error}",
            cert_path.display()
        ));
    }
    let _ = std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600));
    let _ = std::fs::set_permissions(cert_path, std::fs::Permissions::from_mode(0o644));
    Ok(())
}

fn enroll_or_renew(config: &PkiConfig) -> Result<(), String> {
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
    // Validate the certificate/key pair again before touching the target paths.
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
    Ok(())
}

/// Perform certificate enrollment or renewal when `QAXON_PKI_ENROLL_URL` is
/// configured. Returns `Ok(true)` when files were installed or renewed and
/// `Ok(false)` when no action was needed.
pub fn maybe_enroll_or_renew_from_env() -> Result<bool, String> {
    let Some(config) = PkiConfig::from_env()? else {
        return Ok(false);
    };
    if existing_certificate_valid(&config) {
        return Ok(false);
    }
    enroll_or_renew(&config)?;
    crate::security_config::audit_event(
        "pki_certificate_installed",
        &format!(
            "cert={} key={}",
            config.cert_file.display(),
            config.key_file.display()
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
            match enroll_or_renew(&config) {
                Ok(()) => crate::security_config::audit_event(
                    "pki_certificate_installed",
                    &format!("renewed cert={}", config.cert_file.display()),
                ),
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
