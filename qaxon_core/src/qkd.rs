//! Native ETSI GS QKD 014 key delivery support.
//!
//! The QAXON daemon owns the KME client used for the QUIC bootstrap and stores
//! one 256-bit session key per remote daemon in a user-only POSIX shared-memory
//! segment. ROS processes map that store for TLS and use their own QKD client
//! for the application-message key rotation used by remote traffic.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use nix::fcntl::OFlag;
use nix::sys::mman::{mmap, munmap, shm_open, shm_unlink, MapFlags, ProtFlags};
use nix::unistd::{close, ftruncate};
use reqwest::{Certificate, Client, Identity, Url};
use serde::Deserialize;
use std::collections::HashMap;
use std::ffi::CString;
use std::mem::ManuallyDrop;
use std::num::NonZeroUsize;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::Zeroize;

pub const QKD_SHM_NAME: &str = "/qaxon_qkd_keys";
// Bump the magic whenever the shared-memory layout changes. This prevents an
// older process from interpreting a newer mapping (and vice versa).
const QKD_SHM_MAGIC: u32 = 0x4158_514c;
const QKD_KEY_BYTES: usize = 32;
const MAX_QKD_SESSIONS: usize = 32;
const MAX_QKD_MESSAGE_KEYS: usize = 4096;
const MAX_SAE_ID_LEN: usize = 128;
const MAX_KEY_ID_LEN: usize = 192;
const EXPLICIT_QKD_ENV: [&str; 5] = [
    "QAXON_QKD_KME_BASE_URL",
    "QAXON_QKD_LOCAL_SAE_ID",
    "QAXON_QKD_CA_CERT",
    "QAXON_QKD_CLIENT_CERT",
    "QAXON_QKD_CLIENT_KEY",
];

const ENTRY_EMPTY: u8 = 0;
const ENTRY_PENDING: u8 = 1;
const ENTRY_ACTIVE: u8 = 2;

// Message-key entry states. `MESSAGE_ENTRY_EMPTY` covers both a free slot
// (`writer_pid == 0`) and a slot whose claimant is still initializing
// (`writer_pid != 0`); the owner PID is the claim token, so there is no
// separate WRITING state that could be mistaken for a claimed-but-live-writer
// slot before its PID is published.
const MESSAGE_ENTRY_EMPTY: u8 = 0;
const MESSAGE_ENTRY_PENDING: u8 = 2;
const MESSAGE_ENTRY_READY: u8 = 3;

pub const MSG_QKD_KEY_ANNOUNCE: u8 = 0x51;
pub const MSG_QKD_KEY_ACK: u8 = 0x52;
pub const MSG_QKD_KEY_ERROR: u8 = 0x53;

static QKD_PRODUCTION_CONTROLS_REQUIRED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn set_qkd_production_controls_required(required: bool) {
    QKD_PRODUCTION_CONTROLS_REQUIRED.store(required, Ordering::Release);
}

fn qkd_production_controls_required() -> bool {
    env_bool("QAXON_QKD_REQUIRE_PRODUCTION", false)
        || QKD_PRODUCTION_CONTROLS_REQUIRED.load(Ordering::Acquire)
}

#[derive(Debug, Clone)]
pub struct QkdConfig {
    pub kme_base_url: Url,
    pub local_sae_id: String,
    pub ca_certificate: Option<PathBuf>,
    pub client_certificate: Option<PathBuf>,
    pub client_private_key: Option<PathBuf>,
    pub request_timeout: Duration,
    pub allow_insecure_http: bool,
    /// True only for the bundled QuKayDee beta simulator profile or explicit
    /// insecure-HTTP test configuration. Production profiles require
    /// persistent replay storage and per-sender/ TLS control authentication.
    pub simulator_only: bool,
}

impl QkdConfig {
    pub fn from_env() -> Result<Self, String> {
        let config = if EXPLICIT_QKD_ENV
            .iter()
            .any(|name| std::env::var_os(name).is_some())
        {
            Self::from_explicit_env()?
        } else {
            Self::from_beta_profile()?
        };
        set_qkd_production_controls_required(!config.simulator_only);
        Ok(config)
    }

    fn from_explicit_env() -> Result<Self, String> {
        let base = required_env("QAXON_QKD_KME_BASE_URL")?;
        let kme_base_url =
            Url::parse(&base).map_err(|e| format!("invalid QAXON_QKD_KME_BASE_URL: {e}"))?;
        let local_sae_id = required_env("QAXON_QKD_LOCAL_SAE_ID")?;
        validate_identifier("QAXON_QKD_LOCAL_SAE_ID", &local_sae_id, MAX_SAE_ID_LEN)?;

        let allow_insecure_http = env_bool("QAXON_QKD_ALLOW_INSECURE_HTTP", false);
        if kme_base_url.scheme() != "https" && !allow_insecure_http {
            return Err(
                "QAXON_QKD_KME_BASE_URL must use https (set QAXON_QKD_ALLOW_INSECURE_HTTP=1 only for local tests)".into()
            );
        }
        if allow_insecure_http && env_bool("QAXON_QKD_REQUIRE_PRODUCTION", false) {
            return Err(
                "QAXON_QKD_REQUIRE_PRODUCTION=1 rejects QAXON_QKD_ALLOW_INSECURE_HTTP simulator configuration".into(),
            );
        }

        let ca_certificate = optional_path("QAXON_QKD_CA_CERT");
        let client_certificate = optional_path("QAXON_QKD_CLIENT_CERT");
        let client_private_key = optional_path("QAXON_QKD_CLIENT_KEY");

        if kme_base_url.scheme() == "https"
            && (ca_certificate.is_none()
                || client_certificate.is_none()
                || client_private_key.is_none())
        {
            return Err(
                "QKD HTTPS requires QAXON_QKD_CA_CERT, QAXON_QKD_CLIENT_CERT, and QAXON_QKD_CLIENT_KEY".into()
            );
        }
        if let (Some(cert), Some(key)) = (&client_certificate, &client_private_key) {
            validate_sae_credentials(ca_certificate.as_deref(), cert, key, &local_sae_id, true)?;
        }

        let simulator_only = allow_insecure_http;
        set_qkd_production_controls_required(!simulator_only);
        Ok(Self {
            kme_base_url,
            local_sae_id,
            ca_certificate,
            client_certificate,
            client_private_key,
            request_timeout: qkd_request_timeout(),
            allow_insecure_http,
            simulator_only,
        })
    }

    fn from_beta_profile() -> Result<Self, String> {
        let profile_dirs = beta_profile_dirs();
        for profile_dir in &profile_dirs {
            if profile_dir.join("profile").is_file() {
                return Self::from_beta_profile_dir(profile_dir);
            }
        }
        let searched = profile_dirs
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        Err(
            format!(
                "QKD configuration is missing: set the QAXON_QKD_* variables or install a beta profile (searched: {searched})"
            )
        )
    }

    fn from_beta_profile_dir(profile_dir: &Path) -> Result<Self, String> {
        crate::hardening::verify_private_secret_directory(profile_dir, "QKD profile")?;
        let profile_path = profile_dir.join("profile");
        let profile_text = std::fs::read_to_string(&profile_path).map_err(|error| {
            format!(
                "QKD configuration is missing: set the QAXON_QKD_* variables or install {} ({error})",
                profile_path.display()
            )
        })?;
        if looks_like_production_profile(&profile_text) {
            return Self::from_production_profile(profile_dir, &profile_text);
        }
        if env_bool("QAXON_QKD_REQUIRE_PRODUCTION", false) {
            return Err(
                "QAXON_QKD_REQUIRE_PRODUCTION=1 rejects the bundled beta simulator profile; provision a production SAE profile"
                    .into(),
            );
        }
        let profile = BetaProfile::parse(&profile_text)?;
        let sae_id = format!("sae-{}", profile.role);
        let kme_base_url = Url::parse(&format!(
            "https://kme-{}.acct-{}.etsi-qkd-api.qukaydee.com/api/v1/keys",
            profile.role, profile.account_id
        ))
        .map_err(|error| format!("invalid beta QKD profile URL: {error}"))?;
        let ca_certificate = profile_dir.join(format!(
            "account-{}-server-ca-qukaydee-com.crt",
            profile.account_id
        ));
        let client_certificate = profile_dir.join(format!("{sae_id}.crt"));
        let client_private_key = profile_dir.join(format!("{sae_id}.key"));
        for (label, path) in [
            ("server CA certificate", &ca_certificate),
            ("SAE certificate", &client_certificate),
            ("SAE private key", &client_private_key),
        ] {
            if !path.is_file() {
                return Err(format!(
                    "beta QKD profile {label} is missing: {}",
                    path.display()
                ));
            }
        }
        eprintln!(
            "qaxon_qkd: using bundled beta simulator SAE profile for {sae_id}; not production identity provisioning"
        );

        set_qkd_production_controls_required(false);
        Ok(Self {
            kme_base_url,
            local_sae_id: sae_id,
            ca_certificate: Some(ca_certificate),
            client_certificate: Some(client_certificate),
            client_private_key: Some(client_private_key),
            request_timeout: qkd_request_timeout(),
            allow_insecure_http: false,
            simulator_only: true,
        })
    }

    fn from_production_profile(profile_dir: &Path, text: &str) -> Result<Self, String> {
        crate::hardening::verify_private_secret_directory(profile_dir, "QKD profile")?;
        let mut kme_url = None;
        let mut sae_id = None;
        let mut ca_rel = None;
        let mut cert_rel = None;
        let mut key_rel = None;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (name, value) = line
                .split_once('=')
                .ok_or_else(|| format!("invalid QKD profile line: {line}"))?;
            let value = value.trim();
            match name.trim() {
                "production" => {
                    if !matches!(
                        value.to_ascii_lowercase().as_str(),
                        "true" | "1" | "yes" | "on"
                    ) {
                        return Err("production QKD profile field must be true".into());
                    }
                }
                "kme_base_url" => kme_url = Some(value.to_string()),
                "local_sae_id" => sae_id = Some(value.to_string()),
                "ca_cert" => ca_rel = Some(value.to_string()),
                "client_cert" => cert_rel = Some(value.to_string()),
                "client_key" => key_rel = Some(value.to_string()),
                other => return Err(format!("unknown production QKD profile field: {other}")),
            }
        }
        let kme_base_url = Url::parse(
            kme_url
                .as_deref()
                .ok_or_else(|| "production QKD profile requires kme_base_url".to_string())?,
        )
        .map_err(|error| format!("invalid production QKD profile kme_base_url: {error}"))?;
        if kme_base_url.scheme() != "https" {
            return Err("production QKD profile kme_base_url must use https".into());
        }
        let local_sae_id =
            sae_id.ok_or_else(|| "production QKD profile requires local_sae_id".to_string())?;
        validate_identifier("QKD SAE ID", &local_sae_id, MAX_SAE_ID_LEN)?;
        let resolve = |value: Option<String>, label: &str| -> Result<PathBuf, String> {
            let value = value.ok_or_else(|| format!("production QKD profile requires {label}"))?;
            let path = Path::new(&value);
            if path.is_absolute()
                || path
                    .components()
                    .any(|component| matches!(component, std::path::Component::ParentDir))
            {
                return Err(format!(
                    "production QKD profile {label} must be a relative path inside the profile directory"
                ));
            }
            let joined = profile_dir.join(path);
            if !joined.is_file() {
                return Err(format!(
                    "production QKD profile {label} is missing: {}",
                    joined.display()
                ));
            }
            Ok(joined)
        };
        let ca_certificate = resolve(ca_rel, "ca_cert")?;
        let client_certificate = resolve(cert_rel, "client_cert")?;
        let client_private_key = resolve(key_rel, "client_key")?;
        validate_sae_credentials(
            Some(&ca_certificate),
            &client_certificate,
            &client_private_key,
            &local_sae_id,
            true,
        )?;
        set_qkd_production_controls_required(true);
        Ok(Self {
            kme_base_url,
            local_sae_id,
            ca_certificate: Some(ca_certificate),
            client_certificate: Some(client_certificate),
            client_private_key: Some(client_private_key),
            request_timeout: qkd_request_timeout(),
            allow_insecure_http: false,
            simulator_only: false,
        })
    }
}

fn looks_like_production_profile(text: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim();
        line.starts_with("production=")
            || line.starts_with("kme_base_url=")
            || line.starts_with("local_sae_id=")
            || line.starts_with("ca_cert=")
            || line.starts_with("client_cert=")
            || line.starts_with("client_key=")
    })
}

/// Validate a production SAE certificate/key pair and optional CA bundle.
/// Checks owner/mode/symlink safety (unless `allow_loose_beta_perms` for a
/// legacy simulator profile), certificate validity, CN match, key match, and
/// basic PEM structure.
pub fn validate_sae_credentials(
    ca_cert: Option<&Path>,
    cert_path: &Path,
    key_path: &Path,
    expected_sae_id: &str,
    strict_key_permissions: bool,
) -> Result<(), String> {
    use openssl::pkey::PKey;
    use openssl::x509::X509;
    let cert_pem = read_secret_file(cert_path, "QKD SAE certificate")?;
    let cert_chain = X509::stack_from_pem(&cert_pem)
        .map_err(|error| format!("parse QKD SAE certificate {}: {error}", cert_path.display()))?;
    let cert = cert_chain.first().ok_or_else(|| {
        format!(
            "QKD SAE certificate {} contains no certificates",
            cert_path.display()
        )
    })?;
    let now = openssl::asn1::Asn1Time::days_from_now(0)
        .map_err(|error| format!("read current time: {error}"))?;
    if cert
        .not_before()
        .compare(&now)
        .map_err(|error| format!("compare SAE certificate notBefore: {error}"))?
        == std::cmp::Ordering::Greater
    {
        return Err("QKD SAE certificate is not yet valid".into());
    }
    if cert
        .not_after()
        .compare(&now)
        .map_err(|error| format!("compare SAE certificate notAfter: {error}"))?
        == std::cmp::Ordering::Less
    {
        return Err("QKD SAE certificate has expired".into());
    }
    let cn = cert
        .subject_name()
        .entries()
        .find_map(|entry| {
            if entry.object().nid() == openssl::nid::Nid::COMMONNAME {
                Some(String::from_utf8_lossy(entry.data().as_slice()).to_string())
            } else {
                None
            }
        })
        .ok_or_else(|| "QKD SAE certificate has no Common Name".to_string())?;
    if cn != expected_sae_id {
        return Err(format!(
            "QKD SAE certificate CN '{cn}' does not match local SAE id '{expected_sae_id}'"
        ));
    }
    let Some(usage) = cert.extended_key_usage() else {
        return Err(
            "QKD SAE certificate is missing an ExtendedKeyUsage extension with id-kp-clientAuth"
                .into(),
        );
    };
    if !usage.contains(openssl::x509::X509ExtendedKeyUsage::SSL_CLIENT) {
        return Err(
            "QKD SAE certificate ExtendedKeyUsage does not permit TLS client authentication".into(),
        );
    }
    let ca_path = ca_cert.ok_or_else(|| {
        "QKD SAE certificate chain validation requires a QKD CA bundle".to_string()
    })?;
    {
        let ca_pem = read_secret_file(ca_path, "QKD CA certificate")?;
        let ca_certs = X509::stack_from_pem(&ca_pem)
            .map_err(|error| format!("invalid QKD CA bundle {}: {error}", ca_path.display()))?;
        if ca_certs.is_empty() {
            return Err(format!(
                "QKD CA certificate {} contains no certificates",
                ca_path.display()
            ));
        }
        let mut store_builder = openssl::x509::store::X509StoreBuilder::new()
            .map_err(|error| format!("create QKD SAE verify store: {error}"))?;
        for ca in &ca_certs {
            store_builder
                .add_cert(ca.clone())
                .map_err(|error| format!("add QKD CA certificate: {error}"))?;
        }
        let store = store_builder.build();
        let mut chain =
            openssl::stack::Stack::new().map_err(|error| format!("create QKD chain: {error}"))?;
        for extra in cert_chain.iter().skip(1) {
            chain
                .push(extra.clone())
                .map_err(|error| format!("push QKD SAE chain certificate: {error}"))?;
        }
        let mut ctx = openssl::x509::X509StoreContext::new()
            .map_err(|error| format!("create QKD SAE verify context: {error}"))?;
        let verified = ctx
            .init(&store, cert, &chain, |ctx| ctx.verify_cert())
            .map_err(|error| format!("verify QKD SAE certificate chain: {error}"))?;
        if !verified {
            return Err(format!(
                "QKD SAE certificate {} does not verify against CA bundle {}",
                cert_path.display(),
                ca_path.display()
            ));
        }
    }
    // Read the private key with owner/symlink/mode checks.
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let mut key_file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(key_path)
        .map_err(|error| format!("open QKD SAE private key {}: {error}", key_path.display()))?;
    let metadata = key_file
        .metadata()
        .map_err(|error| format!("stat QKD SAE private key {}: {error}", key_path.display()))?;
    if !metadata.file_type().is_file() {
        return Err(format!(
            "QKD SAE private key {} is not a regular file",
            key_path.display()
        ));
    }
    let euid = unsafe { libc::geteuid() };
    if metadata.uid() != euid && euid != 0 {
        return Err(format!(
            "QKD SAE private key {} is not owned by the current user",
            key_path.display()
        ));
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        if strict_key_permissions {
            return Err(format!(
                "QKD SAE private key {} has permissions {mode:04o}; restrict it to 0600",
                key_path.display()
            ));
        }
        crate::security_config::audit_event(
            "insecure_key_permissions",
            &format!(
                "QKD SAE private key {} has permissions {mode:04o}",
                key_path.display()
            ),
        );
    }
    let mut key_pem = Vec::new();
    key_file
        .by_ref()
        .take((1024 * 1024 + 1) as u64)
        .read_to_end(&mut key_pem)
        .map_err(|error| format!("read QKD SAE private key {}: {error}", key_path.display()))?;
    if key_pem.len() > 1024 * 1024 {
        return Err("QKD SAE private key is too large".into());
    }
    let key = PKey::private_key_from_pem(&key_pem)
        .map_err(|error| format!("parse QKD SAE private key {}: {error}", key_path.display()))?;
    let cert_key = cert
        .public_key()
        .map_err(|error| format!("read QKD SAE certificate public key: {error}"))?;
    if !key.public_eq(&cert_key) {
        return Err(format!(
            "QKD SAE private key {} does not match certificate {}",
            key_path.display(),
            cert_path.display()
        ));
    }
    Ok(())
}

/// Install a validated production SAE profile directory for QAXON profile
/// discovery (point `QAXON_QKD_PROFILE_DIR` or `$HOME/.config/qaxon/qkd` at it).
pub fn provision_qkd_profile(
    output_dir: &Path,
    kme_url: &str,
    local_sae_id: &str,
    ca_cert: &Path,
    client_cert: &Path,
    client_key: &Path,
) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let parsed = Url::parse(kme_url).map_err(|error| format!("invalid KME URL: {error}"))?;
    if parsed.scheme() != "https" {
        return Err("production QKD KME URL must use https".into());
    }
    validate_identifier("QKD SAE ID", local_sae_id, MAX_SAE_ID_LEN)?;
    validate_sae_credentials(Some(ca_cert), client_cert, client_key, local_sae_id, true)?;
    if output_dir.exists() {
        return Err(format!(
            "QKD profile output directory {} already exists",
            output_dir.display()
        ));
    }
    std::fs::create_dir_all(output_dir)
        .map_err(|error| format!("create QKD profile dir {}: {error}", output_dir.display()))?;
    std::fs::set_permissions(output_dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|error| format!("chmod QKD profile dir: {error}"))?;
    crate::hardening::verify_private_path(output_dir)?;
    let ca_bytes = std::fs::read(ca_cert)
        .map_err(|error| format!("read CA certificate {}: {error}", ca_cert.display()))?;
    let cert_bytes = std::fs::read(client_cert)
        .map_err(|error| format!("read SAE certificate {}: {error}", client_cert.display()))?;
    let key_bytes = std::fs::read(client_key)
        .map_err(|error| format!("read SAE private key {}: {error}", client_key.display()))?;
    std::fs::write(output_dir.join("ca.crt"), ca_bytes)
        .map_err(|error| format!("write profile CA: {error}"))?;
    std::fs::write(output_dir.join("sae.crt"), cert_bytes)
        .map_err(|error| format!("write profile SAE cert: {error}"))?;
    std::fs::write(output_dir.join("sae.key"), key_bytes)
        .map_err(|error| format!("write profile SAE key: {error}"))?;
    std::fs::set_permissions(
        output_dir.join("sae.key"),
        std::fs::Permissions::from_mode(0o600),
    )
    .map_err(|error| format!("chmod profile SAE key: {error}"))?;
    let profile = format!(
        "production=true\nkme_base_url={kme_url}\nlocal_sae_id={local_sae_id}\nca_cert=ca.crt\nclient_cert=sae.crt\nclient_key=sae.key\n"
    );
    std::fs::write(output_dir.join("profile"), profile)
        .map_err(|error| format!("write profile metadata: {error}"))?;
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct BetaProfile {
    account_id: String,
    role: u8,
}

impl BetaProfile {
    fn parse(contents: &str) -> Result<Self, String> {
        let mut account_id = None;
        let mut role = None;
        for line in contents.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (name, value) = line
                .split_once('=')
                .ok_or_else(|| format!("invalid beta QKD profile line: {line}"))?;
            match name.trim() {
                "account_id" => {
                    account_id = Some(value.trim().to_string());
                }
                "role" => {
                    role = Some(
                        value
                            .trim()
                            .parse::<u8>()
                            .map_err(|_| "beta QKD profile role must be 1 or 2".to_string())?,
                    );
                }
                other => {
                    return Err(format!("unknown beta QKD profile field: {other}"));
                }
            }
        }
        let account_id =
            account_id.ok_or_else(|| "beta QKD profile requires account_id".to_string())?;
        if account_id.is_empty() || !account_id.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err("beta QKD profile account_id must contain only digits".into());
        }
        let role = role.ok_or_else(|| "beta QKD profile requires role".to_string())?;
        if !matches!(role, 1 | 2) {
            return Err("beta QKD profile role must be 1 or 2".into());
        }
        Ok(Self { account_id, role })
    }
}

fn required_env(name: &str) -> Result<String, String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("{name} is required in QKD mode"))
}

fn optional_path(name: &str) -> Option<PathBuf> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn beta_profile_dirs() -> Vec<PathBuf> {
    if let Some(profile_dir) = optional_path("QAXON_QKD_PROFILE_DIR") {
        return vec![profile_dir];
    }

    let mut profile_dirs = Vec::with_capacity(8);
    if let Some(home_dir) = std::env::var_os("HOME").map(PathBuf::from) {
        push_unique_profile_dir(&mut profile_dirs, home_dir.join(".config/qaxon/qkd"));
    }
    if let Some(daemon_path) = optional_path("QAXON_DAEMON_PATH") {
        if let Some(profile_dir) = installed_profile_dir(&daemon_path) {
            push_unique_profile_dir(&mut profile_dirs, profile_dir);
        }
    }
    for prefix_var in ["AMENT_PREFIX_PATH", "COLCON_PREFIX_PATH"] {
        if let Some(prefixes) = std::env::var_os(prefix_var) {
            for prefix in std::env::split_paths(&prefixes) {
                push_unique_profile_dir(&mut profile_dirs, prefix.join("share/rmw_qaxon/qkd"));
            }
        }
    }
    if let Ok(executable) = std::env::current_exe() {
        if let Some(profile_dir) = installed_profile_dir(&executable) {
            push_unique_profile_dir(&mut profile_dirs, profile_dir);
        }
    }
    profile_dirs
}

fn installed_profile_dir(executable: &Path) -> Option<PathBuf> {
    executable
        .parent()
        .and_then(Path::parent)
        .map(|prefix| prefix.join("share/rmw_qaxon/qkd"))
}

fn push_unique_profile_dir(profile_dirs: &mut Vec<PathBuf>, profile_dir: PathBuf) {
    if !profile_dirs.contains(&profile_dir) {
        profile_dirs.push(profile_dir);
    }
}

fn env_bool(name: &str, default: bool) -> bool {
    std::env::var(name)
        .ok()
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(default)
}

fn qkd_request_timeout() -> Duration {
    let timeout_ms = std::env::var("QAXON_QKD_REQUEST_TIMEOUT_MS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(3000)
        .clamp(100, 60_000);
    Duration::from_millis(timeout_ms)
}

fn qkd_max_in_flight() -> usize {
    std::env::var("QAXON_QKD_MAX_IN_FLIGHT")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(4)
        .clamp(1, 32)
}

fn validate_identifier(name: &str, value: &str, max_len: usize) -> Result<(), String> {
    if value.is_empty() || value.len() >= max_len {
        return Err(format!("{name} must contain 1..{} bytes", max_len - 1));
    }
    if value
        .bytes()
        .any(|byte| byte == 0 || byte.is_ascii_control())
    {
        return Err(format!("{name} contains an invalid character"));
    }
    Ok(())
}

#[derive(Debug)]
pub struct QkdKeyMaterial {
    pub key_id: String,
    pub key: [u8; QKD_KEY_BYTES],
}

impl Clone for QkdKeyMaterial {
    fn clone(&self) -> Self {
        Self {
            key_id: self.key_id.clone(),
            key: self.key,
        }
    }
}

impl Drop for QkdKeyMaterial {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

#[derive(Debug, Deserialize)]
struct KeyResponse {
    keys: Vec<KeyRecord>,
}

#[derive(Debug, Deserialize)]
struct KeyRecord {
    #[serde(rename = "key_ID")]
    key_id: String,
    key: String,
}

static QKD_CREDENTIAL_GENERATION: AtomicU64 = AtomicU64::new(0);
static QKD_CREDENTIAL_WATCH_STARTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn qkd_credential_watch_paths() -> &'static Mutex<std::collections::HashSet<PathBuf>> {
    static PATHS: std::sync::OnceLock<Mutex<std::collections::HashSet<PathBuf>>> =
        std::sync::OnceLock::new();
    PATHS.get_or_init(|| Mutex::new(std::collections::HashSet::new()))
}

fn register_qkd_credential_paths(paths: &[Option<PathBuf>]) {
    {
        let mut watched = qkd_credential_watch_paths().lock().unwrap();
        for path in paths.iter().flatten() {
            watched.insert(path.clone());
        }
    }
    ensure_qkd_credential_watcher();
}

fn add_qkd_watch_dir(
    inotify: &nix::sys::inotify::Inotify,
    dir: &Path,
    watches: &mut HashMap<nix::sys::inotify::WatchDescriptor, PathBuf>,
) {
    use nix::sys::inotify::AddWatchFlags;
    if !dir.is_dir() {
        return;
    }
    let flags = AddWatchFlags::IN_CREATE
        | AddWatchFlags::IN_DELETE
        | AddWatchFlags::IN_MODIFY
        | AddWatchFlags::IN_ATTRIB
        | AddWatchFlags::IN_CLOSE_WRITE
        | AddWatchFlags::IN_MOVED_FROM
        | AddWatchFlags::IN_MOVED_TO;
    if let Ok(descriptor) = inotify.add_watch(dir, flags) {
        watches.insert(descriptor, dir.to_path_buf());
    }
}

fn ensure_qkd_credential_watcher() {
    if QKD_CREDENTIAL_WATCH_STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("qaxon-qkd-credential-watch".into())
        .spawn(move || {
            use nix::errno::Errno;
            use nix::sys::inotify::{InitFlags, Inotify};
            let Ok(inotify) = Inotify::init(InitFlags::IN_NONBLOCK | InitFlags::IN_CLOEXEC) else {
                return;
            };
            let mut watches: HashMap<nix::sys::inotify::WatchDescriptor, PathBuf> = HashMap::new();
            let mut watched_dirs: std::collections::HashSet<PathBuf> =
                std::collections::HashSet::new();
            let mut last_scan = std::time::Instant::now()
                .checked_sub(Duration::from_secs(60))
                .unwrap_or_else(std::time::Instant::now);
            loop {
                if last_scan.elapsed() >= Duration::from_millis(50) {
                    last_scan = std::time::Instant::now();
                    let paths: Vec<PathBuf> = qkd_credential_watch_paths()
                        .lock()
                        .unwrap()
                        .iter()
                        .cloned()
                        .collect();
                    for path in paths {
                        let Some(parent) = path.parent() else {
                            continue;
                        };
                        let parent = if parent.as_os_str().is_empty() {
                            Path::new(".")
                        } else {
                            parent
                        };
                        if parent.is_dir() && watched_dirs.insert(parent.to_path_buf()) {
                            add_qkd_watch_dir(&inotify, parent, &mut watches);
                        }
                    }
                }
                match inotify.read_events() {
                    Ok(events) => {
                        if !events.is_empty() {
                            QKD_CREDENTIAL_GENERATION.fetch_add(1, Ordering::Release);
                            // Consume trailing events so a batch triggers once.
                            while let Ok(more) = inotify.read_events() {
                                if more.is_empty() {
                                    break;
                                }
                            }
                        }
                    }
                    Err(Errno::EAGAIN) => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
}

/// Monotonic generation counter bumped by the QKD credential inotify watcher
/// when a registered CA/SAE certificate or key file changes.
pub fn qkd_credential_change_generation() -> u64 {
    ensure_qkd_credential_watcher();
    QKD_CREDENTIAL_GENERATION.load(Ordering::Acquire)
}

#[derive(Clone)]
struct QkdClientSource {
    base_url: Url,
    local_sae_id: String,
    ca_certificate: Option<PathBuf>,
    client_certificate: Option<PathBuf>,
    client_private_key: Option<PathBuf>,
    request_timeout: Duration,
    allow_insecure_http: bool,
}

impl QkdClientSource {
    fn fingerprint(&self) -> Result<[u8; 32], String> {
        let mut context = ring::digest::Context::new(&ring::digest::SHA256);
        context.update(self.base_url.as_str().as_bytes());
        context.update(&[0]);
        context.update(self.local_sae_id.as_bytes());
        context.update(&[0]);
        context.update(&[u8::from(self.allow_insecure_http)]);
        context.update(&self.request_timeout.as_millis().to_le_bytes());
        for path in [
            self.ca_certificate.as_deref(),
            self.client_certificate.as_deref(),
            self.client_private_key.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            context.update(path.to_string_lossy().as_bytes());
            context.update(&[0]);
            match std::fs::read(path) {
                Ok(bytes) => {
                    context.update(b"present:");
                    context.update(&(bytes.len() as u64).to_le_bytes());
                    context.update(&crate::security_config::sha256_fingerprint(&bytes));
                }
                Err(_) => context.update(b"missing:"),
            }
        }
        let digest = context.finish();
        let mut out = [0u8; 32];
        out.copy_from_slice(digest.as_ref());
        Ok(out)
    }

    fn build_client(&self) -> Result<Client, String> {
        match self.base_url.scheme() {
            "https" => {
                if self.ca_certificate.is_none()
                    || self.client_certificate.is_none()
                    || self.client_private_key.is_none()
                {
                    return Err(
                        "QKD HTTPS requires a CA certificate and a client certificate/private key"
                            .into(),
                    );
                }
                validate_sae_credentials(
                    self.ca_certificate.as_deref(),
                    self.client_certificate
                        .as_deref()
                        .ok_or_else(|| "QKD client certificate is missing".to_string())?,
                    self.client_private_key
                        .as_deref()
                        .ok_or_else(|| "QKD client private key is missing".to_string())?,
                    &self.local_sae_id,
                    true,
                )?;
            }
            "http" if self.allow_insecure_http => {}
            "http" => {
                return Err(
                    "unencrypted QKD KME access is disabled; HTTP is only allowed for local tests"
                        .into(),
                );
            }
            scheme => {
                return Err(format!("unsupported QKD KME URL scheme: {scheme}"));
            }
        }
        let mut builder = Client::builder().timeout(self.request_timeout);
        if let Some(path) = &self.ca_certificate {
            let pem = read_secret_file(path, "QKD CA certificate")?;
            let certificate = Certificate::from_pem(&pem)
                .map_err(|e| format!("invalid QKD CA certificate: {e}"))?;
            builder = builder.add_root_certificate(certificate);
        }
        match (&self.client_certificate, &self.client_private_key) {
            (Some(cert_path), Some(key_path)) => {
                let mut identity_pem = read_secret_file(cert_path, "QKD client certificate")?;
                if !identity_pem.ends_with(b"\n") {
                    identity_pem.push(b'\n');
                }
                let mut private_key = read_secret_file(key_path, "QKD client private key")?;
                identity_pem.extend_from_slice(&private_key);
                private_key.zeroize();
                let identity = Identity::from_pem(&identity_pem)
                    .map_err(|e| format!("invalid QKD client identity: {e}"));
                identity_pem.zeroize();
                let identity = identity?;
                builder = builder.identity(identity);
            }
            (None, None) => {}
            _ => {
                return Err("both QKD client certificate and private key are required".into());
            }
        }
        builder
            .build()
            .map_err(|e| format!("create QKD HTTPS client: {e}"))
    }
}

#[derive(Clone)]
pub struct EtsiQkdClient {
    client: Arc<std::sync::RwLock<Client>>,
    source: Arc<QkdClientSource>,
    fingerprint: Arc<Mutex<[u8; 32]>>,
    credential_generation: Arc<AtomicU64>,
    base_url: Url,
    request_gate: Arc<tokio::sync::Semaphore>,
}

impl EtsiQkdClient {
    pub fn new(config: &QkdConfig) -> Result<Self, String> {
        let source = Arc::new(QkdClientSource {
            base_url: config.kme_base_url.clone(),
            local_sae_id: config.local_sae_id.clone(),
            ca_certificate: config.ca_certificate.clone(),
            client_certificate: config.client_certificate.clone(),
            client_private_key: config.client_private_key.clone(),
            request_timeout: config.request_timeout,
            allow_insecure_http: config.allow_insecure_http,
        });
        register_qkd_credential_paths(&[
            config.ca_certificate.clone(),
            config.client_certificate.clone(),
            config.client_private_key.clone(),
        ]);
        let fingerprint = source.fingerprint()?;
        let client = source.build_client()?;
        Ok(Self {
            client: Arc::new(std::sync::RwLock::new(client)),
            source,
            fingerprint: Arc::new(Mutex::new(fingerprint)),
            credential_generation: Arc::new(AtomicU64::new(qkd_credential_change_generation())),
            base_url: config.kme_base_url.clone(),
            request_gate: Arc::new(tokio::sync::Semaphore::new(qkd_max_in_flight())),
        })
    }

    /// Reload CA/SAE certificate/key material when the inotify watcher reports
    /// a file change. Invalid replacements fail closed for KME operations until
    /// fixed.
    fn current_client(&self) -> Result<Client, String> {
        let generation = qkd_credential_change_generation();
        if generation != self.credential_generation.load(Ordering::Acquire) {
            let fingerprint = self.source.fingerprint()?;
            let mut stored = self.fingerprint.lock().unwrap();
            if fingerprint != *stored {
                let client = self.source.build_client()?;
                *self.client.write().unwrap() = client;
                *stored = fingerprint;
            }
            self.credential_generation
                .store(generation, Ordering::Release);
        }
        Ok(self.client.read().unwrap().clone())
    }

    pub async fn get_encryption_key(&self, peer_sae_id: &str) -> Result<QkdKeyMaterial, String> {
        let _request_permit = self
            .request_gate
            .acquire()
            .await
            .map_err(|_| "QKD request limiter closed".to_string())?;
        let mut url = self.operation_url(peer_sae_id, "enc_keys")?;
        url.query_pairs_mut()
            .append_pair("number", "1")
            .append_pair("size", "256");
        let client = self.current_client()?;
        let response = client
            .get(url)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|error| {
                crate::qaxon_trace!(
                    "event=qkd_kme_request_failed operation=enc_keys peer_sae={} error={}",
                    peer_sae_id,
                    error
                );
                format!("QKD enc_keys request failed: {error}")
            })?
            .error_for_status()
            .map_err(|error| {
                crate::qaxon_trace!(
                    "event=qkd_kme_request_failed operation=enc_keys peer_sae={} error={}",
                    peer_sae_id,
                    error
                );
                format!("QKD enc_keys rejected: {error}")
            })?;
        decode_single_key(
            response
                .json::<KeyResponse>()
                .await
                .map_err(|e| format!("invalid QKD enc_keys JSON: {e}"))?,
            None,
        )
    }

    pub async fn get_decryption_key(
        &self,
        peer_sae_id: &str,
        key_id: &str,
    ) -> Result<QkdKeyMaterial, String> {
        let _request_permit = self
            .request_gate
            .acquire()
            .await
            .map_err(|_| "QKD request limiter closed".to_string())?;
        validate_identifier("QKD key_ID", key_id, MAX_KEY_ID_LEN)?;
        let mut url = self.operation_url(peer_sae_id, "dec_keys")?;
        url.query_pairs_mut().append_pair("key_ID", key_id);
        let client = self.current_client()?;
        let response = client
            .get(url)
            .header(reqwest::header::ACCEPT, "application/json")
            .send().await
            .map_err(|error| {
                crate::qaxon_trace!(
                    "event=qkd_kme_request_failed operation=dec_keys peer_sae={} key_id={} error={}",
                    peer_sae_id,
                    key_id,
                    error
                );
                format!("QKD dec_keys request failed: {error}")
            })?
            .error_for_status()
            .map_err(|error| {
                crate::qaxon_trace!(
                    "event=qkd_kme_request_failed operation=dec_keys peer_sae={} key_id={} error={}",
                    peer_sae_id,
                    key_id,
                    error
                );
                format!("QKD dec_keys rejected: {error}")
            })?;
        decode_single_key(
            response
                .json::<KeyResponse>()
                .await
                .map_err(|e| format!("invalid QKD dec_keys JSON: {e}"))?,
            Some(key_id),
        )
    }

    fn operation_url(&self, peer_sae_id: &str, operation: &str) -> Result<Url, String> {
        validate_identifier("peer SAE ID", peer_sae_id, MAX_SAE_ID_LEN)?;
        let mut url = self.base_url.clone();
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|_| "QAXON_QKD_KME_BASE_URL cannot be used as a path base".to_string())?;
            segments.pop_if_empty();
            segments.push(peer_sae_id);
            segments.push(operation);
        }
        Ok(url)
    }
}

fn read_secret_file(path: &Path, label: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("read {label} {}: {e}", path.display()))
}

fn decode_single_key(
    response: KeyResponse,
    expected_key_id: Option<&str>,
) -> Result<QkdKeyMaterial, String> {
    let record = response
        .keys
        .into_iter()
        .next()
        .ok_or_else(|| "QKD response contained no keys".to_string())?;
    validate_identifier("QKD key_ID", &record.key_id, MAX_KEY_ID_LEN)?;
    if expected_key_id.is_some_and(|expected| expected != record.key_id) {
        return Err("QKD response key_ID does not match the requested key".into());
    }
    let mut decoded = BASE64
        .decode(record.key)
        .map_err(|e| format!("invalid base64 QKD key: {e}"))?;
    if decoded.len() != QKD_KEY_BYTES {
        decoded.zeroize();
        return Err(format!(
            "QKD key must be 256 bits, received {} bits",
            decoded.len() * 8
        ));
    }
    let mut key = [0u8; QKD_KEY_BYTES];
    key.copy_from_slice(&decoded);
    decoded.zeroize();
    Ok(QkdKeyMaterial {
        key_id: record.key_id,
        key,
    })
}

#[repr(C)]
struct QkdShmHeader {
    magic: AtomicU32,
    daemon_pid: AtomicU32,
    generation: AtomicU64,
    local_sae_len: AtomicU16,
    local_sae_id: [AtomicU8; MAX_SAE_ID_LEN],
}

#[repr(C)]
struct QkdShmEntry {
    state: AtomicU8,
    remote_daemon_id: AtomicU64,
    key_id_len: AtomicU16,
    remote_sae_len: AtomicU16,
    key: [AtomicU8; QKD_KEY_BYTES],
    key_id: [AtomicU8; MAX_KEY_ID_LEN],
    remote_sae_id: [AtomicU8; MAX_SAE_ID_LEN],
}

#[repr(C)]
struct QkdMessageShmEntry {
    state: AtomicU8,
    writer_pid: AtomicU32,
    generation: AtomicU64,
    key_id_len: AtomicU16,
    sender_sae_len: AtomicU16,
    key: [AtomicU8; QKD_KEY_BYTES],
    key_id: [AtomicU8; MAX_KEY_ID_LEN],
    sender_sae_id: [AtomicU8; MAX_SAE_ID_LEN],
}

pub(crate) enum QkdMessageKeyLookup {
    Ready(QkdKeyMaterial),
    Claimed,
    Pending,
}

pub struct QkdSessionKey {
    pub remote_daemon_id: u64,
    pub local_sae_id: String,
    pub remote_sae_id: String,
    pub key_id: String,
    pub key: [u8; QKD_KEY_BYTES],
    pub active: bool,
}

impl Clone for QkdSessionKey {
    fn clone(&self) -> Self {
        Self {
            remote_daemon_id: self.remote_daemon_id,
            local_sae_id: self.local_sae_id.clone(),
            remote_sae_id: self.remote_sae_id.clone(),
            key_id: self.key_id.clone(),
            key: self.key,
            active: self.active,
        }
    }
}

impl Drop for QkdSessionKey {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

pub struct QkdKeyStore {
    fd: ManuallyDrop<OwnedFd>,
    header: NonNull<QkdShmHeader>,
    entries: NonNull<QkdShmEntry>,
    message_entries: NonNull<QkdMessageShmEntry>,
    size: usize,
}

fn qkd_shm_size() -> usize {
    let raw = std::mem::size_of::<QkdShmHeader>()
        + std::mem::size_of::<QkdShmEntry>() * MAX_QKD_SESSIONS
        + std::mem::size_of::<QkdMessageShmEntry>() * MAX_QKD_MESSAGE_KEYS;
    (raw + 4095) & !4095
}

fn nix_to_io(error: nix::Error) -> std::io::Error {
    let kind = match error {
        nix::Error::ENOENT => std::io::ErrorKind::NotFound,
        nix::Error::EEXIST => std::io::ErrorKind::AlreadyExists,
        nix::Error::EACCES | nix::Error::EPERM => std::io::ErrorKind::PermissionDenied,
        _ => std::io::ErrorKind::Other,
    };
    std::io::Error::new(kind, error.to_string())
}

impl QkdKeyStore {
    pub fn create(local_sae_id: &str) -> std::io::Result<Self> {
        Self::create_named(QKD_SHM_NAME, local_sae_id)
    }

    pub(crate) fn create_named(name: &str, local_sae_id: &str) -> std::io::Result<Self> {
        validate_identifier("local SAE ID", local_sae_id, MAX_SAE_ID_LEN)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let name = CString::new(name).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "QKD SHM name contains a null byte",
            )
        })?;
        let fd = shm_open(
            name.as_c_str(),
            OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_RDWR,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .map_err(nix_to_io)?;
        let size = qkd_shm_size();
        if let Err(e) = ftruncate(&fd, size as i64).map_err(nix_to_io) {
            // Do not leave a partially-created (possibly zero-length) segment
            // behind for the next start to trip over.
            let _ = shm_unlink(name.as_c_str());
            return Err(e);
        }
        let ptr = (unsafe {
            mmap(
                None,
                NonZeroUsize::new(size).unwrap(),
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_SHARED,
                &fd,
                0,
            )
        })
        .map_err(|e| {
            let _ = shm_unlink(name.as_c_str());
            nix_to_io(e)
        })?;
        unsafe {
            std::ptr::write_bytes(ptr.as_ptr() as *mut u8, 0, size);
        }
        let header = NonNull::new(ptr.as_ptr() as *mut QkdShmHeader).unwrap();
        let entries = NonNull::new(unsafe { header.as_ptr().add(1) as *mut QkdShmEntry }).unwrap();
        let message_entries = NonNull::new(unsafe {
            entries.as_ptr().add(MAX_QKD_SESSIONS) as *mut QkdMessageShmEntry
        })
        .unwrap();
        unsafe {
            (*header.as_ptr())
                .daemon_pid
                .store(std::process::id(), Ordering::Relaxed);
            (*header.as_ptr()).generation.store(0, Ordering::Relaxed);
            store_atomic_bytes(&(*header.as_ptr()).local_sae_id, local_sae_id.as_bytes());
            (*header.as_ptr())
                .local_sae_len
                .store(local_sae_id.len() as u16, Ordering::Relaxed);
            std::sync::atomic::fence(Ordering::Release);
            (*header.as_ptr())
                .magic
                .store(QKD_SHM_MAGIC, Ordering::Release);
        }
        Ok(Self {
            fd: ManuallyDrop::new(fd),
            header,
            entries,
            message_entries,
            size,
        })
    }

    pub fn open() -> std::io::Result<Self> {
        Self::open_named(QKD_SHM_NAME)
    }

    fn open_named(name: &str) -> std::io::Result<Self> {
        let name = CString::new(name).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "QKD SHM name contains a null byte",
            )
        })?;
        let fd = shm_open(
            name.as_c_str(),
            OFlag::O_RDWR,
            nix::sys::stat::Mode::empty(),
        )
        .map_err(nix_to_io)?;
        let size = qkd_shm_size();
        let stat = nix::sys::stat::fstat(fd.as_raw_fd()).map_err(nix_to_io)?;
        let current_uid = unsafe { libc::geteuid() };
        if stat.st_uid != current_uid || (stat.st_mode & 0o077) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "QKD SHM must be owned by the current user and inaccessible to group/other",
            ));
        }
        if stat.st_size < (size as i64) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "QKD SHM is smaller than expected",
            ));
        }
        let ptr = (unsafe {
            mmap(
                None,
                NonZeroUsize::new(size).unwrap(),
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_SHARED,
                &fd,
                0,
            )
        })
        .map_err(nix_to_io)?;
        let header = NonNull::new(ptr.as_ptr() as *mut QkdShmHeader).unwrap();
        if (unsafe { header.as_ref() }).magic.load(Ordering::Acquire) != QKD_SHM_MAGIC {
            unsafe {
                let _ = munmap(ptr, size);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid QKD SHM magic",
            ));
        }
        let entries = NonNull::new(unsafe { header.as_ptr().add(1) as *mut QkdShmEntry }).unwrap();
        let message_entries = NonNull::new(unsafe {
            entries.as_ptr().add(MAX_QKD_SESSIONS) as *mut QkdMessageShmEntry
        })
        .unwrap();
        Ok(Self {
            fd: ManuallyDrop::new(fd),
            header,
            entries,
            message_entries,
            size,
        })
    }

    pub fn destroy() -> std::io::Result<()> {
        Self::destroy_named(QKD_SHM_NAME)
    }

    pub fn purge() -> std::io::Result<()> {
        if let Ok(store) = Self::open() {
            store.clear();
        }
        Self::destroy()
    }

    pub(crate) fn destroy_named(name: &str) -> std::io::Result<()> {
        let name = CString::new(name).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "QKD SHM name contains a null byte",
            )
        })?;
        shm_unlink(name.as_c_str()).map_err(nix_to_io)
    }

    pub fn reset(&self, local_sae_id: &str) -> Result<(), String> {
        validate_identifier("local SAE ID", local_sae_id, MAX_SAE_ID_LEN)?;
        self.clear_entries();
        self.clear_message_entries();
        let header = unsafe { &mut *self.header.as_ptr() };
        header.magic.store(0, Ordering::Release);
        header
            .daemon_pid
            .store(std::process::id(), Ordering::Relaxed);
        store_atomic_bytes(&header.local_sae_id, local_sae_id.as_bytes());
        header
            .local_sae_len
            .store(local_sae_id.len() as u16, Ordering::Release);
        header.generation.fetch_add(1, Ordering::Release);
        header.magic.store(QKD_SHM_MAGIC, Ordering::Release);
        Ok(())
    }

    pub fn clear(&self) {
        self.clear_entries();
        self.clear_message_entries();
        let header = unsafe { &mut *self.header.as_ptr() };
        header.daemon_pid.store(0, Ordering::Release);
        header.generation.fetch_add(1, Ordering::Release);
    }

    pub fn local_sae_id(&self) -> Result<String, String> {
        let header = unsafe { self.header.as_ref() };
        let len = header.local_sae_len.load(Ordering::Acquire) as usize;
        if len == 0 || len >= MAX_SAE_ID_LEN {
            return Err("invalid local SAE ID in QKD SHM".into());
        }
        atomic_string(&header.local_sae_id, len)
            .ok_or_else(|| "QKD SHM local SAE ID is not UTF-8".into())
    }

    pub fn put(
        &self,
        remote_daemon_id: u64,
        remote_sae_id: &str,
        material: &QkdKeyMaterial,
        active: bool,
    ) -> Result<(), String> {
        validate_identifier("remote SAE ID", remote_sae_id, MAX_SAE_ID_LEN)?;
        validate_identifier("QKD key_ID", &material.key_id, MAX_KEY_ID_LEN)?;
        let entries = self.entries_mut();
        let index = entries
            .iter()
            .position(|entry| {
                entry.state.load(Ordering::Acquire) != ENTRY_EMPTY &&
                    entry.remote_daemon_id.load(Ordering::Relaxed) == remote_daemon_id
            })
            .or_else(|| {
                entries.iter().position(|entry| entry.state.load(Ordering::Acquire) == ENTRY_EMPTY)
            })
            .ok_or_else(|| {
                format!("QKD key store session table is full ({} sessions); refusing to overwrite a live session's key", MAX_QKD_SESSIONS)
            })?;
        let entry = &mut entries[index];
        entry.state.store(ENTRY_EMPTY, Ordering::Release);
        clear_atomic_bytes(&entry.key);
        clear_atomic_bytes(&entry.key_id);
        clear_atomic_bytes(&entry.remote_sae_id);
        entry
            .remote_daemon_id
            .store(remote_daemon_id, Ordering::Relaxed);
        store_atomic_bytes(&entry.key, &material.key);
        store_atomic_bytes(&entry.key_id, material.key_id.as_bytes());
        store_atomic_bytes(&entry.remote_sae_id, remote_sae_id.as_bytes());
        entry
            .key_id_len
            .store(material.key_id.len() as u16, Ordering::Relaxed);
        entry
            .remote_sae_len
            .store(remote_sae_id.len() as u16, Ordering::Relaxed);
        entry.state.store(
            if active { ENTRY_ACTIVE } else { ENTRY_PENDING },
            Ordering::Release,
        );
        unsafe {
            self.header
                .as_ref()
                .generation
                .fetch_add(1, Ordering::Release);
        }
        Ok(())
    }

    pub fn activate(&self, remote_daemon_id: u64, key_id: &str) -> bool {
        for entry in self.entries_mut() {
            let state = entry.state.load(Ordering::Acquire);
            if (state == ENTRY_PENDING || state == ENTRY_ACTIVE)
                && entry.remote_daemon_id.load(Ordering::Relaxed) == remote_daemon_id
                && atomic_string(
                    &entry.key_id,
                    entry.key_id_len.load(Ordering::Relaxed) as usize,
                )
                .as_deref()
                    == Some(key_id)
            {
                if state == ENTRY_ACTIVE {
                    return true;
                }
                entry.state.store(ENTRY_ACTIVE, Ordering::Release);
                unsafe {
                    self.header
                        .as_ref()
                        .generation
                        .fetch_add(1, Ordering::Release);
                }
                return true;
            }
        }
        false
    }

    pub fn remove(&self, remote_daemon_id: u64) {
        for entry in self.entries_mut() {
            if entry.state.load(Ordering::Acquire) != ENTRY_EMPTY
                && entry.remote_daemon_id.load(Ordering::Relaxed) == remote_daemon_id
            {
                entry.state.store(ENTRY_EMPTY, Ordering::Release);
                clear_atomic_bytes(&entry.key);
                clear_atomic_bytes(&entry.key_id);
                clear_atomic_bytes(&entry.remote_sae_id);
                entry.remote_daemon_id.store(0, Ordering::Relaxed);
                entry.key_id_len.store(0, Ordering::Relaxed);
                entry.remote_sae_len.store(0, Ordering::Relaxed);
                unsafe {
                    self.header
                        .as_ref()
                        .generation
                        .fetch_add(1, Ordering::Release);
                }
            }
        }
    }

    fn clear_entries(&self) {
        for entry in self.entries_mut() {
            entry.state.store(ENTRY_EMPTY, Ordering::Release);
            clear_atomic_bytes(&entry.key);
            clear_atomic_bytes(&entry.key_id);
            clear_atomic_bytes(&entry.remote_sae_id);
            entry.remote_daemon_id.store(0, Ordering::Relaxed);
            entry.key_id_len.store(0, Ordering::Relaxed);
            entry.remote_sae_len.store(0, Ordering::Relaxed);
        }
    }

    /// Return a cached application-message key or atomically claim the KME
    /// retrieval for this process. Other local ROS processes wait for the
    /// claimant and then reuse the key only for their copy of the same logical
    /// message; different messages still have different QKD key IDs.
    ///
    /// A slot claim is the atomic `writer_pid: 0 -> <pid>` transition, so a
    /// live claimant can never be confused with a free slot. While any claim
    /// is still initializing (state EMPTY with a live owner), new claims are
    /// deferred: the initializing entry may belong to the very key being
    /// requested, and claiming a second slot for it would strand one of the
    /// two entries in PENDING forever. Deferring costs at most one 5 ms retry
    /// because initialization is synchronous and completes in microseconds.
    pub(crate) fn claim_message_key(
        &self,
        sender_sae_id: &str,
        key_id: &str,
    ) -> Result<QkdMessageKeyLookup, String> {
        validate_identifier("QKD sender SAE ID", sender_sae_id, MAX_SAE_ID_LEN)?;
        validate_identifier("QKD message key_ID", key_id, MAX_KEY_ID_LEN)?;

        let entries = self.message_entries();
        let start = (message_key_hash(sender_sae_id, key_id) as usize) % entries.len();
        let owner_pid = std::process::id();
        'scan: loop {
            let mut oldest_ready: Option<(usize, u64)> = None;
            let mut free_slot: Option<usize> = None;
            let mut initializing = false;

            for offset in 0..entries.len() {
                let index = (start + offset) % entries.len();
                let entry = &entries[index];
                let state = entry.state.load(Ordering::Acquire);
                if state == MESSAGE_ENTRY_EMPTY {
                    let owner = entry.writer_pid.load(Ordering::Acquire);
                    if owner == 0 {
                        if free_slot.is_none() {
                            free_slot = Some(index);
                        }
                    } else if process_is_alive(owner) {
                        // The unknown key may be ours. Never claim a second
                        // entry while an initialization is in flight.
                        initializing = true;
                    } else if entry
                        .writer_pid
                        .compare_exchange(owner, 0, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        // The claimant died mid-initialization; reclaim the
                        // slot now that its owner is definitively gone.
                        if free_slot.is_none() {
                            free_slot = Some(index);
                        }
                    } else {
                        initializing = true;
                    }
                    continue;
                }

                if state == MESSAGE_ENTRY_PENDING || state == MESSAGE_ENTRY_READY {
                    if message_entry_matches(entry, sender_sae_id, key_id) {
                        if state == MESSAGE_ENTRY_READY {
                            return self
                                .copy_message_key(entry)
                                .map(QkdMessageKeyLookup::Ready)
                                .ok_or_else(|| {
                                    "QKD message key cache changed while reading".into()
                                });
                        }
                        let writer_pid = entry.writer_pid.load(Ordering::Acquire);
                        if (writer_pid == 0 || !process_is_alive(writer_pid))
                            && entry
                                .state
                                .compare_exchange(
                                    MESSAGE_ENTRY_PENDING,
                                    MESSAGE_ENTRY_EMPTY,
                                    Ordering::AcqRel,
                                    Ordering::Acquire,
                                )
                                .is_ok()
                        {
                            // The claimant is gone without publishing the key
                            // or abandoning its claim; clear it and re-scan so
                            // this process can retrieve the key itself.
                            let _ = entry.writer_pid.compare_exchange(
                                writer_pid,
                                0,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            );
                            continue 'scan;
                        }
                        return Ok(QkdMessageKeyLookup::Pending);
                    }
                    if state == MESSAGE_ENTRY_READY {
                        let generation = entry.generation.load(Ordering::Relaxed);
                        if match oldest_ready {
                            Some((_, oldest)) => generation < oldest,
                            None => true,
                        } {
                            oldest_ready = Some((index, generation));
                        }
                    }
                    continue;
                }

                // Legacy WRITING state from an older shared-memory layout (or
                // any unknown state): treat it like an initialization and let
                // liveness decide whether it can be recovered.
                let owner = entry.writer_pid.load(Ordering::Acquire);
                if (owner == 0 || !process_is_alive(owner))
                    && entry
                        .state
                        .compare_exchange(
                            state,
                            MESSAGE_ENTRY_EMPTY,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                {
                    continue 'scan;
                }
                initializing = true;
            }

            if initializing {
                return Ok(QkdMessageKeyLookup::Pending);
            }

            if let Some(index) = free_slot {
                let entry = &entries[index];
                if entry
                    .writer_pid
                    .compare_exchange(0, owner_pid, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    self.initialize_message_entry(entry, sender_sae_id, key_id);
                    return Ok(QkdMessageKeyLookup::Claimed);
                }
                continue 'scan;
            }

            if let Some((index, _)) = oldest_ready {
                let entry = &entries[index];
                let previous_owner = entry.writer_pid.load(Ordering::Acquire);
                if entry
                    .state
                    .compare_exchange(
                        MESSAGE_ENTRY_READY,
                        MESSAGE_ENTRY_EMPTY,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    // Invalidate the cached metadata before taking ownership;
                    // a scanner that wins the owner CAS first keeps the slot.
                    if entry
                        .writer_pid
                        .compare_exchange(
                            previous_owner,
                            owner_pid,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                    {
                        self.initialize_message_entry(entry, sender_sae_id, key_id);
                        return Ok(QkdMessageKeyLookup::Claimed);
                    }
                }
                continue 'scan;
            }

            return Err("QKD message key cache has no available entries".into());
        }
    }

    pub(crate) fn publish_message_key(
        &self,
        sender_sae_id: &str,
        material: &QkdKeyMaterial,
    ) -> Result<(), String> {
        let entry = self
            .find_message_entry(sender_sae_id, &material.key_id, MESSAGE_ENTRY_PENDING)
            .ok_or_else(|| "QKD message key cache claim was lost".to_string())?;
        store_atomic_bytes(&entry.key, &material.key);
        entry.state.store(MESSAGE_ENTRY_READY, Ordering::Release);
        Ok(())
    }

    /// Release a PENDING claim owned by this process. The entry is
    /// invalidated first so no reader can observe stale metadata under a free
    /// owner token. Claims owned by another process (for example after a
    /// daemon reset and a fresh claim for the same key) are left untouched.
    pub(crate) fn abandon_message_key(&self, sender_sae_id: &str, key_id: &str) {
        let owner_pid = std::process::id();
        if let Some(entry) = self.find_message_entry(sender_sae_id, key_id, MESSAGE_ENTRY_PENDING) {
            if entry.writer_pid.load(Ordering::Acquire) != owner_pid {
                return;
            }
            if entry
                .state
                .compare_exchange(
                    MESSAGE_ENTRY_PENDING,
                    MESSAGE_ENTRY_EMPTY,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                let _ = entry.writer_pid.compare_exchange(
                    owner_pid,
                    0,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
            }
        }
    }

    fn initialize_message_entry(
        &self,
        entry: &QkdMessageShmEntry,
        sender_sae_id: &str,
        key_id: &str,
    ) {
        // Ownership was taken with the `writer_pid` CAS in
        // `claim_message_key`; only the metadata and the PENDING transition
        // remain. The PENDING store is a release that publishes the metadata.
        clear_atomic_bytes(&entry.key);
        clear_atomic_bytes(&entry.key_id);
        clear_atomic_bytes(&entry.sender_sae_id);
        store_atomic_bytes(&entry.key_id, key_id.as_bytes());
        store_atomic_bytes(&entry.sender_sae_id, sender_sae_id.as_bytes());
        entry
            .key_id_len
            .store(key_id.len() as u16, Ordering::Relaxed);
        entry
            .sender_sae_len
            .store(sender_sae_id.len() as u16, Ordering::Relaxed);
        let generation = unsafe {
            self.header
                .as_ref()
                .generation
                .fetch_add(1, Ordering::Relaxed)
                + 1
        };
        entry.generation.store(generation, Ordering::Relaxed);
        entry.state.store(MESSAGE_ENTRY_PENDING, Ordering::Release);
    }

    fn find_message_entry(
        &self,
        sender_sae_id: &str,
        key_id: &str,
        expected_state: u8,
    ) -> Option<&QkdMessageShmEntry> {
        self.message_entries().iter().find(|entry| {
            entry.state.load(Ordering::Acquire) == expected_state
                && message_entry_matches(entry, sender_sae_id, key_id)
        })
    }

    fn copy_message_key(&self, entry: &QkdMessageShmEntry) -> Option<QkdKeyMaterial> {
        if entry.state.load(Ordering::Acquire) != MESSAGE_ENTRY_READY {
            return None;
        }
        let key_id = atomic_string(
            &entry.key_id,
            entry.key_id_len.load(Ordering::Relaxed) as usize,
        )?;
        let mut key = [0u8; QKD_KEY_BYTES];
        load_atomic_bytes(&entry.key, &mut key);
        if entry.state.load(Ordering::Acquire) != MESSAGE_ENTRY_READY {
            key.zeroize();
            return None;
        }
        Some(QkdKeyMaterial { key_id, key })
    }

    fn clear_message_entries(&self) {
        for entry in self.message_entries() {
            entry.state.store(MESSAGE_ENTRY_EMPTY, Ordering::Release);
            entry.writer_pid.store(0, Ordering::Relaxed);
            clear_atomic_bytes(&entry.key);
            clear_atomic_bytes(&entry.key_id);
            clear_atomic_bytes(&entry.sender_sae_id);
            entry.generation.store(0, Ordering::Relaxed);
            entry.key_id_len.store(0, Ordering::Relaxed);
            entry.sender_sae_len.store(0, Ordering::Relaxed);
        }
    }

    pub fn find_for_daemon(
        &self,
        remote_daemon_id: u64,
        require_active: bool,
    ) -> Option<QkdSessionKey> {
        self.entries().iter().find_map(|entry| {
            let state = entry.state.load(Ordering::Acquire);
            if state == ENTRY_EMPTY
                || (require_active && state != ENTRY_ACTIVE)
                || entry.remote_daemon_id.load(Ordering::Relaxed) != remote_daemon_id
            {
                return None;
            }
            self.copy_entry(entry, state == ENTRY_ACTIVE)
        })
    }

    /// Snapshot all currently active QKD sessions. Used to authenticate
    /// discovery HELLOs with a per-peer HMAC once a QKD session is active.
    pub fn active_sessions(&self) -> Vec<QkdSessionKey> {
        self.entries()
            .iter()
            .filter_map(|entry| {
                if entry.state.load(Ordering::Acquire) != ENTRY_ACTIVE {
                    return None;
                }
                let session = self.copy_entry(entry, true)?;
                (session.remote_daemon_id != 0).then_some(session)
            })
            .collect()
    }

    pub fn find_active_by_key_id(&self, key_id: &str) -> Option<QkdSessionKey> {
        self.find_active_by_key_id_and_sae(key_id, None)
    }

    /// Find a key during TLS bootstrap. The initiator keeps its freshly
    /// fetched key pending until the peer proves possession in the handshake.
    pub fn find_by_key_id_for_tls(&self, key_id: &str) -> Option<QkdSessionKey> {
        self.entries().iter().find_map(|entry| {
            let state = entry.state.load(Ordering::Acquire);
            if state != ENTRY_ACTIVE && state != ENTRY_PENDING {
                return None;
            }
            let stored = atomic_string(
                &entry.key_id,
                entry.key_id_len.load(Ordering::Relaxed) as usize,
            )?;
            if stored != key_id {
                return None;
            }
            self.copy_entry(entry, state == ENTRY_ACTIVE)
        })
    }

    /// Find a key during TLS bootstrap, requiring BOTH the remote daemon id
    /// and the key id to match. The TLS PSK identity carries the daemon id
    /// (see `qkd_identity` in quic_transport.rs), so a key announced under one
    /// daemon can never be resolved for a different daemon.
    pub fn find_for_tls(&self, remote_daemon_id: u64, key_id: &str) -> Option<QkdSessionKey> {
        self.entries().iter().find_map(|entry| {
            let state = entry.state.load(Ordering::Acquire);
            if state != ENTRY_ACTIVE && state != ENTRY_PENDING {
                return None;
            }
            if entry.remote_daemon_id.load(Ordering::Relaxed) != remote_daemon_id {
                return None;
            }
            let stored = atomic_string(
                &entry.key_id,
                entry.key_id_len.load(Ordering::Relaxed) as usize,
            )?;
            if stored != key_id {
                return None;
            }
            self.copy_entry(entry, state == ENTRY_ACTIVE)
        })
    }

    pub fn find_active_by_key_id_and_remote_sae(
        &self,
        key_id: &str,
        remote_sae_id: &str,
    ) -> Option<QkdSessionKey> {
        self.find_active_by_key_id_and_sae(key_id, Some(remote_sae_id))
    }

    fn find_active_by_key_id_and_sae(
        &self,
        key_id: &str,
        remote_sae_id: Option<&str>,
    ) -> Option<QkdSessionKey> {
        self.entries().iter().find_map(|entry| {
            if entry.state.load(Ordering::Acquire) != ENTRY_ACTIVE {
                return None;
            }
            let stored = atomic_string(
                &entry.key_id,
                entry.key_id_len.load(Ordering::Relaxed) as usize,
            )?;
            if stored != key_id {
                return None;
            }
            if let Some(expected_sae) = remote_sae_id {
                let stored_sae = atomic_string(
                    &entry.remote_sae_id,
                    entry.remote_sae_len.load(Ordering::Relaxed) as usize,
                )?;
                if stored_sae != expected_sae {
                    return None;
                }
            }
            self.copy_entry(entry, true)
        })
    }

    fn copy_entry(&self, entry: &QkdShmEntry, active: bool) -> Option<QkdSessionKey> {
        let expected_state = if active { ENTRY_ACTIVE } else { ENTRY_PENDING };
        let local_sae_id = self.local_sae_id().ok()?;
        let remote_sae_id = atomic_string(
            &entry.remote_sae_id,
            entry.remote_sae_len.load(Ordering::Relaxed) as usize,
        )?;
        let key_id = atomic_string(
            &entry.key_id,
            entry.key_id_len.load(Ordering::Relaxed) as usize,
        )?;
        let mut key = [0u8; QKD_KEY_BYTES];
        load_atomic_bytes(&entry.key, &mut key);
        let remote_daemon_id = entry.remote_daemon_id.load(Ordering::Relaxed);
        if entry.state.load(Ordering::Acquire) != expected_state {
            key.zeroize();
            return None;
        }
        Some(QkdSessionKey {
            remote_daemon_id,
            local_sae_id,
            remote_sae_id,
            key_id,
            key,
            active,
        })
    }

    fn entries(&self) -> &[QkdShmEntry] {
        unsafe { std::slice::from_raw_parts(self.entries.as_ptr(), MAX_QKD_SESSIONS) }
    }

    fn message_entries(&self) -> &[QkdMessageShmEntry] {
        unsafe { std::slice::from_raw_parts(self.message_entries.as_ptr(), MAX_QKD_MESSAGE_KEYS) }
    }

    #[allow(clippy::mut_from_ref)]
    fn entries_mut(&self) -> &mut [QkdShmEntry] {
        unsafe { std::slice::from_raw_parts_mut(self.entries.as_ptr(), MAX_QKD_SESSIONS) }
    }
}

/// Releases a claimed message-key slot when the claimant stops using it.
///
/// The claim is normally released by `publish_message_key` (READY) or by an
/// explicit `abandon_message_key`. If the owning async task is cancelled or
/// unwinds while its KME request is in flight, this guard's `Drop` clears the
/// PENDING entry so other ROS processes do not wait forever on a claim whose
/// owner will never publish it.
pub(crate) struct MessageKeyClaimGuard<'a> {
    store: &'a QkdKeyStore,
    sender_sae_id: String,
    key_id: String,
    armed: bool,
}

impl<'a> MessageKeyClaimGuard<'a> {
    pub(crate) fn new(store: &'a QkdKeyStore, sender_sae_id: &str, key_id: &str) -> Self {
        Self {
            store,
            sender_sae_id: sender_sae_id.to_string(),
            key_id: key_id.to_string(),
            armed: true,
        }
    }

    /// Mark the claim as published or released; dropping then does nothing.
    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for MessageKeyClaimGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.store
                .abandon_message_key(&self.sender_sae_id, &self.key_id);
        }
    }
}

fn message_key_hash(sender_sae_id: &str, key_id: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in sender_sae_id
        .bytes()
        .chain(std::iter::once(0))
        .chain(key_id.bytes())
    {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x1000_0000_01b3);
    }
    hash
}

fn message_entry_matches(entry: &QkdMessageShmEntry, sender_sae_id: &str, key_id: &str) -> bool {
    atomic_string(
        &entry.sender_sae_id,
        entry.sender_sae_len.load(Ordering::Relaxed) as usize,
    )
    .as_deref()
        == Some(sender_sae_id)
        && atomic_string(
            &entry.key_id,
            entry.key_id_len.load(Ordering::Relaxed) as usize,
        )
        .as_deref()
            == Some(key_id)
}

fn process_is_alive(pid: u32) -> bool {
    let result = unsafe { libc::kill(pid as libc::pid_t, 0) };
    result == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

fn store_atomic_bytes(destination: &[AtomicU8], source: &[u8]) {
    for (index, byte) in destination.iter().enumerate() {
        byte.store(source.get(index).copied().unwrap_or(0), Ordering::Relaxed);
    }
}

fn clear_atomic_bytes(destination: &[AtomicU8]) {
    for byte in destination {
        byte.store(0, Ordering::Relaxed);
    }
}

fn load_atomic_bytes(source: &[AtomicU8], destination: &mut [u8]) {
    for (source, destination) in source.iter().zip(destination) {
        *destination = source.load(Ordering::Relaxed);
    }
}

fn atomic_string(bytes: &[AtomicU8], len: usize) -> Option<String> {
    if len == 0 || len > bytes.len() {
        return None;
    }
    let mut value = vec![0u8; len];
    load_atomic_bytes(&bytes[..len], &mut value);
    String::from_utf8(value).ok()
}

unsafe impl Send for QkdKeyStore {}
unsafe impl Sync for QkdKeyStore {}

impl Drop for QkdKeyStore {
    fn drop(&mut self) {
        unsafe {
            let _ = munmap(
                NonNull::new(self.header.as_ptr() as *mut libc::c_void).unwrap(),
                self.size,
            );
        }
        let _ = close(self.fd.as_raw_fd());
    }
}

pub struct QkdDaemonManager {
    client: EtsiQkdClient,
    store: QkdKeyStore,
    local_sae_id: String,
    simulator_only: bool,
    write_lock: Mutex<()>,
}

impl QkdDaemonManager {
    pub fn from_env() -> Result<Self, String> {
        let config = QkdConfig::from_env()?;
        let client = EtsiQkdClient::new(&config)?;
        let store = match QkdKeyStore::open() {
            Ok(store) => {
                store
                    .reset(&config.local_sae_id)
                    .map_err(|e| format!("reset QKD key store: {e}"))?;
                store
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                QkdKeyStore::create(&config.local_sae_id)
                    .map_err(|e| format!("create QKD key store: {e}"))?
            }
            Err(_) => {
                let _ = QkdKeyStore::destroy();
                QkdKeyStore::create(&config.local_sae_id)
                    .map_err(|e| format!("replace invalid QKD key store: {e}"))?
            }
        };
        Ok(Self {
            client,
            store,
            local_sae_id: config.local_sae_id,
            simulator_only: config.simulator_only,
            write_lock: Mutex::new(()),
        })
    }

    pub fn local_sae_id(&self) -> &str {
        &self.local_sae_id
    }

    pub fn simulator_only(&self) -> bool {
        self.simulator_only
    }

    pub async fn prepare_outbound(
        &self,
        remote_daemon_id: u64,
        remote_sae_id: &str,
    ) -> Result<QkdSessionKey, String> {
        if let Some(existing) = self.store.find_for_daemon(remote_daemon_id, false) {
            if existing.remote_sae_id == remote_sae_id {
                return Ok(existing);
            }
        }
        let material = self.client.get_encryption_key(remote_sae_id).await?;
        let _guard = self.write_lock.lock().unwrap();
        self.store
            .put(remote_daemon_id, remote_sae_id, &material, false)?;
        self.store
            .find_for_daemon(remote_daemon_id, false)
            .ok_or_else(|| "QKD key disappeared after storing it".into())
    }

    pub fn activate_outbound(&self, remote_daemon_id: u64, key_id: &str) -> bool {
        let _guard = self.write_lock.lock().unwrap();
        self.store.activate(remote_daemon_id, key_id)
    }

    pub fn activate_outbound_by_key_id(&self, key_id: &str) -> Option<u64> {
        let session = self.store.find_by_key_id_for_tls(key_id)?;
        if session.active || self.activate_outbound(session.remote_daemon_id, key_id) {
            Some(session.remote_daemon_id)
        } else {
            None
        }
    }

    pub fn has_active_session(&self, remote_daemon_id: u64) -> bool {
        self.store.find_for_daemon(remote_daemon_id, true).is_some()
    }

    pub async fn accept_inbound(
        &self,
        remote_daemon_id: u64,
        remote_sae_id: &str,
        key_id: &str,
    ) -> Result<(), String> {
        if let Some(existing) = self.store.find_for_daemon(remote_daemon_id, false) {
            if existing.remote_sae_id == remote_sae_id && existing.key_id == key_id {
                let _guard = self.write_lock.lock().unwrap();
                if existing.active || self.store.activate(remote_daemon_id, key_id) {
                    return Ok(());
                }
            }
        }
        let material = self
            .client
            .get_decryption_key(remote_sae_id, key_id)
            .await?;
        let _guard = self.write_lock.lock().unwrap();
        self.store
            .put(remote_daemon_id, remote_sae_id, &material, true)
    }

    pub fn remove_session(&self, remote_daemon_id: u64) {
        let _guard = self.write_lock.lock().unwrap();
        self.store.remove(remote_daemon_id);
    }

    pub fn clear_sessions(&self) {
        let _guard = self.write_lock.lock().unwrap();
        self.store.clear();
    }
}

impl Drop for QkdDaemonManager {
    fn drop(&mut self) {
        self.store.clear();
    }
}

/// Authentication envelope for pre-session QKD discovery control datagrams.
/// Version 2 carries a timestamp and random nonce so captured datagrams cannot
/// be replayed indefinitely.
pub const QKD_CONTROL_MAGIC: &[u8; 8] = b"\x9aQKDCTL2";
const QKD_CONTROL_HEADER_LEN: usize = 8 + 8 + 8 + 16 + 2;
const QKD_CONTROL_NONCE_LEN: usize = 16;
const QKD_CONTROL_AUTH_NONE: u8 = 0;
const QKD_CONTROL_AUTH_TLS: u8 = 1;
const QKD_CONTROL_AUTH_HMAC: u8 = 2;
const MAX_QKD_CONTROL_PAYLOAD: usize = 4096;

fn qkd_control_key() -> Result<Option<Vec<u8>>, String> {
    let path = optional_path("QAXON_QKD_CONTROL_KEY_FILE");
    let Some(path) = path else {
        return Ok(None);
    };
    let bytes = crate::security_config::read_private_key_bytes(&path, "QKD control key file")?;
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
    if bytes.len() < 16 {
        return Err("QAXON_QKD_CONTROL_KEY_FILE must contain at least 16 bytes".into());
    }
    Ok(Some(bytes.to_vec()))
}

fn qkd_control_peer_keys() -> Result<Option<HashMap<u64, Vec<u8>>>, String> {
    let Some(path) = optional_path("QAXON_QKD_CONTROL_PEER_KEYS_FILE") else {
        return Ok(None);
    };
    let bytes =
        crate::security_config::read_private_key_bytes(&path, "QKD control peer keys file")?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| "QAXON_QKD_CONTROL_PEER_KEYS_FILE is not UTF-8".to_string())?;
    let mut keys = HashMap::new();
    for (line_number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (id_text, hex_key) = line
            .split_once(|c: char| c.is_whitespace() || c == '=')
            .ok_or_else(|| {
                format!(
                    "QAXON_QKD_CONTROL_PEER_KEYS_FILE line {}: expected '<daemon_id> <hex-key>'",
                    line_number + 1
                )
            })?;
        let id = id_text.parse::<u64>().map_err(|_| {
            format!(
                "QAXON_QKD_CONTROL_PEER_KEYS_FILE line {}: invalid daemon id",
                line_number + 1
            )
        })?;
        if id == 0 {
            return Err("QKD control peer key daemon id must not be 0".into());
        }
        let hex_key = hex_key.trim();
        if hex_key.len() < 32 || !hex_key.len().is_multiple_of(2) {
            return Err(format!(
                "QAXON_QKD_CONTROL_PEER_KEYS_FILE line {}: key must be at least 16 bytes of hex",
                line_number + 1
            ));
        }
        let mut key = Vec::with_capacity(hex_key.len() / 2);
        for chunk in hex_key.as_bytes().as_chunks::<2>().0 {
            let text = std::str::from_utf8(chunk).map_err(|_| "invalid hex key".to_string())?;
            key.push(u8::from_str_radix(text, 16).map_err(|_| {
                format!(
                    "QAXON_QKD_CONTROL_PEER_KEYS_FILE line {}: invalid hex key",
                    line_number + 1
                )
            })?);
        }
        if keys.insert(id, key).is_some() {
            return Err(format!(
                "QAXON_QKD_CONTROL_PEER_KEYS_FILE has duplicate daemon id {id}"
            ));
        }
    }
    if keys.is_empty() {
        return Err("QAXON_QKD_CONTROL_PEER_KEYS_FILE contains no peer keys".into());
    }
    Ok(Some(keys))
}

fn qkd_control_key_for_sender(sender: u64) -> Result<Option<Vec<u8>>, String> {
    if let Some(keys) = qkd_control_peer_keys()? {
        return keys
            .get(&sender)
            .cloned()
            .map(Some)
            .ok_or_else(|| format!("no QKD control peer key pinned for daemon {sender}"));
    }
    if qkd_production_controls_required() && qkd_control_key()?.is_some() {
        return Err(
            "production QKD control HMAC authentication requires per-sender QAXON_QKD_CONTROL_PEER_KEYS_FILE; a shared QAXON_QKD_CONTROL_KEY_FILE is simulator-only"
                .into(),
        );
    }
    qkd_control_key()
}

fn qkd_control_allowed_senders() -> Result<Option<Vec<u64>>, String> {
    let raw = match std::env::var("QAXON_QKD_CONTROL_ALLOWED_SENDERS")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
    {
        Some(raw) => raw,
        None => return Ok(None),
    };
    let mut senders = Vec::new();
    for token in raw
        .split([',', ';', ' '])
        .map(str::trim)
        .filter(|token| !token.is_empty())
    {
        let id = token.parse::<u64>().map_err(|_| {
            format!("invalid QAXON_QKD_CONTROL_ALLOWED_SENDERS daemon id '{token}'")
        })?;
        if id == 0 {
            return Err("QAXON_QKD_CONTROL_ALLOWED_SENDERS must not contain daemon id 0".into());
        }
        if !senders.contains(&id) {
            senders.push(id);
        }
    }
    if senders.is_empty() {
        return Err("QAXON_QKD_CONTROL_ALLOWED_SENDERS contains no daemon ids".into());
    }
    Ok(Some(senders))
}

fn qkd_control_allow_unauthenticated() -> bool {
    env_bool("QAXON_QKD_ALLOW_UNAUTHENTICATED_CONTROL", false)
        && !qkd_production_controls_required()
}

fn qkd_control_max_skew_secs() -> u64 {
    std::env::var("QAXON_QKD_CONTROL_MAX_SKEW_SECS")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(300)
        .clamp(30, 3600)
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct QkdControlReplayKey {
    sender: u64,
    nonce: [u8; QKD_CONTROL_NONCE_LEN],
}

fn qkd_control_replay_cache(
) -> &'static Mutex<std::collections::HashMap<QkdControlReplayKey, std::time::Instant>> {
    static CACHE: std::sync::OnceLock<
        Mutex<std::collections::HashMap<QkdControlReplayKey, std::time::Instant>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

/// Clear the QKD control in-memory anti-replay cache (test helper).
pub fn clear_qkd_control_replay_cache() {
    qkd_control_replay_cache().lock().unwrap().clear();
}

fn default_qkd_control_replay_file() -> PathBuf {
    let uid = unsafe { libc::geteuid() };
    if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        let runtime_dir = PathBuf::from(runtime_dir);
        if runtime_dir.is_dir() {
            return runtime_dir.join(format!("qaxon-qkd-control-replay-{uid}"));
        }
    }
    std::env::temp_dir()
        .join(format!("qaxon-qkd-{uid}"))
        .join("control-replay")
}

fn qkd_control_replay_file() -> Option<PathBuf> {
    if let Ok(value) = std::env::var("QAXON_QKD_CONTROL_REPLAY_FILE") {
        let value = value.trim();
        if !value.is_empty() {
            return Some(PathBuf::from(value));
        }
    }
    Some(default_qkd_control_replay_file())
}

fn ensure_qkd_replay_parent(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|error| {
                format!(
                    "create QKD replay file directory {}: {error}",
                    parent.display()
                )
            })?;
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }
    crate::hardening::verify_private_parent(path, "QKD replay file")?;
    Ok(())
}

fn hex_nonce(nonce: &[u8; QKD_CONTROL_NONCE_LEN]) -> String {
    let mut out = String::with_capacity(QKD_CONTROL_NONCE_LEN * 2);
    for byte in nonce {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn record_qkd_control_nonce_persistent(
    path: &Path,
    sender: u64,
    nonce: [u8; QKD_CONTROL_NONCE_LEN],
    ttl_secs: u64,
) -> Result<(), String> {
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    ensure_qkd_replay_parent(path)?;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| format!("open QKD control replay file {}: {error}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("stat QKD control replay file {}: {error}", path.display()))?;
    if !metadata.file_type().is_file() {
        return Err("QKD control replay file is not a regular file".into());
    }
    let euid = unsafe { libc::geteuid() };
    if metadata.uid() != euid && euid != 0 {
        return Err("QKD control replay file is not owned by the current user".into());
    }
    if metadata.permissions().mode() & 0o002 != 0 {
        return Err("QKD control replay file is world-writable".into());
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    if metadata.len() > 1024 * 1024 {
        return Err("QKD control replay file is too large".into());
    }
    unsafe {
        libc::flock(file.as_raw_fd(), libc::LOCK_EX);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let mut contents = String::new();
    file.seek(SeekFrom::Start(0))
        .and_then(|_| file.read_to_string(&mut contents))
        .map_err(|error| format!("read QKD control replay file: {error}"))?;
    let mut retained = Vec::new();
    let mut found = false;
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(id), Some(nonce_hex), Some(expires)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let Ok(id) = id.parse::<u64>() else { continue };
        let Ok(expires) = expires.parse::<u64>() else {
            continue;
        };
        if expires <= now {
            continue;
        }
        if id == sender && nonce_hex == hex_nonce(&nonce) {
            found = true;
        }
        retained.push(format!("{id} {nonce_hex} {expires}"));
    }
    if found {
        unsafe {
            libc::flock(file.as_raw_fd(), libc::LOCK_UN);
        }
        return Err("QKD control datagram replay detected".into());
    }
    retained.push(format!(
        "{sender} {} {}",
        hex_nonce(&nonce),
        now.saturating_add(ttl_secs)
    ));
    if retained.len() > 16384 {
        let drain = retained.len() - 16384;
        retained.drain(..drain);
    }
    let mut output = retained.join("\n");
    output.push('\n');
    file.set_len(0)
        .and_then(|_| file.seek(SeekFrom::Start(0)))
        .and_then(|_| file.write_all(output.as_bytes()))
        .and_then(|_| file.sync_data())
        .map_err(|error| format!("write QKD control replay file: {error}"))?;
    unsafe {
        libc::flock(file.as_raw_fd(), libc::LOCK_UN);
    }
    Ok(())
}

fn record_qkd_control_nonce(sender: u64, nonce: [u8; QKD_CONTROL_NONCE_LEN]) -> Result<(), String> {
    let ttl_secs = qkd_control_max_skew_secs().saturating_mul(2).max(120);
    let ttl = Duration::from_secs(ttl_secs);
    let mut cache = qkd_control_replay_cache().lock().unwrap();
    cache.retain(|_, seen| seen.elapsed() < ttl);
    if cache.len() > 8192 {
        return Err("QKD control replay cache is full".into());
    }
    let key = QkdControlReplayKey { sender, nonce };
    if cache.contains_key(&key) {
        return Err("QKD control datagram replay detected".into());
    }
    if let Some(path) = qkd_control_replay_file() {
        record_qkd_control_nonce_persistent(&path, sender, nonce, ttl_secs)?;
    }
    cache.insert(key, std::time::Instant::now());
    Ok(())
}

/// Validate that this QKD process has authentication material for pre-session
/// control datagrams (TLS certificate signature, per-sender control keys, or
/// an explicit simulator-only opt-out). Called at daemon startup. This helper
/// applies production controls unconditionally; profile-aware startup uses
/// [`validate_control_auth_config_for_profile`].
pub fn validate_control_auth_config() -> Result<(), String> {
    validate_control_auth_config_inner(false)
}

/// Validate QKD control authentication and production operational controls at
/// daemon startup. Beta/insecure-HTTP simulator profiles may use the shared
/// HMAC key plus allow-list, while production profiles require either TLS
/// control authentication or per-sender `QAXON_QKD_CONTROL_PEER_KEYS_FILE`
/// keys, persistent replay storage, and reject unauthenticated opt-outs.
pub fn validate_control_auth_config_for_profile(simulator_only: bool) -> Result<(), String> {
    validate_control_auth_config_inner(simulator_only)
}

fn validate_control_auth_config_inner(simulator_only: bool) -> Result<(), String> {
    let production = !simulator_only || env_bool("QAXON_QKD_REQUIRE_PRODUCTION", false);
    let replay_file = qkd_control_replay_file()
        .ok_or_else(|| "QKD control persistent replay storage is unavailable".to_string())?;
    ensure_qkd_replay_parent(&replay_file)?;
    if crate::security_config::tls_hello_auth_payload(b"qaxon-qkd-control-probe")?.is_some() {
        return Ok(());
    }
    if qkd_control_peer_keys()?.is_some() {
        return Ok(());
    }
    if qkd_control_key()?.is_some() {
        if production {
            return Err(
                "production QKD control HMAC authentication requires per-sender QAXON_QKD_CONTROL_PEER_KEYS_FILE; shared QAXON_QKD_CONTROL_KEY_FILE is simulator-only"
                    .into(),
            );
        }
        if qkd_control_allowed_senders()?.is_none() {
            return Err(
                "QKD control HMAC authentication requires QAXON_QKD_CONTROL_ALLOWED_SENDERS or QAXON_QKD_CONTROL_PEER_KEYS_FILE so peer identities cannot be spoofed".into(),
            );
        }
        return Ok(());
    }
    if qkd_control_allow_unauthenticated() {
        if production {
            return Err(
                "QAXON_QKD_ALLOW_UNAUTHENTICATED_CONTROL is a simulator-only opt-out and is rejected in production"
                    .into(),
            );
        }
        return Ok(());
    }
    Err(
        "QKD pre-session control datagrams require TLS credentials, per-sender QAXON_QKD_CONTROL_PEER_KEYS_FILE, or simulator-only QAXON_QKD_CONTROL_KEY_FILE (+ QAXON_QKD_CONTROL_ALLOWED_SENDERS); unauthenticated control requires an explicit simulator opt-out".into(),
    )
}

/// Wrap a QKD bootstrap control payload (key announcement/ACK/error) in an
/// authenticated, freshness-protected envelope. Uses the configured TLS
/// certificate signature when available, otherwise HMAC-SHA256 with
/// `QAXON_QKD_CONTROL_KEY_FILE`.
pub fn encode_qkd_control(sender_daemon_id: u64, payload: &[u8]) -> Result<Vec<u8>, String> {
    if sender_daemon_id == 0 {
        return Err("QKD control sender daemon id must not be 0".into());
    }
    if payload.is_empty() || payload.len() > MAX_QKD_CONTROL_PAYLOAD {
        return Err("QKD control payload is empty or too large".into());
    }
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    if timestamp == 0 {
        return Err("system clock is unavailable for QKD control timestamp".into());
    }
    use ring::rand::SecureRandom as _;
    let mut nonce = [0u8; QKD_CONTROL_NONCE_LEN];
    ring::rand::SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| "generate QKD control nonce failed".to_string())?;
    let mut base = Vec::with_capacity(QKD_CONTROL_HEADER_LEN + payload.len());
    base.extend_from_slice(QKD_CONTROL_MAGIC);
    base.extend_from_slice(&sender_daemon_id.to_le_bytes());
    base.extend_from_slice(&timestamp.to_le_bytes());
    base.extend_from_slice(&nonce);
    base.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    base.extend_from_slice(payload);
    if let Some(auth) = crate::security_config::tls_hello_auth_payload(&base)? {
        if auth.len() > u16::MAX as usize {
            return Err("QKD control TLS auth payload is too large".into());
        }
        base.push(QKD_CONTROL_AUTH_TLS);
        base.extend_from_slice(&(auth.len() as u16).to_le_bytes());
        base.extend_from_slice(&auth);
        return Ok(base);
    }
    if let Some(key) = qkd_control_key_for_sender(sender_daemon_id)? {
        let hmac_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key);
        let tag = ring::hmac::sign(&hmac_key, &base);
        base.push(QKD_CONTROL_AUTH_HMAC);
        base.extend_from_slice(tag.as_ref());
        return Ok(base);
    }
    if qkd_control_allow_unauthenticated() {
        base.push(QKD_CONTROL_AUTH_NONE);
        return Ok(base);
    }
    Err(
        "QKD control datagram has no authentication (configure TLS credentials/QAXON_QKD_CONTROL_KEY_FILE or simulator opt-out)"
            .into(),
    )
}

/// Verify and unwrap a QKD bootstrap control datagram. Returns the raw payload
/// and authenticated sender daemon id (0 for legacy unsigned opt-out packets).
pub fn decode_qkd_control(data: &[u8]) -> Result<(Vec<u8>, u64), String> {
    if !data.starts_with(QKD_CONTROL_MAGIC) {
        if qkd_control_allow_unauthenticated() {
            return Ok((data.to_vec(), 0));
        }
        return Err("unauthenticated QKD control datagram rejected".into());
    }
    if data.len() < QKD_CONTROL_HEADER_LEN + 1 {
        return Err("truncated QKD control datagram".into());
    }
    let sender = u64::from_le_bytes(data[8..16].try_into().unwrap());
    if sender == 0 {
        return Err("QKD control sender daemon id must not be 0".into());
    }
    let timestamp = u64::from_le_bytes(data[16..24].try_into().unwrap());
    if timestamp == 0 {
        return Err("QKD control datagram has no timestamp".into());
    }
    let mut nonce = [0u8; QKD_CONTROL_NONCE_LEN];
    nonce.copy_from_slice(&data[24..40]);
    let len = u16::from_le_bytes([data[40], data[41]]) as usize;
    if len == 0 || len > MAX_QKD_CONTROL_PAYLOAD || data.len() < QKD_CONTROL_HEADER_LEN + len + 1 {
        return Err("invalid QKD control payload length".into());
    }
    let base_len = QKD_CONTROL_HEADER_LEN + len;
    let payload = data[QKD_CONTROL_HEADER_LEN..base_len].to_vec();
    let auth_kind = data[base_len];
    match auth_kind {
        QKD_CONTROL_AUTH_NONE => {
            if !qkd_control_allow_unauthenticated() {
                return Err("unauthenticated QKD control datagram rejected".into());
            }
        }
        QKD_CONTROL_AUTH_TLS => {
            if data.len() < base_len + 3 {
                return Err("truncated QKD control TLS auth".into());
            }
            let auth_len = u16::from_le_bytes([data[base_len + 1], data[base_len + 2]]) as usize;
            if auth_len == 0 || data.len() != base_len + 3 + auth_len {
                return Err("invalid QKD control TLS auth length".into());
            }
            crate::security_config::verify_tls_signed_payload(
                &data[..base_len],
                &data[base_len + 3..],
                sender,
            )?;
        }
        QKD_CONTROL_AUTH_HMAC => {
            if data.len() != base_len + 1 + 32 {
                return Err("invalid QKD control HMAC length".into());
            }
            let key = qkd_control_key_for_sender(sender)?
                .ok_or_else(|| "no QKD control HMAC key configured".to_string())?;
            let hmac_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key);
            ring::hmac::verify(&hmac_key, &data[..base_len], &data[base_len + 1..])
                .map_err(|_| "invalid QKD control HMAC".to_string())?;
            if let Some(allowed) = qkd_control_allowed_senders()? {
                if !allowed.contains(&sender) {
                    return Err(format!(
                        "QKD control HMAC sender {sender} is not in QAXON_QKD_CONTROL_ALLOWED_SENDERS"
                    ));
                }
            }
        }
        _ => return Err("unknown QKD control authentication kind".into()),
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let skew = qkd_control_max_skew_secs();
    if timestamp > now.saturating_add(skew) || now.saturating_sub(timestamp) > skew {
        return Err("QKD control timestamp is outside the accepted freshness window".into());
    }
    if auth_kind != QKD_CONTROL_AUTH_NONE {
        record_qkd_control_nonce(sender, nonce)?;
    }
    Ok((payload, sender))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QkdKeyAnnouncement {
    pub daemon_id: u64,
    pub sae_id: String,
    pub key_id: String,
}

pub fn encode_key_announcement(announcement: &QkdKeyAnnouncement) -> Result<Vec<u8>, String> {
    validate_identifier("QKD SAE ID", &announcement.sae_id, MAX_SAE_ID_LEN)?;
    validate_identifier("QKD key_ID", &announcement.key_id, MAX_KEY_ID_LEN)?;
    let mut out = Vec::with_capacity(13 + announcement.sae_id.len() + announcement.key_id.len());
    out.push(MSG_QKD_KEY_ANNOUNCE);
    out.extend_from_slice(&announcement.daemon_id.to_be_bytes());
    out.extend_from_slice(&(announcement.sae_id.len() as u16).to_be_bytes());
    out.extend_from_slice(&(announcement.key_id.len() as u16).to_be_bytes());
    out.extend_from_slice(announcement.sae_id.as_bytes());
    out.extend_from_slice(announcement.key_id.as_bytes());
    Ok(out)
}

pub fn decode_key_announcement(data: &[u8]) -> Result<QkdKeyAnnouncement, String> {
    if data.len() < 13 || data[0] != MSG_QKD_KEY_ANNOUNCE {
        return Err("invalid QKD key announcement".into());
    }
    let daemon_id = u64::from_be_bytes(data[1..9].try_into().map_err(|_| "invalid QKD daemon id")?);
    let sae_len = u16::from_be_bytes([data[9], data[10]]) as usize;
    let key_len = u16::from_be_bytes([data[11], data[12]]) as usize;
    if sae_len == 0
        || sae_len >= MAX_SAE_ID_LEN
        || key_len == 0
        || key_len >= MAX_KEY_ID_LEN
        || data.len() != 13 + sae_len + key_len
    {
        return Err("invalid QKD key announcement lengths".into());
    }
    let sae_id = std::str::from_utf8(&data[13..13 + sae_len])
        .map_err(|_| "QKD SAE ID is not UTF-8")?
        .to_string();
    let key_id = std::str::from_utf8(&data[13 + sae_len..])
        .map_err(|_| "QKD key_ID is not UTF-8")?
        .to_string();
    Ok(QkdKeyAnnouncement {
        daemon_id,
        sae_id,
        key_id,
    })
}

pub fn encode_key_ack(key_id: &str) -> Result<Vec<u8>, String> {
    validate_identifier("QKD key_ID", key_id, MAX_KEY_ID_LEN)?;
    let mut out = Vec::with_capacity(3 + key_id.len());
    out.push(MSG_QKD_KEY_ACK);
    out.extend_from_slice(&(key_id.len() as u16).to_be_bytes());
    out.extend_from_slice(key_id.as_bytes());
    Ok(out)
}

pub fn decode_key_ack(data: &[u8]) -> Result<String, String> {
    if data.len() < 3 || data[0] != MSG_QKD_KEY_ACK {
        return Err(decode_key_error(data).unwrap_or_else(|| "invalid QKD key ACK".into()));
    }
    let len = u16::from_be_bytes([data[1], data[2]]) as usize;
    if len == 0 || len >= MAX_KEY_ID_LEN || data.len() != 3 + len {
        return Err("invalid QKD key ACK length".into());
    }
    std::str::from_utf8(&data[3..])
        .map(str::to_owned)
        .map_err(|_| "QKD ACK key_ID is not UTF-8".into())
}

pub fn encode_key_error(message: &str) -> Vec<u8> {
    let bytes = message.as_bytes();
    let len = bytes.len().min(1024);
    let mut out = Vec::with_capacity(3 + len);
    out.push(MSG_QKD_KEY_ERROR);
    out.extend_from_slice(&(len as u16).to_be_bytes());
    out.extend_from_slice(&bytes[..len]);
    out
}

fn decode_key_error(data: &[u8]) -> Option<String> {
    if data.len() < 3 || data[0] != MSG_QKD_KEY_ERROR {
        return None;
    }
    let len = u16::from_be_bytes([data[1], data[2]]) as usize;
    if data.len() != 3 + len {
        return Some("malformed QKD peer error".into());
    }
    Some(format!(
        "remote QKD setup failed: {}",
        String::from_utf8_lossy(&data[3..])
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    #[test]
    fn provision_qkd_profile_validates_sae_identity_and_key_permissions() {
        use openssl::asn1::Asn1Time;
        use openssl::bn::BigNum;
        use openssl::ec::{EcGroup, EcKey};
        use openssl::hash::MessageDigest;
        use openssl::nid::Nid;
        use openssl::pkey::PKey;
        use openssl::x509::extension::{BasicConstraints, KeyUsage};
        use openssl::x509::{X509Builder, X509NameBuilder};
        use std::os::unix::fs::PermissionsExt;
        let make_cert =
            |cn: &str, ca: Option<(&PKey<openssl::pkey::Private>, &openssl::x509::X509)>| {
                let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
                let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
                let mut name = X509NameBuilder::new().unwrap();
                name.append_entry_by_text("CN", cn).unwrap();
                let name = name.build();
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as i64;
                let mut builder = X509Builder::new().unwrap();
                builder.set_version(2).unwrap();
                let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
                builder.set_serial_number(&serial).unwrap();
                builder.set_subject_name(&name).unwrap();
                builder.set_pubkey(&key).unwrap();
                if let Some((_, ca_cert)) = ca {
                    builder.set_issuer_name(ca_cert.subject_name()).unwrap();
                    builder
                        .append_extension(
                            openssl::x509::extension::ExtendedKeyUsage::new()
                                .client_auth()
                                .build()
                                .unwrap(),
                        )
                        .unwrap();
                } else {
                    builder.set_issuer_name(&name).unwrap();
                    let bc = BasicConstraints::new().critical().ca().build().unwrap();
                    builder.append_extension(bc).unwrap();
                    let ku = KeyUsage::new()
                        .critical()
                        .key_cert_sign()
                        .crl_sign()
                        .build()
                        .unwrap();
                    builder.append_extension(ku).unwrap();
                }
                builder
                    .set_not_before(&Asn1Time::from_unix(now - 3600).unwrap())
                    .unwrap();
                builder
                    .set_not_after(&Asn1Time::from_unix(now + 3600).unwrap())
                    .unwrap();
                if let Some((ca_key, _)) = ca {
                    builder.sign(ca_key, MessageDigest::sha256()).unwrap();
                } else {
                    builder.sign(&key, MessageDigest::sha256()).unwrap();
                }
                (key, builder.build())
            };
        let (ca_key, ca_cert) = make_cert("QKD Test CA", None);
        let (sae_key, sae_cert) = make_cert("sae-prod-1", Some((&ca_key, &ca_cert)));
        let root = std::env::temp_dir().join(format!("qaxon_qkd_provision_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let ca_path = root.join("ca.pem");
        let cert_path = root.join("sae.pem");
        let key_path = root.join("sae.key");
        std::fs::write(&ca_path, ca_cert.to_pem().unwrap()).unwrap();
        std::fs::write(&cert_path, sae_cert.to_pem().unwrap()).unwrap();
        std::fs::write(&key_path, sae_key.private_key_to_pem_pkcs8().unwrap()).unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            validate_sae_credentials(Some(&ca_path), &cert_path, &key_path, "sae-prod-1", true)
                .is_err(),
            "production SAE provisioning must reject loose private key permissions"
        );
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            validate_sae_credentials(Some(&ca_path), &cert_path, &key_path, "sae-other", true)
                .is_err()
        );
        let (_, other_ca) = make_cert("Other QKD CA", None);
        let wrong_ca_path = root.join("wrong_ca.pem");
        std::fs::write(&wrong_ca_path, other_ca.to_pem().unwrap()).unwrap();
        assert!(
            validate_sae_credentials(
                Some(&wrong_ca_path),
                &cert_path,
                &key_path,
                "sae-prod-1",
                true
            )
            .is_err(),
            "SAE certificate must chain to the configured QKD CA bundle"
        );
        let output = root.join("profile_out");
        provision_qkd_profile(
            &output,
            "https://kme.example/api/v1/keys",
            "sae-prod-1",
            &ca_path,
            &cert_path,
            &key_path,
        )
        .unwrap();
        let config = QkdConfig::from_beta_profile_dir(&output).unwrap();
        assert!(
            !config.simulator_only,
            "production profile must not be simulator-only"
        );
        assert_eq!(config.local_sae_id, "sae-prod-1");
        assert_eq!(
            config.kme_base_url.as_str(),
            "https://kme.example/api/v1/keys"
        );
        assert_eq!(
            std::fs::metadata(output.join("sae.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        // A second provision into the same directory must fail rather than
        // silently overwrite credentials.
        assert!(provision_qkd_profile(
            &output,
            "https://kme.example/api/v1/keys",
            "sae-prod-1",
            &ca_path,
            &cert_path,
            &key_path
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn beta_profile_accepts_two_fixed_roles() {
        assert_eq!(
            BetaProfile::parse("account_id=4624\nrole=1\n").unwrap(),
            BetaProfile {
                account_id: "4624".into(),
                role: 1,
            }
        );
        assert_eq!(
            BetaProfile::parse("# second host\naccount_id = 4624\nrole = 2\n").unwrap(),
            BetaProfile {
                account_id: "4624".into(),
                role: 2,
            }
        );
    }

    #[test]
    fn beta_profile_rejects_invalid_or_ambiguous_values() {
        assert!(BetaProfile::parse("account_id=acct-4624\nrole=1\n").is_err());
        assert!(BetaProfile::parse("account_id=4624\nrole=3\n").is_err());
        assert!(BetaProfile::parse("account_id=4624\n").is_err());
        assert!(BetaProfile::parse("account_id=4624\nrole=1\nextra=x\n").is_err());
    }

    #[test]
    fn beta_profile_builds_complete_qkd_configuration() {
        let profile_dir =
            std::env::temp_dir().join(format!("qaxon-qkd-profile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&profile_dir);
        std::fs::create_dir_all(&profile_dir).unwrap();
        std::fs::write(profile_dir.join("profile"), "account_id=4624\nrole=2\n").unwrap();
        for file_name in [
            "account-4624-server-ca-qukaydee-com.crt",
            "sae-2.crt",
            "sae-2.key",
        ] {
            std::fs::write(profile_dir.join(file_name), b"test fixture").unwrap();
        }

        let config = QkdConfig::from_beta_profile_dir(&profile_dir).unwrap();
        assert!(
            config.simulator_only,
            "beta profile must be marked simulator-only"
        );
        assert_eq!(config.local_sae_id, "sae-2");
        assert_eq!(
            config.kme_base_url.as_str(),
            "https://kme-2.acct-4624.etsi-qkd-api.qukaydee.com/api/v1/keys"
        );
        assert_eq!(
            config.client_private_key.as_deref(),
            Some(profile_dir.join("sae-2.key").as_path())
        );

        std::fs::remove_dir_all(profile_dir).unwrap();
    }

    #[test]
    fn installed_profile_is_derived_from_the_daemon_prefix() {
        let daemon = Path::new("/tmp/qaxon_ws/install/rmw_qaxon/lib/qaxon_daemon");
        assert_eq!(
            installed_profile_dir(daemon).as_deref(),
            Some(Path::new(
                "/tmp/qaxon_ws/install/rmw_qaxon/share/rmw_qaxon/qkd"
            ))
        );
    }

    fn unique_store() -> (String, QkdKeyStore) {
        let name = format!("/qaxon_qkd_test_{}", std::process::id());
        let _ = QkdKeyStore::destroy_named(&name);
        let store = QkdKeyStore::create_named(&name, "sae-local").unwrap();
        (name, store)
    }

    #[test]
    fn shared_store_pending_activation_and_lookup() {
        let (name, store) = unique_store();
        let material = QkdKeyMaterial {
            key_id: "key-42".into(),
            key: [0x42; QKD_KEY_BYTES],
        };
        store.put(77, "sae-remote", &material, false).unwrap();
        assert!(store.find_for_daemon(77, true).is_none());
        assert!(!store.find_for_daemon(77, false).unwrap().active);
        assert!(store.activate(77, "key-42"));
        assert!(
            store.activate(77, "key-42"),
            "activating the negotiated key again must remain successful"
        );
        let active = store.find_active_by_key_id("key-42").unwrap();
        assert_eq!(active.remote_daemon_id, 77);
        assert_eq!(active.local_sae_id, "sae-local");
        assert_eq!(active.remote_sae_id, "sae-remote");
        assert_eq!(active.key, [0x42; QKD_KEY_BYTES]);
        drop(store);
        let _ = QkdKeyStore::destroy_named(&name);
    }

    #[test]
    fn shared_store_reset_is_visible_to_existing_process_mappings() {
        let name = format!("/qaxon_qkd_restart_test_{}", std::process::id());
        let _ = QkdKeyStore::destroy_named(&name);
        let daemon_store = QkdKeyStore::create_named(&name, "sae-before").unwrap();
        let process_store = QkdKeyStore::open_named(&name).unwrap();
        let old = QkdKeyMaterial {
            key_id: "old-key".into(),
            key: [0x11; QKD_KEY_BYTES],
        };
        daemon_store.put(10, "remote-before", &old, true).unwrap();
        assert!(process_store.find_for_daemon(10, true).is_some());

        daemon_store.reset("sae-after").unwrap();
        assert!(process_store.find_for_daemon(10, true).is_none());
        assert_eq!(process_store.local_sae_id().unwrap(), "sae-after");
        let new = QkdKeyMaterial {
            key_id: "new-key".into(),
            key: [0x22; QKD_KEY_BYTES],
        };
        daemon_store.put(11, "remote-after", &new, true).unwrap();
        assert_eq!(
            process_store.find_for_daemon(11, true).unwrap().key_id,
            "new-key"
        );

        drop(process_store);
        drop(daemon_store);
        let _ = QkdKeyStore::destroy_named(&name);
    }

    #[test]
    fn shared_message_cache_coordinates_one_retrieval_across_process_mappings() {
        let name = format!("/qaxon_qkd_message_test_{}", std::process::id());
        let _ = QkdKeyStore::destroy_named(&name);
        let first_process = QkdKeyStore::create_named(&name, "sae-local").unwrap();
        let second_process = QkdKeyStore::open_named(&name).unwrap();

        assert!(matches!(
            first_process
                .claim_message_key("sae-remote", "message-key-1")
                .unwrap(),
            QkdMessageKeyLookup::Claimed
        ));
        assert!(matches!(
            second_process
                .claim_message_key("sae-remote", "message-key-1")
                .unwrap(),
            QkdMessageKeyLookup::Pending
        ));

        let material = QkdKeyMaterial {
            key_id: "message-key-1".into(),
            key: [0x7a; QKD_KEY_BYTES],
        };
        first_process
            .publish_message_key("sae-remote", &material)
            .unwrap();
        let cached = match second_process
            .claim_message_key("sae-remote", "message-key-1")
            .unwrap()
        {
            QkdMessageKeyLookup::Ready(material) => material,
            _ => panic!("the second process did not receive the shared message key"),
        };
        assert_eq!(cached.key_id, "message-key-1");
        assert_eq!(cached.key, [0x7a; QKD_KEY_BYTES]);

        drop(second_process);
        drop(first_process);
        let _ = QkdKeyStore::destroy_named(&name);
    }

    #[test]
    fn message_key_claim_is_exclusive_while_another_writer_initializes() {
        let name = format!("/qaxon_qkd_claim_race_test_{}", std::process::id());
        let _ = QkdKeyStore::destroy_named(&name);
        let store = QkdKeyStore::create_named(&name, "sae-local").unwrap();

        // Simulate a concurrent ROS process that has taken ownership of the
        // slot with its PID as the claim token and already published its key
        // metadata, but has not finished the transition to PENDING yet. A
        // second claimant for the same key must wait; claiming a different
        // empty slot would leave two entries for one key and strand one of
        // them in PENDING forever.
        let sender = "sae-remote";
        let key_id = "message-key-in-flight";
        let in_flight = &store.message_entries()[0];
        in_flight
            .writer_pid
            .store(std::process::id(), Ordering::Release);
        store_atomic_bytes(&in_flight.key_id, key_id.as_bytes());
        store_atomic_bytes(&in_flight.sender_sae_id, sender.as_bytes());
        in_flight
            .key_id_len
            .store(key_id.len() as u16, Ordering::Relaxed);
        in_flight
            .sender_sae_len
            .store(sender.len() as u16, Ordering::Relaxed);
        in_flight
            .state
            .store(MESSAGE_ENTRY_EMPTY, Ordering::Release);

        let lookup = store.claim_message_key(sender, key_id).unwrap();
        assert!(
            matches!(lookup, QkdMessageKeyLookup::Pending),
            "a live in-flight claim for the same key must make other claimants wait"
        );
        let pending = store
            .message_entries()
            .iter()
            .filter(|entry| entry.state.load(Ordering::Acquire) == MESSAGE_ENTRY_PENDING)
            .count();
        assert_eq!(pending, 0, "no second slot may be claimed for the same key");

        drop(store);
        let _ = QkdKeyStore::destroy_named(&name);
    }

    #[test]
    fn message_key_claim_recovers_a_dead_writers_slot() {
        let name = format!("/qaxon_qkd_dead_claim_test_{}", std::process::id());
        let _ = QkdKeyStore::destroy_named(&name);
        let store = QkdKeyStore::create_named(&name, "sae-local").unwrap();

        let mut child = std::process::Command::new("sh")
            .arg("-c")
            .arg("exit 0")
            .spawn()
            .unwrap();
        let dead_pid = child.id();
        child.wait().unwrap();

        // A process that died between taking the owner token and publishing
        // PENDING must not wedge the cache forever.
        let entry = &store.message_entries()[0];
        entry.writer_pid.store(dead_pid, Ordering::Release);
        entry.state.store(MESSAGE_ENTRY_EMPTY, Ordering::Release);

        let lookup = store
            .claim_message_key("sae-remote", "message-key-dead-owner")
            .unwrap();
        assert!(
            matches!(lookup, QkdMessageKeyLookup::Claimed),
            "a dead claimant's slot must be reclaimed"
        );

        drop(store);
        let _ = QkdKeyStore::destroy_named(&name);
    }

    #[test]
    fn dropping_a_message_key_claim_releases_it() {
        let name = format!("/qaxon_qkd_claim_guard_test_{}", std::process::id());
        let _ = QkdKeyStore::destroy_named(&name);
        let store = QkdKeyStore::create_named(&name, "sae-local").unwrap();
        let sender = "sae-remote";
        let key_id = "message-key-guard";

        assert!(matches!(
            store.claim_message_key(sender, key_id).unwrap(),
            QkdMessageKeyLookup::Claimed
        ));
        {
            // Simulate a claimant task cancelled while its KME request is in
            // flight: the guard must release the claim on drop.
            let _claim = MessageKeyClaimGuard::new(&store, sender, key_id);
        }
        assert!(
            matches!(
                store.claim_message_key(sender, key_id).unwrap(),
                QkdMessageKeyLookup::Claimed
            ),
            "an abandoned claim must be reclaimable"
        );

        drop(store);
        let _ = QkdKeyStore::destroy_named(&name);
    }

    #[test]
    fn concurrent_claimants_never_share_one_key_retrieval() {
        let name = format!("/qaxon_qkd_concurrent_claim_test_{}", std::process::id());
        let _ = QkdKeyStore::destroy_named(&name);
        let store = Arc::new(QkdKeyStore::create_named(&name, "sae-local").unwrap());
        const THREADS: usize = 8;

        for round in 0..64 {
            let sender = "sae-remote";
            let key_id = format!("message-key-{round}");
            let barrier = Arc::new(std::sync::Barrier::new(THREADS));
            let handles: Vec<_> = (0..THREADS)
                .map(|_| {
                    let store = store.clone();
                    let barrier = barrier.clone();
                    let key_id = key_id.clone();
                    std::thread::spawn(move || {
                        barrier.wait();
                        matches!(
                            store.claim_message_key(sender, &key_id).unwrap(),
                            QkdMessageKeyLookup::Claimed
                        )
                    })
                })
                .collect();
            let claimed = handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .filter(|claimed| *claimed)
                .count();
            assert_eq!(
                claimed, 1,
                "key {key_id}: {claimed} claimants own the KME lookup"
            );

            let material = QkdKeyMaterial {
                key_id: key_id.clone(),
                key: [round as u8; QKD_KEY_BYTES],
            };
            store.publish_message_key(sender, &material).unwrap();
        }

        drop(store);
        let _ = QkdKeyStore::destroy_named(&name);
    }

    #[test]
    fn key_response_rejects_wrong_size_and_id() {
        let wrong_size = KeyResponse {
            keys: vec![KeyRecord {
                key_id: "key-a".into(),
                key: BASE64.encode([0u8; 16]),
            }],
        };
        assert!(decode_single_key(wrong_size, None)
            .unwrap_err()
            .contains("256 bits"));

        let wrong_id = KeyResponse {
            keys: vec![KeyRecord {
                key_id: "key-b".into(),
                key: BASE64.encode([0u8; 32]),
            }],
        };
        assert!(decode_single_key(wrong_id, Some("key-a"))
            .unwrap_err()
            .contains("does not match"));
    }

    #[test]
    fn key_announcement_and_ack_roundtrip() {
        let announcement = QkdKeyAnnouncement {
            daemon_id: 123,
            sae_id: "sae-a".into(),
            key_id: "key-123".into(),
        };
        let encoded = encode_key_announcement(&announcement).unwrap();
        assert_eq!(decode_key_announcement(&encoded).unwrap(), announcement);
        let ack = encode_key_ack("key-123").unwrap();
        assert_eq!(decode_key_ack(&ack).unwrap(), "key-123");
        assert!(decode_key_ack(&encode_key_error("KME unavailable"))
            .unwrap_err()
            .contains("KME unavailable"));
    }

    fn spawn_mock_kme(
        expected_requests: usize,
    ) -> (Url, Arc<Mutex<Vec<String>>>, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let captured = requests.clone();
        let handle = std::thread::spawn(move || {
            for _ in 0..expected_requests {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut request = [0u8; 4096];
                let count = stream.read(&mut request).unwrap();
                let request = String::from_utf8_lossy(&request[..count]);
                let first_line = request.lines().next().unwrap_or_default().to_string();
                captured.lock().unwrap().push(first_line.clone());
                let key_id = if first_line.contains("dec_keys") {
                    "key-dec"
                } else {
                    "key-enc"
                };
                let body = format!(
                    "{{\"keys\":[{{\"key_ID\":\"{key_id}\",\"key\":\"{}\"}}]}}",
                    BASE64.encode([0x5au8; QKD_KEY_BYTES])
                );
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                ).unwrap();
                stream.flush().unwrap();
            }
        });
        (
            Url::parse(&format!("http://{addr}/api/v1/keys")).unwrap(),
            requests,
            handle,
        )
    }

    fn spawn_fixed_mock_kme(
        expected_requests: usize,
        key_id: &'static str,
        key_byte: u8,
    ) -> (Url, Arc<Mutex<Vec<String>>>, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let captured = requests.clone();
        let handle = std::thread::spawn(move || {
            for _ in 0..expected_requests {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut request = [0u8; 4096];
                let count = stream.read(&mut request).unwrap();
                let request = String::from_utf8_lossy(&request[..count]);
                captured
                    .lock()
                    .unwrap()
                    .push(request.lines().next().unwrap_or_default().to_string());
                let body = format!(
                    "{{\"keys\":[{{\"key_ID\":\"{key_id}\",\"key\":\"{}\"}}]}}",
                    BASE64.encode([key_byte; QKD_KEY_BYTES])
                );
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                ).unwrap();
                stream.flush().unwrap();
            }
        });
        (
            Url::parse(&format!("http://{addr}/api/v1/keys")).unwrap(),
            requests,
            handle,
        )
    }

    fn test_client(base_url: Url) -> EtsiQkdClient {
        EtsiQkdClient::new(
            &(QkdConfig {
                kme_base_url: base_url,
                local_sae_id: "sae-local".into(),
                ca_certificate: None,
                client_certificate: None,
                client_private_key: None,
                request_timeout: Duration::from_secs(2),
                allow_insecure_http: true,
                simulator_only: true,
            }),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn etsi_client_uses_expected_enc_and_dec_endpoints() {
        let (base_url, requests, server) = spawn_mock_kme(2);
        let client = test_client(base_url);
        let encryption = client.get_encryption_key("sae-remote").await.unwrap();
        let decryption = client
            .get_decryption_key("sae-remote", "key-dec")
            .await
            .unwrap();
        server.join().unwrap();

        assert_eq!(encryption.key_id, "key-enc");
        assert_eq!(decryption.key_id, "key-dec");
        assert_eq!(encryption.key, [0x5a; QKD_KEY_BYTES]);
        let requests = requests.lock().unwrap();
        assert!(requests[0].starts_with("GET /api/v1/keys/sae-remote/enc_keys?number=1&size=256 "));
        assert!(requests[1].starts_with("GET /api/v1/keys/sae-remote/dec_keys?key_ID=key-dec "));
    }

    #[tokio::test]
    async fn daemon_manager_fetches_only_one_key_per_peer_session() {
        let (base_url, requests, server) = spawn_mock_kme(1);
        let name = format!("/qaxon_qkd_manager_test_{}", std::process::id());
        let _ = QkdKeyStore::destroy_named(&name);
        let manager = QkdDaemonManager {
            client: test_client(base_url),
            store: QkdKeyStore::create_named(&name, "sae-local").unwrap(),
            local_sae_id: "sae-local".into(),
            simulator_only: true,
            write_lock: Mutex::new(()),
        };

        let first = manager.prepare_outbound(88, "sae-remote").await.unwrap();
        let second = manager.prepare_outbound(88, "sae-remote").await.unwrap();
        assert_eq!(first.key_id, second.key_id);
        assert!(manager.activate_outbound(88, &first.key_id));
        assert!(manager.has_active_session(88));
        server.join().unwrap();
        assert_eq!(requests.lock().unwrap().len(), 1);

        drop(manager);
        let _ = QkdKeyStore::destroy_named(&name);
    }

    #[tokio::test]
    async fn two_daemons_negotiate_the_same_qkd_session_key() {
        let (alice_url, alice_requests, alice_server) =
            spawn_fixed_mock_kme(1, "shared-key-1", 0xa5);
        let (bob_url, bob_requests, bob_server) = spawn_fixed_mock_kme(1, "shared-key-1", 0xa5);
        let alice_name = format!("/qaxon_qkd_alice_test_{}", std::process::id());
        let bob_name = format!("/qaxon_qkd_bob_test_{}", std::process::id());
        let _ = QkdKeyStore::destroy_named(&alice_name);
        let _ = QkdKeyStore::destroy_named(&bob_name);
        let alice = QkdDaemonManager {
            client: test_client(alice_url),
            store: QkdKeyStore::create_named(&alice_name, "sae-alice").unwrap(),
            local_sae_id: "sae-alice".into(),
            simulator_only: true,
            write_lock: Mutex::new(()),
        };
        let bob = QkdDaemonManager {
            client: test_client(bob_url),
            store: QkdKeyStore::create_named(&bob_name, "sae-bob").unwrap(),
            local_sae_id: "sae-bob".into(),
            simulator_only: true,
            write_lock: Mutex::new(()),
        };

        let alice_key = alice.prepare_outbound(22, "sae-bob").await.unwrap();
        let announcement_wire = encode_key_announcement(
            &(QkdKeyAnnouncement {
                daemon_id: 11,
                sae_id: "sae-alice".into(),
                key_id: alice_key.key_id.clone(),
            }),
        )
        .unwrap();
        let announcement = decode_key_announcement(&announcement_wire).unwrap();
        bob.accept_inbound(
            announcement.daemon_id,
            &announcement.sae_id,
            &announcement.key_id,
        )
        .await
        .unwrap();
        let ack_key_id = decode_key_ack(&encode_key_ack(&announcement.key_id).unwrap()).unwrap();
        assert!(alice.activate_outbound(22, &ack_key_id));

        let alice_active = alice.store.find_for_daemon(22, true).unwrap();
        let bob_active = bob.store.find_for_daemon(11, true).unwrap();
        assert_eq!(alice_active.key_id, bob_active.key_id);
        assert_eq!(alice_active.key, bob_active.key);
        alice_server.join().unwrap();
        bob_server.join().unwrap();
        assert_eq!(alice_requests.lock().unwrap().len(), 1);
        assert_eq!(bob_requests.lock().unwrap().len(), 1);

        drop(alice);
        drop(bob);
        let _ = QkdKeyStore::destroy_named(&alice_name);
        let _ = QkdKeyStore::destroy_named(&bob_name);
    }

    #[tokio::test]
    async fn missing_kme_fails_without_installing_a_session_key() {
        let unavailable = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = unavailable.local_addr().unwrap();
        drop(unavailable);
        let name = format!("/qaxon_qkd_offline_test_{}", std::process::id());
        let _ = QkdKeyStore::destroy_named(&name);
        let manager = QkdDaemonManager {
            client: test_client(Url::parse(&format!("http://{addr}/api/v1/keys")).unwrap()),
            store: QkdKeyStore::create_named(&name, "sae-local").unwrap(),
            local_sae_id: "sae-local".into(),
            simulator_only: true,
            write_lock: Mutex::new(()),
        };

        assert!(manager.prepare_outbound(99, "sae-remote").await.is_err());
        assert!(!manager.has_active_session(99));

        drop(manager);
        let _ = QkdKeyStore::destroy_named(&name);
    }

    #[test]
    fn qkd_client_credential_fingerprint_tracks_file_changes() {
        let root =
            std::env::temp_dir().join(format!("qaxon_qkd_reload_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let ca = root.join("ca.pem");
        let cert = root.join("sae.pem");
        let key = root.join("sae.key");
        std::fs::write(&ca, b"ca-one").unwrap();
        std::fs::write(&cert, b"cert-one").unwrap();
        std::fs::write(&key, b"key-one").unwrap();
        let source = QkdClientSource {
            base_url: Url::parse("https://kme.example/api/v1/keys").unwrap(),
            local_sae_id: "sae-1".into(),
            ca_certificate: Some(ca.clone()),
            client_certificate: Some(cert.clone()),
            client_private_key: Some(key.clone()),
            request_timeout: Duration::from_secs(2),
            allow_insecure_http: false,
        };
        let first = source.fingerprint().unwrap();
        std::fs::write(&key, b"key-two").unwrap();
        let second = source.fingerprint().unwrap();
        assert_ne!(first, second);
        assert!(
            source.build_client().is_err(),
            "invalid replacement SAE credentials must fail closed on reload"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
