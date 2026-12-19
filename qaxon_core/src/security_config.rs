//! Authenticated transport credentials and SROS2 keystore permission engine.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use glob::Pattern;
use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::ocsp::{
    OcspCertId, OcspCertStatus, OcspFlag, OcspRequest, OcspResponse, OcspResponseStatus,
};
use openssl::pkcs7::{Pkcs7, Pkcs7Flags};
use openssl::pkey::{PKey, Private};
use openssl::sign::{Signer, Verifier};
use openssl::stack::Stack;
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::{CrlStatus, X509Crl, X509NameRef, X509};
use quick_xml::events::Event;
use quick_xml::Reader;
use ring::digest;
use ring::rand::SecureRandom;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    DigitallySignedStruct, DistinguishedName, Error as RustlsError, RootCertStore, SignatureScheme,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName,
    UnixTime,
};

use crate::types::AclDirection;

pub const MAX_ENCLAVE_BYTES: usize = 255;
const MAX_PERMISSION_FILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_SIGNED_FILE_BYTES: usize = 8 * 1024 * 1024;

/// SHA-256 fingerprint of a DER-encoded certificate or public key.
pub fn sha256_fingerprint(der: &[u8]) -> [u8; 32] {
    let digest = digest::digest(&digest::SHA256, der);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Stable 64-bit daemon identity derived from an authenticated certificate.
///
/// Binding the daemon id to the certificate fingerprint means a peer cannot
/// claim another host's daemon id without possessing a certificate whose
/// fingerprint maps to the same id (or forging a SHA-256 collision).
pub fn daemon_id_from_certificate_fingerprint(der: &[u8]) -> u64 {
    let fp = sha256_fingerprint(der);
    let id = u64::from_le_bytes(fp[..8].try_into().unwrap());
    if id == 0 {
        1
    } else {
        id
    }
}

/// Parse the Common Name from an X.509 DER certificate.
///
/// QAXON only needs the subject CN (SROS2 enclave / QAXON host name); a small
/// DER reader avoids pulling a full X.509 parser into the runtime dependency
/// surface.
pub fn certificate_common_name(der: &[u8]) -> Option<String> {
    fn read_tlv<'a>(data: &'a [u8], pos: &mut usize) -> Option<(u8, &'a [u8])> {
        if *pos >= data.len() {
            return None;
        }
        let tag = data[*pos];
        *pos += 1;
        if *pos >= data.len() {
            return None;
        }
        let first = data[*pos];
        *pos += 1;
        let len = if first & 0x80 == 0 {
            first as usize
        } else {
            let count = (first & 0x7f) as usize;
            if count == 0 || count > 4 || *pos + count > data.len() {
                return None;
            }
            let mut len = 0usize;
            for _ in 0..count {
                len = (len << 8) | data[*pos] as usize;
                *pos += 1;
            }
            len
        };
        if len > data.len() || *pos + len > data.len() {
            return None;
        }
        let value = &data[*pos..*pos + len];
        *pos += len;
        Some((tag, value))
    }

    fn decode_string(tag: u8, value: &[u8]) -> Option<String> {
        // UTF8String, PrintableString, IA5String, TeletexString/T61.
        if !matches!(tag, 0x0c | 0x13 | 0x16 | 0x14) {
            return None;
        }
        Some(String::from_utf8_lossy(value).trim().to_string())
    }

    let mut top = 0usize;
    let (tag, cert_body) = read_tlv(der, &mut top)?;
    if tag != 0x30 {
        return None;
    }
    let mut pos = 0usize;
    let (tag, tbs) = read_tlv(cert_body, &mut pos)?;
    if tag != 0x30 {
        return None;
    }
    let mut tbs_pos = 0usize;
    let (mut tag, _first) = read_tlv(tbs, &mut tbs_pos)?;
    if tag == 0xa0 {
        // Optional version [0] EXPLICIT.
        let (next_tag, _serial) = read_tlv(tbs, &mut tbs_pos)?;
        tag = next_tag;
    }
    if tag != 0x02 {
        return None;
    }
    // signature AlgorithmIdentifier, issuer, validity.
    for _ in 0..3 {
        let mut p = tbs_pos;
        let (next_tag, _) = read_tlv(tbs, &mut p)?;
        if next_tag != 0x30 {
            return None;
        }
        tbs_pos = p;
    }
    // subject Name.
    let (subject_tag, subject) = read_tlv(tbs, &mut tbs_pos)?;
    if subject_tag != 0x30 {
        return None;
    }
    let mut subject_pos = 0usize;
    while subject_pos < subject.len() {
        let (set_tag, set) = read_tlv(subject, &mut subject_pos)?;
        if set_tag != 0x31 {
            continue;
        }
        let mut set_pos = 0usize;
        while set_pos < set.len() {
            let (seq_tag, seq) = read_tlv(set, &mut set_pos)?;
            if seq_tag != 0x30 {
                continue;
            }
            let mut seq_pos = 0usize;
            let (oid_tag, oid) = read_tlv(seq, &mut seq_pos)?;
            if oid_tag != 0x06 || oid != [0x55, 0x04, 0x03] {
                continue;
            }
            let (val_tag, val) = read_tlv(seq, &mut seq_pos)?;
            if let Some(text) = decode_string(val_tag, val) {
                return Some(text);
            }
        }
    }
    None
}

fn parse_pins(value: &str) -> Result<Vec<[u8; 32]>, String> {
    let mut pins = Vec::new();
    for raw in value
        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .map(str::trim)
        .filter(|token| !token.is_empty())
    {
        let hex = raw.strip_prefix("sha256:").unwrap_or(raw);
        if hex.len() != 64 {
            return Err(format!(
                "invalid QAXON_TLS_PINNED_SHA256 pin '{raw}': expected 64 hex chars"
            ));
        }
        let mut pin = [0u8; 32];
        for (index, byte) in pin.iter_mut().enumerate() {
            let slice = &hex[index * 2..index * 2 + 2];
            *byte = u8::from_str_radix(slice, 16)
                .map_err(|_| format!("invalid QAXON_TLS_PINNED_SHA256 pin '{raw}'"))?;
        }
        if !pins.contains(&pin) {
            pins.push(pin);
        }
    }
    Ok(pins)
}

/// Loaded TLS material plus verification policy.
pub struct TlsCredentials {
    pub roots: Arc<RootCertStore>,
    pub root_certs_der: Vec<Vec<u8>>,
    pub cert_chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
    pub signing_key: Option<PKey<Private>>,
    pub server_name: String,
    pub pins: Vec<[u8; 32]>,
    /// DER-encoded CRLs from `QAXON_TLS_CRL_FILE`.
    pub crls: Vec<Vec<u8>>,
    /// DER-encoded stapled OCSP response for this process's certificate.
    pub ocsp_response: Vec<u8>,
    /// Reject peers that do not present a valid OCSP response.
    pub require_ocsp: bool,
    /// Fetch CRLs/OCSP responses from certificate CRL distribution points and
    /// AIA OCSP URLs, caching results and failing closed if no valid revocation
    /// material can be obtained.
    pub online_revocation: bool,
    /// SROS2 certificates carry the enclave in CN and no DNS SAN; permit a
    /// verified chain with a CN beginning `/` when normal name validation fails.
    pub allow_cn_fallback: bool,
    /// True when trust comes only from `QAXON_TLS_PINNED_SHA256` (no CA).
    pub pinned_only: bool,
}

impl TlsCredentials {
    pub fn from_env(enclave_hint: Option<&str>) -> Result<Option<Self>, String> {
        let ca_file = env_nonempty("QAXON_TLS_CA_FILE");
        let cert_file = env_nonempty("QAXON_TLS_CERT_FILE");
        let key_file = env_nonempty("QAXON_TLS_KEY_FILE");
        let pinned = env_nonempty("QAXON_TLS_PINNED_SHA256");
        let server_name =
            env_nonempty("QAXON_TLS_SERVER_NAME").unwrap_or_else(|| "qaxon".to_string());
        let keystore = env_nonempty("ROS_SECURITY_KEYSTORE");
        if let Err(error) = ServerName::try_from(server_name.clone()) {
            return Err(format!(
                "invalid QAXON_TLS_SERVER_NAME '{server_name}': {error}"
            ));
        }
        let pins = match pinned.as_deref() {
            Some(value) => {
                let pins = parse_pins(value)?;
                if pins.is_empty() {
                    return Err("QAXON_TLS_PINNED_SHA256 contains no pins".into());
                }
                Some(pins)
            }
            None => None,
        };

        let crls = env_nonempty("QAXON_TLS_CRL_FILE")
            .map(|path| load_crls(Path::new(&path)))
            .transpose()?
            .unwrap_or_default();
        let ocsp_response = env_nonempty("QAXON_TLS_OCSP_RESPONSE_FILE")
            .map(|path| load_ocsp_response(Path::new(&path)))
            .transpose()?
            .unwrap_or_default();
        let require_ocsp = env_flag("QAXON_TLS_REQUIRE_OCSP");
        let online_revocation = env_flag("QAXON_TLS_ONLINE_REVOCATION");

        if let Some(ca_path) = ca_file {
            let cert_path = cert_file.ok_or_else(|| {
                "QAXON_TLS_CERT_FILE is required when QAXON_TLS_CA_FILE is set".to_string()
            })?;
            let key_path = key_file.ok_or_else(|| {
                "QAXON_TLS_KEY_FILE is required when QAXON_TLS_CA_FILE is set".to_string()
            })?;
            let (roots, root_certs_der) = load_root_store(Path::new(&ca_path))?;
            let cert_chain = load_cert_chain(Path::new(&cert_path))?;
            let signing_key = Some(load_signing_key(Path::new(&key_path))?);
            let key = load_private_key(Path::new(&key_path))?;
            let credentials = Self {
                roots: Arc::new(roots),
                root_certs_der,
                cert_chain,
                key,
                signing_key,
                server_name,
                pins: pins.unwrap_or_default(),
                crls,
                ocsp_response,
                require_ocsp,
                online_revocation,
                allow_cn_fallback: false,
                pinned_only: false,
            };
            credentials.validate_stapled_ocsp()?;
            return Ok(Some(credentials));
        }

        if let Some(keystore_path) = keystore {
            if cert_file.is_some() || key_file.is_some() {
                return Err(
                    "QAXON_TLS_CA_FILE is required when QAXON_TLS_CERT_FILE or QAXON_TLS_KEY_FILE is set alongside ROS_SECURITY_KEYSTORE"
                        .into(),
                );
            }
            let enclave = env_nonempty("QAXON_TLS_ENCLAVE")
                .or_else(|| env_nonempty("ROS_SECURITY_ENCLAVE_OVERRIDE"))
                .or_else(|| enclave_hint.map(str::to_string))
                .unwrap_or_else(|| "/".to_string());
            validate_enclave_name(&enclave)?;
            let keystore_path = PathBuf::from(keystore_path);
            let enclave_dir = enclave_dir(&keystore_path, &enclave);
            let cert_path = enclave_dir.join("cert.pem");
            let key_path = enclave_dir.join("key.pem");
            if !cert_path.is_file() || !key_path.is_file() {
                return Err(format!(
                    "ROS_SECURITY_KEYSTORE is set but enclave '{enclave}' has no cert.pem/key.pem at {}; create it with 'ros2 security create_enclave' or set QAXON_TLS_* explicitly",
                    enclave_dir.display()
                ));
            }
            let ca_path = [
                keystore_path.join("public/identity_ca.cert.pem"),
                keystore_path.join("public/ca.cert.pem"),
            ]
            .into_iter()
            .find(|path| path.is_file())
            .ok_or_else(|| {
                format!(
                    "ROS_SECURITY_KEYSTORE {} has no public/identity_ca.cert.pem",
                    keystore_path.display()
                )
            })?;
            let (roots, root_certs_der) = load_root_store(&ca_path)?;
            let cert_chain = load_cert_chain(&cert_path)?;
            let leaf = cert_chain
                .first()
                .ok_or_else(|| format!("enclave {enclave} has no certificate"))?;
            ensure_certificate_current(leaf.as_ref())
                .map_err(|error| format!("enclave {enclave} certificate is invalid: {error}"))?;
            let common_name = certificate_common_name(leaf.as_ref())
                .ok_or_else(|| format!("enclave {enclave} certificate has no Common Name"))?;
            if normalize_enclave(&common_name) != normalize_enclave(&enclave) {
                return Err(format!(
                    "enclave certificate CN '{common_name}' does not match requested enclave {enclave}"
                ));
            }
            let signing_key_value = load_signing_key(&key_path)?;
            let certificate = X509::from_der(leaf.as_ref())
                .map_err(|error| format!("parse certificate {}: {error}", cert_path.display()))?;
            let public_key = certificate
                .public_key()
                .map_err(|error| format!("read public key of {}: {error}", cert_path.display()))?;
            if !signing_key_value.public_eq(&public_key) {
                return Err(format!(
                    "enclave {enclave} private key does not match {}",
                    cert_path.display()
                ));
            }
            let signing_key = Some(signing_key_value);
            let key = load_private_key(&key_path)?;
            let credentials = Self {
                roots: Arc::new(roots),
                root_certs_der,
                cert_chain,
                key,
                signing_key,
                server_name,
                pins: pins.unwrap_or_default(),
                crls,
                ocsp_response,
                require_ocsp,
                online_revocation,
                allow_cn_fallback: true,
                pinned_only: false,
            };
            credentials.validate_stapled_ocsp()?;
            return Ok(Some(credentials));
        }

        if let Some(pins) = pins {
            let cert_path = cert_file.ok_or_else(|| {
                "QAXON_TLS_CERT_FILE is required when QAXON_TLS_PINNED_SHA256 is set without QAXON_TLS_CA_FILE"
                    .to_string()
            })?;
            let key_path = key_file.ok_or_else(|| {
                "QAXON_TLS_KEY_FILE is required when QAXON_TLS_PINNED_SHA256 is set without QAXON_TLS_CA_FILE"
                    .to_string()
            })?;
            let roots = RootCertStore::empty();
            let cert_chain = load_cert_chain(Path::new(&cert_path))?;
            let signing_key = Some(load_signing_key(Path::new(&key_path))?);
            let key = load_private_key(Path::new(&key_path))?;
            let credentials = Self {
                roots: Arc::new(roots),
                root_certs_der: Vec::new(),
                cert_chain,
                key,
                signing_key,
                server_name,
                pins,
                crls,
                ocsp_response,
                require_ocsp,
                online_revocation,
                allow_cn_fallback: false,
                pinned_only: true,
            };
            credentials.validate_stapled_ocsp()?;
            return Ok(Some(credentials));
        }

        if cert_file.is_some() || key_file.is_some() {
            return Err(
                "QAXON_TLS_CA_FILE is required when QAXON_TLS_CERT_FILE or QAXON_TLS_KEY_FILE is set"
                    .into(),
            );
        }
        if !crls.is_empty() || !ocsp_response.is_empty() || require_ocsp || online_revocation {
            return Err(
                "QAXON_TLS_CRL_FILE, QAXON_TLS_OCSP_RESPONSE_FILE, QAXON_TLS_REQUIRE_OCSP, and QAXON_TLS_ONLINE_REVOCATION require configured TLS trust material (QAXON_TLS_CA_FILE/CERT_FILE/KEY_FILE, QAXON_TLS_PINNED_SHA256, or ROS_SECURITY_KEYSTORE)"
                    .into(),
            );
        }
        Ok(None)
    }

    /// Build a rustls server certificate verifier that enforces the configured
    /// CA, pins, and (for standard PKI) the expected SAN.
    pub fn server_verifier(
        &self,
        provider: Arc<CryptoProvider>,
    ) -> Result<Arc<dyn ServerCertVerifier>, String> {
        let inner = if self.pinned_only {
            None
        } else {
            Some(
                rustls::client::WebPkiServerVerifier::builder_with_provider(
                    self.roots.clone(),
                    provider.clone(),
                )
                .build()
                .map_err(|error| format!("build TLS server verifier: {error}"))?,
            )
        };
        let expected = ServerName::try_from(self.server_name.clone())
            .map_err(|error| format!("invalid TLS server name '{}': {error}", self.server_name))?
            .to_owned();
        Ok(Arc::new(QaxonServerVerifier {
            inner,
            roots: self.roots.clone(),
            root_certs_der: self.root_certs_der.clone(),
            provider,
            expected_name: expected,
            pins: self.pins.clone(),
            crls: self.crls.clone(),
            require_ocsp: self.require_ocsp,
            online_revocation: self.online_revocation,
            allow_cn_fallback: self.allow_cn_fallback,
        }))
    }

    /// Build a client-certificate verifier requiring a certificate signed by
    /// the configured CA (and matching any configured pin).
    pub fn client_verifier(
        &self,
        provider: Arc<CryptoProvider>,
    ) -> Result<Arc<dyn ClientCertVerifier>, String> {
        let inner: Option<Arc<dyn ClientCertVerifier>> = if self.pinned_only {
            None
        } else {
            Some(
                rustls::server::WebPkiClientVerifier::builder_with_provider(
                    self.roots.clone(),
                    provider.clone(),
                )
                .build()
                .map_err(|error| format!("build TLS client verifier: {error}"))?,
            )
        };
        Ok(Arc::new(QaxonClientVerifier {
            inner,
            root_certs_der: self.root_certs_der.clone(),
            provider,
            pins: self.pins.clone(),
            crls: self.crls.clone(),
            online_revocation: self.online_revocation,
        }))
    }

    fn validate_stapled_ocsp(&self) -> Result<(), String> {
        if self.ocsp_response.is_empty() {
            return Ok(());
        }
        let Some(leaf) = self.cert_chain.first() else {
            return Err("OCSP response configured without a certificate".into());
        };
        validate_ocsp_response(
            &self.ocsp_response,
            leaf.as_ref(),
            &self.cert_chain[1..]
                .iter()
                .map(|cert| cert.as_ref().to_vec())
                .collect::<Vec<_>>(),
            &self.root_certs_der,
        )
        .map_err(|error| format!("invalid QAXON_TLS_OCSP_RESPONSE_FILE: {error}"))
    }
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

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

const MAX_PRIVATE_KEY_FILE_BYTES: usize = 1024 * 1024;

/// Read a private key file with owner, mode, and symlink checks.
///
/// World-writable key files are always rejected. Group/world-readable or
/// writable files trigger an `insecure_key_permissions` audit event; setting
/// `QAXON_STRICT_KEY_PERMISSIONS=1` rejects them unless mode is at most `0600`.
/// This is a defense-in-depth check: processes running with the same Unix UID
/// remain outside the cryptographic isolation boundary.
fn read_private_key_bytes(path: &Path, label: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::sync::OnceLock;
    static WARNED: OnceLock<Mutex<std::collections::HashSet<PathBuf>>> = OnceLock::new();
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| format!("open {label} {}: {error}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("stat {label} {}: {error}", path.display()))?;
    if !metadata.file_type().is_file() {
        return Err(format!("{label} {} is not a regular file", path.display()));
    }
    let euid = unsafe { libc::geteuid() };
    if metadata.uid() != euid && euid != 0 {
        return Err(format!(
            "{label} {} is not owned by the current user",
            path.display()
        ));
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o002 != 0 {
        return Err(format!(
            "{label} {} is world-writable (mode {mode:04o})",
            path.display()
        ));
    }
    if mode & 0o077 != 0 {
        let detail = format!(
            "{label} {} has permissions {mode:04o}; restrict private keys to 0600",
            path.display()
        );
        if env_flag("QAXON_STRICT_KEY_PERMISSIONS") {
            return Err(format!("{detail} (QAXON_STRICT_KEY_PERMISSIONS=1)"));
        }
        let warned = WARNED.get_or_init(|| Mutex::new(std::collections::HashSet::new()));
        if warned.lock().unwrap().insert(path.to_path_buf()) {
            audit_event("insecure_key_permissions", &detail);
        }
    }
    let mut bytes = Vec::new();
    file.by_ref()
        .take((MAX_PRIVATE_KEY_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("read {label} {}: {error}", path.display()))?;
    if bytes.len() > MAX_PRIVATE_KEY_FILE_BYTES {
        return Err(format!("{label} {} is too large", path.display()));
    }
    Ok(bytes)
}

fn read_key_passphrase() -> Result<Option<Vec<u8>>, String> {
    if let Some(path) = env_nonempty("QAXON_TLS_KEY_PASSPHRASE_FILE") {
        let bytes = read_private_key_bytes(Path::new(&path), "key passphrase file")?;
        let bytes = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
        let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
        if bytes.is_empty() {
            return Err("key passphrase file is empty".into());
        }
        return Ok(Some(bytes.to_vec()));
    }
    if let Some(passphrase) = env_nonempty("QAXON_TLS_KEY_PASSPHRASE") {
        return Ok(Some(passphrase.into_bytes()));
    }
    Ok(None)
}

fn is_encrypted_private_key_pem(bytes: &[u8]) -> bool {
    let encrypted_pkcs8 = b"-----BEGIN ENCRYPTED PRIVATE KEY-----";
    let legacy_headers = b"Proc-Type: 4,ENCRYPTED";
    (bytes.len() >= encrypted_pkcs8.len()
        && bytes
            .windows(encrypted_pkcs8.len())
            .any(|window| window == encrypted_pkcs8))
        || (bytes.len() >= legacy_headers.len()
            && bytes
                .windows(legacy_headers.len())
                .any(|window| window == legacy_headers))
}

fn parse_private_key_pkey(bytes: &[u8], path: &Path) -> Result<PKey<Private>, String> {
    let passphrase = read_key_passphrase()?;
    PKey::private_key_from_pem_callback(bytes, |buf| {
        let Some(passphrase) = passphrase.as_deref() else {
            return Ok(0);
        };
        if passphrase.len() > buf.len() {
            return Ok(0);
        }
        buf[..passphrase.len()].copy_from_slice(passphrase);
        Ok(passphrase.len())
    })
    .map_err(|error| {
        format!(
            "parse private key {}: {error}; encrypted keys require QAXON_TLS_KEY_PASSPHRASE_FILE or QAXON_TLS_KEY_PASSPHRASE",
            path.display()
        )
    })
}

fn load_root_store(path: &Path) -> Result<(RootCertStore, Vec<Vec<u8>>), String> {
    let bytes = std::fs::read(path)
        .map_err(|error| format!("read CA bundle {}: {error}", path.display()))?;
    let mut roots = RootCertStore::empty();
    let mut root_certs_der = Vec::new();
    for cert in CertificateDer::pem_slice_iter(&bytes) {
        let cert =
            cert.map_err(|error| format!("parse CA certificate {}: {error}", path.display()))?;
        roots
            .add(cert.clone())
            .map_err(|error| format!("add CA certificate {}: {error}", path.display()))?;
        root_certs_der.push(cert.as_ref().to_vec());
    }
    if root_certs_der.is_empty() {
        return Err(format!(
            "CA bundle {} contains no certificates",
            path.display()
        ));
    }
    Ok((roots, root_certs_der))
}

fn load_crls(path: &Path) -> Result<Vec<Vec<u8>>, String> {
    let bytes = std::fs::read(path)
        .map_err(|error| format!("read CRL bundle {}: {error}", path.display()))?;
    let mut crls = Vec::new();
    if bytes
        .windows(b"-----BEGIN".len())
        .any(|window| window == b"-----BEGIN")
    {
        for crl in CertificateRevocationListDer::pem_slice_iter(&bytes) {
            let crl = crl.map_err(|error| format!("parse CRL {}: {error}", path.display()))?;
            X509Crl::from_der(crl.as_ref())
                .map_err(|error| format!("parse CRL {}: {error}", path.display()))?;
            crls.push(crl.as_ref().to_vec());
        }
    } else if !bytes.is_empty() {
        X509Crl::from_der(&bytes)
            .map_err(|error| format!("parse DER CRL {}: {error}", path.display()))?;
        crls.push(bytes);
    }
    if crls.is_empty() {
        return Err(format!("CRL file {} contains no CRLs", path.display()));
    }
    Ok(crls)
}

fn load_ocsp_response(path: &Path) -> Result<Vec<u8>, String> {
    let bytes = std::fs::read(path)
        .map_err(|error| format!("read OCSP response {}: {error}", path.display()))?;
    if bytes.is_empty() {
        return Err(format!("OCSP response {} is empty", path.display()));
    }
    Ok(bytes)
}

fn load_signing_key(path: &Path) -> Result<PKey<Private>, String> {
    let bytes = read_private_key_bytes(path, "private key")?;
    parse_private_key_pkey(&bytes, path)
}

fn load_cert_chain(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let bytes = std::fs::read(path)
        .map_err(|error| format!("read certificate {}: {error}", path.display()))?;
    let mut chain = Vec::new();
    for cert in CertificateDer::pem_slice_iter(&bytes) {
        chain.push(cert.map_err(|error| format!("parse certificate {}: {error}", path.display()))?);
    }
    if chain.is_empty() {
        return Err(format!(
            "certificate file {} contains no certificates",
            path.display()
        ));
    }
    Ok(chain)
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    let bytes = read_private_key_bytes(path, "private key")?;
    let pkey = parse_private_key_pkey(&bytes, path)?;
    let der = pkey
        .private_key_to_pkcs8()
        .map_err(|error| format!("encode private key {} as PKCS#8: {error}", path.display()))?;
    Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)))
}

fn x509_name_der(name: &X509NameRef) -> Result<Vec<u8>, String> {
    name.to_der()
        .map_err(|error| format!("encode X.509 name: {error}"))
}

fn check_crls_for_chain(
    leaf_der: &[u8],
    intermediates: &[CertificateDer<'_>],
    roots_der: &[Vec<u8>],
    crls: &[Vec<u8>],
) -> Result<(), String> {
    if crls.is_empty() {
        return Ok(());
    }
    let mut parsed_crls = Vec::with_capacity(crls.len());
    for crl in crls {
        parsed_crls.push(
            X509Crl::from_der(crl).map_err(|error| format!("parse configured CRL: {error}"))?,
        );
    }
    let now = Asn1Time::days_from_now(0).map_err(|error| format!("read current time: {error}"))?;
    let mut current =
        X509::from_der(leaf_der).map_err(|error| format!("parse leaf certificate: {error}"))?;
    let mut candidates: Vec<X509> = Vec::new();
    for der in roots_der {
        candidates.push(
            X509::from_der(der).map_err(|error| format!("parse chain certificate: {error}"))?,
        );
    }
    for cert in intermediates {
        candidates.push(
            X509::from_der(cert.as_ref())
                .map_err(|error| format!("parse chain certificate: {error}"))?,
        );
    }
    let root_ders: Vec<Vec<u8>> = roots_der.to_vec();
    for depth in 0..16 {
        let current_der = current
            .to_der()
            .map_err(|error| format!("encode certificate: {error}"))?;
        if root_ders.iter().any(|root| root == &current_der) && depth > 0 {
            return Ok(());
        }
        let issuer_name = x509_name_der(current.issuer_name())?;
        let subject_name = x509_name_der(current.subject_name())?;
        let self_signed = issuer_name == subject_name;
        let issuer = if self_signed {
            current.clone()
        } else {
            candidates
                .iter()
                .find(|candidate| {
                    x509_name_der(candidate.subject_name()).is_ok_and(|name| name == issuer_name)
                })
                .cloned()
                .ok_or_else(|| {
                    format!("no issuer certificate available for CRL check at depth {depth}")
                })?
        };
        let issuer_key = issuer
            .public_key()
            .map_err(|error| format!("read issuer public key: {error}"))?;
        let issuer_name_der = x509_name_der(issuer.subject_name())?;
        let mut covering = 0usize;
        for crl in &parsed_crls {
            if x509_name_der(crl.issuer_name())? != issuer_name_der {
                continue;
            }
            if !crl
                .verify(&issuer_key)
                .map_err(|error| format!("verify CRL signature: {error}"))?
            {
                continue;
            }
            if crl
                .last_update()
                .compare(&now)
                .map_err(|error| format!("compare CRL lastUpdate: {error}"))?
                == std::cmp::Ordering::Greater
            {
                continue;
            }
            let Some(next_update) = crl.next_update() else {
                return Err("CRL has no nextUpdate".into());
            };
            if next_update
                .compare(&now)
                .map_err(|error| format!("compare CRL nextUpdate: {error}"))?
                == std::cmp::Ordering::Less
            {
                return Err("CRL has expired".into());
            }
            covering += 1;
            if matches!(crl.get_by_cert(&current), CrlStatus::Revoked(_)) {
                return Err("peer certificate is revoked by configured CRL".into());
            }
        }
        if covering == 0 {
            return Err(format!("no valid CRL covers certificate at depth {depth}"));
        }
        let issuer_der = issuer
            .to_der()
            .map_err(|error| format!("encode issuer certificate: {error}"))?;
        if self_signed
            || root_ders
                .iter()
                .any(|root| root.as_slice() == issuer_der.as_slice())
        {
            return Ok(());
        }
        current = issuer;
    }
    Err("certificate chain too deep for CRL check".into())
}

fn validate_ocsp_response(
    response_der: &[u8],
    leaf_der: &[u8],
    intermediates: &[Vec<u8>],
    roots_der: &[Vec<u8>],
) -> Result<(), String> {
    let response = OcspResponse::from_der(response_der)
        .map_err(|error| format!("parse OCSP response: {error}"))?;
    if response.status() != OcspResponseStatus::SUCCESSFUL {
        return Err("OCSP response status is not successful".into());
    }
    let basic = response
        .basic()
        .map_err(|error| format!("read OCSP basic response: {error}"))?;
    let leaf =
        X509::from_der(leaf_der).map_err(|error| format!("parse leaf certificate: {error}"))?;
    let mut candidates: Vec<X509> = Vec::new();
    for der in intermediates.iter().chain(roots_der.iter()) {
        candidates.push(
            X509::from_der(der).map_err(|error| format!("parse issuer certificate: {error}"))?,
        );
    }
    let issuer_name = x509_name_der(leaf.issuer_name())?;
    let leaf_subject = x509_name_der(leaf.subject_name())?;
    let issuer = if issuer_name == leaf_subject {
        leaf.clone()
    } else {
        candidates
            .iter()
            .find(|candidate| {
                x509_name_der(candidate.subject_name()).is_ok_and(|name| name == issuer_name)
            })
            .cloned()
            .ok_or_else(|| "no issuer certificate available for OCSP validation".to_string())?
    };
    let mut certs = Stack::new().map_err(|error| format!("create OCSP cert stack: {error}"))?;
    for candidate in &candidates {
        let _ = certs.push(candidate.clone());
    }
    let _ = certs.push(issuer.clone());
    let mut store_builder =
        X509StoreBuilder::new().map_err(|error| format!("create OCSP store: {error}"))?;
    for root in roots_der {
        let cert =
            X509::from_der(root).map_err(|error| format!("parse root certificate: {error}"))?;
        let _ = store_builder.add_cert(cert);
    }
    if roots_der.is_empty() {
        let _ = store_builder.add_cert(issuer.clone());
    }
    let store = store_builder.build();
    basic
        .verify(&certs, &store, OcspFlag::empty())
        .map_err(|error| format!("verify OCSP response signature: {error}"))?;
    let mut status = None;
    for digest in [MessageDigest::sha1(), MessageDigest::sha256()] {
        let id = OcspCertId::from_cert(digest, &leaf, &issuer)
            .map_err(|error| format!("create OCSP certificate id: {error}"))?;
        if let Some(found) = basic.find_status(&id) {
            status = Some(found);
            break;
        }
    }
    let status =
        status.ok_or_else(|| "OCSP response has no status for the peer certificate".to_string())?;
    match status.status {
        OcspCertStatus::GOOD => {}
        OcspCertStatus::REVOKED => {
            return Err("peer certificate is revoked by OCSP response".into())
        }
        _ => return Err("OCSP response certificate status is unknown".into()),
    }
    if status.next_update().is_none() {
        return Err("OCSP response has no nextUpdate".into());
    }
    status
        .check_validity(300, Some(24 * 60 * 60))
        .map_err(|error| format!("OCSP response validity check failed: {error}"))?;
    Ok(())
}

const MAX_REVOCATION_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Clone)]
struct CachedRevocationFetch {
    fetched: Instant,
    result: Result<Vec<u8>, String>,
}

fn revocation_fetch_cache() -> &'static Mutex<HashMap<String, CachedRevocationFetch>> {
    static CACHE: std::sync::OnceLock<Mutex<HashMap<String, CachedRevocationFetch>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn revocation_cache_ttl() -> Duration {
    let secs = std::env::var("QAXON_TLS_REVOCATION_CACHE_SECS")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(300)
        .clamp(0, 86_400);
    Duration::from_secs(secs)
}

fn fetch_revocation_url(url: &str, request_body: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let url = url.to_string();
    let request_body = request_body.map(|body| body.to_vec());
    let worker = std::thread::Builder::new()
        .name("qaxon-revocation-fetch".into())
        .spawn(move || -> Result<Vec<u8>, String> {
            crate::quic_transport::install_quic_crypto();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|error| format!("create revocation fetch runtime: {error}"))?;
            runtime.block_on(async move {
                let client = reqwest::Client::builder()
                    .timeout(Duration::from_secs(5))
                    .connect_timeout(Duration::from_secs(2))
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .map_err(|error| format!("create revocation HTTP client: {error}"))?;
                let response = if let Some(body) = request_body {
                    client
                        .post(&url)
                        .header(reqwest::header::CONTENT_TYPE, "application/ocsp-request")
                        .header(reqwest::header::ACCEPT, "application/ocsp-response")
                        .body(body)
                        .send()
                        .await
                } else {
                    client
                        .get(&url)
                        .header(
                            reqwest::header::ACCEPT,
                            "application/pkix-crl, application/x-pem-file, */*",
                        )
                        .send()
                        .await
                }
                .map_err(|error| format!("fetch {url}: {error}"))?;
                let status = response.status();
                if !status.is_success() {
                    return Err(format!("fetch {url}: HTTP {status}"));
                }
                let bytes = response
                    .bytes()
                    .await
                    .map_err(|error| format!("read revocation response {url}: {error}"))?;
                if bytes.len() > MAX_REVOCATION_RESPONSE_BYTES {
                    return Err(format!(
                        "revocation response from {url} exceeds {MAX_REVOCATION_RESPONSE_BYTES} bytes"
                    ));
                }
                Ok(bytes.to_vec())
            })
        })
        .map_err(|error| format!("spawn revocation fetch worker: {error}"))?;
    worker
        .join()
        .map_err(|_| "revocation fetch worker panicked".to_string())?
}

fn fetch_revocation_cached(url: &str, request_body: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let ttl = revocation_cache_ttl();
    let key = match request_body {
        Some(body) => format!("ocsp:{}:{:02x?}", url, sha256_fingerprint(body)),
        None => format!("crl:{url}"),
    };
    if !ttl.is_zero() {
        let cache = revocation_fetch_cache().lock().unwrap();
        if let Some(entry) = cache.get(&key) {
            if entry.fetched.elapsed() < ttl {
                return entry.result.clone();
            }
        }
    }
    let result = fetch_revocation_url(url, request_body);
    if !ttl.is_zero() {
        revocation_fetch_cache().lock().unwrap().insert(
            key,
            CachedRevocationFetch {
                fetched: Instant::now(),
                result: result.clone(),
            },
        );
    }
    result
}

fn parse_crl_bundle(bytes: &[u8], source: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut crls = Vec::new();
    if bytes
        .windows(b"-----BEGIN".len())
        .any(|window| window == b"-----BEGIN")
    {
        for crl in CertificateRevocationListDer::pem_slice_iter(bytes) {
            let crl = crl.map_err(|error| format!("parse CRL from {source}: {error}"))?;
            X509Crl::from_der(crl.as_ref())
                .map_err(|error| format!("parse CRL from {source}: {error}"))?;
            crls.push(crl.as_ref().to_vec());
        }
    } else if !bytes.is_empty() {
        X509Crl::from_der(bytes)
            .map_err(|error| format!("parse DER CRL from {source}: {error}"))?;
        crls.push(bytes.to_vec());
    }
    if crls.is_empty() {
        return Err(format!(
            "revocation response from {source} contains no CRLs"
        ));
    }
    Ok(crls)
}

fn certificate_crl_urls(cert_der: &[u8]) -> Vec<String> {
    let Ok(cert) = X509::from_der(cert_der) else {
        return Vec::new();
    };
    let Some(points) = cert.crl_distribution_points() else {
        return Vec::new();
    };
    let mut urls = Vec::new();
    for point in points {
        let Some(name) = point.distpoint() else {
            continue;
        };
        let Some(fullname) = name.fullname() else {
            continue;
        };
        for general_name in fullname {
            let Some(uri) = general_name.uri() else {
                continue;
            };
            if (uri.starts_with("http://") || uri.starts_with("https://"))
                && !urls.iter().any(|existing| existing == uri)
            {
                urls.push(uri.to_string());
            }
        }
    }
    urls
}

fn online_crls_for_chain(
    leaf_der: &[u8],
    intermediates: &[Vec<u8>],
) -> Result<Vec<Vec<u8>>, String> {
    let mut urls = certificate_crl_urls(leaf_der);
    for cert in intermediates {
        for url in certificate_crl_urls(cert) {
            if !urls.contains(&url) {
                urls.push(url);
            }
        }
    }
    if urls.is_empty() {
        return Ok(Vec::new());
    }
    let mut crls = Vec::new();
    let mut errors = Vec::new();
    for url in urls {
        match fetch_revocation_cached(&url, None).and_then(|bytes| parse_crl_bundle(&bytes, &url)) {
            Ok(mut fetched) => crls.append(&mut fetched),
            Err(error) => errors.push(error),
        }
    }
    if crls.is_empty() && !errors.is_empty() {
        return Err(errors.join("; "));
    }
    Ok(crls)
}

fn issuer_for_certificate(
    cert: &X509,
    intermediates: &[Vec<u8>],
    roots_der: &[Vec<u8>],
) -> Result<X509, String> {
    let issuer_name = x509_name_der(cert.issuer_name())?;
    if issuer_name == x509_name_der(cert.subject_name())? {
        return Ok(cert.clone());
    }
    for der in intermediates.iter().chain(roots_der.iter()) {
        let candidate = X509::from_der(der)
            .map_err(|error| format!("parse issuer certificate for OCSP: {error}"))?;
        if x509_name_der(candidate.subject_name())? == issuer_name {
            return Ok(candidate);
        }
    }
    Err("no issuer certificate available for online OCSP request".into())
}

fn online_ocsp_for_cert(
    leaf_der: &[u8],
    intermediates: &[Vec<u8>],
    roots_der: &[Vec<u8>],
) -> Result<Option<Vec<u8>>, String> {
    let leaf = X509::from_der(leaf_der)
        .map_err(|error| format!("parse leaf certificate for OCSP: {error}"))?;
    let urls: Vec<String> = match leaf.ocsp_responders() {
        Ok(responders) => responders
            .iter()
            .map(|url| url.to_string())
            .filter(|url| url.starts_with("http://") || url.starts_with("https://"))
            .collect(),
        Err(_) => Vec::new(),
    };
    if urls.is_empty() {
        return Ok(None);
    }
    let issuer = issuer_for_certificate(&leaf, intermediates, roots_der)?;
    let mut errors = Vec::new();
    for digest in [MessageDigest::sha1(), MessageDigest::sha256()] {
        let mut request =
            OcspRequest::new().map_err(|error| format!("create OCSP request: {error}"))?;
        let cert_id = OcspCertId::from_cert(digest, &leaf, &issuer)
            .map_err(|error| format!("create OCSP certificate id: {error}"))?;
        request
            .add_id(cert_id)
            .map_err(|error| format!("add OCSP certificate id: {error}"))?;
        let request_der = request
            .to_der()
            .map_err(|error| format!("encode OCSP request: {error}"))?;
        for url in &urls {
            match fetch_revocation_cached(url, Some(&request_der)) {
                Ok(response) => {
                    match validate_ocsp_response(&response, leaf_der, intermediates, roots_der) {
                        Ok(()) => return Ok(Some(response)),
                        Err(error) => errors.push(format!("{url}: {error}")),
                    }
                }
                Err(error) => errors.push(format!("{url}: {error}")),
            }
        }
    }
    if errors.is_empty() {
        Ok(None)
    } else {
        Err(errors.join("; "))
    }
}

fn verify_revocation_material(
    configured_crls: &[Vec<u8>],
    online_revocation: bool,
    require_ocsp: bool,
    stapled_ocsp: &[u8],
    leaf_der: &[u8],
    intermediates: &[CertificateDer<'_>],
    roots_der: &[Vec<u8>],
) -> Result<(), String> {
    if require_ocsp && stapled_ocsp.is_empty() {
        return Err("peer did not present a required OCSP response".into());
    }
    let intermediate_ders: Vec<Vec<u8>> = intermediates
        .iter()
        .map(|cert| cert.as_ref().to_vec())
        .collect();
    let mut crls = configured_crls.to_vec();
    let mut online_errors = Vec::new();
    if online_revocation {
        match online_crls_for_chain(leaf_der, &intermediate_ders) {
            Ok(fetched) => crls.extend(fetched),
            Err(error) => online_errors.push(format!("CRL fetch: {error}")),
        }
    }
    let mut crl_ok = false;
    if !crls.is_empty() {
        check_crls_for_chain(leaf_der, intermediates, roots_der, &crls)?;
        crl_ok = true;
    }
    let mut ocsp_ok = false;
    if !stapled_ocsp.is_empty() {
        validate_ocsp_response(stapled_ocsp, leaf_der, &intermediate_ders, roots_der)?;
        ocsp_ok = true;
    }
    if online_revocation && !crl_ok && !ocsp_ok {
        match online_ocsp_for_cert(leaf_der, &intermediate_ders, roots_der) {
            Ok(Some(_)) => ocsp_ok = true,
            Ok(None) => {}
            Err(error) => online_errors.push(format!("OCSP fetch: {error}")),
        }
    }
    if online_revocation && !crl_ok && !ocsp_ok {
        let detail = if online_errors.is_empty() {
            "no CRL distribution point or OCSP responder produced usable revocation material"
                .to_string()
        } else {
            online_errors.join("; ")
        };
        return Err(format!("online revocation failed: {detail}"));
    }
    Ok(())
}

fn ensure_certificate_current(der: &[u8]) -> Result<(), String> {
    let cert = X509::from_der(der).map_err(|error| format!("parse certificate: {error}"))?;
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

#[derive(Debug)]
struct QaxonServerVerifier {
    inner: Option<Arc<rustls::client::WebPkiServerVerifier>>,
    roots: Arc<RootCertStore>,
    root_certs_der: Vec<Vec<u8>>,
    provider: Arc<CryptoProvider>,
    expected_name: ServerName<'static>,
    pins: Vec<[u8; 32]>,
    crls: Vec<Vec<u8>>,
    require_ocsp: bool,
    online_revocation: bool,
    allow_cn_fallback: bool,
}

impl ServerCertVerifier for QaxonServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        if self.pins.is_empty() && self.inner.is_none() {
            return Err(RustlsError::General(
                "pinned-only TLS verifier has no pins configured".into(),
            ));
        }
        if !self.pins.is_empty() {
            let fingerprint = sha256_fingerprint(end_entity.as_ref());
            if !self.pins.contains(&fingerprint) {
                return Err(RustlsError::General(
                    "pinned peer certificate fingerprint mismatch".into(),
                ));
            }
        }
        let Some(inner) = self.inner.as_ref() else {
            ensure_certificate_current(end_entity.as_ref()).map_err(RustlsError::General)?;
            self.verify_revocation(end_entity.as_ref(), intermediates, ocsp_response)
                .map_err(RustlsError::General)?;
            return Ok(ServerCertVerified::assertion());
        };
        if server_name != &self.expected_name {
            return Err(RustlsError::General(format!(
                "server name mismatch: expected {:?}, got {server_name:?}",
                self.expected_name
            )));
        }
        let verified = match inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(verified) => verified,
            Err(_error)
                if self.allow_cn_fallback
                    && certificate_common_name(end_entity.as_ref())
                        .is_some_and(|cn| cn.starts_with('/')) =>
            {
                let cert = webpki::EndEntityCert::try_from(end_entity).map_err(|err| {
                    RustlsError::General(format!("invalid peer certificate: {err:?}"))
                })?;
                cert.verify_for_usage(
                    self.provider.signature_verification_algorithms.all,
                    &self.roots.roots,
                    intermediates,
                    now,
                    webpki::KeyUsage::server_auth(),
                    None,
                    None,
                )
                .map_err(|err| {
                    RustlsError::General(format!("SROS2 certificate chain rejected: {err:?}"))
                })?;
                ServerCertVerified::assertion()
            }
            Err(error) => return Err(error),
        };
        self.verify_revocation(end_entity.as_ref(), intermediates, ocsp_response)
            .map_err(RustlsError::General)?;
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        match self.inner.as_ref() {
            Some(inner) => inner.verify_tls12_signature(message, cert, dss),
            None => rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            ),
        }
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        match self.inner.as_ref() {
            Some(inner) => inner.verify_tls13_signature(message, cert, dss),
            None => rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            ),
        }
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        match self.inner.as_ref() {
            Some(inner) => inner.supported_verify_schemes(),
            None => self
                .provider
                .signature_verification_algorithms
                .supported_schemes(),
        }
    }
}

impl QaxonServerVerifier {
    fn verify_revocation(
        &self,
        leaf_der: &[u8],
        intermediates: &[CertificateDer<'_>],
        ocsp_response: &[u8],
    ) -> Result<(), String> {
        verify_revocation_material(
            &self.crls,
            self.online_revocation,
            self.require_ocsp,
            ocsp_response,
            leaf_der,
            intermediates,
            &self.root_certs_der,
        )
    }
}

#[derive(Debug)]
struct QaxonClientVerifier {
    inner: Option<Arc<dyn ClientCertVerifier>>,
    root_certs_der: Vec<Vec<u8>>,
    provider: Arc<CryptoProvider>,
    pins: Vec<[u8; 32]>,
    crls: Vec<Vec<u8>>,
    online_revocation: bool,
}

impl ClientCertVerifier for QaxonClientVerifier {
    fn offer_client_auth(&self) -> bool {
        self.inner
            .as_ref()
            .map(|inner| inner.offer_client_auth())
            .unwrap_or(true)
    }

    fn client_auth_mandatory(&self) -> bool {
        self.inner
            .as_ref()
            .map(|inner| inner.client_auth_mandatory())
            .unwrap_or(true)
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner
            .as_ref()
            .map(|inner| inner.root_hint_subjects())
            .unwrap_or(&[])
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, RustlsError> {
        if self.pins.is_empty() && self.inner.is_none() {
            return Err(RustlsError::General(
                "pinned-only TLS verifier has no pins configured".into(),
            ));
        }
        if !self.pins.is_empty() {
            let fingerprint = sha256_fingerprint(end_entity.as_ref());
            if !self.pins.contains(&fingerprint) {
                return Err(RustlsError::General(
                    "pinned client certificate fingerprint mismatch".into(),
                ));
            }
        }
        let verified = match self.inner.as_ref() {
            Some(inner) => inner.verify_client_cert(end_entity, intermediates, now)?,
            None => {
                ensure_certificate_current(end_entity.as_ref()).map_err(RustlsError::General)?;
                ClientCertVerified::assertion()
            }
        };
        verify_revocation_material(
            &self.crls,
            self.online_revocation,
            false,
            &[],
            end_entity.as_ref(),
            intermediates,
            &self.root_certs_der,
        )
        .map_err(RustlsError::General)?;
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        match self.inner.as_ref() {
            Some(inner) => inner.verify_tls12_signature(message, cert, dss),
            None => rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            ),
        }
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        match self.inner.as_ref() {
            Some(inner) => inner.verify_tls13_signature(message, cert, dss),
            None => rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            ),
        }
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        match self.inner.as_ref() {
            Some(inner) => inner.supported_verify_schemes(),
            None => self
                .provider
                .signature_verification_algorithms
                .supported_schemes(),
        }
    }
}

/// Return the configured peer certificate fingerprint, if predictable for the
/// current process. Used to bind a daemon id to its TLS certificate.
pub fn local_daemon_id_from_tls(enclave_hint: Option<&str>) -> Result<Option<u64>, String> {
    let Some(credentials) = TlsCredentials::from_env(enclave_hint)? else {
        return Ok(None);
    };
    Ok(credentials
        .cert_chain
        .first()
        .map(|cert| daemon_id_from_certificate_fingerprint(cert.as_ref())))
}

/// Return the expected TLS server name (defaults to `qaxon`).
pub fn tls_server_name() -> String {
    env_nonempty("QAXON_TLS_SERVER_NAME").unwrap_or_else(|| "qaxon".to_string())
}

/// Compute a fingerprint of the configured TLS trust material and its source
/// files (metadata plus configuration strings). Used to reload server-side
/// credentials at runtime when CA, certificates, keys, CRLs, or OCSP staples
/// change. Returns `None` when no TLS material is configured.
pub fn tls_source_fingerprint(enclave_hint: Option<&str>) -> Result<Option<[u8; 32]>, String> {
    const NAMES: &[&str] = &[
        "QAXON_TLS_CA_FILE",
        "QAXON_TLS_CERT_FILE",
        "QAXON_TLS_KEY_FILE",
        "QAXON_TLS_PINNED_SHA256",
        "QAXON_TLS_SERVER_NAME",
        "QAXON_TLS_CRL_FILE",
        "QAXON_TLS_OCSP_RESPONSE_FILE",
        "QAXON_TLS_REQUIRE_OCSP",
        "QAXON_TLS_ONLINE_REVOCATION",
        "QAXON_TLS_HELLO_LEGACY_COMPAT",
        "QAXON_TLS_KEY_PASSPHRASE",
        "QAXON_TLS_KEY_PASSPHRASE_FILE",
        "QAXON_TLS_ENCLAVE",
        "ROS_SECURITY_KEYSTORE",
        "ROS_SECURITY_ENCLAVE_OVERRIDE",
    ];
    let mut any = false;
    for name in NAMES {
        if !std::env::var(name)
            .map(|v| v.trim().is_empty())
            .unwrap_or(true)
        {
            any = true;
        }
    }
    if !any {
        return Ok(None);
    }
    let mut context = digest::Context::new(&digest::SHA256);
    for name in NAMES {
        context.update(name.as_bytes());
        context.update(b"=");
        if let Ok(value) = std::env::var(name) {
            context.update(value.as_bytes());
        }
        context.update(b"\0");
    }
    fn add_file(context: &mut digest::Context, path: &Path) {
        context.update(b"file:");
        context.update(path.to_string_lossy().as_bytes());
        match std::fs::read(path) {
            Ok(bytes) => {
                context.update(b":present:");
                context.update(&(bytes.len() as u64).to_le_bytes());
                context.update(&sha256_fingerprint(&bytes));
            }
            Err(_) => context.update(b":missing:"),
        }
    }
    if let Some(path) = env_nonempty("QAXON_TLS_CA_FILE") {
        add_file(&mut context, Path::new(&path));
    }
    if let Some(path) = env_nonempty("QAXON_TLS_CERT_FILE") {
        add_file(&mut context, Path::new(&path));
    }
    if let Some(path) = env_nonempty("QAXON_TLS_KEY_FILE") {
        add_file(&mut context, Path::new(&path));
    }
    if let Some(path) = env_nonempty("QAXON_TLS_CRL_FILE") {
        add_file(&mut context, Path::new(&path));
    }
    if let Some(path) = env_nonempty("QAXON_TLS_OCSP_RESPONSE_FILE") {
        add_file(&mut context, Path::new(&path));
    }
    if let Some(path) = env_nonempty("QAXON_TLS_KEY_PASSPHRASE_FILE") {
        add_file(&mut context, Path::new(&path));
    }
    if let Some(keystore) = env_nonempty("ROS_SECURITY_KEYSTORE") {
        let enclave = env_nonempty("QAXON_TLS_ENCLAVE")
            .or_else(|| env_nonempty("ROS_SECURITY_ENCLAVE_OVERRIDE"))
            .or_else(|| enclave_hint.map(str::to_string))
            .unwrap_or_else(|| "/".to_string());
        let keystore_path = Path::new(&keystore);
        let dir = enclave_dir(keystore_path, &enclave);
        add_file(&mut context, &dir.join("cert.pem"));
        add_file(&mut context, &dir.join("key.pem"));
        for candidate in [
            keystore_path.join("public/identity_ca.cert.pem"),
            keystore_path.join("public/ca.cert.pem"),
            keystore_path.join("public/permissions_ca.cert.pem"),
        ] {
            if candidate.exists() {
                add_file(&mut context, &candidate);
            }
        }
    }
    let result = context.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(result.as_ref());
    Ok(Some(out))
}

/// Sign a discovery HELLO payload with the configured TLS identity. Returns
/// `None` when no TLS identity is configured.
pub fn tls_hello_auth_payload(base: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let Some(credentials) = TlsCredentials::from_env(None)? else {
        return Ok(None);
    };
    let signing_key = credentials
        .signing_key
        .as_ref()
        .ok_or_else(|| "TLS HELLO signing key is unavailable".to_string())?;
    if credentials.cert_chain.is_empty() || credentials.cert_chain.len() > 8 {
        return Err("unexpected TLS certificate chain length for HELLO signing".into());
    }
    let mut signer = Signer::new(MessageDigest::sha256(), signing_key)
        .map_err(|error| format!("create HELLO signer: {error}"))?;
    signer
        .update(base)
        .map_err(|error| format!("sign HELLO: {error}"))?;
    let signature = signer
        .sign_to_vec()
        .map_err(|error| format!("sign HELLO: {error}"))?;
    if signature.len() > u16::MAX as usize {
        return Err("HELLO signature too large".into());
    }
    let mut payload = Vec::new();
    // Kind 1 is the legacy certificate+signature envelope; kind 3 appends a
    // DER OCSP staple after the signature so OCSP-required peers can enforce
    // revocation on discovery HELLOs as well as TLS handshakes.
    // QAXON_TLS_HELLO_LEGACY_COMPAT=1 keeps kind 1 for mixed-version fleets
    // whose older peers reject the newer kind-3 envelope.
    let include_ocsp =
        !credentials.ocsp_response.is_empty() && !env_flag("QAXON_TLS_HELLO_LEGACY_COMPAT");
    payload.push(if include_ocsp { 3u8 } else { 1u8 });
    payload.extend_from_slice(&(credentials.cert_chain.len() as u16).to_le_bytes());
    for cert in &credentials.cert_chain {
        let der = cert.as_ref();
        if der.len() > u16::MAX as usize {
            return Err("HELLO certificate too large".into());
        }
        payload.extend_from_slice(&(der.len() as u16).to_le_bytes());
        payload.extend_from_slice(der);
    }
    payload.extend_from_slice(&(signature.len() as u16).to_le_bytes());
    payload.extend_from_slice(&signature);
    if include_ocsp {
        if credentials.ocsp_response.len() > u16::MAX as usize {
            return Err("HELLO OCSP response too large".into());
        }
        payload.extend_from_slice(&(credentials.ocsp_response.len() as u16).to_le_bytes());
        payload.extend_from_slice(&credentials.ocsp_response);
    }
    if payload.len() > u16::MAX as usize {
        return Err("HELLO authentication payload too large".into());
    }
    Ok(Some(payload))
}

/// Verify a TLS-signed HELLO against the configured trust anchors, pins, CRLs,
/// and certificate-derived daemon identity.
pub fn verify_tls_hello_auth(
    base: &[u8],
    certificate_chain: &[Vec<u8>],
    signature: &[u8],
    ocsp_response: &[u8],
    expected_daemon_id: u64,
) -> Result<(), String> {
    let Some(credentials) = TlsCredentials::from_env(None)? else {
        return Err("signed HELLO received without configured TLS trust".into());
    };
    let leaf = certificate_chain
        .first()
        .ok_or_else(|| "v1 signed HELLO has no certificate".to_string())?;
    if daemon_id_from_certificate_fingerprint(leaf) != expected_daemon_id {
        return Err("HELLO certificate fingerprint does not match claimed daemon id".into());
    }
    if !credentials.pins.is_empty() && !credentials.pins.contains(&sha256_fingerprint(leaf)) {
        return Err("HELLO certificate does not match QAXON_TLS_PINNED_SHA256".into());
    }
    ensure_certificate_current(leaf)?;
    let intermediates: Vec<CertificateDer<'static>> = certificate_chain[1..]
        .iter()
        .map(|cert| CertificateDer::from(cert.clone()))
        .collect();
    if !credentials.pinned_only {
        let leaf_der = CertificateDer::from(leaf.clone());
        let cert = webpki::EndEntityCert::try_from(&leaf_der)
            .map_err(|error| format!("invalid HELLO certificate: {error:?}"))?;
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        cert.verify_for_usage(
            provider.signature_verification_algorithms.all,
            &credentials.roots.roots,
            &intermediates,
            UnixTime::now(),
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(|error| format!("HELLO certificate chain rejected: {error:?}"))?;
    }
    verify_revocation_material(
        &credentials.crls,
        credentials.online_revocation,
        credentials.require_ocsp,
        ocsp_response,
        leaf,
        &intermediates,
        &credentials.root_certs_der,
    )?;
    let cert = X509::from_der(leaf).map_err(|error| format!("parse HELLO certificate: {error}"))?;
    let public_key = cert
        .public_key()
        .map_err(|error| format!("read HELLO certificate key: {error}"))?;
    let mut verifier = Verifier::new(MessageDigest::sha256(), &public_key)
        .map_err(|error| format!("create HELLO verifier: {error}"))?;
    verifier
        .update(base)
        .map_err(|error| format!("verify HELLO: {error}"))?;
    if !verifier
        .verify(signature)
        .map_err(|error| format!("verify HELLO: {error}"))?
    {
        return Err("invalid HELLO signature".into());
    }
    Ok(())
}

/// Reload a QUIC server endpoint's certificate/CA/CRL/OCSP configuration when
/// the TLS source files change. Returns whether a reload occurred. On a
/// malformed or removed TLS configuration new connections are disabled
/// fail-closed until the configuration becomes valid again.
pub fn reload_quic_server_tls(
    endpoint: &quinn::Endpoint,
    last: &mut Option<Option<[u8; 32]>>,
) -> Result<bool, String> {
    let current = match tls_source_fingerprint(None) {
        Ok(current) => current,
        Err(error) => {
            *last = None;
            endpoint.set_server_config(None);
            audit_event("tls_reload_rejected", &error);
            return Err(error);
        }
    };
    if *last == Some(current) {
        return Ok(false);
    }
    let previous = *last;
    *last = Some(current);
    match current {
        Some(_) => match crate::quic_transport::configure_server_from_env() {
            Ok(config) => {
                endpoint.set_server_config(Some(config));
                Ok(true)
            }
            Err(error) => {
                endpoint.set_server_config(None);
                audit_event("tls_reload_rejected", &error);
                Err(error)
            }
        },
        None => {
            if matches!(previous, Some(Some(_))) {
                endpoint.set_server_config(None);
                let error = "TLS material removed at runtime; new connections disabled".to_string();
                audit_event("tls_reload_rejected", &error);
                Err(error)
            } else {
                Ok(false)
            }
        }
    }
}

/// Warn once when classic mode runs without configured peer authentication.
pub fn warn_if_unauthenticated() {
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| {
        if let Ok(Some(_)) = TlsCredentials::from_env(None) {
            return;
        }
        if std::env::var("ROS_SECURITY_KEYSTORE")
            .ok()
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false)
        {
            return;
        }
        eprintln!(
            "qaxon_security: zero-config classic mode has no peer authentication; configure QAXON_TLS_CA_FILE/CERT_FILE/KEY_FILE or ROS_SECURITY_KEYSTORE for mutual TLS"
        );
    });
}

/// Identity claim extracted from a peer certificate chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerCertificateIdentity {
    pub fingerprint: [u8; 32],
    pub common_name: Option<String>,
    pub daemon_id: u64,
}

impl PeerCertificateIdentity {
    pub fn from_der(der: &[u8]) -> Self {
        Self {
            fingerprint: sha256_fingerprint(der),
            common_name: certificate_common_name(der),
            daemon_id: daemon_id_from_certificate_fingerprint(der),
        }
    }
}

/// Extract the leaf certificate from a QUIC/TLS peer identity.
pub fn peer_identity_from_any(
    identity: Option<Box<dyn std::any::Any>>,
) -> Option<PeerCertificateIdentity> {
    let identity = identity?;
    let certs = identity.downcast::<Vec<CertificateDer<'static>>>().ok()?;
    let leaf = certs.first()?;
    Some(PeerCertificateIdentity::from_der(leaf.as_ref()))
}

/// Extract the authenticated peer identity from a QUIC connection.
pub fn peer_identity_from_connection(
    connection: &quinn::Connection,
) -> Option<PeerCertificateIdentity> {
    peer_identity_from_any(connection.peer_identity())
}

/// Emit a structured audit event for security-relevant allow/deny decisions.
pub fn audit_event(kind: &str, detail: &str) {
    tracing::warn!(target: "qaxon_audit", event = kind, detail = detail);
    if let Some(path) = env_nonempty("QAXON_AUDIT_LOG") {
        use std::io::Write;
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_millis())
                .unwrap_or(0);
            let _ = writeln!(file, "{timestamp} {kind} {detail}");
        }
    }
}

/// Returns true when TLS trust material is configured for this process.
pub fn tls_configured() -> bool {
    match TlsCredentials::from_env(None) {
        Ok(credentials) => credentials.is_some(),
        Err(_) => true,
    }
}

/// Verify that a peer certificate's fingerprint-derived identity matches the
/// daemon id the peer claimed in its handshake. No-op when TLS is not enabled
/// (explicit zero-config classic mode or QKD PSK authentication).
pub fn verify_peer_certificate_der(
    leaf_der: Option<&[u8]>,
    expected_daemon_id: u64,
    context: &str,
) -> Result<(), String> {
    if !tls_configured()
        || crate::security_mode::SecurityMode::from_env().ok()
            == Some(crate::security_mode::SecurityMode::Qkd)
    {
        return Ok(());
    }
    let Some(der) = leaf_der else {
        audit_event(
            "peer_rejected",
            &format!("{context}: peer presented no certificate"),
        );
        return Err(format!("{context}: peer presented no certificate"));
    };
    let identity = PeerCertificateIdentity::from_der(der);
    if identity.daemon_id != expected_daemon_id {
        let detail = format!(
            "{context}: certificate identity {} does not match daemon_id {}",
            identity.daemon_id, expected_daemon_id
        );
        audit_event("peer_rejected", &detail);
        return Err(detail);
    }
    Ok(())
}

/// Returns true when local shared-memory payload encryption is enabled.
/// Encryption is on by default; `QAXON_SHM_ENCRYPTION=0` opts out for isolated
/// diagnostics/benchmarks.
pub fn shm_encryption_enabled() -> bool {
    !std::env::var("QAXON_SHM_ENCRYPTION")
        .ok()
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "0" | "off" | "false" | "no" | "none"
            )
        })
        .unwrap_or(false)
}

pub struct ShmKeyMaterial {
    pub key: [u8; 32],
    pub key_id: [u8; 32],
}

struct Hkdf32;
impl ring::hkdf::KeyType for Hkdf32 {
    fn len(&self) -> usize {
        32
    }
}

fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<[u8; 32], String> {
    let salt = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, salt);
    let prk = salt.extract(ikm);
    let info = [info];
    let okm = prk
        .expand(&info, Hkdf32)
        .map_err(|_| "SHM HKDF expansion failed".to_string())?;
    let mut out = [0u8; 32];
    okm.fill(&mut out)
        .map_err(|_| "SHM HKDF output failed".to_string())?;
    Ok(out)
}

fn key_id_for(algorithm: &str, key: &[u8; 32]) -> [u8; 32] {
    let mut material = Vec::with_capacity(algorithm.len() + 32);
    material.extend_from_slice(algorithm.as_bytes());
    material.extend_from_slice(key);
    sha256_fingerprint(&material)
}

enum UserShmKeyRead {
    Missing,
    Incomplete,
    Complete([u8; 32]),
}

fn read_user_shm_key_file(path: &Path) -> Result<UserShmKeyRead, String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(UserShmKeyRead::Missing)
        }
        Err(error) => return Err(format!("open SHM key {}: {error}", path.display())),
    };
    let metadata = file
        .metadata()
        .map_err(|error| format!("stat SHM key {}: {error}", path.display()))?;
    if metadata.uid() != unsafe { libc::geteuid() } {
        return Err(format!(
            "SHM key {} is not owned by the current user",
            path.display()
        ));
    }
    if metadata.mode() & 0o077 != 0 {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|error| format!("tighten SHM key {} permissions: {error}", path.display()))?;
    }
    let mut key = [0u8; 32];
    match file.read_exact(&mut key) {
        Ok(()) => Ok(UserShmKeyRead::Complete(key)),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
            Ok(UserShmKeyRead::Incomplete)
        }
        Err(error) => Err(format!("read SHM key {}: {error}", path.display())),
    }
}

fn load_or_create_user_shm_key() -> Result<[u8; 32], String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let path = env_nonempty("QAXON_SHM_KEY_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let uid = unsafe { libc::geteuid() };
            PathBuf::from(format!("/tmp/qaxon_shm_key-{uid}"))
        });
    for _ in 0..100 {
        match read_user_shm_key_file(&path)? {
            UserShmKeyRead::Complete(key) => return Ok(key),
            UserShmKeyRead::Incomplete => {
                // Another thread/process created the file but has not finished
                // writing the 32-byte key yet.
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            UserShmKeyRead::Missing => break,
        }
    }
    let mut key = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut key)
        .map_err(|_| "generate SHM key failed".to_string())?;
    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(&path)
    {
        Ok(mut file) => {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
            file.write_all(&key)
                .and_then(|_| file.sync_all())
                .map_err(|error| format!("write SHM key {}: {error}", path.display()))?;
            Ok(key)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            // Another local process won the creation race; wait for and read
            // its completed key.
            for _ in 0..100 {
                match read_user_shm_key_file(&path)? {
                    UserShmKeyRead::Complete(key) => return Ok(key),
                    UserShmKeyRead::Missing => break,
                    UserShmKeyRead::Incomplete => {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                }
            }
            Err(format!(
                "SHM key {} was not completed by its creator",
                path.display()
            ))
        }
        Err(error) => Err(format!("create SHM key {}: {error}", path.display())),
    }
}

fn shm_key_algorithm() -> &'static str {
    if crate::security_mode::QuicCipher::from_env()
        .map(|cipher| cipher.name() == "AES-256-GCM")
        .unwrap_or(false)
    {
        "aes256-gcm"
    } else {
        "chacha20-poly1305"
    }
}

fn derive_enclave_shm_key(
    keystore: &Path,
    enclave: &str,
    algorithm: &str,
) -> Result<ShmKeyMaterial, String> {
    validate_enclave_name(enclave)?;
    let normalized = normalize_enclave(enclave);
    let path = enclave_dir(keystore, &normalized).join("key.pem");
    let pem = read_private_key_bytes(&path, "enclave SHM key")?;
    // Preserve the historical derivation seed for unencrypted SROS2 key files;
    // encrypted keys use their decrypted PKCS#8 bytes as the seed instead of
    // the public ciphertext.
    let seed = if is_encrypted_private_key_pem(&pem) {
        parse_private_key_pkey(&pem, &path)?
            .private_key_to_pkcs8()
            .map_err(|error| format!("encode encrypted enclave key {}: {error}", path.display()))?
    } else {
        pem
    };
    let context = format!("enclave:{normalized}:{algorithm}");
    let key = hkdf_sha256(&seed, b"QAXON-SHM-v1-salt", context.as_bytes())?;
    let key_id = key_id_for(&context, &key);
    Ok(ShmKeyMaterial { key, key_id })
}

fn derive_user_shm_key(algorithm: &str) -> Result<ShmKeyMaterial, String> {
    let seed = load_or_create_user_shm_key()?;
    let context = format!("uid:{algorithm}");
    let key = hkdf_sha256(&seed, b"QAXON-SHM-v1-salt", context.as_bytes())?;
    let key_id = key_id_for(&context, &key);
    Ok(ShmKeyMaterial { key, key_id })
}

fn collect_enclave_keys(root: &Path) -> Vec<(String, PathBuf)> {
    let enclaves_root = root.join("enclaves");
    let mut stack = vec![enclaves_root.clone()];
    let mut keys = Vec::new();
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_dir() {
                stack.push(path);
            } else if file_type.is_file() && entry.file_name() == "key.pem" {
                let relative = path
                    .parent()
                    .and_then(|parent| parent.strip_prefix(&enclaves_root).ok())
                    .map(|rel| rel.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let enclave = if relative.is_empty() {
                    "/".to_string()
                } else {
                    format!("/{}", relative.trim_matches('/'))
                };
                keys.push((enclave, path));
            }
        }
    }
    keys.sort_by(|left, right| left.0.cmp(&right.0));
    keys
}

/// Load the local SHM payload key for an enclave (keystore deployments) or the
/// per-user key file. Returns `None` only when encryption is explicitly off.
pub fn load_shm_key(enclave: Option<&str>) -> Result<Option<ShmKeyMaterial>, String> {
    if !shm_encryption_enabled() {
        return Ok(None);
    }
    let algorithm = shm_key_algorithm();
    if let Some(keystore) = env_nonempty("ROS_SECURITY_KEYSTORE") {
        Ok(Some(derive_enclave_shm_key(
            Path::new(&keystore),
            enclave.unwrap_or("/"),
            algorithm,
        )?))
    } else {
        Ok(Some(derive_user_shm_key(algorithm)?))
    }
}

/// Find the SHM key whose public identifier matches `key_id`.
///
/// In keystore deployments the creator enclave is encrypted, so an attaching
/// endpoint discovers the key by trying the enclave keys available in the
/// keystore and matching the key identifier stored in the ring header. The
/// per-user fallback has exactly one candidate key. Returns `Ok(None)` when
/// encryption is disabled or no local key matches.
pub fn load_shm_key_for_id(key_id: &[u8; 32]) -> Result<Option<ShmKeyMaterial>, String> {
    if !shm_encryption_enabled() {
        return Ok(None);
    }
    let algorithm = shm_key_algorithm();
    if let Some(keystore) = env_nonempty("ROS_SECURITY_KEYSTORE") {
        let keystore_path = Path::new(&keystore);
        let mut candidates = Vec::new();
        let configured = env_nonempty("QAXON_TLS_ENCLAVE")
            .or_else(|| env_nonempty("ROS_SECURITY_ENCLAVE_OVERRIDE"))
            .unwrap_or_else(|| "/".to_string());
        candidates.push((normalize_enclave(&configured), PathBuf::new()));
        candidates.extend(collect_enclave_keys(keystore_path));
        let mut seen = std::collections::HashSet::new();
        for (enclave, _) in candidates {
            if !seen.insert(enclave.clone()) {
                continue;
            }
            let Ok(material) = derive_enclave_shm_key(keystore_path, &enclave, algorithm) else {
                continue;
            };
            if &material.key_id == key_id {
                return Ok(Some(material));
            }
        }
        Ok(None)
    } else {
        let material = derive_user_shm_key(algorithm)?;
        if &material.key_id == key_id {
            Ok(Some(material))
        } else {
            Ok(None)
        }
    }
}

/// Verify a QUIC peer's certificate identity against its claimed daemon id.
pub fn verify_quic_peer_identity(
    connection: &quinn::Connection,
    expected_daemon_id: u64,
    context: &str,
) -> Result<(), String> {
    if !tls_configured()
        || crate::security_mode::SecurityMode::from_env().ok()
            == Some(crate::security_mode::SecurityMode::Qkd)
    {
        return Ok(());
    }
    let certs = connection
        .peer_identity()
        .and_then(|any| any.downcast::<Vec<CertificateDer<'static>>>().ok());
    let leaf = certs
        .as_ref()
        .and_then(|certs| certs.first())
        .map(|cert| cert.as_ref());
    verify_peer_certificate_der(leaf, expected_daemon_id, context)
}

// ── SROS2 keystore and permissions ──────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq)]
enum DomainRule {
    Id(u32),
    Range { min: u32, max: u32 },
}

impl DomainRule {
    fn contains(&self, domain: u32) -> bool {
        match self {
            Self::Id(id) => *id == domain,
            Self::Range { min, max } => domain >= *min && domain <= *max,
        }
    }
}

#[derive(Clone, Debug, Default)]
struct PermissionRule {
    domains: Vec<DomainRule>,
    publish: Vec<Pattern>,
    subscribe: Vec<Pattern>,
    publish_partitions: Vec<Pattern>,
    subscribe_partitions: Vec<Pattern>,
}

impl PermissionRule {
    fn matches(
        &self,
        domain: u32,
        dds_topic: &str,
        direction: AclDirection,
        partition: &str,
    ) -> bool {
        if !self.domains.iter().any(|rule| rule.contains(domain)) {
            return false;
        }
        let (patterns, partitions) = match direction {
            AclDirection::Publish => (&self.publish, &self.publish_partitions),
            AclDirection::Subscribe => (&self.subscribe, &self.subscribe_partitions),
        };
        if !partitions.is_empty() && !partitions.iter().any(|pattern| pattern.matches(partition)) {
            return false;
        }
        patterns.iter().any(|pattern| pattern.matches(dds_topic))
    }
}

/// DDS partition used by QAXON endpoints. ROS 2 has no partition QoS API, so
/// every endpoint is in the DDS default (empty) partition. Partition
/// expressions in permissions still restrict criteria such as `*` versus a
/// named partition; a named partition policy fails closed for the default
/// partition.
pub const QAXON_DDS_PARTITION: &str = "";

#[derive(Clone, Debug)]
struct PermissionGrant {
    subject_name: String,
    not_before: i64,
    not_after: i64,
    allow_rules: Vec<PermissionRule>,
    deny_rules: Vec<PermissionRule>,
    default_allow: bool,
}

impl PermissionGrant {
    fn allows(&self, domain: u32, dds_topic: &str, direction: AclDirection, now: i64) -> bool {
        self.allows_in_partition(domain, dds_topic, direction, QAXON_DDS_PARTITION, now)
    }

    fn allows_in_partition(
        &self,
        domain: u32,
        dds_topic: &str,
        direction: AclDirection,
        partition: &str,
        now: i64,
    ) -> bool {
        if now < self.not_before || now > self.not_after {
            return false;
        }
        if self
            .deny_rules
            .iter()
            .any(|rule| rule.matches(domain, dds_topic, direction, partition))
        {
            return false;
        }
        if self
            .allow_rules
            .iter()
            .any(|rule| rule.matches(domain, dds_topic, direction, partition))
        {
            return true;
        }
        self.default_allow
    }
}

#[derive(Clone, Debug, Default)]
struct Governance {
    domains: Vec<DomainRule>,
    allow_unauthenticated: bool,
    require_join_access_control: bool,
}

impl Governance {
    fn accepts_domain(&self, domain: u32) -> bool {
        self.domains.iter().any(|rule| rule.contains(domain))
            && !self.allow_unauthenticated
            && self.require_join_access_control
    }
}

/// Parsed SROS2 keystore with governance and per-enclave permissions.
///
/// The parsed state is shared behind an `Arc`, and every security check
/// periodically compares a metadata fingerprint of the keystore files. When
/// the files change, the signed keystore is reloaded; a malformed or missing
/// update makes the keystore fail closed until the files are valid again.
#[derive(Clone, Debug)]
pub struct Keystore {
    path: PathBuf,
    state: Arc<RwLock<KeystoreState>>,
    fingerprint: Arc<Mutex<Option<[u8; 32]>>>,
    last_check_ns: Arc<AtomicU64>,
    reload_interval_ns: u64,
}

#[derive(Clone, Debug)]
struct KeystoreState {
    governance: Governance,
    grants: HashMap<String, PermissionGrant>,
    enclave_files: HashMap<String, EnclaveArtifacts>,
    /// Per-enclave certificate/key validation failures. These fail closed for
    /// the affected enclave only so one stale or malformed unused enclave does
    /// not prevent valid enclaves (or unrelated permissions) from operating.
    enclave_errors: HashMap<String, String>,
    permissions_ca: Vec<Vec<u8>>,
    invalid_error: Option<String>,
}

#[derive(Clone, Debug)]
struct EnclaveArtifacts {
    permissions_xml: PathBuf,
    permissions_p7s: PathBuf,
    cert_path: PathBuf,
    key_path: PathBuf,
}

fn monotonic_nanos() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_nanos() as u64
}

fn keystore_fingerprint(path: &Path) -> Result<[u8; 32], String> {
    let mut entries: Vec<(PathBuf, [u8; 32])> = Vec::new();
    fn collect(dir: &Path, entries: &mut Vec<(PathBuf, [u8; 32])>) -> Result<(), String> {
        let read_dir = match std::fs::read_dir(dir) {
            Ok(read_dir) => read_dir,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(format!("scan keystore {}: {error}", dir.display())),
        };
        for entry in read_dir {
            let entry =
                entry.map_err(|error| format!("scan keystore {}: {error}", dir.display()))?;
            let entry_path = entry.path();
            let file_type = entry
                .file_type()
                .map_err(|error| format!("stat {}: {error}", entry_path.display()))?;
            if file_type.is_dir() {
                collect(&entry_path, entries)?;
            } else if file_type.is_file() || file_type.is_symlink() {
                if let Ok(metadata) = std::fs::metadata(&entry_path) {
                    if metadata.is_file() {
                        let digest = std::fs::read(&entry_path)
                            .map(|bytes| sha256_fingerprint(&bytes))
                            .unwrap_or_else(|_| {
                                let mut missing = [0u8; 32];
                                missing[0] = 0xff;
                                missing
                            });
                        entries.push((entry_path, digest));
                    }
                }
            }
        }
        Ok(())
    }
    collect(&path.join("enclaves"), &mut entries)?;
    for relative in [
        "public/permissions_ca.cert.pem",
        "public/ca.cert.pem",
        "public/identity_ca.cert.pem",
    ] {
        let candidate = path.join(relative);
        if candidate.is_file() {
            let digest = std::fs::read(&candidate)
                .map(|bytes| sha256_fingerprint(&bytes))
                .unwrap_or_else(|_| {
                    let mut missing = [0u8; 32];
                    missing[0] = 0xff;
                    missing
                });
            entries.push((candidate, digest));
        }
    }
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    let mut context = digest::Context::new(&digest::SHA256);
    for (entry_path, digest) in entries {
        context.update(entry_path.to_string_lossy().as_bytes());
        context.update(&digest);
    }
    let result = context.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(result.as_ref());
    Ok(out)
}

fn load_pem_certificate_ders(path: &Path, label: &str) -> Result<Vec<Vec<u8>>, String> {
    let bytes =
        std::fs::read(path).map_err(|error| format!("read {label} {}: {error}", path.display()))?;
    let mut certs = Vec::new();
    for cert in CertificateDer::pem_slice_iter(&bytes) {
        let cert =
            cert.map_err(|error| format!("parse {label} certificate {}: {error}", path.display()))?;
        certs.push(cert.as_ref().to_vec());
    }
    if certs.is_empty() {
        return Err(format!(
            "{label} {} contains no certificates",
            path.display()
        ));
    }
    Ok(certs)
}

fn canonicalize_crlf(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 64);
    let mut previous = 0u8;
    for &byte in data {
        if byte == b'\n' && previous != b'\r' {
            out.push(b'\r');
        }
        out.push(byte);
        previous = byte;
    }
    out
}

/// Verify a SROS2 S/MIME clear-signed artifact (permissions.p7s or
/// governance.p7s) and return the signed content.
///
/// The signer certificate must be exactly one of the certificates in
/// `public/permissions_ca.cert.pem`, must be currently valid, and the signed
/// content must match the unsigned XML file after canonicalizing line endings
/// to CRLF (PKCS#7 `TEXT` mode).
fn verify_smime_signed_file(
    signed_path: &Path,
    unsigned: &[u8],
    permissions_ca: &[Vec<u8>],
    label: &str,
) -> Result<Vec<u8>, String> {
    let metadata = std::fs::metadata(signed_path)
        .map_err(|error| format!("missing signed {label} {}: {error}", signed_path.display()))?;
    if metadata.len() == 0 {
        return Err(format!("signed {label} {} is empty", signed_path.display()));
    }
    if metadata.len() as usize > MAX_SIGNED_FILE_BYTES {
        return Err(format!(
            "signed {label} {} is too large",
            signed_path.display()
        ));
    }
    let smime = std::fs::read(signed_path)
        .map_err(|error| format!("read signed {label} {}: {error}", signed_path.display()))?;
    let (p7s, cleartext) = Pkcs7::from_smime(&smime)
        .map_err(|error| format!("parse signed {label} {}: {error}", signed_path.display()))?;
    let cleartext = cleartext.ok_or_else(|| {
        format!(
            "signed {label} {} is not a clear-signed S/MIME message",
            signed_path.display()
        )
    })?;
    let store = X509StoreBuilder::new()
        .map_err(|error| format!("create certificate store: {error}"))?
        .build();
    let certs = Stack::new().map_err(|error| format!("create certificate stack: {error}"))?;
    let mut verified = Vec::new();
    p7s.verify(
        &certs,
        &store,
        Some(&cleartext),
        Some(&mut verified),
        Pkcs7Flags::NOVERIFY | Pkcs7Flags::TEXT,
    )
    .map_err(|error| {
        format!(
            "verify signature on {label} {}: {error}",
            signed_path.display()
        )
    })?;
    let signers = p7s.signers(&certs, Pkcs7Flags::empty()).map_err(|error| {
        format!(
            "inspect signers of {label} {}: {error}",
            signed_path.display()
        )
    })?;
    if signers.len() != 1 {
        return Err(format!(
            "signed {label} {} must have exactly one signer (found {})",
            signed_path.display(),
            signers.len()
        ));
    }
    let signer = signers
        .iter()
        .next()
        .ok_or_else(|| format!("signed {label} has no signer"))?;
    let signer_der = signer
        .to_der()
        .map_err(|error| format!("encode signer certificate of {label}: {error}"))?;
    if !permissions_ca
        .iter()
        .any(|ca| ca.as_slice() == signer_der.as_slice())
    {
        return Err(format!(
            "{label} {} was not signed by the keystore permissions CA",
            signed_path.display()
        ));
    }
    ensure_certificate_current(&signer_der)
        .map_err(|error| format!("permissions CA certificate for {label} is invalid: {error}"))?;
    if verified != canonicalize_crlf(unsigned) {
        return Err(format!(
            "{label} does not match the signed content in {}",
            signed_path.display()
        ));
    }
    Ok(verified)
}

impl Keystore {
    /// Load the keystore named by `ROS_SECURITY_KEYSTORE`, if configured.
    pub fn from_env() -> Result<Option<Arc<Self>>, String> {
        let Some(path) = env_nonempty("ROS_SECURITY_KEYSTORE") else {
            return Ok(None);
        };
        Self::from_path(Path::new(&path)).map(|keystore| Some(Arc::new(keystore)))
    }

    pub fn from_path(path: &Path) -> Result<Self, String> {
        if !path.is_dir() {
            return Err(format!(
                "ROS_SECURITY_KEYSTORE {} is not a directory",
                path.display()
            ));
        }
        let state = load_keystore_state(path)?;
        let fingerprint = keystore_fingerprint(path)?;
        let reload_interval_ns = std::env::var("QAXON_SECURITY_RELOAD_MS")
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(250)
            .clamp(0, 60_000)
            .saturating_mul(1_000_000);
        Ok(Self {
            path: path.to_path_buf(),
            state: Arc::new(RwLock::new(state)),
            fingerprint: Arc::new(Mutex::new(Some(fingerprint))),
            last_check_ns: Arc::new(AtomicU64::new(monotonic_nanos())),
            reload_interval_ns,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Force an immediate keystore reload check. Returns an error if the new
    /// files are malformed; the keystore remains fail-closed in that case.
    pub fn refresh_now(&self) -> Result<(), String> {
        self.reload_if_changed(true)
    }

    fn maybe_reload(&self) {
        let now = monotonic_nanos();
        let last = self.last_check_ns.load(Ordering::Relaxed);
        if now.saturating_sub(last) < self.reload_interval_ns {
            return;
        }
        if self
            .last_check_ns
            .compare_exchange(last, now, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let _ = self.reload_if_changed(false);
    }

    fn reload_if_changed(&self, force: bool) -> Result<(), String> {
        let now = monotonic_nanos();
        self.last_check_ns.store(now, Ordering::Release);
        let fingerprint = match keystore_fingerprint(&self.path) {
            Ok(fingerprint) => fingerprint,
            Err(error) => {
                let mut state = self.state.write().unwrap();
                state.invalid_error = Some(error.clone());
                audit_event("keystore_reload_rejected", &error);
                return Err(error);
            }
        };
        let mut stored = self.fingerprint.lock().unwrap();
        if !force && stored.as_ref() == Some(&fingerprint) {
            return Ok(());
        }
        match load_keystore_state(&self.path) {
            Ok(state) => {
                let errors: Vec<(String, String)> = state
                    .enclave_errors
                    .iter()
                    .map(|(enclave, error)| (enclave.clone(), error.clone()))
                    .collect();
                *self.state.write().unwrap() = state;
                *stored = Some(fingerprint);
                if !errors.is_empty() {
                    let mut errors = errors;
                    errors.sort_by(|left, right| left.0.cmp(&right.0));
                    let detail = errors
                        .into_iter()
                        .map(|(enclave, error)| format!("{enclave}: {error}"))
                        .collect::<Vec<_>>()
                        .join("; ");
                    audit_event("keystore_reload_rejected", &detail);
                    return Err(detail);
                }
                Ok(())
            }
            Err(error) => {
                let mut state = self.state.write().unwrap();
                state.invalid_error = Some(error.clone());
                *stored = Some(fingerprint);
                drop(state);
                audit_event("keystore_reload_rejected", &error);
                Err(error)
            }
        }
    }

    /// Load and validate one enclave's permissions artifacts for a domain.
    pub fn load_enclave(&self, enclave: &str, domain_id: u32) -> Result<EnclavePolicy, String> {
        validate_enclave_name(enclave)?;
        let enclave = normalize_enclave(enclave);
        self.maybe_reload();
        let (governance_ok, artifacts, permissions_ca, grant, enclave_error) = {
            let state = self.state.read().unwrap();
            if let Some(error) = state.invalid_error.as_ref() {
                return Err(format!(
                    "keystore is fail-closed after reload error: {error}"
                ));
            }
            let governance_ok = state.governance.accepts_domain(domain_id);
            let artifacts = state.enclave_files.get(&enclave).cloned();
            let subject = format!("CN={enclave}");
            let grant = state
                .grants
                .get(&subject)
                .or_else(|| state.grants.get(&enclave))
                .cloned();
            let enclave_error = state.enclave_errors.get(&enclave).cloned();
            (
                governance_ok,
                artifacts,
                state.permissions_ca.clone(),
                grant,
                enclave_error,
            )
        };
        if !governance_ok {
            return Err(format!(
                "governance.xml does not require authenticated join access control for ROS domain {domain_id}"
            ));
        }
        if let Some(error) = enclave_error {
            return Err(format!("enclave {enclave} is fail-closed: {error}"));
        }
        let artifacts = artifacts.ok_or_else(|| {
            format!(
                "enclave {enclave} is not present in keystore {}",
                self.path.display()
            )
        })?;
        if !artifacts.permissions_xml.is_file() {
            return Err(format!(
                "enclave {enclave} is missing {}",
                artifacts.permissions_xml.display()
            ));
        }
        let xml_bytes = std::fs::read(&artifacts.permissions_xml).map_err(|error| {
            format!(
                "read permissions.xml {}: {error}",
                artifacts.permissions_xml.display()
            )
        })?;
        if xml_bytes.len() > MAX_PERMISSION_FILE_BYTES {
            return Err(format!(
                "permissions.xml {} is too large",
                artifacts.permissions_xml.display()
            ));
        }
        let _ = verify_smime_signed_file(
            &artifacts.permissions_p7s,
            &xml_bytes,
            &permissions_ca,
            "permissions.xml",
        )?;
        let cert_der = load_cert_chain(&artifacts.cert_path)?;
        let leaf = cert_der
            .first()
            .ok_or_else(|| format!("enclave {enclave} has no certificate"))?;
        ensure_certificate_current(leaf.as_ref())
            .map_err(|error| format!("enclave {enclave} certificate is invalid: {error}"))?;
        let common_name = certificate_common_name(leaf.as_ref())
            .ok_or_else(|| format!("enclave {enclave} certificate has no Common Name"))?;
        if normalize_enclave(&common_name) != enclave {
            return Err(format!(
                "enclave certificate CN '{common_name}' does not match requested enclave {enclave}"
            ));
        }
        let key_pem = read_private_key_bytes(&artifacts.key_path, "enclave private key")?;
        let private_key = parse_private_key_pkey(&key_pem, &artifacts.key_path)?;
        let certificate = X509::from_der(leaf.as_ref()).map_err(|error| {
            format!(
                "parse certificate {}: {error}",
                artifacts.cert_path.display()
            )
        })?;
        let public_key = certificate.public_key().map_err(|error| {
            format!(
                "read public key of {}: {error}",
                artifacts.cert_path.display()
            )
        })?;
        if !private_key.public_eq(&public_key) {
            return Err(format!(
                "enclave {enclave} private key does not match {}",
                artifacts.cert_path.display()
            ));
        }
        let subject = format!("CN={enclave}");
        let grant = grant.ok_or_else(|| {
            format!("permissions.xml has no grant for enclave {enclave} ({subject})")
        })?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if now < grant.not_before {
            return Err(format!("permissions grant for {enclave} is not yet valid"));
        }
        if now > grant.not_after {
            return Err(format!("permissions grant for {enclave} has expired"));
        }
        Ok(EnclavePolicy {
            enclave,
            domain_id,
            keystore: self.clone(),
        })
    }

    /// Check one enclave's permission for a DDS topic and direction.
    pub fn allows(
        &self,
        enclave: &str,
        domain_id: u32,
        dds_topic: &str,
        direction: AclDirection,
    ) -> bool {
        self.maybe_reload();
        let state = self.state.read().unwrap();
        if state.invalid_error.is_some() || !state.governance.accepts_domain(domain_id) {
            return false;
        }
        let enclave = normalize_enclave(enclave);
        if state.enclave_errors.contains_key(&enclave) {
            return false;
        }
        let subject = format!("CN={enclave}");
        let Some(grant) = state
            .grants
            .get(&subject)
            .or_else(|| state.grants.get(&enclave))
        else {
            return false;
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        grant.allows(domain_id, dds_topic, direction, now)
    }

    /// Whether a DDS topic is visible to an enclave in either direction.
    pub fn is_topic_visible(&self, enclave: &str, domain_id: u32, dds_topic: &str) -> bool {
        self.allows(enclave, domain_id, dds_topic, AclDirection::Publish)
            || self.allows(enclave, domain_id, dds_topic, AclDirection::Subscribe)
    }

    pub fn has_enclave(&self, enclave: &str) -> bool {
        self.maybe_reload();
        let enclave = normalize_enclave(enclave);
        let state = self.state.read().unwrap();
        state.invalid_error.is_none()
            && !state.enclave_errors.contains_key(&enclave)
            && state.enclave_files.contains_key(&enclave)
    }
}

fn validate_enclave_key_material(
    enclave: &str,
    cert_path: &Path,
    key_path: &Path,
) -> Result<(), String> {
    let cert_ders = load_pem_certificate_ders(cert_path, "enclave certificate")?;
    let leaf_der = cert_ders
        .first()
        .ok_or_else(|| format!("enclave {enclave} has no certificate"))?;
    ensure_certificate_current(leaf_der)
        .map_err(|error| format!("enclave {enclave} certificate is invalid: {error}"))?;
    let key_pem = read_private_key_bytes(key_path, "enclave private key")?;
    let private_key = parse_private_key_pkey(&key_pem, key_path)?;
    let certificate = X509::from_der(leaf_der)
        .map_err(|error| format!("parse certificate {}: {error}", cert_path.display()))?;
    let common_name = certificate_common_name(leaf_der)
        .ok_or_else(|| format!("enclave {enclave} certificate has no Common Name"))?;
    if normalize_enclave(&common_name) != normalize_enclave(enclave) {
        return Err(format!(
            "enclave certificate CN '{common_name}' does not match requested enclave {enclave}"
        ));
    }
    let public_key = certificate
        .public_key()
        .map_err(|error| format!("read public key of {}: {error}", cert_path.display()))?;
    if !private_key.public_eq(&public_key) {
        return Err(format!(
            "enclave {enclave} private key does not match {}",
            cert_path.display()
        ));
    }
    Ok(())
}

fn load_keystore_state(path: &Path) -> Result<KeystoreState, String> {
    let permissions_ca_path = [
        path.join("public/permissions_ca.cert.pem"),
        path.join("public/ca.cert.pem"),
    ]
    .into_iter()
    .find(|candidate| candidate.is_file())
    .ok_or_else(|| {
        format!(
            "keystore {} is missing public/permissions_ca.cert.pem",
            path.display()
        )
    })?;
    let permissions_ca = load_pem_certificate_ders(&permissions_ca_path, "permissions CA")?;
    let governance = load_governance(path, &permissions_ca)?;
    let mut grants = HashMap::new();
    let mut enclave_files = HashMap::new();
    let mut enclave_errors = HashMap::new();
    let enclaves_root = path.join("enclaves");
    let mut stack = vec![enclaves_root.clone()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let entry_path = entry.path();
            if entry_path.is_dir() {
                stack.push(entry_path);
            }
        }
        let permissions = dir.join("permissions.xml");
        let permissions_p7s = dir.join("permissions.p7s");
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        if !permissions.is_file()
            && !permissions_p7s.is_file()
            && !cert_path.is_file()
            && !key_path.is_file()
        {
            continue;
        }
        let relative = dir
            .strip_prefix(&enclaves_root)
            .map_err(|_| format!("enclave path {} is outside keystore", dir.display()))?;
        let mut enclave = String::from("/");
        let rel = relative.to_string_lossy();
        if !rel.is_empty() {
            enclave = format!("/{}", rel.trim_matches('/'));
        }
        if !permissions.is_file() {
            return Err(format!(
                "enclave {enclave} is missing {}",
                permissions.display()
            ));
        }
        // Record certificate/key problems per enclave. A stale or malformed
        // unused enclave must not prevent unrelated valid enclaves from
        // operating, while the affected enclave still fails closed.
        if let Err(error) = validate_enclave_key_material(&enclave, &cert_path, &key_path) {
            enclave_errors.insert(enclave.clone(), error);
        }
        let xml_bytes = std::fs::read(&permissions)
            .map_err(|error| format!("read permissions.xml {}: {error}", permissions.display()))?;
        if xml_bytes.len() > MAX_PERMISSION_FILE_BYTES {
            return Err(format!(
                "permissions.xml {} is too large",
                permissions.display()
            ));
        }
        let verified = verify_smime_signed_file(
            &permissions_p7s,
            &xml_bytes,
            &permissions_ca,
            "permissions.xml",
        )?;
        let xml = String::from_utf8(verified)
            .map_err(|_| format!("permissions.xml {} is not UTF-8", permissions.display()))?;
        let parsed = parse_permissions_xml_str(&xml)?;
        for grant in parsed {
            if grants.contains_key(&grant.subject_name) {
                return Err(format!(
                    "duplicate permissions grant for {} in {}",
                    grant.subject_name,
                    permissions.display()
                ));
            }
            grants.insert(grant.subject_name.clone(), grant);
        }
        enclave_files.insert(
            enclave,
            EnclaveArtifacts {
                permissions_xml: permissions,
                permissions_p7s,
                cert_path,
                key_path,
            },
        );
    }
    if grants.is_empty() {
        return Err(format!(
            "ROS_SECURITY_KEYSTORE {} contains no enclave permissions.xml grants",
            path.display()
        ));
    }
    Ok(KeystoreState {
        governance,
        grants,
        enclave_files,
        enclave_errors,
        permissions_ca,
        invalid_error: None,
    })
}

#[derive(Clone, Debug)]
pub struct EnclavePolicy {
    pub enclave: String,
    pub domain_id: u32,
    keystore: Keystore,
}

impl EnclavePolicy {
    pub fn allows_topic(&self, ros_topic: &str, direction: AclDirection) -> bool {
        let dds_topic = dds_topic_name(ros_topic);
        self.allows_dds(&dds_topic, direction)
    }

    pub fn allows_dds(&self, dds_topic: &str, direction: AclDirection) -> bool {
        self.keystore
            .allows(&self.enclave, self.domain_id, dds_topic, direction)
    }

    pub fn allows_service_request(&self, service: &str, direction: AclDirection) -> bool {
        let dds_topic = format!("rq{}Request", normalize_service(service));
        self.allows_dds(&dds_topic, direction)
    }

    pub fn allows_service_reply(&self, service: &str, direction: AclDirection) -> bool {
        let dds_topic = format!("rr{}Reply", normalize_service(service));
        self.allows_dds(&dds_topic, direction)
    }

    pub fn allows_topic_or_service_internal(&self, label: &str, direction: AclDirection) -> bool {
        if let Some(service) = label.strip_prefix(crate::session::SERVICE_REQUEST_PREFIX) {
            return self.allows_service_request(service, direction);
        }
        if let Some(service) = label.strip_prefix(crate::session::SERVICE_RESPONSE_PREFIX) {
            return self.allows_service_reply(service, direction);
        }
        self.allows_topic(label, direction)
    }

    pub fn is_topic_visible(&self, ros_topic: &str) -> bool {
        self.allows_topic(ros_topic, AclDirection::Publish)
            || self.allows_topic(ros_topic, AclDirection::Subscribe)
    }

    pub fn is_service_visible(&self, service: &str) -> bool {
        self.allows_service_request(service, AclDirection::Publish)
            || self.allows_service_request(service, AclDirection::Subscribe)
            || self.allows_service_reply(service, AclDirection::Publish)
            || self.allows_service_reply(service, AclDirection::Subscribe)
    }

    /// Check another enclave's permission from this keystore; used for SHM ring
    /// attach checks where creator and attacher may be different enclaves.
    pub fn allows_other_enclave(
        &self,
        enclave: &str,
        ros_or_dds_topic: &str,
        direction: AclDirection,
    ) -> bool {
        if enclave.is_empty() {
            return false;
        }
        self.keystore
            .allows(enclave, self.domain_id, ros_or_dds_topic, direction)
    }

    pub fn enclave_allows_label(
        &self,
        enclave: &str,
        label: &str,
        direction: AclDirection,
    ) -> bool {
        let dds = if let Some(service) = label.strip_prefix(crate::session::SERVICE_REQUEST_PREFIX)
        {
            format!("rq{}Request", normalize_service(service))
        } else if let Some(service) = label.strip_prefix(crate::session::SERVICE_RESPONSE_PREFIX) {
            format!("rr{}Reply", normalize_service(service))
        } else {
            dds_topic_name(label)
        };
        self.keystore
            .allows(enclave, self.domain_id, &dds, direction)
    }
}

fn validate_enclave_name(enclave: &str) -> Result<(), String> {
    if enclave.trim().is_empty() {
        return Ok(());
    }
    if enclave.contains('\0') || enclave.contains('\\') {
        return Err(format!("invalid enclave path '{enclave}'"));
    }
    if enclave
        .trim_matches('/')
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Err(format!("invalid enclave path '{enclave}'"));
    }
    Ok(())
}

fn normalize_enclave(enclave: &str) -> String {
    let trimmed = enclave.trim();
    if trimmed.is_empty() || trimmed == "/" {
        "/".to_string()
    } else if trimmed.starts_with('/') {
        trimmed.trim_end_matches('/').to_string()
    } else {
        format!("/{}", trimmed.trim_matches('/'))
    }
}

fn normalize_service(service: &str) -> String {
    if service.starts_with('/') {
        service.trim_end_matches('/').to_string()
    } else {
        format!("/{}", service.trim_matches('/'))
    }
}

pub fn dds_topic_name(ros_topic: &str) -> String {
    if ros_topic.starts_with("rt") || ros_topic.starts_with("rq") || ros_topic.starts_with("rr") {
        ros_topic.to_string()
    } else if ros_topic.starts_with('/') {
        format!("rt{ros_topic}")
    } else {
        format!("rt/{}", ros_topic.trim_start_matches('/'))
    }
}

/// Convert a QAXON topic label (including internal service request/response
/// markers) to the DDS permission topic name used by SROS2 permissions.xml.
pub fn dds_topic_for_label(label: &str) -> String {
    if let Some(service) = label.strip_prefix(crate::session::SERVICE_REQUEST_PREFIX) {
        format!("rq{}Request", normalize_service(service))
    } else if let Some(service) = label.strip_prefix(crate::session::SERVICE_RESPONSE_PREFIX) {
        format!("rr{}Reply", normalize_service(service))
    } else {
        dds_topic_name(label)
    }
}

fn enclave_dir(keystore: &Path, enclave: &str) -> PathBuf {
    let normalized = normalize_enclave(enclave);
    let relative = normalized.trim_start_matches('/');
    let enclaves = keystore.join("enclaves");
    if relative.is_empty() {
        enclaves
    } else {
        enclaves.join(relative)
    }
}

fn read_bounded_xml_bytes(path: &Path, label: &str) -> Result<Vec<u8>, String> {
    let metadata = std::fs::metadata(path)
        .map_err(|error| format!("read {label} {}: {error}", path.display()))?;
    if metadata.len() as usize > MAX_PERMISSION_FILE_BYTES {
        return Err(format!("{label} {} is too large", path.display()));
    }
    std::fs::read(path).map_err(|error| format!("read {label} {}: {error}", path.display()))
}

fn parse_governance(xml: &str) -> Result<Governance, String> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut result = Governance::default();
    let mut in_domain_rule = false;
    let mut rule = Governance::default();
    let mut min_value: Option<u32> = None;
    let mut max_value: Option<u32> = None;
    let mut saw_rule = false;
    let mut root_seen = false;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                if stack.is_empty() {
                    if name != "dds" {
                        return Err("governance.xml root element must be <dds>".into());
                    }
                    root_seen = true;
                }
                stack.push(name.clone());
                if name == "domain_rule" {
                    in_domain_rule = true;
                    rule = Governance::default();
                    min_value = None;
                    max_value = None;
                }
            }
            Ok(Event::End(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                if name == "domain_rule" && in_domain_rule {
                    if let Some(min) = min_value.take() {
                        rule.domains.push(DomainRule::Range {
                            min,
                            max: max_value.unwrap_or(min),
                        });
                    }
                    if rule.domains.is_empty() {
                        return Err("governance domain_rule has no domains".into());
                    }
                    if !saw_rule {
                        result = rule.clone();
                        saw_rule = true;
                    } else {
                        // Multiple rules: accept a domain only if every rule
                        // that lists it requires authenticated access control.
                        result.domains.extend(rule.domains.iter().cloned());
                        result.allow_unauthenticated |= rule.allow_unauthenticated;
                        result.require_join_access_control &= rule.require_join_access_control;
                    }
                    in_domain_rule = false;
                }
                stack.pop();
            }
            Ok(Event::Text(text)) => {
                if in_domain_rule && !stack.is_empty() {
                    let current_element = stack.last().map(String::as_str).unwrap_or("");
                    let value = text
                        .unescape()
                        .map_err(|error| format!("invalid governance XML text: {error}"))?
                        .trim()
                        .to_string();
                    match current_element {
                        "id" => {
                            let domain = value
                                .parse::<u32>()
                                .map_err(|_| format!("invalid governance domain id '{value}'"))?;
                            rule.domains.push(DomainRule::Id(domain));
                        }
                        "min" => {
                            min_value =
                                Some(value.parse::<u32>().map_err(|_| {
                                    format!("invalid governance domain min '{value}'")
                                })?);
                        }
                        "max" => {
                            max_value =
                                Some(value.parse::<u32>().map_err(|_| {
                                    format!("invalid governance domain max '{value}'")
                                })?);
                        }
                        "allow_unauthenticated_participants" => {
                            rule.allow_unauthenticated =
                                matches!(value.to_ascii_lowercase().as_str(), "true" | "1");
                        }
                        "enable_join_access_control" => {
                            rule.require_join_access_control =
                                matches!(value.to_ascii_lowercase().as_str(), "true" | "1");
                        }
                        _ => {}
                    }
                }
            }
            Ok(Event::Empty(e)) => {
                // Empty domain_rule is invalid; empty other tags can be ignored.
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                if name == "domain_rule" {
                    return Err("empty governance domain_rule".into());
                }
            }
            Ok(Event::Eof) => break,
            Err(error) => return Err(format!("parse governance.xml: {error}")),
            _ => {}
        }
        buf.clear();
    }
    if !root_seen || !saw_rule {
        return Err("governance.xml contains no domain_access_rules".into());
    }
    Ok(result)
}

fn load_governance(keystore: &Path, permissions_ca: &[Vec<u8>]) -> Result<Governance, String> {
    let governance_path = keystore.join("enclaves/governance.xml");
    let signed_governance = keystore.join("enclaves/governance.p7s");
    if !governance_path.is_file() {
        if signed_governance.is_file() {
            return Err(format!(
                "keystore {} has only signed governance.p7s; an unsigned governance.xml is required to validate domain rules",
                keystore.display()
            ));
        }
        return Err(format!(
            "keystore {} is missing enclaves/governance.xml",
            keystore.display()
        ));
    }
    let xml_bytes = read_bounded_xml_bytes(&governance_path, "governance.xml")?;
    let verified = verify_smime_signed_file(
        &signed_governance,
        &xml_bytes,
        permissions_ca,
        "governance.xml",
    )?;
    let xml = String::from_utf8(verified)
        .map_err(|_| format!("governance.xml {} is not UTF-8", governance_path.display()))?;
    parse_governance(&xml)
}

fn parse_datetime_utc(value: &str) -> Option<i64> {
    let value = value.trim().trim_end_matches('Z');
    let (date, time) = value.split_once('T').or_else(|| value.split_once(' '))?;
    let mut date_parts = date.split('-');
    let year: i64 = date_parts.next()?.parse().ok()?;
    let month: i64 = date_parts.next()?.parse().ok()?;
    let day: i64 = date_parts.next()?.parse().ok()?;
    let mut time_parts = time.split(':');
    let hour: i64 = time_parts.next()?.parse().ok()?;
    let minute: i64 = time_parts.next()?.parse().ok()?;
    let second_part = time_parts.next()?;
    let second: i64 = second_part.split('.').next()?.parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    // Days from civil date (Howard Hinnant's algorithm).
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + hour * 3600 + minute * 60 + second)
}

fn parse_permissions_xml_str(xml: &str) -> Result<Vec<PermissionGrant>, String> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut grants: Vec<PermissionGrant> = Vec::new();
    let mut root_seen = false;
    let mut current: Option<PermissionGrant> = None;
    let mut current_rule: Option<(bool, PermissionRule)> = None;
    let mut in_validity = false;
    let mut in_partitions = false;
    let mut criteria: Option<AclDirection> = None;
    let mut not_before = None;
    let mut not_after = None;
    let mut domains_min = None;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                if stack.is_empty() {
                    if name != "dds" {
                        return Err(format!(
                            "permissions.xml {}: root element must be <dds>",
                            "root"
                        ));
                    }
                    root_seen = true;
                }
                stack.push(name.clone());
                match name.as_str() {
                    "grant" => {
                        current = Some(PermissionGrant {
                            subject_name: String::new(),
                            not_before: 0,
                            not_after: i64::MAX,
                            allow_rules: Vec::new(),
                            deny_rules: Vec::new(),
                            default_allow: false,
                        });
                        not_before = None;
                        not_after = None;
                    }
                    "validity" => {
                        in_validity = true;
                    }
                    "allow_rule" | "deny_rule" => {
                        domains_min = None;
                        current_rule = Some((name == "allow_rule", PermissionRule::default()));
                    }
                    "publish" | "subscribe" if current_rule.is_some() => {
                        criteria = Some(if name == "publish" {
                            AclDirection::Publish
                        } else {
                            AclDirection::Subscribe
                        });
                    }
                    "partitions" if current_rule.is_some() => {
                        in_partitions = true;
                    }
                    "data_tags" if current_rule.is_some() => {
                        return Err(
                            "permissions data_tags criteria are not supported; fail closed".into(),
                        );
                    }
                    _ => {}
                }
            }
            Ok(Event::End(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                match name.as_str() {
                    "validity" => in_validity = false,
                    "partitions" => in_partitions = false,
                    "publish" | "subscribe" => {
                        criteria = None;
                        in_partitions = false;
                    }
                    "allow_rule" | "deny_rule" => {
                        if let (Some((allow, rule)), Some(grant)) =
                            (current_rule.take(), current.as_mut())
                        {
                            if allow {
                                grant.allow_rules.push(rule);
                            } else {
                                grant.deny_rules.push(rule);
                            }
                        }
                    }
                    "grant" => {
                        if let Some(mut grant) = current.take() {
                            if grant.subject_name.is_empty() {
                                return Err("permissions grant has no subject_name".into());
                            }
                            grant.not_before = not_before.ok_or_else(|| {
                                format!(
                                    "permissions grant '{}' is missing not_before",
                                    grant.subject_name
                                )
                            })?;
                            grant.not_after = not_after.ok_or_else(|| {
                                format!(
                                    "permissions grant '{}' is missing not_after",
                                    grant.subject_name
                                )
                            })?;
                            grants.push(grant);
                        }
                    }
                    _ => {}
                }
                stack.pop();
            }
            Ok(Event::Text(text)) => {
                if stack.is_empty() {
                    buf.clear();
                    continue;
                }
                let value = text
                    .unescape()
                    .map_err(|error| format!("invalid permissions XML text: {error}"))?
                    .trim()
                    .to_string();
                let current_element = stack.last().map(String::as_str).unwrap_or("");
                if in_validity {
                    if current_element == "not_before" || current_element == "not_after" {
                        if current_element == "not_before" {
                            not_before = Some(parse_datetime_utc(&value).ok_or_else(|| {
                                format!("invalid permissions not_before '{value}'")
                            })?);
                        } else {
                            not_after = Some(parse_datetime_utc(&value).ok_or_else(|| {
                                format!("invalid permissions not_after '{value}'")
                            })?);
                        }
                    }
                } else if current_element == "subject_name" {
                    if let Some(grant) = current.as_mut() {
                        grant.subject_name = value.clone();
                    }
                } else if current_element == "default" {
                    if let Some(grant) = current.as_mut() {
                        grant.default_allow = match value.to_ascii_uppercase().as_str() {
                            "ALLOW" => true,
                            "DENY" => false,
                            other => return Err(format!("invalid permissions default '{other}'")),
                        };
                    }
                } else if current_element == "id" {
                    if let Some((_, rule)) = current_rule.as_mut() {
                        let domain = value
                            .parse::<u32>()
                            .map_err(|_| format!("invalid permission domain id '{value}'"))?;
                        rule.domains.push(DomainRule::Id(domain));
                    }
                } else if current_element == "min" {
                    let min = value
                        .parse::<u32>()
                        .map_err(|_| format!("invalid permission domain min '{value}'"))?;
                    domains_min = Some(min);
                } else if current_element == "max" {
                    let max = value
                        .parse::<u32>()
                        .map_err(|_| format!("invalid permission domain max '{value}'"))?;
                    if let (Some((_, rule)), Some(min)) =
                        (current_rule.as_mut(), domains_min.take())
                    {
                        rule.domains.push(DomainRule::Range { min, max });
                    }
                } else if current_element == "partition" {
                    if let Some((_, rule)) = current_rule.as_mut() {
                        if !in_partitions {
                            return Err("permissions partition outside <partitions>".into());
                        }
                        let pattern = Pattern::new(&value).map_err(|error| {
                            format!("invalid permissions partition pattern '{value}': {error}")
                        })?;
                        match criteria {
                            Some(AclDirection::Publish) => rule.publish_partitions.push(pattern),
                            Some(AclDirection::Subscribe) => {
                                rule.subscribe_partitions.push(pattern)
                            }
                            None => {
                                return Err("permissions partition outside publish/subscribe".into())
                            }
                        }
                    }
                } else if current_element == "topic" {
                    if let Some((_, rule)) = current_rule.as_mut() {
                        let pattern = Pattern::new(&value).map_err(|error| {
                            format!("invalid permissions topic pattern '{value}': {error}")
                        })?;
                        match criteria {
                            Some(AclDirection::Publish) => rule.publish.push(pattern),
                            Some(AclDirection::Subscribe) => rule.subscribe.push(pattern),
                            None => {
                                return Err("permissions topic outside publish/subscribe".into())
                            }
                        }
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(error) => return Err(format!("parse permissions.xml: {error}")),
            _ => {}
        }
        buf.clear();
    }
    if !root_seen {
        return Err("permissions.xml has no <dds> root".into());
    }
    if grants.is_empty() {
        return Err("permissions.xml contains no grants".into());
    }
    Ok(grants)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::asn1::Asn1Time;
    use openssl::bn::BigNum;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::{PKey, Private};
    use openssl::x509::{X509Builder, X509NameBuilder};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(1);

    struct TempDir(PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn temp_dir(label: &str) -> TempDir {
        let id = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "qaxon_security_test_{}_{}_{}",
            std::process::id(),
            id,
            label
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }

    fn make_cert(
        cn: &str,
        ca: bool,
        not_before_days: i32,
        not_after_days: i32,
    ) -> (PKey<Private>, X509) {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", cn).unwrap();
        let name = name.build();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
        builder.set_serial_number(&serial).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let before = Asn1Time::from_unix(now_unix + i64::from(not_before_days) * 86400).unwrap();
        let after = Asn1Time::from_unix(now_unix + i64::from(not_after_days) * 86400).unwrap();
        builder.set_not_before(&before).unwrap();
        builder.set_not_after(&after).unwrap();
        if ca {
            let bc = openssl::x509::extension::BasicConstraints::new()
                .critical()
                .ca()
                .build()
                .unwrap();
            let _ = builder.append_extension(bc);
        }
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        (key, builder.build())
    }

    fn sign_smime(content: &[u8], cert: &X509, key: &PKey<Private>) -> Vec<u8> {
        let certs = Stack::new().unwrap();
        let flags = Pkcs7Flags::TEXT | Pkcs7Flags::DETACHED;
        let p7 = Pkcs7::sign(cert, key, &certs, content, flags).unwrap();
        p7.to_smime(content, flags).unwrap()
    }

    fn governance_xml(domain_id: u32, join_acl: bool, allow_unauth: bool) -> String {
        format!(
            r#"<dds><domain_access_rules><domain_rule><domains><id>{domain_id}</id></domains><allow_unauthenticated_participants>{allow_unauth}</allow_unauthenticated_participants><enable_join_access_control>{join_acl}</enable_join_access_control></domain_rule></domain_access_rules></dds>"#
        )
    }

    fn permissions_xml(enclave: &str, topic_pattern: &str) -> String {
        permissions_xml_rules(enclave, &[topic_pattern], &[topic_pattern])
    }

    fn permissions_xml_rules(
        enclave: &str,
        publish_patterns: &[&str],
        subscribe_patterns: &[&str],
    ) -> String {
        let pub_topics: String = publish_patterns
            .iter()
            .map(|pattern| format!("<topic>{pattern}</topic>"))
            .collect();
        let sub_topics: String = subscribe_patterns
            .iter()
            .map(|pattern| format!("<topic>{pattern}</topic>"))
            .collect();
        format!(
            r#"<dds><permissions><grant name="{enclave}"><subject_name>CN={enclave}</subject_name><validity><not_before>2020-01-01T00:00:00</not_before><not_after>2099-01-01T00:00:00</not_after></validity><allow_rule><domains><id>0</id></domains><publish><topics>{pub_topics}</topics></publish><subscribe><topics>{sub_topics}</topics></subscribe></allow_rule><default>DENY</default></grant></permissions></dds>"#
        )
    }

    fn write_keystore(
        root: &Path,
        domains_xml: &str,
        enclaves: &[(&str, &str)],
    ) -> (PKey<Private>, X509) {
        let custom: Vec<(&str, String)> = enclaves
            .iter()
            .map(|(enclave, pattern)| (*enclave, permissions_xml(enclave, pattern)))
            .collect();
        write_keystore_xml(root, domains_xml, &custom)
    }

    fn write_keystore_xml(
        root: &Path,
        domains_xml: &str,
        enclaves: &[(&str, String)],
    ) -> (PKey<Private>, X509) {
        let (ca_key, ca_cert) = make_cert("sros2CA", true, -1, 3650);
        std::fs::create_dir_all(root.join("public")).unwrap();
        std::fs::create_dir_all(root.join("private")).unwrap();
        std::fs::create_dir_all(root.join("enclaves")).unwrap();
        let ca_pem = ca_cert.to_pem().unwrap();
        std::fs::write(root.join("public/ca.cert.pem"), &ca_pem).unwrap();
        std::fs::write(root.join("public/permissions_ca.cert.pem"), &ca_pem).unwrap();
        std::fs::write(root.join("public/identity_ca.cert.pem"), &ca_pem).unwrap();
        std::fs::write(
            root.join("private/ca.key.pem"),
            ca_key.private_key_to_pem_pkcs8().unwrap(),
        )
        .unwrap();
        let gov_xml = if domains_xml.is_empty() {
            governance_xml(0, true, false)
        } else {
            domains_xml.to_string()
        };
        std::fs::write(root.join("enclaves/governance.xml"), gov_xml.as_bytes()).unwrap();
        std::fs::write(
            root.join("enclaves/governance.p7s"),
            sign_smime(gov_xml.as_bytes(), &ca_cert, &ca_key),
        )
        .unwrap();
        for (enclave, xml) in enclaves {
            let dir = root.join("enclaves").join(enclave.trim_start_matches('/'));
            std::fs::create_dir_all(&dir).unwrap();
            let (key, cert) = make_cert(enclave, false, -1, 3650);
            std::fs::write(dir.join("cert.pem"), cert.to_pem().unwrap()).unwrap();
            std::fs::write(dir.join("key.pem"), key.private_key_to_pem_pkcs8().unwrap()).unwrap();
            std::fs::write(dir.join("permissions.xml"), xml.as_bytes()).unwrap();
            std::fs::write(
                dir.join("permissions.p7s"),
                sign_smime(xml.as_bytes(), &ca_cert, &ca_key),
            )
            .unwrap();
        }
        (ca_key, ca_cert)
    }

    #[test]
    fn keystore_verifies_signed_governance_and_permissions() {
        let dir = temp_dir("valid");
        write_keystore(
            &dir.0,
            "",
            &[("/talker", "rt/chatter"), ("/listener", "rt/chatter")],
        );
        let ks = Keystore::from_path(&dir.0).unwrap();
        let talker = ks.load_enclave("/talker", 0).unwrap();
        assert!(talker.allows_topic("/chatter", AclDirection::Publish));
        assert!(talker.allows_topic("/chatter", AclDirection::Subscribe));
        assert!(!talker.allows_topic("/other", AclDirection::Publish));
        assert!(
            ks.load_enclave("/talker", 1).is_err(),
            "governance must restrict domain"
        );
        assert!(ks.has_enclave("/listener"));
    }

    #[test]
    fn keystore_isolates_certificate_key_errors_per_enclave() {
        let dir = temp_dir("per_enclave_error");
        write_keystore(
            &dir.0,
            "",
            &[("/talker", "rt/chatter"), ("/listener", "rt/chatter")],
        );
        std::fs::write(dir.0.join("enclaves/listener/cert.pem"), b"bad cert").unwrap();
        let ks = Keystore::from_path(&dir.0).unwrap();
        assert!(
            ks.load_enclave("/listener", 0).is_err(),
            "the broken enclave must fail closed"
        );
        let talker = ks
            .load_enclave("/talker", 0)
            .expect("unrelated valid enclave must remain usable");
        assert!(talker.allows_topic("/chatter", AclDirection::Publish));
        assert!(!ks.has_enclave("/listener"));
        let _ = ks.refresh_now();
        assert!(
            ks.load_enclave("/listener", 0).is_err(),
            "the broken enclave must remain fail-closed across reloads"
        );
        assert!(ks.load_enclave("/talker", 0).is_ok());
    }

    #[test]
    fn keystore_rejects_tampered_or_unsigned_permissions_governance() {
        let dir = temp_dir("tamper");
        let (ca_key, ca_cert) = write_keystore(&dir.0, "", &[("/talker", "rt/chatter")]);
        let perms = dir.0.join("enclaves/talker/permissions.xml");
        let original = std::fs::read(&perms).unwrap();

        std::fs::write(&perms, b"<dds><!-- changed --></dds>").unwrap();
        assert!(Keystore::from_path(&dir.0).is_err());
        std::fs::write(&perms, &original).unwrap();

        let p7s = dir.0.join("enclaves/talker/permissions.p7s");
        let signed = std::fs::read(&p7s).unwrap();
        std::fs::write(&p7s, b"").unwrap();
        assert!(Keystore::from_path(&dir.0).is_err());
        std::fs::write(&p7s, &signed).unwrap();

        let mut corrupted = signed.clone();
        let index = corrupted.len() / 2;
        corrupted[index] = if corrupted[index] == b'A' { b'B' } else { b'A' };
        std::fs::write(&p7s, &corrupted).unwrap();
        assert!(Keystore::from_path(&dir.0).is_err());
        std::fs::write(&p7s, &signed).unwrap();

        let (other_key, other_cert) = make_cert("otherCA", true, -1, 3650);
        std::fs::write(&p7s, sign_smime(&original, &other_cert, &other_key)).unwrap();
        assert!(Keystore::from_path(&dir.0).is_err());
        std::fs::write(&p7s, sign_smime(&original, &ca_cert, &ca_key)).unwrap();

        let gov = dir.0.join("enclaves/governance.xml");
        let gov_original = std::fs::read(&gov).unwrap();
        std::fs::write(&gov, governance_xml(0, false, false)).unwrap();
        assert!(Keystore::from_path(&dir.0).is_err());
        std::fs::write(&gov, &gov_original).unwrap();

        let gov_p7s = dir.0.join("enclaves/governance.p7s");
        std::fs::remove_file(&gov_p7s).unwrap();
        assert!(Keystore::from_path(&dir.0).is_err());
        std::fs::write(gov_p7s, sign_smime(&gov_original, &ca_cert, &ca_key)).unwrap();
        assert!(Keystore::from_path(&dir.0).is_ok());
    }

    #[test]
    fn keystore_rejects_signed_only_governance_and_wrong_cert_enclave() {
        let dir = temp_dir("signedonly");
        let _ = write_keystore(&dir.0, "", &[("/talker", "rt/chatter")]);
        std::fs::remove_file(dir.0.join("enclaves/governance.xml")).unwrap();
        assert!(Keystore::from_path(&dir.0).is_err());

        let dir2 = temp_dir("wrongcn");
        write_keystore(&dir2.0, "", &[("/talker", "rt/chatter")]);
        let (key, cert) = make_cert("/other", false, -1, 3650);
        std::fs::write(
            dir2.0.join("enclaves/talker/cert.pem"),
            cert.to_pem().unwrap(),
        )
        .unwrap();
        std::fs::write(
            dir2.0.join("enclaves/talker/key.pem"),
            key.private_key_to_pem_pkcs8().unwrap(),
        )
        .unwrap();
        let ks = Keystore::from_path(&dir2.0).unwrap();
        assert!(ks.load_enclave("/talker", 0).is_err());
    }

    #[test]
    fn keystore_rejects_expired_grant() {
        let dir = temp_dir("expired");
        write_keystore(&dir.0, "", &[]);
        let root = dir.0.clone();
        let pem = std::fs::read(root.join("private/ca.key.pem")).unwrap();
        let ca_key = PKey::private_key_from_pem(&pem).unwrap();
        let ca_cert =
            X509::from_pem(&std::fs::read(root.join("public/ca.cert.pem")).unwrap()).unwrap();
        let enclave = root.join("enclaves/old");
        std::fs::create_dir_all(&enclave).unwrap();
        let (key, cert) = make_cert("/old", false, -1, 3650);
        std::fs::write(enclave.join("cert.pem"), cert.to_pem().unwrap()).unwrap();
        std::fs::write(
            enclave.join("key.pem"),
            key.private_key_to_pem_pkcs8().unwrap(),
        )
        .unwrap();
        let xml =
            permissions_xml("/old", "rt/old").replace("2099-01-01T00:00:00", "2021-01-01T00:00:00");
        std::fs::write(enclave.join("permissions.xml"), xml.as_bytes()).unwrap();
        std::fs::write(
            enclave.join("permissions.p7s"),
            sign_smime(xml.as_bytes(), &ca_cert, &ca_key),
        )
        .unwrap();
        let ks = Keystore::from_path(&root).unwrap();
        assert!(ks.load_enclave("/old", 0).is_err());
    }

    #[test]
    fn parse_permissions_enforces_deny_default_and_ranges() {
        let xml = r#"<dds><permissions><grant name="/a"><subject_name>CN=/a</subject_name><validity><not_before>2020-01-01T00:00:00</not_before><not_after>2099-01-01T00:00:00</not_after></validity><allow_rule><domains><min>0</min><max>4</max></domains><publish><topics><topic>rt/*</topic></topics></publish><subscribe><topics><topic>rt/allowed/*</topic></topics></subscribe></allow_rule><deny_rule><domains><id>2</id></domains><publish><topics><topic>rt/blocked</topic></topics></publish></deny_rule><default>DENY</default></grant></permissions></dds>"#;
        let grants = parse_permissions_xml_str(xml).unwrap();
        assert_eq!(grants.len(), 1);
        let grant = &grants[0];
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert!(grant.allows(1, "rt/blocked", AclDirection::Publish, now));
        assert!(!grant.allows(2, "rt/blocked", AclDirection::Publish, now));
        assert!(grant.allows(4, "rt/allowed/x", AclDirection::Subscribe, now));
        assert!(!grant.allows(5, "rt/allowed/x", AclDirection::Subscribe, now));
        assert!(!grant.allows(1, "rt/other", AclDirection::Subscribe, now));
        assert!(parse_permissions_xml_str("<notdds/>").is_err());
        assert!(parse_permissions_xml_str("<dds/>").is_err());
        assert!(parse_permissions_xml_str("<dds><permissions><grant><subject_name>CN=/x</subject_name></grant></permissions></dds>").is_err());

        let partitioned = r#"<dds><permissions><grant name="/a"><subject_name>CN=/a</subject_name><validity><not_before>2020-01-01T00:00:00</not_before><not_after>2099-01-01T00:00:00</not_after></validity><allow_rule><domains><id>0</id></domains><publish><topics><topic>rt/a</topic></topics><partitions><partition>robot_*</partition></partitions></publish><subscribe><topics><topic>rt/a</topic></topics><partitions><partition>*</partition></partitions></subscribe></allow_rule><default>DENY</default></grant></permissions></dds>"#;
        let grants = parse_permissions_xml_str(partitioned).unwrap();
        let grant = &grants[0];
        assert!(!grant.allows(0, "rt/a", AclDirection::Publish, now));
        assert!(grant.allows(0, "rt/a", AclDirection::Subscribe, now));
        assert!(grant.allows_in_partition(0, "rt/a", AclDirection::Publish, "robot_1", now));
        assert!(!grant.allows_in_partition(0, "rt/a", AclDirection::Publish, "camera", now));
        assert!(parse_permissions_xml_str(
            "<dds><permissions><grant name=\"/a\"><subject_name>CN=/a</subject_name><validity><not_before>2020-01-01T00:00:00</not_before><not_after>2099-01-01T00:00:00</not_after></validity><allow_rule><domains><id>0</id></domains><publish><topics><topic>rt/a</topic></topics><data_tags><tag><name>x</name><value>y</value></tag></data_tags></publish></allow_rule><default>DENY</default></grant></permissions></dds>"
        )
        .is_err());
    }

    #[test]
    fn keystore_hot_reloads_permissions_and_fails_closed_on_tamper() {
        let dir = temp_dir("reload");
        let (ca_key, ca_cert) = write_keystore(&dir.0, "", &[("/talker", "rt/chatter")]);
        let ks = Keystore::from_path(&dir.0).unwrap();
        let policy = ks.load_enclave("/talker", 0).unwrap();
        assert!(policy.allows_topic("/chatter", AclDirection::Publish));
        assert!(!policy.allows_topic("/other", AclDirection::Publish));

        let perms = dir.0.join("enclaves/talker/permissions.xml");
        let p7s = dir.0.join("enclaves/talker/permissions.p7s");
        let updated = permissions_xml("/talker", "rt/other");
        std::fs::write(&perms, updated.as_bytes()).unwrap();
        std::fs::write(&p7s, sign_smime(updated.as_bytes(), &ca_cert, &ca_key)).unwrap();
        ks.refresh_now().unwrap();
        assert!(!policy.allows_topic("/chatter", AclDirection::Publish));
        assert!(policy.allows_topic("/other", AclDirection::Publish));

        std::fs::write(&perms, b"<dds><!-- tampered --></dds>").unwrap();
        assert!(ks.refresh_now().is_err());
        assert!(
            !policy.allows_topic("/other", AclDirection::Publish),
            "a malformed reload must fail closed for active policies"
        );

        std::fs::write(&perms, updated.as_bytes()).unwrap();
        ks.refresh_now().unwrap();
        assert!(policy.allows_topic("/other", AclDirection::Publish));

        let cert_path = dir.0.join("enclaves/talker/cert.pem");
        let cert_original = std::fs::read(&cert_path).unwrap();
        std::fs::write(&cert_path, b"not a certificate").unwrap();
        assert!(ks.refresh_now().is_err());
        assert!(
            !policy.allows_topic("/other", AclDirection::Publish),
            "a malformed certificate reload must fail closed for active policies"
        );
        std::fs::write(&cert_path, &cert_original).unwrap();
        ks.refresh_now().unwrap();
        assert!(policy.allows_topic("/other", AclDirection::Publish));

        let key_path = dir.0.join("enclaves/talker/key.pem");
        let key_original = std::fs::read(&key_path).unwrap();
        let (other_key, other_cert) = make_cert("/other", false, -1, 3650);
        std::fs::write(&cert_path, other_cert.to_pem().unwrap()).unwrap();
        std::fs::write(&key_path, other_key.private_key_to_pem_pkcs8().unwrap()).unwrap();
        assert!(
            ks.refresh_now().is_err(),
            "a certificate whose CN names another enclave must fail closed on reload"
        );
        assert!(!policy.allows_topic("/other", AclDirection::Publish));
        std::fs::write(&cert_path, &cert_original).unwrap();
        std::fs::write(&key_path, key_original).unwrap();
        ks.refresh_now().unwrap();
        assert!(policy.allows_topic("/other", AclDirection::Publish));
    }

    #[test]
    fn governance_requires_authenticated_join_access_control() {
        let good = parse_governance(&governance_xml(0, true, false)).unwrap();
        assert!(good.accepts_domain(0));
        assert!(!good.accepts_domain(1));
        let missing = parse_governance(
            "<dds><domain_access_rules><domain_rule><domains><id>0</id></domains></domain_rule></domain_access_rules></dds>",
        )
        .unwrap();
        assert!(!missing.accepts_domain(0));
        let unauth = parse_governance(&governance_xml(0, true, true)).unwrap();
        assert!(!unauth.accepts_domain(0));
        assert!(parse_governance("<dds/>").is_err());
    }

    #[test]
    fn service_and_dds_topic_names() {
        assert_eq!(dds_topic_name("/chatter"), "rt/chatter");
        assert_eq!(dds_topic_name("/robot/status"), "rt/robot/status");
        let dir = temp_dir("service");
        write_keystore(&dir.0, "", &[("/srv", "rq/add_two_intsRequest")]);
        let ks = Keystore::from_path(&dir.0).unwrap();
        let policy = ks.load_enclave("/srv", 0).unwrap();
        assert!(policy.allows_service_request("/add_two_ints", AclDirection::Subscribe));
        assert!(policy.allows_service_request("/add_two_ints", AclDirection::Publish));
        assert!(!policy.allows_service_reply("/add_two_ints", AclDirection::Publish));
        assert_eq!(
            dds_topic_for_label("__qaxon_service_request:/add_two_ints"),
            "rq/add_two_intsRequest"
        );
        assert!(policy.allows_topic_or_service_internal(
            "__qaxon_service_request:/add_two_ints",
            AclDirection::Subscribe
        ));
    }

    #[test]
    fn pins_and_certificate_validity() {
        assert!(parse_pins("").unwrap().is_empty());
        let pin = "sha256:".to_string() + &"ab".repeat(32);
        assert_eq!(parse_pins(&pin).unwrap(), vec![[0xabu8; 32]]);
        assert!(parse_pins("xyz").is_err());
        let (_key, cert) = make_cert("qaxon", false, -1, 30);
        assert!(ensure_certificate_current(cert.to_der().unwrap().as_slice()).is_ok());
        let (_key, expired) = make_cert("qaxon", false, -30, -1);
        assert!(ensure_certificate_current(expired.to_der().unwrap().as_slice()).is_err());
        let (_key, future) = make_cert("qaxon", false, 1, 30);
        assert!(ensure_certificate_current(future.to_der().unwrap().as_slice()).is_err());
        let (_key, leaf) = make_cert("/talker", false, -1, 30);
        let leaf_der = leaf.to_der().unwrap();
        assert_eq!(
            certificate_common_name(leaf_der.as_slice()).as_deref(),
            Some("/talker")
        );
        assert_eq!(
            daemon_id_from_certificate_fingerprint(leaf_der.as_slice()),
            PeerCertificateIdentity::from_der(leaf_der.as_slice()).daemon_id
        );
    }

    fn clean_ring(domain: u32, topic: &str) {
        let hash = crate::types::fxhash(topic);
        crate::local::remove_ring_storage(&crate::session::local_channel_name(domain, hash));
    }

    #[test]
    fn session_enforces_enclave_permissions_and_ring_creator() {
        use crate::local::LocalPubSub;
        use crate::qos::QosProfile;
        use crate::session::Session;
        use std::sync::Arc;

        let suffix = format!(
            "{}_{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        );
        let chatter = format!("/qaxon_sec_chatter_{suffix}");
        let secret = format!("/qaxon_sec_secret_{suffix}");
        let root_topic = format!("/qaxon_sec_root_{suffix}");
        let untagged = format!("/qaxon_sec_untagged_{suffix}");
        let chatter_dds = dds_topic_name(&chatter);
        let secret_dds = dds_topic_name(&secret);
        let root_dds = dds_topic_name(&root_topic);
        let untagged_dds = dds_topic_name(&untagged);

        let dir = temp_dir("session_perms");
        let keystore = write_keystore_xml(
            &dir.0,
            "",
            &[
                (
                    "/talker",
                    permissions_xml_rules(
                        "/talker",
                        &[&chatter_dds, &untagged_dds],
                        &[&chatter_dds],
                    ),
                ),
                (
                    "/listener",
                    permissions_xml_rules("/listener", &[], &[&chatter_dds, &untagged_dds]),
                ),
                (
                    "/restricted",
                    permissions_xml_rules("/restricted", &[&secret_dds], &[]),
                ),
                ("/", permissions_xml_rules("/", &[&root_dds], &[&root_dds])),
            ],
        );
        let _ = keystore;
        let keystore = Arc::new(Keystore::from_path(&dir.0).unwrap());

        clean_ring(0, &chatter);
        clean_ring(0, &secret);
        clean_ring(0, &root_topic);
        clean_ring(0, &untagged);
        let qos = QosProfile::default_sensor();

        let talker = Session::new(0x9101, 0);
        talker
            .set_enclave_with_keystore("/talker", keystore.clone())
            .unwrap();
        talker
            .create_publisher(
                &chatter,
                "std_msgs/msg/String",
                crate::types::fxhash(&chatter),
                &qos,
            )
            .unwrap();

        let listener = Session::new(0x9102, 0);
        listener
            .set_enclave_with_keystore("/listener", keystore.clone())
            .unwrap();
        let handle = listener
            .create_subscription(
                &chatter,
                "std_msgs/msg/String",
                crate::types::fxhash(&chatter),
                &qos,
            )
            .unwrap();
        talker
            .publish(crate::types::fxhash(&chatter), b"hello")
            .unwrap();
        let mut buf = [0u8; 64];
        let (size, _, _) = listener
            .receive_next(crate::types::fxhash(&chatter), handle.initial_seq, &mut buf)
            .unwrap();
        assert_eq!(&buf[..size], b"hello");

        // A different enclave cannot publish on the talker topic.
        let restricted = Session::new(0x9103, 0);
        restricted
            .set_enclave_with_keystore("/restricted", keystore.clone())
            .unwrap();
        assert!(restricted
            .create_publisher(
                &chatter,
                "std_msgs/msg/String",
                crate::types::fxhash(&chatter),
                &qos
            )
            .is_err());
        assert!(restricted
            .create_subscription(
                &chatter,
                "std_msgs/msg/String",
                crate::types::fxhash(&chatter),
                &qos
            )
            .is_err());
        // Allowed secret topic is created with the restricted enclave policy.
        restricted
            .create_publisher(
                &secret,
                "std_msgs/msg/String",
                crate::types::fxhash(&secret),
                &qos,
            )
            .unwrap();
        // Graph queries must not reveal endpoints the enclave may not use.
        let names: Vec<String> = listener
            .get_topic_names_and_types()
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert!(names.contains(&chatter));
        assert!(
            !names.contains(&secret),
            "restricted topic leaked into graph: {names:?}"
        );
        assert!(listener.get_publishers_info(&secret).is_empty());
        assert_eq!(listener.count_publishers(&secret), 0);

        // Legacy untagged rings are rejected when an enclave policy is active.
        let _untagged_ring = LocalPubSub::new(
            &crate::session::local_channel_name(0, crate::types::fxhash(&untagged)),
            8,
            4096,
            false,
        )
        .unwrap();
        let before = LocalPubSub::creator_enclave(&_untagged_ring);
        assert!(before.is_empty());
        assert!(listener
            .create_subscription(
                &untagged,
                "std_msgs/msg/String",
                crate::types::fxhash(&untagged),
                &qos
            )
            .is_err());

        // The root enclave "/" is a legitimate enclave, not an untagged ring.
        let root_session = Session::new(0x9104, 0);
        root_session
            .set_enclave_with_keystore("/", keystore.clone())
            .unwrap();
        root_session
            .create_publisher(
                &root_topic,
                "std_msgs/msg/String",
                crate::types::fxhash(&root_topic),
                &qos,
            )
            .unwrap();
        root_session
            .create_subscription(
                &root_topic,
                "std_msgs/msg/String",
                crate::types::fxhash(&root_topic),
                &qos,
            )
            .unwrap();

        drop(_untagged_ring);
        drop(root_session);
        drop(restricted);
        drop(listener);
        drop(talker);
        clean_ring(0, &chatter);
        clean_ring(0, &secret);
        clean_ring(0, &root_topic);
        clean_ring(0, &untagged);
    }

    #[test]
    fn session_services_use_request_and_reply_permissions() {
        use crate::qos::QosProfile;
        use crate::session::service::ServiceResponseTake;
        use crate::session::Session;
        use std::sync::Arc;

        let suffix = format!(
            "{}_{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        );
        let service = format!("/qaxon_sec_svc_{suffix}");
        let service_id = crate::types::fxhash(&service);
        let req = format!("rq{service}Request");
        let res = format!("rr{service}Reply");
        let dir = temp_dir("session_service");
        write_keystore_xml(
            &dir.0,
            "",
            &[
                (
                    "/server",
                    permissions_xml_rules("/server", &[&res], &[&req]),
                ),
                (
                    "/client",
                    permissions_xml_rules("/client", &[&req], &[&res]),
                ),
            ],
        );
        let keystore = Arc::new(Keystore::from_path(&dir.0).unwrap());
        let qos = QosProfile::default_command();
        let server = Session::new(0x9201, 0);
        server
            .set_enclave_with_keystore("/server", keystore.clone())
            .unwrap();
        let (token, initial_seq) = server
            .create_named_service_with_token(service_id, &service, "test/srv/Add", &qos, None)
            .unwrap();
        let client = Session::new(0x9202, 0);
        client
            .set_enclave_with_keystore("/client", keystore.clone())
            .unwrap();
        client
            .create_named_client(service_id, &service, "test/srv/Add", &qos)
            .unwrap();
        let client_gid = [0x11u8; 16];
        let request_sequence = client
            .send_request_with_gid(service_id, client_gid, b"request")
            .unwrap();
        let req_topic = crate::types::service_request_topic(service_id);
        let req_hash = crate::types::fxhash(&service);
        let _ = req_hash;
        let mut out = [0u8; 64];
        let mut taken = None;
        for seq in (initial_seq..).take(20) {
            match server.take_request_with_info_token(service_id, seq, &mut out, token) {
                Ok((size, gid, rseq)) => {
                    taken = Some((size, gid, rseq));
                    break;
                }
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(5)),
            }
        }
        let (size, gid, rseq) = taken.expect("server should receive permitted request");
        assert_eq!(&out[..size], b"request");
        assert_eq!(gid, client_gid);
        assert_eq!(rseq, request_sequence as i64);
        server
            .send_response_with_info_token(service_id, client_gid, rseq, b"reply", token)
            .unwrap();
        let res_topic = crate::types::service_response_topic(service_id);
        let mut got = [0u8; 64];
        let mut found = false;
        for response_seq in 0..20u64 {
            if let Ok(ServiceResponseTake::Taken { size, .. }) =
                client.take_response_for_client(service_id, response_seq, client_gid, &mut got)
            {
                if size > 0 {
                    assert_eq!(&got[..size], b"reply");
                    found = true;
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(found, "client should receive permitted service response");
        let _ = req_topic;
        let _ = res_topic;
        drop(client);
        drop(server);
        crate::local::remove_ring_storage(&crate::session::local_channel_name(0, req_topic));
        crate::local::remove_ring_storage(&crate::session::local_channel_name(
            0,
            crate::types::service_response_topic(service_id),
        ));
    }

    #[test]
    fn broker_planner_enforces_local_and_remote_enclave_permissions() {
        use crate::broker::planner::derive_interests_authorized;
        use crate::daemon::discovery_shm::{ShmDiscovery, TopicEntry};
        use crate::types::fxhash;
        use std::sync::atomic::Ordering;

        let suffix = format!(
            "{}_{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        );
        let topic = format!("/qaxon_sec_broker_{suffix}");
        let dds = dds_topic_name(&topic);
        let hash = fxhash(&topic);
        let shm_name = format!("qaxon_sec_planner_{suffix}");
        let _ = ShmDiscovery::destroy(&shm_name);
        let shm = ShmDiscovery::create(&shm_name, 8, 0).unwrap();
        let make_entry = || {
            let mut entry = TopicEntry {
                hash,
                ..Default::default()
            };
            entry.topic_name[..topic.len()].copy_from_slice(topic.as_bytes());
            entry.topic_type[..4].copy_from_slice(b"test");
            entry
        };
        {
            let table = shm.node_table_mut();
            let local_pub = &mut table[0];
            local_pub.state.store(2, Ordering::Release);
            local_pub.domain_id = 0;
            local_pub.daemon_origin = 0;
            local_pub.node_id = 101;
            local_pub.pub_count = 1;
            local_pub.published_topics[0] = make_entry();
            local_pub.node_enclave[..4].copy_from_slice(b"/pub");

            let remote_sub = &mut table[1];
            remote_sub.state.store(2, Ordering::Release);
            remote_sub.domain_id = 0;
            remote_sub.daemon_origin = 7;
            remote_sub.node_id = 201;
            remote_sub.sub_count = 1;
            remote_sub.subscribed_topics[0] = make_entry();
            remote_sub.node_enclave[..4].copy_from_slice(b"/sub");

            let local_sub = &mut table[2];
            local_sub.state.store(2, Ordering::Release);
            local_sub.domain_id = 0;
            local_sub.daemon_origin = 0;
            local_sub.node_id = 102;
            local_sub.sub_count = 1;
            local_sub.subscribed_topics[0] = make_entry();
            local_sub.node_enclave[..9].copy_from_slice(b"/localsub");

            let remote_pub = &mut table[3];
            remote_pub.state.store(2, Ordering::Release);
            remote_pub.domain_id = 0;
            remote_pub.daemon_origin = 9;
            remote_pub.node_id = 202;
            remote_pub.pub_count = 1;
            remote_pub.published_topics[0] = make_entry();
            remote_pub.node_enclave[..10].copy_from_slice(b"/remotepub");
        }

        let dir_denied = temp_dir("planner_denied");
        write_keystore_xml(
            &dir_denied.0,
            "",
            &[
                ("/pub", permissions_xml_rules("/pub", &[&dds], &[])),
                ("/sub", permissions_xml_rules("/sub", &[&dds], &[])),
                (
                    "/localsub",
                    permissions_xml_rules("/localsub", &[], &[&dds]),
                ),
                ("/remotepub", permissions_xml_rules("/remotepub", &[], &[])),
            ],
        );
        let denied_ks = Keystore::from_path(&dir_denied.0).unwrap();
        assert!(
            derive_interests_authorized(&shm, 0, Some(&denied_ks)).is_empty(),
            "denied remote subscriber and denied remote publisher must not create relay interests"
        );

        let dir_allowed = temp_dir("planner_allowed");
        write_keystore_xml(
            &dir_allowed.0,
            "",
            &[
                ("/pub", permissions_xml_rules("/pub", &[&dds], &[])),
                ("/sub", permissions_xml_rules("/sub", &[], &[&dds])),
                (
                    "/localsub",
                    permissions_xml_rules("/localsub", &[], &[&dds]),
                ),
                (
                    "/remotepub",
                    permissions_xml_rules("/remotepub", &[&dds], &[]),
                ),
            ],
        );
        let allowed_ks = Keystore::from_path(&dir_allowed.0).unwrap();
        let interests = derive_interests_authorized(&shm, 0, Some(&allowed_ks));
        assert_eq!(interests.len(), 1);
        assert_eq!(interests[0].hosts, vec![7]);
        assert_eq!(interests[0].topic_hash, hash);
        let _ = ShmDiscovery::destroy(&shm_name);
    }
}
