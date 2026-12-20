//! Post-quantum ML-DSA-65 composite signatures for QAXON control messages.
//!
//! TLS 1.3 certificates on the system OpenSSL/rustls stack are classical, so
//! QAXON layers an optional ML-DSA-65 signature (FIPS 204, AWS-LC) onto
//! discovery HELLOs and authenticated revocation pushes. The composite
//! signature requires both the existing classical certificate signature and a
//! ML-DSA-65 signature whose public key is pinned per peer daemon id in
//! `QAXON_PQ_TRUST_FILE`. With `QAXON_PQ_REQUIRE=1`, authenticated messages
//! without a valid trusted ML-DSA signature fail closed.

use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use aws_lc_rs::signature::{KeyPair, UnparsedPublicKey, VerificationAlgorithm};
use aws_lc_rs::unstable::signature::{PqdsaKeyPair, ML_DSA_65, ML_DSA_65_SIGNING};

const MAX_PQ_KEY_BYTES: usize = 1024 * 1024;
const MAX_PQ_TRUST_FILE_BYTES: usize = 4 * 1024 * 1024;
const COMPOSITE_DOMAIN: &[u8] = b"QAXON-PQ-COMPOSITE-v1\0";

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// Returns true when authenticated control messages must carry a valid ML-DSA
/// signature from a key listed in `QAXON_PQ_TRUST_FILE`.
pub fn pq_required() -> bool {
    std::env::var("QAXON_PQ_REQUIRE")
        .ok()
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

fn read_pq_private_key(path: &Path, label: &str) -> Result<Vec<u8>, String> {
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
    if mode & 0o077 != 0 {
        return Err(format!(
            "{label} {} has permissions {mode:04o}; restrict PQ private keys to 0600",
            path.display()
        ));
    }
    let mut bytes = Vec::new();
    file.by_ref()
        .take((MAX_PQ_KEY_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("read {label} {}: {error}", path.display()))?;
    if bytes.len() > MAX_PQ_KEY_BYTES {
        return Err(format!("{label} {} is too large", path.display()));
    }
    Ok(bytes)
}

/// Returns true when a PQ signing key is configured and parses successfully.
pub fn pq_signing_configured() -> Result<bool, String> {
    Ok(PqSigner::from_env()?.is_some())
}

/// Generate a fresh ML-DSA-65 key pair as (PKCS#8 private DER, raw public key).
pub fn generate_ml_dsa_65_keypair() -> Result<(Vec<u8>, Vec<u8>), String> {
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
        .map_err(|_| "generate ML-DSA-65 key pair failed".to_string())?;
    let private = key
        .to_pkcs8()
        .map_err(|_| "serialize ML-DSA-65 private key failed".to_string())?;
    Ok((
        private.as_ref().to_vec(),
        key.public_key().as_ref().to_vec(),
    ))
}

/// ML-DSA-65 signing key backed by PKCS#8 DER (optionally PEM-wrapped).
pub struct PqSigner {
    key: PqdsaKeyPair,
    public_key: Vec<u8>,
}

impl PqSigner {
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, String> {
        let key = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, der)
            .map_err(|_| "parse ML-DSA-65 PKCS#8 private key failed".to_string())?;
        let public_key = key.public_key().as_ref().to_vec();
        Ok(Self { key, public_key })
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        let bytes = read_pq_private_key(path, "PQ signing key")?;
        let der = if bytes.starts_with(b"-----BEGIN") {
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| "PQ signing key PEM is not UTF-8".to_string())?;
            let mut b64 = String::new();
            for line in text.lines() {
                let line = line.trim();
                if line.starts_with("-----") {
                    continue;
                }
                b64.push_str(line);
            }
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD
                .decode(b64.as_bytes())
                .map_err(|_| "PQ signing key PEM base64 is invalid".to_string())?
        } else {
            bytes
        };
        Self::from_pkcs8(&der)
    }

    pub fn from_env() -> Result<Option<Self>, String> {
        let Some(path) = env_nonempty("QAXON_PQ_SIGNING_KEY_FILE") else {
            return Ok(None);
        };
        Self::from_file(Path::new(&path)).map(Some)
    }

    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        let mut signature = vec![0u8; ML_DSA_65_SIGNING.signature_len()];
        let len = self
            .key
            .sign(message, &mut signature)
            .map_err(|_| "ML-DSA-65 sign failed".to_string())?;
        signature.truncate(len);
        Ok(signature)
    }
}

/// Verify a raw ML-DSA-65 signature over `message`.
pub fn verify_ml_dsa_65(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), String> {
    if public_key.is_empty() || signature.is_empty() {
        return Err("empty ML-DSA-65 public key or signature".into());
    }
    let key = UnparsedPublicKey::new(&ML_DSA_65 as &dyn VerificationAlgorithm, public_key);
    key.verify(message, signature)
        .map_err(|_| "invalid ML-DSA-65 signature".to_string())
}

fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    let value = value.trim().strip_prefix("pq:").unwrap_or(value.trim());
    if !value.len().is_multiple_of(2) || value.is_empty() {
        return Err("invalid hex public key length".into());
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    for chunk in value.as_bytes().chunks_exact(2) {
        let text = std::str::from_utf8(chunk).map_err(|_| "invalid hex public key".to_string())?;
        let byte =
            u8::from_str_radix(text, 16).map_err(|_| "invalid hex public key".to_string())?;
        out.push(byte);
    }
    Ok(out)
}

/// Load all pinned ML-DSA-65 public keys for `daemon_id` from
/// `QAXON_PQ_TRUST_FILE`. Each non-comment line is
/// `<daemon_id_decimal_or_0xhex> <hex-encoded-raw-public-key>`. Multiple
/// lines for one daemon id are allowed so operators can roll over ML-DSA keys
/// (pin new key alongside old, switch the signer, then remove the old pin).
pub fn trusted_pq_keys_for_daemon(daemon_id: u64) -> Result<Vec<Vec<u8>>, String> {
    let Some(path) = env_nonempty("QAXON_PQ_TRUST_FILE") else {
        return Ok(Vec::new());
    };
    let metadata =
        std::fs::metadata(&path).map_err(|error| format!("read PQ trust file {path}: {error}"))?;
    if metadata.len() as usize > MAX_PQ_TRUST_FILE_BYTES {
        return Err(format!("PQ trust file {path} is too large"));
    }
    let text = std::fs::read_to_string(&path)
        .map_err(|error| format!("read PQ trust file {path}: {error}"))?;
    let mut found = Vec::new();
    for (line_number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let id_text = parts
            .next()
            .ok_or_else(|| format!("PQ trust file line {} is empty", line_number + 1))?;
        let key_text = parts.next().ok_or_else(|| {
            format!(
                "PQ trust file line {} is missing the public key",
                line_number + 1
            )
        })?;
        if parts.next().is_some() {
            return Err(format!(
                "PQ trust file line {} has trailing fields",
                line_number + 1
            ));
        }
        let id = if let Some(hex) = id_text.strip_prefix("0x") {
            u64::from_str_radix(hex, 16)
        } else {
            id_text.parse::<u64>()
        }
        .map_err(|_| {
            format!(
                "PQ trust file line {} has invalid daemon id",
                line_number + 1
            )
        })?;
        let key = decode_hex(key_text)
            .map_err(|error| format!("PQ trust file line {}: {error}", line_number + 1))?;
        if id == daemon_id && !found.iter().any(|existing| existing == &key) {
            found.push(key);
        }
    }
    Ok(found)
}

/// Load the first pinned ML-DSA-65 public key for `daemon_id` (compatibility
/// helper; verification attempts every key returned by
/// [`trusted_pq_keys_for_daemon`]).
pub fn trusted_pq_key_for_daemon(daemon_id: u64) -> Result<Option<Vec<u8>>, String> {
    Ok(trusted_pq_keys_for_daemon(daemon_id)?.into_iter().next())
}

fn cms_pq_message(label: &str, xml: &[u8], p7s: &[u8]) -> Vec<u8> {
    let mut message = Vec::new();
    message.extend_from_slice(b"QAXON-SROS2-CMS-PQ-v1\0");
    message.extend_from_slice(&(label.len() as u32).to_le_bytes());
    message.extend_from_slice(label.as_bytes());
    let xml_hash = crate::security_config::sha256_fingerprint(xml);
    let p7s_hash = crate::security_config::sha256_fingerprint(p7s);
    message.extend_from_slice(&xml_hash);
    message.extend_from_slice(&p7s_hash);
    message
}

/// Build an ML-DSA-65 sidecar assertion for a signed SROS2 CMS artifact
/// (`permissions.p7s` / `governance.p7s`). It binds the artifact label, the
/// canonical XML bytes, and the S/MIME signature bytes.
pub fn sign_sros2_cms_sidecar(
    signer: &PqSigner,
    label: &str,
    xml: &[u8],
    p7s: &[u8],
) -> Result<Vec<u8>, String> {
    let message = cms_pq_message(label, xml, p7s);
    let signature = signer.sign(&message)?;
    let public_key = signer.public_key();
    if public_key.len() > u16::MAX as usize || signature.len() > u16::MAX as usize {
        return Err("ML-DSA-65 SROS2 CMS key or signature exceeds bounds".into());
    }
    let mut out = Vec::with_capacity(4 + public_key.len() + signature.len());
    out.extend_from_slice(&(public_key.len() as u16).to_le_bytes());
    out.extend_from_slice(public_key);
    out.extend_from_slice(&(signature.len() as u16).to_le_bytes());
    out.extend_from_slice(&signature);
    Ok(out)
}

/// Returns true when an ML-DSA CA trust file is configured for SROS2 CMS
/// sidecar assertions.
pub fn sros2_pq_trust_configured() -> bool {
    env_nonempty("QAXON_PQ_CA_TRUST_FILE").is_some()
}

/// Returns true when SROS2 CMS artifacts must carry an ML-DSA sidecar.
pub fn sros2_pq_required() -> bool {
    std::env::var("QAXON_PQ_REQUIRE_KEYSTORE")
        .ok()
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

/// Load pinned ML-DSA-65 public keys authorized for a permissions CA
/// certificate from `QAXON_PQ_CA_TRUST_FILE`. Lines are
/// `<sha256-of-CA-cert-hex> <ml-dsa-public-key-hex>` and may repeat for key
/// rollover.
pub fn trusted_sros2_pq_keys_for_ca(ca_der: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let Some(path) = env_nonempty("QAXON_PQ_CA_TRUST_FILE") else {
        return Ok(Vec::new());
    };
    let metadata = std::fs::metadata(&path)
        .map_err(|error| format!("read PQ CA trust file {path}: {error}"))?;
    if metadata.len() as usize > MAX_PQ_TRUST_FILE_BYTES {
        return Err(format!("PQ CA trust file {path} is too large"));
    }
    let text = std::fs::read_to_string(&path)
        .map_err(|error| format!("read PQ CA trust file {path}: {error}"))?;
    let ca_fp = crate::security_config::sha256_fingerprint(ca_der);
    let mut ca_hex = String::with_capacity(64);
    for byte in ca_fp {
        ca_hex.push_str(&format!("{byte:02x}"));
    }
    let mut keys = Vec::new();
    for (line_number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let ca_text = parts.next().ok_or_else(|| {
            format!(
                "PQ CA trust file line {} is missing CA fingerprint",
                line_number + 1
            )
        })?;
        let key_text = parts.next().ok_or_else(|| {
            format!(
                "PQ CA trust file line {} is missing public key",
                line_number + 1
            )
        })?;
        if parts.next().is_some() {
            return Err(format!(
                "PQ CA trust file line {} has trailing fields",
                line_number + 1
            ));
        }
        let ca_text = ca_text.strip_prefix("sha256:").unwrap_or(ca_text);
        let key = decode_hex(key_text)
            .map_err(|error| format!("PQ CA trust file line {}: {error}", line_number + 1))?;
        if ca_text.eq_ignore_ascii_case(&ca_hex) && !keys.iter().any(|existing| existing == &key) {
            keys.push(key);
        }
    }
    Ok(keys)
}

/// Verify an ML-DSA-65 sidecar assertion for a signed SROS2 CMS artifact.
pub fn verify_sros2_cms_sidecar(
    label: &str,
    xml: &[u8],
    p7s: &[u8],
    sidecar: &[u8],
    allowed_public_keys: &[Vec<u8>],
) -> Result<(), String> {
    let (public_key, signature) = parse_composite_trailer(sidecar)?;
    if !allowed_public_keys
        .iter()
        .any(|allowed| allowed.as_slice() == public_key)
    {
        return Err("SROS2 CMS ML-DSA public key is not pinned for this permissions CA".into());
    }
    let message = cms_pq_message(label, xml, p7s);
    verify_ml_dsa_65(public_key, &message, signature)
}

fn composite_message(base: &[u8], classical_payload: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(COMPOSITE_DOMAIN.len() + 4 + base.len() + 32);
    message.extend_from_slice(COMPOSITE_DOMAIN);
    message.extend_from_slice(&(base.len() as u32).to_le_bytes());
    message.extend_from_slice(base);
    let digest = crate::security_config::sha256_fingerprint(classical_payload);
    message.extend_from_slice(&digest);
    message
}

/// Build a composite PQ trailer binding `base` and the classical signature
/// envelope. Returns `Ok(None)` when no PQ signing key is configured.
pub fn encode_composite_trailer(
    base: &[u8],
    classical_payload: &[u8],
) -> Result<Option<Vec<u8>>, String> {
    let Some(signer) = PqSigner::from_env()? else {
        return Ok(None);
    };
    let message = composite_message(base, classical_payload);
    let signature = signer.sign(&message)?;
    let public_key = signer.public_key();
    if public_key.len() > u16::MAX as usize || signature.len() > u16::MAX as usize {
        return Err("ML-DSA-65 key or signature exceeds trailer bounds".into());
    }
    let mut trailer = Vec::with_capacity(4 + public_key.len() + signature.len());
    trailer.extend_from_slice(&(public_key.len() as u16).to_le_bytes());
    trailer.extend_from_slice(public_key);
    trailer.extend_from_slice(&(signature.len() as u16).to_le_bytes());
    trailer.extend_from_slice(&signature);
    Ok(Some(trailer))
}

fn parse_composite_trailer(trailer: &[u8]) -> Result<(&[u8], &[u8]), String> {
    if trailer.len() < 4 {
        return Err("truncated composite ML-DSA trailer".into());
    }
    let public_len = u16::from_le_bytes([trailer[0], trailer[1]]) as usize;
    if public_len == 0 || trailer.len() < 2 + public_len + 2 {
        return Err("truncated composite ML-DSA public key".into());
    }
    let public_key = &trailer[2..2 + public_len];
    let sig_len =
        u16::from_le_bytes([trailer[2 + public_len], trailer[2 + public_len + 1]]) as usize;
    if sig_len == 0 || trailer.len() != 4 + public_len + sig_len {
        return Err("invalid composite ML-DSA signature length".into());
    }
    let signature = &trailer[4 + public_len..];
    Ok((public_key, signature))
}

/// Verify an optional composite PQ trailer. When `QAXON_PQ_REQUIRE=1`, a
/// missing trailer or missing pinned trust entry fails closed. When present,
/// the embedded public key must exactly match the pinned key for
/// `daemon_id` and the ML-DSA-65 signature must verify over the composite
/// message.
pub fn verify_composite_trailer(
    daemon_id: u64,
    base: &[u8],
    classical_payload: &[u8],
    trailer: &[u8],
) -> Result<(), String> {
    if trailer.is_empty() {
        if pq_required() {
            return Err("ML-DSA-65 composite signature is required but missing".into());
        }
        return Ok(());
    }
    let (public_key, signature) = parse_composite_trailer(trailer)?;
    let trusted_keys = trusted_pq_keys_for_daemon(daemon_id)?;
    if trusted_keys.is_empty() {
        return Err(format!(
            "no pinned ML-DSA-65 public key for daemon {daemon_id} in QAXON_PQ_TRUST_FILE"
        ));
    }
    if !trusted_keys
        .iter()
        .any(|trusted| trusted.as_slice() == public_key)
    {
        return Err("ML-DSA-65 public key does not match any pinned key for this daemon".into());
    }
    let message = composite_message(base, classical_payload);
    verify_ml_dsa_65(public_key, &message, signature)
}

/// Encode a pinned trust entry line for a daemon id and raw public key.
pub fn trust_entry_line(daemon_id: u64, public_key: &[u8]) -> String {
    let mut out = format!("{daemon_id} ");
    for byte in public_key {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}
