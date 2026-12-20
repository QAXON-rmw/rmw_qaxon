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
use aws_lc_rs::unstable::signature::{
    PqdsaKeyPair, PqdsaSigningAlgorithm, PqdsaVerificationAlgorithm, ML_DSA_44, ML_DSA_44_SIGNING,
    ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87, ML_DSA_87_SIGNING,
};
use openssl::hash::MessageDigest;
use openssl::pkcs5::pbkdf2_hmac;
use openssl::rand::rand_bytes;
use openssl::symm::{decrypt, encrypt, Cipher};

use crate::der::{
    encode_integer_u64, encode_oid, oid_content, read_exact_tlv, read_tlv, sequence, tlv,
};
use base64::Engine as _;

const MAX_PQ_KEY_BYTES: usize = 1024 * 1024;
const MAX_PQ_TRUST_FILE_BYTES: usize = 4 * 1024 * 1024;
const COMPOSITE_DOMAIN: &[u8] = b"QAXON-PQ-COMPOSITE-v1\0";

const OID_ML_DSA_44: &str = "2.16.840.1.101.3.4.3.17";
const OID_ML_DSA_65: &str = "2.16.840.1.101.3.4.3.18";
const OID_ML_DSA_87: &str = "2.16.840.1.101.3.4.3.19";
const OID_PBES2: &str = "1.2.840.113549.1.5.13";
const OID_PBKDF2: &str = "1.2.840.113549.1.5.12";
const OID_HMAC_SHA256: &str = "1.2.840.113549.2.9";
const OID_HMAC_SHA1: &str = "1.2.840.113549.2.7";
const OID_AES128_CBC: &str = "2.16.840.1.101.3.4.1.2";
const OID_AES192_CBC: &str = "2.16.840.1.101.3.4.1.22";
const OID_AES256_CBC: &str = "2.16.840.1.101.3.4.1.42";
const PBKDF2_DEFAULT_ITERATIONS: u32 = 200_000;
const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;

/// Supported FIPS 204 ML-DSA parameter sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlDsaAlgorithm {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl MlDsaAlgorithm {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "mldsa44" | "ml-dsa-44" | "ml-dsa44" => Some(Self::MlDsa44),
            "mldsa65" | "ml-dsa-65" | "ml-dsa65" | "mldsa" | "ml-dsa" => Some(Self::MlDsa65),
            "mldsa87" | "ml-dsa-87" | "ml-dsa87" => Some(Self::MlDsa87),
            _ => None,
        }
    }

    pub fn oid(self) -> &'static str {
        match self {
            Self::MlDsa44 => OID_ML_DSA_44,
            Self::MlDsa65 => OID_ML_DSA_65,
            Self::MlDsa87 => OID_ML_DSA_87,
        }
    }

    pub fn from_oid(oid: &str) -> Option<Self> {
        match oid {
            OID_ML_DSA_44 => Some(Self::MlDsa44),
            OID_ML_DSA_65 => Some(Self::MlDsa65),
            OID_ML_DSA_87 => Some(Self::MlDsa87),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::MlDsa44 => "mldsa44",
            Self::MlDsa65 => "mldsa65",
            Self::MlDsa87 => "mldsa87",
        }
    }

    pub fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    pub fn from_public_key_len(len: usize) -> Option<Self> {
        match len {
            1312 => Some(Self::MlDsa44),
            1952 => Some(Self::MlDsa65),
            2592 => Some(Self::MlDsa87),
            _ => None,
        }
    }

    fn signing_algorithm(self) -> &'static PqdsaSigningAlgorithm {
        match self {
            Self::MlDsa44 => &ML_DSA_44_SIGNING,
            Self::MlDsa65 => &ML_DSA_65_SIGNING,
            Self::MlDsa87 => &ML_DSA_87_SIGNING,
        }
    }

    fn verification_algorithm(self) -> &'static PqdsaVerificationAlgorithm {
        match self {
            Self::MlDsa44 => &ML_DSA_44,
            Self::MlDsa65 => &ML_DSA_65,
            Self::MlDsa87 => &ML_DSA_87,
        }
    }
}

fn oid_is(content: &[u8], expected: &str) -> bool {
    oid_content(expected).is_ok_and(|oid| oid == content)
}

fn oid_string(content: &[u8]) -> Result<String, String> {
    crate::pq_x509::oid_to_string_public(content)
        .ok_or_else(|| "invalid PKCS#8 OID encoding".to_string())
}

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

/// Generate a fresh ML-DSA key pair as (PKCS#8 private DER, raw public key).
pub fn generate_ml_dsa_keypair(algorithm: MlDsaAlgorithm) -> Result<(Vec<u8>, Vec<u8>), String> {
    let key = PqdsaKeyPair::generate(algorithm.signing_algorithm())
        .map_err(|_| format!("generate ML-DSA {} key pair failed", algorithm.label()))?;
    let private = key
        .to_pkcs8()
        .map_err(|_| format!("serialize ML-DSA {} private key failed", algorithm.label()))?;
    Ok((
        private.as_ref().to_vec(),
        key.public_key().as_ref().to_vec(),
    ))
}

/// Generate a fresh ML-DSA-65 key pair as (PKCS#8 private DER, raw public key).
pub fn generate_ml_dsa_65_keypair() -> Result<(Vec<u8>, Vec<u8>), String> {
    generate_ml_dsa_keypair(MlDsaAlgorithm::MlDsa65)
}

/// ML-DSA signing key backed by PKCS#8 DER (optionally PEM-wrapped).
pub struct PqSigner {
    algorithm: MlDsaAlgorithm,
    key: PqdsaKeyPair,
    public_key: Vec<u8>,
}

impl PqSigner {
    pub fn generate(algorithm: MlDsaAlgorithm) -> Result<Self, String> {
        let (pkcs8, _) = generate_ml_dsa_keypair(algorithm)?;
        Self::from_pkcs8_with_algorithm(algorithm, &pkcs8)
    }

    pub fn algorithm(&self) -> MlDsaAlgorithm {
        self.algorithm
    }

    fn detect_pkcs8_algorithm(der: &[u8]) -> Result<MlDsaAlgorithm, String> {
        let outer = read_exact_tlv(der, 0x30, "PKCS#8 PrivateKeyInfo")?;
        let mut pos = 0;
        let version = read_tlv(outer.content, &mut pos, "PKCS#8 version")?;
        if version.tag != 0x02 || (version.content != [0] && version.content != [1]) {
            return Err("unsupported PKCS#8 version".into());
        }
        let alg = read_tlv(outer.content, &mut pos, "PKCS#8 algorithm")?;
        if alg.tag != 0x30 {
            return Err("invalid PKCS#8 AlgorithmIdentifier".into());
        }
        let mut apos = 0;
        let oid = read_tlv(alg.content, &mut apos, "PKCS#8 algorithm OID")?;
        if oid.tag != 0x06 {
            return Err("invalid PKCS#8 algorithm OID".into());
        }
        let oid = oid_string(oid.content)?;
        MlDsaAlgorithm::from_oid(&oid)
            .ok_or_else(|| format!("unsupported PKCS#8 algorithm OID {oid}"))
    }

    pub fn from_pkcs8(der: &[u8]) -> Result<Self, String> {
        let algorithm = Self::detect_pkcs8_algorithm(der)?;
        Self::from_pkcs8_with_algorithm(algorithm, der)
    }

    pub fn from_pkcs8_with_algorithm(
        algorithm: MlDsaAlgorithm,
        der: &[u8],
    ) -> Result<Self, String> {
        let key = PqdsaKeyPair::from_pkcs8(algorithm.signing_algorithm(), der).map_err(|_| {
            format!(
                "parse ML-DSA {} PKCS#8 private key failed",
                algorithm.label()
            )
        })?;
        let public_key = key.public_key().as_ref().to_vec();
        Ok(Self {
            algorithm,
            key,
            public_key,
        })
    }

    pub fn from_pem_or_der(bytes: &[u8], passphrase: Option<&[u8]>) -> Result<Self, String> {
        let (label, decoded) = decode_key_container(bytes)?;
        let der = match label.as_deref() {
            Some("ENCRYPTED PRIVATE KEY") => {
                let pass = passphrase.ok_or_else(|| {
                    "encrypted ML-DSA PKCS#8 key requires QAXON_TLS_KEY_PASSPHRASE_FILE/QAXON_TLS_KEY_PASSPHRASE (or QAXON_PKI_KEY_PASSPHRASE_FILE during enrollment)".to_string()
                })?;
                decrypt_pkcs8_der(&decoded, pass)?
            }
            Some("PRIVATE KEY") | None => {
                if is_encrypted_pkcs8_der(&decoded) {
                    let pass = passphrase.ok_or_else(|| {
                        "encrypted ML-DSA PKCS#8 key requires a passphrase".to_string()
                    })?;
                    decrypt_pkcs8_der(&decoded, pass)?
                } else {
                    decoded
                }
            }
            Some(other) => {
                return Err(format!(
                    "unsupported ML-DSA private key PEM label '{other}'"
                ))
            }
        };
        Self::from_pkcs8(&der)
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        Self::from_file_with_passphrase(path, None)
    }

    pub fn from_file_with_passphrase(
        path: &Path,
        passphrase: Option<&[u8]>,
    ) -> Result<Self, String> {
        let bytes = read_pq_private_key(path, "PQ signing key")?;
        let env_passphrase = if passphrase.is_none() {
            crate::security_config::read_key_passphrase()?
        } else {
            None
        };
        Self::from_pem_or_der(&bytes, passphrase.or(env_passphrase.as_deref()))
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
        let mut signature = vec![0u8; self.algorithm.signing_algorithm().signature_len()];
        let len = self
            .key
            .sign(message, &mut signature)
            .map_err(|_| format!("ML-DSA {} sign failed", self.algorithm.label()))?;
        signature.truncate(len);
        Ok(signature)
    }

    pub fn private_key_der(&self) -> Result<Vec<u8>, String> {
        self.key
            .to_pkcs8()
            .map(|der| der.as_ref().to_vec())
            .map_err(|_| {
                format!(
                    "serialize ML-DSA {} private key failed",
                    self.algorithm.label()
                )
            })
    }
}

/// Verify a raw ML-DSA signature for the selected parameter set.
pub fn verify_ml_dsa(
    algorithm: MlDsaAlgorithm,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    if public_key.is_empty() || signature.is_empty() {
        return Err(format!(
            "empty ML-DSA {} public key or signature",
            algorithm.label()
        ));
    }
    if public_key.len() != algorithm.public_key_len() {
        return Err(format!(
            "ML-DSA {} public key has invalid length {}",
            algorithm.label(),
            public_key.len()
        ));
    }
    let key = UnparsedPublicKey::new(
        algorithm.verification_algorithm() as &dyn VerificationAlgorithm,
        public_key,
    );
    key.verify(message, signature)
        .map_err(|_| format!("invalid ML-DSA {} signature", algorithm.label()))
}

/// Verify a raw ML-DSA-65 signature over `message`.
pub fn verify_ml_dsa_65(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), String> {
    verify_ml_dsa(MlDsaAlgorithm::MlDsa65, public_key, message, signature)
}

fn decode_key_container(bytes: &[u8]) -> Result<(Option<String>, Vec<u8>), String> {
    if bytes.starts_with(b"-----BEGIN") {
        let text = std::str::from_utf8(bytes).map_err(|_| "key PEM is not UTF-8")?;
        let mut label = None;
        let mut b64 = String::new();
        for line in text.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("-----BEGIN ") {
                label = Some(
                    rest.strip_suffix("-----")
                        .ok_or_else(|| "invalid private key PEM header".to_string())?
                        .to_string(),
                );
            } else if line.starts_with("-----") {
                continue;
            } else {
                b64.push_str(line);
            }
        }
        let label = label.ok_or_else(|| "private key PEM has no header".to_string())?;
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(b64.as_bytes())
            .map_err(|error| format!("decode private key PEM: {error}"))?;
        Ok((Some(label), decoded))
    } else {
        Ok((None, bytes.to_vec()))
    }
}

fn is_encrypted_pkcs8_der(der: &[u8]) -> bool {
    let Ok(outer) = read_exact_tlv(der, 0x30, "PKCS#8 container") else {
        return false;
    };
    let mut pos = 0;
    read_tlv(outer.content, &mut pos, "PKCS#8 container field").is_ok_and(|field| field.tag == 0x30)
}

/// Encrypt a PKCS#8 PrivateKeyInfo with PBES2/PBKDF2-HMAC-SHA256/AES-256-CBC.
pub fn encrypt_pkcs8_der(plain_der: &[u8], passphrase: &[u8]) -> Result<Vec<u8>, String> {
    if passphrase.is_empty() {
        return Err("PKCS#8 encryption passphrase is empty".into());
    }
    let _ = read_exact_tlv(plain_der, 0x30, "PKCS#8 PrivateKeyInfo")?;
    let mut salt = [0u8; 16];
    let mut iv = [0u8; 16];
    rand_bytes(&mut salt).map_err(|error| format!("generate PBKDF2 salt: {error}"))?;
    rand_bytes(&mut iv).map_err(|error| format!("generate AES-CBC IV: {error}"))?;
    let mut key = [0u8; 32];
    pbkdf2_hmac(
        passphrase,
        &salt,
        PBKDF2_DEFAULT_ITERATIONS as usize,
        MessageDigest::sha256(),
        &mut key,
    )
    .map_err(|error| format!("derive PKCS#8 encryption key: {error}"))?;
    let ciphertext = encrypt(Cipher::aes_256_cbc(), &key, Some(&iv), plain_der)
        .map_err(|error| format!("encrypt PKCS#8 private key: {error}"))?;
    let prf = sequence(&[&encode_oid(OID_HMAC_SHA256)?, &tlv(0x05, &[])]);
    let pbkdf2_params = sequence(&[
        &tlv(0x04, &salt),
        &encode_integer_u64(PBKDF2_DEFAULT_ITERATIONS as u64),
        &encode_integer_u64(32),
        &prf,
    ]);
    let kdf = sequence(&[&encode_oid(OID_PBKDF2)?, &pbkdf2_params]);
    let aes = sequence(&[&encode_oid(OID_AES256_CBC)?, &tlv(0x04, &iv)]);
    let pbes2_params = sequence(&[&kdf, &aes]);
    let alg = sequence(&[&encode_oid(OID_PBES2)?, &pbes2_params]);
    Ok(sequence(&[&alg, &tlv(0x04, &ciphertext)]))
}

/// Decrypt a PBES2/PBKDF2/AES-CBC EncryptedPrivateKeyInfo into PKCS#8 DER.
pub fn decrypt_pkcs8_der(encrypted_der: &[u8], passphrase: &[u8]) -> Result<Vec<u8>, String> {
    if passphrase.is_empty() {
        return Err("PKCS#8 decryption passphrase is empty".into());
    }
    let outer = read_exact_tlv(encrypted_der, 0x30, "EncryptedPrivateKeyInfo")?;
    let mut pos = 0;
    let alg = read_tlv(outer.content, &mut pos, "EncryptedPrivateKeyInfo algorithm")?;
    if alg.tag != 0x30 {
        return Err("invalid EncryptedPrivateKeyInfo algorithm".into());
    }
    let ciphertext = read_tlv(
        outer.content,
        &mut pos,
        "EncryptedPrivateKeyInfo encryptedData",
    )?;
    if ciphertext.tag != 0x04 || pos != outer.content.len() {
        return Err("invalid EncryptedPrivateKeyInfo encryptedData".into());
    }
    let mut apos = 0;
    let alg_oid = read_tlv(alg.content, &mut apos, "PBES2 OID")?;
    if alg_oid.tag != 0x06 || !oid_is(alg_oid.content, OID_PBES2) {
        return Err("encrypted PKCS#8 is not PBES2".into());
    }
    let params = read_tlv(alg.content, &mut apos, "PBES2 params")?;
    if params.tag != 0x30 || apos != alg.content.len() {
        return Err("invalid PBES2 parameters".into());
    }
    let mut ppos = 0;
    let kdf = read_tlv(params.content, &mut ppos, "PBES2 KDF")?;
    let scheme = read_tlv(params.content, &mut ppos, "PBES2 encryption scheme")?;
    if kdf.tag != 0x30 || scheme.tag != 0x30 || ppos != params.content.len() {
        return Err("invalid PBES2 KDF/encryption scheme".into());
    }
    let mut kpos = 0;
    let kdf_oid = read_tlv(kdf.content, &mut kpos, "PBES2 KDF OID")?;
    if kdf_oid.tag != 0x06 || !oid_is(kdf_oid.content, OID_PBKDF2) {
        return Err("unsupported PBES2 KDF (expected PBKDF2)".into());
    }
    let kdf_params = read_tlv(kdf.content, &mut kpos, "PBKDF2 params")?;
    if kdf_params.tag != 0x30 || kpos != kdf.content.len() {
        return Err("invalid PBKDF2 parameters".into());
    }
    let mut pp = 0;
    let salt = read_tlv(kdf_params.content, &mut pp, "PBKDF2 salt")?;
    if salt.tag != 0x04 {
        return Err("invalid PBKDF2 salt".into());
    }
    let iterations = read_tlv(kdf_params.content, &mut pp, "PBKDF2 iterationCount")?;
    if iterations.tag != 0x02 || iterations.content.is_empty() {
        return Err("invalid PBKDF2 iterationCount".into());
    }
    let mut iter_value = 0u32;
    for byte in iterations.content {
        iter_value = iter_value
            .checked_mul(256)
            .and_then(|value| value.checked_add(*byte as u32))
            .ok_or_else(|| "PBKDF2 iterationCount overflow".to_string())?;
    }
    if iter_value == 0 || iter_value > MAX_PBKDF2_ITERATIONS {
        return Err("PBKDF2 iterationCount is out of range".into());
    }
    let mut key_length: Option<usize> = None;
    let mut digest = MessageDigest::sha1();
    while pp < kdf_params.content.len() {
        let field = read_tlv(kdf_params.content, &mut pp, "PBKDF2 optional field")?;
        match field.tag {
            0x02 => {
                if field.content.is_empty() || key_length.is_some() {
                    return Err("invalid PBKDF2 keyLength".into());
                }
                let mut value = 0usize;
                for byte in field.content {
                    value = value
                        .checked_mul(256)
                        .and_then(|v| v.checked_add(*byte as usize))
                        .ok_or_else(|| "PBKDF2 keyLength overflow".to_string())?;
                }
                key_length = Some(value);
            }
            0x30 => {
                let mut rp = 0;
                let prf_oid = read_tlv(field.content, &mut rp, "PBKDF2 PRF OID")?;
                if prf_oid.tag != 0x06 {
                    return Err("invalid PBKDF2 PRF OID".into());
                }
                if rp < field.content.len() {
                    let null = read_tlv(field.content, &mut rp, "PBKDF2 PRF params")?;
                    if null.tag != 0x05 || !null.content.is_empty() {
                        return Err("invalid PBKDF2 PRF parameters".into());
                    }
                }
                if rp != field.content.len() {
                    return Err("trailing PBKDF2 PRF parameters".into());
                }
                if oid_is(prf_oid.content, OID_HMAC_SHA256) {
                    digest = MessageDigest::sha256();
                } else if oid_is(prf_oid.content, OID_HMAC_SHA1) {
                    digest = MessageDigest::sha1();
                } else {
                    return Err("unsupported PBKDF2 PRF".into());
                }
            }
            _ => return Err("unsupported PBKDF2 parameter".into()),
        }
    }
    let mut spos = 0;
    let scheme_oid = read_tlv(scheme.content, &mut spos, "AES-CBC OID")?;
    if scheme_oid.tag != 0x06 {
        return Err("invalid PBES2 encryption scheme OID".into());
    }
    let (cipher, expected_key_len) = if oid_is(scheme_oid.content, OID_AES256_CBC) {
        (Cipher::aes_256_cbc(), 32usize)
    } else if oid_is(scheme_oid.content, OID_AES192_CBC) {
        (Cipher::aes_192_cbc(), 24usize)
    } else if oid_is(scheme_oid.content, OID_AES128_CBC) {
        (Cipher::aes_128_cbc(), 16usize)
    } else {
        return Err("unsupported PBES2 encryption cipher".into());
    };
    let iv = read_tlv(scheme.content, &mut spos, "AES-CBC IV")?;
    if iv.tag != 0x04 || iv.content.len() != 16 || spos != scheme.content.len() {
        return Err("invalid AES-CBC IV".into());
    }
    if let Some(declared) = key_length {
        if declared != expected_key_len {
            return Err("PBKDF2 keyLength does not match AES key size".into());
        }
    }
    let mut key = vec![0u8; expected_key_len];
    pbkdf2_hmac(
        passphrase,
        salt.content,
        iter_value as usize,
        digest,
        &mut key,
    )
    .map_err(|error| format!("derive PKCS#8 decryption key: {error}"))?;
    let plaintext = decrypt(cipher, &key, Some(iv.content), ciphertext.content)
        .map_err(|error| format!("decrypt PKCS#8 private key: {error}"))?;
    let _ = read_exact_tlv(&plaintext, 0x30, "decrypted PKCS#8 PrivateKeyInfo")?;
    Ok(plaintext)
}

fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    let value = value.trim().strip_prefix("pq:").unwrap_or(value.trim());
    if !value.len().is_multiple_of(2) || value.is_empty() {
        return Err("invalid hex public key length".into());
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    for chunk in value.as_bytes().as_chunks::<2>().0 {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_dsa_variants_and_encrypted_pkcs8_roundtrip() {
        for algorithm in [
            MlDsaAlgorithm::MlDsa44,
            MlDsaAlgorithm::MlDsa65,
            MlDsaAlgorithm::MlDsa87,
        ] {
            let (pkcs8, public) = generate_ml_dsa_keypair(algorithm).unwrap();
            assert_eq!(public.len(), algorithm.public_key_len());
            let signer = PqSigner::from_pkcs8(&pkcs8).unwrap();
            assert_eq!(signer.algorithm(), algorithm);
            assert_eq!(signer.public_key(), public.as_slice());
            let signature = signer.sign(b"ml-dsa roundtrip").unwrap();
            verify_ml_dsa(algorithm, &public, b"ml-dsa roundtrip", &signature).unwrap();
            assert!(verify_ml_dsa(algorithm, &public, b"tampered", &signature).is_err());
            assert!(
                verify_ml_dsa(
                    MlDsaAlgorithm::MlDsa65,
                    &public,
                    b"ml-dsa roundtrip",
                    &signature
                )
                .is_err()
                    || algorithm == MlDsaAlgorithm::MlDsa65
            );

            let encrypted = encrypt_pkcs8_der(&pkcs8, b"correct horse battery staple").unwrap();
            let decrypted = decrypt_pkcs8_der(&encrypted, b"correct horse battery staple").unwrap();
            assert_eq!(decrypted, pkcs8);
            assert!(decrypt_pkcs8_der(&encrypted, b"wrong passphrase").is_err());
            let mut tampered = encrypted.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 1;
            assert!(decrypt_pkcs8_der(&tampered, b"correct horse battery staple").is_err());
            let pem = crate::pq_x509::der_to_pem(&encrypted, "ENCRYPTED PRIVATE KEY");
            let loaded =
                PqSigner::from_pem_or_der(pem.as_bytes(), Some(b"correct horse battery staple"))
                    .unwrap();
            assert_eq!(loaded.algorithm(), algorithm);
            assert_eq!(loaded.public_key(), public.as_slice());
        }
    }
}
