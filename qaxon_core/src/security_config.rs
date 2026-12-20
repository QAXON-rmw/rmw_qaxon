//! Authenticated transport credentials and SROS2 keystore permission engine.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use glob::Pattern;
use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::ocsp::{
    OcspCertId, OcspCertStatus, OcspFlag, OcspRequest, OcspResponse, OcspResponseStatus,
};
use openssl::pkcs7::{Pkcs7, Pkcs7Flags};
use openssl::pkey::{PKey, Private, Public};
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
    SubjectPublicKeyInfoDer, UnixTime,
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

fn external_scheme_name(scheme: rustls::SignatureScheme) -> &'static str {
    use rustls::SignatureScheme as S;
    match scheme {
        S::ECDSA_NISTP256_SHA256 => "ecdsa_nistp256_sha256",
        S::ECDSA_NISTP384_SHA384 => "ecdsa_nistp384_sha384",
        S::ECDSA_NISTP521_SHA512 => "ecdsa_nistp521_sha512",
        S::RSA_PSS_SHA256 => "rsa_pss_sha256",
        S::RSA_PSS_SHA384 => "rsa_pss_sha384",
        S::RSA_PSS_SHA512 => "rsa_pss_sha512",
        S::ED25519 => "ed25519",
        _ => "unsupported",
    }
}

#[derive(Debug)]
struct ExternalSignerInstance {
    command: PathBuf,
    scheme: rustls::SignatureScheme,
    timeout: Duration,
}

impl rustls::sign::Signer for ExternalSignerInstance {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        run_external_signer(&self.command, self.scheme, message, self.timeout)
            .map_err(rustls::Error::General)
    }

    fn scheme(&self) -> rustls::SignatureScheme {
        self.scheme
    }
}

#[derive(Debug)]
struct ExternalSigner {
    command: PathBuf,
    scheme: rustls::SignatureScheme,
    algorithm: rustls::SignatureAlgorithm,
    spki: SubjectPublicKeyInfoDer<'static>,
    timeout: Duration,
}

impl rustls::sign::SigningKey for ExternalSigner {
    fn choose_scheme(
        &self,
        offered: &[rustls::SignatureScheme],
    ) -> Option<Box<dyn rustls::sign::Signer>> {
        offered.contains(&self.scheme).then(|| {
            Box::new(ExternalSignerInstance {
                command: self.command.clone(),
                scheme: self.scheme,
                timeout: self.timeout,
            }) as Box<dyn rustls::sign::Signer>
        })
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(self.spki.clone())
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        self.algorithm
    }
}

fn run_external_signer(
    command: &Path,
    scheme: rustls::SignatureScheme,
    message: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new(command)
        .arg("sign")
        .arg(external_scheme_name(scheme))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("spawn external signer {}: {error}", command.display()))?;
    {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| "external signer stdin unavailable".to_string())?;
        stdin
            .write_all(message)
            .map_err(|error| format!("write external signer stdin: {error}"))?;
    }
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("external signer timed out".into());
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => return Err(format!("wait external signer: {error}")),
        }
    }
    let output = child
        .wait_with_output()
        .map_err(|error| format!("collect external signer output: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "external signer failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    if output.stdout.is_empty() || output.stdout.len() > 16 * 1024 {
        return Err("external signer returned an empty or oversized signature".into());
    }
    Ok(output.stdout)
}

fn scheme_for_pkey<T: openssl::pkey::HasPublic>(
    key: &openssl::pkey::PKeyRef<T>,
) -> Result<SignatureScheme, String> {
    use openssl::pkey::Id;
    match key.id() {
        Id::EC => {
            let ec = key
                .ec_key()
                .map_err(|error| format!("read EC public key: {error}"))?;
            let curve = ec
                .group()
                .curve_name()
                .ok_or_else(|| "EC key has no named curve".to_string())?;
            match curve {
                openssl::nid::Nid::X9_62_PRIME256V1 => Ok(SignatureScheme::ECDSA_NISTP256_SHA256),
                openssl::nid::Nid::SECP384R1 => Ok(SignatureScheme::ECDSA_NISTP384_SHA384),
                openssl::nid::Nid::SECP521R1 => Ok(SignatureScheme::ECDSA_NISTP521_SHA512),
                other => Err(format!(
                    "unsupported EC curve for control signature: {other:?}"
                )),
            }
        }
        Id::RSA => Ok(SignatureScheme::RSA_PSS_SHA256),
        Id::ED25519 => Ok(SignatureScheme::ED25519),
        other => Err(format!(
            "unsupported public key type for control signature: {other:?}"
        )),
    }
}

fn digest_and_rsa_pss(scheme: SignatureScheme) -> Result<(MessageDigest, bool), String> {
    match scheme {
        SignatureScheme::ECDSA_NISTP256_SHA256 => Ok((MessageDigest::sha256(), false)),
        SignatureScheme::ECDSA_NISTP384_SHA384 => Ok((MessageDigest::sha384(), false)),
        SignatureScheme::ECDSA_NISTP521_SHA512 => Ok((MessageDigest::sha512(), false)),
        SignatureScheme::RSA_PSS_SHA256 => Ok((MessageDigest::sha256(), true)),
        SignatureScheme::RSA_PSS_SHA384 => Ok((MessageDigest::sha384(), true)),
        SignatureScheme::RSA_PSS_SHA512 => Ok((MessageDigest::sha512(), true)),
        other => Err(format!("unsupported control signature scheme: {other:?}")),
    }
}

fn verify_control_signature_with_scheme(
    public: &PKey<Public>,
    scheme: SignatureScheme,
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    use openssl::rsa::Padding;
    if scheme == SignatureScheme::ED25519 {
        let mut verifier = Verifier::new_without_digest(public)
            .map_err(|error| format!("create Ed25519 verifier: {error}"))?;
        let ok = verifier
            .verify_oneshot(signature, message)
            .map_err(|error| format!("verify Ed25519 signature: {error}"))?;
        return if ok {
            Ok(())
        } else {
            Err("Ed25519 signature does not verify".into())
        };
    }
    let (digest, is_pss) = digest_and_rsa_pss(scheme)?;
    let mut verifier = Verifier::new(digest, public)
        .map_err(|error| format!("create control-signature verifier: {error}"))?;
    if is_pss {
        verifier
            .set_rsa_padding(Padding::PKCS1_PSS)
            .map_err(|error| format!("set RSA-PSS padding: {error}"))?;
        verifier
            .set_rsa_pss_saltlen(openssl::sign::RsaPssSaltlen::DIGEST_LENGTH)
            .map_err(|error| format!("set RSA-PSS salt length: {error}"))?;
    }
    verifier
        .update(message)
        .map_err(|error| format!("update control-signature verifier: {error}"))?;
    let ok = verifier
        .verify(signature)
        .map_err(|error| format!("verify control signature: {error}"))?;
    if ok {
        Ok(())
    } else {
        Err("control signature does not verify".into())
    }
}

fn is_ml_dsa_signature_scheme(scheme: SignatureScheme) -> bool {
    matches!(
        scheme,
        SignatureScheme::ML_DSA_44 | SignatureScheme::ML_DSA_65 | SignatureScheme::ML_DSA_87
    )
}

fn verify_ml_dsa_tls13_signature(
    cert_der: &[u8],
    message: &[u8],
    dss: &DigitallySignedStruct,
) -> Result<(), String> {
    let parsed = crate::pq_x509::parse_certificate(cert_der)?;
    let algorithm = parsed
        .ml_dsa_public_key_algorithm()
        .ok_or_else(|| "certificate does not carry an ML-DSA public key".to_string())?;
    let expected = crate::pq_x509::ml_dsa_tls_scheme(algorithm);
    if dss.scheme != expected {
        return Err(format!(
            "ML-DSA certificate key requires TLS signature scheme {expected:?}, got {:?}",
            dss.scheme
        ));
    }
    crate::pq_x509::verify_tls13_ml_dsa_signature(cert_der, message, dss.signature())
}

fn verify_ml_dsa_tls12_rejected(dss: &DigitallySignedStruct) -> Result<(), RustlsError> {
    if is_ml_dsa_signature_scheme(dss.scheme) {
        return Err(RustlsError::General(format!(
            "{:?} ML-DSA signatures are only supported with TLS 1.3",
            dss.scheme
        )));
    }
    Ok(())
}

fn extend_ml_dsa_schemes(schemes: &mut Vec<SignatureScheme>) {
    for scheme in [
        SignatureScheme::ML_DSA_44,
        SignatureScheme::ML_DSA_65,
        SignatureScheme::ML_DSA_87,
    ] {
        if !schemes.contains(&scheme) {
            schemes.push(scheme);
        }
    }
}

fn verify_control_signature(
    public: &PKey<Public>,
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    if public.id() == openssl::pkey::Id::RSA {
        let mut last_error = "invalid RSA-PSS control signature".to_string();
        for scheme in [
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
        ] {
            match verify_control_signature_with_scheme(public, scheme, message, signature) {
                Ok(()) => return Ok(()),
                Err(error) => last_error = error,
            }
        }
        return Err(last_error);
    }
    let scheme = scheme_for_pkey(public)?;
    verify_control_signature_with_scheme(public, scheme, message, signature)
}

pub(crate) fn verify_control_signature_with_scheme_for_key(
    public: &PKey<Public>,
    scheme: SignatureScheme,
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    verify_control_signature_with_scheme(public, scheme, message, signature)
}

pub(crate) fn scheme_for_control_key(public: &PKey<Public>) -> Result<SignatureScheme, String> {
    scheme_for_pkey(public)
}

pub(crate) fn verify_control_signature_for_key(
    public: &PKey<Public>,
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    verify_control_signature(public, message, signature)
}

fn verify_external_self_test(
    cert: &X509,
    scheme: rustls::SignatureScheme,
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    let public = cert
        .public_key()
        .map_err(|error| format!("read external signer certificate key: {error}"))?;
    let expected = scheme_for_pkey(&public)?;
    if expected != scheme {
        return Err(format!(
            "external signer scheme {scheme:?} does not match certificate key scheme {expected:?}"
        ));
    }
    verify_control_signature_with_scheme(&public, scheme, message, signature)
        .map_err(|error| format!("external signer self-test failed: {error}"))
}

fn load_provider_signer(
    provider: &str,
    leaf_der: &[u8],
    certificate_path: &str,
) -> Result<(Arc<dyn rustls::sign::SigningKey>, rustls::SignatureScheme), String> {
    let mldsa_cert = crate::pq_x509::is_ml_dsa_certificate(leaf_der);
    if mldsa_cert {
        if matches!(provider, "mldsa" | "ml-dsa" | "pq") {
            return crate::pq_x509::load_ml_dsa_tls_signer(leaf_der, certificate_path);
        }
        return Err(format!(
            "certificate {certificate_path} uses ML-DSA; set QAXON_TLS_KEY_PROVIDER=mldsa and QAXON_TLS_PQ_KEY_FILE"
        ));
    }
    if matches!(provider, "mldsa" | "ml-dsa" | "pq") {
        return Err(format!(
            "QAXON_TLS_KEY_PROVIDER={provider} requires an ML-DSA certificate at {certificate_path}"
        ));
    }
    let native_pkcs11 =
        matches!(provider, "pkcs11" | "hsm") && env_nonempty("QAXON_PKCS11_MODULE").is_some();
    if native_pkcs11 {
        return crate::hsm::load_pkcs11_signer(leaf_der, certificate_path);
    }
    if provider == "tpm" && env_nonempty("QAXON_TPM2_DEVICE").is_some() {
        return crate::tpm::load_tpm2_tls_signer(leaf_der, certificate_path);
    }
    load_external_signer(leaf_der, certificate_path)
}

fn load_external_signer(
    leaf_der: &[u8],
    certificate_path: &str,
) -> Result<(Arc<dyn rustls::sign::SigningKey>, rustls::SignatureScheme), String> {
    use openssl::nid::Nid;
    let command = env_nonempty("QAXON_EXTERNAL_SIGNER_CMD").ok_or_else(|| {
        "QAXON_EXTERNAL_SIGNER_CMD is required for non-file key providers".to_string()
    })?;
    let command = PathBuf::from(command);
    if !command.is_file() {
        return Err(format!(
            "QAXON_EXTERNAL_SIGNER_CMD does not exist or is not a file: {}",
            command.display()
        ));
    }
    let timeout_ms = std::env::var("QAXON_EXTERNAL_SIGNER_TIMEOUT_MS")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(3000)
        .clamp(100, 60_000);
    let timeout = Duration::from_millis(timeout_ms);
    let cert = X509::from_der(leaf_der)
        .map_err(|error| format!("parse certificate {certificate_path}: {error}"))?;
    let public = cert
        .public_key()
        .map_err(|error| format!("read certificate public key {certificate_path}: {error}"))?;
    let scheme = match public.id() {
        openssl::pkey::Id::EC => {
            let ec = public
                .ec_key()
                .map_err(|error| format!("read EC public key: {error}"))?;
            let curve = ec
                .group()
                .curve_name()
                .ok_or_else(|| "external signer EC key has no named curve".to_string())?;
            match curve {
                Nid::X9_62_PRIME256V1 => rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                Nid::SECP384R1 => rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
                Nid::SECP521R1 => rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
                other => {
                    return Err(format!(
                        "unsupported EC curve for external signer: {other:?}"
                    ))
                }
            }
        }
        openssl::pkey::Id::RSA => rustls::SignatureScheme::RSA_PSS_SHA256,
        openssl::pkey::Id::ED25519 => rustls::SignatureScheme::ED25519,
        other => return Err(format!("unsupported external signer key type: {other:?}")),
    };
    let algorithm = match scheme {
        rustls::SignatureScheme::ECDSA_NISTP256_SHA256
        | rustls::SignatureScheme::ECDSA_NISTP384_SHA384
        | rustls::SignatureScheme::ECDSA_NISTP521_SHA512 => rustls::SignatureAlgorithm::ECDSA,
        rustls::SignatureScheme::RSA_PSS_SHA256
        | rustls::SignatureScheme::RSA_PSS_SHA384
        | rustls::SignatureScheme::RSA_PSS_SHA512 => rustls::SignatureAlgorithm::RSA,
        rustls::SignatureScheme::ED25519 => rustls::SignatureAlgorithm::ED25519,
        _ => return Err("unsupported external signer scheme".into()),
    };
    let spki_der = public
        .public_key_to_der()
        .map_err(|error| format!("encode certificate SPKI: {error}"))?;
    let test_message = b"QAXON-EXTERNAL-SIGNER-SELFTEST-v1";
    let signature = run_external_signer(&command, scheme, test_message, timeout)?;
    verify_external_self_test(&cert, scheme, test_message, &signature)?;
    let signer = ExternalSigner {
        command,
        scheme,
        algorithm,
        spki: SubjectPublicKeyInfoDer::from(spki_der).into_owned(),
        timeout,
    };
    Ok((Arc::new(signer), scheme))
}

/// Loaded TLS material plus verification policy.
pub struct TlsCredentials {
    pub roots: Arc<RootCertStore>,
    pub root_certs_der: Vec<Vec<u8>>,
    pub cert_chain: Vec<CertificateDer<'static>>,
    pub key: Option<PrivateKeyDer<'static>>,
    pub signing_key: Option<PKey<Private>>,
    pub external_signer: Option<Arc<dyn rustls::sign::SigningKey>>,
    pub external_scheme: Option<rustls::SignatureScheme>,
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
    /// Permit loopback/private revocation URLs captured at credential load.
    pub revocation_allow_private: bool,
    /// SROS2 certificates carry the enclave in CN and no DNS SAN; permit a
    /// verified chain with a CN beginning `/` when normal name validation fails.
    pub allow_cn_fallback: bool,
    /// True when trust comes only from `QAXON_TLS_PINNED_SHA256` (no CA).
    pub pinned_only: bool,
}

impl Clone for TlsCredentials {
    fn clone(&self) -> Self {
        Self {
            roots: self.roots.clone(),
            root_certs_der: self.root_certs_der.clone(),
            cert_chain: self.cert_chain.clone(),
            key: self.key.as_ref().map(|key| key.clone_key()),
            signing_key: self.signing_key.clone(),
            external_signer: self.external_signer.clone(),
            external_scheme: self.external_scheme,
            server_name: self.server_name.clone(),
            pins: self.pins.clone(),
            crls: self.crls.clone(),
            ocsp_response: self.ocsp_response.clone(),
            require_ocsp: self.require_ocsp,
            online_revocation: self.online_revocation,
            revocation_allow_private: self.revocation_allow_private,
            allow_cn_fallback: self.allow_cn_fallback,
            pinned_only: self.pinned_only,
        }
    }
}

type TlsCredentialsCache =
    HashMap<(Option<String>, Option<[u8; 32]>), Result<Option<TlsCredentials>, String>>;

fn tls_credentials_cache() -> &'static Mutex<TlsCredentialsCache> {
    static CACHE: std::sync::OnceLock<Mutex<TlsCredentialsCache>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Clear the process-local parsed TLS credential cache (test/rotation helper).
pub fn clear_tls_credentials_cache() {
    tls_credentials_cache().lock().unwrap().clear();
}

impl TlsCredentials {
    /// Load (or return a cached copy of) the process TLS credentials.
    ///
    /// The cache key includes the enclave hint and a content fingerprint of
    /// every configured TLS source file and environment variable, so runtime
    /// file/environment changes still reload immediately. Caching avoids
    /// re-parsing private keys and re-running the external signer self-test on
    /// every discovery HELLO, handshake, or maintenance-loop tick.
    pub fn from_env(enclave_hint: Option<&str>) -> Result<Option<Self>, String> {
        let fingerprint = tls_source_fingerprint(enclave_hint)?;
        let key = (enclave_hint.map(str::to_string), fingerprint);
        {
            let cache = tls_credentials_cache().lock().unwrap();
            if let Some(cached) = cache.get(&key) {
                return cached.clone();
            }
        }
        let result = Self::from_env_uncached(enclave_hint);
        {
            let mut cache = tls_credentials_cache().lock().unwrap();
            if cache.len() > 64 {
                cache.clear();
            }
            cache.insert(key, result.clone());
        }
        result
    }

    fn from_env_uncached(enclave_hint: Option<&str>) -> Result<Option<Self>, String> {
        let ca_file = env_nonempty("QAXON_TLS_CA_FILE");
        let cert_file = env_nonempty("QAXON_TLS_CERT_FILE");
        let key_file = env_nonempty("QAXON_TLS_KEY_FILE");
        let pinned = env_nonempty("QAXON_TLS_PINNED_SHA256");
        let server_name =
            env_nonempty("QAXON_TLS_SERVER_NAME").unwrap_or_else(|| "qaxon".to_string());
        let keystore = env_nonempty("ROS_SECURITY_KEYSTORE");
        let key_provider = env_nonempty("QAXON_TLS_KEY_PROVIDER")
            .unwrap_or_else(|| "file".to_string())
            .to_ascii_lowercase();
        let external_provider = match key_provider.as_str() {
            "file" => false,
            "external" | "command" | "hsm" | "tpm" | "pkcs11" | "mldsa" | "ml-dsa" | "pq" => true,
            other => {
                return Err(format!(
                    "invalid QAXON_TLS_KEY_PROVIDER '{other}'; expected file, external, hsm, tpm, pkcs11, mldsa, or command"
                ))
            }
        };
        if external_provider && key_file.is_some() {
            return Err(
                "QAXON_TLS_KEY_FILE must not be set when QAXON_TLS_KEY_PROVIDER selects an external/HSM signer"
                    .into(),
            );
        }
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
        let revocation_allow_private = env_bool_flag("QAXON_TLS_REVOCATION_ALLOW_PRIVATE");

        if let Some(ca_path) = ca_file {
            let cert_path = cert_file.ok_or_else(|| {
                "QAXON_TLS_CERT_FILE is required when QAXON_TLS_CA_FILE is set".to_string()
            })?;
            let (roots, root_certs_der) = load_root_store(Path::new(&ca_path))?;
            let cert_chain = load_cert_chain(Path::new(&cert_path))?;
            let (key, signing_key, external_signer, external_scheme) = if external_provider {
                let leaf = cert_chain.first().ok_or_else(|| {
                    format!("certificate file {cert_path} contains no certificates")
                })?;
                ensure_certificate_current(leaf.as_ref())?;
                let (signer, scheme) =
                    load_provider_signer(&key_provider, leaf.as_ref(), &cert_path)?;
                (None, None, Some(signer), Some(scheme))
            } else {
                let key_path = key_file.ok_or_else(|| {
                    "QAXON_TLS_KEY_FILE is required when QAXON_TLS_CA_FILE is set".to_string()
                })?;
                let signing_key = Some(load_signing_key(Path::new(&key_path))?);
                let key = Some(load_private_key(Path::new(&key_path))?);
                (key, signing_key, None, None)
            };
            let credentials = Self {
                roots: Arc::new(roots),
                root_certs_der,
                cert_chain,
                key,
                signing_key,
                external_signer,
                external_scheme,
                server_name,
                pins: pins.unwrap_or_default(),
                crls,
                ocsp_response,
                require_ocsp,
                online_revocation,
                revocation_allow_private,
                allow_cn_fallback: false,
                pinned_only: false,
            };
            credentials.validate_stapled_ocsp()?;
            credentials.validate_ml_dsa_revocation_configuration()?;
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
            crate::hardening::verify_private_secret_directory(&keystore_path, "ROS keystore")?;
            let enclave_dir = enclave_dir(&keystore_path, &enclave);
            let cert_path = enclave_dir.join("cert.pem");
            let key_path = enclave_dir.join("key.pem");
            if !cert_path.is_file() || (!external_provider && !key_path.is_file()) {
                return Err(format!(
                    "ROS_SECURITY_KEYSTORE is set but enclave '{enclave}' has no usable cert.pem/key.pem at {}; create it with 'ros2 security create_enclave' or set QAXON_TLS_* explicitly",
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
            let (key, signing_key, external_signer, external_scheme) = if external_provider {
                let (signer, scheme) = load_provider_signer(
                    &key_provider,
                    leaf.as_ref(),
                    &cert_path.to_string_lossy(),
                )?;
                (None, None, Some(signer), Some(scheme))
            } else {
                let signing_key_value = load_enclave_signing_key(&key_path)?;
                let certificate = X509::from_der(leaf.as_ref()).map_err(|error| {
                    format!("parse certificate {}: {error}", cert_path.display())
                })?;
                let public_key = certificate.public_key().map_err(|error| {
                    format!("read public key of {}: {error}", cert_path.display())
                })?;
                if !signing_key_value.public_eq(&public_key) {
                    return Err(format!(
                        "enclave {enclave} private key does not match {}",
                        cert_path.display()
                    ));
                }
                let key = Some(load_enclave_private_key(&key_path)?);
                (key, Some(signing_key_value), None, None)
            };
            let credentials = Self {
                roots: Arc::new(roots),
                root_certs_der,
                cert_chain,
                key,
                signing_key,
                external_signer,
                external_scheme,
                server_name,
                pins: pins.unwrap_or_default(),
                crls,
                ocsp_response,
                require_ocsp,
                online_revocation,
                revocation_allow_private,
                allow_cn_fallback: true,
                pinned_only: false,
            };
            credentials.validate_stapled_ocsp()?;
            credentials.validate_ml_dsa_revocation_configuration()?;
            return Ok(Some(credentials));
        }

        if let Some(pins) = pins {
            let cert_path = cert_file.ok_or_else(|| {
                "QAXON_TLS_CERT_FILE is required when QAXON_TLS_PINNED_SHA256 is set without QAXON_TLS_CA_FILE"
                    .to_string()
            })?;
            let roots = RootCertStore::empty();
            let cert_chain = load_cert_chain(Path::new(&cert_path))?;
            let (key, signing_key, external_signer, external_scheme) = if external_provider {
                let leaf = cert_chain.first().ok_or_else(|| {
                    format!("certificate file {cert_path} contains no certificates")
                })?;
                ensure_certificate_current(leaf.as_ref())?;
                let (signer, scheme) =
                    load_provider_signer(&key_provider, leaf.as_ref(), &cert_path)?;
                (None, None, Some(signer), Some(scheme))
            } else {
                let key_path = key_file.ok_or_else(|| {
                    "QAXON_TLS_KEY_FILE is required when QAXON_TLS_PINNED_SHA256 is set without QAXON_TLS_CA_FILE"
                        .to_string()
                })?;
                let signing_key = Some(load_signing_key(Path::new(&key_path))?);
                let key = Some(load_private_key(Path::new(&key_path))?);
                (key, signing_key, None, None)
            };
            let credentials = Self {
                roots: Arc::new(roots),
                root_certs_der: Vec::new(),
                cert_chain,
                key,
                signing_key,
                external_signer,
                external_scheme,
                server_name,
                pins,
                crls,
                ocsp_response,
                require_ocsp,
                online_revocation,
                revocation_allow_private,
                allow_cn_fallback: false,
                pinned_only: true,
            };
            credentials.validate_stapled_ocsp()?;
            credentials.validate_ml_dsa_revocation_configuration()?;
            return Ok(Some(credentials));
        }

        if external_provider {
            return Err(
                "external/HSM key provider requires QAXON_TLS_CA_FILE/QAXON_TLS_CERT_FILE, QAXON_TLS_PINNED_SHA256+QAXON_TLS_CERT_FILE, or ROS_SECURITY_KEYSTORE"
                    .into(),
            );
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
        let inner = if self.pinned_only || self.roots.roots.is_empty() {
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
            pinned_only: self.pinned_only,
            crls: self.crls.clone(),
            require_ocsp: self.require_ocsp,
            online_revocation: self.online_revocation,
            revocation_allow_private: self.revocation_allow_private,
            allow_cn_fallback: self.allow_cn_fallback,
        }))
    }

    /// Build a client-certificate verifier requiring a certificate signed by
    /// the configured CA (and matching any configured pin).
    pub fn client_verifier(
        &self,
        provider: Arc<CryptoProvider>,
    ) -> Result<Arc<dyn ClientCertVerifier>, String> {
        let inner: Option<Arc<dyn ClientCertVerifier>> =
            if self.pinned_only || self.roots.roots.is_empty() {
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
            pinned_only: self.pinned_only,
            crls: self.crls.clone(),
            require_ocsp: self.require_ocsp,
            online_revocation: self.online_revocation,
            revocation_allow_private: self.revocation_allow_private,
        }))
    }

    fn validate_ml_dsa_revocation_configuration(&self) -> Result<(), String> {
        let pq_chain = self
            .cert_chain
            .iter()
            .any(|cert| crate::pq_x509::is_ml_dsa_certificate(cert.as_ref()))
            || self
                .root_certs_der
                .iter()
                .any(|cert| crate::pq_x509::is_ml_dsa_certificate(cert));
        if pq_chain
            && (!self.crls.is_empty()
                || !self.ocsp_response.is_empty()
                || self.require_ocsp
                || self.online_revocation)
        {
            return Err(
                "revocation checking (QAXON_TLS_CRL_FILE, QAXON_TLS_OCSP_RESPONSE_FILE, QAXON_TLS_REQUIRE_OCSP, QAXON_TLS_ONLINE_REVOCATION) is not supported with ML-DSA certificate chains; use classical certificates for CRL/OCSP revocation or remove the revocation configuration"
                    .into(),
            );
        }
        Ok(())
    }

    fn validate_stapled_ocsp(&self) -> Result<(), String> {
        if self.ocsp_response.is_empty() {
            return Ok(());
        }
        let Some(leaf) = self.cert_chain.first() else {
            return Err("OCSP response configured without a certificate".into());
        };
        if crate::pq_x509::is_ml_dsa_certificate(leaf.as_ref()) {
            return Err(
                "stapled OCSP with ML-DSA certificates is not supported; remove QAXON_TLS_OCSP_RESPONSE_FILE"
                    .into(),
            );
        }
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

    /// Sign a control-plane payload (discovery HELLO, revocation push, or QKD
    /// control) with either the OpenSSL file key or an external HSM/TPM
    /// signer command.
    pub fn sign_message(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        if let Some(signer) = self.external_signer.as_ref() {
            let scheme = self
                .external_scheme
                .ok_or_else(|| "external signer scheme is missing".to_string())?;
            let signer = signer.choose_scheme(&[scheme]).ok_or_else(|| {
                "external signer does not support its configured scheme".to_string()
            })?;
            return signer.sign(message).map_err(|error| error.to_string());
        }
        let key = self
            .signing_key
            .as_ref()
            .ok_or_else(|| "TLS HELLO signing key is unavailable".to_string())?;
        let scheme = scheme_for_pkey(key)
            .map_err(|error| format!("select control signing scheme: {error}"))?;
        if scheme == SignatureScheme::ED25519 {
            let mut signer = Signer::new_without_digest(key)
                .map_err(|error| format!("create Ed25519 control signer: {error}"))?;
            return signer
                .sign_oneshot_to_vec(message)
                .map_err(|error| format!("sign control message: {error}"));
        }
        let (digest, is_pss) = digest_and_rsa_pss(scheme)?;
        let mut signer =
            Signer::new(digest, key).map_err(|error| format!("create control signer: {error}"))?;
        if is_pss {
            signer
                .set_rsa_padding(openssl::rsa::Padding::PKCS1_PSS)
                .map_err(|error| format!("set RSA-PSS padding: {error}"))?;
            signer
                .set_rsa_pss_saltlen(openssl::sign::RsaPssSaltlen::DIGEST_LENGTH)
                .map_err(|error| format!("set RSA-PSS salt length: {error}"))?;
        }
        signer
            .update(message)
            .map_err(|error| format!("sign control message: {error}"))?;
        signer
            .sign_to_vec()
            .map_err(|error| format!("sign control message: {error}"))
    }

    /// Return a rustls server certificate resolver for external/HSM keys.
    /// File-backed credentials use the builder's direct certificate methods.
    pub fn server_cert_resolver(
        &self,
    ) -> Result<Option<Arc<dyn rustls::server::ResolvesServerCert>>, String> {
        let Some(signer) = self.external_signer.as_ref() else {
            return Ok(None);
        };
        let mut certified =
            rustls::sign::CertifiedKey::new(self.cert_chain.clone(), signer.clone());
        if !self.ocsp_response.is_empty() {
            certified.ocsp = Some(self.ocsp_response.clone());
        }
        let resolver: Arc<dyn rustls::server::ResolvesServerCert> =
            Arc::new(rustls::sign::SingleCertAndKey::from(certified));
        Ok(Some(resolver))
    }

    /// Return a rustls client certificate resolver for external/HSM keys.
    pub fn client_cert_resolver(
        &self,
    ) -> Result<Option<Arc<dyn rustls::client::ResolvesClientCert>>, String> {
        let Some(signer) = self.external_signer.as_ref() else {
            return Ok(None);
        };
        let mut certified =
            rustls::sign::CertifiedKey::new(self.cert_chain.clone(), signer.clone());
        if !self.ocsp_response.is_empty() {
            certified.ocsp = Some(self.ocsp_response.clone());
        }
        let resolver: Arc<dyn rustls::client::ResolvesClientCert> =
            Arc::new(rustls::sign::SingleCertAndKey::from(certified));
        Ok(Some(resolver))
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

pub(crate) fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

const MAX_PRIVATE_KEY_FILE_BYTES: usize = 1024 * 1024;

/// Parse the strict-key-permissions switch. Explicit `QAXON_TLS_KEY_FILE`,
/// passphrase files, and ACME account keys are strict (`0600`) by default;
/// SROS2 keystore keys remain
/// warn-by-default for compatibility with `ros2 security create_enclave`
/// (which commonly creates 0644 files under a 022 umask). Setting
/// `QAXON_STRICT_KEY_PERMISSIONS=1` enforces 0600 everywhere, and `0` restores
/// warn-only behavior for explicit keys.
fn strict_key_permissions_for(label: &str) -> bool {
    match std::env::var("QAXON_STRICT_KEY_PERMISSIONS") {
        Ok(value) => matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        Err(_) => matches!(
            label,
            "private key"
                | "key passphrase file"
                | "audit remote token file"
                | "audit remote client key"
                | "PKI password file"
                | "PKI client key"
                | "PKI ACME account key"
                | "audit HMAC key file"
                | "revocation push key file"
                | "OCSP responder key"
                | "OCSP responder TLS key"
                | "OCSP responder auth token file"
                | "OCSP client auth token file"
                | "QKD control key file"
                | "QKD control peer keys file"
                | "PKCS#11 PIN file"
        ),
    }
}

/// Read a private key file with owner, mode, and symlink checks.
///
/// World-writable key files are always rejected. Group/world-readable or
/// writable files trigger an `insecure_key_permissions` audit event; setting
/// `QAXON_STRICT_KEY_PERMISSIONS=1` rejects them unless mode is at most `0600`
/// (explicit TLS keys and passphrase files are strict by default).
/// This is a defense-in-depth check: processes running with the same Unix UID
/// remain outside the cryptographic isolation boundary.
pub(crate) fn read_private_key_bytes(path: &Path, label: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::sync::OnceLock;
    static WARNED: OnceLock<Mutex<std::collections::HashSet<PathBuf>>> = OnceLock::new();
    crate::hardening::verify_private_parent(path, label)?;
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
        if strict_key_permissions_for(label) {
            return Err(format!(
                "{detail} (strict key permissions; set QAXON_STRICT_KEY_PERMISSIONS=1 to enforce or 0 for warn-only keystore compatibility)"
            ));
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

pub(crate) fn read_key_passphrase() -> Result<Option<Vec<u8>>, String> {
    if let Some(path) = env_nonempty("QAXON_TLS_KEY_PASSPHRASE_FILE") {
        let bytes = read_private_key_bytes(Path::new(&path), "key passphrase file")?;
        let bytes = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
        let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
        if bytes.is_empty() {
            return Err("key passphrase file is empty".into());
        }
        return Ok(Some(bytes.to_vec()));
    }
    // Do not trim inline passphrases: leading/trailing spaces are significant.
    if let Ok(passphrase) = std::env::var("QAXON_TLS_KEY_PASSPHRASE") {
        if !passphrase.is_empty() {
            return Ok(Some(passphrase.into_bytes()));
        }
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
        if !crate::pq_x509::is_ml_dsa_certificate(cert.as_ref()) {
            roots
                .add(cert.clone())
                .map_err(|error| format!("add CA certificate {}: {error}", path.display()))?;
        }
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

fn load_enclave_signing_key(path: &Path) -> Result<PKey<Private>, String> {
    let bytes = read_private_key_bytes(path, "enclave private key")?;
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

fn load_enclave_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    let bytes = read_private_key_bytes(path, "enclave private key")?;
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

fn der_read_tlv<'a>(
    data: &'a [u8],
    pos: &mut usize,
    label: &str,
) -> Result<(u8, &'a [u8]), String> {
    if *pos >= data.len() {
        return Err(format!("truncated DER while reading {label}"));
    }
    let tag = data[*pos];
    *pos += 1;
    if *pos >= data.len() {
        return Err(format!("truncated DER length while reading {label}"));
    }
    let first = data[*pos];
    *pos += 1;
    let len = if first & 0x80 == 0 {
        first as usize
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 || *pos + count > data.len() {
            return Err(format!("invalid DER length while reading {label}"));
        }
        let mut len = 0usize;
        for _ in 0..count {
            len = (len << 8) | data[*pos] as usize;
            *pos += 1;
        }
        len
    };
    let end = pos
        .checked_add(len)
        .ok_or_else(|| format!("DER length overflow while reading {label}"))?;
    if end > data.len() {
        return Err(format!("truncated DER value while reading {label}"));
    }
    let value = &data[*pos..end];
    *pos = end;
    Ok((tag, value))
}

fn der_read_integer_u64(octets: &[u8], label: &str) -> Result<u64, String> {
    let mut pos = 0;
    let (tag, content) = der_read_tlv(octets, &mut pos, label)?;
    if tag != 0x02 || pos != octets.len() {
        return Err(format!("invalid DER INTEGER for {label}"));
    }
    let Some(first) = content.first() else {
        return Err(format!("empty DER INTEGER for {label}"));
    };
    if first & 0x80 != 0 {
        return Err(format!("negative DER INTEGER for {label}"));
    }
    let content = if *first == 0 && content.len() > 1 {
        &content[1..]
    } else {
        content
    };
    if content.len() > 8 {
        return Err(format!("DER INTEGER for {label} exceeds u64"));
    }
    let mut value = 0u64;
    for byte in content {
        value = (value << 8) | u64::from(*byte);
    }
    Ok(value)
}

fn parse_crl_number_extensions(crl_der: &[u8]) -> Result<(Option<u64>, Option<u64>), String> {
    let mut pos = 0;
    let (tag, cert_list) = der_read_tlv(crl_der, &mut pos, "CRL")?;
    if tag != 0x30 || pos != crl_der.len() {
        return Err("invalid CRL outer SEQUENCE".into());
    }
    let mut p = 0;
    let (tag, tbs) = der_read_tlv(cert_list, &mut p, "TBSCertList")?;
    if tag != 0x30 {
        return Err("invalid TBSCertList".into());
    }
    let mut off = 0;
    let (first_tag, _) = der_read_tlv(tbs, &mut off, "TBSCertList version/algorithm")?;
    if first_tag == 0x02 {
        let (alg_tag, _) = der_read_tlv(tbs, &mut off, "TBSCertList signature")?;
        if alg_tag != 0x30 {
            return Err("invalid TBSCertList signature algorithm".into());
        }
    } else if first_tag != 0x30 {
        return Err("invalid TBSCertList leading field".into());
    }
    let (issuer_tag, _) = der_read_tlv(tbs, &mut off, "TBSCertList issuer")?;
    if issuer_tag != 0x30 {
        return Err("invalid TBSCertList issuer".into());
    }
    let (this_tag, _) = der_read_tlv(tbs, &mut off, "TBSCertList thisUpdate")?;
    if this_tag != 0x17 && this_tag != 0x18 {
        return Err("invalid TBSCertList thisUpdate".into());
    }
    if off < tbs.len() && matches!(tbs[off], 0x17 | 0x18) {
        der_read_tlv(tbs, &mut off, "TBSCertList nextUpdate")?;
    }
    if off < tbs.len() && tbs[off] == 0x30 {
        der_read_tlv(tbs, &mut off, "TBSCertList revokedCertificates")?;
    }
    let mut crl_number = None;
    let mut delta_base = None;
    if off < tbs.len() && tbs[off] == 0xa0 {
        let (_, wrapper) = der_read_tlv(tbs, &mut off, "TBSCertList extensions")?;
        let mut wp = 0;
        let (tag, extensions) = der_read_tlv(wrapper, &mut wp, "Extensions")?;
        if tag != 0x30 || wp != wrapper.len() {
            return Err("invalid CRL Extensions sequence".into());
        }
        let mut ep = 0;
        while ep < extensions.len() {
            let (ext_tag, extension) = der_read_tlv(extensions, &mut ep, "Extension")?;
            if ext_tag != 0x30 {
                return Err("invalid CRL Extension".into());
            }
            let mut xp = 0;
            let (oid_tag, oid) = der_read_tlv(extension, &mut xp, "extnID")?;
            if oid_tag != 0x06 {
                return Err("invalid CRL extension OID".into());
            }
            let (mut value_tag, mut value) = der_read_tlv(extension, &mut xp, "extnValue")?;
            if value_tag == 0x01 {
                let (tag, next) = der_read_tlv(extension, &mut xp, "critical")?;
                if tag != 0x04 {
                    return Err("invalid CRL extension value tag".into());
                }
                value_tag = tag;
                value = next;
            }
            if value_tag != 0x04 || xp != extension.len() {
                return Err("invalid CRL extension value".into());
            }
            match oid {
                [0x55, 0x1d, 0x14] => {
                    crl_number = Some(der_read_integer_u64(value, "CRL Number")?);
                }
                [0x55, 0x1d, 0x1b] => {
                    delta_base = Some(der_read_integer_u64(value, "Delta CRL Indicator")?);
                }
                _ => {}
            }
        }
    }
    Ok((crl_number, delta_base))
}

fn validate_crl_time(crl: &X509Crl, now: &Asn1Time) -> Result<(), String> {
    if crl
        .last_update()
        .compare(now)
        .map_err(|error| format!("compare CRL lastUpdate: {error}"))?
        == std::cmp::Ordering::Greater
    {
        return Err("CRL is not yet valid".into());
    }
    let Some(next_update) = crl.next_update() else {
        return Err("CRL has no nextUpdate".into());
    };
    if next_update
        .compare(now)
        .map_err(|error| format!("compare CRL nextUpdate: {error}"))?
        == std::cmp::Ordering::Less
    {
        return Err("CRL has expired".into());
    }
    Ok(())
}

struct ParsedCrl {
    crl: X509Crl,
    crl_number: Option<u64>,
    delta_base: Option<u64>,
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
    for crl_der in crls {
        let crl =
            X509Crl::from_der(crl_der).map_err(|error| format!("parse configured CRL: {error}"))?;
        let (crl_number, delta_base) = parse_crl_number_extensions(crl_der)?;
        parsed_crls.push(ParsedCrl {
            crl,
            crl_number,
            delta_base,
        });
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
        let mut issuer_crls = Vec::new();
        for parsed in &parsed_crls {
            if x509_name_der(parsed.crl.issuer_name())? != issuer_name_der {
                continue;
            }
            if !parsed
                .crl
                .verify(&issuer_key)
                .map_err(|error| format!("verify CRL signature: {error}"))?
            {
                continue;
            }
            issuer_crls.push(parsed);
        }
        let complete: Vec<&ParsedCrl> = issuer_crls
            .iter()
            .copied()
            .filter(|parsed| parsed.delta_base.is_none())
            .collect();
        let deltas: Vec<&ParsedCrl> = issuer_crls
            .iter()
            .copied()
            .filter(|parsed| parsed.delta_base.is_some())
            .collect();
        let mut valid_complete = Vec::new();
        let mut complete_error = None;
        for parsed in complete {
            match validate_crl_time(&parsed.crl, &now) {
                Ok(()) => valid_complete.push(parsed),
                Err(error) => complete_error = Some(error),
            }
        }
        if valid_complete.is_empty() {
            if let Some(error) = complete_error {
                return Err(error);
            }
            if !deltas.is_empty() {
                return Err(format!(
                    "only delta CRLs cover certificate at depth {depth}; a complete base CRL is required"
                ));
            }
            return Err(format!("no valid CRL covers certificate at depth {depth}"));
        }
        let mut base = valid_complete[0];
        for candidate in valid_complete.iter().skip(1) {
            let newer = match (candidate.crl_number, base.crl_number) {
                (Some(left), Some(right)) if left != right => left > right,
                _ => {
                    candidate
                        .crl
                        .last_update()
                        .compare(base.crl.last_update())
                        .map_err(|error| format!("compare CRL lastUpdate: {error}"))?
                        == std::cmp::Ordering::Greater
                }
            };
            if newer {
                base = candidate;
            }
        }
        let mut selected_delta: Option<&ParsedCrl> = None;
        if let Some(base_number) = base.crl_number {
            let matching: Vec<&ParsedCrl> = deltas
                .iter()
                .copied()
                .filter(|parsed| parsed.delta_base == Some(base_number))
                .collect();
            for candidate in matching {
                validate_crl_time(&candidate.crl, &now)?;
                let newer = match (
                    selected_delta.and_then(|delta| delta.crl_number),
                    candidate.crl_number,
                ) {
                    (Some(left), Some(right)) if left != right => right > left,
                    _ => selected_delta.is_none(),
                };
                if newer
                    && candidate
                        .crl_number
                        .is_none_or(|number| number > base_number)
                {
                    selected_delta = Some(candidate);
                }
            }
        }
        let mut revoked = matches!(base.crl.get_by_cert(&current), CrlStatus::Revoked(_));
        if let Some(delta) = selected_delta {
            match delta.crl.get_by_cert(&current) {
                CrlStatus::Revoked(_) => revoked = true,
                CrlStatus::RemoveFromCrl(_) => revoked = false,
                CrlStatus::NotRevoked => {}
            }
        }
        if revoked {
            return Err(if selected_delta.is_some() {
                "peer certificate is revoked by configured or delta CRL".into()
            } else {
                "peer certificate is revoked by configured CRL".into()
            });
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
const MAX_REVOCATION_URL_LEN: usize = 2048;
const MAX_REVOCATION_URLS_PER_CERT: usize = 8;
const MAX_REVOCATION_URLS_PER_CHAIN: usize = 16;
const MAX_REVOCATION_FETCH_WORKERS: usize = 8;

#[derive(Clone)]
struct CachedRevocationFetch {
    fetched: Instant,
    negative: bool,
    result: Result<Vec<u8>, String>,
}

struct RevocationFetchInFlight {
    completed: Mutex<Option<Result<Vec<u8>, String>>>,
    ready: std::sync::Condvar,
}

fn revocation_fetch_cache() -> &'static Mutex<HashMap<String, CachedRevocationFetch>> {
    static CACHE: std::sync::OnceLock<Mutex<HashMap<String, CachedRevocationFetch>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn revocation_fetch_inflight() -> &'static Mutex<HashMap<String, Arc<RevocationFetchInFlight>>> {
    static INFLIGHT: std::sync::OnceLock<Mutex<HashMap<String, Arc<RevocationFetchInFlight>>>> =
        std::sync::OnceLock::new();
    INFLIGHT.get_or_init(|| Mutex::new(HashMap::new()))
}

fn revocation_fetch_active_workers() -> &'static AtomicU64 {
    static ACTIVE: AtomicU64 = AtomicU64::new(0);
    &ACTIVE
}

fn revocation_fetch_generation() -> &'static AtomicU64 {
    static GENERATION: AtomicU64 = AtomicU64::new(0);
    &GENERATION
}

fn env_bool_flag(name: &str) -> bool {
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

fn revocation_cache_ttl() -> Duration {
    let secs = std::env::var("QAXON_TLS_REVOCATION_CACHE_SECS")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(300)
        .clamp(0, 86_400);
    Duration::from_secs(secs)
}

/// Clear the online CRL/OCSP fetch cache (test and administrative helper).
pub fn clear_revocation_fetch_cache() {
    revocation_fetch_generation().fetch_add(1, Ordering::AcqRel);
    revocation_fetch_cache().lock().unwrap().clear();
    revocation_fetch_inflight().lock().unwrap().clear();
}

fn revocation_negative_cache_ttl() -> Duration {
    let secs = std::env::var("QAXON_TLS_REVOCATION_NEGATIVE_CACHE_SECS")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(10)
        .clamp(0, 300);
    Duration::from_secs(secs)
}

fn revocation_fetch_timeout() -> Duration {
    let ms = std::env::var("QAXON_TLS_REVOCATION_FETCH_TIMEOUT_MS")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(1500)
        .clamp(100, 10_000);
    Duration::from_millis(ms)
}

/// Maximum time a TLS handshake waits for an online revocation fetch. If the
/// fetch has not completed in this budget, the handshake fails closed while the
/// single-flight worker continues in the background and populates the cache
/// for subsequent handshakes.
fn revocation_handshake_wait() -> Duration {
    let ms = std::env::var("QAXON_TLS_REVOCATION_HANDSHAKE_WAIT_MS")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(400)
        .min(revocation_fetch_timeout().as_millis() as u64);
    Duration::from_millis(ms)
}

fn is_non_public_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || octets[0] == 0
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
                || (octets[0] == 169 && octets[1] == 254)
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
                || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
                || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
                || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_public_ip(std::net::IpAddr::V4(v4));
            }
            let first = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (first & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (first & 0xffc0) == 0xfe80 // link-local fe80::/10
                || (first == 0x2001 && v6.segments()[1] == 0x0db8) // documentation 2001:db8::/32
        }
    }
}

#[derive(Clone)]
struct ValidatedRevocationUrl {
    parsed: reqwest::Url,
    host: String,
    addrs: Vec<std::net::SocketAddr>,
}

fn validate_revocation_url_resolved(
    url: &str,
    allow_private: bool,
) -> Result<ValidatedRevocationUrl, String> {
    use std::net::ToSocketAddrs;
    if url.len() > MAX_REVOCATION_URL_LEN {
        return Err(format!(
            "revocation URL exceeds {MAX_REVOCATION_URL_LEN} bytes"
        ));
    }
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("revocation URL contains control/whitespace characters".into());
    }
    let parsed =
        reqwest::Url::parse(url).map_err(|error| format!("invalid revocation URL: {error}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "unsupported revocation URL scheme '{}'",
            parsed.scheme()
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("revocation URL must not contain credentials".into());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "revocation URL has no host".to_string())?
        .to_string();
    if !allow_private {
        let lower = host.to_ascii_lowercase();
        if lower == "localhost" || lower.ends_with(".localhost") || lower.ends_with(".local") {
            return Err(format!(
                "revocation URL host '{host}' is local/private; set QAXON_TLS_REVOCATION_ALLOW_PRIVATE=1 only for trusted private PKI"
            ));
        }
    }
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| "revocation URL has no port".to_string())?;
    let addrs: Vec<std::net::SocketAddr> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|error| format!("resolve revocation URL host {host}: {error}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!(
            "revocation URL host {host} resolved to no addresses"
        ));
    }
    if !allow_private && addrs.iter().any(|addr| is_non_public_ip(addr.ip())) {
        return Err(format!(
            "revocation URL host {host} resolves to a private/link-local address; set QAXON_TLS_REVOCATION_ALLOW_PRIVATE=1 only for trusted private PKI"
        ));
    }
    Ok(ValidatedRevocationUrl {
        parsed,
        host,
        addrs,
    })
}

/// Validate certificate-controlled revocation URLs before contacting them.
/// Only HTTP(S) URLs without credentials are accepted. Loopback, private,
/// link-local, metadata, multicast, and documentation addresses are rejected
/// unless `QAXON_TLS_REVOCATION_ALLOW_PRIVATE=1` is set (needed for local/private
/// PKI test responders). Redirects are disabled by the caller.
#[cfg_attr(not(test), allow(dead_code))]
fn validate_revocation_url(url: &str, allow_private: bool) -> Result<reqwest::Url, String> {
    validate_revocation_url_resolved(url, allow_private).map(|validated| validated.parsed)
}

/// reqwest DNS resolver pinned to the addresses validated before the request,
/// closing the DNS-rebinding TOCTOU window between SSRF validation and connect.
struct PinnedRevocationResolver {
    host: String,
    addrs: Vec<std::net::SocketAddr>,
}

impl reqwest::dns::Resolve for PinnedRevocationResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let result: Result<reqwest::dns::Addrs, Box<dyn std::error::Error + Send + Sync>> =
            if name.as_str().eq_ignore_ascii_case(&self.host) {
                let addrs = self.addrs.clone();
                Ok(Box::new(addrs.into_iter()))
            } else {
                Err("revocation request attempted to resolve an unexpected host".into())
            };
        Box::pin(async move { result })
    }
}

fn fetch_revocation_url(
    url: &str,
    request_body: Option<&[u8]>,
    allow_private: bool,
) -> Result<Vec<u8>, String> {
    let validated = validate_revocation_url_resolved(url, allow_private)?;
    let url = validated.parsed.to_string();
    let request_body = request_body.map(|body| body.to_vec());
    let ocsp_auth_token = if request_body.is_some() {
        if let Some(path) = env_nonempty("QAXON_TLS_OCSP_AUTH_TOKEN_FILE") {
            if !url.starts_with("https://") {
                return Err(
                    "QAXON_TLS_OCSP_AUTH_TOKEN_FILE requires an https OCSP responder URL".into(),
                );
            }
            let token = read_private_key_bytes(Path::new(&path), "OCSP client auth token file")?;
            let token = token.strip_suffix(b"\n").unwrap_or(&token);
            let token = token.strip_suffix(b"\r").unwrap_or(token);
            if token.len() < 8 {
                return Err("OCSP client auth token file must contain at least 8 bytes".into());
            }
            Some(token.to_vec())
        } else {
            None
        }
    } else {
        None
    };
    let ca_file = env_nonempty("QAXON_TLS_CA_FILE").map(PathBuf::from);
    let revocation_client_cert =
        env_nonempty("QAXON_TLS_REVOCATION_CLIENT_CERT_FILE").map(PathBuf::from);
    let revocation_client_key =
        env_nonempty("QAXON_TLS_REVOCATION_CLIENT_KEY_FILE").map(PathBuf::from);
    match (&revocation_client_cert, &revocation_client_key) {
        (Some(_), None) | (None, Some(_)) => {
            return Err(
                "QAXON_TLS_REVOCATION_CLIENT_CERT_FILE and QAXON_TLS_REVOCATION_CLIENT_KEY_FILE must be set together"
                    .into(),
            )
        }
        (Some(_), Some(_)) if !url.starts_with("https://") => {
            return Err(
                "QAXON_TLS_REVOCATION_CLIENT_CERT_FILE requires an https revocation URL".into(),
            )
        }
        _ => {}
    }
    let timeout = revocation_fetch_timeout();
    let resolver = Arc::new(PinnedRevocationResolver {
        host: validated.host,
        addrs: validated.addrs,
    });
    crate::quic_transport::install_quic_crypto();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("create revocation fetch runtime: {error}"))?;
    runtime.block_on(async move {
        let mut client_builder = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(2)))
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(resolver);
        if let Some(ca_path) = ca_file.as_deref() {
            let pem = std::fs::read(ca_path).map_err(|error| {
                format!("read revocation CA file {}: {error}", ca_path.display())
            })?;
            let certs = reqwest::Certificate::from_pem_bundle(&pem)
                .map_err(|error| format!("parse revocation CA bundle: {error}"))?;
            if certs.is_empty() {
                return Err(format!(
                    "revocation CA file {} contains no certificates",
                    ca_path.display()
                ));
            }
            for cert in certs {
                client_builder = client_builder.add_root_certificate(cert);
            }
        }
        if let (Some(cert_path), Some(key_path)) = (
            revocation_client_cert.as_deref(),
            revocation_client_key.as_deref(),
        ) {
            let cert = std::fs::read(cert_path).map_err(|error| {
                format!(
                    "read revocation client certificate {}: {error}",
                    cert_path.display()
                )
            })?;
            let key = read_private_key_bytes(key_path, "revocation client key")?;
            let mut pem = cert;
            if !pem.ends_with(b"\n") {
                pem.push(b'\n');
            }
            pem.extend_from_slice(&key);
            let identity = reqwest::Identity::from_pem(&pem)
                .map_err(|error| format!("invalid revocation client identity: {error}"))?;
            client_builder = client_builder.identity(identity);
        }
        let client = client_builder
            .build()
            .map_err(|error| format!("create revocation HTTP client: {error}"))?;
        let response = if let Some(body) = request_body {
            let mut request = client
                .post(&url)
                .header(reqwest::header::CONTENT_TYPE, "application/ocsp-request")
                .header(reqwest::header::ACCEPT, "application/ocsp-response")
                .body(body);
            if let Some(token) = ocsp_auth_token.as_deref() {
                request = request.bearer_auth(
                    std::str::from_utf8(token)
                        .map_err(|_| "OCSP auth token is not UTF-8".to_string())?,
                );
            }
            request.send().await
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
}

fn fetch_revocation_cached_budget(
    url: &str,
    request_body: Option<&[u8]>,
    allow_private: bool,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let key = match request_body {
        Some(body) => format!("ocsp:{}:{:02x?}", url, sha256_fingerprint(body)),
        None => format!("crl:{url}"),
    };
    let check_cache = |key: &str| -> Option<Result<Vec<u8>, String>> {
        let cache = revocation_fetch_cache().lock().unwrap();
        let entry = cache.get(key)?;
        let ttl = if entry.negative {
            revocation_negative_cache_ttl()
        } else {
            revocation_cache_ttl()
        };
        if ttl.is_zero() || entry.fetched.elapsed() >= ttl {
            return None;
        }
        Some(entry.result.clone())
    };
    if let Some(hit) = check_cache(&key) {
        return hit;
    }
    let generation = revocation_fetch_generation().load(Ordering::Acquire);
    let (in_flight, start_worker) = {
        let mut map = revocation_fetch_inflight().lock().unwrap();
        match map.get(&key).cloned() {
            Some(existing) => (existing, false),
            None => {
                let entry = Arc::new(RevocationFetchInFlight {
                    completed: Mutex::new(None),
                    ready: std::sync::Condvar::new(),
                });
                map.insert(key.clone(), entry.clone());
                (entry, true)
            }
        }
    };
    if start_worker {
        if revocation_fetch_active_workers().load(Ordering::Acquire)
            >= MAX_REVOCATION_FETCH_WORKERS as u64
        {
            let mut map = revocation_fetch_inflight().lock().unwrap();
            if map
                .get(&key)
                .is_some_and(|entry| Arc::ptr_eq(entry, &in_flight))
            {
                map.remove(&key);
            }
            return Err("too many concurrent online revocation fetches".into());
        }
        revocation_fetch_active_workers().fetch_add(1, Ordering::AcqRel);
        let worker_key = key.clone();
        let worker_url = url.to_string();
        let worker_body = request_body.map(|body| body.to_vec());
        let worker_inflight = in_flight.clone();
        let spawned = std::thread::Builder::new()
            .name("qaxon-revocation-fetch".into())
            .spawn(move || {
                struct ActiveCounter;
                impl Drop for ActiveCounter {
                    fn drop(&mut self) {
                        revocation_fetch_active_workers().fetch_sub(1, Ordering::AcqRel);
                    }
                }
                let _active = ActiveCounter;
                let result =
                    fetch_revocation_url(&worker_url, worker_body.as_deref(), allow_private);
                if revocation_fetch_generation().load(Ordering::Acquire) == generation {
                    let ttl = revocation_cache_ttl();
                    let negative_ttl = revocation_negative_cache_ttl();
                    let keep = if result.is_ok() {
                        !ttl.is_zero()
                    } else {
                        !negative_ttl.is_zero()
                    };
                    if keep {
                        let mut cache = revocation_fetch_cache().lock().unwrap();
                        if cache.len() > 4096 {
                            cache.clear();
                        }
                        cache.insert(
                            worker_key.clone(),
                            CachedRevocationFetch {
                                fetched: Instant::now(),
                                negative: result.is_err(),
                                result: result.clone(),
                            },
                        );
                    }
                }
                {
                    let mut map = revocation_fetch_inflight().lock().unwrap();
                    if map
                        .get(&worker_key)
                        .is_some_and(|entry| Arc::ptr_eq(entry, &worker_inflight))
                    {
                        map.remove(&worker_key);
                    }
                }
                let mut completed = worker_inflight.completed.lock().unwrap();
                *completed = Some(result);
                worker_inflight.ready.notify_all();
            });
        if spawned.is_err() {
            revocation_fetch_active_workers().fetch_sub(1, Ordering::AcqRel);
            let mut map = revocation_fetch_inflight().lock().unwrap();
            if map
                .get(&key)
                .is_some_and(|entry| Arc::ptr_eq(entry, &in_flight))
            {
                map.remove(&key);
            }
            return Err("spawn online revocation fetch worker failed".into());
        }
    }
    let wait = revocation_handshake_wait();
    let mut completed = in_flight.completed.lock().unwrap();
    loop {
        if let Some(result) = completed.clone() {
            return result;
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(format!(
                "online revocation fetch exceeded handshake budget ({} ms); background fetch continues",
                wait.as_millis()
            ));
        };
        let (guard, timeout) = in_flight.ready.wait_timeout(completed, remaining).unwrap();
        completed = guard;
        if timeout.timed_out() && completed.is_none() {
            return Err(format!(
                "online revocation fetch exceeded handshake budget ({} ms); background fetch continues",
                wait.as_millis()
            ));
        }
    }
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

fn certificate_crl_urls(cert_der: &[u8]) -> Result<Vec<String>, String> {
    let Ok(cert) = X509::from_der(cert_der) else {
        return Ok(Vec::new());
    };
    let Some(points) = cert.crl_distribution_points() else {
        return Ok(Vec::new());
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
                if urls.len() >= MAX_REVOCATION_URLS_PER_CERT {
                    return Err(format!(
                        "certificate CRL distribution points exceed {MAX_REVOCATION_URLS_PER_CERT} URLs"
                    ));
                }
                urls.push(uri.to_string());
            }
        }
    }
    Ok(urls)
}

fn online_crls_for_chain(
    leaf_der: &[u8],
    intermediates: &[Vec<u8>],
    allow_private: bool,
    deadline: Instant,
) -> Result<Vec<Vec<u8>>, String> {
    let mut urls = certificate_crl_urls(leaf_der)?;
    for cert in intermediates {
        for url in certificate_crl_urls(cert)? {
            if !urls.contains(&url) {
                if urls.len() >= MAX_REVOCATION_URLS_PER_CHAIN {
                    return Err(format!(
                        "certificate chain CRL distribution points exceed {MAX_REVOCATION_URLS_PER_CHAIN} URLs"
                    ));
                }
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
        match fetch_revocation_cached_budget(&url, None, allow_private, deadline)
            .and_then(|bytes| parse_crl_bundle(&bytes, &url))
        {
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
    allow_private: bool,
    deadline: Instant,
) -> Result<Option<Vec<u8>>, String> {
    let leaf = X509::from_der(leaf_der)
        .map_err(|error| format!("parse leaf certificate for OCSP: {error}"))?;
    let urls: Vec<String> = match leaf.ocsp_responders() {
        Ok(responders) => {
            let mut seen = Vec::new();
            for responder in responders.iter() {
                let url = responder.to_string();
                if (url.starts_with("http://") || url.starts_with("https://"))
                    && !seen.contains(&url)
                {
                    if seen.len() >= MAX_REVOCATION_URLS_PER_CERT {
                        return Err(format!(
                            "certificate AIA OCSP responders exceed {MAX_REVOCATION_URLS_PER_CERT} URLs"
                        ));
                    }
                    seen.push(url);
                }
            }
            seen
        }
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
            match fetch_revocation_cached_budget(url, Some(&request_der), allow_private, deadline) {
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

/// UDP control datagram kind for authenticated revocation push updates.
pub const MSG_REVOCATION_PUSH: u8 = 0x54;
/// UDP control datagram kind acknowledging a received revocation push.
pub const MSG_REVOCATION_PUSH_ACK: u8 = 0x55;
/// UDP control datagram kind carrying one authenticated chunk of a large push.
pub const MSG_REVOCATION_PUSH_CHUNK: u8 = 0x56;

const REVOCATION_PUSH_HEADER_LEN: usize = 1 + 8 + 1 + 8 + 4 + 16;
const REVOCATION_PUSH_ACK_LEN: usize = 1 + 8 + 1 + 8 + 32 + 16;
const REVOCATION_PUSH_CHUNK_HEADER_LEN: usize = 1 + 8 + 16 + 4 + 4 + 2;
const REVOCATION_PUSH_REQUEST_ID_OFFSET: usize = 1 + 8 + 1 + 8 + 4;
const REVOCATION_PUSH_CHUNK_SIZE: usize = 16_000;
/// Maximum encoded push packet size that fits safely in one IPv4 UDP
/// datagram without IP fragmentation (65507-byte maximum minus headroom).
pub const MAX_REVOCATION_PUSH_DATAGRAM: usize = 60_000;
/// Maximum full revocation push message (including auth trailers) accepted for
/// chunked UDP transfer.
pub const MAX_REVOCATION_PUSH_MESSAGE: usize = 4 * 1024 * 1024;
const REVOCATION_PUSH_FILE_MAGIC: &[u8; 8] = b"QXRPF002";
const REVOCATION_PUSH_CRL: u8 = 1;
const REVOCATION_PUSH_OCSP: u8 = 2;
const REVOCATION_PUSH_AUTH_TLS: u8 = 1;
const REVOCATION_PUSH_AUTH_HMAC: u8 = 2;
const REVOCATION_PUSH_AUTH_COMPOSITE_TLS: u8 = 3;
pub const MAX_REVOCATION_PUSH_PAYLOAD: usize = 1024 * 1024;
const MAX_REVOCATION_PUSH_AUTH: usize = 32 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRevocationPush {
    pub sender_daemon_id: u64,
    pub request_id: [u8; 16],
    pub kind: u8,
    pub timestamp: u64,
    pub payload: Vec<u8>,
}

#[derive(Clone)]
struct PushedRevocationEntry {
    kind: u8,
    payload: Vec<u8>,
    inserted: Instant,
}

fn pushed_revocation_store() -> &'static Mutex<HashMap<[u8; 32], PushedRevocationEntry>> {
    static STORE: std::sync::OnceLock<Mutex<HashMap<[u8; 32], PushedRevocationEntry>>> =
        std::sync::OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn revocation_push_ttl() -> Duration {
    let secs = std::env::var("QAXON_REVOCATION_PUSH_TTL_SECS")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(3600)
        .clamp(30, 7 * 24 * 3600);
    Duration::from_secs(secs)
}

fn revocation_push_key() -> Result<Option<Vec<u8>>, String> {
    let Some(path) = env_nonempty("QAXON_REVOCATION_PUSH_KEY_FILE") else {
        return Ok(None);
    };
    let bytes = read_private_key_bytes(Path::new(&path), "revocation push key file")?;
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
    if bytes.len() < 16 {
        return Err("revocation push key file must contain at least 16 bytes".into());
    }
    Ok(Some(bytes.to_vec()))
}

fn revocation_push_allowed_senders() -> Result<Option<Vec<u64>>, String> {
    let Some(raw) = env_nonempty("QAXON_REVOCATION_PUSH_ALLOWED_SENDERS") else {
        return Ok(None);
    };
    let mut senders = Vec::new();
    for token in raw
        .split([',', ';', ' '])
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        let id = token.parse::<u64>().map_err(|_| {
            format!("invalid QAXON_REVOCATION_PUSH_ALLOWED_SENDERS daemon id '{token}'")
        })?;
        if id == 0 {
            return Err(
                "QAXON_REVOCATION_PUSH_ALLOWED_SENDERS must not contain daemon id 0".into(),
            );
        }
        if !senders.contains(&id) {
            senders.push(id);
        }
    }
    if senders.is_empty() {
        return Err("QAXON_REVOCATION_PUSH_ALLOWED_SENDERS contains no daemon ids".into());
    }
    Ok(Some(senders))
}

/// Verify an HMAC-authenticated sender daemon id. Because a shared HMAC key
/// is symmetric, it authenticates group membership but cannot by itself bind
/// the claimed daemon id to one peer; callers must pin expected_sender or
/// configure an explicit allowed-sender list.
fn verify_hmac_control_sender(
    label: &str,
    sender_daemon_id: u64,
    expected_sender: Option<u64>,
) -> Result<(), String> {
    if sender_daemon_id == 0 {
        return Err(format!("{label} HMAC sender daemon id must not be 0"));
    }
    if let Some(expected) = expected_sender {
        if sender_daemon_id != expected {
            return Err(format!("{label} sender daemon id mismatch"));
        }
        return Ok(());
    }
    if let Some(allowed) = revocation_push_allowed_senders()? {
        if allowed.contains(&sender_daemon_id) {
            return Ok(());
        }
        return Err(format!(
            "{label} sender daemon id {sender_daemon_id} is not in QAXON_REVOCATION_PUSH_ALLOWED_SENDERS"
        ));
    }
    Err(format!(
        "{label} HMAC sender daemon id {sender_daemon_id} cannot be bound without QAXON_REVOCATION_PUSH_ALLOWED_SENDERS or an expected sender"
    ))
}

#[allow(clippy::type_complexity)]
fn parse_tls_auth_envelope(payload: &[u8]) -> Result<(Vec<Vec<u8>>, Vec<u8>, Vec<u8>), String> {
    let (&kind, mut off) = payload
        .split_first()
        .ok_or_else(|| "empty TLS auth payload".to_string())?;
    if !matches!(kind, 1 | 3) {
        return Err("unsupported TLS auth payload kind".into());
    }
    if off.len() < 2 {
        return Err("truncated TLS auth payload".into());
    }
    let count = u16::from_le_bytes([off[0], off[1]]) as usize;
    off = &off[2..];
    if count == 0 || count > 8 {
        return Err("invalid TLS auth certificate count".into());
    }
    let mut chain = Vec::with_capacity(count);
    for _ in 0..count {
        if off.len() < 2 {
            return Err("truncated TLS auth certificate length".into());
        }
        let len = u16::from_le_bytes([off[0], off[1]]) as usize;
        off = &off[2..];
        if len == 0 || off.len() < len {
            return Err("truncated TLS auth certificate".into());
        }
        chain.push(off[..len].to_vec());
        off = &off[len..];
    }
    if off.len() < 2 {
        return Err("truncated TLS auth signature length".into());
    }
    let sig_len = u16::from_le_bytes([off[0], off[1]]) as usize;
    off = &off[2..];
    if sig_len == 0 || off.len() < sig_len {
        return Err("truncated TLS auth signature".into());
    }
    let signature = off[..sig_len].to_vec();
    off = &off[sig_len..];
    let ocsp = if kind == 3 {
        if off.len() < 2 {
            return Err("truncated TLS auth OCSP length".into());
        }
        let len = u16::from_le_bytes([off[0], off[1]]) as usize;
        off = &off[2..];
        if len == 0 || off.len() != len {
            return Err("truncated TLS auth OCSP".into());
        }
        off.to_vec()
    } else {
        if !off.is_empty() {
            return Err("trailing TLS auth payload".into());
        }
        Vec::new()
    };
    Ok((chain, signature, ocsp))
}

fn generate_revocation_push_request_id() -> Result<[u8; 16], String> {
    let rng = ring::rand::SystemRandom::new();
    let mut request_id = [0u8; 16];
    for _ in 0..4 {
        rng.fill(&mut request_id)
            .map_err(|_| "generate revocation push request id".to_string())?;
        if request_id.iter().any(|byte| *byte != 0) {
            return Ok(request_id);
        }
    }
    Err("generate non-zero revocation push request id".into())
}

/// Return the 128-bit request id of an encoded revocation push packet.
pub fn revocation_push_request_id(packet: &[u8]) -> Result<[u8; 16], String> {
    if packet.len() < REVOCATION_PUSH_HEADER_LEN + 2 || packet[0] != MSG_REVOCATION_PUSH {
        return Err("invalid revocation push packet".into());
    }
    let mut request_id = [0u8; 16];
    request_id
        .copy_from_slice(&packet[REVOCATION_PUSH_REQUEST_ID_OFFSET..REVOCATION_PUSH_HEADER_LEN]);
    if request_id.iter().all(|byte| *byte == 0) {
        return Err("revocation push has no request id".into());
    }
    Ok(request_id)
}

/// Build an authenticated revocation push packet. Prefers a TLS
/// certificate signature; falls back to HMAC-SHA256 when
/// `QAXON_REVOCATION_PUSH_KEY_FILE` is configured. Returns an error when no
/// authentication material is configured (fail closed).
pub fn encode_revocation_push(
    sender_daemon_id: u64,
    kind: u8,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    if !matches!(kind, REVOCATION_PUSH_CRL | REVOCATION_PUSH_OCSP) {
        return Err("invalid revocation push kind".into());
    }
    if payload.is_empty() || payload.len() > MAX_REVOCATION_PUSH_PAYLOAD {
        return Err("revocation push payload is empty or too large".into());
    }
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let request_id = generate_revocation_push_request_id()?;
    let mut packet = Vec::with_capacity(REVOCATION_PUSH_HEADER_LEN + payload.len() + 64);
    packet.push(MSG_REVOCATION_PUSH);
    packet.extend_from_slice(&sender_daemon_id.to_le_bytes());
    packet.push(kind);
    packet.extend_from_slice(&timestamp.to_le_bytes());
    packet.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    packet.extend_from_slice(&request_id);
    packet.extend_from_slice(payload);
    let base_len = packet.len();
    let enforce_datagram_limit = |packet: Vec<u8>| -> Result<Vec<u8>, String> {
        if packet.len() > MAX_REVOCATION_PUSH_MESSAGE {
            return Err(format!(
                "revocation push packet is {} bytes, exceeding the {MAX_REVOCATION_PUSH_MESSAGE}-byte message limit",
                packet.len()
            ));
        }
        Ok(packet)
    };
    if let Some(auth) = tls_classical_auth_payload(&packet)? {
        if auth.len() > MAX_REVOCATION_PUSH_AUTH {
            return Err("revocation push TLS auth envelope is too large".into());
        }
        if let Some(trailer) = crate::pq::encode_composite_trailer(&packet[..base_len], &auth)? {
            if trailer.len() > MAX_REVOCATION_PUSH_AUTH {
                return Err("revocation push PQ auth trailer is too large".into());
            }
            packet.push(REVOCATION_PUSH_AUTH_COMPOSITE_TLS);
            packet.extend_from_slice(&(auth.len() as u32).to_le_bytes());
            packet.extend_from_slice(&auth);
            packet.extend_from_slice(&(trailer.len() as u16).to_le_bytes());
            packet.extend_from_slice(&trailer);
            return enforce_datagram_limit(packet);
        }
        packet.push(REVOCATION_PUSH_AUTH_TLS);
        packet.extend_from_slice(&(auth.len() as u32).to_le_bytes());
        packet.extend_from_slice(&auth);
        return enforce_datagram_limit(packet);
    }
    if let Some(key) = revocation_push_key()? {
        let hmac_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key);
        let tag = ring::hmac::sign(&hmac_key, &packet[..base_len]);
        packet.push(REVOCATION_PUSH_AUTH_HMAC);
        packet.extend_from_slice(tag.as_ref());
        return enforce_datagram_limit(packet);
    }
    Err("revocation push requires TLS credentials or QAXON_REVOCATION_PUSH_KEY_FILE".to_string())
}

fn decode_revocation_push_parts(packet: &[u8]) -> Result<VerifiedRevocationPush, String> {
    if packet.len() < REVOCATION_PUSH_HEADER_LEN + 2 || packet[0] != MSG_REVOCATION_PUSH {
        return Err("invalid revocation push packet".into());
    }
    if packet.len() > MAX_REVOCATION_PUSH_MESSAGE {
        return Err("revocation push packet is too large".into());
    }
    let sender_daemon_id = u64::from_le_bytes(packet[1..9].try_into().unwrap());
    let kind = packet[9];
    if !matches!(kind, REVOCATION_PUSH_CRL | REVOCATION_PUSH_OCSP) {
        return Err("invalid revocation push kind".into());
    }
    let timestamp = u64::from_le_bytes(packet[10..18].try_into().unwrap());
    if timestamp == 0 {
        return Err("revocation push has no timestamp".into());
    }
    let payload_len = u32::from_le_bytes(packet[18..22].try_into().unwrap()) as usize;
    if payload_len == 0
        || payload_len > MAX_REVOCATION_PUSH_PAYLOAD
        || REVOCATION_PUSH_HEADER_LEN + payload_len + 1 > packet.len()
    {
        return Err("invalid revocation push payload length".into());
    }
    let mut request_id = [0u8; 16];
    request_id
        .copy_from_slice(&packet[REVOCATION_PUSH_REQUEST_ID_OFFSET..REVOCATION_PUSH_HEADER_LEN]);
    if request_id.iter().all(|byte| *byte == 0) {
        return Err("revocation push has no request id".into());
    }
    let payload_start = REVOCATION_PUSH_HEADER_LEN;
    let payload_end = payload_start + payload_len;
    Ok(VerifiedRevocationPush {
        sender_daemon_id,
        request_id,
        kind,
        timestamp,
        payload: packet[payload_start..payload_end].to_vec(),
    })
}

/// Verify the authentication envelope of a revocation push packet. When
/// `expected_sender` is set, the authenticated sender daemon id must match.
pub fn verify_revocation_push(
    packet: &[u8],
    expected_sender: Option<u64>,
) -> Result<VerifiedRevocationPush, String> {
    verify_revocation_push_internal(packet, expected_sender, true)
}

/// Verify a revocation push stored in a durable file. The signature/HMAC and
/// sender binding are still verified, while the short network freshness window
/// is not enforced because persisted revocations must survive restarts.
fn verify_revocation_push_stored(packet: &[u8]) -> Result<VerifiedRevocationPush, String> {
    verify_revocation_push_internal(packet, None, false)
}

fn verify_revocation_push_internal(
    packet: &[u8],
    expected_sender: Option<u64>,
    enforce_timestamp_window: bool,
) -> Result<VerifiedRevocationPush, String> {
    let push = decode_revocation_push_parts(packet)?;
    let payload_len = push.payload.len();
    let base_len = REVOCATION_PUSH_HEADER_LEN + payload_len;
    let auth_kind = *packet
        .get(base_len)
        .ok_or_else(|| "revocation push has no authentication".to_string())?;
    if let Some(expected) = expected_sender {
        if push.sender_daemon_id != expected {
            return Err("revocation push sender daemon id mismatch".into());
        }
    }
    match auth_kind {
        REVOCATION_PUSH_AUTH_TLS | REVOCATION_PUSH_AUTH_COMPOSITE_TLS => {
            if packet.len() < base_len + 5 {
                return Err("truncated revocation push TLS auth".into());
            }
            let auth_len =
                u32::from_le_bytes(packet[base_len + 1..base_len + 5].try_into().unwrap()) as usize;
            if auth_len == 0 || auth_len > MAX_REVOCATION_PUSH_AUTH {
                return Err("invalid revocation push TLS auth length".into());
            }
            let auth_end = base_len + 5 + auth_len;
            if packet.len() < auth_end {
                return Err("truncated revocation push TLS auth payload".into());
            }
            let auth_payload = &packet[base_len + 5..auth_end];
            let (chain, signature, ocsp) = parse_tls_auth_envelope(auth_payload)?;
            verify_tls_hello_auth(
                &packet[..base_len],
                &chain,
                &signature,
                &ocsp,
                push.sender_daemon_id,
            )?;
            let trailer = if auth_kind == REVOCATION_PUSH_AUTH_COMPOSITE_TLS {
                if packet.len() < auth_end + 2 {
                    return Err("truncated revocation push PQ trailer length".into());
                }
                let trailer_len =
                    u16::from_le_bytes([packet[auth_end], packet[auth_end + 1]]) as usize;
                if trailer_len == 0
                    || trailer_len > MAX_REVOCATION_PUSH_AUTH
                    || packet.len() != auth_end + 2 + trailer_len
                {
                    return Err("invalid revocation push PQ trailer length".into());
                }
                &packet[auth_end + 2..]
            } else {
                if packet.len() != auth_end {
                    return Err("trailing revocation push TLS auth data".into());
                }
                &[][..]
            };
            crate::pq::verify_composite_trailer(
                push.sender_daemon_id,
                &packet[..base_len],
                auth_payload,
                trailer,
            )?;
        }
        REVOCATION_PUSH_AUTH_HMAC => {
            if packet.len() != base_len + 1 + 32 {
                return Err("invalid revocation push HMAC length".into());
            }
            let key = revocation_push_key()?
                .ok_or_else(|| "no revocation push HMAC key configured".to_string())?;
            let hmac_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key);
            ring::hmac::verify(&hmac_key, &packet[..base_len], &packet[base_len + 1..])
                .map_err(|_| "invalid revocation push HMAC".to_string())?;
            verify_hmac_control_sender("revocation push", push.sender_daemon_id, expected_sender)?;
        }
        _ => return Err("unknown revocation push authentication kind".into()),
    }
    if enforce_timestamp_window {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        if push.timestamp > now + 600 || now.saturating_sub(push.timestamp) > 3600 {
            return Err("revocation push timestamp is outside the accepted window".into());
        }
    }
    Ok(push)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRevocationPushAck {
    pub receiver_daemon_id: u64,
    pub request_id: [u8; 16],
    pub kind: u8,
    pub timestamp: u64,
    pub payload_hash: [u8; 32],
}

fn legacy_revocation_push_ack_request_id(
    kind: u8,
    timestamp: u64,
    payload_hash: [u8; 32],
) -> [u8; 16] {
    let mut input = Vec::with_capacity(64);
    input.extend_from_slice(b"QAXON-REVOCATION-PUSH-ACK-LEGACY-v1\0");
    input.push(kind);
    input.extend_from_slice(&timestamp.to_le_bytes());
    input.extend_from_slice(&payload_hash);
    let digest = sha256_fingerprint(&input);
    let mut request_id = [0u8; 16];
    request_id.copy_from_slice(&digest[..16]);
    request_id
}

/// Build an authenticated acknowledgement for a received revocation push,
/// binding the ACK to the push's 128-bit request id.
pub fn encode_revocation_push_ack_with_request_id(
    receiver_daemon_id: u64,
    kind: u8,
    timestamp: u64,
    payload_hash: [u8; 32],
    request_id: [u8; 16],
) -> Result<Vec<u8>, String> {
    if receiver_daemon_id == 0 {
        return Err("revocation push ACK receiver daemon id must not be 0".into());
    }
    if !matches!(kind, REVOCATION_PUSH_CRL | REVOCATION_PUSH_OCSP) {
        return Err("invalid revocation push ACK kind".into());
    }
    if request_id.iter().all(|byte| *byte == 0) {
        return Err("revocation push ACK request id must not be zero".into());
    }
    let mut packet = Vec::with_capacity(REVOCATION_PUSH_ACK_LEN + 64);
    packet.push(MSG_REVOCATION_PUSH_ACK);
    packet.extend_from_slice(&receiver_daemon_id.to_le_bytes());
    packet.push(kind);
    packet.extend_from_slice(&timestamp.to_le_bytes());
    packet.extend_from_slice(&payload_hash);
    packet.extend_from_slice(&request_id);
    let base_len = packet.len();
    if let Some(auth) = tls_classical_auth_payload(&packet)? {
        if auth.len() > MAX_REVOCATION_PUSH_AUTH {
            return Err("revocation push ACK TLS auth envelope is too large".into());
        }
        if let Some(trailer) = crate::pq::encode_composite_trailer(&packet[..base_len], &auth)? {
            if trailer.len() > MAX_REVOCATION_PUSH_AUTH {
                return Err("revocation push ACK PQ auth trailer is too large".into());
            }
            packet.push(REVOCATION_PUSH_AUTH_COMPOSITE_TLS);
            packet.extend_from_slice(&(auth.len() as u32).to_le_bytes());
            packet.extend_from_slice(&auth);
            packet.extend_from_slice(&(trailer.len() as u16).to_le_bytes());
            packet.extend_from_slice(&trailer);
            if packet.len() > MAX_REVOCATION_PUSH_DATAGRAM {
                return Err("revocation push ACK packet exceeds UDP datagram limit".into());
            }
            return Ok(packet);
        }
        packet.push(REVOCATION_PUSH_AUTH_TLS);
        packet.extend_from_slice(&(auth.len() as u32).to_le_bytes());
        packet.extend_from_slice(&auth);
        if packet.len() > MAX_REVOCATION_PUSH_DATAGRAM {
            return Err("revocation push ACK packet exceeds UDP datagram limit".into());
        }
        return Ok(packet);
    }
    if let Some(key) = revocation_push_key()? {
        let hmac_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key);
        let tag = ring::hmac::sign(&hmac_key, &packet[..base_len]);
        packet.push(REVOCATION_PUSH_AUTH_HMAC);
        packet.extend_from_slice(tag.as_ref());
        if packet.len() > MAX_REVOCATION_PUSH_DATAGRAM {
            return Err("revocation push ACK packet exceeds UDP datagram limit".into());
        }
        return Ok(packet);
    }
    Err("revocation push ACK requires TLS credentials or QAXON_REVOCATION_PUSH_KEY_FILE".into())
}

/// Compatibility wrapper that derives a legacy request id from the payload
/// hash, kind, and timestamp. New callers should pass the verified push's
/// request id through [`encode_revocation_push_ack_with_request_id`].
pub fn encode_revocation_push_ack(
    receiver_daemon_id: u64,
    kind: u8,
    timestamp: u64,
    payload_hash: [u8; 32],
) -> Result<Vec<u8>, String> {
    let request_id = legacy_revocation_push_ack_request_id(kind, timestamp, payload_hash);
    encode_revocation_push_ack_with_request_id(
        receiver_daemon_id,
        kind,
        timestamp,
        payload_hash,
        request_id,
    )
}

/// Verify an authenticated revocation push ACK. When `expected_receiver` is
/// set, the authenticated ACK sender daemon id must equal it.
pub fn verify_revocation_push_ack(
    packet: &[u8],
    expected_receiver: Option<u64>,
) -> Result<VerifiedRevocationPushAck, String> {
    if packet.len() < REVOCATION_PUSH_ACK_LEN + 1
        || packet.first().copied() != Some(MSG_REVOCATION_PUSH_ACK)
    {
        return Err("invalid revocation push ACK packet".into());
    }
    if packet.len() > MAX_REVOCATION_PUSH_DATAGRAM + 1024 {
        return Err("revocation push ACK packet is too large".into());
    }
    let receiver_daemon_id = u64::from_le_bytes(packet[1..9].try_into().unwrap());
    let kind = packet[9];
    if !matches!(kind, REVOCATION_PUSH_CRL | REVOCATION_PUSH_OCSP) {
        return Err("invalid revocation push ACK kind".into());
    }
    let timestamp = u64::from_le_bytes(packet[10..18].try_into().unwrap());
    if timestamp == 0 {
        return Err("revocation push ACK has no timestamp".into());
    }
    let mut payload_hash = [0u8; 32];
    payload_hash.copy_from_slice(&packet[18..50]);
    let mut request_id = [0u8; 16];
    request_id.copy_from_slice(&packet[50..66]);
    if request_id.iter().all(|byte| *byte == 0) {
        return Err("revocation push ACK has no request id".into());
    }
    if let Some(expected) = expected_receiver {
        if receiver_daemon_id != expected {
            return Err("revocation push ACK receiver daemon id mismatch".into());
        }
    }
    let auth_kind = packet[REVOCATION_PUSH_ACK_LEN];
    let base_len = REVOCATION_PUSH_ACK_LEN;
    match auth_kind {
        REVOCATION_PUSH_AUTH_TLS | REVOCATION_PUSH_AUTH_COMPOSITE_TLS => {
            if packet.len() < base_len + 5 {
                return Err("truncated revocation push ACK TLS auth".into());
            }
            let auth_len =
                u32::from_le_bytes(packet[base_len + 1..base_len + 5].try_into().unwrap()) as usize;
            if auth_len == 0 || auth_len > MAX_REVOCATION_PUSH_AUTH {
                return Err("invalid revocation push ACK TLS auth length".into());
            }
            let auth_end = base_len + 5 + auth_len;
            if packet.len() < auth_end {
                return Err("invalid revocation push ACK TLS auth payload".into());
            }
            let auth_payload = &packet[base_len + 5..auth_end];
            let (chain, signature, ocsp) = parse_tls_auth_envelope(auth_payload)?;
            verify_tls_hello_auth(
                &packet[..base_len],
                &chain,
                &signature,
                &ocsp,
                receiver_daemon_id,
            )?;
            let trailer = if auth_kind == REVOCATION_PUSH_AUTH_COMPOSITE_TLS {
                if packet.len() < auth_end + 2 {
                    return Err("truncated revocation push ACK PQ trailer length".into());
                }
                let trailer_len =
                    u16::from_le_bytes([packet[auth_end], packet[auth_end + 1]]) as usize;
                if trailer_len == 0
                    || trailer_len > MAX_REVOCATION_PUSH_AUTH
                    || packet.len() != auth_end + 2 + trailer_len
                {
                    return Err("invalid revocation push ACK PQ trailer length".into());
                }
                &packet[auth_end + 2..]
            } else {
                if packet.len() != auth_end {
                    return Err("invalid revocation push ACK TLS auth payload".into());
                }
                &[][..]
            };
            crate::pq::verify_composite_trailer(
                receiver_daemon_id,
                &packet[..base_len],
                auth_payload,
                trailer,
            )?;
        }
        REVOCATION_PUSH_AUTH_HMAC => {
            if packet.len() != base_len + 1 + 32 {
                return Err("invalid revocation push ACK HMAC length".into());
            }
            let key = revocation_push_key()?
                .ok_or_else(|| "no revocation push HMAC key configured".to_string())?;
            let hmac_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key);
            ring::hmac::verify(&hmac_key, &packet[..base_len], &packet[base_len + 1..])
                .map_err(|_| "invalid revocation push ACK HMAC".to_string())?;
            verify_hmac_control_sender("revocation push ACK", receiver_daemon_id, None)?;
        }
        _ => return Err("unknown revocation push ACK authentication kind".into()),
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    if timestamp > now + 600 || now.saturating_sub(timestamp) > 3600 {
        return Err("revocation push ACK timestamp is outside the accepted window".into());
    }
    Ok(VerifiedRevocationPushAck {
        receiver_daemon_id,
        request_id,
        kind,
        timestamp,
        payload_hash,
    })
}

fn append_chunk_auth(packet: &mut Vec<u8>) -> Result<(), String> {
    let base_len = packet.len();
    if let Some(auth) = tls_classical_auth_payload(&packet[..base_len])? {
        if auth.len() > MAX_REVOCATION_PUSH_AUTH {
            return Err("revocation push chunk TLS auth envelope is too large".into());
        }
        if let Some(trailer) = crate::pq::encode_composite_trailer(&packet[..base_len], &auth)? {
            if trailer.len() > MAX_REVOCATION_PUSH_AUTH {
                return Err("revocation push chunk PQ auth trailer is too large".into());
            }
            packet.push(REVOCATION_PUSH_AUTH_COMPOSITE_TLS);
            packet.extend_from_slice(&(auth.len() as u32).to_le_bytes());
            packet.extend_from_slice(&auth);
            packet.extend_from_slice(&(trailer.len() as u16).to_le_bytes());
            packet.extend_from_slice(&trailer);
        } else {
            packet.push(REVOCATION_PUSH_AUTH_TLS);
            packet.extend_from_slice(&(auth.len() as u32).to_le_bytes());
            packet.extend_from_slice(&auth);
        }
    } else if let Some(key) = revocation_push_key()? {
        let hmac_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key);
        let tag = ring::hmac::sign(&hmac_key, &packet[..base_len]);
        packet.push(REVOCATION_PUSH_AUTH_HMAC);
        packet.extend_from_slice(tag.as_ref());
    } else {
        return Err(
            "revocation push chunk requires TLS credentials or QAXON_REVOCATION_PUSH_KEY_FILE"
                .into(),
        );
    }
    if packet.len() > MAX_REVOCATION_PUSH_DATAGRAM {
        return Err("revocation push chunk exceeds UDP datagram limit".into());
    }
    Ok(())
}

/// Split a full revocation push packet into authenticated single-datagram
/// packets. Packets that already fit in one datagram are returned unchanged.
pub fn split_revocation_push_packets(packet: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if packet.len() > MAX_REVOCATION_PUSH_MESSAGE {
        return Err("revocation push packet exceeds maximum message size".into());
    }
    if packet.len() <= MAX_REVOCATION_PUSH_DATAGRAM {
        return Ok(vec![packet.to_vec()]);
    }
    if packet.len() < REVOCATION_PUSH_HEADER_LEN || packet[0] != MSG_REVOCATION_PUSH {
        return Err("invalid full revocation push packet".into());
    }
    let sender = u64::from_le_bytes(packet[1..9].try_into().unwrap());
    let message_id = revocation_push_request_id(packet)?;
    let total_len = packet.len() as u32;
    let mut packets = Vec::new();
    let mut offset = 0usize;
    while offset < packet.len() {
        let end = (offset + REVOCATION_PUSH_CHUNK_SIZE).min(packet.len());
        let chunk = &packet[offset..end];
        let mut chunk_packet =
            Vec::with_capacity(REVOCATION_PUSH_CHUNK_HEADER_LEN + chunk.len() + 64);
        chunk_packet.push(MSG_REVOCATION_PUSH_CHUNK);
        chunk_packet.extend_from_slice(&sender.to_le_bytes());
        chunk_packet.extend_from_slice(&message_id);
        chunk_packet.extend_from_slice(&total_len.to_le_bytes());
        chunk_packet.extend_from_slice(&(offset as u32).to_le_bytes());
        chunk_packet.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
        chunk_packet.extend_from_slice(chunk);
        append_chunk_auth(&mut chunk_packet)?;
        packets.push(chunk_packet);
        offset = end;
    }
    Ok(packets)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRevocationPushChunk {
    pub sender_daemon_id: u64,
    pub message_id: [u8; 16],
    pub total_len: u32,
    pub offset: u32,
    pub data: Vec<u8>,
}

/// Verify one authenticated chunk of a large revocation push packet.
pub fn verify_revocation_push_chunk(
    packet: &[u8],
    expected_sender: Option<u64>,
) -> Result<VerifiedRevocationPushChunk, String> {
    if packet.len() < REVOCATION_PUSH_CHUNK_HEADER_LEN + 1
        || packet.first().copied() != Some(MSG_REVOCATION_PUSH_CHUNK)
    {
        return Err("invalid revocation push chunk".into());
    }
    let sender_daemon_id = u64::from_le_bytes(packet[1..9].try_into().unwrap());
    if let Some(expected) = expected_sender {
        if sender_daemon_id != expected {
            return Err("revocation push chunk sender daemon id mismatch".into());
        }
    }
    let mut message_id = [0u8; 16];
    message_id.copy_from_slice(&packet[9..25]);
    let total_len = u32::from_le_bytes(packet[25..29].try_into().unwrap());
    let offset = u32::from_le_bytes(packet[29..33].try_into().unwrap());
    let chunk_len = u16::from_le_bytes([packet[33], packet[34]]) as usize;
    if total_len == 0
        || total_len as usize > MAX_REVOCATION_PUSH_MESSAGE
        || chunk_len == 0
        || chunk_len > REVOCATION_PUSH_CHUNK_SIZE
    {
        return Err("invalid revocation push chunk lengths".into());
    }
    let end = (offset as usize)
        .checked_add(chunk_len)
        .ok_or_else(|| "revocation push chunk offset overflow".to_string())?;
    if end > total_len as usize {
        return Err("revocation push chunk exceeds total length".into());
    }
    let base_len = REVOCATION_PUSH_CHUNK_HEADER_LEN + chunk_len;
    if packet.len() < base_len + 1 {
        return Err("truncated revocation push chunk".into());
    }
    let auth_kind = packet[base_len];
    match auth_kind {
        REVOCATION_PUSH_AUTH_TLS | REVOCATION_PUSH_AUTH_COMPOSITE_TLS => {
            if packet.len() < base_len + 5 {
                return Err("truncated revocation push chunk TLS auth".into());
            }
            let auth_len =
                u32::from_le_bytes(packet[base_len + 1..base_len + 5].try_into().unwrap()) as usize;
            if auth_len == 0 || auth_len > MAX_REVOCATION_PUSH_AUTH {
                return Err("invalid revocation push chunk TLS auth length".into());
            }
            let auth_end = base_len + 5 + auth_len;
            if packet.len() < auth_end {
                return Err("truncated revocation push chunk TLS auth payload".into());
            }
            let auth_payload = &packet[base_len + 5..auth_end];
            let (chain, signature, ocsp) = parse_tls_auth_envelope(auth_payload)?;
            verify_tls_hello_auth(
                &packet[..base_len],
                &chain,
                &signature,
                &ocsp,
                sender_daemon_id,
            )?;
            let trailer = if auth_kind == REVOCATION_PUSH_AUTH_COMPOSITE_TLS {
                if packet.len() < auth_end + 2 {
                    return Err("truncated revocation push chunk PQ trailer length".into());
                }
                let trailer_len =
                    u16::from_le_bytes([packet[auth_end], packet[auth_end + 1]]) as usize;
                if trailer_len == 0
                    || trailer_len > MAX_REVOCATION_PUSH_AUTH
                    || packet.len() != auth_end + 2 + trailer_len
                {
                    return Err("invalid revocation push chunk PQ trailer length".into());
                }
                &packet[auth_end + 2..]
            } else {
                if packet.len() != auth_end {
                    return Err("invalid revocation push chunk TLS auth payload".into());
                }
                &[][..]
            };
            crate::pq::verify_composite_trailer(
                sender_daemon_id,
                &packet[..base_len],
                auth_payload,
                trailer,
            )?;
        }
        REVOCATION_PUSH_AUTH_HMAC => {
            if packet.len() != base_len + 1 + 32 {
                return Err("invalid revocation push chunk HMAC length".into());
            }
            let key = revocation_push_key()?
                .ok_or_else(|| "no revocation push HMAC key configured".to_string())?;
            let hmac_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key);
            ring::hmac::verify(&hmac_key, &packet[..base_len], &packet[base_len + 1..])
                .map_err(|_| "invalid revocation push chunk HMAC".to_string())?;
            verify_hmac_control_sender("revocation push chunk", sender_daemon_id, expected_sender)?;
        }
        _ => return Err("unknown revocation push chunk authentication kind".into()),
    }
    Ok(VerifiedRevocationPushChunk {
        sender_daemon_id,
        message_id,
        total_len,
        offset,
        data: packet[REVOCATION_PUSH_CHUNK_HEADER_LEN..base_len].to_vec(),
    })
}

#[derive(Clone)]
struct RevocationPushAckRecord {
    inserted: Instant,
    receivers: HashSet<u64>,
}

struct RevocationPushAckStore {
    by_request: HashMap<[u8; 16], RevocationPushAckRecord>,
    by_payload_hash: HashMap<[u8; 32], RevocationPushAckRecord>,
}

impl RevocationPushAckStore {
    fn retain(&mut self, ttl: Duration) {
        self.by_request
            .retain(|_, record| record.inserted.elapsed() < ttl);
        self.by_payload_hash
            .retain(|_, record| record.inserted.elapsed() < ttl);
    }

    fn insert(map: &mut HashMap<[u8; 16], RevocationPushAckRecord>, key: [u8; 16], receiver: u64) {
        if map.len() > 1024 {
            map.clear();
        }
        let record = map.entry(key).or_insert_with(|| RevocationPushAckRecord {
            inserted: Instant::now(),
            receivers: HashSet::new(),
        });
        record.receivers.insert(receiver);
    }

    fn insert_payload(
        map: &mut HashMap<[u8; 32], RevocationPushAckRecord>,
        key: [u8; 32],
        receiver: u64,
    ) {
        if map.len() > 1024 {
            map.clear();
        }
        let record = map.entry(key).or_insert_with(|| RevocationPushAckRecord {
            inserted: Instant::now(),
            receivers: HashSet::new(),
        });
        record.receivers.insert(receiver);
    }
}

static REVOCATION_PUSH_ACKS: Mutex<Option<RevocationPushAckStore>> = Mutex::new(None);

/// Remember a verified ACK so the sender's retry loop can track per-peer
/// acknowledgement by push request id (and, for compatibility helpers, by
/// payload hash).
pub fn record_revocation_push_ack(ack: &VerifiedRevocationPushAck) {
    let mut store = REVOCATION_PUSH_ACKS.lock().unwrap();
    let store = store.get_or_insert_with(|| RevocationPushAckStore {
        by_request: HashMap::new(),
        by_payload_hash: HashMap::new(),
    });
    store.retain(revocation_push_ttl());
    RevocationPushAckStore::insert(
        &mut store.by_request,
        ack.request_id,
        ack.receiver_daemon_id,
    );
    RevocationPushAckStore::insert_payload(
        &mut store.by_payload_hash,
        ack.payload_hash,
        ack.receiver_daemon_id,
    );
}

fn ack_receivers_by_request(request_id: &[u8; 16]) -> HashSet<u64> {
    let ttl = revocation_push_ttl();
    let mut store = REVOCATION_PUSH_ACKS.lock().unwrap();
    let store = store.get_or_insert_with(|| RevocationPushAckStore {
        by_request: HashMap::new(),
        by_payload_hash: HashMap::new(),
    });
    store.retain(ttl);
    store
        .by_request
        .get(request_id)
        .map(|record| record.receivers.clone())
        .unwrap_or_default()
}

fn ack_receivers(payload_hash: &[u8; 32]) -> HashSet<u64> {
    let ttl = revocation_push_ttl();
    let mut store = REVOCATION_PUSH_ACKS.lock().unwrap();
    let store = store.get_or_insert_with(|| RevocationPushAckStore {
        by_request: HashMap::new(),
        by_payload_hash: HashMap::new(),
    });
    store.retain(ttl);
    store
        .by_payload_hash
        .get(payload_hash)
        .map(|record| record.receivers.clone())
        .unwrap_or_default()
}

/// Return true when any authenticated ACK for this push request id was seen.
pub fn revocation_push_was_acked_by_request(request_id: &[u8; 16]) -> bool {
    !ack_receivers_by_request(request_id).is_empty()
}

/// Return the set of daemon ids that acknowledged this push request id.
pub fn revocation_push_acked_receivers_by_request(request_id: &[u8; 16]) -> HashSet<u64> {
    ack_receivers_by_request(request_id)
}

/// Return true when every currently known peer acknowledged this push request
/// id. When no peers are known yet, any valid ACK is sufficient.
pub fn revocation_push_was_acked_by_all_request(
    request_id: &[u8; 16],
    expected_receivers: &[u64],
) -> bool {
    let receivers = ack_receivers_by_request(request_id);
    if receivers.is_empty() {
        return false;
    }
    expected_receivers.is_empty()
        || expected_receivers
            .iter()
            .all(|receiver| receivers.contains(receiver))
}

/// Return true when any authenticated ACK for this payload was observed.
pub fn revocation_push_was_acked(payload_hash: &[u8; 32]) -> bool {
    !ack_receivers(payload_hash).is_empty()
}

/// Return the set of daemon ids that have acknowledged this payload.
pub fn revocation_push_acked_receivers(payload_hash: &[u8; 32]) -> HashSet<u64> {
    ack_receivers(payload_hash)
}

/// Return true when every currently known peer acknowledged the payload. When
/// no peers are known yet, any valid ACK is sufficient.
pub fn revocation_push_was_acked_by_all(
    payload_hash: &[u8; 32],
    expected_receivers: &[u64],
) -> bool {
    let receivers = ack_receivers(payload_hash);
    if receivers.is_empty() {
        return false;
    }
    expected_receivers.is_empty()
        || expected_receivers
            .iter()
            .all(|receiver| receivers.contains(receiver))
}

/// Clear remembered revocation push ACKs (test helper).
pub fn clear_revocation_push_acks() {
    let mut store = REVOCATION_PUSH_ACKS.lock().unwrap();
    if let Some(store) = store.as_mut() {
        store.by_request.clear();
        store.by_payload_hash.clear();
    }
}

fn validate_push_revocation_material(push: &VerifiedRevocationPush) -> Result<(), String> {
    match push.kind {
        REVOCATION_PUSH_CRL => {
            let crls = parse_crl_bundle(&push.payload, "revocation push")?;
            let credentials = TlsCredentials::from_env(None)?;
            if let Some(credentials) = credentials {
                let mut candidates: Vec<X509> = Vec::new();
                for der in &credentials.root_certs_der {
                    candidates.push(
                        X509::from_der(der)
                            .map_err(|error| format!("parse trust root for push: {error}"))?,
                    );
                }
                for cert in credentials.cert_chain.iter().skip(1) {
                    candidates.push(
                        X509::from_der(cert.as_ref())
                            .map_err(|error| format!("parse trust chain for push: {error}"))?,
                    );
                }
                for crl_der in &crls {
                    let crl = X509Crl::from_der(crl_der)
                        .map_err(|error| format!("parse pushed CRL: {error}"))?;
                    let mut verified = false;
                    for candidate in &candidates {
                        let name_match = x509_name_der(candidate.subject_name())
                            .ok()
                            .zip(x509_name_der(crl.issuer_name()).ok())
                            .is_some_and(|(left, right)| left == right);
                        if !name_match {
                            continue;
                        }
                        let key = candidate
                            .public_key()
                            .map_err(|error| format!("read trust key for push: {error}"))?;
                        if crl
                            .verify(&key)
                            .map_err(|error| format!("verify pushed CRL: {error}"))?
                        {
                            verified = true;
                            break;
                        }
                    }
                    if !verified {
                        return Err(
                            "pushed CRL signature does not verify against a trust certificate"
                                .into(),
                        );
                    }
                }
            } else {
                return Err(
                    "pushed CRL requires configured trust material to verify its signer".into(),
                );
            }
        }
        REVOCATION_PUSH_OCSP => {
            let response = OcspResponse::from_der(&push.payload)
                .map_err(|error| format!("parse pushed OCSP response: {error}"))?;
            if response.status() != OcspResponseStatus::SUCCESSFUL {
                return Err("pushed OCSP response status is not successful".into());
            }
            let basic = response
                .basic()
                .map_err(|error| format!("read pushed OCSP response: {error}"))?;
            let credentials = TlsCredentials::from_env(None)?.ok_or_else(|| {
                "pushed OCSP response requires configured TLS trust material".to_string()
            })?;
            if credentials.root_certs_der.is_empty() {
                return Err(
                    "pushed OCSP response verification requires CA trust material (pinned-only mode cannot verify OCSP signers)"
                        .into(),
                );
            }
            let mut store_builder = X509StoreBuilder::new()
                .map_err(|error| format!("create pushed OCSP verify store: {error}"))?;
            let mut certs =
                Stack::new().map_err(|error| format!("create pushed OCSP cert stack: {error}"))?;
            for der in &credentials.root_certs_der {
                let cert = X509::from_der(der)
                    .map_err(|error| format!("parse pushed OCSP trust root: {error}"))?;
                store_builder
                    .add_cert(cert.clone())
                    .map_err(|error| format!("add pushed OCSP trust root: {error}"))?;
                let _ = certs.push(cert);
            }
            for cert in credentials.cert_chain.iter() {
                if let Ok(cert) = X509::from_der(cert.as_ref()) {
                    let _ = certs.push(cert);
                }
            }
            let store = store_builder.build();
            basic
                .verify(&certs, &store, OcspFlag::empty())
                .map_err(|error| format!("verify pushed OCSP response signer: {error}"))?;
        }
        _ => return Err("invalid revocation push kind".into()),
    }
    Ok(())
}

/// Verify, validate, and install a revocation push in the process-local cache.
pub fn install_revocation_push(
    packet: &[u8],
    expected_sender: Option<u64>,
) -> Result<VerifiedRevocationPush, String> {
    let push = verify_revocation_push(packet, expected_sender)?;
    validate_push_revocation_material(&push)?;
    let key = sha256_fingerprint(&[&[push.kind][..], &push.payload].concat());
    pushed_revocation_store().lock().unwrap().insert(
        key,
        PushedRevocationEntry {
            kind: push.kind,
            payload: push.payload.clone(),
            inserted: Instant::now(),
        },
    );
    Ok(push)
}

/// Clear process-local pushed revocations (test/admin helper).
pub fn clear_pushed_revocations() {
    pushed_revocation_store().lock().unwrap().clear();
}

fn current_pushed_revocations() -> Vec<(u8, Vec<u8>)> {
    let ttl = revocation_push_ttl();
    let mut store = pushed_revocation_store().lock().unwrap();
    store.retain(|_, entry| entry.inserted.elapsed() < ttl);
    store
        .values()
        .map(|entry| (entry.kind, entry.payload.clone()))
        .collect()
}

fn write_revocation_push_file(path: &Path, entries: &[(u8, Vec<u8>)]) -> Result<(), String> {
    if entries.len() > u16::MAX as usize {
        return Err("too many revocation push file entries".into());
    }
    let mut bytes = Vec::new();
    bytes.extend_from_slice(REVOCATION_PUSH_FILE_MAGIC);
    bytes.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    for (kind, packet) in entries {
        if !matches!(*kind, REVOCATION_PUSH_CRL | REVOCATION_PUSH_OCSP) {
            return Err("invalid revocation push file entry kind".into());
        }
        if packet.is_empty() || packet.len() > MAX_REVOCATION_PUSH_MESSAGE {
            return Err("revocation push file entry packet is empty or too large".into());
        }
        bytes.push(*kind);
        bytes.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        bytes.extend_from_slice(packet);
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("create push file dir {}: {error}", parent.display()))?;
    let temp = parent.join(format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("push"),
        std::process::id()
    ));
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::fs::PermissionsExt;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temp)
            .map_err(|error| format!("open {}: {error}", temp.display()))?;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        file.write_all(&bytes)
            .and_then(|_| file.sync_all())
            .map_err(|error| format!("write {}: {error}", temp.display()))?;
    }
    std::fs::rename(&temp, path)
        .map_err(|error| format!("rename push file {}: {error}", path.display()))?;
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn maybe_record_revocation_push_file(
    push: &VerifiedRevocationPush,
    packet: &[u8],
) -> Result<(), String> {
    let Some(path) = env_nonempty("QAXON_REVOCATION_PUSH_FILE") else {
        return Ok(());
    };
    let path = Path::new(&path);
    let mut entries = load_revocation_push_file(path)?;
    entries.retain(|(kind, _)| *kind != push.kind);
    entries.push((push.kind, packet.to_vec()));
    write_revocation_push_file(path, &entries)
}

/// Install a revocation push and, when configured, propagate it atomically to
/// local daemon/broker/session processes through `QAXON_REVOCATION_PUSH_FILE`.
pub fn apply_revocation_push(
    packet: &[u8],
    expected_sender: Option<u64>,
) -> Result<VerifiedRevocationPush, String> {
    let push = install_revocation_push(packet, expected_sender)?;
    maybe_record_revocation_push_file(&push, packet)?;
    Ok(push)
}

fn load_revocation_push_file(path: &Path) -> Result<Vec<(u8, Vec<u8>)>, String> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(format!(
                "read revocation push file {}: {error}",
                path.display()
            ))
        }
    };
    if bytes.len() < 10
        || bytes.len() > 8 * 1024 * 1024
        || &bytes[..8] != REVOCATION_PUSH_FILE_MAGIC
    {
        return Err(format!(
            "revocation push file {} has an invalid or unsupported format",
            path.display()
        ));
    }
    let count = u16::from_le_bytes([bytes[8], bytes[9]]) as usize;
    if count > 256 {
        return Err(format!(
            "revocation push file {} has too many entries",
            path.display()
        ));
    }
    let mut off = 10usize;
    let mut entries = Vec::new();
    for _ in 0..count {
        if off + 5 > bytes.len() {
            return Err(format!(
                "revocation push file {} is truncated",
                path.display()
            ));
        }
        let kind = bytes[off];
        let len = u32::from_le_bytes(bytes[off + 1..off + 5].try_into().unwrap()) as usize;
        off += 5;
        if !matches!(kind, REVOCATION_PUSH_CRL | REVOCATION_PUSH_OCSP)
            || len == 0
            || len > MAX_REVOCATION_PUSH_MESSAGE
            || off + len > bytes.len()
        {
            return Err(format!(
                "revocation push file {} has an invalid entry",
                path.display()
            ));
        }
        let packet = &bytes[off..off + len];
        let push = verify_revocation_push_stored(packet).map_err(|error| {
            format!(
                "revocation push file {} entry authentication failed: {error}",
                path.display()
            )
        })?;
        if push.kind != kind {
            return Err(format!(
                "revocation push file {} entry kind mismatch",
                path.display()
            ));
        }
        entries.push((kind, push.payload));
        off += len;
    }
    if off != bytes.len() {
        return Err(format!(
            "revocation push file {} has trailing data",
            path.display()
        ));
    }
    Ok(entries)
}

thread_local! {
    static LOADING_PUSH_FILE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn all_pushed_revocations() -> Result<Vec<(u8, Vec<u8>)>, String> {
    let mut entries = current_pushed_revocations();
    if LOADING_PUSH_FILE.with(|loading| loading.get()) {
        return Ok(entries);
    }
    if let Some(path) = env_nonempty("QAXON_REVOCATION_PUSH_FILE") {
        struct LoadGuard;
        impl Drop for LoadGuard {
            fn drop(&mut self) {
                LOADING_PUSH_FILE.with(|loading| loading.set(false));
            }
        }
        LOADING_PUSH_FILE.with(|loading| loading.set(true));
        let _guard = LoadGuard;
        for entry in load_revocation_push_file(Path::new(&path))? {
            if !entries
                .iter()
                .any(|(kind, payload)| *kind == entry.0 && *payload == entry.1)
            {
                entries.push(entry);
            }
        }
    }
    Ok(entries)
}

/// Check a certificate against online CRL distribution points / AIA OCSP
/// responders (used by PKI enrollment/renewal validation). Returns an error
/// when revocation material indicates revocation or cannot be obtained.
pub(crate) fn check_certificate_online_revocation(
    leaf_der: &[u8],
    intermediates: &[Vec<u8>],
    roots_der: &[Vec<u8>],
    allow_private: bool,
) -> Result<(), String> {
    let deadline = Instant::now() + revocation_handshake_wait();
    let mut online_errors = Vec::new();
    let mut crls = match online_crls_for_chain(leaf_der, intermediates, allow_private, deadline) {
        Ok(fetched) => fetched,
        Err(error) => {
            online_errors.push(format!("CRL fetch: {error}"));
            Vec::new()
        }
    };
    let mut crl_ok = false;
    if !crls.is_empty() {
        let intermediate_ders: Vec<CertificateDer<'static>> = intermediates
            .iter()
            .map(|der| CertificateDer::from(der.clone()))
            .collect();
        check_crls_for_chain(leaf_der, &intermediate_ders, roots_der, &crls)?;
        crl_ok = true;
    }
    let mut ocsp_ok = false;
    if !crl_ok {
        match online_ocsp_for_cert(leaf_der, intermediates, roots_der, allow_private, deadline) {
            Ok(Some(response)) => {
                validate_ocsp_response(&response, leaf_der, intermediates, roots_der)?;
                ocsp_ok = true;
            }
            Ok(None) => {}
            Err(error) => online_errors.push(format!("OCSP fetch: {error}")),
        }
    }
    crls.clear();
    if !crl_ok && !ocsp_ok {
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

#[allow(clippy::too_many_arguments)]
fn verify_revocation_material(
    configured_crls: &[Vec<u8>],
    online_revocation: bool,
    revocation_allow_private: bool,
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
    let mut pushed_ocsp = Vec::new();
    for (kind, payload) in all_pushed_revocations()? {
        match kind {
            REVOCATION_PUSH_CRL => {
                if let Ok(mut pushed) = parse_crl_bundle(&payload, "revocation push file") {
                    crls.append(&mut pushed);
                }
            }
            REVOCATION_PUSH_OCSP => pushed_ocsp.push(payload),
            _ => {}
        }
    }
    let mut online_errors = Vec::new();
    let online_deadline = Instant::now() + revocation_handshake_wait();
    if online_revocation {
        match online_crls_for_chain(
            leaf_der,
            &intermediate_ders,
            revocation_allow_private,
            online_deadline,
        ) {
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
    for response in &pushed_ocsp {
        match validate_ocsp_response(response, leaf_der, &intermediate_ders, roots_der) {
            Ok(()) => {
                ocsp_ok = true;
                break;
            }
            Err(error) if error.contains("revoked") => {
                return Err("peer certificate is revoked by pushed OCSP response".into());
            }
            Err(_) => {}
        }
    }
    if online_revocation && !crl_ok && !ocsp_ok {
        match online_ocsp_for_cert(
            leaf_der,
            &intermediate_ders,
            roots_der,
            revocation_allow_private,
            online_deadline,
        ) {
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
    if crate::pq_x509::is_ml_dsa_certificate(der) {
        return crate::pq_x509::certificate_current(der);
    }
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

fn verify_certificate_ct_chain_with_transport(
    leaf_der: &[u8],
    intermediates: &[CertificateDer<'_>],
    roots_der: &[Vec<u8>],
    tls_sct_extension: &[u8],
    ocsp_response: &[u8],
) -> Result<(), String> {
    let intermediates: Vec<Vec<u8>> = intermediates
        .iter()
        .map(|cert| cert.as_ref().to_vec())
        .collect();
    crate::ct::verify_certificate_ct_with_transport(
        leaf_der,
        &intermediates,
        roots_der,
        tls_sct_extension,
        ocsp_response,
    )
    .map(|_| ())
}

fn verify_client_certificate_ct_chain(
    leaf_der: &[u8],
    intermediates: &[CertificateDer<'_>],
    roots_der: &[Vec<u8>],
) -> Result<(), String> {
    let intermediates: Vec<Vec<u8>> = intermediates
        .iter()
        .map(|cert| cert.as_ref().to_vec())
        .collect();
    crate::ct::verify_client_certificate_ct(leaf_der, &intermediates, roots_der).map(|_| ())
}

/// Apply Certificate Transparency enforcement to a peer chain when CT is
/// enabled in the process environment, using the configured TLS trust roots.
fn verify_peer_chain_ct_configured(
    leaf_der: &[u8],
    intermediates: &[Vec<u8>],
) -> Result<(), String> {
    let policy = crate::ct::CtPolicy::from_env()?;
    if !policy.enabled() {
        return Ok(());
    }
    let credentials = TlsCredentials::from_env(None)?
        .ok_or_else(|| "CT is enabled but no TLS trust credentials are configured".to_string())?;
    crate::ct::verify_certificate_ct_with_policy(
        leaf_der,
        intermediates,
        &credentials.root_certs_der,
        &policy,
    )
    .map(|_| ())
}

fn load_keystore_identity_ca(path: &Path) -> Result<Vec<Vec<u8>>, String> {
    for candidate in [
        path.join("public/identity_ca.cert.pem"),
        path.join("public/ca.cert.pem"),
    ] {
        if candidate.is_file() {
            return load_pem_certificate_ders(&candidate, "identity CA");
        }
    }
    Ok(Vec::new())
}

#[derive(Debug)]
struct QaxonServerVerifier {
    inner: Option<Arc<rustls::client::WebPkiServerVerifier>>,
    roots: Arc<RootCertStore>,
    root_certs_der: Vec<Vec<u8>>,
    provider: Arc<CryptoProvider>,
    expected_name: ServerName<'static>,
    pins: Vec<[u8; 32]>,
    pinned_only: bool,
    crls: Vec<Vec<u8>>,
    require_ocsp: bool,
    online_revocation: bool,
    revocation_allow_private: bool,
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
        self.verify_server_cert_with_sct(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            &[],
            now,
        )
    }

    fn verify_server_cert_with_sct(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        sct_list: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        if self.pins.is_empty() && self.inner.is_none() && self.root_certs_der.is_empty() {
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
        let pq_cert = crate::pq_x509::is_ml_dsa_certificate(end_entity.as_ref());
        if pq_cert {
            if self.pinned_only {
                crate::pq_x509::certificate_current(end_entity.as_ref())
                    .map_err(RustlsError::General)?;
            } else {
                if !self.crls.is_empty()
                    || self.online_revocation
                    || self.require_ocsp
                    || !ocsp_response.is_empty()
                {
                    return Err(RustlsError::General(
                        "revocation checking is not supported for ML-DSA certificates".into(),
                    ));
                }
                let intermediates_der: Vec<Vec<u8>> = intermediates
                    .iter()
                    .map(|cert| cert.as_ref().to_vec())
                    .collect();
                let expected = self.expected_name.to_str().into_owned();
                crate::pq_x509::verify_ml_dsa_server_chain(
                    end_entity.as_ref(),
                    &intermediates_der,
                    &self.root_certs_der,
                    &expected,
                    now.as_secs() as i64,
                    self.allow_cn_fallback,
                )
                .map_err(RustlsError::General)?;
            }
            verify_certificate_ct_chain_with_transport(
                end_entity.as_ref(),
                intermediates,
                &self.root_certs_der,
                sct_list,
                ocsp_response,
            )
            .map_err(RustlsError::General)?;
            return Ok(ServerCertVerified::assertion());
        }
        let Some(inner) = self.inner.as_ref() else {
            if !self.pinned_only {
                return Err(RustlsError::General(
                    "classical certificate received but no classical trust anchors are configured"
                        .into(),
                ));
            }
            ensure_certificate_current(end_entity.as_ref()).map_err(RustlsError::General)?;
            self.verify_revocation(end_entity.as_ref(), intermediates, ocsp_response)
                .map_err(RustlsError::General)?;
            verify_certificate_ct_chain_with_transport(
                end_entity.as_ref(),
                intermediates,
                &self.root_certs_der,
                sct_list,
                ocsp_response,
            )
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
        verify_certificate_ct_chain_with_transport(
            end_entity.as_ref(),
            intermediates,
            &self.root_certs_der,
            sct_list,
            ocsp_response,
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
        verify_ml_dsa_tls12_rejected(dss)?;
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
        if is_ml_dsa_signature_scheme(dss.scheme) {
            return verify_ml_dsa_tls13_signature(cert.as_ref(), message, dss)
                .map(|_| HandshakeSignatureValid::assertion())
                .map_err(RustlsError::General);
        }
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
        let mut schemes = match self.inner.as_ref() {
            Some(inner) => inner.supported_verify_schemes(),
            None => self
                .provider
                .signature_verification_algorithms
                .supported_schemes(),
        };
        extend_ml_dsa_schemes(&mut schemes);
        schemes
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
            self.revocation_allow_private,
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
    pinned_only: bool,
    crls: Vec<Vec<u8>>,
    require_ocsp: bool,
    online_revocation: bool,
    revocation_allow_private: bool,
}

impl QaxonClientVerifier {
    fn pins_in_only_mode(&self) -> bool {
        self.pinned_only
    }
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
        if self.pins.is_empty() && self.inner.is_none() && self.root_certs_der.is_empty() {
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
        let pq_cert = crate::pq_x509::is_ml_dsa_certificate(end_entity.as_ref());
        if pq_cert {
            let pinned_only = self.pins_in_only_mode();
            if pinned_only {
                crate::pq_x509::certificate_current(end_entity.as_ref())
                    .map_err(RustlsError::General)?;
            } else {
                if !self.crls.is_empty() || self.online_revocation || self.require_ocsp {
                    return Err(RustlsError::General(
                        "revocation checking is not supported for ML-DSA certificates".into(),
                    ));
                }
                let intermediates_der: Vec<Vec<u8>> = intermediates
                    .iter()
                    .map(|cert| cert.as_ref().to_vec())
                    .collect();
                crate::pq_x509::verify_ml_dsa_client_chain(
                    end_entity.as_ref(),
                    &intermediates_der,
                    &self.root_certs_der,
                    now.as_secs() as i64,
                )
                .map_err(RustlsError::General)?;
            }
            verify_client_certificate_ct_chain(
                end_entity.as_ref(),
                intermediates,
                &self.root_certs_der,
            )
            .map_err(RustlsError::General)?;
            return Ok(ClientCertVerified::assertion());
        }
        let verified = match self.inner.as_ref() {
            Some(inner) => inner.verify_client_cert(end_entity, intermediates, now)?,
            None => {
                if !self.pins_in_only_mode() {
                    return Err(RustlsError::General(
                        "classical client certificate received but no classical trust anchors are configured"
                            .into(),
                    ));
                }
                ensure_certificate_current(end_entity.as_ref()).map_err(RustlsError::General)?;
                ClientCertVerified::assertion()
            }
        };
        verify_revocation_material(
            &self.crls,
            self.online_revocation,
            self.revocation_allow_private,
            false,
            &[],
            end_entity.as_ref(),
            intermediates,
            &self.root_certs_der,
        )
        .map_err(RustlsError::General)?;
        verify_client_certificate_ct_chain(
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
        verify_ml_dsa_tls12_rejected(dss)?;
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
        if is_ml_dsa_signature_scheme(dss.scheme) {
            return verify_ml_dsa_tls13_signature(cert.as_ref(), message, dss)
                .map(|_| HandshakeSignatureValid::assertion())
                .map_err(RustlsError::General);
        }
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
        let mut schemes = match self.inner.as_ref() {
            Some(inner) => inner.supported_verify_schemes(),
            None => self
                .provider
                .signature_verification_algorithms
                .supported_schemes(),
        };
        extend_ml_dsa_schemes(&mut schemes);
        schemes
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
    ensure_tls_file_watcher();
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
        "QAXON_TLS_REAUTH_INTERVAL_SECS",
        "QAXON_TLS_ONLINE_REVOCATION",
        "QAXON_TLS_REVOCATION_CACHE_SECS",
        "QAXON_TLS_REVOCATION_NEGATIVE_CACHE_SECS",
        "QAXON_TLS_REVOCATION_FETCH_TIMEOUT_MS",
        "QAXON_TLS_REVOCATION_HANDSHAKE_WAIT_MS",
        "QAXON_TLS_REVOCATION_ALLOW_PRIVATE",
        "QAXON_TLS_REVOCATION_CLIENT_CERT_FILE",
        "QAXON_TLS_REVOCATION_CLIENT_KEY_FILE",
        "QAXON_REVOCATION_PUSH_FILE",
        "QAXON_REVOCATION_PUSH_KEY_FILE",
        "QAXON_REVOCATION_PUSH_ALLOWED_SENDERS",
        "QAXON_TLS_KEY_PROVIDER",
        "QAXON_TLS_PQ_KEY_FILE",
        "QAXON_EXTERNAL_SIGNER_CMD",
        "QAXON_EXTERNAL_SIGNER_TIMEOUT_MS",
        "QAXON_PKCS11_MODULE",
        "QAXON_PKCS11_TOKEN_LABEL",
        "QAXON_PKCS11_SLOT_ID",
        "QAXON_PKCS11_KEY_LABEL",
        "QAXON_PKCS11_KEY_ID",
        "QAXON_PKCS11_PIN_FILE",
        "QAXON_PKCS11_PIN",
        "QAXON_STRICT_KEY_PERMISSIONS",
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
    if let Some(path) = env_nonempty("QAXON_TLS_PQ_KEY_FILE") {
        add_file(&mut context, Path::new(&path));
    }
    if let Some(path) = env_nonempty("QAXON_TLS_CRL_FILE") {
        add_file(&mut context, Path::new(&path));
    }
    if let Some(path) = env_nonempty("QAXON_TLS_OCSP_RESPONSE_FILE") {
        add_file(&mut context, Path::new(&path));
    }
    if let Some(path) = env_nonempty("QAXON_TLS_REVOCATION_CLIENT_CERT_FILE") {
        add_file(&mut context, Path::new(&path));
    }
    if let Some(path) = env_nonempty("QAXON_TLS_REVOCATION_CLIENT_KEY_FILE") {
        add_file(&mut context, Path::new(&path));
    }
    if let Some(path) = env_nonempty("QAXON_TLS_KEY_PASSPHRASE_FILE") {
        add_file(&mut context, Path::new(&path));
    }
    if let Some(path) = env_nonempty("QAXON_REVOCATION_PUSH_FILE") {
        add_file(&mut context, Path::new(&path));
    }
    if let Some(path) = env_nonempty("QAXON_EXTERNAL_SIGNER_CMD") {
        add_file(&mut context, Path::new(&path));
    }
    if let Some(path) = env_nonempty("QAXON_REVOCATION_PUSH_KEY_FILE") {
        add_file(&mut context, Path::new(&path));
    }
    if let Some(path) = env_nonempty("QAXON_PKCS11_PIN_FILE") {
        add_file(&mut context, Path::new(&path));
    }
    if let Some(path) = env_nonempty("QAXON_PKCS11_MODULE") {
        context.update(b"pkcs11-module:");
        context.update(path.as_bytes());
        match std::fs::metadata(&path) {
            Ok(meta) => {
                context.update(b":present:");
                context.update(&meta.len().to_le_bytes());
                if let Ok(modified) = meta.modified() {
                    if let Ok(duration) = modified.duration_since(UNIX_EPOCH) {
                        context.update(&duration.as_nanos().to_le_bytes());
                    }
                }
            }
            Err(_) => context.update(b":missing:"),
        }
    }
    let key_provider = env_nonempty("QAXON_TLS_KEY_PROVIDER")
        .unwrap_or_else(|| "file".to_string())
        .to_ascii_lowercase();
    if key_provider != "file" || env_nonempty("QAXON_EXTERNAL_SIGNER_CMD").is_some() {
        // External/PKCS#11 wrappers may read additional provider-specific
        // environment variables (token PIN location, device selector, test
        // wrappers). Include the complete environment in the cache key so a
        // changed signer configuration can never reuse stale validated
        // credentials.
        let mut vars: Vec<(String, String)> = std::env::vars().collect();
        vars.sort_by(|left, right| left.0.cmp(&right.0));
        context.update(b"provider-env:");
        for (name, value) in vars {
            context.update(&(name.len() as u32).to_le_bytes());
            context.update(name.as_bytes());
            context.update(&(value.len() as u32).to_le_bytes());
            context.update(value.as_bytes());
        }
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

/// Build the classical certificate-signature envelope for a discovery HELLO
/// or revocation push payload. Returns `None` when no TLS identity is
/// configured.
fn tls_classical_auth_payload(base: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let Some(credentials) = TlsCredentials::from_env(None)? else {
        return Ok(None);
    };
    if credentials.cert_chain.is_empty() || credentials.cert_chain.len() > 8 {
        return Err("unexpected TLS certificate chain length for HELLO signing".into());
    }
    let signature = credentials.sign_message(base)?;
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

/// Validate an explicit certificate/key/CA file set without mutating the
/// process environment (used by PKI enrollment before committing files).
pub fn validate_tls_material_files(
    cert_path: &Path,
    key_path: &Path,
    ca_path: &Path,
) -> Result<(), String> {
    let _ = (cert_path, key_path, ca_path);
    let (roots, _) = load_root_store(ca_path)?;
    if roots.is_empty() {
        return Err("CA bundle contains no roots".into());
    }
    let chain = load_cert_chain(cert_path)?;
    let leaf = chain
        .first()
        .ok_or_else(|| "certificate file contains no certificates".to_string())?;
    ensure_certificate_current(leaf.as_ref())?;
    let key = load_private_key(key_path)?;
    let key_pkey = match &key {
        PrivateKeyDer::Pkcs8(bytes) => PKey::private_key_from_pkcs8(bytes.secret_pkcs8_der())
            .map_err(|error| format!("parse private key: {error}"))?,
        _ => return Err("unsupported private key encoding".into()),
    };
    let cert =
        X509::from_der(leaf.as_ref()).map_err(|error| format!("parse certificate: {error}"))?;
    let public = cert
        .public_key()
        .map_err(|error| format!("read certificate public key: {error}"))?;
    if !key_pkey.public_eq(&public) {
        return Err("private key does not match certificate".into());
    }
    Ok(())
}

/// Sign a discovery HELLO payload with the configured TLS identity. Returns
/// `None` when no TLS identity is configured. When
/// `QAXON_PQ_SIGNING_KEY_FILE` is configured, the envelope kind advances from
/// 1/3 to 6/7 and appends a pinned ML-DSA-65 composite signature trailer.
pub fn tls_hello_auth_payload(base: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let Some(mut payload) = tls_classical_auth_payload(base)? else {
        return Ok(None);
    };
    let has_ocsp = payload.first().copied() == Some(3);
    if crate::pq::pq_signing_configured()? {
        payload[0] = if has_ocsp { 7 } else { 6 };
        if let Some(trailer) = crate::pq::encode_composite_trailer(base, &payload)? {
            payload.extend_from_slice(&trailer);
        } else {
            payload[0] = if has_ocsp { 3 } else { 1 };
        }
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
    if crate::pq_x509::is_ml_dsa_certificate(leaf) {
        if !credentials.pinned_only {
            if !credentials.crls.is_empty()
                || credentials.online_revocation
                || credentials.require_ocsp
                || !ocsp_response.is_empty()
            {
                return Err(
                    "revocation material is not supported for ML-DSA HELLO certificates".into(),
                );
            }
            let intermediates_der: Vec<Vec<u8>> = certificate_chain[1..].to_vec();
            crate::pq_x509::verify_ml_dsa_server_chain(
                leaf,
                &intermediates_der,
                &credentials.root_certs_der,
                &credentials.server_name,
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0),
                credentials.allow_cn_fallback,
            )?;
        }
        crate::ct::verify_certificate_ct_with_transport(
            leaf,
            &certificate_chain[1..],
            &credentials.root_certs_der,
            &[],
            ocsp_response,
        )?;
        crate::pq_x509::verify_tls13_ml_dsa_signature(leaf, base, signature)
            .map_err(|error| format!("invalid ML-DSA HELLO/control signature: {error}"))?;
        return Ok(());
    }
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
        credentials.revocation_allow_private,
        credentials.require_ocsp,
        ocsp_response,
        leaf,
        &intermediates,
        &credentials.root_certs_der,
    )?;
    crate::ct::verify_certificate_ct_with_transport(
        leaf,
        &certificate_chain[1..],
        &credentials.root_certs_der,
        &[],
        ocsp_response,
    )?;
    let cert = X509::from_der(leaf).map_err(|error| format!("parse HELLO certificate: {error}"))?;
    let public_key = cert
        .public_key()
        .map_err(|error| format!("read HELLO certificate key: {error}"))?;
    verify_control_signature(&public_key, base, signature)
        .map_err(|error| format!("invalid HELLO/control signature: {error}"))?;
    Ok(())
}

static TLS_WATCH_STARTED: AtomicBool = AtomicBool::new(false);
static TLS_WATCH_GENERATION: AtomicU64 = AtomicU64::new(0);

fn tls_watch_files() -> Vec<PathBuf> {
    const FILE_VARS: &[&str] = &[
        "QAXON_TLS_CA_FILE",
        "QAXON_TLS_CERT_FILE",
        "QAXON_TLS_KEY_FILE",
        "QAXON_TLS_CRL_FILE",
        "QAXON_TLS_OCSP_RESPONSE_FILE",
        "QAXON_TLS_REVOCATION_CLIENT_CERT_FILE",
        "QAXON_TLS_REVOCATION_CLIENT_KEY_FILE",
        "QAXON_TLS_KEY_PASSPHRASE_FILE",
        "QAXON_REVOCATION_PUSH_FILE",
        "QAXON_REVOCATION_PUSH_KEY_FILE",
    ];
    let mut paths = Vec::new();
    for name in FILE_VARS {
        if let Some(path) = env_nonempty(name) {
            paths.push(PathBuf::from(path));
        }
    }
    if let Some(keystore) = env_nonempty("ROS_SECURITY_KEYSTORE") {
        let root = PathBuf::from(keystore);
        paths.push(root.join("public"));
        paths.push(root.join("enclaves"));
    }
    paths
}

fn add_tls_watch_dir(
    inotify: &nix::sys::inotify::Inotify,
    dir: &Path,
    watches: &mut HashMap<nix::sys::inotify::WatchDescriptor, PathBuf>,
    recursive: bool,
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
    if let Ok(wd) = inotify.add_watch(dir, flags) {
        watches.insert(wd, dir.to_path_buf());
    }
    if recursive {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                    add_tls_watch_dir(inotify, &entry.path(), watches, true);
                }
            }
        }
    }
}

fn ensure_tls_file_watcher() {
    if TLS_WATCH_STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("qaxon-tls-watch".into())
        .spawn(move || {
            use nix::errno::Errno;
            use nix::sys::inotify::{AddWatchFlags, InitFlags, Inotify};
            let Ok(inotify) = Inotify::init(InitFlags::IN_NONBLOCK | InitFlags::IN_CLOEXEC) else {
                return;
            };
            let mut watches: HashMap<nix::sys::inotify::WatchDescriptor, PathBuf> = HashMap::new();
            let mut watched_paths: HashSet<PathBuf> = HashSet::new();
            let mut last_scan = Instant::now()
                .checked_sub(Duration::from_secs(60))
                .unwrap_or_else(Instant::now);
            loop {
                // Re-scan periodically so files configured or created after
                // watcher startup are picked up too.
                if last_scan.elapsed() >= Duration::from_millis(250) {
                    last_scan = Instant::now();
                    for path in tls_watch_files() {
                        let (dir, recursive) = if path.is_dir() {
                            (path, true)
                        } else if let Some(parent) = path.parent() {
                            (parent.to_path_buf(), false)
                        } else {
                            continue;
                        };
                        if !dir.exists() || !watched_paths.insert(dir.clone()) {
                            continue;
                        }
                        add_tls_watch_dir(&inotify, &dir, &mut watches, recursive);
                    }
                }
                match inotify.read_events() {
                    Ok(events) => {
                        if !events.is_empty() {
                            TLS_WATCH_GENERATION.fetch_add(1, Ordering::Release);
                            for event in events {
                                let is_new_dir = event.mask.contains(AddWatchFlags::IN_ISDIR)
                                    && (event.mask.contains(AddWatchFlags::IN_CREATE)
                                        || event.mask.contains(AddWatchFlags::IN_MOVED_TO));
                                if is_new_dir {
                                    if let (Some(parent), Some(name)) =
                                        (watches.get(&event.wd), event.name.as_ref())
                                    {
                                        let child = parent.join(name);
                                        if watched_paths.insert(child.clone()) {
                                            add_tls_watch_dir(&inotify, &child, &mut watches, true);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(Errno::EAGAIN) => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Err(_) => break,
                }
            }
        });
}

/// Monotonic generation counter bumped by the TLS-file inotify watcher when
/// configured trust/key files change. Event-aware listeners compare this with
/// their last value to reload immediately instead of waiting for the poll
/// fallback.
pub fn tls_file_change_generation() -> u64 {
    ensure_tls_file_watcher();
    TLS_WATCH_GENERATION.load(Ordering::Acquire)
}

/// Verify a standalone TLS-signed control payload (used by QKD bootstrap
/// control datagrams and revocation push). Supports the legacy kind 1/3
/// envelopes and kind 6/7 envelopes with the ML-DSA-65 composite trailer.
pub fn verify_tls_signed_payload(
    base: &[u8],
    payload: &[u8],
    expected_daemon_id: u64,
) -> Result<(), String> {
    let (&kind, mut off) = payload
        .split_first()
        .ok_or_else(|| "empty TLS auth payload".to_string())?;
    if !matches!(kind, 1 | 3 | 6 | 7) {
        return Err("unsupported TLS auth payload kind".into());
    }
    let has_ocsp = matches!(kind, 3 | 7);
    let has_pq = matches!(kind, 6 | 7);
    if off.len() < 2 {
        return Err("truncated TLS auth payload".into());
    }
    let count = u16::from_le_bytes([off[0], off[1]]) as usize;
    off = &off[2..];
    if count == 0 || count > 8 {
        return Err("invalid TLS auth certificate count".into());
    }
    let mut chain = Vec::with_capacity(count);
    for _ in 0..count {
        if off.len() < 2 {
            return Err("truncated TLS auth certificate length".into());
        }
        let len = u16::from_le_bytes([off[0], off[1]]) as usize;
        off = &off[2..];
        if len == 0 || off.len() < len {
            return Err("truncated TLS auth certificate".into());
        }
        chain.push(off[..len].to_vec());
        off = &off[len..];
    }
    if off.len() < 2 {
        return Err("truncated TLS auth signature length".into());
    }
    let sig_len = u16::from_le_bytes([off[0], off[1]]) as usize;
    off = &off[2..];
    if sig_len == 0 || off.len() < sig_len {
        return Err("truncated TLS auth signature".into());
    }
    let signature = off[..sig_len].to_vec();
    off = &off[sig_len..];
    let ocsp = if has_ocsp {
        if off.len() < 2 {
            return Err("truncated TLS auth OCSP length".into());
        }
        let len = u16::from_le_bytes([off[0], off[1]]) as usize;
        off = &off[2..];
        if len == 0 || off.len() < len {
            return Err("truncated TLS auth OCSP".into());
        }
        let bytes = off[..len].to_vec();
        off = &off[len..];
        bytes
    } else {
        Vec::new()
    };
    let (classical_payload, pq_trailer) = if has_pq {
        if off.is_empty() {
            return Err("missing TLS auth ML-DSA trailer".into());
        }
        let classical_len = payload.len() - off.len();
        (payload[..classical_len].to_vec(), off.to_vec())
    } else {
        if !off.is_empty() {
            return Err("trailing TLS auth payload".into());
        }
        (payload.to_vec(), Vec::new())
    };
    verify_tls_hello_auth(base, &chain, &signature, &ocsp, expected_daemon_id)?;
    crate::pq::verify_composite_trailer(expected_daemon_id, base, &classical_payload, &pq_trailer)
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
fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn audit_hmac_key() -> Result<Option<Vec<u8>>, String> {
    let Some(path) = env_nonempty("QAXON_AUDIT_HMAC_KEY_FILE") else {
        return Ok(None);
    };
    let bytes = read_private_key_bytes(Path::new(&path), "audit HMAC key file")?;
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
    if bytes.len() < 16 {
        return Err(format!(
            "audit HMAC key file {} must contain at least 16 bytes",
            path
        ));
    }
    Ok(Some(bytes.to_vec()))
}

fn audit_line_hash(input: &[u8]) -> [u8; 32] {
    match audit_hmac_key() {
        Ok(Some(key)) => {
            let hmac_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key);
            let tag = ring::hmac::sign(&hmac_key, input);
            let mut out = [0u8; 32];
            out.copy_from_slice(tag.as_ref());
            out
        }
        Ok(None) => sha256_fingerprint(input),
        Err(error) => {
            static WARNED: std::sync::OnceLock<Mutex<HashSet<String>>> = std::sync::OnceLock::new();
            if WARNED
                .get_or_init(|| Mutex::new(HashSet::new()))
                .lock()
                .unwrap()
                .insert(error.clone())
            {
                tracing::error!(
                    target: "qaxon_audit",
                    event = "audit_hmac_key_rejected",
                    detail = %error
                );
            }
            [0u8; 32]
        }
    }
}

fn parse_audit_hash_line(line: &str) -> Option<[u8; 32]> {
    let pos = line.rfind(" hash=")?;
    let hex = line[pos + 6..].trim();
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let byte = u8::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
        out[index] = byte;
    }
    Some(out)
}

/// Read the last non-empty audit line by scanning backwards in bounded chunks
/// rather than assuming the line fits in the last 8 KiB. Long event details
/// and trailing blank padding therefore cannot break chain continuation after
/// a restart.
fn last_audit_hash(file: &mut std::fs::File) -> [u8; 32] {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(len) = file.seek(SeekFrom::End(0)) else {
        return [0u8; 32];
    };
    if len == 0 {
        return [0u8; 32];
    }
    const CHUNK: u64 = 8192;
    const MAX_SCAN_BYTES: u64 = 16 * 1024 * 1024;
    let mut position = len;
    let mut buffer: Vec<u8> = Vec::new();
    let mut scanned = 0u64;
    while position > 0 && scanned < MAX_SCAN_BYTES {
        let read_len = position.min(CHUNK).min(MAX_SCAN_BYTES - scanned);
        position -= read_len;
        scanned += read_len;
        if file.seek(SeekFrom::Start(position)).is_err() {
            return [0u8; 32];
        }
        let mut chunk = vec![0u8; read_len as usize];
        if file.read_exact(&mut chunk).is_err() {
            return [0u8; 32];
        }
        chunk.extend_from_slice(&buffer);
        buffer = chunk;
        let text = String::from_utf8_lossy(&buffer);
        let trimmed = text.trim_end_matches(['\r', '\n', ' ', '\t']);
        if trimmed.is_empty() {
            continue;
        }
        let line = trimmed.rsplit('\n').next().unwrap_or(trimmed);
        if let Some(hash) = parse_audit_hash_line(line) {
            return hash;
        }
        // If the final non-empty line has no valid hash, do not scan older
        // lines and silently accept a broken chain; fail closed to zero.
        if position == 0 || line.len() < buffer.len() || scanned >= MAX_SCAN_BYTES {
            return [0u8; 32];
        }
    }
    [0u8; 32]
}

fn write_audit_line(path: &Path, base: &str) -> (String, String, String) {
    use std::io::{Seek, SeekFrom, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let opened = (|| -> Result<std::fs::File, std::io::Error> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        crate::hardening::verify_private_parent(path, "audit log")
            .map_err(std::io::Error::other)?;
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.file_type().is_file() {
            return Err(std::io::Error::other("audit log is not a regular file"));
        }
        let euid = unsafe { libc::geteuid() };
        if metadata.uid() != euid && euid != 0 {
            return Err(std::io::Error::other(
                "audit log is not owned by the current user",
            ));
        }
        if metadata.permissions().mode() & 0o002 != 0 {
            return Err(std::io::Error::other("audit log is world-writable"));
        }
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        Ok(file)
    })();
    let mut file = match opened {
        Ok(file) => file,
        Err(error) => {
            tracing::error!(
                target: "qaxon_audit",
                event = "audit_log_unavailable",
                detail = %format!("{}: {error}", path.display())
            );
            return next_in_memory_audit_line(base);
        }
    };
    unsafe {
        libc::flock(file.as_raw_fd(), libc::LOCK_EX);
    }
    let prev = last_audit_hash(&mut file);
    let prev_hex = hex_bytes(&prev);
    let input = format!("{base} prev={prev_hex}");
    let hash_hex = hex_bytes(&audit_line_hash(input.as_bytes()));
    let line_text = format!("{input} hash={hash_hex}");
    let _ = file.seek(SeekFrom::End(0));
    if let Err(error) = writeln!(file, "{line_text}").and_then(|_| file.sync_data()) {
        tracing::error!(
            target: "qaxon_audit",
            event = "audit_log_write_failed",
            detail = %format!("{}: {error}", path.display())
        );
    }
    unsafe {
        libc::flock(file.as_raw_fd(), libc::LOCK_UN);
    }
    (hash_hex, prev_hex, line_text)
}

fn next_in_memory_audit_line(base: &str) -> (String, String, String) {
    static LAST: Mutex<[u8; 32]> = Mutex::new([0u8; 32]);
    let mut last = LAST.lock().unwrap();
    let prev_hex = hex_bytes(&*last);
    let input = format!("{base} prev={prev_hex}");
    let digest = audit_line_hash(input.as_bytes());
    let hash_hex = hex_bytes(&digest);
    *last = digest;
    let line_text = format!("{input} hash={hash_hex}");
    (prev_hex, hash_hex, line_text)
}
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct RemoteAuditEvent {
    line: String,
    hash: String,
    prev: String,
    timestamp: u64,
    kind: String,
    detail: String,
}

struct RemoteAuditConfig {
    url: String,
    token: Option<String>,
    timeout: Duration,
    spool_file: Option<PathBuf>,
    spool_max_events: usize,
    retry_max_ms: u64,
    ca_file: Option<PathBuf>,
    client_cert_file: Option<PathBuf>,
    client_key_file: Option<PathBuf>,
    batch_size: usize,
    require_ack: bool,
}

fn remote_audit_config() -> Result<Option<RemoteAuditConfig>, String> {
    let Some(raw_url) = env_nonempty("QAXON_AUDIT_REMOTE_URL") else {
        return Ok(None);
    };
    let parsed = reqwest::Url::parse(&raw_url)
        .map_err(|error| format!("invalid QAXON_AUDIT_REMOTE_URL: {error}"))?;
    match parsed.scheme() {
        "https" => {}
        "http" if env_flag("QAXON_AUDIT_REMOTE_ALLOW_INSECURE_HTTP") => {}
        "http" => {
            return Err(
                "QAXON_AUDIT_REMOTE_URL must use https (set QAXON_AUDIT_REMOTE_ALLOW_INSECURE_HTTP=1 only for isolated tests)"
                    .into(),
            )
        }
        other => return Err(format!("unsupported audit remote URL scheme '{other}'")),
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("QAXON_AUDIT_REMOTE_URL must not contain credentials".into());
    }
    let token = if let Some(path) = env_nonempty("QAXON_AUDIT_REMOTE_TOKEN_FILE") {
        let bytes = read_private_key_bytes(Path::new(&path), "audit remote token file")?;
        let bytes = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
        let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
        if bytes.is_empty() {
            return Err("audit remote token file is empty".into());
        }
        Some(
            std::str::from_utf8(bytes)
                .map_err(|_| "audit remote token is not UTF-8".to_string())?
                .to_string(),
        )
    } else {
        None
    };
    let timeout_ms = std::env::var("QAXON_AUDIT_REMOTE_TIMEOUT_MS")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(2000)
        .clamp(100, 10_000);
    let spool_file = env_nonempty("QAXON_AUDIT_REMOTE_SPOOL_FILE").map(PathBuf::from);
    if let Some(path) = &spool_file {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|error| {
                format!(
                    "create audit remote spool directory {}: {error}",
                    parent.display()
                )
            })?;
        }
        crate::hardening::verify_private_parent(path, "audit remote spool")?;
    }
    let spool_max_events = std::env::var("QAXON_AUDIT_REMOTE_SPOOL_MAX_EVENTS")
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(4096)
        .clamp(1, 100_000);
    let retry_max_ms = std::env::var("QAXON_AUDIT_REMOTE_RETRY_MAX_MS")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(30_000)
        .clamp(100, 300_000);
    let ca_file = env_nonempty("QAXON_AUDIT_REMOTE_CA_FILE").map(PathBuf::from);
    if let Some(path) = &ca_file {
        if !path.is_file() {
            return Err(format!(
                "audit remote CA file is missing: {}",
                path.display()
            ));
        }
    }
    let client_cert_file = env_nonempty("QAXON_AUDIT_REMOTE_CLIENT_CERT_FILE").map(PathBuf::from);
    let client_key_file = env_nonempty("QAXON_AUDIT_REMOTE_CLIENT_KEY_FILE").map(PathBuf::from);
    match (&client_cert_file, &client_key_file) {
        (Some(cert_path), Some(key_path)) => {
            let cert = std::fs::read(cert_path).map_err(|error| {
                format!(
                    "read audit remote client certificate {}: {error}",
                    cert_path.display()
                )
            })?;
            let key = read_private_key_bytes(key_path, "audit remote client key")?;
            let mut pem = cert;
            if !pem.ends_with(b"\n") {
                pem.push(b'\n');
            }
            pem.extend_from_slice(&key);
            reqwest::Identity::from_pem(&pem)
                .map_err(|error| format!("invalid audit remote client identity: {error}"))?;
        }
        (None, None) => {}
        _ => {
            return Err(
                "QAXON_AUDIT_REMOTE_CLIENT_CERT_FILE and QAXON_AUDIT_REMOTE_CLIENT_KEY_FILE must be set together"
                    .into(),
            )
        }
    }
    let batch_size = std::env::var("QAXON_AUDIT_REMOTE_BATCH_SIZE")
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(1)
        .clamp(1, 256);
    let require_ack = env_flag("QAXON_AUDIT_REMOTE_REQUIRE_ACK");
    Ok(Some(RemoteAuditConfig {
        url: parsed.to_string(),
        token,
        timeout: Duration::from_millis(timeout_ms),
        spool_file,
        spool_max_events,
        retry_max_ms,
        ca_file,
        client_cert_file,
        client_key_file,
        batch_size,
        require_ack,
    }))
}

/// Append one audit event durably to the bounded spool. Callers hold the
/// shared remote-audit queue lock so queue compaction/removal cannot race the
/// append and rewrite away events that are still pending.
fn append_remote_audit_spool_event(path: &Path, event: &RemoteAuditEvent) -> Result<(), String> {
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("create audit spool directory {}: {error}", parent.display()))?;
    crate::hardening::verify_private_secret_directory(parent, "audit spool")?;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| format!("open audit spool {}: {error}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("stat audit spool {}: {error}", path.display()))?;
    if !metadata.file_type().is_file() {
        return Err(format!(
            "audit spool {} is not a regular file",
            path.display()
        ));
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    unsafe {
        libc::flock(file.as_raw_fd(), libc::LOCK_EX);
    }
    let line = serde_json::to_string(event)
        .map_err(|error| format!("serialize spooled audit event: {error}"))?;
    let result = writeln!(file, "{line}")
        .and_then(|_| file.sync_data())
        .map_err(|error| format!("append audit spool {}: {error}", path.display()));
    unsafe {
        libc::flock(file.as_raw_fd(), libc::LOCK_UN);
    }
    result
}

fn load_remote_audit_spool(
    path: &Path,
    max_events: usize,
) -> std::collections::VecDeque<RemoteAuditEvent> {
    use std::io::BufRead;
    let mut queue = std::collections::VecDeque::new();
    let Ok(file) = std::fs::File::open(path) else {
        return queue;
    };
    let metadata = file.metadata().ok();
    if metadata
        .as_ref()
        .is_some_and(|meta| meta.len() > 64 * 1024 * 1024)
    {
        tracing::warn!(target: "qaxon_audit", event = "audit_remote_spool_rejected", detail = "spool file exceeds 64 MiB");
        return queue;
    }
    let reader = std::io::BufReader::new(file);
    for (line_number, line) in reader.lines().enumerate() {
        let Ok(line) = line else { break };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        match serde_json::from_str::<RemoteAuditEvent>(line) {
            Ok(event) => {
                queue.push_back(event);
                while queue.len() > max_events {
                    queue.pop_front();
                    tracing::warn!(target: "qaxon_audit", event = "audit_remote_spool_overflow", detail = "dropped oldest spooled event while loading");
                }
            }
            Err(error) => {
                tracing::warn!(
                    target: "qaxon_audit",
                    event = "audit_remote_spool_corrupt_line",
                    detail = %format!("line {}: {error}", line_number + 1)
                );
            }
        }
    }
    queue
}

fn save_remote_audit_spool(
    path: &Path,
    queue: &std::collections::VecDeque<RemoteAuditEvent>,
) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("create audit spool directory {}: {error}", parent.display()))?;
    crate::hardening::verify_private_secret_directory(parent, "audit spool")?;
    let temp = parent.join(format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("spool"),
        std::process::id()
    ));
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temp)
        .map_err(|error| format!("open audit spool temp {}: {error}", temp.display()))?;
    let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
    for event in queue {
        let line = serde_json::to_string(event)
            .map_err(|error| format!("serialize spooled audit event: {error}"))?;
        writeln!(file, "{line}")
            .map_err(|error| format!("write audit spool {}: {error}", temp.display()))?;
    }
    file.sync_all()
        .map_err(|error| format!("sync audit spool {}: {error}", temp.display()))?;
    drop(file);
    std::fs::rename(&temp, path)
        .map_err(|error| format!("install audit spool {}: {error}", path.display()))?;
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn remote_audit_tls_fingerprint(config: &RemoteAuditConfig) -> [u8; 32] {
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    for path in [
        config.ca_file.as_deref(),
        config.client_cert_file.as_deref(),
        config.client_key_file.as_deref(),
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
                context.update(&sha256_fingerprint(&bytes));
            }
            Err(_) => context.update(b"missing:"),
        }
    }
    let digest = context.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

fn build_remote_audit_client(config: &RemoteAuditConfig) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(config.timeout)
        .connect_timeout(config.timeout.min(Duration::from_secs(2)))
        .redirect(reqwest::redirect::Policy::none());
    if let Some(ca_path) = config.ca_file.as_deref() {
        let pem = std::fs::read(ca_path)
            .map_err(|error| format!("read audit remote CA {}: {error}", ca_path.display()))?;
        let certs = reqwest::Certificate::from_pem_bundle(&pem)
            .map_err(|error| format!("parse audit remote CA bundle: {error}"))?;
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }
    match (
        config.client_cert_file.as_deref(),
        config.client_key_file.as_deref(),
    ) {
        (Some(cert_path), Some(key_path)) => {
            let cert = std::fs::read(cert_path).map_err(|error| {
                format!(
                    "read audit remote client certificate {}: {error}",
                    cert_path.display()
                )
            })?;
            let key = read_private_key_bytes(key_path, "audit remote client key")?;
            let mut pem = cert;
            if !pem.ends_with(b"\n") {
                pem.push(b'\n');
            }
            pem.extend_from_slice(&key);
            let identity = reqwest::Identity::from_pem(&pem)
                .map_err(|error| format!("invalid audit remote client identity: {error}"))?;
            builder = builder.identity(identity);
        }
        (None, None) => {}
        _ => return Err("audit remote client cert/key must be configured together".into()),
    }
    builder
        .build()
        .map_err(|error| format!("create audit remote HTTP client: {error}"))
}

struct RemoteAuditClientState {
    fingerprint: Option<[u8; 32]>,
    client: Option<reqwest::Client>,
}

fn current_remote_audit_client(
    config: &RemoteAuditConfig,
    state: &mut RemoteAuditClientState,
) -> Result<reqwest::Client, String> {
    let fingerprint = remote_audit_tls_fingerprint(config);
    if state.fingerprint == Some(fingerprint) {
        if let Some(client) = state.client.as_ref() {
            return Ok(client.clone());
        }
        return Err("audit remote client is unavailable after rejected configuration".into());
    }
    state.fingerprint = Some(fingerprint);
    match build_remote_audit_client(config) {
        Ok(client) => {
            state.client = Some(client.clone());
            Ok(client)
        }
        Err(error) => {
            state.client = None;
            Err(error)
        }
    }
}

async fn send_remote_audit_batch(
    client: &reqwest::Client,
    config: &RemoteAuditConfig,
    batch: &[RemoteAuditEvent],
) -> Result<(), String> {
    if batch.is_empty() {
        return Ok(());
    }
    let events: Vec<serde_json::Value> = batch
        .iter()
        .map(|event| {
            serde_json::json!({
                "timestamp": event.timestamp,
                "kind": event.kind,
                "detail": event.detail,
                "prev": event.prev,
                "hash": event.hash,
                "line": event.line,
            })
        })
        .collect();
    let payload = if events.len() == 1 {
        events[0].clone()
    } else {
        serde_json::json!({ "events": events })
    };
    let body = serde_json::to_vec(&payload)
        .map_err(|error| format!("serialize remote audit event batch: {error}"))?;
    let batch_hash = sha256_fingerprint(&body);
    let batch_id = hex_bytes(&batch_hash);
    let first = &batch[0];
    let audit_id = if batch.len() == 1 {
        first.hash.clone()
    } else {
        batch_id.clone()
    };
    let mut request = client
        .post(&config.url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header("X-QAXON-Audit-Id", audit_id)
        .header("X-QAXON-Audit-Batch-Id", &batch_id)
        .header("X-QAXON-Audit-Batch-Count", batch.len().to_string())
        .header("X-QAXON-Audit-Hash", &first.hash)
        .header("X-QAXON-Audit-Prev", &first.prev)
        .body(body.clone());
    if let Some(token) = config.token.as_deref() {
        request = request.bearer_auth(token);
    }
    match audit_hmac_key() {
        Ok(Some(key)) => {
            let hmac_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key);
            let tag = ring::hmac::sign(&hmac_key, &body);
            request = request.header("X-QAXON-Audit-Signature", hex_bytes(tag.as_ref()));
        }
        Ok(None) => {}
        Err(error) => return Err(format!("audit HMAC key rejected: {error}")),
    }
    let response = request
        .send()
        .await
        .map_err(|error| format!("remote audit request failed: {error}"))?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!(
            "remote audit endpoint rejected event batch: HTTP {status}"
        ));
    }
    if config.require_ack {
        let ack = response
            .headers()
            .get("x-qaxon-audit-ack")
            .and_then(|value| value.to_str().ok());
        if ack != Some(batch_id.as_str()) {
            return Err(format!(
                "remote audit endpoint did not acknowledge batch {batch_id}"
            ));
        }
    }
    Ok(())
}

struct RemoteAuditState {
    config: RemoteAuditConfig,
    queue: Mutex<std::collections::VecDeque<RemoteAuditEvent>>,
    notify: std::sync::Condvar,
}

fn persist_remote_audit_queue(
    config: &RemoteAuditConfig,
    queue: &std::collections::VecDeque<RemoteAuditEvent>,
) {
    if let Some(path) = config.spool_file.as_deref() {
        if let Err(error) = save_remote_audit_spool(path, queue) {
            tracing::warn!(
                target: "qaxon_audit",
                event = "audit_remote_spool_failed",
                detail = %error
            );
        }
    }
}

fn run_remote_audit_worker(state: Arc<RemoteAuditState>) {
    crate::quic_transport::install_quic_crypto();
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return;
    };
    let mut client_state = RemoteAuditClientState {
        fingerprint: None,
        client: None,
    };
    let mut backoff_ms = 100u64;
    loop {
        let batch: Vec<RemoteAuditEvent> = {
            let mut queue = state.queue.lock().unwrap();
            while queue.is_empty() {
                queue = state.notify.wait(queue).unwrap();
            }
            queue
                .iter()
                .take(state.config.batch_size)
                .cloned()
                .collect()
        };
        let client = match current_remote_audit_client(&state.config, &mut client_state) {
            Ok(client) => client,
            Err(error) => {
                let queued = state.queue.lock().unwrap().len();
                tracing::warn!(
                    target: "qaxon_audit",
                    event = "audit_remote_config_rejected",
                    detail = %format!(
                        "{error} ({queued} event(s) queued; retrying in {backoff_ms} ms)"
                    )
                );
                std::thread::sleep(Duration::from_millis(backoff_ms));
                backoff_ms = (backoff_ms.saturating_mul(2)).min(state.config.retry_max_ms);
                continue;
            }
        };
        match runtime.block_on(send_remote_audit_batch(&client, &state.config, &batch)) {
            Ok(()) => {
                let mut queue = state.queue.lock().unwrap();
                let delivered: std::collections::HashSet<String> =
                    batch.iter().map(|event| event.hash.clone()).collect();
                queue.retain(|event| !delivered.contains(&event.hash));
                persist_remote_audit_queue(&state.config, &queue);
                drop(queue);
                backoff_ms = 100;
            }
            Err(error) => {
                let queued = state.queue.lock().unwrap().len();
                tracing::warn!(
                    target: "qaxon_audit",
                    event = "audit_remote_failed",
                    detail = %format!(
                        "{} ({} event(s) queued; retrying in {} ms)",
                        error,
                        queued,
                        backoff_ms
                    )
                );
                std::thread::sleep(Duration::from_millis(backoff_ms));
                backoff_ms = (backoff_ms.saturating_mul(2)).min(state.config.retry_max_ms);
            }
        }
    }
}

thread_local! {
    static REMOTE_AUDIT_INITIALIZING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn remote_audit_sender() -> Option<Arc<RemoteAuditState>> {
    static SENDER: std::sync::OnceLock<Option<Arc<RemoteAuditState>>> = std::sync::OnceLock::new();
    SENDER
        .get_or_init(|| {
            // Config validation can emit audit events (for example a warning
            // about a wide spool directory). Re-entering the OnceLock from the
            // same thread would deadlock, and those pre-startup diagnostics
            // are only logged locally because no remote queue exists yet.
            struct InitGuard;
            impl Drop for InitGuard {
                fn drop(&mut self) {
                    REMOTE_AUDIT_INITIALIZING.with(|flag| flag.set(false));
                }
            }
            REMOTE_AUDIT_INITIALIZING.with(|flag| flag.set(true));
            let _init_guard = InitGuard;
            let config = match remote_audit_config() {
                Ok(Some(config)) => config,
                Ok(None) => return None,
                Err(error) => {
                    tracing::warn!(target: "qaxon_audit", event = "audit_remote_config_rejected", detail = %error);
                    return None;
                }
            };
            let initial_queue: std::collections::VecDeque<RemoteAuditEvent> = config
                .spool_file
                .as_deref()
                .map(|path| load_remote_audit_spool(path, config.spool_max_events))
                .unwrap_or_default();
            let state = Arc::new(RemoteAuditState {
                config,
                queue: Mutex::new(initial_queue),
                notify: std::sync::Condvar::new(),
            });
            let worker_state = Arc::clone(&state);
            let spawn = std::thread::Builder::new()
                .name("qaxon-audit-remote".into())
                .spawn(move || run_remote_audit_worker(worker_state));
            if spawn.is_err() {
                tracing::warn!(target: "qaxon_audit", event = "audit_remote_thread_failed");
                return None;
            }
            Some(state)
        })
        .clone()
}

pub fn audit_event(kind: &str, detail: &str) {
    tracing::warn!(target: "qaxon_audit", event = kind, detail = detail);
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0);
    let clean_kind = kind.replace(['\n', '\r'], " ");
    let clean_detail = detail.replace(['\n', '\r'], " ");
    let base = format!("{timestamp} {clean_kind} {clean_detail}");
    let (hash, prev, line) = if let Some(path) = env_nonempty("QAXON_AUDIT_LOG") {
        write_audit_line(Path::new(&path), &base)
    } else {
        let (prev, hash, line) = next_in_memory_audit_line(&base);
        (hash, prev, line)
    };
    let initializing_remote_audit = REMOTE_AUDIT_INITIALIZING.with(|flag| flag.get());
    if !initializing_remote_audit {
        if let Some(state) = remote_audit_sender() {
            let event = RemoteAuditEvent {
                line,
                hash,
                prev,
                timestamp: timestamp as u64,
                kind: clean_kind,
                detail: clean_detail,
            };
            let mut queue = state.queue.lock().unwrap();
            let mut overflowed = false;
            while queue.len() >= state.config.spool_max_events {
                queue.pop_front();
                overflowed = true;
            }
            if overflowed {
                tracing::warn!(
                    target: "qaxon_audit",
                    event = "audit_remote_spool_overflow",
                    detail = "dropped oldest remote audit event from bounded spool"
                );
            }
            queue.push_back(event.clone());
            if let Some(path) = state.config.spool_file.as_deref() {
                if overflowed {
                    if let Err(error) = save_remote_audit_spool(path, &queue) {
                        tracing::error!(
                            target: "qaxon_audit",
                            event = "audit_remote_spool_failed",
                            detail = %error
                        );
                    }
                } else if let Err(error) = append_remote_audit_spool_event(path, &event) {
                    tracing::error!(
                        target: "qaxon_audit",
                        event = "audit_remote_spool_failed",
                        detail = %error
                    );
                }
            }
            drop(queue);
            state.notify.notify_all();
        }
    }
}

/// Verify the hash/HMAC chain of an audit log written by [`audit_event`].
/// Returns the number of verified lines.
pub fn verify_audit_log(path: &Path) -> Result<u64, String> {
    audit_hmac_key()?;
    let bytes = std::fs::read(path)
        .map_err(|error| format!("read audit log {}: {error}", path.display()))?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| format!("audit log {} is not UTF-8", path.display()))?;
    let mut prev = [0u8; 32];
    let mut count = 0u64;
    for (line_number, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let prev_pos = line.rfind(" prev=").ok_or_else(|| {
            format!(
                "audit log {} line {} has no prev hash",
                path.display(),
                line_number + 1
            )
        })?;
        let hash_pos = line[prev_pos..]
            .find(" hash=")
            .map(|offset| prev_pos + offset)
            .ok_or_else(|| {
                format!(
                    "audit log {} line {} has no hash",
                    path.display(),
                    line_number + 1
                )
            })?;
        let prev_hex = line[prev_pos + 6..hash_pos].trim();
        let hash_hex = line[hash_pos + 6..].trim();
        if prev_hex != hex_bytes(&prev) {
            return Err(format!(
                "audit log {} line {} previous-hash mismatch",
                path.display(),
                line_number + 1
            ));
        }
        let input = &line[..hash_pos];
        let expected = hex_bytes(&audit_line_hash(input.as_bytes()));
        if hash_hex != expected {
            return Err(format!(
                "audit log {} line {} hash mismatch",
                path.display(),
                line_number + 1
            ));
        }
        let base_input = &line[..prev_pos];
        let digest = audit_line_hash(format!("{base_input} prev={prev_hex}").as_bytes());
        prev = digest;
        count += 1;
    }
    Ok(count)
}

/// Returns true when TLS trust/identity configuration is present for this
/// process.
///
/// This is a cheap environment-only check and deliberately does not load or
/// parse keys (which would invoke external signer self-tests). A malformed or
/// incomplete configured TLS environment still returns `true`: callers then
/// attempt to build credentials and fail closed on the concrete error rather
/// than silently treating the process as unauthenticated zero-config mode.
pub fn tls_configured() -> bool {
    let any_nonempty = |name: &str| env_nonempty(name).is_some();
    any_nonempty("QAXON_TLS_CA_FILE")
        || any_nonempty("QAXON_TLS_CERT_FILE")
        || any_nonempty("QAXON_TLS_KEY_FILE")
        || any_nonempty("QAXON_TLS_PINNED_SHA256")
        || any_nonempty("QAXON_TLS_KEY_PROVIDER")
        || any_nonempty("QAXON_EXTERNAL_SIGNER_CMD")
        || any_nonempty("QAXON_TLS_CRL_FILE")
        || any_nonempty("QAXON_TLS_OCSP_RESPONSE_FILE")
        || env_flag("QAXON_TLS_REQUIRE_OCSP")
        || env_flag("QAXON_TLS_ONLINE_REVOCATION")
        || any_nonempty("ROS_SECURITY_KEYSTORE")
}

/// Periodic successful-handshake reauthentication interval for long-lived TLS
/// connections. Defaults to 300 seconds when TLS is configured; `0`/`off`/
/// `false` disables periodic forced reauthentication.
pub fn tls_reauth_interval() -> Option<Duration> {
    if !tls_configured() {
        return None;
    }
    let value = std::env::var("QAXON_TLS_REAUTH_INTERVAL_SECS").ok();
    match value.as_deref().map(str::trim) {
        Some(v)
            if matches!(
                v.to_ascii_lowercase().as_str(),
                "" | "0" | "off" | "false" | "no" | "none"
            ) =>
        {
            None
        }
        Some(v) => v
            .parse::<u64>()
            .ok()
            .map(|secs| Duration::from_secs(secs.clamp(1, 86_400))),
        None => Some(Duration::from_secs(300)),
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
    verify_peer_certificate_chain_der(leaf_der, &[], expected_daemon_id, context)
}

/// Verify a peer certificate's fingerprint-derived identity and apply CT
/// enforcement to the presented chain.
pub fn verify_peer_certificate_chain_der(
    leaf_der: Option<&[u8]>,
    intermediates: &[Vec<u8>],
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
    verify_peer_chain_ct_configured(der, intermediates)
        .map_err(|error| format!("{context}: certificate CT verification failed: {error}"))?;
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

fn is_pem_private_key(bytes: &[u8]) -> bool {
    let marker = b"-----BEGIN";
    bytes.len() >= marker.len() && bytes.windows(marker.len()).any(|window| window == marker)
}

/// Derive an enclave SHM key from a canonical seed. Valid PEM private keys
/// (encrypted or plaintext, PKCS#8 or legacy) are parsed and re-encoded to
/// their decrypted PKCS#8 DER bytes, so encrypting a keystore key does not
/// change the SHM key or invalidate existing rings. Legacy raw-PEM seeds are
/// also tried in [`load_shm_key_for_id`] for rings created by older builds;
/// non-PEM key fixtures fall back to their raw bytes for test compatibility.
fn derive_enclave_shm_key_with_legacy(
    keystore: &Path,
    enclave: &str,
    algorithm: &str,
    legacy_raw_pem: bool,
) -> Result<ShmKeyMaterial, String> {
    validate_enclave_name(enclave)?;
    let normalized = normalize_enclave(enclave);
    let path = enclave_dir(keystore, &normalized).join("key.pem");
    let pem = read_private_key_bytes(&path, "enclave SHM key")?;
    let seed = if legacy_raw_pem {
        pem.clone()
    } else if is_pem_private_key(&pem) {
        parse_private_key_pkey(&pem, &path)?
            .private_key_to_pkcs8()
            .map_err(|error| format!("encode enclave key {}: {error}", path.display()))?
    } else {
        pem.clone()
    };
    let context = format!("enclave:{normalized}:{algorithm}");
    let key = hkdf_sha256(&seed, b"QAXON-SHM-v1-salt", context.as_bytes())?;
    let key_id = key_id_for(&context, &key);
    Ok(ShmKeyMaterial { key, key_id })
}

fn derive_enclave_shm_key(
    keystore: &Path,
    enclave: &str,
    algorithm: &str,
) -> Result<ShmKeyMaterial, String> {
    derive_enclave_shm_key_with_legacy(keystore, enclave, algorithm, false)
}

fn derive_user_shm_key(algorithm: &str) -> Result<ShmKeyMaterial, String> {
    let seed = load_or_create_user_shm_key()?;
    let context = format!("uid:{algorithm}");
    let key = hkdf_sha256(&seed, b"QAXON-SHM-v1-salt", context.as_bytes())?;
    let key_id = key_id_for(&context, &key);
    Ok(ShmKeyMaterial { key, key_id })
}

fn derive_enclave_shm_key_for_ring_with_legacy(
    keystore: &Path,
    enclave: &str,
    algorithm: &str,
    ring_name: &str,
    policy_label: &str,
    legacy_raw_pem: bool,
) -> Result<ShmKeyMaterial, String> {
    validate_enclave_name(enclave)?;
    let normalized = normalize_enclave(enclave);
    let path = enclave_dir(keystore, &normalized).join("key.pem");
    let pem = read_private_key_bytes(&path, "enclave SHM key")?;
    let seed = if legacy_raw_pem {
        pem.clone()
    } else if is_pem_private_key(&pem) {
        parse_private_key_pkey(&pem, &path)?
            .private_key_to_pkcs8()
            .map_err(|error| format!("encode enclave key {}: {error}", path.display()))?
    } else {
        pem.clone()
    };
    let context = format!("enclave:{normalized}:{algorithm}:topic:{ring_name}:{policy_label}");
    let key = hkdf_sha256(&seed, b"QAXON-SHM-v1-salt", context.as_bytes())?;
    let key_id = key_id_for(&context, &key);
    Ok(ShmKeyMaterial { key, key_id })
}

fn derive_user_shm_key_for_ring(
    algorithm: &str,
    ring_name: &str,
    policy_label: &str,
) -> Result<ShmKeyMaterial, String> {
    let seed = load_or_create_user_shm_key()?;
    let context = format!("uid:{algorithm}:topic:{ring_name}:{policy_label}");
    let key = hkdf_sha256(&seed, b"QAXON-SHM-v1-salt", context.as_bytes())?;
    let key_id = key_id_for(&context, &key);
    Ok(ShmKeyMaterial { key, key_id })
}

/// Load the SHM key for one ring under an explicit (possibly per-topic) crypto
/// policy. Legacy policy preserves the per-enclave/per-user key behavior.
pub fn load_shm_key_for_ring(
    enclave: Option<&str>,
    ring_name: &str,
    policy: TopicCryptoPolicy,
) -> Result<Option<ShmKeyMaterial>, String> {
    if policy.mode == TopicCryptoMode::Plaintext {
        if !env_flag("QAXON_DDS_ALLOW_PLAINTEXT") {
            return Err("plaintext SHM ring requires QAXON_DDS_ALLOW_PLAINTEXT=1".into());
        }
        return Ok(None);
    }
    if !shm_encryption_enabled() {
        if policy.mode == TopicCryptoMode::LegacyEncrypt {
            return Ok(None);
        }
        return Err(format!(
            "SHM encryption is disabled but topic policy '{}' requires cryptographic protection",
            policy.label()
        ));
    }
    if !policy.uses_per_topic_key() {
        return load_shm_key(enclave);
    }
    let algorithm = policy.key_algorithm();
    let label = policy.label();
    if let Some(keystore) = env_nonempty("ROS_SECURITY_KEYSTORE") {
        Ok(Some(derive_enclave_shm_key_for_ring_with_legacy(
            Path::new(&keystore),
            enclave.unwrap_or("/"),
            algorithm,
            ring_name,
            label,
            false,
        )?))
    } else {
        Ok(Some(derive_user_shm_key_for_ring(
            algorithm, ring_name, label,
        )?))
    }
}

/// Candidate per-topic ring keys for an attaching endpoint (keystore mode tries
/// every enclave key so the creator enclave does not need to be known first).
pub fn load_shm_key_candidates_for_ring(
    ring_name: &str,
    policy: TopicCryptoPolicy,
) -> Result<Vec<ShmKeyMaterial>, String> {
    if policy.mode == TopicCryptoMode::Plaintext {
        if !env_flag("QAXON_DDS_ALLOW_PLAINTEXT") {
            return Err("plaintext SHM ring requires QAXON_DDS_ALLOW_PLAINTEXT=1".into());
        }
        return Ok(Vec::new());
    }
    if !shm_encryption_enabled() {
        return Ok(Vec::new());
    }
    let algorithm = policy.key_algorithm();
    let label = policy.label();
    if !policy.uses_per_topic_key() {
        if let Some(keystore) = env_nonempty("ROS_SECURITY_KEYSTORE") {
            let keystore_path = Path::new(&keystore);
            let mut candidates = Vec::new();
            let configured = env_nonempty("QAXON_TLS_ENCLAVE")
                .or_else(|| env_nonempty("ROS_SECURITY_ENCLAVE_OVERRIDE"))
                .unwrap_or_else(|| "/".to_string());
            candidates.push((normalize_enclave(&configured), PathBuf::new()));
            candidates.extend(collect_enclave_keys(keystore_path));
            let mut seen = std::collections::HashSet::new();
            let mut out = Vec::new();
            for (enclave, _) in candidates {
                if !seen.insert(enclave.clone()) {
                    continue;
                }
                for legacy in [false, true] {
                    if let Ok(material) = derive_enclave_shm_key_with_legacy(
                        keystore_path,
                        &enclave,
                        algorithm,
                        legacy,
                    ) {
                        out.push(material);
                    }
                }
            }
            Ok(out)
        } else {
            Ok(vec![derive_user_shm_key(algorithm)?])
        }
    } else if let Some(keystore) = env_nonempty("ROS_SECURITY_KEYSTORE") {
        let keystore_path = Path::new(&keystore);
        let mut candidates = Vec::new();
        let configured = env_nonempty("QAXON_TLS_ENCLAVE")
            .or_else(|| env_nonempty("ROS_SECURITY_ENCLAVE_OVERRIDE"))
            .unwrap_or_else(|| "/".to_string());
        candidates.push((normalize_enclave(&configured), PathBuf::new()));
        candidates.extend(collect_enclave_keys(keystore_path));
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for (enclave, _) in candidates {
            if !seen.insert(enclave.clone()) {
                continue;
            }
            for legacy in [false, true] {
                if let Ok(material) = derive_enclave_shm_key_for_ring_with_legacy(
                    keystore_path,
                    &enclave,
                    algorithm,
                    ring_name,
                    label,
                    legacy,
                ) {
                    out.push(material);
                }
            }
        }
        Ok(out)
    } else {
        Ok(vec![derive_user_shm_key_for_ring(
            algorithm, ring_name, label,
        )?])
    }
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
            for legacy in [false, true] {
                if legacy {
                    // Only unencrypted legacy raw-PEM seeds existed in earlier
                    // builds; encrypted keys always used decrypted PKCS#8.
                    let key_path = enclave_dir(keystore_path, &enclave).join("key.pem");
                    if std::fs::read(&key_path)
                        .map(|bytes| {
                            !is_pem_private_key(&bytes) || is_encrypted_private_key_pem(&bytes)
                        })
                        .unwrap_or(true)
                    {
                        continue;
                    }
                }
                let Ok(material) =
                    derive_enclave_shm_key_with_legacy(keystore_path, &enclave, algorithm, legacy)
                else {
                    continue;
                };
                if &material.key_id == key_id {
                    return Ok(Some(material));
                }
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
/// Verify a direct session/bulk peer certificate. Host-certificate peers match
/// the host daemon id; SROS2 per-enclave certificates are accepted when the
/// keystore is active and their CN matches the authenticated discovery
/// enclave for that node.
pub fn verify_direct_peer_certificate_der(
    leaf_der: Option<&[u8]>,
    expected_host_daemon_id: u64,
    expected_enclave: Option<&str>,
    context: &str,
) -> Result<(), String> {
    verify_direct_peer_certificate_chain_der(
        leaf_der,
        &[],
        expected_host_daemon_id,
        expected_enclave,
        context,
    )
}

/// Direct-session/bulk peer verification with the presented certificate chain
/// available for CT enforcement.
pub fn verify_direct_peer_certificate_chain_der(
    leaf_der: Option<&[u8]>,
    intermediates: &[Vec<u8>],
    expected_host_daemon_id: u64,
    expected_enclave: Option<&str>,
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
    if identity.daemon_id == expected_host_daemon_id {
        verify_peer_chain_ct_configured(der, intermediates)
            .map_err(|error| format!("{context}: certificate CT verification failed: {error}"))?;
        return Ok(());
    }
    let keystore_mode = env_nonempty("ROS_SECURITY_KEYSTORE").is_some();
    if keystore_mode {
        if let (Some(expected), Some(actual)) = (expected_enclave, identity.common_name.as_deref())
        {
            if normalize_enclave(expected) == normalize_enclave(actual) {
                verify_peer_chain_ct_configured(der, intermediates).map_err(|error| {
                    format!("{context}: certificate CT verification failed: {error}")
                })?;
                return Ok(());
            }
        }
    }
    let detail = format!(
        "{context}: certificate identity {} does not match host daemon_id {} or authenticated enclave {}",
        identity.daemon_id,
        expected_host_daemon_id,
        expected_enclave.unwrap_or("<unknown>")
    );
    audit_event("peer_rejected", &detail);
    Err(detail)
}

/// QUIC variant of [`verify_direct_peer_certificate_der`].
pub fn verify_direct_quic_peer_identity(
    connection: &quinn::Connection,
    expected_host_daemon_id: u64,
    expected_enclave: Option<&str>,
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
    let intermediates: Vec<Vec<u8>> = certs
        .as_ref()
        .map(|certs| {
            certs
                .iter()
                .skip(1)
                .map(|cert| cert.as_ref().to_vec())
                .collect()
        })
        .unwrap_or_default();
    verify_direct_peer_certificate_chain_der(
        leaf,
        &intermediates,
        expected_host_daemon_id,
        expected_enclave,
        context,
    )
}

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
    let intermediates: Vec<Vec<u8>> = certs
        .as_ref()
        .map(|certs| {
            certs
                .iter()
                .skip(1)
                .map(|cert| cert.as_ref().to_vec())
                .collect()
        })
        .unwrap_or_default();
    verify_peer_certificate_chain_der(leaf, &intermediates, expected_daemon_id, context)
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
    publish_data_tags: Vec<(String, Pattern)>,
    subscribe_data_tags: Vec<(String, Pattern)>,
}

impl PermissionRule {
    fn matches(
        &self,
        domain: u32,
        dds_topic: &str,
        direction: AclDirection,
        partition: &[String],
        data_tags: &HashMap<String, String>,
    ) -> bool {
        if !self.domains.iter().any(|rule| rule.contains(domain)) {
            return false;
        }
        let (patterns, partitions, required_tags) = match direction {
            AclDirection::Publish => (
                &self.publish,
                &self.publish_partitions,
                &self.publish_data_tags,
            ),
            AclDirection::Subscribe => (
                &self.subscribe,
                &self.subscribe_partitions,
                &self.subscribe_data_tags,
            ),
        };
        if !partitions.is_empty()
            && !partitions
                .iter()
                .any(|pattern| partition.iter().any(|candidate| pattern.matches(candidate)))
        {
            return false;
        }
        if !required_tags.is_empty()
            && !required_tags.iter().all(|(name, pattern)| {
                data_tags
                    .get(name)
                    .is_some_and(|value| pattern.matches(value))
            })
        {
            return false;
        }
        patterns.iter().any(|pattern| pattern.matches(dds_topic))
    }
}

/// Default DDS partition used by QAXON endpoints when no named partition is
/// configured.
pub const QAXON_DDS_PARTITION: &str = "";

/// Per-topic DDS data protection policy configured with
/// `QAXON_DDS_TOPIC_CRYPTO=pattern=mode;...`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum TopicCryptoMode {
    /// Default uniform QAXON SHM encryption (backward compatible).
    #[default]
    LegacyEncrypt,
    /// Per-topic key with AES-256-GCM SHM payload encryption.
    EncryptAes256Gcm,
    /// Per-topic key with ChaCha20-Poly1305 SHM payload encryption.
    EncryptChaCha20Poly1305,
    /// Per-topic key with authenticated-only (HMAC-SHA256) payload protection.
    SignHmacSha256,
    /// Explicit plaintext (requires `QAXON_DDS_ALLOW_PLAINTEXT=1`).
    Plaintext,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct TopicCryptoPolicy {
    pub mode: TopicCryptoMode,
}

impl TopicCryptoPolicy {
    pub fn legacy() -> Self {
        Self {
            mode: TopicCryptoMode::LegacyEncrypt,
        }
    }

    fn parse_mode(mode_text: &str) -> Result<TopicCryptoMode, String> {
        let mode = match mode_text.trim().to_ascii_lowercase().as_str() {
            "encrypt" | "encrypt-legacy" | "default" => TopicCryptoMode::LegacyEncrypt,
            "aes256-gcm" | "aes" => TopicCryptoMode::EncryptAes256Gcm,
            "chacha20-poly1305" | "chacha" | "chacha20" => {
                TopicCryptoMode::EncryptChaCha20Poly1305
            }
            "sign" | "hmac" | "hmac-sha256" => TopicCryptoMode::SignHmacSha256,
            "none" | "plain" | "plaintext" => {
                if !env_flag("QAXON_DDS_ALLOW_PLAINTEXT") {
                    return Err(
                        "QAXON_DDS_TOPIC_CRYPTO plaintext/none requires QAXON_DDS_ALLOW_PLAINTEXT=1"
                            .into(),
                    );
                }
                TopicCryptoMode::Plaintext
            }
            other => {
                return Err(format!(
                    "unsupported QAXON_DDS_TOPIC_CRYPTO mode '{other}' (supported: encrypt, aes256-gcm, chacha20-poly1305, sign, none)"
                ))
            }
        };
        Ok(mode)
    }

    fn for_candidates(candidates: &[String]) -> Result<Self, String> {
        let Some(raw) = env_nonempty("QAXON_DDS_TOPIC_CRYPTO") else {
            return Ok(Self::legacy());
        };
        let mut seen = std::collections::HashSet::new();
        for item in raw.split(';') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let Some((pattern_text, mode_text)) = item.split_once('=') else {
                return Err(format!(
                    "invalid QAXON_DDS_TOPIC_CRYPTO entry '{item}': expected pattern=mode"
                ));
            };
            let pattern_text = pattern_text.trim();
            let mode_text = mode_text.trim().to_ascii_lowercase();
            if pattern_text.is_empty()
                || pattern_text.chars().any(|c| c.is_control())
                || !seen.insert(pattern_text.to_string())
            {
                return Err(format!(
                    "invalid or duplicate QAXON_DDS_TOPIC_CRYPTO pattern '{pattern_text}'"
                ));
            }
            let pattern = glob::Pattern::new(pattern_text).map_err(|error| {
                format!("invalid DDS topic crypto glob '{pattern_text}': {error}")
            })?;
            let mode = Self::parse_mode(&mode_text)?;
            if candidates.iter().any(|candidate| {
                pattern.matches(candidate)
                    || candidate
                        .strip_prefix('/')
                        .is_some_and(|trimmed| pattern.matches(trimmed))
            }) {
                return Ok(Self { mode });
            }
        }
        Ok(Self::legacy())
    }

    pub fn for_topic(topic_name: &str) -> Result<Self, String> {
        let dds_topic = dds_topic_name(topic_name);
        let mut candidates = vec![topic_name.to_string(), dds_topic];
        if let Some(trimmed) = topic_name.strip_prefix('/') {
            candidates.push(trimmed.to_string());
            candidates.push(format!("rt/{trimmed}"));
        } else {
            candidates.push(format!("rt/{topic_name}"));
        }
        candidates.sort();
        candidates.dedup();
        Self::for_candidates(&candidates)
    }

    /// Resolve a per-topic crypto policy for a service request or reply DDS
    /// topic, matching both `rq`/`rr` DDS patterns and legacy service-name
    /// patterns.
    pub fn for_service_topic(service_name: &str, request: bool) -> Result<Self, String> {
        let normalized = normalize_service(service_name);
        let dds_topic = if request {
            format!("rq{normalized}Request")
        } else {
            format!("rr{normalized}Reply")
        };
        let mut candidates = vec![
            dds_topic,
            service_name.to_string(),
            normalized.clone(),
            normalized.trim_start_matches('/').to_string(),
        ];
        candidates.sort();
        candidates.dedup();
        Self::for_candidates(&candidates)
    }

    pub fn requires_encryption(self) -> bool {
        matches!(
            self.mode,
            TopicCryptoMode::LegacyEncrypt
                | TopicCryptoMode::EncryptAes256Gcm
                | TopicCryptoMode::EncryptChaCha20Poly1305
        )
    }

    pub fn requires_authentication(self) -> bool {
        self.mode != TopicCryptoMode::Plaintext
    }

    pub fn uses_per_topic_key(self) -> bool {
        matches!(
            self.mode,
            TopicCryptoMode::EncryptAes256Gcm
                | TopicCryptoMode::EncryptChaCha20Poly1305
                | TopicCryptoMode::SignHmacSha256
        )
    }

    pub fn label(self) -> &'static str {
        match self.mode {
            TopicCryptoMode::LegacyEncrypt => "legacy-encrypt",
            TopicCryptoMode::EncryptAes256Gcm => "aes256-gcm",
            TopicCryptoMode::EncryptChaCha20Poly1305 => "chacha20-poly1305",
            TopicCryptoMode::SignHmacSha256 => "hmac-sha256",
            TopicCryptoMode::Plaintext => "plaintext",
        }
    }

    pub fn key_algorithm(self) -> &'static str {
        match self.mode {
            TopicCryptoMode::LegacyEncrypt => shm_key_algorithm(),
            TopicCryptoMode::EncryptAes256Gcm => "aes256-gcm",
            TopicCryptoMode::EncryptChaCha20Poly1305 => "chacha20-poly1305",
            TopicCryptoMode::SignHmacSha256 => "hmac-sha256",
            TopicCryptoMode::Plaintext => "none",
        }
    }
}

/// Canonicalize a DDS partition list (validates control characters, sorts, and
/// deduplicates).
pub fn canonicalize_dds_partitions(partitions: &[String]) -> Result<Vec<String>, String> {
    let mut parts: Vec<String> = partitions
        .iter()
        .map(|part| part.trim().to_string())
        .collect();
    if parts.is_empty() {
        parts.push(QAXON_DDS_PARTITION.to_string());
    }
    for part in &parts {
        if part.len() > 255 || part.chars().any(|c| c.is_control()) {
            return Err("DDS partition name is invalid or contains a control character".into());
        }
    }
    parts.sort();
    parts.dedup();
    Ok(parts)
}

/// Validate an explicit endpoint DDS data-tag map.
pub fn validate_dds_data_tags(tags: &HashMap<String, String>) -> Result<(), String> {
    if tags.len() > 32 {
        return Err("DDS data tag map exceeds 32 entries".into());
    }
    for (name, value) in tags {
        let name = name.trim();
        let value = value.trim();
        if name.is_empty()
            || value.is_empty()
            || name.len() > 255
            || value.len() > 512
            || name.chars().any(|c| c.is_control())
            || value.chars().any(|c| c.is_control())
        {
            return Err("invalid DDS data tag name or value".into());
        }
    }
    Ok(())
}

pub fn dds_dynamic_partitions_enabled() -> bool {
    env_flag("QAXON_DDS_DYNAMIC_PARTITIONS")
}

/// Environment-derived DDS partitions. `QAXON_DDS_PARTITION` accepts a
/// comma/semicolon-separated list; unset/empty selects the DDS default
/// partition `""`. Named partitions are matched against SROS2 `<partitions>`
/// patterns and are mixed into topic/service hashes so different partition
/// namespaces cannot share rings, graph entries, or broker frames. Runtime
/// dynamic updates are stored per [`crate::session::Session`]/endpoint and do
/// not mutate this process-global environment-derived default.
pub fn dds_partitions_checked() -> Result<Vec<String>, String> {
    let Some(raw) = env_nonempty("QAXON_DDS_PARTITION") else {
        return Ok(vec![QAXON_DDS_PARTITION.to_string()]);
    };
    let parts: Vec<String> = raw
        .split([',', ';'])
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect();
    canonicalize_dds_partitions(&parts)
}

pub fn dds_partitions() -> Vec<String> {
    dds_partitions_checked().unwrap_or_else(|_| vec![QAXON_DDS_PARTITION.to_string()])
}

/// DDS partition matching: writers and readers match when their partition
/// lists share at least one partition name. Shared by discovery matching,
/// broker planning, and local graph visibility so all layers agree.
pub fn dds_partition_lists_match(left: &[String], right: &[String]) -> bool {
    left.iter().any(|partition| right.contains(partition))
}

/// Primary configured DDS partition (first in canonical sorted order). Kept for
/// diagnostics and compatibility with callers that need a single label.
pub fn dds_partition() -> String {
    dds_partitions().into_iter().next().unwrap_or_default()
}

/// Static endpoint-level DDS data tags parsed from
/// `QAXON_DDS_DATA_TAGS=name=pattern;other=value`. ROS 2 does not expose
/// per-sample DDS data tags, so QAXON authorizes endpoints against these
/// statically configured tags.
pub fn dds_data_tags_checked() -> Result<HashMap<String, String>, String> {
    let mut tags = HashMap::new();
    let Some(raw) = env_nonempty("QAXON_DDS_DATA_TAGS") else {
        return Ok(tags);
    };
    for item in raw.split(';') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let Some((name, value)) = item.split_once('=') else {
            return Err(format!(
                "invalid QAXON_DDS_DATA_TAGS entry '{item}': expected name=value"
            ));
        };
        let name = name.trim();
        let value = value.trim();
        if name.is_empty() || value.is_empty() {
            return Err(format!(
                "invalid QAXON_DDS_DATA_TAGS entry '{item}': empty name or value"
            ));
        }
        if name.chars().any(|c| c.is_control()) || value.chars().any(|c| c.is_control()) {
            return Err("QAXON_DDS_DATA_TAGS contains a control character".into());
        }
        if tags.insert(name.to_string(), value.to_string()).is_some() {
            return Err(format!("duplicate QAXON_DDS_DATA_TAGS name '{name}'"));
        }
    }
    Ok(tags)
}

pub fn dds_data_tags() -> HashMap<String, String> {
    dds_data_tags_checked().unwrap_or_default()
}

/// Validate configured endpoint DDS metadata before creating an endpoint so
/// oversized/ambiguous metadata produces an explicit endpoint error rather
/// than silently losing partition/tag identity later.
pub fn validate_endpoint_dds_metadata() -> Result<(), String> {
    let partitions = dds_partitions_checked()?;
    let tags = dds_data_tags_checked()?;
    let mut entry = crate::daemon::discovery_shm::TopicEntry::default();
    entry.set_dds_partitions(&partitions)?;
    entry.set_dds_data_tags(&tags)?;
    Ok(())
}

/// Hash a ROS topic/service name with the configured DDS partition so
/// different partition environments cannot share rings, graph matches, or
/// broker frames.
fn partitioned_fxhash_for(name: &str, partitions: &[String]) -> u64 {
    if dds_dynamic_partitions_enabled() || (partitions.len() == 1 && partitions[0].is_empty()) {
        crate::types::fxhash(name)
    } else {
        crate::types::fxhash(&format!("{name}\0{}", partitions.join("\x1f")))
    }
}

pub fn partitioned_fxhash(name: &str) -> u64 {
    partitioned_fxhash_for(name, &dds_partitions())
}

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
    #[cfg(test)]
    fn allows(&self, domain: u32, dds_topic: &str, direction: AclDirection, now: i64) -> bool {
        let partitions = dds_partitions();
        let data_tags = dds_data_tags();
        self.allows_in_context(domain, dds_topic, direction, &partitions, &data_tags, now)
    }

    #[cfg(test)]
    #[cfg(test)]
    fn allows_in_partition(
        &self,
        domain: u32,
        dds_topic: &str,
        direction: AclDirection,
        partition: &str,
        now: i64,
    ) -> bool {
        let data_tags = dds_data_tags();
        self.allows_in_context(
            domain,
            dds_topic,
            direction,
            &[partition.to_string()],
            &data_tags,
            now,
        )
    }

    fn allows_in_context(
        &self,
        domain: u32,
        dds_topic: &str,
        direction: AclDirection,
        partition: &[String],
        data_tags: &HashMap<String, String>,
        now: i64,
    ) -> bool {
        if now < self.not_before || now > self.not_after {
            return false;
        }
        if self
            .deny_rules
            .iter()
            .any(|rule| rule.matches(domain, dds_topic, direction, partition, data_tags))
        {
            return false;
        }
        if self
            .allow_rules
            .iter()
            .any(|rule| rule.matches(domain, dds_topic, direction, partition, data_tags))
        {
            return true;
        }
        self.default_allow
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProtectionKind {
    None,
    Sign,
    Encrypt,
    EncryptWithOriginAuthentication,
    SignWithOriginAuthentication,
}

impl ProtectionKind {
    fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_uppercase().as_str() {
            "NONE" => Ok(Self::None),
            "SIGN" => Ok(Self::Sign),
            "ENCRYPT" => Ok(Self::Encrypt),
            "ENCRYPT_WITH_ORIGIN_AUTHENTICATION" => Ok(Self::EncryptWithOriginAuthentication),
            "SIGN_WITH_ORIGIN_AUTHENTICATION" => Ok(Self::SignWithOriginAuthentication),
            other => Err(format!("unsupported DDS protection kind '{other}'")),
        }
    }

    fn requires_authentication(self) -> bool {
        matches!(
            self,
            Self::Sign | Self::EncryptWithOriginAuthentication | Self::SignWithOriginAuthentication
        )
    }

    fn requires_encryption(self) -> bool {
        matches!(self, Self::Encrypt | Self::EncryptWithOriginAuthentication)
    }

    /// Combine two applicable protection requirements conservatively: every
    /// independently required property (authentication, encryption, origin
    /// authentication) must remain required after merging.
    fn combine(self, other: Self) -> Self {
        let encryption = self.requires_encryption() || other.requires_encryption();
        let authentication = self.requires_authentication() || other.requires_authentication();
        let origin = matches!(
            self,
            Self::EncryptWithOriginAuthentication | Self::SignWithOriginAuthentication
        ) || matches!(
            other,
            Self::EncryptWithOriginAuthentication | Self::SignWithOriginAuthentication
        );
        match (encryption, authentication) {
            (true, _) if origin => Self::EncryptWithOriginAuthentication,
            (true, true) => Self::EncryptWithOriginAuthentication,
            (true, false) => Self::Encrypt,
            (false, true) if origin => Self::SignWithOriginAuthentication,
            (false, true) => Self::Sign,
            (false, false) => Self::None,
        }
    }
}

fn combine_protection_kind(slot: &mut Option<ProtectionKind>, value: Option<ProtectionKind>) {
    if let Some(value) = value {
        *slot = Some(match *slot {
            Some(existing) => existing.combine(value),
            None => value,
        });
    }
}

#[derive(Clone, Debug)]
struct GovernanceDomainRule {
    domains: Vec<DomainRule>,
    allow_unauthenticated: bool,
    require_join_access_control: bool,
    discovery_protection_kind: Option<ProtectionKind>,
    liveliness_protection_kind: Option<ProtectionKind>,
    rtps_protection_kind: Option<ProtectionKind>,
    topic_rules: Vec<TopicAccessRule>,
}

impl GovernanceDomainRule {
    fn contains_domain(&self, domain: u32) -> bool {
        self.domains.iter().any(|rule| rule.contains(domain))
    }

    fn accepts_domain(&self, domain: u32) -> bool {
        self.contains_domain(domain)
            && !self.allow_unauthenticated
            && self.require_join_access_control
    }

    fn validate_protection(&self, dds_topic: Option<&str>) -> Result<(), String> {
        for kind in [
            self.discovery_protection_kind,
            self.liveliness_protection_kind,
            self.rtps_protection_kind,
        ]
        .into_iter()
        .flatten()
        {
            governance_protection_supported(kind)?;
        }
        for rule in &self.topic_rules {
            if dds_topic.is_some_and(|topic| !rule.matches(topic)) {
                continue;
            }
            rule.validate_protection()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct TopicAccessRule {
    topic_expression: String,
    enable_discovery_protection: bool,
    enable_liveliness_protection: bool,
    enable_read_access_control: bool,
    enable_write_access_control: bool,
    metadata_protection_kind: Option<ProtectionKind>,
    liveliness_protection_kind: Option<ProtectionKind>,
    readability_protection_kind: Option<ProtectionKind>,
    topic_protection_kind: Option<ProtectionKind>,
    data_protection_kind: Option<ProtectionKind>,
}

impl Default for TopicAccessRule {
    fn default() -> Self {
        Self {
            topic_expression: String::new(),
            enable_discovery_protection: true,
            enable_liveliness_protection: true,
            enable_read_access_control: true,
            enable_write_access_control: true,
            metadata_protection_kind: None,
            liveliness_protection_kind: None,
            readability_protection_kind: None,
            topic_protection_kind: None,
            data_protection_kind: None,
        }
    }
}

#[derive(Clone, Debug, Default)]
struct Governance {
    domains: Vec<DomainRule>,
    allow_unauthenticated: bool,
    require_join_access_control: bool,
    discovery_protection_kind: Option<ProtectionKind>,
    liveliness_protection_kind: Option<ProtectionKind>,
    rtps_protection_kind: Option<ProtectionKind>,
    topic_rules: Vec<TopicAccessRule>,
    /// Per-domain_rule parsed requirements, used so one permissive or
    /// differently-protected rule for another domain cannot weaken or break a
    /// domain matched by a different rule.
    domain_rules: Vec<GovernanceDomainRule>,
}

fn governance_transport_authenticated() -> bool {
    crate::security_mode::SecurityMode::from_env().ok()
        == Some(crate::security_mode::SecurityMode::Qkd)
        || tls_configured()
}

fn governance_encryption_available() -> bool {
    if !shm_encryption_enabled() {
        return false;
    }
    // tcp_plain is explicitly unencrypted; reject governance protection kinds
    // that require confidentiality on that transport.
    let broker_plain = std::env::var("QAXON_BROKER_TRANSPORT")
        .map(|value| value.trim().eq_ignore_ascii_case("tcp_plain"))
        .unwrap_or(false);
    !broker_plain
}

fn governance_protection_supported(kind: ProtectionKind) -> Result<(), String> {
    if kind.requires_encryption() && !governance_encryption_available() {
        return Err(format!(
            "governance requires {kind:?} protection but local SHM encryption or transport encryption is disabled"
        ));
    }
    if kind.requires_authentication() && !governance_transport_authenticated() {
        return Err(format!(
            "governance requires {kind:?} protection but no authenticated TLS/QKD identity is configured"
        ));
    }
    Ok(())
}

impl TopicAccessRule {
    fn matches(&self, dds_topic: &str) -> bool {
        glob::Pattern::new(&self.topic_expression)
            .map(|pattern| pattern.matches(dds_topic))
            .unwrap_or(false)
    }

    fn validate_protection(&self) -> Result<(), String> {
        if !self.enable_read_access_control || !self.enable_write_access_control {
            return Err(
                "governance topic_rule disables read/write access control; QAXON fails closed"
                    .into(),
            );
        }
        for (enabled, kind) in [
            (
                self.enable_discovery_protection,
                self.metadata_protection_kind,
            ),
            (
                self.enable_liveliness_protection,
                self.liveliness_protection_kind,
            ),
            (true, self.readability_protection_kind),
            (true, self.topic_protection_kind),
            (true, self.data_protection_kind),
        ] {
            if let Some(kind) = kind.filter(|_| enabled) {
                governance_protection_supported(kind)?;
            }
        }
        Ok(())
    }
}

impl Governance {
    fn accepts_domain(&self, domain: u32) -> bool {
        if !self.domain_rules.is_empty() {
            let matching: Vec<&GovernanceDomainRule> = self
                .domain_rules
                .iter()
                .filter(|rule| rule.contains_domain(domain))
                .collect();
            return !matching.is_empty() && matching.iter().all(|rule| rule.accepts_domain(domain));
        }
        self.domains.iter().any(|rule| rule.contains(domain))
            && !self.allow_unauthenticated
            && self.require_join_access_control
    }

    fn validate_protection(&self, domain: u32, dds_topic: Option<&str>) -> Result<(), String> {
        if !self.accepts_domain(domain) {
            return Err(format!("governance does not accept ROS domain {domain}"));
        }
        if !self.domain_rules.is_empty() {
            for rule in &self.domain_rules {
                if rule.contains_domain(domain) {
                    rule.validate_protection(dds_topic)?;
                }
            }
            return Ok(());
        }
        for kind in [
            self.discovery_protection_kind,
            self.liveliness_protection_kind,
            self.rtps_protection_kind,
        ]
        .into_iter()
        .flatten()
        {
            governance_protection_supported(kind)?;
        }
        for rule in &self.topic_rules {
            if dds_topic.is_some_and(|topic| !rule.matches(topic)) {
                continue;
            }
            rule.validate_protection()?;
        }
        Ok(())
    }
}

impl Governance {
    fn required_topic_protection(
        &self,
        domain: u32,
        dds_topic: &str,
    ) -> Result<Option<ProtectionKind>, String> {
        if !self.accepts_domain(domain) {
            return Err(format!("governance does not accept ROS domain {domain}"));
        }
        let mut required: Option<ProtectionKind> = None;
        if !self.domain_rules.is_empty() {
            for rule in self
                .domain_rules
                .iter()
                .filter(|rule| rule.contains_domain(domain))
            {
                for kind in [
                    rule.discovery_protection_kind,
                    rule.liveliness_protection_kind,
                    rule.rtps_protection_kind,
                ]
                .into_iter()
                .flatten()
                {
                    combine_protection_kind(&mut required, Some(kind));
                }
                for topic_rule in rule
                    .topic_rules
                    .iter()
                    .filter(|rule| rule.matches(dds_topic))
                {
                    for (enabled, kind) in [
                        (
                            topic_rule.enable_discovery_protection,
                            topic_rule.metadata_protection_kind,
                        ),
                        (
                            topic_rule.enable_liveliness_protection,
                            topic_rule.liveliness_protection_kind,
                        ),
                        (true, topic_rule.readability_protection_kind),
                        (true, topic_rule.topic_protection_kind),
                        (true, topic_rule.data_protection_kind),
                    ] {
                        if let Some(kind) = kind.filter(|_| enabled) {
                            combine_protection_kind(&mut required, Some(kind));
                        }
                    }
                }
            }
            return Ok(required);
        }
        for kind in [
            self.discovery_protection_kind,
            self.liveliness_protection_kind,
            self.rtps_protection_kind,
        ]
        .into_iter()
        .flatten()
        {
            combine_protection_kind(&mut required, Some(kind));
        }
        for topic_rule in self
            .topic_rules
            .iter()
            .filter(|rule| rule.matches(dds_topic))
        {
            for (enabled, kind) in [
                (
                    topic_rule.enable_discovery_protection,
                    topic_rule.metadata_protection_kind,
                ),
                (
                    topic_rule.enable_liveliness_protection,
                    topic_rule.liveliness_protection_kind,
                ),
                (true, topic_rule.readability_protection_kind),
                (true, topic_rule.topic_protection_kind),
                (true, topic_rule.data_protection_kind),
            ] {
                if let Some(kind) = kind.filter(|_| enabled) {
                    combine_protection_kind(&mut required, Some(kind));
                }
            }
        }
        Ok(required)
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
    /// Set by the inotify watcher when a watched keystore file changes.
    watch_dirty: Arc<AtomicBool>,
    /// Enclaves that have successfully loaded an active policy.
    active_enclaves: Arc<Mutex<std::collections::HashSet<String>>>,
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
    if let Some(trust_path) = env_nonempty("QAXON_PQ_CA_TRUST_FILE") {
        let candidate = PathBuf::from(&trust_path);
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
    let canonical = canonicalize_crlf(unsigned);
    let classical = (|| -> Result<Vec<u8>, String> {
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
        ensure_certificate_current(&signer_der).map_err(|error| {
            format!("permissions CA certificate for {label} is invalid: {error}")
        })?;
        if verified != canonical {
            return Err(format!(
                "{label} does not match the signed content in {}",
                signed_path.display()
            ));
        }
        Ok(verified)
    })();
    let verified = match classical {
        Ok(verified) => verified,
        Err(classical_error) => {
            // Standard CMS SignedData carrying an ML-DSA-65 signature is a
            // complete post-quantum replacement for the classical CMS +
            // `.pqsig` sidecar scheme; accept it when the signer certificate
            // is the keystore permissions CA.
            match crate::pq_x509::verify_ml_dsa_smime_clear_signed(
                &smime,
                &canonical,
                permissions_ca,
            ) {
                Ok(()) => return Ok(canonical),
                Err(pq_error) => {
                    return Err(format!(
                        "{classical_error}; ML-DSA CMS fallback failed: {pq_error}"
                    ))
                }
            }
        }
    };
    let pq_trust = crate::pq::sros2_pq_trust_configured();
    let pq_required = crate::pq::sros2_pq_required();
    if pq_trust || pq_required {
        if !pq_trust {
            return Err(format!(
                "QAXON_PQ_REQUIRE_KEYSTORE=1 requires QAXON_PQ_CA_TRUST_FILE pins or standard ML-DSA CMS signatures for {label}"
            ));
        }
        let sidecar_path = signed_path.with_extension("pqsig");
        let sidecar = std::fs::read(&sidecar_path).map_err(|error| {
            format!(
                "missing ML-DSA sidecar assertion {} for {label}: {error}",
                sidecar_path.display()
            )
        })?;
        if sidecar.is_empty() || sidecar.len() > 64 * 1024 {
            return Err(format!(
                "ML-DSA sidecar assertion {} is empty or too large",
                sidecar_path.display()
            ));
        }
        let signer_der = permissions_ca
            .iter()
            .find(|ca| {
                Pkcs7::from_smime(&smime).is_ok_and(|_| {
                    let certs = Stack::new().ok();
                    certs.is_some_and(|certs| {
                        Pkcs7::from_smime(&smime)
                            .ok()
                            .and_then(|(p7s, _)| p7s.signers(&certs, Pkcs7Flags::empty()).ok())
                            .and_then(|signers| signers.iter().next().and_then(|s| s.to_der().ok()))
                            .is_some_and(|der| der == **ca)
                    })
                })
            })
            .ok_or_else(|| format!("could not identify signer certificate for {label}"))?;
        let allowed = crate::pq::trusted_sros2_pq_keys_for_ca(signer_der)?;
        if allowed.is_empty() {
            return Err(format!(
                "QAXON_PQ_CA_TRUST_FILE has no ML-DSA key pinned for the permissions CA signing {label}"
            ));
        }
        let smime_bytes = std::fs::read(signed_path).map_err(|error| {
            format!(
                "reread signed {label} {} for ML-DSA assertion: {error}",
                signed_path.display()
            )
        })?;
        crate::pq::verify_sros2_cms_sidecar(label, &canonical, &smime_bytes, &sidecar, &allowed)
            .map_err(|error| format!("ML-DSA SROS2 CMS assertion failed for {label}: {error}"))?;
    }
    Ok(verified)
}

fn watch_keystore_tree(
    inotify: &nix::sys::inotify::Inotify,
    dir: &Path,
    watches: &mut HashMap<nix::sys::inotify::WatchDescriptor, PathBuf>,
) {
    use nix::sys::inotify::AddWatchFlags;
    let flags = AddWatchFlags::IN_CREATE
        | AddWatchFlags::IN_DELETE
        | AddWatchFlags::IN_MODIFY
        | AddWatchFlags::IN_ATTRIB
        | AddWatchFlags::IN_CLOSE_WRITE
        | AddWatchFlags::IN_MOVED_FROM
        | AddWatchFlags::IN_MOVED_TO;
    if let Ok(wd) = inotify.add_watch(dir, flags) {
        watches.insert(wd, dir.to_path_buf());
    }
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                watch_keystore_tree(inotify, &entry.path(), watches);
            }
        }
    }
}

fn spawn_keystore_watcher(path: PathBuf, dirty: std::sync::Weak<AtomicBool>) {
    let _ = std::thread::Builder::new()
        .name("qaxon-keystore-watch".into())
        .spawn(move || {
            use nix::errno::Errno;
            use nix::sys::inotify::{AddWatchFlags, InitFlags, Inotify};
            let inotify = match Inotify::init(InitFlags::IN_NONBLOCK | InitFlags::IN_CLOEXEC) {
                Ok(inotify) => inotify,
                Err(_) => return,
            };
            let mut watches = HashMap::new();
            watch_keystore_tree(&inotify, &path, &mut watches);
            while let Some(dirty_arc) = dirty.upgrade() {
                match inotify.read_events() {
                    Ok(events) => {
                        if !events.is_empty() {
                            dirty_arc.store(true, Ordering::Release);
                            for event in events {
                                let is_new_dir = event.mask.contains(AddWatchFlags::IN_ISDIR)
                                    && (event.mask.contains(AddWatchFlags::IN_CREATE)
                                        || event.mask.contains(AddWatchFlags::IN_MOVED_TO));
                                if is_new_dir {
                                    if let (Some(parent), Some(name)) =
                                        (watches.get(&event.wd), event.name.as_ref())
                                    {
                                        let child = parent.join(name);
                                        watch_keystore_tree(&inotify, &child, &mut watches);
                                    }
                                }
                            }
                        }
                    }
                    Err(Errno::EAGAIN) => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Err(_) => break,
                }
            }
        });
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
        let watch_dirty = Arc::new(AtomicBool::new(false));
        spawn_keystore_watcher(path.to_path_buf(), Arc::downgrade(&watch_dirty));
        Ok(Self {
            path: path.to_path_buf(),
            state: Arc::new(RwLock::new(state)),
            fingerprint: Arc::new(Mutex::new(Some(fingerprint))),
            last_check_ns: Arc::new(AtomicU64::new(monotonic_nanos())),
            watch_dirty,
            active_enclaves: Arc::new(Mutex::new(std::collections::HashSet::new())),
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
        let dirty = self.watch_dirty.swap(false, Ordering::AcqRel);
        if !dirty && now.saturating_sub(last) < self.reload_interval_ns {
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
                    let active = self.active_enclaves.lock().unwrap();
                    let active_errors: Vec<(String, String)> = errors
                        .into_iter()
                        .filter(|(enclave, _)| active.contains(enclave))
                        .collect();
                    drop(active);
                    if !active_errors.is_empty() {
                        let mut errors = active_errors;
                        errors.sort_by(|left, right| left.0.cmp(&right.0));
                        let detail = errors
                            .into_iter()
                            .map(|(enclave, error)| format!("{enclave}: {error}"))
                            .collect::<Vec<_>>()
                            .join("; ");
                        audit_event("keystore_reload_rejected", &detail);
                        return Err(detail);
                    }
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
        {
            let state = self.state.read().unwrap();
            if let Some(error) = state.invalid_error.as_ref() {
                return Err(format!(
                    "keystore is fail-closed after reload error: {error}"
                ));
            }
            state.governance.validate_protection(domain_id, None)?;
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
        let identity_ca = load_keystore_identity_ca(&self.path)?;
        let intermediates: Vec<Vec<u8>> = cert_der[1..]
            .iter()
            .map(|cert| cert.as_ref().to_vec())
            .collect();
        crate::ct::verify_certificate_ct(leaf.as_ref(), &intermediates, &identity_ca).map_err(
            |error| format!("enclave {enclave} certificate CT verification failed: {error}"),
        )?;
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
        self.active_enclaves.lock().unwrap().insert(enclave.clone());
        Ok(EnclavePolicy {
            enclave,
            domain_id,
            keystore: self.clone(),
        })
    }

    /// Check one enclave's permission for a DDS topic and direction using the
    /// current process's DDS partition/data-tag environment.
    pub fn allows(
        &self,
        enclave: &str,
        domain_id: u32,
        dds_topic: &str,
        direction: AclDirection,
    ) -> bool {
        let partitions = dds_partitions();
        let data_tags = dds_data_tags();
        self.allows_with_context(
            enclave,
            domain_id,
            dds_topic,
            direction,
            &partitions,
            &data_tags,
        )
    }

    /// Check one enclave's permission using explicit endpoint metadata. The
    /// daemon/broker use this with per-endpoint partitions and data tags
    /// propagated through SHM/graph sync instead of the host process's env.
    pub fn allows_with_context(
        &self,
        enclave: &str,
        domain_id: u32,
        dds_topic: &str,
        direction: AclDirection,
        partitions: &[String],
        data_tags: &HashMap<String, String>,
    ) -> bool {
        self.maybe_reload();
        let state = self.state.read().unwrap();
        if state.invalid_error.is_some() || !state.governance.accepts_domain(domain_id) {
            return false;
        }
        if state
            .governance
            .validate_protection(domain_id, Some(dds_topic))
            .is_err()
        {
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
        grant.allows_in_context(domain_id, dds_topic, direction, partitions, data_tags, now)
    }

    /// Whether a DDS topic is visible to an enclave in either direction.
    pub fn is_topic_visible(&self, enclave: &str, domain_id: u32, dds_topic: &str) -> bool {
        self.allows(enclave, domain_id, dds_topic, AclDirection::Publish)
            || self.allows(enclave, domain_id, dds_topic, AclDirection::Subscribe)
    }

    /// Validate that a topic's selected per-topic crypto policy satisfies the
    /// signed governance protection requirements for this enclave/domain.
    pub fn validate_topic_crypto(
        &self,
        enclave: &str,
        domain_id: u32,
        dds_topic: &str,
        policy: TopicCryptoPolicy,
    ) -> Result<(), String> {
        self.maybe_reload();
        let state = self.state.read().unwrap();
        if let Some(error) = state.invalid_error.as_ref() {
            return Err(format!(
                "keystore is fail-closed after reload error: {error}"
            ));
        }
        if let Some(error) = state.enclave_errors.get(&normalize_enclave(enclave)) {
            return Err(format!("enclave is fail-closed: {error}"));
        }
        let required = state
            .governance
            .required_topic_protection(domain_id, dds_topic)?;
        if let Some(required) = required {
            if required.requires_encryption() && !policy.requires_encryption() {
                return Err(format!(
                    "governance requires encryption for {dds_topic}, but QAXON_DDS_TOPIC_CRYPTO selects '{}'",
                    policy.label()
                ));
            }
            if required.requires_authentication() && !policy.requires_authentication() {
                return Err(format!(
                    "governance requires authenticated protection for {dds_topic}, but QAXON_DDS_TOPIC_CRYPTO selects plaintext"
                ));
            }
        }
        Ok(())
    }

    pub fn validate_service_topic_crypto(
        &self,
        enclave: &str,
        domain_id: u32,
        service: &str,
        policy: TopicCryptoPolicy,
    ) -> Result<(), String> {
        let service = normalize_service(service);
        for dds_topic in [format!("rq{service}Request"), format!("rr{service}Reply")] {
            self.validate_topic_crypto(enclave, domain_id, &dds_topic, policy)?;
        }
        Ok(())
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
    identity_ca: &[Vec<u8>],
) -> Result<(), String> {
    let cert_ders = load_pem_certificate_ders(cert_path, "enclave certificate")?;
    let leaf_der = cert_ders
        .first()
        .ok_or_else(|| format!("enclave {enclave} has no certificate"))?;
    ensure_certificate_current(leaf_der)
        .map_err(|error| format!("enclave {enclave} certificate is invalid: {error}"))?;
    crate::ct::verify_certificate_ct(leaf_der, &cert_ders[1..], identity_ca).map_err(|error| {
        format!("enclave {enclave} certificate CT verification failed: {error}")
    })?;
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
    crate::hardening::verify_private_secret_directory(path, "ROS keystore")?;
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
        if let Err(error) = validate_enclave_key_material(
            &enclave,
            &cert_path,
            &key_path,
            &load_keystore_identity_ca(path)?,
        ) {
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
    pub fn allows_dds_with_sample_tags(
        &self,
        dds_topic: &str,
        direction: AclDirection,
        tags: &HashMap<String, String>,
    ) -> bool {
        self.keystore.allows_with_context(
            &self.enclave,
            self.domain_id,
            dds_topic,
            direction,
            &dds_partitions(),
            tags,
        )
    }

    /// Check one choice of per-endpoint partition/data-tag metadata against
    /// the signed permission policy.
    pub fn allows_dds_with_context(
        &self,
        dds_topic: &str,
        direction: AclDirection,
        partitions: &[String],
        tags: &HashMap<String, String>,
    ) -> bool {
        self.keystore.allows_with_context(
            &self.enclave,
            self.domain_id,
            dds_topic,
            direction,
            partitions,
            tags,
        )
    }

    pub fn validate_topic_crypto(
        &self,
        dds_topic: &str,
        policy: TopicCryptoPolicy,
    ) -> Result<(), String> {
        self.keystore
            .validate_topic_crypto(&self.enclave, self.domain_id, dds_topic, policy)
    }

    /// Validate a service's per-topic crypto policy against both SROS2
    /// governance topics (`rq<service>Request` and `rr<service>Reply`).
    pub fn validate_service_topic_crypto(
        &self,
        service: &str,
        policy: TopicCryptoPolicy,
    ) -> Result<(), String> {
        self.keystore
            .validate_service_topic_crypto(&self.enclave, self.domain_id, service, policy)
    }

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

pub(crate) fn validate_enclave_name(enclave: &str) -> Result<(), String> {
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

/// Return the DDS permission topic names for a service request/reply pair.
pub fn dds_service_topics(service: &str) -> (String, String) {
    let service = normalize_service(service);
    (format!("rq{service}Request"), format!("rr{service}Reply"))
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

pub(crate) fn enclave_dir(keystore: &Path, enclave: &str) -> PathBuf {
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

fn parse_xml_bool(label: &str, value: &str) -> Result<bool, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        other => Err(format!("invalid boolean '{other}' for governance {label}")),
    }
}

fn validate_governance_element(parent: Option<&str>, name: &str) -> Result<(), String> {
    let allowed = match parent {
        None => matches!(name, "dds"),
        Some("dds") => matches!(name, "domain_access_rules"),
        Some("domain_access_rules") => matches!(name, "domain_rule"),
        Some("domain_rule") => matches!(
            name,
            "domains"
                | "allow_unauthenticated_participants"
                | "enable_join_access_control"
                | "discovery_protection_kind"
                | "liveliness_protection_kind"
                | "rtps_protection_kind"
                | "topic_access_rules"
        ),
        Some("domains") => matches!(name, "id" | "min" | "max"),
        Some("topic_access_rules") => matches!(name, "topic_rule"),
        Some("topic_rule") => matches!(
            name,
            "topic_expression"
                | "enable_discovery_protection"
                | "enable_liveliness_protection"
                | "enable_read_access_control"
                | "enable_write_access_control"
                | "metadata_protection_kind"
                | "liveliness_protection_kind"
                | "readability_protection_kind"
                | "topic_protection_kind"
                | "data_protection_kind"
        ),
        _ => false,
    };
    if allowed {
        Ok(())
    } else {
        Err(format!(
            "unsupported governance.xml element <{name}> under {}",
            parent
                .map(|p| format!("<{p}>"))
                .unwrap_or_else(|| "root".to_string())
        ))
    }
}

fn parse_governance(xml: &str) -> Result<Governance, String> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut result = Governance::default();
    let mut in_domain_rule = false;
    let mut in_topic_rule = false;
    let mut rule = GovernanceDomainRule {
        domains: Vec::new(),
        allow_unauthenticated: false,
        require_join_access_control: false,
        discovery_protection_kind: None,
        liveliness_protection_kind: None,
        rtps_protection_kind: None,
        topic_rules: Vec::new(),
    };
    let mut topic_rule = TopicAccessRule::default();
    let mut saw_topic_expression = false;
    let mut min_value: Option<u32> = None;
    let mut max_value: Option<u32> = None;
    let mut saw_rule = false;
    let mut root_seen = false;
    let mut saw_domain_access_rules = false;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                let parent = stack.last().map(String::as_str);
                validate_governance_element(parent, &name)?;
                if stack.len() >= 16 {
                    return Err("governance.xml nesting is too deep".into());
                }
                if stack.is_empty() {
                    root_seen = true;
                }
                if name == "domain_access_rules" {
                    if saw_domain_access_rules {
                        return Err(
                            "governance.xml has multiple domain_access_rules sections".into()
                        );
                    }
                    saw_domain_access_rules = true;
                }
                stack.push(name.clone());
                if name == "domain_rule" {
                    in_domain_rule = true;
                    rule = GovernanceDomainRule {
                        domains: Vec::new(),
                        allow_unauthenticated: false,
                        require_join_access_control: false,
                        discovery_protection_kind: None,
                        liveliness_protection_kind: None,
                        rtps_protection_kind: None,
                        topic_rules: Vec::new(),
                    };
                    min_value = None;
                    max_value = None;
                }
                if name == "topic_rule" {
                    in_topic_rule = true;
                    topic_rule = TopicAccessRule::default();
                    saw_topic_expression = false;
                }
            }
            Ok(Event::End(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                if stack.pop().as_deref() != Some(name.as_str()) {
                    return Err(format!(
                        "misnested governance.xml closing element </{name}>"
                    ));
                }
                if name == "domains" {
                    if let Some(min) = min_value.take() {
                        let max = max_value.take().unwrap_or(min);
                        if max < min {
                            return Err(format!(
                                "governance domain range max {max} is less than min {min}"
                            ));
                        }
                        rule.domains.push(DomainRule::Range { min, max });
                    }
                    if max_value.is_some() {
                        return Err("governance domain max without min".into());
                    }
                }
                if name == "topic_rule" && in_topic_rule {
                    if !saw_topic_expression || topic_rule.topic_expression.is_empty() {
                        return Err("governance topic_rule has no topic_expression".into());
                    }
                    if glob::Pattern::new(&topic_rule.topic_expression).is_err() {
                        return Err(format!(
                            "invalid governance topic_expression '{}'",
                            topic_rule.topic_expression
                        ));
                    }
                    rule.topic_rules.push(topic_rule);
                    topic_rule = TopicAccessRule::default();
                    saw_topic_expression = false;
                    in_topic_rule = false;
                }
                if name == "domain_rule" && in_domain_rule {
                    if in_topic_rule {
                        return Err("governance topic_rule is not closed".into());
                    }
                    if let Some(min) = min_value.take() {
                        rule.domains.push(DomainRule::Range {
                            min,
                            max: max_value.take().unwrap_or(min),
                        });
                    }
                    if max_value.take().is_some() {
                        return Err("governance domain max without min".into());
                    }
                    if rule.domains.is_empty() {
                        return Err("governance domain_rule has no domains".into());
                    }
                    if !saw_rule {
                        result.domains = rule.domains.clone();
                        result.allow_unauthenticated = rule.allow_unauthenticated;
                        result.require_join_access_control = rule.require_join_access_control;
                        result.discovery_protection_kind = rule.discovery_protection_kind;
                        result.liveliness_protection_kind = rule.liveliness_protection_kind;
                        result.rtps_protection_kind = rule.rtps_protection_kind;
                        result.topic_rules = rule.topic_rules.clone();
                        saw_rule = true;
                    } else {
                        result.domains.extend(rule.domains.iter().cloned());
                        result.allow_unauthenticated |= rule.allow_unauthenticated;
                        result.require_join_access_control &= rule.require_join_access_control;
                        combine_protection_kind(
                            &mut result.discovery_protection_kind,
                            rule.discovery_protection_kind,
                        );
                        combine_protection_kind(
                            &mut result.liveliness_protection_kind,
                            rule.liveliness_protection_kind,
                        );
                        combine_protection_kind(
                            &mut result.rtps_protection_kind,
                            rule.rtps_protection_kind,
                        );
                        result.topic_rules.extend(rule.topic_rules.iter().cloned());
                    }
                    result.domain_rules.push(rule.clone());
                    in_domain_rule = false;
                }
            }
            Ok(Event::Text(text)) => {
                let value = text
                    .unescape()
                    .map_err(|error| format!("invalid governance XML text: {error}"))?
                    .trim()
                    .to_string();
                if value.is_empty() {
                    buf.clear();
                    continue;
                }
                if stack.is_empty() {
                    return Err("governance.xml has text outside the root element".into());
                }
                let current = stack.last().map(String::as_str).unwrap_or("");
                let parent = stack
                    .get(stack.len().saturating_sub(2))
                    .map(String::as_str)
                    .unwrap_or("");
                if !in_domain_rule {
                    return Err(format!(
                        "unexpected text for governance element <{current}> outside domain_rule"
                    ));
                }
                match (parent, current) {
                    ("domains", "id") => {
                        let domain = value
                            .parse::<u32>()
                            .map_err(|_| format!("invalid governance domain id '{value}'"))?;
                        rule.domains.push(DomainRule::Id(domain));
                    }
                    ("domains", "min") => {
                        min_value = Some(
                            value
                                .parse::<u32>()
                                .map_err(|_| format!("invalid governance domain min '{value}'"))?,
                        );
                    }
                    ("domains", "max") => {
                        max_value = Some(
                            value
                                .parse::<u32>()
                                .map_err(|_| format!("invalid governance domain max '{value}'"))?,
                        );
                    }
                    ("domain_rule", "allow_unauthenticated_participants") => {
                        rule.allow_unauthenticated = parse_xml_bool(current, &value)?;
                    }
                    ("domain_rule", "enable_join_access_control") => {
                        rule.require_join_access_control = parse_xml_bool(current, &value)?;
                    }
                    ("domain_rule", "discovery_protection_kind") => {
                        rule.discovery_protection_kind = Some(ProtectionKind::parse(&value)?);
                    }
                    ("domain_rule", "liveliness_protection_kind") => {
                        rule.liveliness_protection_kind = Some(ProtectionKind::parse(&value)?);
                    }
                    ("domain_rule", "rtps_protection_kind") => {
                        rule.rtps_protection_kind = Some(ProtectionKind::parse(&value)?);
                    }
                    ("topic_rule", "topic_expression") => {
                        topic_rule.topic_expression = value;
                        saw_topic_expression = true;
                    }
                    ("topic_rule", "enable_discovery_protection") => {
                        topic_rule.enable_discovery_protection = parse_xml_bool(current, &value)?;
                    }
                    ("topic_rule", "enable_liveliness_protection") => {
                        topic_rule.enable_liveliness_protection = parse_xml_bool(current, &value)?;
                    }
                    ("topic_rule", "enable_read_access_control") => {
                        topic_rule.enable_read_access_control = parse_xml_bool(current, &value)?;
                    }
                    ("topic_rule", "enable_write_access_control") => {
                        topic_rule.enable_write_access_control = parse_xml_bool(current, &value)?;
                    }
                    ("topic_rule", "metadata_protection_kind") => {
                        topic_rule.metadata_protection_kind = Some(ProtectionKind::parse(&value)?);
                    }
                    ("topic_rule", "liveliness_protection_kind") => {
                        topic_rule.liveliness_protection_kind =
                            Some(ProtectionKind::parse(&value)?);
                    }
                    ("topic_rule", "readability_protection_kind") => {
                        topic_rule.readability_protection_kind =
                            Some(ProtectionKind::parse(&value)?);
                    }
                    ("topic_rule", "topic_protection_kind") => {
                        topic_rule.topic_protection_kind = Some(ProtectionKind::parse(&value)?);
                    }
                    ("topic_rule", "data_protection_kind") => {
                        topic_rule.data_protection_kind = Some(ProtectionKind::parse(&value)?);
                    }
                    _ => {
                        return Err(format!(
                            "unexpected text for governance element <{current}> under <{parent}>"
                        ));
                    }
                }
            }
            Ok(Event::Empty(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                return Err(format!(
                    "governance.xml contains empty element <{name}>; refusing incomplete policy"
                ));
            }
            Ok(Event::Eof) => break,
            Err(error) => return Err(format!("parse governance.xml: {error}")),
            _ => {}
        }
        buf.clear();
    }
    if !stack.is_empty() {
        return Err("governance.xml has unclosed elements".into());
    }
    if !root_seen || !saw_domain_access_rules || !saw_rule {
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
    let value = value.trim();
    let (datetime, offset_secs) =
        if let Some(stripped) = value.strip_suffix('Z').or_else(|| value.strip_suffix('z')) {
            (stripped, 0i64)
        } else {
            let time_sep = value.find(['T', ' '])?;
            if let Some(rel_pos) = value[time_sep + 1..].rfind(['+', '-']) {
                let pos = time_sep + 1 + rel_pos;
                let tz = &value[pos..];
                let sign = if tz.starts_with('-') { -1i64 } else { 1i64 };
                let body = &tz[1..];
                let (tz_hour, tz_minute) = if let Some((hour, minute)) = body.split_once(':') {
                    (hour, minute)
                } else if body.len() == 4 {
                    (&body[..2], &body[2..])
                } else {
                    return None;
                };
                let tz_hour: i64 = tz_hour.parse().ok()?;
                let tz_minute: i64 = tz_minute.parse().ok()?;
                if tz_hour > 23 || tz_minute > 59 {
                    return None;
                }
                (&value[..pos], sign * (tz_hour * 3600 + tz_minute * 60))
            } else {
                (value, 0i64)
            }
        };
    let (date, time) = datetime
        .split_once('T')
        .or_else(|| datetime.split_once(' '))?;
    let mut date_parts = date.split('-');
    let year: i64 = date_parts.next()?.parse().ok()?;
    let month: i64 = date_parts.next()?.parse().ok()?;
    let day: i64 = date_parts.next()?.parse().ok()?;
    if date_parts.next().is_some() {
        return None;
    }
    let mut time_parts = time.split(':');
    let hour: i64 = time_parts.next()?.parse().ok()?;
    let minute: i64 = time_parts.next()?.parse().ok()?;
    let second_part = time_parts.next()?;
    if time_parts.next().is_some() {
        return None;
    }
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
    Some(days * 86400 + hour * 3600 + minute * 60 + second - offset_secs)
}

fn validate_permissions_element(parent: Option<&str>, name: &str) -> Result<(), String> {
    let allowed = match parent {
        None => matches!(name, "dds"),
        Some("dds") => matches!(name, "permissions"),
        Some("permissions") => matches!(name, "grant"),
        Some("grant") => matches!(
            name,
            "subject_name" | "validity" | "allow_rule" | "deny_rule" | "default"
        ),
        Some("validity") => matches!(name, "not_before" | "not_after"),
        Some("allow_rule") | Some("deny_rule") => {
            matches!(name, "domains" | "publish" | "subscribe")
        }
        Some("domains") => matches!(name, "id" | "min" | "max"),
        Some("publish") | Some("subscribe") => {
            matches!(name, "topics" | "partitions" | "data_tags")
        }
        Some("topics") => matches!(name, "topic"),
        Some("partitions") => matches!(name, "partition"),
        Some("data_tags") => matches!(name, "tag"),
        Some("tag") => matches!(name, "name" | "value"),
        _ => false,
    };
    if allowed {
        Ok(())
    } else {
        Err(format!(
            "unsupported permissions.xml element <{name}> under {}",
            parent
                .map(|p| format!("<{p}>"))
                .unwrap_or_else(|| "root".to_string())
        ))
    }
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
    let mut in_data_tags = false;
    let mut current_tag_name: Option<String> = None;
    let mut current_tag_value: Option<String> = None;
    let mut criteria: Option<AclDirection> = None;
    let mut not_before = None;
    let mut not_after = None;
    let mut domains_min = None;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                validate_permissions_element(stack.last().map(String::as_str), &name)?;
                if stack.is_empty() {
                    root_seen = true;
                }
                if stack.len() >= 16 {
                    return Err("permissions.xml nesting is too deep".into());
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
                        in_data_tags = true;
                        current_tag_name = None;
                        current_tag_value = None;
                    }
                    "tag" if in_data_tags => {
                        current_tag_name = None;
                        current_tag_value = None;
                    }
                    _ => {}
                }
            }
            Ok(Event::End(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                if stack.last().map(String::as_str) != Some(name.as_str()) {
                    return Err(format!(
                        "misnested permissions.xml closing element </{name}>"
                    ));
                }
                match name.as_str() {
                    "validity" => in_validity = false,
                    "partitions" => in_partitions = false,
                    "data_tags" => in_data_tags = false,
                    "tag" if in_data_tags => {
                        let (Some(tag_name), Some(tag_value)) =
                            (current_tag_name.take(), current_tag_value.take())
                        else {
                            return Err("permissions data_tags tag requires name and value".into());
                        };
                        let pattern = Pattern::new(&tag_value).map_err(|error| {
                            format!(
                                "invalid permissions data tag value pattern '{tag_value}': {error}"
                            )
                        })?;
                        if let Some((_, rule)) = current_rule.as_mut() {
                            match criteria {
                                Some(AclDirection::Publish) => {
                                    rule.publish_data_tags.push((tag_name, pattern))
                                }
                                Some(AclDirection::Subscribe) => {
                                    rule.subscribe_data_tags.push((tag_name, pattern))
                                }
                                None => {
                                    return Err(
                                        "permissions data_tags outside publish/subscribe".into()
                                    )
                                }
                            }
                        }
                    }
                    "publish" | "subscribe" => {
                        criteria = None;
                        in_partitions = false;
                        in_data_tags = false;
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
                if in_data_tags {
                    match current_element {
                        "name" => current_tag_name = Some(value),
                        "value" => current_tag_value = Some(value),
                        _ => {}
                    }
                } else if in_validity {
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
            Ok(Event::Empty(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                return Err(format!(
                    "permissions.xml contains empty element <{name}>; refusing incomplete policy"
                ));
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
        ks.refresh_now()
            .expect("an unused enclave error must not fail refresh_now for active enclaves");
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
        let tagged = parse_permissions_xml_str(
            "<dds><permissions><grant name=\"/a\"><subject_name>CN=/a</subject_name><validity><not_before>2020-01-01T00:00:00</not_before><not_after>2099-01-01T00:00:00</not_after></validity><allow_rule><domains><id>0</id></domains><publish><topics><topic>rt/a</topic></topics><data_tags><tag><name>x</name><value>y*</value></tag></data_tags></publish></allow_rule><default>DENY</default></grant></permissions></dds>"
        )
        .unwrap();
        let tag_grant = &tagged[0];
        let no_tags = HashMap::new();
        let mut matching = HashMap::new();
        matching.insert("x".to_string(), "yes".to_string());
        let mut wrong = HashMap::new();
        wrong.insert("x".to_string(), "no".to_string());
        let partitions = vec![String::new()];
        assert!(!tag_grant.allows_in_context(
            0,
            "rt/a",
            AclDirection::Publish,
            &partitions,
            &no_tags,
            now
        ));
        assert!(tag_grant.allows_in_context(
            0,
            "rt/a",
            AclDirection::Publish,
            &partitions,
            &matching,
            now
        ));
        assert!(!tag_grant.allows_in_context(
            0,
            "rt/a",
            AclDirection::Publish,
            &partitions,
            &wrong,
            now
        ));
        let malformed_tag = parse_permissions_xml_str(
            "<dds><permissions><grant name=\"/a\"><subject_name>CN=/a</subject_name><validity><not_before>2020-01-01T00:00:00</not_before><not_after>2099-01-01T00:00:00</not_after></validity><allow_rule><domains><id>0</id></domains><publish><topics><topic>rt/a</topic></topics><data_tags><tag><name>x</name></tag></data_tags></publish></allow_rule><default>DENY</default></grant></permissions></dds>"
        );
        assert!(malformed_tag.is_err());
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
    fn keystore_inotify_reloads_without_waiting_for_poll_interval() {
        let dir = temp_dir("inotify");
        let (ca_key, ca_cert) = write_keystore(&dir.0, "", &[("/talker", "rt/chatter")]);
        let mut ks = Keystore::from_path(&dir.0).unwrap();
        ks.reload_interval_ns = 60_000_000_000;
        let policy = ks.load_enclave("/talker", 0).unwrap();
        assert!(policy.allows_topic("/chatter", AclDirection::Publish));
        assert!(!policy.allows_topic("/other", AclDirection::Publish));
        // Give the watcher thread time to install directory watches.
        std::thread::sleep(std::time::Duration::from_millis(100));
        let perms = dir.0.join("enclaves/talker/permissions.xml");
        let p7s = dir.0.join("enclaves/talker/permissions.p7s");
        let updated = permissions_xml("/talker", "rt/other");
        std::fs::write(&p7s, sign_smime(updated.as_bytes(), &ca_cert, &ca_key)).unwrap();
        std::fs::write(&perms, updated.as_bytes()).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while !policy.allows_topic("/other", AclDirection::Publish) {
            assert!(
                std::time::Instant::now() < deadline,
                "inotify did not trigger keystore reload promptly"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(!policy.allows_topic("/chatter", AclDirection::Publish));
    }

    #[test]
    fn named_partitions_isolate_hashes_and_match_permission_criteria() {
        let default_hash = partitioned_fxhash_for("/topic", &[String::new()]);
        assert_eq!(default_hash, crate::types::fxhash("/topic"));
        let robot_hash = partitioned_fxhash_for("/topic", &["robot".to_string()]);
        let camera_hash = partitioned_fxhash_for("/topic", &["camera".to_string()]);
        assert_ne!(default_hash, robot_hash);
        assert_ne!(robot_hash, camera_hash);
        assert_eq!(
            robot_hash,
            partitioned_fxhash_for("/topic", &["robot".to_string()])
        );
        let xml = r#"<dds><permissions><grant name="/a"><subject_name>CN=/a</subject_name><validity><not_before>2020-01-01T00:00:00</not_before><not_after>2099-01-01T00:00:00</not_after></validity><allow_rule><domains><id>0</id></domains><publish><topics><topic>rt/a</topic></topics><partitions><partition>robot_*</partition></partitions></publish></allow_rule><default>DENY</default></grant></permissions></dds>"#;
        let grants = parse_permissions_xml_str(xml).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let tags = HashMap::new();
        let robot = vec!["robot_1".to_string()];
        let camera = vec!["camera".to_string()];
        let multiple = vec!["camera".to_string(), "robot_2".to_string()];
        let default_partition = vec![String::new()];
        assert!(grants[0].allows_in_context(0, "rt/a", AclDirection::Publish, &robot, &tags, now));
        assert!(grants[0].allows_in_context(
            0,
            "rt/a",
            AclDirection::Publish,
            &multiple,
            &tags,
            now
        ));
        assert!(!grants[0].allows_in_context(
            0,
            "rt/a",
            AclDirection::Publish,
            &camera,
            &tags,
            now
        ));
        assert!(!grants[0].allows_in_context(
            0,
            "rt/a",
            AclDirection::Publish,
            &default_partition,
            &tags,
            now
        ));
    }

    #[test]
    fn governance_protection_kinds_are_parsed_and_fail_closed_when_unsupported() {
        let xml = r#"<dds><domain_access_rules><domain_rule><domains><id>0</id></domains><allow_unauthenticated_participants>false</allow_unauthenticated_participants><enable_join_access_control>true</enable_join_access_control><discovery_protection_kind>ENCRYPT</discovery_protection_kind><liveliness_protection_kind>SIGN</liveliness_protection_kind><rtps_protection_kind>ENCRYPT_WITH_ORIGIN_AUTHENTICATION</rtps_protection_kind><topic_access_rules><topic_rule><topic_expression>rt/*</topic_expression><enable_read_access_control>true</enable_read_access_control><enable_write_access_control>true</enable_write_access_control><metadata_protection_kind>ENCRYPT</metadata_protection_kind><readability_protection_kind>SIGN_WITH_ORIGIN_AUTHENTICATION</readability_protection_kind><topic_protection_kind>ENCRYPT</topic_protection_kind></topic_rule></topic_access_rules></domain_rule></domain_access_rules></dds>"#;
        let governance = parse_governance(xml).unwrap();
        assert!(governance.accepts_domain(0));
        let ros2_style = xml.replace(
            "<topic_protection_kind>ENCRYPT</topic_protection_kind>",
            "<data_protection_kind>ENCRYPT</data_protection_kind>",
        );
        let parsed_ros2 = parse_governance(&ros2_style).unwrap();
        assert_eq!(
            parsed_ros2.topic_rules[0].data_protection_kind,
            Some(ProtectionKind::Encrypt)
        );
        assert!(parsed_ros2.topic_rules[0].enable_discovery_protection);
        let disabled_access = parse_governance(&xml.replace(
            "<enable_read_access_control>true</enable_read_access_control>",
            "<enable_read_access_control>false</enable_read_access_control>",
        ))
        .unwrap();
        assert!(disabled_access.topic_rules[0]
            .validate_protection()
            .is_err());
        assert_eq!(
            governance.discovery_protection_kind,
            Some(ProtectionKind::Encrypt)
        );
        assert_eq!(
            governance.rtps_protection_kind,
            Some(ProtectionKind::EncryptWithOriginAuthentication)
        );
        assert_eq!(governance.topic_rules.len(), 1);
        assert!(governance.topic_rules[0].matches("rt/chatter"));
        assert!(!governance.topic_rules[0].matches("rq/addRequest"));
        assert_eq!(
            governance.topic_rules[0].readability_protection_kind,
            Some(ProtectionKind::SignWithOriginAuthentication)
        );
        // Default test environment is unauthenticated classic: a governance
        // requiring origin authentication must fail closed rather than
        // silently downgrade to ENCRYPT-only.
        assert!(governance
            .validate_protection(0, Some("rt/chatter"))
            .is_err());
        assert!(
            parse_governance(&xml.replace("ENCRYPT_WITH_ORIGIN_AUTHENTICATION", "BOGUS_KIND"))
                .is_err()
        );
        assert!(parse_governance(
            "<dds><domain_access_rules><domain_rule><domains><id>0</id></domains><topic_access_rules><topic_rule><enable_read_access_control>true</enable_read_access_control></topic_rule></topic_access_rules></domain_rule></domain_access_rules></dds>"
        )
        .is_err());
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
    fn service_topic_crypto_validation_checks_request_and_reply_governance() {
        for restricted_topic in ["rq/addRequest", "rr/addReply"] {
            let dir = temp_dir("service_crypto_gov");
            let governance = format!(
                r#"<dds><domain_access_rules><domain_rule><domains><id>0</id></domains><allow_unauthenticated_participants>false</allow_unauthenticated_participants><enable_join_access_control>true</enable_join_access_control><topic_access_rules><topic_rule><topic_expression>{restricted_topic}</topic_expression><enable_read_access_control>true</enable_read_access_control><enable_write_access_control>true</enable_write_access_control><data_protection_kind>ENCRYPT</data_protection_kind></topic_rule></topic_access_rules></domain_rule></domain_access_rules></dds>"#
            );
            let permissions = permissions_xml_rules(
                "/srv",
                &["rq/addRequest", "rr/addReply"],
                &["rq/addRequest", "rr/addReply"],
            );
            write_keystore_xml(&dir.0, &governance, &[("/srv", permissions)]);
            let ks = Keystore::from_path(&dir.0).unwrap();
            let policy = ks.load_enclave("/srv", 0).unwrap();
            let sign_only = TopicCryptoPolicy {
                mode: TopicCryptoMode::SignHmacSha256,
            };
            let error = policy
                .validate_service_topic_crypto("/add", sign_only)
                .unwrap_err();
            assert!(
                error.contains(restricted_topic),
                "expected governance failure for {restricted_topic}, got: {error}"
            );
            let encrypt = TopicCryptoPolicy {
                mode: TopicCryptoMode::EncryptAes256Gcm,
            };
            policy
                .validate_service_topic_crypto("/add", encrypt)
                .unwrap();
        }
    }

    #[test]
    fn service_topic_crypto_validates_request_and_reply_policies_independently() {
        let dir = temp_dir("service_crypto_split_gov");
        let governance = r#"<dds><domain_access_rules><domain_rule><domains><id>0</id></domains><allow_unauthenticated_participants>false</allow_unauthenticated_participants><enable_join_access_control>true</enable_join_access_control><topic_access_rules><topic_rule><topic_expression>rr/addReply</topic_expression><enable_read_access_control>true</enable_read_access_control><enable_write_access_control>true</enable_write_access_control><data_protection_kind>ENCRYPT</data_protection_kind></topic_rule></topic_access_rules></domain_rule></domain_access_rules></dds>"#;
        let permissions = permissions_xml_rules(
            "/srv",
            &["rq/addRequest", "rr/addReply"],
            &["rq/addRequest", "rr/addReply"],
        );
        write_keystore_xml(&dir.0, governance, &[("/srv", permissions)]);
        let ks = Keystore::from_path(&dir.0).unwrap();
        let policy = ks.load_enclave("/srv", 0).unwrap();
        let sign_only = TopicCryptoPolicy {
            mode: TopicCryptoMode::SignHmacSha256,
        };
        policy
            .validate_topic_crypto("rq/addRequest", sign_only)
            .expect("request topic is not encryption-restricted");
        let error = policy
            .validate_topic_crypto("rr/addReply", sign_only)
            .unwrap_err();
        assert!(error.contains("rr/addReply"), "unexpected error: {error}");
    }

    #[test]
    fn revocation_url_ssrf_guard_rejects_private_and_unsafe_urls() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        assert!(validate_revocation_url("http://127.0.0.1/crl", false).is_err());
        assert!(validate_revocation_url("http://localhost/crl", false).is_err());
        assert!(validate_revocation_url("http://[::1]/crl", false).is_err());
        assert!(validate_revocation_url("http://10.0.0.5/crl", false).is_err());
        assert!(validate_revocation_url("http://169.254.169.254/latest", false).is_err());
        assert!(validate_revocation_url("file:///etc/passwd", true).is_err());
        assert!(validate_revocation_url("ftp://example.com/crl", true).is_err());
        assert!(validate_revocation_url("http://user:pass@example.com/crl", true).is_err());
        assert!(validate_revocation_url("http://example.com/crl\nX", true).is_err());
        assert!(validate_revocation_url("http://127.0.0.1/crl", true).is_ok());
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
        ] {
            assert!(
                is_non_public_ip(ip.parse::<IpAddr>().unwrap()),
                "{ip} must be classified non-public"
            );
        }
        assert!(!is_non_public_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!is_non_public_ip(IpAddr::V6(Ipv6Addr::new(
            0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111
        ))));
        assert!(verify_revocation_push(b"bad", None).is_err());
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

    #[test]
    fn governance_and_permissions_reject_unknown_xml_elements() {
        let unknown_governance = governance_xml(0, true, false).replace(
            "</domain_rule>",
            "<unsupported_rule>true</unsupported_rule></domain_rule>",
        );
        assert!(parse_governance(&unknown_governance).is_err());
        let unknown_permissions = permissions_xml("/a", "rt/a").replace(
            "</grant>",
            "<unsupported_grant_extension>x</unsupported_grant_extension></grant>",
        );
        assert!(parse_permissions_xml_str(&unknown_permissions).is_err());
        assert!(parse_governance(&governance_xml(0, true, false).replace(
            "<enable_join_access_control>true</enable_join_access_control>",
            "<enable_join_access_control>not-a-bool</enable_join_access_control>"
        ))
        .is_err());
    }

    #[test]
    fn governance_multi_rule_merges_protection_conservatively_per_domain() {
        let xml = r#"<dds><domain_access_rules>
            <domain_rule><domains><id>0</id></domains><allow_unauthenticated_participants>false</allow_unauthenticated_participants><enable_join_access_control>true</enable_join_access_control><discovery_protection_kind>SIGN</discovery_protection_kind></domain_rule>
            <domain_rule><domains><id>0</id></domains><allow_unauthenticated_participants>false</allow_unauthenticated_participants><enable_join_access_control>false</enable_join_access_control><discovery_protection_kind>ENCRYPT</discovery_protection_kind></domain_rule>
            <domain_rule><domains><id>1</id></domains><allow_unauthenticated_participants>false</allow_unauthenticated_participants><enable_join_access_control>true</enable_join_access_control></domain_rule>
        </domain_access_rules></dds>"#;
        let governance = parse_governance(xml).unwrap();
        assert_eq!(
            governance.discovery_protection_kind,
            Some(ProtectionKind::EncryptWithOriginAuthentication),
            "overlapping SIGN + ENCRYPT rules must conservatively require encryption and origin authentication"
        );
        // Domain 0 has one rule disabling join access control, so domain 0 is
        // rejected; domain 1's own permissive rule is unaffected by domain 0.
        assert!(!governance.accepts_domain(0));
        assert!(governance.accepts_domain(1));
    }

    #[test]
    fn control_signature_helpers_accept_rsa_pss_and_ed25519() {
        // Ed25519 signs the message directly (verify_oneshot path).
        let ed = PKey::generate_ed25519().unwrap();
        let ed_public = PKey::public_key_from_der(&ed.public_key_to_der().unwrap()).unwrap();
        let mut ed_signer = Signer::new_without_digest(&ed).unwrap();
        let ed_sig = ed_signer
            .sign_oneshot_to_vec(b"ed25519 control message")
            .unwrap();
        verify_control_signature(&ed_public, b"ed25519 control message", &ed_sig).unwrap();
        assert!(verify_control_signature(&ed_public, b"different", &ed_sig).is_err());

        // RSA control signatures use RSA-PSS/SHA-256 with digest-length salt.
        let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
        let rsa_key = PKey::from_rsa(rsa).unwrap();
        let rsa_public = PKey::public_key_from_der(&rsa_key.public_key_to_der().unwrap()).unwrap();
        let mut rsa_signer = Signer::new(MessageDigest::sha256(), &rsa_key).unwrap();
        rsa_signer
            .set_rsa_padding(openssl::rsa::Padding::PKCS1_PSS)
            .unwrap();
        rsa_signer
            .set_rsa_pss_saltlen(openssl::sign::RsaPssSaltlen::DIGEST_LENGTH)
            .unwrap();
        rsa_signer.update(b"rsa control message").unwrap();
        let rsa_sig = rsa_signer.sign_to_vec().unwrap();
        verify_control_signature(&rsa_public, b"rsa control message", &rsa_sig).unwrap();
        assert!(verify_control_signature(&rsa_public, b"tampered", &rsa_sig).is_err());
    }

    #[test]
    fn broker_planner_uses_per_endpoint_partitions_and_data_tags() {
        use crate::broker::planner::derive_interests_authorized;
        use crate::daemon::discovery_shm::{ShmDiscovery, TopicEntry};
        use std::sync::atomic::Ordering;
        let suffix = format!(
            "{}_{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        );
        let topic = format!("/qaxon_dds_meta_{suffix}");
        let dds = dds_topic_name(&topic);
        let hash = partitioned_fxhash_for(&topic, &["robot_1".to_string()]);
        let shm_name = format!("/qaxon_dds_meta_planner_{suffix}");
        let _ = ShmDiscovery::destroy(&shm_name);
        let shm = ShmDiscovery::create(&shm_name, 4, 0).unwrap();
        let make_entry = || {
            let mut entry = TopicEntry {
                hash,
                ..Default::default()
            };
            entry.topic_name[..topic.len()].copy_from_slice(topic.as_bytes());
            entry.topic_type[..4].copy_from_slice(b"test");
            entry.set_dds_partitions(&["robot_1".to_string()]).unwrap();
            let mut tags = HashMap::new();
            tags.insert("zone".to_string(), "alpha".to_string());
            entry.set_dds_data_tags(&tags).unwrap();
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
        }
        let dir = temp_dir("planner_dds_meta");
        let pub_xml = permissions_xml_rules("/pub", &[&dds], &[]);
        let sub_xml = format!(
            r#"<dds><permissions><grant name="/sub"><subject_name>CN=/sub</subject_name><validity><not_before>2020-01-01T00:00:00</not_before><not_after>2099-01-01T00:00:00</not_after></validity><allow_rule><domains><id>0</id></domains><subscribe><topics><topic>{dds}</topic></topics><partitions><partition>robot_*</partition></partitions><data_tags><tag><name>zone</name><value>a*</value></tag></data_tags></subscribe></allow_rule><default>DENY</default></grant></permissions></dds>"#
        );
        write_keystore_xml(&dir.0, "", &[("/pub", pub_xml), ("/sub", sub_xml)]);
        let ks = Keystore::from_path(&dir.0).unwrap();
        let interests = derive_interests_authorized(&shm, 0, Some(&ks));
        assert_eq!(interests.len(), 1);
        assert_eq!(interests[0].hosts, vec![7]);
        // Changing only the remote endpoint's propagated data tag must revoke
        // the relay even though the process environment still matches.
        {
            let table = shm.node_table_mut();
            let mut tags = HashMap::new();
            tags.insert("zone".to_string(), "beta".to_string());
            table[1].subscribed_topics[0]
                .set_dds_data_tags(&tags)
                .unwrap();
        }
        assert!(
            derive_interests_authorized(&shm, 0, Some(&ks)).is_empty(),
            "per-endpoint data-tag mismatch must deny the broker relay"
        );
        let _ = ShmDiscovery::destroy(&shm_name);
    }

    #[test]
    fn remote_audit_client_reloads_rotated_ca_and_mtls_material_fail_closed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("audit_tls_reload");
        let (ca_key1, ca_cert1) = make_cert("audit-ca-1", true, -1, 30);
        let (client_key1, client_cert1) = make_cert("audit-client-1", false, -1, 30);
        let ca_path = dir.0.join("ca.pem");
        let cert_path = dir.0.join("client.pem");
        let key_path = dir.0.join("client.key");
        std::fs::write(&ca_path, ca_cert1.to_pem().unwrap()).unwrap();
        std::fs::write(&cert_path, client_cert1.to_pem().unwrap()).unwrap();
        std::fs::write(&key_path, client_key1.private_key_to_pem_pkcs8().unwrap()).unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let config = RemoteAuditConfig {
            url: "https://audit.example.invalid/events".into(),
            token: None,
            timeout: Duration::from_secs(1),
            spool_file: None,
            spool_max_events: 16,
            retry_max_ms: 100,
            ca_file: Some(ca_path.clone()),
            client_cert_file: Some(cert_path.clone()),
            client_key_file: Some(key_path.clone()),
            batch_size: 1,
            require_ack: false,
        };
        let mut state = RemoteAuditClientState {
            fingerprint: None,
            client: None,
        };
        current_remote_audit_client(&config, &mut state).unwrap();
        let first_fingerprint = state.fingerprint;

        // Malformed replacement key fails closed and drops the cached client.
        std::fs::write(&key_path, b"not-a-private-key").unwrap();
        assert!(current_remote_audit_client(&config, &mut state).is_err());
        assert!(state.client.is_none());
        assert_ne!(state.fingerprint, first_fingerprint);

        // Valid rotated CA/client pair reloads without restarting the process.
        let (_ca_key2, ca_cert2) = make_cert("audit-ca-2", true, -1, 30);
        let (client_key2, client_cert2) = make_cert("audit-client-2", false, -1, 30);
        let _ = ca_key1;
        std::fs::write(&ca_path, ca_cert2.to_pem().unwrap()).unwrap();
        std::fs::write(&cert_path, client_cert2.to_pem().unwrap()).unwrap();
        std::fs::write(&key_path, client_key2.private_key_to_pem_pkcs8().unwrap()).unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        current_remote_audit_client(&config, &mut state).unwrap();
        assert!(state.client.is_some());
    }

    #[test]
    fn local_audit_tail_parser_handles_long_lines_and_trailing_padding() {
        use std::io::Write;
        let dir = temp_dir("audit_tail");
        let path = dir.0.join("audit.log");
        let long_detail = "x".repeat(20_000);
        let (first_hash, _, _) =
            write_audit_line(&path, &format!("1700000000000 audit_long {long_detail}"));
        {
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            for _ in 0..10_000 {
                writeln!(file).unwrap();
            }
        }
        let (_, previous, _) = write_audit_line(&path, "1700000000001 audit_next value");
        assert_eq!(
            previous, first_hash,
            "tail parsing must skip whitespace and continue from long-line hash"
        );
        assert_eq!(verify_audit_log(&path).unwrap(), 2);
    }

    #[test]
    fn remote_audit_spool_persists_bounded_queue() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("audit_spool");
        let path = dir.0.join("remote.spool");
        let make = |n: u64| RemoteAuditEvent {
            line: format!("line-{n}"),
            hash: format!("hash-{n}"),
            prev: format!("prev-{n}"),
            timestamp: n,
            kind: "test".into(),
            detail: format!("detail-{n}"),
        };
        let mut queue = std::collections::VecDeque::new();
        queue.push_back(make(1));
        queue.push_back(make(2));
        save_remote_audit_spool(&path, &queue).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let loaded = load_remote_audit_spool(&path, 10);
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].line, "line-1");
        assert_eq!(loaded[1].line, "line-2");
        let bounded = load_remote_audit_spool(&path, 1);
        assert_eq!(bounded.len(), 1);
        assert_eq!(bounded[0].line, "line-2");
        std::fs::write(&path, b"not json\n").unwrap();
        assert!(load_remote_audit_spool(&path, 10).is_empty());
    }

    #[test]
    fn audit_hmac_key_file_requires_strict_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("audit_hmac_perm");
        let path = dir.0.join("audit.key");
        std::fs::write(&path, [0x42u8; 32]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            read_private_key_bytes(&path, "audit HMAC key file").is_err(),
            "audit HMAC keys must reject group/world-readable permissions"
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read_private_key_bytes(&path, "audit HMAC key file").unwrap(),
            vec![0x42u8; 32]
        );
    }

    #[test]
    fn signed_keystore_policy_requires_static_and_per_sample_tags() {
        let dir = temp_dir("sample_tag_policy");
        let permissions = r#"<dds><permissions><grant name="/talker"><subject_name>CN=/talker</subject_name><validity><not_before>2020-01-01T00:00:00</not_before><not_after>2099-01-01T00:00:00</not_after></validity><allow_rule><domains><id>0</id></domains><publish><topics><topic>rt/tagged</topic></topics><data_tags><tag><name>zone</name><value>a*</value></tag></data_tags></publish><subscribe><topics><topic>rt/tagged</topic></topics><data_tags><tag><name>zone</name><value>a*</value></tag></data_tags></subscribe></allow_rule><default>DENY</default></grant></permissions></dds>"#.to_string();
        write_keystore_xml(&dir.0, "", &[("/talker", permissions)]);
        let ks = Keystore::from_path(&dir.0).unwrap();
        let policy = ks.load_enclave("/talker", 0).unwrap();
        let partitions = vec![String::new()];
        let mut static_tags = HashMap::new();
        static_tags.insert("zone".to_string(), "alpha".to_string());
        assert!(policy.allows_dds_with_context(
            "rt/tagged",
            AclDirection::Publish,
            &partitions,
            &static_tags,
        ));
        assert!(policy.allows_dds_with_context(
            "rt/tagged",
            AclDirection::Subscribe,
            &partitions,
            &static_tags,
        ));
        // Per-sample tags extend endpoint tags: extra names are allowed.
        let mut effective = static_tags.clone();
        effective.insert("class".to_string(), "sensor".to_string());
        assert!(policy.allows_dds_with_context(
            "rt/tagged",
            AclDirection::Publish,
            &partitions,
            &effective,
        ));
        // Same-name per-sample override must still satisfy the signed tag rule.
        let mut overridden = static_tags;
        overridden.insert("zone".to_string(), "beta".to_string());
        assert!(!policy.allows_dds_with_context(
            "rt/tagged",
            AclDirection::Publish,
            &partitions,
            &overridden,
        ));
        assert!(!policy.allows_dds_with_context(
            "rt/tagged",
            AclDirection::Subscribe,
            &partitions,
            &overridden,
        ));
    }

    #[test]
    fn parse_datetime_accepts_rfc3339_offsets() {
        let base = parse_datetime_utc("2026-12-20T23:44:44").unwrap();
        assert_eq!(parse_datetime_utc("2026-12-20T23:44:44Z"), Some(base));
        assert_eq!(parse_datetime_utc("2026-12-20T23:44:44+00:00"), Some(base));
        assert_eq!(parse_datetime_utc("2026-12-21T01:44:44+02:00"), Some(base));
        assert_eq!(parse_datetime_utc("2026-12-20T18:44:44-05:00"), Some(base));
        assert_eq!(
            parse_datetime_utc("2026-12-20T23:44:44.123456+00:00"),
            Some(base)
        );
        assert_eq!(parse_datetime_utc("2026-12-20T23:44:44+25:00"), None);
    }
}
