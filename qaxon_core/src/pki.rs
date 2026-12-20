//! Private-PKI enrollment and renewal for QAXON TLS host certificates.
//!
//! Enrollment is driven by `QAXON_PKI_ENROLL_URL`: QAXON generates a fresh
//! P-256 key, creates a PKCS#10 CSR, POSTs it to the operator enrollment
//! endpoint (bearer token from `QAXON_PKI_TOKEN_FILE` if configured), verifies
//! the returned certificate chain against `QAXON_PKI_CA_FILE` (or
//! `QAXON_TLS_CA_FILE`/the keystore identity CA), checks CN and key match, and
//! atomically installs the key/certificate files. Existing valid certificates
//! are left alone until they enter `QAXON_PKI_RENEW_BEFORE_SECS` of expiry.

use std::collections::HashMap;
use std::io::Read;
use std::net::IpAddr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;

use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, BigNumRef};
use openssl::cms::{CMSOptions, CmsContentInfo};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::{hash, MessageDigest};
use openssl::nid::Nid;
use openssl::pkcs7::{Pkcs7, Pkcs7Flags};
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::sign::Signer;
use openssl::stack::Stack;
use openssl::symm::Cipher;
use openssl::x509::extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage};
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::{X509Builder, X509NameBuilder, X509StoreContext, X509};

const MAX_ENROLL_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_TOKEN_BYTES: usize = 16 * 1024;
const MAX_PKI_CERT_BYTES: usize = 1024 * 1024;
const OID_ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const OID_RSA_SHA256: &str = "1.2.840.113549.1.1.11";
const OID_ED25519: &str = "1.3.101.112";
const OID_CHALLENGE_PASSWORD: &str = "1.2.840.113549.1.9.7";
const OID_EXTENSION_REQUEST: &str = "1.2.840.113549.1.9.14";
const OID_SAN: &str = "2.5.29.17";
const SCEP_OID_MESSAGE_TYPE: &str = "2.16.840.1.113733.1.9.2";
const SCEP_OID_PKI_STATUS: &str = "2.16.840.1.113733.1.9.3";
const SCEP_OID_SENDER_NONCE: &str = "2.16.840.1.113733.1.9.5";
const SCEP_OID_RECIPIENT_NONCE: &str = "2.16.840.1.113733.1.9.6";
const SCEP_OID_TRANSACTION_ID: &str = "2.16.840.1.113733.1.9.7";
const SCEP_MSG_CERTREP: &str = "3";
const SCEP_MSG_RENEWAL_REQ: &str = "17";
const SCEP_MSG_PKCS_REQ: &str = "19";
const SCEP_MSG_CERT_POLL: &str = "20";
const SCEP_MSG_GET_CERT: &str = "21";
const SCEP_MSG_GET_CRL: &str = "22";
const SCEP_OID_FAIL_INFO: &str = "2.16.840.1.113733.1.9.4";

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
    /// ACME v2 (RFC 8555) client with http-01 challenges.
    Acme,
    /// SCEP (RFC 8894) PKCSReq/RenewalReq client.
    Scep,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AcmeOperation {
    Issue,
    Rollover,
    Deactivate,
    Revoke,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScepOperation {
    Enroll,
    GetCert,
    GetCrl,
    NextCaCert,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PkiKeyType {
    P256,
    Rsa3072,
    Ed25519,
    MlDsa(crate::pq::MlDsaAlgorithm),
}

impl PkiKeyType {
    fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "p256" | "p-256" | "ecdsa" | "ec" => Ok(Self::P256),
            "rsa" | "rsa3072" => Ok(Self::Rsa3072),
            "ed25519" | "ed" => Ok(Self::Ed25519),
            "mldsa" | "mldsa65" | "ml-dsa" | "ml-dsa-65" | "pq" => {
                Ok(Self::MlDsa(crate::pq::MlDsaAlgorithm::MlDsa65))
            }
            "mldsa44" | "ml-dsa-44" | "ml-dsa44" => {
                Ok(Self::MlDsa(crate::pq::MlDsaAlgorithm::MlDsa44))
            }
            "mldsa87" | "ml-dsa-87" | "ml-dsa87" => {
                Ok(Self::MlDsa(crate::pq::MlDsaAlgorithm::MlDsa87))
            }
            other => Err(format!(
                "unsupported QAXON_PKI_KEY_TYPE '{other}' (supported: p256, rsa, ed25519, mldsa, mldsa44, mldsa65, mldsa87)"
            )),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::P256 => "p256",
            Self::Rsa3072 => "rsa3072",
            Self::Ed25519 => "ed25519",
            Self::MlDsa(algorithm) => algorithm.label(),
        }
    }

    fn ml_dsa_algorithm(self) -> Option<crate::pq::MlDsaAlgorithm> {
        match self {
            Self::MlDsa(algorithm) => Some(algorithm),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
struct PkiConfig {
    protocol: PkiProtocol,
    enroll_url: reqwest::Url,
    ca_file: PathBuf,
    cert_file: PathBuf,
    key_file: PathBuf,
    key_type: PkiKeyType,
    key_passphrase_file: Option<PathBuf>,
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
    est_fetch_cacerts: bool,
    est_fetch_csrattrs: bool,
    est_multipart: bool,
    est_challenge_password_file: Option<PathBuf>,
    est_cacerts_file: Option<PathBuf>,
    acme_account_key_file: PathBuf,
    acme_operation: AcmeOperation,
    acme_revoke_reason: Option<u8>,
    acme_contact_email: Option<String>,
    acme_challenge_dir: Option<PathBuf>,
    acme_http01_listen: Option<String>,
    acme_eab_kid: Option<String>,
    acme_eab_hmac_file: Option<PathBuf>,
    acme_poll_interval: Duration,
    acme_poll_timeout: Duration,
    scep_challenge_file: Option<PathBuf>,
    scep_ca_identifier: Option<String>,
    scep_fetch_caps: bool,
    scep_max_polls: u32,
    scep_poll_interval: Duration,
    scep_ra_cert_file: Option<PathBuf>,
    scep_ra_sign_cert_file: Option<PathBuf>,
    scep_operation: ScepOperation,
    scep_out_file: Option<PathBuf>,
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
            "acme" | "acme-v2" | "acme2" => PkiProtocol::Acme,
            "scep" | "scep-v2" | "pkcsreq" => PkiProtocol::Scep,
            other => {
                return Err(format!(
                    "unsupported QAXON_PKI_PROTOCOL '{other}' (supported: csr, est, acme, scep)"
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
        let key_type = PkiKeyType::parse(
            &env_nonempty("QAXON_PKI_KEY_TYPE").unwrap_or_else(|| "p256".to_string()),
        )?;
        if protocol == PkiProtocol::Scep && key_type.ml_dsa_algorithm().is_some() {
            return Err(
                "SCEP enrollment does not support QAXON_PKI_KEY_TYPE=mldsa because the SCEP requester certificate is signed through OpenSSL X.509"
                    .into(),
            );
        }
        let key_passphrase_file = env_nonempty("QAXON_PKI_KEY_PASSPHRASE_FILE").map(PathBuf::from);
        if let Some(path) = &key_passphrase_file {
            if !path.is_file() {
                return Err(format!(
                    "PKI key passphrase file is missing: {}",
                    path.display()
                ));
            }
            let _ = crate::security_config::read_private_key_bytes(path, "PKI password file")?;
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
        let est_fetch_cacerts = env_flag("QAXON_PKI_EST_FETCH_CACERTS");
        let est_fetch_csrattrs = !std::env::var("QAXON_PKI_EST_FETCH_CSRATTRS")
            .ok()
            .map(|value| {
                matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "0" | "off" | "false" | "no"
                )
            })
            .unwrap_or(false);
        let est_multipart = env_flag("QAXON_PKI_EST_MULTIPART");
        let est_challenge_password_file =
            env_nonempty("QAXON_PKI_EST_CHALLENGE_PASSWORD_FILE").map(PathBuf::from);
        if let Some(path) = &est_challenge_password_file {
            if !path.is_file() {
                return Err(format!(
                    "PKI EST challenge password file is missing: {}",
                    path.display()
                ));
            }
        }
        let est_cacerts_file = env_nonempty("QAXON_PKI_EST_CACERTS_FILE")
            .map(PathBuf::from)
            .or_else(|| {
                (protocol == PkiProtocol::Est && est_fetch_cacerts)
                    .then(|| cert_file.with_extension("est-cacerts.pem"))
            });
        if let Some(path) = &est_cacerts_file {
            if let Some(parent) = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
            {
                if parent.exists() && !parent.is_dir() {
                    return Err(format!(
                        "PKI EST cacerts cache parent is not a directory: {}",
                        parent.display()
                    ));
                }
            }
        }
        let acme_account_key_file = env_nonempty("QAXON_PKI_ACME_ACCOUNT_KEY_FILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| key_file.with_extension("acme-account.key"));
        let acme_operation = match env_nonempty("QAXON_PKI_ACME_OPERATION")
            .unwrap_or_else(|| "issue".to_string())
            .to_ascii_lowercase()
            .as_str()
        {
            "issue" | "enroll" | "issue-cert" => AcmeOperation::Issue,
            "rollover" | "key-change" | "keychange" => AcmeOperation::Rollover,
            "deactivate" | "deactivation" => AcmeOperation::Deactivate,
            "revoke" | "revocation" => AcmeOperation::Revoke,
            other => {
                return Err(format!(
                    "unsupported QAXON_PKI_ACME_OPERATION '{other}' (supported: issue, rollover, deactivate, revoke)"
                ))
            }
        };
        let acme_revoke_reason = match env_nonempty("QAXON_PKI_ACME_REVOKE_REASON") {
            Some(value) => {
                let reason = value
                    .parse::<u8>()
                    .map_err(|_| "invalid QAXON_PKI_ACME_REVOKE_REASON".to_string())?;
                if reason > 10 || reason == 7 {
                    return Err(
                        "ACME revocation reason must be an RFC 5280 reason code (0-6, 8-10)".into(),
                    );
                }
                Some(reason)
            }
            None => None,
        };
        let acme_contact_email = env_nonempty("QAXON_PKI_ACME_CONTACT_EMAIL");
        if let Some(email) = &acme_contact_email {
            if email.len() > 320
                || !email.contains('@')
                || email.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(format!("invalid QAXON_PKI_ACME_CONTACT_EMAIL '{email}'"));
            }
        }
        let acme_challenge_dir = env_nonempty("QAXON_PKI_ACME_CHALLENGE_DIR").map(PathBuf::from);
        let acme_http01_listen = env_nonempty("QAXON_PKI_ACME_HTTP01_LISTEN");
        if protocol == PkiProtocol::Acme
            && acme_operation == AcmeOperation::Issue
            && acme_challenge_dir.is_none()
            && acme_http01_listen.is_none()
        {
            return Err(
                "ACME http-01 enrollment requires QAXON_PKI_ACME_CHALLENGE_DIR or QAXON_PKI_ACME_HTTP01_LISTEN"
                    .into(),
            );
        }
        let acme_eab_kid = env_nonempty("QAXON_PKI_ACME_EAB_KID");
        let acme_eab_hmac_file = env_nonempty("QAXON_PKI_ACME_EAB_HMAC_FILE").map(PathBuf::from);
        match (&acme_eab_kid, &acme_eab_hmac_file) {
            (Some(_), Some(path)) => {
                if !path.is_file() {
                    return Err(format!(
                        "PKI ACME EAB HMAC file is missing: {}",
                        path.display()
                    ));
                }
            }
            (None, None) => {}
            _ => {
                return Err(
                    "QAXON_PKI_ACME_EAB_KID and QAXON_PKI_ACME_EAB_HMAC_FILE must be set together"
                        .into(),
                )
            }
        }
        let acme_poll_interval_ms = std::env::var("QAXON_PKI_ACME_POLL_INTERVAL_MS")
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(200)
            .clamp(20, 5000);
        let acme_poll_timeout_secs = std::env::var("QAXON_PKI_ACME_POLL_TIMEOUT_SECS")
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(30)
            .clamp(1, 600);
        let scep_challenge_file = env_nonempty("QAXON_PKI_SCEP_CHALLENGE_FILE").map(PathBuf::from);
        if let Some(path) = &scep_challenge_file {
            if !path.is_file() {
                return Err(format!(
                    "PKI SCEP challenge file is missing: {}",
                    path.display()
                ));
            }
        }
        let scep_ca_identifier = env_nonempty("QAXON_PKI_SCEP_CA_IDENTIFIER");
        let scep_fetch_caps = env_flag("QAXON_PKI_SCEP_FETCH_CAPS");
        let scep_max_polls = std::env::var("QAXON_PKI_SCEP_MAX_POLLS")
            .ok()
            .and_then(|value| value.trim().parse::<u32>().ok())
            .unwrap_or(8)
            .clamp(0, 100);
        let scep_poll_interval = Duration::from_millis(
            std::env::var("QAXON_PKI_SCEP_POLL_MS")
                .ok()
                .and_then(|value| value.trim().parse::<u64>().ok())
                .unwrap_or(1000)
                .clamp(10, 60_000),
        );
        let scep_ra_cert_file = env_nonempty("QAXON_PKI_SCEP_RA_CERT_FILE").map(PathBuf::from);
        if let Some(path) = &scep_ra_cert_file {
            if !path.is_file() {
                return Err(format!(
                    "PKI SCEP RA encryption certificate is missing: {}",
                    path.display()
                ));
            }
        }
        let scep_ra_sign_cert_file =
            env_nonempty("QAXON_PKI_SCEP_RA_SIGN_CERT_FILE").map(PathBuf::from);
        if let Some(path) = &scep_ra_sign_cert_file {
            if !path.is_file() {
                return Err(format!(
                    "PKI SCEP RA signing certificate is missing: {}",
                    path.display()
                ));
            }
        }
        let scep_operation = match env_nonempty("QAXON_PKI_SCEP_OPERATION")
            .unwrap_or_else(|| "enroll".to_string())
            .to_ascii_lowercase()
            .as_str()
        {
            "enroll" | "pkcsreq" | "renewal" => ScepOperation::Enroll,
            "getcert" | "get-cert" => ScepOperation::GetCert,
            "getcrl" | "get-crl" => ScepOperation::GetCrl,
            "nextcacert" | "getnextcacert" | "get-next-ca-cert" => ScepOperation::NextCaCert,
            other => {
                return Err(format!(
                    "unsupported QAXON_PKI_SCEP_OPERATION '{other}' (supported: enroll, getcert, getcrl, nextcacert)"
                ))
            }
        };
        let scep_out_file = env_nonempty("QAXON_PKI_SCEP_OUT_FILE").map(PathBuf::from);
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
            key_type,
            key_passphrase_file,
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
            est_fetch_cacerts,
            est_fetch_csrattrs,
            est_multipart,
            est_challenge_password_file,
            est_cacerts_file,
            acme_account_key_file,
            acme_operation,
            acme_revoke_reason,
            acme_contact_email,
            acme_challenge_dir,
            acme_http01_listen,
            acme_eab_kid,
            acme_eab_hmac_file,
            acme_poll_interval: Duration::from_millis(acme_poll_interval_ms),
            acme_poll_timeout: Duration::from_secs(acme_poll_timeout_secs),
            scep_challenge_file,
            scep_ca_identifier,
            scep_fetch_caps,
            scep_max_polls,
            scep_poll_interval,
            scep_ra_cert_file,
            scep_ra_sign_cert_file,
            scep_operation,
            scep_out_file,
        }))
    }
}

fn read_token(path: &Path) -> Result<Vec<u8>, String> {
    crate::hardening::verify_private_parent(path, "PKI token")?;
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

fn load_pki_trust_certs(config: &PkiConfig) -> Result<Vec<X509>, String> {
    let mut certs = load_ca_certs(&config.ca_file)?;
    if let Some(cache_path) = config.est_cacerts_file.as_deref() {
        if cache_path.is_file() {
            let extra = load_ca_certs(cache_path)
                .map_err(|error| format!("load EST cacerts cache: {error}"))?;
            for cert in extra {
                let der = cert
                    .to_der()
                    .map_err(|error| format!("encode cached PKI CA certificate: {error}"))?;
                if !certs
                    .iter()
                    .any(|existing| existing.to_der().ok().as_deref() == Some(der.as_slice()))
                {
                    certs.push(cert);
                }
            }
        }
    }
    Ok(certs)
}

fn pki_trust_pem(config: &PkiConfig) -> Result<Vec<u8>, String> {
    let mut pem = std::fs::read(&config.ca_file)
        .map_err(|error| format!("read PKI CA file {}: {error}", config.ca_file.display()))?;
    if let Some(cache_path) = config.est_cacerts_file.as_deref() {
        if cache_path.is_file() {
            if !pem.ends_with(b"\n") {
                pem.push(b'\n');
            }
            let extra = std::fs::read(cache_path)
                .map_err(|error| format!("read EST cacerts cache: {error}"))?;
            pem.extend_from_slice(&extra);
        }
    }
    Ok(pem)
}

fn persist_est_cacerts(config: &PkiConfig, certs: &[X509]) -> Result<(), String> {
    let Some(path) = config.est_cacerts_file.as_deref() else {
        return Ok(());
    };
    if certs.is_empty() {
        return Ok(());
    }
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent).map_err(|error| {
            format!(
                "create PKI EST cacerts cache directory {}: {error}",
                parent.display()
            )
        })?;
        crate::hardening::verify_owned_nonwritable_directory(parent, "PKI EST cacerts cache")?;
    }
    let mut pem = Vec::new();
    for cert in certs {
        pem.extend_from_slice(
            &cert
                .to_pem()
                .map_err(|error| format!("encode EST cacerts certificate: {error}"))?,
        );
    }
    let tmp = path.with_extension(format!(
        "est-cacerts.tmp.{}.{}",
        std::process::id(),
        NEXT_PKI_BOUNDARY.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)
            .map_err(|error| format!("open EST cacerts cache {}: {error}", tmp.display()))?;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o644));
        if let Err(error) = file.write_all(&pem).and_then(|_| file.sync_all()) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!(
                "write EST cacerts cache {}: {error}",
                tmp.display()
            ));
        }
    }
    if let Err(error) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!(
            "install EST cacerts cache {}: {error}",
            path.display()
        ));
    }
    Ok(())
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
    let Ok(passphrase) = pki_key_passphrase(config) else {
        return false;
    };
    let Ok(key) = EnrollmentKey::from_pem(&key_pem, config.key_type, passphrase.as_deref()) else {
        return false;
    };
    let Ok(cert_ders) = parse_pem_certificates_ders(&cert_pem) else {
        return false;
    };
    let Some(leaf_der) = cert_ders.first() else {
        return false;
    };
    if config.key_type.ml_dsa_algorithm().is_some()
        || cert_ders
            .iter()
            .any(|der| crate::pq_x509::is_ml_dsa_certificate(der))
    {
        let Ok(leaf) = crate::pq_x509::parse_certificate(leaf_der) else {
            return false;
        };
        let now = current_unix_secs();
        if leaf.is_current_at(now).is_err()
            || now.saturating_add(config.renew_before.as_secs() as i64) >= leaf.not_after
        {
            return false;
        }
        return verify_issued_ml_dsa_certificate(config, leaf_der, &cert_ders[1..], &key, &[])
            .is_ok();
    }
    let Ok(certs) = X509::stack_from_pem(&cert_pem) else {
        return false;
    };
    let Some(leaf) = certs.first() else {
        return false;
    };
    if certificate_current(leaf).is_err() || certificate_renewal_due(leaf, config.renew_before) {
        return false;
    }
    verify_issued_certificate(config, leaf, &certs[1..], &key, &[]).is_ok()
}

enum EnrollmentKey {
    PKey(PKey<Private>),
    MlDsa {
        algorithm: crate::pq::MlDsaAlgorithm,
        signer: crate::pq::PqSigner,
        pkcs8_der: Vec<u8>,
    },
}

impl EnrollmentKey {
    fn generate(key_type: PkiKeyType) -> Result<Self, String> {
        match key_type {
            PkiKeyType::P256 => Ok(Self::PKey(generate_p256_key()?)),
            PkiKeyType::Rsa3072 => {
                let rsa = Rsa::generate(3072)
                    .map_err(|error| format!("generate RSA-3072 key: {error}"))?;
                PKey::from_rsa(rsa)
                    .map(Self::PKey)
                    .map_err(|error| format!("wrap RSA key: {error}"))
            }
            PkiKeyType::Ed25519 => PKey::generate_ed25519()
                .map(Self::PKey)
                .map_err(|error| format!("generate Ed25519 key: {error}")),
            PkiKeyType::MlDsa(algorithm) => {
                let (pkcs8_der, _) = crate::pq::generate_ml_dsa_keypair(algorithm)?;
                let signer = crate::pq::PqSigner::from_pkcs8_with_algorithm(algorithm, &pkcs8_der)?;
                Ok(Self::MlDsa {
                    algorithm,
                    signer,
                    pkcs8_der,
                })
            }
        }
    }

    fn from_pem(
        pem: &[u8],
        key_type: PkiKeyType,
        passphrase: Option<&[u8]>,
    ) -> Result<Self, String> {
        match key_type {
            PkiKeyType::MlDsa(algorithm) => {
                let signer = crate::pq::PqSigner::from_pem_or_der(pem, passphrase)?;
                if signer.algorithm() != algorithm {
                    return Err(format!(
                        "PKI enrollment key is ML-DSA {} but QAXON_PKI_KEY_TYPE selects {}",
                        signer.algorithm().label(),
                        algorithm.label()
                    ));
                }
                let pkcs8_der = signer.private_key_der()?;
                Ok(Self::MlDsa {
                    algorithm,
                    signer,
                    pkcs8_der,
                })
            }
            _ => {
                let key = match passphrase {
                    Some(passphrase) => PKey::private_key_from_pem_passphrase(pem, passphrase)
                        .or_else(|_| PKey::private_key_from_der(pem)),
                    None => {
                        PKey::private_key_from_pem(pem).or_else(|_| PKey::private_key_from_der(pem))
                    }
                }
                .map_err(|error| format!("parse enrollment private key: {error}"))?;
                Ok(Self::PKey(key))
            }
        }
    }

    fn as_pkey(&self) -> Option<&PKey<Private>> {
        match self {
            Self::PKey(key) => Some(key),
            Self::MlDsa { .. } => None,
        }
    }

    fn public_key_der(&self) -> Result<Vec<u8>, String> {
        match self {
            Self::PKey(key) => key
                .public_key_to_der()
                .map_err(|error| format!("encode enrollment public key: {error}")),
            Self::MlDsa {
                algorithm, signer, ..
            } => {
                let alg = pki_der_sequence(&[&pki_der_oid(algorithm.oid())?]);
                let mut bits = Vec::with_capacity(1 + signer.public_key().len());
                bits.push(0);
                bits.extend_from_slice(signer.public_key());
                Ok(pki_der_sequence(&[&alg, &pki_der_tlv(0x03, &bits)]))
            }
        }
    }

    fn private_key_pem(&self, passphrase: Option<&[u8]>) -> Result<Vec<u8>, String> {
        match self {
            Self::PKey(key) => match passphrase {
                Some(passphrase) => {
                    key.private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), passphrase)
                }
                None => key.private_key_to_pem_pkcs8(),
            }
            .map_err(|error| format!("encode PKI private key: {error}")),
            Self::MlDsa { pkcs8_der, .. } => match passphrase {
                Some(passphrase) => {
                    let encrypted = crate::pq::encrypt_pkcs8_der(pkcs8_der, passphrase)?;
                    Ok(der_to_private_key_pem_label(
                        &encrypted,
                        "ENCRYPTED PRIVATE KEY",
                    ))
                }
                None => Ok(der_to_private_key_pem(pkcs8_der)),
            },
        }
    }

    fn sign_csr_request_info(&self, request_info: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
        match self {
            Self::PKey(key) => match key.id() {
                openssl::pkey::Id::EC => {
                    let signature = sign_with_digest(key, request_info, MessageDigest::sha256())?;
                    let alg = pki_der_sequence(&[&pki_der_oid(OID_ECDSA_SHA256)?]);
                    Ok((signature, alg))
                }
                openssl::pkey::Id::RSA => {
                    let signature = sign_with_digest(key, request_info, MessageDigest::sha256())?;
                    let null = pki_der_tlv(0x05, &[]);
                    let alg = pki_der_sequence(&[&pki_der_oid(OID_RSA_SHA256)?, &null]);
                    Ok((signature, alg))
                }
                openssl::pkey::Id::ED25519 => {
                    let mut signer = Signer::new_without_digest(key)
                        .map_err(|error| format!("create Ed25519 CSR signer: {error}"))?;
                    let signature = signer
                        .sign_oneshot_to_vec(request_info)
                        .map_err(|error| format!("sign CSR with Ed25519: {error}"))?;
                    let alg = pki_der_sequence(&[&pki_der_oid(OID_ED25519)?]);
                    Ok((signature, alg))
                }
                other => Err(format!("unsupported PKI CSR key type {other:?}")),
            },
            Self::MlDsa { signer, .. } => {
                let signature = signer.sign(request_info)?;
                let alg = pki_der_sequence(&[&pki_der_oid(signer.algorithm().oid())?]);
                Ok((signature, alg))
            }
        }
    }
}

fn sign_with_digest(
    key: &PKey<Private>,
    data: &[u8],
    digest: MessageDigest,
) -> Result<Vec<u8>, String> {
    let mut signer =
        Signer::new(digest, key).map_err(|error| format!("create CSR signer: {error}"))?;
    signer
        .update(data)
        .map_err(|error| format!("sign CSR: {error}"))?;
    signer
        .sign_to_vec()
        .map_err(|error| format!("sign CSR: {error}"))
}

fn der_to_private_key_pem_label(der: &[u8], label: &str) -> Vec<u8> {
    let mut out = format!("-----BEGIN {label}-----\n").into_bytes();
    for chunk in base64::engine::general_purpose::STANDARD
        .encode(der)
        .as_bytes()
        .chunks(64)
    {
        out.extend_from_slice(chunk);
        out.push(b'\n');
    }
    out.extend_from_slice(format!("-----END {label}-----\n").as_bytes());
    out
}

fn der_to_private_key_pem(der: &[u8]) -> Vec<u8> {
    der_to_private_key_pem_label(der, "PRIVATE KEY")
}

fn decode_pem_block(pem: &[u8], label: &str) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(pem).map_err(|_| "PEM key is not UTF-8".to_string())?;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let Some(start) = text.find(&begin) else {
        return Err(format!("PEM key has no {label} block"));
    };
    let rest = &text[start + begin.len()..];
    let Some(stop) = rest.find(&end) else {
        return Err(format!("PEM key has no {label} footer"));
    };
    let b64: String = rest[..stop]
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map_err(|error| format!("decode {label} PEM: {error}"))
}

fn generate_p256_key() -> Result<PKey<Private>, String> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)
        .map_err(|error| format!("create P-256 group: {error}"))?;
    let ec = EcKey::generate(&group).map_err(|error| format!("generate P-256 key: {error}"))?;
    PKey::from_ec_key(ec).map_err(|error| format!("wrap P-256 key: {error}"))
}

fn pki_der_oid(oid: &str) -> Result<Vec<u8>, String> {
    crate::der::encode_oid(oid)
}

fn pki_der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    crate::der::tlv(tag, content)
}

fn pki_der_sequence(parts: &[&[u8]]) -> Vec<u8> {
    crate::der::sequence(parts)
}

fn build_csr_der(
    key: &EnrollmentKey,
    config: &PkiConfig,
    challenge_password: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    let mut name_builder =
        X509NameBuilder::new().map_err(|error| format!("create CSR name: {error}"))?;
    name_builder
        .append_entry_by_text("CN", &config.subject_cn)
        .map_err(|error| format!("set CSR CN: {error}"))?;
    let name = name_builder.build();
    let name_der = name
        .to_der()
        .map_err(|error| format!("encode CSR subject: {error}"))?;
    let spki_der = key.public_key_der()?;
    let version = crate::der::encode_integer_u64(0);
    let mut attributes: Vec<Vec<u8>> = Vec::new();
    if !config.san_dns.is_empty() || !config.san_ips.is_empty() {
        let mut names: Vec<Vec<u8>> = Vec::new();
        for dns in &config.san_dns {
            if dns.is_empty() || dns.len() > 253 || dns.contains('\0') {
                return Err(format!("invalid PKI SAN DNS name '{dns}'"));
            }
            names.push(pki_der_tlv(0x82, dns.as_bytes()));
        }
        for ip in &config.san_ips {
            let bytes = match ip {
                IpAddr::V4(v4) => v4.octets().to_vec(),
                IpAddr::V6(v6) => v6.octets().to_vec(),
            };
            names.push(pki_der_tlv(0x87, &bytes));
        }
        let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
        let san = pki_der_sequence(&refs);
        let ext = pki_der_sequence(&[&pki_der_oid(OID_SAN)?, &pki_der_tlv(0x04, &san)]);
        let extensions = pki_der_sequence(&[&ext]);
        let attr = pki_der_sequence(&[
            &pki_der_oid(OID_EXTENSION_REQUEST)?,
            &pki_der_tlv(0x31, &extensions),
        ]);
        attributes.push(attr);
    }
    if let Some(password) = challenge_password {
        if !password.is_empty() {
            if password.len() > 255 {
                return Err("PKI challenge password is too long".into());
            }
            let ascii_printable = password.iter().all(|byte| (0x20..=0x7e).contains(byte));
            let value = if ascii_printable {
                pki_der_tlv(0x13, password)
            } else {
                pki_der_tlv(0x0c, password)
            };
            let attr = pki_der_sequence(&[
                &pki_der_oid(OID_CHALLENGE_PASSWORD)?,
                &pki_der_tlv(0x31, &value),
            ]);
            attributes.push(attr);
        }
    }
    let mut attributes_content = Vec::new();
    for attr in attributes {
        attributes_content.extend_from_slice(&attr);
    }
    let attributes_wrapper = pki_der_tlv(0xa0, &attributes_content);
    let request_info = pki_der_sequence(&[&version, &name_der, &spki_der, &attributes_wrapper]);
    let (signature, algorithm) = key.sign_csr_request_info(&request_info)?;
    let mut sig_bits = Vec::with_capacity(1 + signature.len());
    sig_bits.push(0);
    sig_bits.extend_from_slice(&signature);
    Ok(pki_der_sequence(&[
        &request_info,
        &algorithm,
        &pki_der_tlv(0x03, &sig_bits),
    ]))
}

fn read_optional_secret(path: &Option<PathBuf>, label: &str) -> Result<Option<Vec<u8>>, String> {
    match path {
        Some(path) => {
            let bytes = read_token(path)?;
            Ok(Some(bytes))
        }
        None => {
            let _ = label;
            Ok(None)
        }
    }
}

fn pki_key_passphrase(config: &PkiConfig) -> Result<Option<Vec<u8>>, String> {
    let Some(path) = config.key_passphrase_file.as_deref() else {
        return Ok(None);
    };
    let bytes = crate::security_config::read_private_key_bytes(path, "PKI password file")?;
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
    if bytes.is_empty() {
        return Err("PKI key passphrase file is empty".into());
    }
    Ok(Some(bytes.to_vec()))
}

fn protocol_challenge_password(config: &PkiConfig) -> Result<Option<Vec<u8>>, String> {
    match config.protocol {
        PkiProtocol::Est => read_optional_secret(
            &config.est_challenge_password_file,
            "PKI EST challenge password",
        ),
        PkiProtocol::Scep => {
            read_optional_secret(&config.scep_challenge_file, "PKI SCEP challenge password")
        }
        _ => Ok(None),
    }
}

#[derive(Clone)]
struct PkiHttpAuth {
    token: Option<String>,
    username: Option<String>,
    password: Option<String>,
}

impl PkiHttpAuth {
    fn from_inputs(
        token: Option<Vec<u8>>,
        username: Option<String>,
        password: Option<Vec<u8>>,
    ) -> Result<Self, String> {
        let token = match token {
            Some(token) => Some(
                String::from_utf8(token).map_err(|_| "PKI token is not valid UTF-8".to_string())?,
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
        Ok(Self {
            token,
            username,
            password,
        })
    }

    fn apply(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let (Some(username), Some(password)) =
            (self.username.as_deref(), self.password.as_deref())
        {
            request.basic_auth(username, Some(password))
        } else if let Some(token) = self.token.as_deref() {
            request.bearer_auth(token)
        } else {
            request
        }
    }
}

struct EnrollmentMaterial {
    chain_pem: Vec<u8>,
    extra_ca_certs: Vec<X509>,
}

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn header_param(value: &str, name: &str) -> Option<String> {
    let lower = value.to_ascii_lowercase();
    let name_lower = name.to_ascii_lowercase();
    let mut search_from = 0usize;
    while let Some(relative) = lower[search_from..].find(&name_lower) {
        let start = search_from + relative;
        let after = &value[start + name.len()..];
        let trimmed = after.trim_start();
        if let Some(rest) = trimmed.strip_prefix('=') {
            let rest = rest.trim_start();
            if let Some(stripped) = rest.strip_prefix('"') {
                let end = stripped.find('"')?;
                return Some(stripped[..end].to_string());
            }
            let end = rest
                .find(|c: char| c == ';' || c.is_whitespace())
                .unwrap_or(rest.len());
            if end > 0 {
                return Some(rest[..end].to_string());
            }
        }
        search_from = start + name.len();
    }
    None
}

fn parse_multipart_parts(body: &[u8], boundary: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    if boundary.is_empty() || boundary.len() > 200 {
        return Err("invalid multipart boundary".into());
    }
    let delimiter = format!("--{boundary}");
    let delimiter = delimiter.as_bytes();
    let first = body
        .windows(delimiter.len())
        .position(|window| window == delimiter)
        .ok_or_else(|| "multipart body has no boundary".to_string())?;
    let mut pos = first + delimiter.len();
    let mut parts = Vec::new();
    loop {
        if body.get(pos..pos + 2) == Some(b"--") {
            break;
        }
        if body.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        } else if body.get(pos..pos + 1) == Some(b"\n") {
            pos += 1;
        } else if pos >= body.len() {
            break;
        } else {
            return Err("invalid multipart boundary line".into());
        }
        let header_end = body[pos..]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|offset| (pos + offset, 4))
            .or_else(|| {
                body[pos..]
                    .windows(2)
                    .position(|window| window == b"\n\n")
                    .map(|offset| (pos + offset, 2))
            });
        let Some((header_end, sep_len)) = header_end else {
            return Err("truncated multipart part headers".into());
        };
        let headers = String::from_utf8_lossy(&body[pos..header_end]).to_string();
        let content_start = header_end + sep_len;
        let mut next_delimiter = None;
        let mut search = content_start;
        while search < body.len() {
            if let Some(offset) = find_subslice(&body[search..], delimiter) {
                let candidate = search + offset;
                let preceded_by_crlf = candidate >= 2 && &body[candidate - 2..candidate] == b"\r\n";
                let preceded_by_lf = candidate >= 1 && body[candidate - 1] == b'\n';
                if preceded_by_crlf {
                    next_delimiter = Some((candidate - 2, 2));
                    break;
                }
                if preceded_by_lf {
                    next_delimiter = Some((candidate - 1, 1));
                    break;
                }
                search = candidate + delimiter.len();
            } else {
                break;
            }
        }
        let Some((content_end, delimiter_skip)) = next_delimiter else {
            return Err("multipart part has no terminating boundary".into());
        };
        parts.push((headers, body[content_start..content_end].to_vec()));
        pos = content_end + delimiter_skip + delimiter.len();
        if parts.len() > 16 {
            return Err("too many multipart sections".into());
        }
    }
    Ok(parts)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn header_content_type(headers: &str) -> Option<String> {
    for line in headers.lines() {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-type") {
                return Some(value.trim().to_string());
            }
        }
    }
    None
}

/// Inspect SignedData layout as `(has_signers, detached)`. Parse failures
/// return `(true, false)` conservatively so the caller fails closed.
fn pkcs7_layout(der: &[u8]) -> (bool, bool) {
    use crate::der::{read_exact_tlv, read_tlv};
    let Ok(outer) = read_exact_tlv(der, 0x30, "PKCS#7 ContentInfo") else {
        return (true, false);
    };
    let mut pos = 0;
    if read_tlv(outer.content, &mut pos, "ContentInfo type").is_err() {
        return (true, false);
    }
    let Ok(wrapper) = read_tlv(outer.content, &mut pos, "ContentInfo content") else {
        return (true, false);
    };
    if wrapper.tag != 0xa0 {
        return (false, false);
    }
    let Ok(signed_data) = read_exact_tlv(wrapper.content, 0x30, "SignedData") else {
        return (true, false);
    };
    let mut sdp = 0;
    if read_tlv(signed_data.content, &mut sdp, "version").is_err()
        || read_tlv(signed_data.content, &mut sdp, "digestAlgorithms").is_err()
    {
        return (true, false);
    }
    let Ok(encap) = read_tlv(signed_data.content, &mut sdp, "encapContentInfo") else {
        return (true, false);
    };
    if encap.tag != 0x30 {
        return (true, false);
    }
    // encapContentInfo ::= SEQUENCE { eContentType OID,
    //                                   eContent [0] EXPLICIT OCTET STRING OPTIONAL }
    let detached = {
        let mut ep = 0;
        if read_tlv(encap.content, &mut ep, "eContentType").is_err() {
            return (true, false);
        }
        ep == encap.content.len()
    };
    if sdp < signed_data.content.len()
        && signed_data.content[sdp] == 0xa0
        && read_tlv(signed_data.content, &mut sdp, "certificates").is_err()
    {
        return (true, false);
    }
    if sdp < signed_data.content.len()
        && signed_data.content[sdp] == 0xa1
        && read_tlv(signed_data.content, &mut sdp, "crls").is_err()
    {
        return (true, false);
    }
    let has_signers = match read_tlv(signed_data.content, &mut sdp, "signerInfos") {
        Ok(signer_infos) if signer_infos.tag == 0x31 => !signer_infos.content.is_empty(),
        _ => true,
    };
    (has_signers, detached)
}

fn verify_pkcs7_signers(
    p7: &Pkcs7,
    certs: &openssl::stack::StackRef<X509>,
    trust: &[X509],
    label: &str,
) -> Result<(), String> {
    let der = p7
        .to_der()
        .map_err(|error| format!("encode {label} PKCS#7 for signer check: {error}"))?;
    let (has_signers, detached) = pkcs7_layout(&der);
    let signers = p7.signers(certs, Pkcs7Flags::empty());
    let signers = match signers {
        Ok(signers) => signers,
        Err(_error) if !has_signers => return Ok(()),
        Err(error) => return Err(format!("inspect {label} PKCS#7 signers: {error}")),
    };
    if signers.is_empty() {
        if has_signers {
            return Err(format!("{label} PKCS#7 has no identifiable signer"));
        }
        return Ok(());
    }
    if trust.is_empty() {
        return Err(format!(
            "{label} PKCS#7 has signers but no trust anchors configured"
        ));
    }
    let empty_store = X509StoreBuilder::new()
        .map_err(|error| format!("create {label} empty PKCS#7 store: {error}"))?
        .build();
    let flags = Pkcs7Flags::NOVERIFY | Pkcs7Flags::BINARY;
    if let Err(error) = p7.verify(certs, &empty_store, None, None, flags) {
        if !detached {
            return Err(format!("verify {label} PKCS#7 signature: {error}"));
        }
        // Only detached SignedData (no encapsulated content) is permitted to
        // verify against the empty payload used by certs-only EST/SCEP
        // envelopes. A detached signature over non-empty content fails the
        // cryptographic check against the empty payload.
        p7.verify(certs, &empty_store, Some(&[]), None, flags)
            .map_err(|error| format!("verify {label} PKCS#7 signature: {error}"))?;
    }
    let mut store_builder = X509StoreBuilder::new()
        .map_err(|error| format!("create {label} PKCS#7 chain store: {error}"))?;
    for ca in trust {
        store_builder
            .add_cert(ca.clone())
            .map_err(|error| format!("add {label} PKCS#7 trust anchor: {error}"))?;
    }
    let store = store_builder.build();
    for signer in signers.iter() {
        let signer_der = signer
            .to_der()
            .map_err(|error| format!("encode {label} PKCS#7 signer: {error}"))?;
        let mut chain =
            Stack::new().map_err(|error| format!("create {label} PKCS#7 chain: {error}"))?;
        for cert in certs.iter() {
            let cert_der = cert
                .to_der()
                .map_err(|error| format!("encode {label} PKCS#7 cert: {error}"))?;
            if cert_der != signer_der {
                let _ = chain.push(cert.to_owned());
            }
        }
        let mut ctx = X509StoreContext::new()
            .map_err(|error| format!("create {label} PKCS#7 verify context: {error}"))?;
        let verified = ctx
            .init(&store, signer, &chain, |ctx| ctx.verify_cert())
            .map_err(|error| format!("verify {label} PKCS#7 signer chain: {error}"))?;
        if !verified {
            return Err(format!(
                "{label} PKCS#7 signer certificate does not chain to configured trust anchors"
            ));
        }
    }
    Ok(())
}

fn decode_pkcs7_certificates(bytes: &[u8], trust: &[X509], label: &str) -> Result<Vec<u8>, String> {
    let p7 = if bytes
        .windows(b"-----BEGIN".len())
        .any(|window| window == b"-----BEGIN")
    {
        Pkcs7::from_pem(bytes)
            .or_else(|_| openssl::pkcs7::Pkcs7::from_pem(bytes))
            .map_err(|error| format!("parse {label} PKCS#7 PEM: {error}"))?
    } else {
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(
                bytes
                    .iter()
                    .copied()
                    .filter(|byte| !byte.is_ascii_whitespace())
                    .collect::<Vec<u8>>(),
            )
            .unwrap_or_else(|_| bytes.to_vec());
        Pkcs7::from_der(&decoded).map_err(|error| format!("parse {label} PKCS#7 DER: {error}"))?
    };
    let certs = p7
        .signed()
        .and_then(|signed| signed.certificates())
        .ok_or_else(|| format!("{label} PKCS#7 is not a signedData certificate container"))?;
    let mut chain = certs.iter();
    let first = chain
        .next()
        .ok_or_else(|| format!("{label} PKCS#7 contains no certificates"))?;
    let mut pem = Vec::new();
    for cert in certs.iter() {
        pem.extend_from_slice(
            &cert
                .to_pem()
                .map_err(|error| format!("encode {label} PKCS#7 certificate: {error}"))?,
        );
    }
    let _ = first;
    if pem.is_empty() {
        return Err(format!("{label} PKCS#7 contains no certificates"));
    }
    // Signers are optional in degenerate certs-only PKCS#7. When signers are
    // present, verify the signature and signer chain against the configured CA
    // trust anchors without applying S/MIME purpose constraints.
    verify_pkcs7_signers(&p7, certs, trust, label)?;
    Ok(pem)
}

fn decode_est_or_pem_response(
    bytes: &[u8],
    protocol: PkiProtocol,
    trust: &[X509],
) -> Result<Vec<u8>, String> {
    let looks_pem = bytes
        .windows(b"-----BEGIN".len())
        .any(|window| window == b"-----BEGIN");
    if looks_pem {
        if bytes
            .windows(b"-----BEGIN PKCS7".len())
            .any(|window| window == b"-----BEGIN PKCS7")
        {
            return decode_pkcs7_certificates(bytes, trust, "EST");
        }
        if bytes
            .windows(b"-----BEGIN CERTIFICATE".len())
            .any(|window| window == b"-----BEGIN CERTIFICATE")
        {
            return Ok(bytes.to_vec());
        }
        if let Ok(pem) = decode_pkcs7_certificates(bytes, trust, "PKCS#7") {
            return Ok(pem);
        }
        return Err("unrecognized PEM PKI response".into());
    }
    if protocol == PkiProtocol::CsrPost {
        return Err("PKI response is not a PEM certificate chain".into());
    }
    decode_pkcs7_certificates(bytes, trust, "EST")
}

fn decode_enrollment_response(
    bytes: &[u8],
    protocol: PkiProtocol,
    trust: &[X509],
) -> Result<Vec<u8>, String> {
    decode_est_or_pem_response(bytes, protocol, trust)
}

fn decode_est_payload(bytes: &[u8], content_type: &str, trust: &[X509]) -> Result<Vec<u8>, String> {
    let content_type = content_type.to_ascii_lowercase();
    if content_type.contains("multipart/") {
        let boundary = header_param(&content_type, "boundary")
            .ok_or_else(|| "EST multipart response has no boundary".to_string())?;
        let parts = parse_multipart_parts(bytes, &boundary)?;
        let mut last_error = None;
        for (headers, part_body) in parts {
            let part_type = header_content_type(&headers).unwrap_or_default();
            let lower = part_type.to_ascii_lowercase();
            if lower.contains("pkcs7")
                || lower.contains("pem-certificate-chain")
                || lower.contains("x-pem-file")
                || lower.contains("pkcs10")
            {
                match decode_est_payload(&part_body, &part_type, trust) {
                    Ok(pem) => return Ok(pem),
                    Err(error) => last_error = Some(error),
                }
            }
        }
        return Err(
            last_error.unwrap_or_else(|| "EST multipart response has no certificate part".into())
        );
    }
    if content_type.contains("pkcs7") {
        return decode_pkcs7_certificates(bytes, trust, "EST");
    }
    if content_type.contains("pem-certificate-chain") || content_type.contains("x-pem-file") {
        return decode_est_or_pem_response(bytes, PkiProtocol::Est, trust);
    }
    decode_est_or_pem_response(bytes, PkiProtocol::Est, trust)
}

async fn http_response_bytes(
    response: reqwest::Response,
    label: &str,
) -> Result<(reqwest::StatusCode, String, Vec<u8>), String> {
    let status = response.status();
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string();
    let bytes = response
        .bytes()
        .await
        .map_err(|error| format!("read {label} response: {error}"))?;
    if bytes.len() > MAX_ENROLL_RESPONSE_BYTES {
        return Err(format!("{label} response exceeds maximum size"));
    }
    Ok((status, content_type, bytes.to_vec()))
}

fn est_endpoint_info(config: &PkiConfig) -> Result<(reqwest::Url, String, String, bool), String> {
    let parsed = reqwest::Url::parse(config.enroll_url.as_str())
        .map_err(|error| format!("invalid EST URL: {error}"))?;
    let trimmed_path = parsed.path().trim_end_matches('/').to_string();
    let (base_path, explicit_suffix) =
        if let Some(stripped) = trimmed_path.strip_suffix("/simpleenroll") {
            (stripped.to_string(), true)
        } else if let Some(stripped) = trimmed_path.strip_suffix("/simplereenroll") {
            (stripped.to_string(), true)
        } else {
            (trimmed_path.clone(), false)
        };
    let mut base_url = parsed.clone();
    base_url.set_path(if base_path.is_empty() {
        "/"
    } else {
        &base_path
    });
    base_url.set_query(None);
    let mut base = base_url.to_string();
    if base.ends_with('/') {
        base.pop();
    }
    Ok((parsed, base, base_path, explicit_suffix))
}

#[derive(Clone, Copy, Debug, Default)]
struct EstCsrAttributes {
    challenge_password: bool,
}

fn parse_est_csr_attributes(bytes: &[u8], content_type: &str) -> Result<EstCsrAttributes, String> {
    if !content_type.to_ascii_lowercase().contains("csrattrs") && !content_type.is_empty() {
        return Err(format!(
            "EST /csrattrs returned unexpected content type '{content_type}'"
        ));
    }
    if bytes.is_empty() {
        return Ok(EstCsrAttributes::default());
    }
    let compact: Vec<u8> = bytes
        .iter()
        .copied()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    let der = match base64::engine::general_purpose::STANDARD.decode(&compact) {
        Ok(decoded) => decoded,
        Err(_) => bytes.to_vec(),
    };
    let seq = crate::der::read_exact_tlv(&der, 0x30, "EST csrattrs")?;
    let mut pos = 0;
    let mut attributes = EstCsrAttributes::default();
    while pos < seq.content.len() {
        let entry = crate::der::read_tlv(seq.content, &mut pos, "EST CSR attribute")?;
        let oid = match entry.tag {
            // RFC 7030 csrAttrs is SEQUENCE OF AttrOrOID; accept both bare
            // OID entries and full Attribute SEQUENCE values.
            0x06 => entry,
            0x30 => {
                let mut apos = 0;
                let oid = crate::der::read_tlv(entry.content, &mut apos, "EST CSR attribute OID")?;
                if oid.tag != 0x06 {
                    return Err("invalid EST CSR attribute OID tag".into());
                }
                if apos < entry.content.len() {
                    let values =
                        crate::der::read_tlv(entry.content, &mut apos, "EST CSR attribute values")?;
                    if values.tag != 0x31 || apos != entry.content.len() {
                        return Err("invalid EST CSR attribute values".into());
                    }
                    let mut vpos = 0;
                    while vpos < values.content.len() {
                        crate::der::read_tlv(values.content, &mut vpos, "EST CSR attribute value")?;
                    }
                }
                oid
            }
            _ => return Err("invalid EST CSR attribute tag".into()),
        };
        let oid_text = crate::pq_x509::oid_to_string_public(oid.content)
            .ok_or_else(|| "invalid EST CSR attribute OID encoding".to_string())?;
        if oid_text == OID_CHALLENGE_PASSWORD {
            attributes.challenge_password = true;
        }
    }
    Ok(attributes)
}

async fn fetch_est_csr_attributes(
    client: &reqwest::Client,
    config: &PkiConfig,
    auth: &PkiHttpAuth,
) -> Result<EstCsrAttributes, String> {
    let (_, base, _, _) = est_endpoint_info(config)?;
    let url = format!("{base}/csrattrs");
    let response = auth
        .apply(
            client
                .get(&url)
                .header(reqwest::header::ACCEPT, "application/csrattrs"),
        )
        .send()
        .await
        .map_err(|error| format!("EST /csrattrs request failed: {error}"))?;
    let status = response.status();
    let (_, content_type, bytes) = http_response_bytes(response, "EST /csrattrs").await?;
    if status.is_success() && !bytes.is_empty() {
        parse_est_csr_attributes(&bytes, &content_type)
    } else if status.is_success() || matches!(status.as_u16(), 204 | 404 | 405) {
        Ok(EstCsrAttributes::default())
    } else {
        Err(format!("EST /csrattrs failed: HTTP {status}"))
    }
}

fn resolve_est_poll_url(
    request_url: &reqwest::Url,
    location: &str,
    config: &PkiConfig,
) -> Result<String, String> {
    let resolved = request_url
        .join(location.trim())
        .map_err(|error| format!("invalid EST 202 Location header: {error}"))?;
    if !resolved.username().is_empty() || resolved.password().is_some() {
        return Err("EST 202 Location must not contain credentials".into());
    }
    let expected = &config.enroll_url;
    if resolved.scheme() != expected.scheme()
        || resolved.host_str() != expected.host_str()
        || resolved.port_or_known_default() != expected.port_or_known_default()
    {
        return Err("EST 202 Location must remain on the configured enrollment origin".into());
    }
    Ok(resolved.to_string())
}

async fn est_request(
    client: &reqwest::Client,
    config: &PkiConfig,
    csr_der: &[u8],
    renewal: bool,
    auth: &PkiHttpAuth,
    ca_certs: &[X509],
) -> Result<EnrollmentMaterial, String> {
    let (mut parsed, base, base_path, explicit_suffix) = est_endpoint_info(config)?;
    let mut extra_ca_certs: Vec<X509> = Vec::new();
    // RFC 7030 optional CA certificates retrieval endpoint.
    if config.est_fetch_cacerts {
        let url = format!("{base}/cacerts");
        let response = auth
            .apply(
                client
                    .get(&url)
                    .header(reqwest::header::ACCEPT, "application/pkcs7-mime"),
            )
            .send()
            .await
            .map_err(|error| format!("EST /cacerts request failed: {error}"))?;
        let status = response.status();
        let (_, content_type, bytes) = http_response_bytes(response, "EST /cacerts").await?;
        if !status.is_success() {
            return Err(format!("EST /cacerts failed: HTTP {status}"));
        }
        if bytes.is_empty() {
            return Err("EST /cacerts response is empty".into());
        }
        let pem = if content_type.to_ascii_lowercase().contains("pkcs7")
            || content_type.to_ascii_lowercase().contains("multipart/")
        {
            decode_est_payload(&bytes, &content_type, ca_certs)?
        } else {
            decode_est_payload(&bytes, "application/pkcs7-mime", ca_certs)?
        };
        let fetched = X509::stack_from_pem(&pem)
            .map_err(|error| format!("parse EST /cacerts certificates: {error}"))?;
        if fetched.is_empty() {
            return Err("EST /cacerts returned no certificates".into());
        }
        extra_ca_certs.extend(fetched);
    }
    // Enrollment POST.
    let trimmed_path = parsed.path().trim_end_matches('/').to_string();
    let enroll_path = if explicit_suffix {
        trimmed_path
    } else if renewal {
        format!("{}/simplereenroll", base_path.trim_end_matches('/'))
    } else {
        format!("{}/simpleenroll", base_path.trim_end_matches('/'))
    };
    let enroll_path = if enroll_path.starts_with('/') {
        enroll_path
    } else {
        format!("/{enroll_path}")
    };
    parsed.set_path(&enroll_path);
    let request_url = parsed.clone();
    let request_url_text = request_url.to_string();
    let body = if config.est_multipart {
        let boundary = format!(
            "qaxon-est-{}-{}",
            std::process::id(),
            NEXT_PKI_BOUNDARY.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let encoded = base64::engine::general_purpose::STANDARD.encode(csr_der);
        let mut multipart = Vec::new();
        multipart.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        multipart.extend_from_slice(
            b"Content-Type: application/pkcs10\r\nContent-Transfer-Encoding: base64\r\n\r\n",
        );
        for chunk in encoded.as_bytes().chunks(64) {
            multipart.extend_from_slice(chunk);
            multipart.extend_from_slice(b"\r\n");
        }
        multipart.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        (
            format!("multipart/mixed; boundary=\"{boundary}\""),
            multipart,
        )
    } else {
        let encoded = base64::engine::general_purpose::STANDARD.encode(csr_der);
        ("application/pkcs10".to_string(), encoded.into_bytes())
    };
    let mut attempt = 0u32;
    loop {
        let mut request = client
            .post(&request_url_text)
            .header(reqwest::header::CONTENT_TYPE, &body.0)
            .header(
                reqwest::header::ACCEPT,
                "application/pkcs7-mime, application/pem-certificate-chain, multipart/mixed",
            )
            .body(body.1.clone());
        request = auth.apply(request);
        let retry_reason = match request.send().await {
            Ok(response) => {
                let retry_after = response
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|value| value.to_str().ok())
                    .and_then(parse_retry_after);
                let location = response
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_string);
                match http_response_bytes(response, "EST enrollment").await {
                    Ok((status, content_type, bytes)) => {
                        if status.is_success() && status.as_u16() != 202 {
                            if bytes.is_empty() {
                                return Err("EST enrollment response is empty".into());
                            }
                            let mut trust = ca_certs.to_vec();
                            trust.extend(extra_ca_certs.iter().cloned());
                            let pem = decode_est_payload(&bytes, &content_type, &trust)?;
                            return Ok(EnrollmentMaterial {
                                chain_pem: pem,
                                extra_ca_certs,
                            });
                        }
                        if status.as_u16() == 202 {
                            let location = location.ok_or_else(|| {
                                "EST enrollment returned 202 Accepted without a Location header"
                                    .to_string()
                            })?;
                            let mut poll_url =
                                resolve_est_poll_url(&request_url, &location, config)?;
                            let mut poll_retry_after = retry_after;
                            for _ in 0..8 {
                                let delay_ms = poll_retry_after
                                    .map(|secs| secs.saturating_mul(1000).clamp(10, 30_000))
                                    .unwrap_or(100);
                                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                                let mut poll = client
                                    .get(&poll_url)
                                    .header(
                                        reqwest::header::ACCEPT,
                                        "application/pkcs7-mime, application/pem-certificate-chain, multipart/mixed",
                                    );
                                poll = auth.apply(poll);
                                let response = match poll.send().await {
                                    Ok(response) => response,
                                    Err(error) => {
                                        return Err(format!("EST 202 poll request failed: {error}"))
                                    }
                                };
                                let next_retry_after = response
                                    .headers()
                                    .get(reqwest::header::RETRY_AFTER)
                                    .and_then(|value| value.to_str().ok())
                                    .and_then(parse_retry_after);
                                let next_location = response
                                    .headers()
                                    .get(reqwest::header::LOCATION)
                                    .and_then(|value| value.to_str().ok())
                                    .map(str::to_string);
                                let (status, content_type, bytes) =
                                    http_response_bytes(response, "EST 202 poll").await?;
                                if status.as_u16() == 202 {
                                    if let Some(next) = next_location {
                                        poll_url =
                                            resolve_est_poll_url(&request_url, &next, config)?;
                                    }
                                    poll_retry_after = next_retry_after.or(poll_retry_after);
                                    continue;
                                }
                                if status.is_success() {
                                    if bytes.is_empty() {
                                        return Err("EST 202 poll response is empty".into());
                                    }
                                    let mut trust = ca_certs.to_vec();
                                    trust.extend(extra_ca_certs.iter().cloned());
                                    let pem = decode_est_payload(&bytes, &content_type, &trust)?;
                                    return Ok(EnrollmentMaterial {
                                        chain_pem: pem,
                                        extra_ca_certs,
                                    });
                                }
                                let retryable = status.is_server_error()
                                    || matches!(status.as_u16(), 408 | 425 | 429);
                                let error = format!("EST 202 poll failed: HTTP {status}");
                                if !retryable {
                                    return Err(error);
                                }
                                poll_retry_after = next_retry_after.or(poll_retry_after);
                            }
                            return Err(
                                "EST enrollment timed out waiting after 202 Accepted".into()
                            );
                        }
                        let retryable =
                            status.is_server_error() || matches!(status.as_u16(), 408 | 425 | 429);
                        let error = format!("EST enrollment failed: HTTP {status}");
                        if !retryable {
                            return Err(error);
                        }
                        error
                    }
                    Err(error) => error,
                }
            }
            Err(error) => format!("EST enrollment request failed: {error}"),
        };
        if attempt >= config.max_retries {
            return Err(retry_reason);
        }
        let delay_ms = (config.retry_backoff.as_millis() as u64)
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
}

fn parse_retry_after(value: &str) -> Option<u64> {
    value.trim().parse::<u64>().ok().or_else(|| {
        // Retry-After HTTP-date form: use a conservative short fallback
        // when the date cannot be represented as a small poll delay.
        let value = value.trim();
        (!value.is_empty()).then_some(1)
    })
}

static NEXT_PKI_BOUNDARY: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

async fn csr_post_request(
    client: &reqwest::Client,
    config: &PkiConfig,
    csr_pem: &[u8],
    auth: &PkiHttpAuth,
    ca_certs: &[X509],
) -> Result<EnrollmentMaterial, String> {
    let url = config.enroll_url.to_string();
    let mut attempt = 0u32;
    loop {
        let request = auth.apply(
            client
                .post(&url)
                .header(reqwest::header::CONTENT_TYPE, "application/pkcs10")
                .header(
                    reqwest::header::ACCEPT,
                    "application/x-pem-file, application/pem-certificate-chain",
                )
                .body(csr_pem.to_vec()),
        );
        let retry_reason = match request.send().await {
            Ok(response) => match http_response_bytes(response, "PKI enrollment").await {
                Ok((status, _, bytes)) => {
                    if status.is_success() {
                        if bytes.is_empty() {
                            return Err("PKI enrollment response is empty".into());
                        }
                        let pem =
                            decode_enrollment_response(&bytes, PkiProtocol::CsrPost, ca_certs)?;
                        return Ok(EnrollmentMaterial {
                            chain_pem: pem,
                            extra_ca_certs: Vec::new(),
                        });
                    }
                    let retryable =
                        status.is_server_error() || matches!(status.as_u16(), 408 | 425 | 429);
                    let error = format!("PKI enrollment failed: HTTP {status}");
                    if !retryable {
                        return Err(error);
                    }
                    error
                }
                Err(error) => error,
            },
            Err(error) => format!("PKI enrollment request failed: {error}"),
        };
        if attempt >= config.max_retries {
            return Err(retry_reason);
        }
        let delay_ms = (config.retry_backoff.as_millis() as u64)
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
}

// ---------------------------------------------------------------------------
// ACME v2 client
// ---------------------------------------------------------------------------

fn b64url(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

fn pad_be_32<const N: usize>(value: &BigNumRef, label: &str) -> Result<[u8; N], String> {
    let bytes = value.to_vec();
    if bytes.len() > N {
        return Err(format!("{label} exceeds {N} bytes"));
    }
    let mut out = [0u8; N];
    out[N - bytes.len()..].copy_from_slice(&bytes);
    Ok(out)
}

fn ec_jwk_and_thumbprint(key: &PKey<Private>) -> Result<(serde_json::Value, String), String> {
    if key.id() != openssl::pkey::Id::EC {
        return Err("ACME account key must be an EC P-256 key".into());
    }
    let ec = key
        .ec_key()
        .map_err(|error| format!("read ACME account key: {error}"))?;
    if ec.group().curve_name() != Some(Nid::X9_62_PRIME256V1) {
        return Err("ACME account key must use P-256".into());
    }
    let mut x = BigNum::new().map_err(|error| format!("create ACME EC x: {error}"))?;
    let mut y = BigNum::new().map_err(|error| format!("create ACME EC y: {error}"))?;
    let mut ctx =
        openssl::bn::BigNumContext::new().map_err(|error| format!("create BN context: {error}"))?;
    ec.public_key()
        .affine_coordinates(ec.group(), &mut x, &mut y, &mut ctx)
        .map_err(|error| format!("read ACME EC coordinates: {error}"))?;
    let x = pad_be_32::<32>(&x, "ACME EC x")?;
    let y = pad_be_32::<32>(&y, "ACME EC y")?;
    let jwk = serde_json::json!({
        "crv": "P-256",
        "kty": "EC",
        "x": b64url(&x),
        "y": b64url(&y),
    });
    let thumbprint_input = format!(
        "{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
        b64url(&x),
        b64url(&y)
    );
    let digest = hash(MessageDigest::sha256(), thumbprint_input.as_bytes())
        .map_err(|error| format!("hash ACME JWK thumbprint: {error}"))?;
    Ok((jwk, b64url(digest.as_ref())))
}

fn acme_es256_sign(key: &PKey<Private>, message: &[u8]) -> Result<String, String> {
    let mut signer = Signer::new(MessageDigest::sha256(), key)
        .map_err(|error| format!("create ACME JWS signer: {error}"))?;
    signer
        .update(message)
        .map_err(|error| format!("sign ACME JWS: {error}"))?;
    let der = signer
        .sign_to_vec()
        .map_err(|error| format!("sign ACME JWS: {error}"))?;
    let sig = openssl::ecdsa::EcdsaSig::from_der(&der)
        .map_err(|error| format!("decode ACME ES256 signature: {error}"))?;
    let r = pad_be_32::<32>(sig.r(), "ACME ES256 r")?;
    let s = pad_be_32::<32>(sig.s(), "ACME ES256 s")?;
    let mut raw = Vec::with_capacity(64);
    raw.extend_from_slice(&r);
    raw.extend_from_slice(&s);
    Ok(b64url(&raw))
}

fn load_or_create_acme_account_key(path: &Path) -> Result<PKey<Private>, String> {
    if path.exists() {
        let bytes = crate::security_config::read_private_key_bytes(path, "PKI ACME account key")?;
        let key = PKey::private_key_from_pem(&bytes)
            .or_else(|_| PKey::private_key_from_der(&bytes))
            .map_err(|error| format!("parse PKI ACME account key {}: {error}", path.display()))?;
        if key.id() != openssl::pkey::Id::EC {
            return Err("PKI ACME account key is not an EC P-256 key".into());
        }
        return Ok(key);
    }
    let key = generate_p256_key()?;
    let pem = key
        .private_key_to_pem_pkcs8()
        .map_err(|error| format!("encode PKI ACME account key: {error}"))?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|error| {
                format!(
                    "create PKI ACME key directory {}: {error}",
                    parent.display()
                )
            })?;
            crate::hardening::verify_private_secret_directory(parent, "PKI ACME account key")?;
        }
    }
    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(mut file) => {
            use std::io::Write;
            let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
            file.write_all(&pem)
                .and_then(|_| file.sync_all())
                .map_err(|error| {
                    format!("write PKI ACME account key {}: {error}", path.display())
                })?;
            Ok(key)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let bytes =
                crate::security_config::read_private_key_bytes(path, "PKI ACME account key")?;
            PKey::private_key_from_pem(&bytes)
                .map_err(|error| format!("parse PKI ACME account key {}: {error}", path.display()))
        }
        Err(error) => Err(format!(
            "create PKI ACME account key {}: {error}",
            path.display()
        )),
    }
}

struct AcmeHttpResponse {
    status: reqwest::StatusCode,
    headers: reqwest::header::HeaderMap,
    body: Vec<u8>,
}

impl AcmeHttpResponse {
    fn json(&self) -> Result<serde_json::Value, String> {
        serde_json::from_slice(&self.body)
            .map_err(|error| format!("parse ACME JSON response: {error}"))
    }
    fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
    }
}

struct AcmeClient<'a> {
    http: &'a reqwest::Client,
    key: &'a PKey<Private>,
    jwk: serde_json::Value,
    kid: Option<String>,
    nonce: Option<String>,
    new_nonce_url: String,
    poll_interval: Duration,
    poll_timeout: Duration,
}

impl<'a> AcmeClient<'a> {
    async fn fetch_nonce(&mut self) -> Result<String, String> {
        let response = self
            .http
            .head(&self.new_nonce_url)
            .send()
            .await
            .map_err(|error| format!("ACME newNonce request failed: {error}"))?;
        let nonce = response
            .headers()
            .get("replay-nonce")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
            .ok_or_else(|| "ACME newNonce response has no Replay-Nonce header".to_string())?;
        Ok(nonce)
    }

    async fn post(
        &mut self,
        url: &str,
        payload: Option<&serde_json::Value>,
        use_jwk: bool,
    ) -> Result<AcmeHttpResponse, String> {
        for attempt in 0..2 {
            let nonce = match self.nonce.take() {
                Some(nonce) => nonce,
                None => self.fetch_nonce().await?,
            };
            let mut protected = serde_json::Map::new();
            protected.insert("alg".into(), serde_json::json!("ES256"));
            protected.insert("nonce".into(), serde_json::json!(nonce));
            protected.insert("url".into(), serde_json::json!(url));
            if use_jwk {
                protected.insert("jwk".into(), self.jwk.clone());
            } else {
                protected.insert(
                    "kid".into(),
                    serde_json::json!(self
                        .kid
                        .clone()
                        .ok_or_else(|| "ACME account kid is not available".to_string())?),
                );
            }
            let protected_b64 = b64url(
                serde_json::to_vec(&serde_json::Value::Object(protected))
                    .map_err(|error| format!("encode ACME protected header: {error}"))?
                    .as_slice(),
            );
            let payload_b64 = match payload {
                Some(value) => b64url(
                    serde_json::to_vec(value)
                        .map_err(|error| format!("encode ACME payload: {error}"))?
                        .as_slice(),
                ),
                None => String::new(),
            };
            let signing_input = format!("{protected_b64}.{payload_b64}");
            let signature = acme_es256_sign(self.key, signing_input.as_bytes())?;
            let request_body = serde_json::json!({
                "protected": protected_b64,
                "payload": payload_b64,
                "signature": signature,
            });
            let response = self
                .http
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, "application/jose+json")
                .body(
                    serde_json::to_vec(&request_body)
                        .map_err(|error| format!("encode ACME JWS body: {error}"))?,
                )
                .send()
                .await
                .map_err(|error| format!("ACME POST {url} failed: {error}"))?;
            let status = response.status();
            let headers = response.headers().clone();
            if let Some(nonce) = headers
                .get("replay-nonce")
                .and_then(|value| value.to_str().ok())
            {
                self.nonce = Some(nonce.to_string());
            }
            let body = response
                .bytes()
                .await
                .map_err(|error| format!("read ACME response from {url}: {error}"))?
                .to_vec();
            if body.len() > MAX_ENROLL_RESPONSE_BYTES {
                return Err("ACME response exceeds maximum size".into());
            }
            let response = AcmeHttpResponse {
                status,
                headers,
                body,
            };
            if attempt == 0
                && status.as_u16() == 400
                && String::from_utf8_lossy(&response.body).contains("badNonce")
            {
                self.nonce = None;
                continue;
            }
            return Ok(response);
        }
        Err("ACME request exhausted badNonce retries".into())
    }

    async fn expect_order_valid(
        &mut self,
        order_url: &str,
        timeout_label: &str,
    ) -> Result<serde_json::Value, String> {
        let deadline = tokio::time::Instant::now() + self.poll_timeout;
        loop {
            let response = self.post(order_url, None, false).await?;
            if !response.status.is_success() {
                return Err(format!(
                    "ACME order poll failed with HTTP {}: {}",
                    response.status,
                    String::from_utf8_lossy(&response.body)
                ));
            }
            let order = response.json()?;
            match order
                .get("status")
                .and_then(|value| value.as_str())
                .unwrap_or("")
            {
                "valid" => return Ok(order),
                "invalid" => {
                    return Err(format!(
                        "{timeout_label} became invalid: {}",
                        String::from_utf8_lossy(&response.body)
                    ))
                }
                _ => {}
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!("{timeout_label} polling timed out"));
            }
            tokio::time::sleep(self.poll_interval).await;
        }
    }
}

struct AcmeHttp01Server {
    tokens: Arc<std::sync::Mutex<HashMap<String, String>>>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl AcmeHttp01Server {
    fn start(listen: &str) -> Result<Self, String> {
        let listener = std::net::TcpListener::bind(listen)
            .map_err(|error| format!("bind ACME http-01 listener {listen}: {error}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|error| format!("configure ACME http-01 listener: {error}"))?;
        let tokens: Arc<std::sync::Mutex<HashMap<String, String>>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let tokens_thread = tokens.clone();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_thread = stop.clone();
        let handle = std::thread::Builder::new()
            .name("qaxon-acme-http01".into())
            .spawn(move || {
                while !stop_thread.load(std::sync::atomic::Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let mut buf = [0u8; 4096];
                            let Ok(n) = std::io::Read::read(&mut stream, &mut buf) else {
                                continue;
                            };
                            let request = String::from_utf8_lossy(&buf[..n]);
                            let first_line = request.lines().next().unwrap_or("");
                            let path = first_line.split_whitespace().nth(1).unwrap_or("");
                            let token = path.strip_prefix("/.well-known/acme-challenge/");
                            let value = token.and_then(|token| {
                                tokens_thread.lock().unwrap().get(token).cloned()
                            });
                            let response = if let Some(value) = value {
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{value}",
                                    value.len()
                                )
                            } else {
                                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                            };
                            use std::io::Write;
                            let _ = stream.write_all(response.as_bytes());
                            let _ = stream.flush();
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            })
            .map_err(|error| format!("spawn ACME http-01 server: {error}"))?;
        Ok(Self {
            tokens,
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for AcmeHttp01Server {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn validate_acme_token(token: &str) -> Result<(), String> {
    if token.is_empty()
        || token.len() > 256
        || !token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err("ACME challenge token contains unsafe characters".into());
    }
    Ok(())
}

fn acme_cleanup_challenge(path: &Path, server: Option<&AcmeHttp01Server>, token: &str) {
    let _ = std::fs::remove_file(path);
    if let Some(server) = server {
        server.tokens.lock().unwrap().remove(token);
    }
}

async fn fetch_acme_directory(
    client: &reqwest::Client,
    config: &PkiConfig,
) -> Result<serde_json::Value, String> {
    let directory_response = client
        .get(config.enroll_url.to_string())
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|error| format!("ACME directory request failed: {error}"))?;
    if !directory_response.status().is_success() {
        return Err(format!(
            "ACME directory request failed: HTTP {}",
            directory_response.status()
        ));
    }
    let directory_bytes = directory_response
        .bytes()
        .await
        .map_err(|error| format!("read ACME directory: {error}"))?;
    if directory_bytes.len() > MAX_ENROLL_RESPONSE_BYTES {
        return Err("ACME directory response is too large".into());
    }
    serde_json::from_slice(&directory_bytes)
        .map_err(|error| format!("parse ACME directory JSON: {error}"))
}

fn acme_directory_url(directory: &serde_json::Value, name: &str) -> Result<String, String> {
    directory
        .get(name)
        .and_then(|value| value.as_str())
        .map(str::to_string)
        .ok_or_else(|| format!("ACME directory is missing '{name}'"))
}

fn write_acme_account_key(path: &Path, key: &PKey<Private>) -> Result<(), String> {
    let pem = key
        .private_key_to_pem_pkcs8()
        .map_err(|error| format!("encode ACME account key: {error}"))?;
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = parent {
        std::fs::create_dir_all(parent).map_err(|error| {
            format!(
                "create ACME account key directory {}: {error}",
                parent.display()
            )
        })?;
        crate::hardening::verify_private_secret_directory(parent, "PKI ACME account key")?;
    }
    let tmp = path.with_extension(format!(
        "acme-key.tmp.{}.{}",
        std::process::id(),
        NEXT_PKI_BOUNDARY.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)
            .map_err(|error| format!("open ACME account key temp {}: {error}", tmp.display()))?;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        if let Err(error) = file.write_all(&pem).and_then(|_| file.sync_all()) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!(
                "write ACME account key temp {}: {error}",
                tmp.display()
            ));
        }
    }
    if let Err(error) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!(
            "install ACME account key {}: {error}",
            path.display()
        ));
    }
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    Ok(())
}

async fn acme_management_operation(
    client: &reqwest::Client,
    config: &PkiConfig,
) -> Result<(), String> {
    let directory = fetch_acme_directory(client, config).await?;
    let new_nonce_url = acme_directory_url(&directory, "newNonce")?;
    let new_account_url = acme_directory_url(&directory, "newAccount")?;
    let account_key = load_or_create_acme_account_key(&config.acme_account_key_file)?;
    let (jwk, _) = ec_jwk_and_thumbprint(&account_key)?;
    let mut acme = AcmeClient {
        http: client,
        key: &account_key,
        jwk: jwk.clone(),
        kid: None,
        nonce: None,
        new_nonce_url,
        poll_interval: config.acme_poll_interval,
        poll_timeout: config.acme_poll_timeout,
    };
    let account_response = acme
        .post(
            &new_account_url,
            Some(&serde_json::json!({"termsOfServiceAgreed": true})),
            true,
        )
        .await?;
    if !account_response.status.is_success() {
        return Err(format!(
            "ACME newAccount failed with HTTP {}: {}",
            account_response.status,
            String::from_utf8_lossy(&account_response.body)
        ));
    }
    let kid = account_response
        .header("location")
        .ok_or_else(|| "ACME newAccount response has no Location header".to_string())?;
    acme.kid = Some(kid.clone());
    match config.acme_operation {
        AcmeOperation::Issue => Err("ACME management operation unexpectedly got issue".into()),
        AcmeOperation::Rollover => {
            let key_change_url = acme_directory_url(&directory, "keyChange")?;
            let new_key = generate_p256_key()?;
            let (new_jwk, _) = ec_jwk_and_thumbprint(&new_key)?;
            let inner_protected = b64url(
                serde_json::to_vec(&serde_json::json!({
                    "alg": "ES256",
                    "jwk": new_jwk,
                    "url": key_change_url,
                }))
                .map_err(|error| format!("encode ACME keyChange protected header: {error}"))?
                .as_slice(),
            );
            let inner_payload = b64url(
                serde_json::to_vec(&serde_json::json!({
                    "account": kid,
                    "oldKey": jwk,
                }))
                .map_err(|error| format!("encode ACME keyChange payload: {error}"))?
                .as_slice(),
            );
            let signing_input = format!("{inner_protected}.{inner_payload}");
            let signature = acme_es256_sign(&new_key, signing_input.as_bytes())?;
            let inner_jws = serde_json::json!({
                "protected": inner_protected,
                "payload": inner_payload,
                "signature": signature,
            });
            let response = acme.post(&key_change_url, Some(&inner_jws), false).await?;
            if !response.status.is_success() {
                return Err(format!(
                    "ACME keyChange failed with HTTP {}: {}",
                    response.status,
                    String::from_utf8_lossy(&response.body)
                ));
            }
            write_acme_account_key(&config.acme_account_key_file, &new_key)?;
            Ok(())
        }
        AcmeOperation::Deactivate => {
            let response = acme
                .post(
                    &kid,
                    Some(&serde_json::json!({"status": "deactivated"})),
                    false,
                )
                .await?;
            if !response.status.is_success() {
                return Err(format!(
                    "ACME account deactivation failed with HTTP {}: {}",
                    response.status,
                    String::from_utf8_lossy(&response.body)
                ));
            }
            Ok(())
        }
        AcmeOperation::Revoke => {
            let pem = std::fs::read(&config.cert_file).map_err(|error| {
                format!(
                    "read certificate to revoke {}: {error}",
                    config.cert_file.display()
                )
            })?;
            let certs = X509::stack_from_pem(&pem)
                .map_err(|error| format!("parse certificate to revoke: {error}"))?;
            let cert = certs
                .first()
                .ok_or_else(|| "certificate to revoke contains no certificates".to_string())?;
            let der = cert
                .to_der()
                .map_err(|error| format!("encode certificate to revoke: {error}"))?;
            let mut payload = serde_json::json!({"certificate": b64url(&der)});
            if let Some(reason) = config.acme_revoke_reason {
                payload["reason"] = serde_json::json!(reason);
            }
            let revoke_url = acme_directory_url(&directory, "revokeCert")?;
            let response = acme.post(&revoke_url, Some(&payload), false).await?;
            if !response.status.is_success() {
                return Err(format!(
                    "ACME certificate revocation failed with HTTP {}: {}",
                    response.status,
                    String::from_utf8_lossy(&response.body)
                ));
            }
            Ok(())
        }
    }
}

fn acme_management_from_env(config: &PkiConfig) -> Result<(), String> {
    let ca_pem = pki_trust_pem(config)?;
    let identity_pem = match (&config.client_cert_file, &config.client_key_file) {
        (Some(cert_path), Some(key_path)) => {
            let mut cert = std::fs::read(cert_path).map_err(|error| {
                format!(
                    "read PKI client certificate {}: {error}",
                    cert_path.display()
                )
            })?;
            let key = crate::security_config::read_private_key_bytes(key_path, "PKI client key")?;
            if !cert.ends_with(b"\n") {
                cert.push(b'\n');
            }
            cert.extend_from_slice(&key);
            Some(cert)
        }
        _ => None,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("create ACME management runtime: {error}"))?;
    runtime.block_on(async move {
        let mut builder = reqwest::Client::builder()
            .timeout(config.timeout)
            .connect_timeout(config.timeout.min(Duration::from_secs(3)))
            .redirect(reqwest::redirect::Policy::none());
        for cert in reqwest::Certificate::from_pem_bundle(&ca_pem)
            .map_err(|error| format!("load PKI CA for ACME HTTP client: {error}"))?
        {
            builder = builder.add_root_certificate(cert);
        }
        if let Some(identity_pem) = identity_pem {
            let identity = reqwest::Identity::from_pem(&identity_pem)
                .map_err(|error| format!("invalid ACME client identity: {error}"))?;
            builder = builder.identity(identity);
        }
        let client = builder
            .build()
            .map_err(|error| format!("create ACME HTTP client: {error}"))?;
        acme_management_operation(&client, config).await
    })
}

async fn acme_request(
    client: &reqwest::Client,
    config: &PkiConfig,
    csr_der: &[u8],
) -> Result<EnrollmentMaterial, String> {
    let directory = fetch_acme_directory(client, config).await?;
    let new_nonce_url = acme_directory_url(&directory, "newNonce")?;
    let new_account_url = acme_directory_url(&directory, "newAccount")?;
    let new_order_url = acme_directory_url(&directory, "newOrder")?;
    let account_key = load_or_create_acme_account_key(&config.acme_account_key_file)?;
    let (jwk, thumbprint) = ec_jwk_and_thumbprint(&account_key)?;
    let mut acme = AcmeClient {
        http: client,
        key: &account_key,
        jwk: jwk.clone(),
        kid: None,
        nonce: None,
        new_nonce_url,
        poll_interval: config.acme_poll_interval,
        poll_timeout: config.acme_poll_timeout,
    };
    let mut account_payload = serde_json::json!({
        "termsOfServiceAgreed": true,
    });
    if let Some(email) = &config.acme_contact_email {
        account_payload["contact"] = serde_json::json!([format!("mailto:{email}")]);
    }
    if let (Some(kid), Some(hmac_path)) = (
        config.acme_eab_kid.as_deref(),
        config.acme_eab_hmac_file.as_deref(),
    ) {
        let hmac_bytes = read_token(hmac_path)?;
        let hmac_key = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(
                hmac_bytes
                    .iter()
                    .copied()
                    .filter(|byte| !byte.is_ascii_whitespace())
                    .collect::<Vec<u8>>(),
            )
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(&hmac_bytes))
            .map_err(|error| format!("decode ACME EAB HMAC key: {error}"))?;
        let eab_protected = b64url(
            serde_json::to_vec(&serde_json::json!({
                "alg": "HS256",
                "kid": kid,
                "url": new_account_url,
            }))
            .map_err(|error| format!("encode ACME EAB protected header: {error}"))?
            .as_slice(),
        );
        let eab_payload = b64url(
            serde_json::to_vec(&jwk)
                .map_err(|error| format!("encode ACME EAB payload: {error}"))?
                .as_slice(),
        );
        let signing_input = format!("{eab_protected}.{eab_payload}");
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &hmac_key);
        let tag = ring::hmac::sign(&key, signing_input.as_bytes());
        account_payload["externalAccountBinding"] = serde_json::json!({
            "protected": eab_protected,
            "payload": eab_payload,
            "signature": b64url(tag.as_ref()),
        });
    }
    let account_response = acme
        .post(&new_account_url, Some(&account_payload), true)
        .await?;
    if !account_response.status.is_success() {
        return Err(format!(
            "ACME newAccount failed with HTTP {}: {}",
            account_response.status,
            String::from_utf8_lossy(&account_response.body)
        ));
    }
    acme.kid = Some(
        account_response
            .header("location")
            .ok_or_else(|| "ACME newAccount response has no Location header".to_string())?,
    );
    let mut identifiers = Vec::new();
    for dns in &config.san_dns {
        if dns.starts_with('/') || dns.is_empty() {
            return Err(format!(
                "ACME requires a DNS SAN, but QAXON_PKI_SAN_DNS contains '{dns}'"
            ));
        }
        identifiers.push(serde_json::json!({"type": "dns", "value": dns}));
    }
    for ip in &config.san_ips {
        identifiers.push(serde_json::json!({"type": "ip", "value": ip.to_string()}));
    }
    if identifiers.is_empty() {
        return Err("ACME enrollment requires at least one SAN DNS name or IP".into());
    }
    let order_payload = serde_json::json!({ "identifiers": identifiers });
    let order_response = acme
        .post(&new_order_url, Some(&order_payload), false)
        .await?;
    if !order_response.status.is_success() {
        return Err(format!(
            "ACME newOrder failed with HTTP {}: {}",
            order_response.status,
            String::from_utf8_lossy(&order_response.body)
        ));
    }
    let order_url = order_response
        .header("location")
        .ok_or_else(|| "ACME newOrder response has no Location header".to_string())?;
    let mut order = order_response.json()?;
    let http01_server = match config.acme_http01_listen.as_deref() {
        Some(listen) => Some(AcmeHttp01Server::start(listen)?),
        None => None,
    };
    if let Some(challenge_dir) = config.acme_challenge_dir.as_deref() {
        std::fs::create_dir_all(challenge_dir).map_err(|error| {
            format!(
                "create ACME challenge directory {}: {error}",
                challenge_dir.display()
            )
        })?;
        crate::hardening::verify_owned_nonwritable_directory(challenge_dir, "ACME challenge")?;
    }
    let authorizations = order
        .get("authorizations")
        .and_then(|value| value.as_array())
        .cloned()
        .ok_or_else(|| "ACME order has no authorizations".to_string())?;
    for authz in authorizations {
        let authz_url = authz
            .as_str()
            .ok_or_else(|| "ACME authorization URL is not a string".to_string())?
            .to_string();
        let authz_response = acme.post(&authz_url, None, false).await?;
        if !authz_response.status.is_success() {
            return Err(format!(
                "ACME authorization fetch failed with HTTP {}: {}",
                authz_response.status,
                String::from_utf8_lossy(&authz_response.body)
            ));
        }
        let authz_json = authz_response.json()?;
        if authz_json.get("status").and_then(|value| value.as_str()) == Some("valid") {
            continue;
        }
        if authz_json.get("status").and_then(|value| value.as_str()) != Some("pending") {
            return Err(format!(
                "ACME authorization is not pending/valid: {}",
                String::from_utf8_lossy(&authz_response.body)
            ));
        }
        let challenges = authz_json
            .get("challenges")
            .and_then(|value| value.as_array())
            .cloned()
            .ok_or_else(|| "ACME authorization has no challenges".to_string())?;
        let challenge = challenges
            .iter()
            .find(|challenge| challenge.get("type").and_then(|v| v.as_str()) == Some("http-01"))
            .ok_or_else(|| "ACME authorization offers no http-01 challenge".to_string())?;
        let token = challenge
            .get("token")
            .and_then(|value| value.as_str())
            .ok_or_else(|| "ACME http-01 challenge has no token".to_string())?
            .to_string();
        validate_acme_token(&token)?;
        let challenge_url = challenge
            .get("url")
            .and_then(|value| value.as_str())
            .ok_or_else(|| "ACME http-01 challenge has no URL".to_string())?
            .to_string();
        let key_authorization = format!("{token}.{}", thumbprint);
        let mut challenge_file: Option<PathBuf> = None;
        if let Some(dir) = config.acme_challenge_dir.as_deref() {
            let path = dir.join(&token);
            let _ = std::fs::remove_file(&path);
            std::fs::write(&path, key_authorization.as_bytes()).map_err(|error| {
                format!("write ACME challenge file {}: {error}", path.display())
            })?;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644));
            challenge_file = Some(path);
        }
        if let Some(server) = http01_server.as_ref() {
            server
                .tokens
                .lock()
                .unwrap()
                .insert(token.clone(), key_authorization);
        }
        let challenge_response = acme
            .post(&challenge_url, Some(&serde_json::json!({})), false)
            .await?;
        if !challenge_response.status.is_success() {
            if let Some(path) = challenge_file.as_deref() {
                acme_cleanup_challenge(path, http01_server.as_ref(), &token);
            }
            return Err(format!(
                "ACME http-01 challenge trigger failed with HTTP {}: {}",
                challenge_response.status,
                String::from_utf8_lossy(&challenge_response.body)
            ));
        }
        let deadline = tokio::time::Instant::now() + acme.poll_timeout;
        loop {
            let poll = acme.post(&authz_url, None, false).await?;
            if !poll.status.is_success() {
                if let Some(path) = challenge_file.as_deref() {
                    acme_cleanup_challenge(path, http01_server.as_ref(), &token);
                }
                return Err(format!(
                    "ACME authorization poll failed with HTTP {}",
                    poll.status
                ));
            }
            let status = poll
                .json()?
                .get("status")
                .and_then(|value| value.as_str())
                .unwrap_or("")
                .to_string();
            if status == "valid" {
                break;
            }
            if status == "invalid" {
                if let Some(path) = challenge_file.as_deref() {
                    acme_cleanup_challenge(path, http01_server.as_ref(), &token);
                }
                return Err(format!(
                    "ACME http-01 challenge failed: {}",
                    String::from_utf8_lossy(&poll.body)
                ));
            }
            if tokio::time::Instant::now() >= deadline {
                if let Some(path) = challenge_file.as_deref() {
                    acme_cleanup_challenge(path, http01_server.as_ref(), &token);
                }
                return Err("ACME authorization polling timed out".into());
            }
            tokio::time::sleep(acme.poll_interval).await;
        }
        if let Some(path) = challenge_file.as_deref() {
            acme_cleanup_challenge(path, http01_server.as_ref(), &token);
        }
    }
    if order.get("status").and_then(|value| value.as_str()) != Some("valid") {
        let finalize_url = order
            .get("finalize")
            .and_then(|value| value.as_str())
            .ok_or_else(|| "ACME order has no finalize URL".to_string())?
            .to_string();
        let finalize_response = acme
            .post(
                &finalize_url,
                Some(&serde_json::json!({ "csr": b64url(csr_der) })),
                false,
            )
            .await?;
        if !finalize_response.status.is_success() {
            return Err(format!(
                "ACME finalize failed with HTTP {}: {}",
                finalize_response.status,
                String::from_utf8_lossy(&finalize_response.body)
            ));
        }
        order = acme.expect_order_valid(&order_url, "ACME order").await?;
    }
    let certificate_url = order
        .get("certificate")
        .and_then(|value| value.as_str())
        .ok_or_else(|| "ACME order has no certificate URL after finalize".to_string())?
        .to_string();
    let cert_response = acme.post(&certificate_url, None, false).await?;
    if !cert_response.status.is_success() {
        return Err(format!(
            "ACME certificate download failed with HTTP {}: {}",
            cert_response.status,
            String::from_utf8_lossy(&cert_response.body)
        ));
    }
    let chain_pem = cert_response.body;
    if !chain_pem
        .windows(b"-----BEGIN CERTIFICATE".len())
        .any(|window| window == b"-----BEGIN CERTIFICATE")
    {
        return Err("ACME certificate response is not a PEM certificate chain".into());
    }
    Ok(EnrollmentMaterial {
        chain_pem,
        extra_ca_certs: Vec::new(),
    })
}

// ---------------------------------------------------------------------------
// SCEP (RFC 8894) client
// ---------------------------------------------------------------------------

fn random_bytes(length: usize) -> Result<Vec<u8>, String> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = vec![0u8; length];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "generate random bytes failed".to_string())?;
    Ok(bytes)
}

fn hex_string(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn build_scep_requester_cert(key: &PKey<Private>, config: &PkiConfig) -> Result<X509, String> {
    let mut name =
        X509NameBuilder::new().map_err(|error| format!("create SCEP requester name: {error}"))?;
    name.append_entry_by_text("CN", &config.subject_cn)
        .map_err(|error| format!("set SCEP requester CN: {error}"))?;
    let name = name.build();
    let serial_value = (current_unix_secs().max(0) as u32)
        .wrapping_add(std::process::id().wrapping_mul(2654435761))
        | 1;
    let serial = BigNum::from_u32(serial_value)
        .and_then(|bn| bn.to_asn1_integer())
        .map_err(|error| format!("SCEP requester serial: {error}"))?;
    let now = current_unix_secs();
    let mut builder =
        X509Builder::new().map_err(|error| format!("SCEP requester builder: {error}"))?;
    builder
        .set_version(2)
        .map_err(|error| format!("SCEP requester version: {error}"))?;
    builder
        .set_serial_number(&serial)
        .map_err(|error| format!("SCEP requester serial: {error}"))?;
    builder
        .set_subject_name(&name)
        .map_err(|error| format!("SCEP requester subject: {error}"))?;
    builder
        .set_issuer_name(&name)
        .map_err(|error| format!("SCEP requester issuer: {error}"))?;
    builder
        .set_pubkey(key)
        .map_err(|error| format!("SCEP requester key: {error}"))?;
    let not_before =
        Asn1Time::from_unix(now - 60).map_err(|error| format!("SCEP notBefore: {error}"))?;
    let not_after = Asn1Time::from_unix(now + 365 * 86_400)
        .map_err(|error| format!("SCEP notAfter: {error}"))?;
    builder
        .set_not_before(&not_before)
        .map_err(|error| format!("SCEP notBefore: {error}"))?;
    builder
        .set_not_after(&not_after)
        .map_err(|error| format!("SCEP notAfter: {error}"))?;
    let bc = BasicConstraints::new()
        .build()
        .map_err(|error| format!("SCEP basic constraints: {error}"))?;
    builder
        .append_extension(bc)
        .map_err(|error| format!("SCEP basic constraints: {error}"))?;
    let ku = KeyUsage::new()
        .critical()
        .digital_signature()
        .key_encipherment()
        .build()
        .map_err(|error| format!("SCEP key usage: {error}"))?;
    builder
        .append_extension(ku)
        .map_err(|error| format!("SCEP key usage: {error}"))?;
    builder
        .sign(key, MessageDigest::sha256())
        .map_err(|error| format!("sign SCEP requester cert: {error}"))?;
    Ok(builder.build())
}

fn scep_attribute(oid: &str, value: Vec<u8>) -> Result<Vec<u8>, String> {
    Ok(pki_der_sequence(&[
        &pki_der_oid(oid)?,
        &pki_der_tlv(0x31, &value),
    ]))
}

const OID_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const OID_DATA: &str = "1.2.840.113549.1.7.1";
const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";

fn parse_scep_signed_attributes(cms_der: &[u8]) -> Result<HashMap<String, Vec<Vec<u8>>>, String> {
    use crate::der::{read_exact_tlv, read_tlv};
    let outer = read_exact_tlv(cms_der, 0x30, "PKCS#7 ContentInfo")?;
    let mut pos = 0;
    let content_type = read_tlv(outer.content, &mut pos, "ContentInfo type")?;
    if content_type.tag != 0x06
        || !crate::der::oid_content(OID_SIGNED_DATA)
            .is_ok_and(|expected| expected == content_type.content)
    {
        return Err("SCEP response is not SignedData".into());
    }
    let wrapper = read_tlv(outer.content, &mut pos, "ContentInfo content")?;
    if wrapper.tag != 0xa0 || pos != outer.content.len() {
        return Err("invalid SCEP ContentInfo wrapper".into());
    }
    let signed_data = read_exact_tlv(wrapper.content, 0x30, "SCEP SignedData")?;
    let mut sdp = 0;
    let _version = read_tlv(signed_data.content, &mut sdp, "SignedData version")?;
    let _digest_algs = read_tlv(signed_data.content, &mut sdp, "SignedData digestAlgorithms")?;
    let _encap = read_tlv(signed_data.content, &mut sdp, "SignedData encapContentInfo")?;
    if sdp < signed_data.content.len() && signed_data.content[sdp] == 0xa0 {
        let _certs = read_tlv(signed_data.content, &mut sdp, "SignedData certificates")?;
    }
    if sdp < signed_data.content.len() && signed_data.content[sdp] == 0xa1 {
        let _crls = read_tlv(signed_data.content, &mut sdp, "SignedData crls")?;
    }
    let signer_infos = read_tlv(signed_data.content, &mut sdp, "SignedData signerInfos")?;
    if signer_infos.tag != 0x31 || sdp != signed_data.content.len() {
        return Err("invalid SCEP signerInfos".into());
    }
    let mut sip = 0;
    let signer_info = read_tlv(signer_infos.content, &mut sip, "SignerInfo")?;
    if signer_info.tag != 0x30 {
        return Err("invalid SCEP SignerInfo".into());
    }
    let mut sp = 0;
    let _version = read_tlv(signer_info.content, &mut sp, "SignerInfo version")?;
    let _sid = read_tlv(signer_info.content, &mut sp, "SignerInfo sid")?;
    let _digest = read_tlv(signer_info.content, &mut sp, "SignerInfo digestAlgorithm")?;
    let signed_attrs = read_tlv(signer_info.content, &mut sp, "SignerInfo signedAttrs")?;
    if signed_attrs.tag != 0xa0 {
        return Err("SCEP SignerInfo has no signedAttrs".into());
    }
    let mut attrs: HashMap<String, Vec<Vec<u8>>> = HashMap::new();
    let mut ap = 0;
    while ap < signed_attrs.content.len() {
        let attr = read_tlv(signed_attrs.content, &mut ap, "SCEP attribute")?;
        if attr.tag != 0x30 {
            return Err("invalid SCEP signed attribute tag".into());
        }
        let mut xp = 0;
        let oid = read_tlv(attr.content, &mut xp, "SCEP attribute OID")?;
        if oid.tag != 0x06 {
            return Err("invalid SCEP attribute OID".into());
        }
        let oid_text = crate::pq_x509::oid_to_string_public(oid.content)
            .ok_or_else(|| "invalid SCEP attribute OID encoding".to_string())?;
        let values = read_tlv(attr.content, &mut xp, "SCEP attribute values")?;
        if values.tag != 0x31 || xp != attr.content.len() {
            return Err("invalid SCEP attribute values SET".into());
        }
        let mut vp = 0;
        let mut parsed_values = Vec::new();
        while vp < values.content.len() {
            let value = read_tlv(values.content, &mut vp, "SCEP attribute value")?;
            parsed_values.push(value.content.to_vec());
        }
        attrs.entry(oid_text).or_default().extend(parsed_values);
    }
    let _ = sip;
    Ok(attrs)
}

fn build_scep_signed_data(
    cert_der: &[u8],
    key: &PKey<Private>,
    content: &[u8],
    extra_attributes: &[Vec<u8>],
) -> Result<Vec<u8>, String> {
    let cert_fields = crate::pq_x509::parse_certificate(cert_der)
        .map_err(|error| format!("parse SCEP requester certificate: {error}"))?;
    let digest = hash(MessageDigest::sha256(), content)
        .map_err(|error| format!("hash SCEP signed content: {error}"))?;
    let sha256_alg = pki_der_sequence(&[&pki_der_oid(OID_SHA256)?]);
    let attr_content_type = pki_der_sequence(&[
        &pki_der_oid(OID_CONTENT_TYPE)?,
        &pki_der_tlv(0x31, &pki_der_oid(OID_DATA)?),
    ]);
    let attr_message_digest = pki_der_sequence(&[
        &pki_der_oid(OID_MESSAGE_DIGEST)?,
        &pki_der_tlv(0x31, &pki_der_tlv(0x04, digest.as_ref())),
    ]);
    let mut attrs_content = Vec::new();
    attrs_content.extend_from_slice(&attr_content_type);
    attrs_content.extend_from_slice(&attr_message_digest);
    for attribute in extra_attributes {
        attrs_content.extend_from_slice(attribute);
    }
    let signed_attrs_set = pki_der_tlv(0x31, &attrs_content);
    let (signature, ecdsa_alg) = match key.id() {
        openssl::pkey::Id::EC => (
            sign_with_digest(key, &signed_attrs_set, MessageDigest::sha256())?,
            pki_der_sequence(&[&pki_der_oid(OID_ECDSA_SHA256)?]),
        ),
        openssl::pkey::Id::RSA => (
            sign_with_digest(key, &signed_attrs_set, MessageDigest::sha256())?,
            pki_der_sequence(&[&pki_der_oid(OID_RSA_SHA256)?, &pki_der_tlv(0x05, &[])]),
        ),
        openssl::pkey::Id::ED25519 => {
            let mut signer = Signer::new_without_digest(key)
                .map_err(|error| format!("create SCEP Ed25519 signer: {error}"))?;
            (
                signer
                    .sign_oneshot_to_vec(&signed_attrs_set)
                    .map_err(|error| format!("sign SCEP request with Ed25519: {error}"))?,
                pki_der_sequence(&[&pki_der_oid(OID_ED25519)?]),
            )
        }
        other => return Err(format!("unsupported SCEP signing key type {other:?}")),
    };
    let content_octet = pki_der_tlv(0x04, content);
    let encap = pki_der_sequence(&[&pki_der_oid(OID_DATA)?, &pki_der_tlv(0xa0, &content_octet)]);
    let digest_set = pki_der_tlv(0x31, &sha256_alg);
    let certs = pki_der_tlv(0xa0, cert_der);
    let issuer_and_serial = pki_der_sequence(&[&cert_fields.issuer_raw, &cert_fields.serial_raw]);
    let version_integer = crate::der::encode_integer_u64(1);
    let signer_info = pki_der_sequence(&[
        &version_integer,
        &issuer_and_serial,
        &sha256_alg,
        &pki_der_tlv(0xa0, &attrs_content),
        &ecdsa_alg,
        &pki_der_tlv(0x04, &signature),
    ]);
    let signer_infos = pki_der_tlv(0x31, &signer_info);
    let signed_data =
        pki_der_sequence(&[&version_integer, &digest_set, &encap, &certs, &signer_infos]);
    Ok(pki_der_sequence(&[
        &pki_der_oid(OID_SIGNED_DATA)?,
        &pki_der_tlv(0xa0, &signed_data),
    ]))
}

fn encrypt_scep_message(recipient_cert: &X509, signed_der: &[u8]) -> Result<Vec<u8>, String> {
    let mut recipients =
        Stack::new().map_err(|error| format!("create SCEP recipient stack: {error}"))?;
    recipients
        .push(recipient_cert.clone())
        .map_err(|error| format!("push SCEP recipient cert: {error}"))?;
    let enveloped = CmsContentInfo::encrypt(
        &recipients,
        signed_der,
        Cipher::aes_256_cbc(),
        CMSOptions::BINARY,
    )
    .map_err(|error| {
        format!(
            "SCEP encrypt request to CA/RA certificate (RSA key transport or ECDH CMS key agreement): {error}"
        )
    })?;
    enveloped
        .to_der()
        .map_err(|error| format!("encode SCEP PKI message: {error}"))
}

fn decrypt_scep_envelope(
    bytes: &[u8],
    requester_key: &PKey<Private>,
    requester_cert: &X509,
) -> Result<Vec<u8>, String> {
    if let Ok(outer) = Pkcs7::from_der(bytes) {
        if outer.signed().is_some() {
            return Ok(bytes.to_vec());
        }
        if let Ok(decrypted) = outer.decrypt(requester_key, requester_cert, Pkcs7Flags::empty()) {
            return Ok(decrypted);
        }
    }
    let cms = CmsContentInfo::from_der(bytes)
        .map_err(|error| format!("parse SCEP CMS EnvelopedData or SignedData response: {error}"))?;
    cms.decrypt(requester_key, requester_cert)
        .map_err(|error| format!("decrypt SCEP enveloped response with requester key: {error}"))
}

fn extract_scep_signed_crls(signed_der: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    use crate::der::{read_exact_tlv, read_tlv};
    let outer = read_exact_tlv(signed_der, 0x30, "PKCS#7 ContentInfo")?;
    let mut pos = 0;
    let _content_type = read_tlv(outer.content, &mut pos, "ContentInfo type")?;
    let wrapper = read_tlv(outer.content, &mut pos, "ContentInfo content")?;
    if wrapper.tag != 0xa0 || pos != outer.content.len() {
        return Err("invalid SCEP ContentInfo wrapper".into());
    }
    let signed_data = read_exact_tlv(wrapper.content, 0x30, "SCEP SignedData")?;
    let mut sdp = 0;
    let _version = read_tlv(signed_data.content, &mut sdp, "SignedData version")?;
    let _digest_algs = read_tlv(signed_data.content, &mut sdp, "SignedData digestAlgorithms")?;
    let _encap = read_tlv(signed_data.content, &mut sdp, "SignedData encapContentInfo")?;
    if sdp < signed_data.content.len() && signed_data.content[sdp] == 0xa0 {
        let _certs = read_tlv(signed_data.content, &mut sdp, "SignedData certificates")?;
    }
    let mut crls = Vec::new();
    if sdp < signed_data.content.len() && signed_data.content[sdp] == 0xa1 {
        let wrapper = read_tlv(signed_data.content, &mut sdp, "SignedData crls")?;
        let mut cp = 0;
        while cp < wrapper.content.len() {
            let crl = read_tlv(wrapper.content, &mut cp, "SCEP CRL")?;
            crls.push(crl.raw.to_vec());
        }
    }
    Ok(crls)
}

fn required_scep_attribute(
    attrs: &HashMap<String, Vec<Vec<u8>>>,
    oid: &str,
    name: &str,
) -> Result<String, String> {
    let values = attrs
        .get(oid)
        .ok_or_else(|| format!("SCEP CertRep is missing required {name} signed attribute"))?;
    let value = values
        .first()
        .ok_or_else(|| format!("SCEP CertRep {name} signed attribute has no value"))?;
    let text = std::str::from_utf8(value)
        .map_err(|_| format!("SCEP CertRep {name} is not UTF-8"))?
        .trim()
        .to_string();
    if text.is_empty() {
        return Err(format!("SCEP CertRep {name} is empty"));
    }
    Ok(text)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScepCertRepStatus {
    Success,
    Pending,
}

struct VerifiedScepCertRep {
    status: ScepCertRepStatus,
    certificates: Vec<X509>,
    crls: Vec<Vec<u8>>,
}

#[allow(clippy::too_many_arguments)]
fn verify_scep_certrep(
    bytes: &[u8],
    requester_key: &PKey<Private>,
    requester_cert: &X509,
    sender_nonce: &[u8],
    transaction_id: &str,
    trust: &[X509],
    label: &str,
) -> Result<VerifiedScepCertRep, String> {
    if bytes.len() > MAX_PKI_CERT_BYTES {
        return Err("SCEP response is too large".into());
    }
    let signed_der = decrypt_scep_envelope(bytes, requester_key, requester_cert)?;
    let signed = Pkcs7::from_der(&signed_der)
        .map_err(|error| format!("parse SCEP signed response: {error}"))?;
    let response_certs = signed
        .signed()
        .and_then(|signed_ref| signed_ref.certificates());
    let certificates: Vec<X509> = response_certs
        .map(|certs| certs.iter().map(|cert| cert.to_owned()).collect())
        .unwrap_or_default();
    let mut signer_pool =
        Stack::new().map_err(|error| format!("create SCEP signer pool: {error}"))?;
    for cert in &certificates {
        signer_pool
            .push(cert.clone())
            .map_err(|error| format!("push SCEP response certificate: {error}"))?;
    }
    for cert in trust {
        signer_pool
            .push(cert.clone())
            .map_err(|error| format!("push SCEP trust certificate: {error}"))?;
    }
    verify_pkcs7_signers(&signed, &signer_pool, trust, label)?;
    let attrs = parse_scep_signed_attributes(&signed_der)
        .map_err(|error| format!("parse SCEP CertRep attributes: {error}"))?;
    let message_type = required_scep_attribute(&attrs, SCEP_OID_MESSAGE_TYPE, "messageType")?;
    if message_type != SCEP_MSG_CERTREP {
        return Err(format!(
            "SCEP CertRep messageType is '{message_type}', expected '3'"
        ));
    }
    let pki_status = required_scep_attribute(&attrs, SCEP_OID_PKI_STATUS, "pkiStatus")?;
    let recipient_nonce = attrs
        .get(SCEP_OID_RECIPIENT_NONCE)
        .and_then(|values| values.first())
        .ok_or_else(|| {
            "SCEP CertRep is missing required recipientNonce signed attribute".to_string()
        })?;
    if recipient_nonce.as_slice() != sender_nonce {
        return Err("SCEP CertRep recipientNonce does not match request nonce".into());
    }
    let transaction_id_attr =
        required_scep_attribute(&attrs, SCEP_OID_TRANSACTION_ID, "transactionID")?;
    if transaction_id_attr != transaction_id {
        return Err("SCEP CertRep transactionID does not match request".into());
    }
    match pki_status.as_str() {
        "0" => {}
        "3" => {
            return Ok(VerifiedScepCertRep {
                status: ScepCertRepStatus::Pending,
                certificates,
                crls: Vec::new(),
            })
        }
        "2" => {
            let fail_info = required_scep_attribute(&attrs, SCEP_OID_FAIL_INFO, "failInfo")?;
            let detail = attrs
                .get("2.16.840.1.113733.1.9.4.1")
                .and_then(|values| values.first())
                .map(|value| String::from_utf8_lossy(value).trim().to_string())
                .unwrap_or_default();
            return Err(format!(
                "SCEP CertRep failure (failInfo={fail_info}{})",
                if detail.is_empty() {
                    String::new()
                } else {
                    format!(", {detail}")
                }
            ));
        }
        other => return Err(format!("SCEP CertRep has unsupported pkiStatus '{other}'")),
    }
    let crls = extract_scep_signed_crls(&signed_der)?;
    Ok(VerifiedScepCertRep {
        status: ScepCertRepStatus::Success,
        certificates,
        crls,
    })
}

fn build_scep_cert_poll_data(ca_cert: &X509, requester_cert: &X509) -> Result<Vec<u8>, String> {
    let issuer = ca_cert
        .subject_name()
        .to_der()
        .map_err(|error| format!("encode SCEP CA subject: {error}"))?;
    let subject = requester_cert
        .subject_name()
        .to_der()
        .map_err(|error| format!("encode SCEP requester subject: {error}"))?;
    Ok(pki_der_sequence(&[&issuer, &subject]))
}

fn scep_signature_attributes(
    message_type: &str,
    transaction_id: &str,
    sender_nonce: &[u8],
) -> Result<Vec<Vec<u8>>, String> {
    Ok(vec![
        scep_attribute(
            SCEP_OID_MESSAGE_TYPE,
            pki_der_tlv(0x13, message_type.as_bytes()),
        )?,
        scep_attribute(
            SCEP_OID_TRANSACTION_ID,
            pki_der_tlv(0x13, transaction_id.as_bytes()),
        )?,
        scep_attribute(SCEP_OID_SENDER_NONCE, pki_der_tlv(0x04, sender_nonce))?,
    ])
}

#[allow(clippy::too_many_arguments)]
async fn post_scep_message(
    client: &reqwest::Client,
    profile: &PkiHttpAuth,
    base_url: &reqwest::Url,
    request_body: &[u8],
    config: &PkiConfig,
    requester_key: &PKey<Private>,
    requester_cert: &X509,
    sender_nonce: &[u8],
    transaction_id: &str,
    trust: &[X509],
) -> Result<VerifiedScepCertRep, String> {
    let mut attempt = 0u32;
    loop {
        let request = profile.apply(
            client
                .post(base_url.as_str())
                .header(reqwest::header::CONTENT_TYPE, "application/x-pki-message")
                .header(reqwest::header::ACCEPT, "application/x-pki-message")
                .body(request_body.to_vec()),
        );
        let retry_reason = match request.send().await {
            Ok(response) => match http_response_bytes(response, "SCEP operation").await {
                Ok((status, _, bytes)) => {
                    if status.is_success() {
                        if bytes.is_empty() {
                            return Err("SCEP response is empty".into());
                        }
                        return verify_scep_certrep(
                            &bytes,
                            requester_key,
                            requester_cert,
                            sender_nonce,
                            transaction_id,
                            trust,
                            "SCEP CertRep",
                        );
                    }
                    let retryable =
                        status.is_server_error() || matches!(status.as_u16(), 408 | 425 | 429);
                    let error = format!("SCEP operation failed: HTTP {status}");
                    if !retryable {
                        return Err(error);
                    }
                    error
                }
                Err(error) => error,
            },
            Err(error) => format!("SCEP operation request failed: {error}"),
        };
        if attempt >= config.max_retries {
            return Err(retry_reason);
        }
        let delay_ms = (config.retry_backoff.as_millis() as u64)
            .saturating_mul(1u64 << attempt.min(10))
            .min(30_000);
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        attempt += 1;
    }
}

fn request_certificate(
    config: &PkiConfig,
    csr_der: &[u8],
    csr_pem: &[u8],
    renewal: bool,
    requester_key: Option<&EnrollmentKey>,
) -> Result<EnrollmentMaterial, String> {
    let ca_pem = pki_trust_pem(config)?;
    let token = match &config.token_file {
        Some(path) => Some(read_token(path)?),
        None => None,
    };
    let password = match &config.password_file {
        Some(path) => Some(read_token(path)?),
        None => None,
    };
    let username = config.username.clone();
    let auth = PkiHttpAuth::from_inputs(token, username, password)?;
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
    let ca_certs = load_pki_trust_certs(config)?;
    let config = config.clone();
    let csr_der = csr_der.to_vec();
    let csr_pem = csr_pem.to_vec();
    let requester_key_pem = match (config.protocol, requester_key) {
        (PkiProtocol::Scep | PkiProtocol::Est, Some(key)) => Some(key.private_key_pem(None)?),
        _ => None,
    };
    let worker = std::thread::Builder::new()
        .name("qaxon-pki-enroll".into())
        .spawn(move || -> Result<EnrollmentMaterial, String> {
            let requester_key_pem = requester_key_pem;
            let ca_certs_worker = ca_certs;
            let config_worker = config;
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|error| format!("create PKI runtime: {error}"))?;
            runtime.block_on(async move {
                let mut builder = reqwest::Client::builder()
                    .timeout(config_worker.timeout)
                    .connect_timeout(config_worker.timeout.min(Duration::from_secs(3)))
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
                match config_worker.protocol {
                    PkiProtocol::CsrPost => {
                        csr_post_request(&client, &config_worker, &csr_pem, &auth, &ca_certs_worker)
                            .await
                    }
                    PkiProtocol::Est => {
                        let csr_der = if config_worker.est_fetch_csrattrs {
                            let attrs =
                                fetch_est_csr_attributes(&client, &config_worker, &auth).await?;
                            let key_pem = requester_key_pem.as_deref().ok_or_else(|| {
                                "EST enrollment is missing requester key".to_string()
                            })?;
                            let key = EnrollmentKey::from_pem(
                                key_pem,
                                config_worker.key_type,
                                None,
                            )?;
                            let challenge = if attrs.challenge_password {
                                let path = config_worker
                                    .est_challenge_password_file
                                    .as_deref()
                                    .ok_or_else(|| {
                                        "EST server requested challengePassword but QAXON_PKI_EST_CHALLENGE_PASSWORD_FILE is not configured"
                                            .to_string()
                                    })?;
                                Some(read_token(path)?)
                            } else {
                                None
                            };
                            build_csr_der(&key, &config_worker, challenge.as_deref())?
                        } else {
                            csr_der.clone()
                        };
                        est_request(
                            &client,
                            &config_worker,
                            &csr_der,
                            renewal,
                            &auth,
                            &ca_certs_worker,
                        )
                        .await
                    }
                    PkiProtocol::Acme => {
                        acme_request(&client, &config_worker, &csr_der).await
                    }
                    PkiProtocol::Scep => {
                        let key_pem = requester_key_pem
                            .as_deref()
                            .ok_or_else(|| "SCEP request is missing requester key".to_string())?;
                        let key = PKey::private_key_from_pem(key_pem)
                            .map_err(|error| format!("parse SCEP requester key: {error}"))?;
                        let enrollment_key =
                            EnrollmentKey::from_pem(key_pem, config_worker.key_type, None)?;
                        let requester_cert = build_scep_requester_cert(&key, &config_worker)?;
                        let requester_der = requester_cert
                            .to_der()
                            .map_err(|error| format!("encode SCEP requester cert: {error}"))?;
                        let challenge = match config_worker.scep_challenge_file.as_deref() {
                            Some(path) => Some(read_token(path)?),
                            None => None,
                        };
                        let csr_der =
                            build_csr_der(&enrollment_key, &config_worker, challenge.as_deref())?;
                        let ca_cert = ca_certs_worker
                            .first()
                            .cloned()
                            .ok_or_else(|| "SCEP requires a CA certificate".to_string())?;
                        let recipient_cert = match config_worker.scep_ra_cert_file.as_deref() {
                            Some(path) => load_ca_certs(path)?
                                .into_iter()
                                .next()
                                .ok_or_else(|| "SCEP RA encryption certificate is empty".to_string())?,
                            None => ca_cert.clone(),
                        };
                        let mut trust = ca_certs_worker.clone();
                        if let Some(path) = config_worker.scep_ra_sign_cert_file.as_deref() {
                            trust.extend(load_ca_certs(path)?);
                        }
                        let mut base_url = config_worker.enroll_url.clone();
                        if config_worker.scep_fetch_caps {
                            let mut caps_url = base_url.clone();
                            caps_url
                                .query_pairs_mut()
                                .append_pair("operation", "GetCACaps")
                                .append_pair(
                                    "message",
                                    config_worker
                                        .scep_ca_identifier
                                        .as_deref()
                                        .unwrap_or(""),
                                );
                            let response = client
                                .get(caps_url)
                                .send()
                                .await
                                .map_err(|error| format!("SCEP GetCACaps failed: {error}"))?;
                            if !response.status().is_success() {
                                return Err(format!(
                                    "SCEP GetCACaps failed: HTTP {}",
                                    response.status()
                                ));
                            }
                            let _caps = response
                                .text()
                                .await
                                .map_err(|error| format!("read SCEP GetCACaps: {error}"))?;
                        }
                        base_url.set_query(None);
                        let sender_nonce = random_bytes(16)?;
                        let mut transaction_material = hash(
                            MessageDigest::sha256(),
                            &requester_der,
                        )
                        .map_err(|error| format!("hash SCEP transaction material: {error}"))?
                        .as_ref()
                        .to_vec();
                        transaction_material.extend_from_slice(&random_bytes(16)?);
                        let transaction_id = hex_string(
                            hash(MessageDigest::sha256(), &transaction_material)
                                .map_err(|error| format!("hash SCEP transaction ID: {error}"))?
                                .as_ref(),
                        );
                        let message_type = if renewal {
                            SCEP_MSG_RENEWAL_REQ
                        } else {
                            SCEP_MSG_PKCS_REQ
                        };
                        let attrs = scep_signature_attributes(
                            message_type,
                            &transaction_id,
                            &sender_nonce,
                        )?;
                        let signed =
                            build_scep_signed_data(&requester_der, &key, &csr_der, &attrs)?;
                        let request_body = encrypt_scep_message(&recipient_cert, &signed)?;
                        let mut response = post_scep_message(
                            &client,
                            &auth,
                            &base_url,
                            &request_body,
                            &config_worker,
                            &key,
                            &requester_cert,
                            &sender_nonce,
                            &transaction_id,
                            &trust,
                        )
                        .await?;
                        if response.status == ScepCertRepStatus::Pending {
                            let mut completed = None;
                            for _ in 0..config_worker.scep_max_polls {
                                tokio::time::sleep(config_worker.scep_poll_interval).await;
                                let poll_nonce = random_bytes(16)?;
                                let data =
                                    build_scep_cert_poll_data(&ca_cert, &requester_cert)?;
                                let attrs = scep_signature_attributes(
                                    SCEP_MSG_CERT_POLL,
                                    &transaction_id,
                                    &poll_nonce,
                                )?;
                                let signed = build_scep_signed_data(
                                    &requester_der,
                                    &key,
                                    &data,
                                    &attrs,
                                )?;
                                let body = encrypt_scep_message(&recipient_cert, &signed)?;
                                let poll = post_scep_message(
                                    &client,
                                    &auth,
                                    &base_url,
                                    &body,
                                    &config_worker,
                                    &key,
                                    &requester_cert,
                                    &poll_nonce,
                                    &transaction_id,
                                    &trust,
                                )
                                .await?;
                                if poll.status == ScepCertRepStatus::Success {
                                    completed = Some(poll);
                                    break;
                                }
                            }
                            response = completed.ok_or_else(|| {
                                format!(
                                    "SCEP enrollment remained pending after {} poll(s)",
                                    config_worker.scep_max_polls
                                )
                            })?;
                        }
                        parse_scep_response(
                            response,
                            &requester_cert,
                            &requester_der,
                        )
                    }
                }
            })
        })
        .map_err(|error| format!("spawn PKI enrollment worker: {error}"))?;
    worker
        .join()
        .map_err(|_| "PKI enrollment worker panicked".to_string())?
}

fn extract_scep_signed_content(signed_der: &[u8]) -> Result<Option<Vec<u8>>, String> {
    use crate::der::{read_exact_tlv, read_tlv};
    let outer = read_exact_tlv(signed_der, 0x30, "PKCS#7 ContentInfo")?;
    let mut pos = 0;
    let _content_type = read_tlv(outer.content, &mut pos, "ContentInfo type")?;
    let wrapper = read_tlv(outer.content, &mut pos, "ContentInfo content")?;
    if wrapper.tag != 0xa0 || pos != outer.content.len() {
        return Err("invalid SCEP ContentInfo wrapper".into());
    }
    let signed_data = read_exact_tlv(wrapper.content, 0x30, "SCEP SignedData")?;
    let mut sdp = 0;
    let _version = read_tlv(signed_data.content, &mut sdp, "SignedData version")?;
    let _digest_algs = read_tlv(signed_data.content, &mut sdp, "SignedData digestAlgorithms")?;
    let encap = read_tlv(signed_data.content, &mut sdp, "SignedData encapContentInfo")?;
    let mut ep = 0;
    let _ct = read_tlv(encap.content, &mut ep, "encapContentType")?;
    if ep >= encap.content.len() {
        return Ok(None);
    }
    let content_wrapper = read_tlv(encap.content, &mut ep, "eContent wrapper")?;
    if content_wrapper.tag != 0xa0 {
        return Err("invalid SCEP eContent wrapper".into());
    }
    let content = read_exact_tlv(content_wrapper.content, 0x04, "eContent")?;
    Ok(Some(content.content.to_vec()))
}

fn scep_transaction_id(requester_der: &[u8]) -> Result<String, String> {
    let mut material = hash(MessageDigest::sha256(), requester_der)
        .map_err(|error| format!("hash SCEP transaction material: {error}"))?
        .as_ref()
        .to_vec();
    material.extend_from_slice(&random_bytes(16)?);
    let digest = hash(MessageDigest::sha256(), &material)
        .map_err(|error| format!("hash SCEP transaction ID: {error}"))?;
    Ok(hex_string(digest.as_ref()))
}

fn scep_existing_identity(config: &PkiConfig) -> Result<(X509, PKey<Private>), String> {
    let cert_pem = std::fs::read(&config.cert_file).map_err(|error| {
        format!(
            "read existing SCEP certificate {}: {error}",
            config.cert_file.display()
        )
    })?;
    let certs = X509::stack_from_pem(&cert_pem)
        .map_err(|error| format!("parse existing SCEP certificate: {error}"))?;
    let cert = certs
        .first()
        .cloned()
        .ok_or_else(|| "existing SCEP certificate file contains no certificate".to_string())?;
    let key_pem = std::fs::read(&config.key_file).map_err(|error| {
        format!(
            "read existing SCEP private key {}: {error}",
            config.key_file.display()
        )
    })?;
    let passphrase = pki_key_passphrase(config)?;
    let key = match passphrase.as_deref() {
        Some(passphrase) => PKey::private_key_from_pem_passphrase(&key_pem, passphrase)
            .map_err(|error| format!("parse existing SCEP private key: {error}"))?,
        None => PKey::private_key_from_pem(&key_pem)
            .map_err(|error| format!("parse existing SCEP private key: {error}"))?,
    };
    Ok((cert, key))
}

async fn scep_query_async(config: &PkiConfig) -> Result<Vec<u8>, String> {
    let ca_pem = pki_trust_pem(config)?;
    let ca_certs = load_pki_trust_certs(config)?;
    let token = match &config.token_file {
        Some(path) => Some(read_token(path)?),
        None => None,
    };
    let password = match &config.password_file {
        Some(path) => Some(read_token(path)?),
        None => None,
    };
    let auth = PkiHttpAuth::from_inputs(token, config.username.clone(), password)?;
    let mut builder = reqwest::Client::builder()
        .timeout(config.timeout)
        .connect_timeout(config.timeout.min(Duration::from_secs(3)))
        .redirect(reqwest::redirect::Policy::none());
    for cert in reqwest::Certificate::from_pem_bundle(&ca_pem)
        .map_err(|error| format!("load PKI CA for HTTP client: {error}"))?
    {
        builder = builder.add_root_certificate(cert);
    }
    if let (Some(cert_path), Some(key_path)) = (&config.client_cert_file, &config.client_key_file) {
        let mut pem = std::fs::read(cert_path)
            .map_err(|error| format!("read PKI client certificate: {error}"))?;
        let key = crate::security_config::read_private_key_bytes(key_path, "PKI client key")?;
        if !pem.ends_with(b"\n") {
            pem.push(b'\n');
        }
        pem.extend_from_slice(&key);
        let identity = reqwest::Identity::from_pem(&pem)
            .map_err(|error| format!("invalid PKI client identity: {error}"))?;
        builder = builder.identity(identity);
    }
    let client = builder
        .build()
        .map_err(|error| format!("create PKI HTTP client: {error}"))?;
    let ca_cert = ca_certs
        .first()
        .cloned()
        .ok_or_else(|| "SCEP query requires a CA certificate".to_string())?;
    let mut trust = ca_certs.clone();
    if let Some(path) = config.scep_ra_sign_cert_file.as_deref() {
        trust.extend(load_ca_certs(path)?);
    }
    match config.scep_operation {
        ScepOperation::Enroll => Err("SCEP query called for enrollment".into()),
        ScepOperation::NextCaCert => {
            let mut url = config.enroll_url.clone();
            url.set_query(None);
            url.query_pairs_mut()
                .append_pair("operation", "GetNextCACert")
                .append_pair(
                    "message",
                    config.scep_ca_identifier.as_deref().unwrap_or(""),
                );
            let response = auth
                .apply(
                    client
                        .get(url)
                        .header(reqwest::header::ACCEPT, "application/x-x509-next-ca-cert"),
                )
                .send()
                .await
                .map_err(|error| format!("SCEP GetNextCACert request failed: {error}"))?;
            let (status, _, bytes) = http_response_bytes(response, "SCEP GetNextCACert").await?;
            if !status.is_success() {
                return Err(format!("SCEP GetNextCACert failed: HTTP {status}"));
            }
            let signed = Pkcs7::from_der(&bytes)
                .map_err(|error| format!("parse SCEP GetNextCACert response: {error}"))?;
            let response_certs = signed
                .signed()
                .and_then(|signed_ref| signed_ref.certificates());
            let mut pool =
                Stack::new().map_err(|error| format!("create SCEP signer pool: {error}"))?;
            if let Some(certs) = response_certs {
                for cert in certs.iter() {
                    pool.push(cert.to_owned())
                        .map_err(|error| format!("push GetNextCACert certificate: {error}"))?;
                }
            }
            for cert in &trust {
                pool.push(cert.clone())
                    .map_err(|error| format!("push SCEP trust certificate: {error}"))?;
            }
            verify_pkcs7_signers(&signed, &pool, &trust, "SCEP GetNextCACert")?;
            let mut next_certs: Vec<X509> = response_certs
                .map(|certs| certs.iter().map(|cert| cert.to_owned()).collect())
                .unwrap_or_default();
            if next_certs.is_empty() {
                if let Some(content) = extract_scep_signed_content(&bytes)? {
                    let inner = Pkcs7::from_der(&content).map_err(|error| {
                        format!("parse nested GetNextCACert SignedData: {error}")
                    })?;
                    if let Some(certs) = inner
                        .signed()
                        .and_then(|signed_ref| signed_ref.certificates())
                    {
                        next_certs = certs.iter().map(|cert| cert.to_owned()).collect();
                    }
                }
            }
            if next_certs.is_empty() {
                return Err("SCEP GetNextCACert response contains no certificates".into());
            }
            let mut store_builder = X509StoreBuilder::new()
                .map_err(|error| format!("create GetNextCACert store: {error}"))?;
            for ca in &trust {
                store_builder
                    .add_cert(ca.clone())
                    .map_err(|error| format!("add GetNextCACert trust: {error}"))?;
            }
            let store = store_builder.build();
            let mut pem = Vec::new();
            for cert in &next_certs {
                if cert.to_der().ok().as_deref() == ca_cert.to_der().ok().as_deref() {
                    continue;
                }
                let empty_chain =
                    Stack::new().map_err(|error| format!("create GetNextCACert chain: {error}"))?;
                let mut ctx = X509StoreContext::new()
                    .map_err(|error| format!("create GetNextCACert verify context: {error}"))?;
                let verified = ctx
                    .init(&store, cert, &empty_chain, |ctx| ctx.verify_cert())
                    .map_err(|error| format!("verify next CA certificate: {error}"))?;
                if !verified {
                    return Err("SCEP next CA certificate does not chain to current CA".into());
                }
                pem.extend_from_slice(
                    &cert
                        .to_pem()
                        .map_err(|error| format!("encode next CA certificate: {error}"))?,
                );
            }
            if pem.is_empty() {
                return Err("SCEP GetNextCACert response contained only the current CA".into());
            }
            Ok(pem)
        }
        ScepOperation::GetCert | ScepOperation::GetCrl => {
            let (requester_cert, key) = scep_existing_identity(config)?;
            let requester_der = requester_cert
                .to_der()
                .map_err(|error| format!("encode SCEP requester certificate: {error}"))?;
            let serial_bytes = requester_cert
                .serial_number()
                .to_bn()
                .map_err(|error| format!("read SCEP certificate serial: {error}"))?
                .to_vec();
            let mut serial_content = if serial_bytes.is_empty() {
                vec![0]
            } else if serial_bytes[0] & 0x80 != 0 {
                let mut bytes = vec![0];
                bytes.extend_from_slice(&serial_bytes);
                bytes
            } else {
                serial_bytes
            };
            while serial_content.len() > 1
                && serial_content[0] == 0
                && serial_content[1] & 0x80 == 0
            {
                serial_content.remove(0);
            }
            let serial = pki_der_tlv(0x02, &serial_content);
            let issuer = requester_cert
                .issuer_name()
                .to_der()
                .map_err(|error| format!("encode SCEP certificate issuer: {error}"))?;
            let data = pki_der_sequence(&[&issuer, &serial]);
            let recipient_cert = match config.scep_ra_cert_file.as_deref() {
                Some(path) => load_ca_certs(path)?
                    .into_iter()
                    .next()
                    .ok_or_else(|| "SCEP RA encryption certificate is empty".to_string())?,
                None => ca_cert.clone(),
            };
            let sender_nonce = random_bytes(16)?;
            let transaction_id = scep_transaction_id(&requester_der)?;
            let message_type = if config.scep_operation == ScepOperation::GetCert {
                SCEP_MSG_GET_CERT
            } else {
                SCEP_MSG_GET_CRL
            };
            let attrs = scep_signature_attributes(message_type, &transaction_id, &sender_nonce)?;
            let signed = build_scep_signed_data(&requester_der, &key, &data, &attrs)?;
            let body = encrypt_scep_message(&recipient_cert, &signed)?;
            let mut base_url = config.enroll_url.clone();
            base_url.set_query(None);
            let response = post_scep_message(
                &client,
                &auth,
                &base_url,
                &body,
                config,
                &key,
                &requester_cert,
                &sender_nonce,
                &transaction_id,
                &trust,
            )
            .await?;
            if response.status != ScepCertRepStatus::Success {
                return Err("SCEP query response was not successful".into());
            }
            if config.scep_operation == ScepOperation::GetCrl {
                if response.crls.is_empty() {
                    return Err("SCEP GetCRL response contains no CRL".into());
                }
                let mut pem = Vec::new();
                for der in &response.crls {
                    let crl = openssl::x509::X509Crl::from_der(der)
                        .map_err(|error| format!("parse SCEP response CRL: {error}"))?;
                    pem.extend_from_slice(
                        &crl.to_pem()
                            .map_err(|error| format!("encode SCEP response CRL: {error}"))?,
                    );
                }
                Ok(pem)
            } else {
                if response.certificates.is_empty() {
                    return Err("SCEP GetCert response contains no certificates".into());
                }
                let mut pem = Vec::new();
                for cert in &response.certificates {
                    pem.extend_from_slice(
                        &cert.to_pem().map_err(|error| {
                            format!("encode SCEP response certificate: {error}")
                        })?,
                    );
                }
                Ok(pem)
            }
        }
    }
}

/// Perform a configured SCEP GetCert, GetCRL, or GetNextCACert query. Returns
/// the response PEM material (certificate chain or CRL) and optionally writes
/// it to `QAXON_PKI_SCEP_OUT_FILE`.
pub fn scep_query_from_env() -> Result<Vec<u8>, String> {
    let Some(config) = PkiConfig::from_env()? else {
        return Err("SCEP query requires QAXON_PKI_ENROLL_URL".into());
    };
    if config.protocol != PkiProtocol::Scep || config.scep_operation == ScepOperation::Enroll {
        return Err("SCEP query requires QAXON_PKI_PROTOCOL=scep and QAXON_PKI_SCEP_OPERATION=getcert|getcrl|nextcacert".into());
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("create SCEP query runtime: {error}"))?;
    let bytes = runtime.block_on(scep_query_async(&config))?;
    if let Some(path) = config.scep_out_file.as_deref() {
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent).map_err(|error| {
                format!("create SCEP output directory {}: {error}", parent.display())
            })?;
        }
        crate::hardening::verify_private_parent(path, "SCEP output")?;
        {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)
                .map_err(|error| format!("open SCEP output {}: {error}", path.display()))?;
            let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
            file.write_all(&bytes)
                .and_then(|_| file.sync_all())
                .map_err(|error| format!("write SCEP output {}: {error}", path.display()))?;
        }
    }
    Ok(bytes)
}

#[allow(clippy::too_many_arguments)]
fn parse_scep_response(
    response: VerifiedScepCertRep,
    requester_cert: &X509,
    requester_der: &[u8],
) -> Result<EnrollmentMaterial, String> {
    if response.status != ScepCertRepStatus::Success {
        return Err("SCEP CertRep did not succeed".into());
    }
    let csr_key = requester_cert
        .public_key()
        .map_err(|error| format!("read SCEP requester public key: {error}"))?;
    let mut issued: Option<X509> = None;
    let mut intermediates: Vec<X509> = Vec::new();
    for cert in &response.certificates {
        let der = cert
            .to_der()
            .map_err(|error| format!("encode SCEP response certificate: {error}"))?;
        if der == requester_der {
            continue;
        }
        let cert_key = cert
            .public_key()
            .map_err(|error| format!("read SCEP response certificate key: {error}"))?;
        if issued.is_none() && cert_key.public_eq(&csr_key) {
            issued = Some(cert.clone());
            continue;
        }
        let issuer_matches = cert.issuer_name().to_der().ok() == cert.subject_name().to_der().ok();
        if !issuer_matches {
            intermediates.push(cert.clone());
        }
    }
    let issued = issued.ok_or_else(|| {
        "SCEP response did not contain a certificate matching the CSR key".to_string()
    })?;
    let mut pem = issued
        .to_pem()
        .map_err(|error| format!("encode SCEP issued certificate: {error}"))?;
    for cert in intermediates {
        pem.extend_from_slice(
            &cert
                .to_pem()
                .map_err(|error| format!("encode SCEP intermediate certificate: {error}"))?,
        );
    }
    Ok(EnrollmentMaterial {
        chain_pem: pem,
        extra_ca_certs: Vec::new(),
    })
}

fn parse_pem_certificates_ders(pem: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if !pem
        .windows(b"-----BEGIN CERTIFICATE-----".len())
        .any(|window| window == b"-----BEGIN CERTIFICATE-----")
    {
        if pem.is_empty() {
            return Ok(Vec::new());
        }
        return Ok(vec![pem.to_vec()]);
    }
    let text = std::str::from_utf8(pem).map_err(|_| "certificate PEM is not UTF-8".to_string())?;
    let mut rest = text;
    let mut out = Vec::new();
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        let after = &rest[start..];
        let Some(end) = after.find("-----END CERTIFICATE-----") else {
            return Err("unterminated PEM certificate block".into());
        };
        let block = &after[..end + "-----END CERTIFICATE-----".len()];
        out.push(decode_pem_block(block.as_bytes(), "CERTIFICATE")?);
        rest = &after[end + "-----END CERTIFICATE-----".len()..];
    }
    Ok(out)
}

fn load_pki_trust_ders(config: &PkiConfig, extra_trust: &[X509]) -> Result<Vec<Vec<u8>>, String> {
    let mut ders = parse_pem_certificates_ders(&pki_trust_pem(config)?)?;
    for cert in extra_trust {
        let der = cert
            .to_der()
            .map_err(|error| format!("encode extra PKI trust certificate: {error}"))?;
        if !ders.iter().any(|existing| existing == &der) {
            ders.push(der);
        }
    }
    if ders.is_empty() {
        return Err("PKI trust store contains no certificates".into());
    }
    Ok(ders)
}

fn verify_issued_ml_dsa_certificate(
    config: &PkiConfig,
    leaf_der: &[u8],
    chain_rest: &[Vec<u8>],
    key: &EnrollmentKey,
    extra_trust: &[X509],
) -> Result<(), String> {
    let leaf = crate::pq_x509::parse_certificate(leaf_der)?;
    let now = current_unix_secs();
    leaf.is_current_at(now)?;
    if leaf.common_name.as_deref() != Some(config.subject_cn.as_str()) {
        return Err(format!(
            "issued certificate CN '{}' does not match requested '{}'",
            leaf.common_name.as_deref().unwrap_or(""),
            config.subject_cn
        ));
    }
    if leaf.spki_raw != key.public_key_der()? {
        return Err("issued certificate public key does not match generated private key".into());
    }
    for required in &config.san_dns {
        if !leaf
            .san_dns
            .iter()
            .any(|present| present.eq_ignore_ascii_case(required))
        {
            return Err(format!(
                "issued certificate SAN DNS names {:?} do not include requested '{}'",
                leaf.san_dns, required
            ));
        }
    }
    for required in &config.san_ips {
        if !leaf.san_ips.contains(required) {
            return Err(format!(
                "issued certificate SAN IPs {:?} do not include requested '{}'",
                leaf.san_ips, required
            ));
        }
    }
    let usages = leaf
        .eku
        .as_ref()
        .ok_or_else(|| "issued certificate is missing ExtendedKeyUsage".to_string())?;
    if !usages.iter().any(|usage| usage == "1.3.6.1.5.5.7.3.1")
        || !usages.iter().any(|usage| usage == "1.3.6.1.5.5.7.3.2")
    {
        return Err(
            "issued certificate EKU must permit both TLS server and client authentication".into(),
        );
    }
    if config.crl_file.is_some() || config.online_revocation {
        return Err(
            "revocation checking is not supported for ML-DSA enrollment certificates; configure key type p256/rsa/ed25519 or disable PKI CRL/online revocation"
                .into(),
        );
    }
    let roots = load_pki_trust_ders(config, extra_trust)?;
    let expected = if let Some(ip) = config.san_ips.first() {
        ip.to_string()
    } else if let Some(dns) = config.san_dns.first() {
        dns.clone()
    } else {
        config.subject_cn.clone()
    };
    crate::pq_x509::verify_ml_dsa_server_chain(leaf_der, chain_rest, &roots, &expected, now, true)?;
    crate::pq_x509::verify_ml_dsa_client_chain(leaf_der, chain_rest, &roots, now)?;
    crate::ct::verify_certificate_ct(leaf_der, chain_rest, &roots)?;
    Ok(())
}

fn verify_issued_certificate(
    config: &PkiConfig,
    leaf: &X509,
    chain_rest: &[X509],
    key: &EnrollmentKey,
    extra_trust: &[X509],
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
    let pkey_matches = match key.as_pkey() {
        Some(pkey) => pkey.public_eq(&public),
        None => false,
    };
    if !pkey_matches {
        let leaf_public_der = public
            .public_key_to_der()
            .map_err(|error| format!("encode issued certificate public key: {error}"))?;
        if leaf_public_der != key.public_key_der()? {
            return Err(
                "issued certificate public key does not match generated private key".into(),
            );
        }
    }
    let mut ca_certs = load_pki_trust_certs(config)?;
    for cert in extra_trust {
        let der = cert
            .to_der()
            .map_err(|error| format!("encode extra PKI trust certificate: {error}"))?;
        if !ca_certs
            .iter()
            .any(|existing| existing.to_der().ok().as_deref() == Some(der.as_slice()))
        {
            ca_certs.push(cert.clone());
        }
    }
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
    if certificate_revoked_by_crl(config, leaf, extra_trust)? {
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
    crate::ct::verify_certificate_ct(&leaf_der, &intermediates, &roots)?;
    Ok(())
}

fn certificate_revoked_by_crl(
    config: &PkiConfig,
    leaf: &X509,
    extra_trust: &[X509],
) -> Result<bool, String> {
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
    let mut ca_certs = load_pki_trust_certs(config)?;
    ca_certs.extend(extra_trust.iter().cloned());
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
            if label == "private key" {
                crate::hardening::verify_private_secret_directory(parent, "PKI private key")?;
            } else {
                crate::hardening::verify_owned_nonwritable_directory(parent, "PKI certificate")?;
            }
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
        crate::hardening::verify_owned_nonwritable_directory(parent, "PKI lock")?;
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
    let key = EnrollmentKey::generate(config.key_type)?;
    let passphrase = pki_key_passphrase(config)?;
    let renewal = config.cert_file.is_file();
    let challenge = protocol_challenge_password(config)?;
    let csr_der = build_csr_der(&key, config, challenge.as_deref())?;
    let csr = crate::pq_x509::der_to_pem(&csr_der, "CERTIFICATE REQUEST").into_bytes();
    let material = request_certificate(config, &csr_der, &csr, renewal, Some(&key))?;
    let extra_ca_certs = material.extra_ca_certs;
    let response_pem = material.chain_pem;
    let cert_ders = parse_pem_certificates_ders(&response_pem)?;
    if cert_ders.is_empty() {
        return Err("PKI enrollment response contains no certificates".to_string());
    }
    let key_public = key.public_key_der()?;
    let leaf_index = cert_ders
        .iter()
        .position(|der| {
            crate::pq_x509::parse_certificate(der)
                .ok()
                .is_some_and(|parsed| parsed.spki_raw == key_public)
                || X509::from_der(der)
                    .ok()
                    .and_then(|cert| cert.public_key().ok())
                    .and_then(|public| public.public_key_to_der().ok())
                    .is_some_and(|spki| spki == key_public)
        })
        .unwrap_or(0);
    let leaf_der = cert_ders[leaf_index].clone();
    let mut chain_rest_ders: Vec<Vec<u8>> = cert_ders
        .iter()
        .enumerate()
        .filter(|(index, _)| *index != leaf_index)
        .map(|(_, der)| der.clone())
        .collect();
    for extra in &extra_ca_certs {
        let extra_der = extra
            .to_der()
            .map_err(|error| format!("encode fetched PKI CA certificate: {error}"))?;
        if !chain_rest_ders.iter().any(|der| der == &extra_der) {
            chain_rest_ders.push(extra_der);
        }
    }
    let ml_dsa = config.key_type.ml_dsa_algorithm().is_some()
        || cert_ders
            .iter()
            .any(|der| crate::pq_x509::is_ml_dsa_certificate(der));
    let installed_pem = if ml_dsa {
        verify_issued_ml_dsa_certificate(
            config,
            &leaf_der,
            &chain_rest_ders,
            &key,
            &extra_ca_certs,
        )?;
        let mut pem = crate::pq_x509::der_to_pem(&leaf_der, "CERTIFICATE").into_bytes();
        for der in &chain_rest_ders {
            pem.extend_from_slice(crate::pq_x509::der_to_pem(der, "CERTIFICATE").as_bytes());
        }
        pem
    } else {
        let leaf = X509::from_der(&leaf_der)
            .map_err(|error| format!("parse issued certificate: {error}"))?;
        let chain_rest: Vec<X509> = chain_rest_ders
            .iter()
            .map(|der| {
                X509::from_der(der)
                    .map_err(|error| format!("parse issued chain certificate: {error}"))
            })
            .collect::<Result<_, _>>()?;
        verify_issued_certificate(config, &leaf, &chain_rest, &key, &extra_ca_certs)?;
        let mut pem = leaf
            .to_pem()
            .map_err(|error| format!("encode issued certificate: {error}"))?;
        for cert in &chain_rest {
            pem.extend_from_slice(
                &cert
                    .to_pem()
                    .map_err(|error| format!("encode issued chain certificate: {error}"))?,
            );
        }
        pem
    };
    persist_est_cacerts(config, &extra_ca_certs)?;
    let key_pem = key.private_key_pem(passphrase.as_deref())?;
    atomic_install(
        &config.cert_file,
        &config.key_file,
        &installed_pem,
        &key_pem,
    )?;
    if !ml_dsa && config.key_passphrase_file.is_none() {
        crate::security_config::validate_tls_material_files(
            &config.cert_file,
            &config.key_file,
            &config.ca_file,
        )?;
    }
    Ok(true)
}

/// Perform certificate enrollment or renewal when `QAXON_PKI_ENROLL_URL` is
/// configured. Returns `Ok(true)` when files were installed or renewed and
/// `Ok(false)` when no action was needed.
pub fn maybe_enroll_or_renew_from_env() -> Result<bool, String> {
    let Some(config) = PkiConfig::from_env()? else {
        return Ok(false);
    };
    if config.protocol == PkiProtocol::Acme && config.acme_operation != AcmeOperation::Issue {
        acme_management_from_env(&config)?;
        crate::security_config::audit_event(
            "pki_acme_management",
            &format!(
                "operation={:?} account_key={} cert={}",
                config.acme_operation,
                config.acme_account_key_file.display(),
                config.cert_file.display()
            ),
        );
        return Ok(true);
    }
    if config.protocol == PkiProtocol::Scep && config.scep_operation != ScepOperation::Enroll {
        let bytes = scep_query_from_env()?;
        crate::security_config::audit_event(
            "pki_scep_query",
            &format!(
                "operation={:?} bytes={}",
                config.scep_operation,
                bytes.len()
            ),
        );
        return Ok(true);
    }
    if !enroll_or_renew(&config, true)? {
        return Ok(false);
    }
    crate::security_config::audit_event(
        "pki_certificate_installed",
        &format!(
            "cert={} key={} key_type={} enclave={}",
            config.cert_file.display(),
            config.key_file.display(),
            config.key_type.label(),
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
    if config.protocol == PkiProtocol::Acme && config.acme_operation != AcmeOperation::Issue {
        return Ok(());
    }
    if config.protocol == PkiProtocol::Scep && config.scep_operation != ScepOperation::Enroll {
        return Ok(());
    }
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
    let key = generate_p256_key()?;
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
        let leaf_key = generate_p256_key().unwrap();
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
        // Signed PKCS#7 responses require a configured trust anchor; the test
        // certificate is self-signed so it is used as its own anchor.
        let pem = decode_enrollment_response(
            body.as_bytes(),
            PkiProtocol::Est,
            std::slice::from_ref(&leaf),
        )
        .unwrap();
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
        assert!(decode_enrollment_response(
            b"not-valid-base64!!",
            PkiProtocol::Est,
            std::slice::from_ref(&leaf)
        )
        .is_err());
    }

    #[test]
    fn acme_account_key_requires_strict_permissions_and_rejects_symlinks() {
        use std::os::unix::fs::PermissionsExt;
        let old_strict = std::env::var_os("QAXON_STRICT_KEY_PERMISSIONS");
        std::env::remove_var("QAXON_STRICT_KEY_PERMISSIONS");
        let dir =
            std::env::temp_dir().join(format!("qaxon_acme_key_perm_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("account.key");
        load_or_create_acme_account_key(&key_path).unwrap();
        assert_eq!(
            std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            load_or_create_acme_account_key(&key_path).is_err(),
            "group/world-readable ACME account keys must be rejected by default"
        );
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.join("account-link.key");
        std::os::unix::fs::symlink(&key_path, &link).unwrap();
        assert!(
            load_or_create_acme_account_key(&link).is_err(),
            "symlinked ACME account keys must be rejected"
        );
        let _ = std::fs::remove_dir_all(&dir);
        match old_strict {
            Some(value) => std::env::set_var("QAXON_STRICT_KEY_PERMISSIONS", value),
            None => std::env::remove_var("QAXON_STRICT_KEY_PERMISSIONS"),
        }
    }

    #[test]
    fn detached_pkcs7_signature_over_non_empty_payload_is_rejected() {
        let leaf_key = generate_p256_key().unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "certs-only-test").unwrap();
        let name = name.build();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&leaf_key).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        builder.sign(&leaf_key, MessageDigest::sha256()).unwrap();
        let leaf = builder.build();
        let certs = Stack::new().unwrap();
        let p7 = openssl::pkcs7::Pkcs7::sign(
            &leaf,
            &leaf_key,
            &certs,
            b"non-empty detached payload",
            openssl::pkcs7::Pkcs7Flags::BINARY | openssl::pkcs7::Pkcs7Flags::DETACHED,
        )
        .unwrap();
        let der = p7.to_der().unwrap();
        let body = base64::engine::general_purpose::STANDARD.encode(der);
        assert!(
            decode_enrollment_response(
                body.as_bytes(),
                PkiProtocol::Est,
                std::slice::from_ref(&leaf)
            )
            .is_err(),
            "detached SignedData over non-empty content must not verify against the empty certs-only payload"
        );
    }
}
