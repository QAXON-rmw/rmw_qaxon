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
use std::ffi::c_void;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use foreign_types::ForeignType;
use openssl::asn1::Asn1Time;
use openssl::nid::Nid;
use openssl::ocsp::{OcspBasicResponse, OcspRequest, OcspResponse, OcspResponseStatus};
use openssl::pkey::{PKey, Private};
use openssl::x509::X509;

const MAX_OCSP_REQUEST_BYTES: usize = 64 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_CONCURRENT_REQUESTS: usize = 16;
const IO_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_OCSP_INDEX_BYTES: u64 = 64 * 1024 * 1024;
const MAX_OCSP_REQUEST_IDS: i32 = 64;
const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const MAX_RATE_LIMIT_CLIENTS: usize = 4096;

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
    /// Optional extra chain certificate embedded in generated responses.
    pub chain_cert: Option<PathBuf>,
    /// Generated-response cache lifetime; 0 disables caching.
    pub cache_secs: u64,
    /// Optional TLS certificate/key for an HTTPS OCSP listener.
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// Optional CA bundle used to require and verify client certificates
    /// (mTLS) on the HTTPS OCSP listener.
    pub tls_client_ca: Option<PathBuf>,
    /// Optional bearer-token file required for incoming OCSP requests.
    pub auth_token_file: Option<PathBuf>,
    /// Per-client-IP OCSP request limit within a one-minute window.
    pub rate_limit_per_min: u32,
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
            tls_client_ca: std::env::var("QAXON_OCSP_RESPONDER_TLS_CLIENT_CA")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .map(PathBuf::from),
            auth_token_file: std::env::var("QAXON_OCSP_RESPONDER_AUTH_TOKEN_FILE")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .map(PathBuf::from),
            rate_limit_per_min: std::env::var("QAXON_OCSP_RESPONDER_RATE_LIMIT_PER_MIN")
                .ok()
                .and_then(|value| value.trim().parse::<u32>().ok())
                .unwrap_or(120)
                .clamp(1, 1_000_000),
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
                build_tls_server_config(cert, key, self.tls_client_ca.as_deref())?;
            }
            (None, None) => {
                if self.tls_client_ca.is_some() {
                    return Err(
                        "QAXON_OCSP_RESPONDER_TLS_CLIENT_CA requires QAXON_OCSP_RESPONDER_TLS_CERT and QAXON_OCSP_RESPONDER_TLS_KEY"
                            .into(),
                    );
                }
            }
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
    client_ca_path: Option<&Path>,
) -> Result<Arc<rustls::ServerConfig>, String> {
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
    let builder = rustls::ServerConfig::builder();
    let builder = match client_ca_path {
        Some(path) => {
            if !path.is_file() {
                return Err(format!(
                    "OCSP responder TLS client CA is missing: {}",
                    path.display()
                ));
            }
            let pem = std::fs::read(path).map_err(|error| {
                format!(
                    "read OCSP responder TLS client CA {}: {error}",
                    path.display()
                )
            })?;
            let ca_certs = X509::stack_from_pem(&pem).map_err(|error| {
                format!(
                    "parse OCSP responder TLS client CA {}: {error}",
                    path.display()
                )
            })?;
            if ca_certs.is_empty() {
                return Err(format!(
                    "OCSP responder TLS client CA {} contains no certificates",
                    path.display()
                ));
            }
            let mut roots = rustls::RootCertStore::empty();
            for ca in ca_certs {
                let der = ca
                    .to_der()
                    .map_err(|error| format!("encode OCSP TLS client CA: {error}"))?;
                roots
                    .add(rustls_pki_types::CertificateDer::from(der))
                    .map_err(|error| format!("add OCSP TLS client CA: {error}"))?;
            }
            let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
                .build()
                .map_err(|error| format!("build OCSP responder mTLS verifier: {error}"))?;
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
    };
    let config = builder
        .with_single_cert(chain, key_der)
        .map_err(|error| format!("build OCSP responder TLS config: {error}"))?;
    Ok(Arc::new(config))
}

type OcspTlsReloadState = (Option<[u8; 32]>, Option<Arc<rustls::ServerConfig>>);

struct OcspTlsReload {
    cert: PathBuf,
    key: PathBuf,
    client_ca: Option<PathBuf>,
    state: Mutex<OcspTlsReloadState>,
}

impl OcspTlsReload {
    fn new(cert: PathBuf, key: PathBuf, client_ca: Option<PathBuf>) -> Result<Self, String> {
        let state = Self {
            cert,
            key,
            client_ca,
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
        let client_ca = match self.client_ca.as_deref() {
            Some(path) => Some(std::fs::read(path).map_err(|error| {
                format!(
                    "read OCSP responder TLS client CA {}: {error}",
                    path.display()
                )
            })?),
            None => None,
        };
        let mut context = ring::digest::Context::new(&ring::digest::SHA256);
        context.update(&crate::security_config::sha256_fingerprint(&cert));
        context.update(&crate::security_config::sha256_fingerprint(&key));
        match client_ca {
            Some(bytes) => {
                context.update(b"client-ca:");
                context.update(&crate::security_config::sha256_fingerprint(&bytes));
            }
            None => context.update(b"no-client-ca"),
        }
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
        match build_tls_server_config(&self.cert, &self.key, self.client_ca.as_deref()) {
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

mod ocsp_ffi {
    use std::ffi::{c_int, c_ulong, c_void};

    #[repr(C)]
    pub struct OcspBasicResp {
        _private: [u8; 0],
    }

    #[repr(C)]
    pub struct OcspCertId {
        _private: [u8; 0],
    }

    extern "C" {
        pub fn OCSP_BASICRESP_new() -> *mut OcspBasicResp;
        pub fn OCSP_basic_add1_status(
            rsp: *mut OcspBasicResp,
            cid: *mut OcspCertId,
            status: c_int,
            reason: c_int,
            revtime: *mut c_void,
            thisupd: *mut c_void,
            nextupd: *mut c_void,
        ) -> *mut c_void;
        pub fn OCSP_basic_sign(
            brsp: *mut OcspBasicResp,
            signer: *mut c_void,
            key: *mut c_void,
            dgst: *const c_void,
            certs: *mut c_void,
            flags: c_ulong,
        ) -> c_int;
        pub fn OCSP_basic_add1_cert(resp: *mut OcspBasicResp, cert: *mut c_void) -> c_int;
        pub fn OCSP_cert_to_id(
            dgst: *const c_void,
            subject: *const c_void,
            issuer: *const c_void,
        ) -> *mut OcspCertId;
        pub fn OCSP_CERTID_free(id: *mut OcspCertId);
        pub fn OCSP_id_issuer_cmp(a: *mut OcspCertId, b: *mut OcspCertId) -> c_int;
        pub fn OCSP_request_onereq_count(req: *mut c_void) -> c_int;
        pub fn OCSP_request_onereq_get0(req: *mut c_void, i: c_int) -> *mut c_void;
        pub fn OCSP_onereq_get0_id(one: *mut c_void) -> *mut OcspCertId;
        pub fn OCSP_id_get0_info(
            pi_name_hash: *mut *mut c_void,
            pmd: *mut *mut c_void,
            pi_key_hash: *mut *mut c_void,
            pserial: *mut *mut c_void,
            cid: *mut OcspCertId,
        ) -> c_int;
        pub fn OCSP_copy_nonce(resp: *mut c_void, req: *mut c_void) -> c_int;
        pub fn OBJ_obj2nid(obj: *const c_void) -> c_int;
        pub fn ASN1_STRING_length(s: *const c_void) -> c_int;
        pub fn ASN1_STRING_get0_data(s: *const c_void) -> *const u8;
        pub fn EVP_sha1() -> *const c_void;
        pub fn EVP_sha256() -> *const c_void;
    }
}

const OCSP_NOCERTS: std::ffi::c_ulong = 0x1;
const CERT_STATUS_GOOD: std::ffi::c_int = 0;
const CERT_STATUS_REVOKED: std::ffi::c_int = 1;
const CERT_STATUS_UNKNOWN: std::ffi::c_int = 2;
const REVOKED_STATUS_UNSPECIFIED: std::ffi::c_int = 0;

#[derive(Clone, Debug)]
enum OcspIndexStatus {
    Good,
    Revoked(String),
    Unknown,
}

fn normalize_serial_hex(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("invalid OCSP index serial '{raw}'"));
    }
    let trimmed = trimmed.trim_start_matches('0');
    Ok(if trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_ascii_lowercase()
    })
}

fn parse_ocsp_index(path: &Path) -> Result<HashMap<String, OcspIndexStatus>, String> {
    let metadata = std::fs::metadata(path)
        .map_err(|error| format!("stat OCSP index {}: {error}", path.display()))?;
    if metadata.len() > MAX_OCSP_INDEX_BYTES {
        return Err(format!(
            "OCSP index {} exceeds {MAX_OCSP_INDEX_BYTES} bytes",
            path.display()
        ));
    }
    let bytes = std::fs::read(path)
        .map_err(|error| format!("read OCSP index {}: {error}", path.display()))?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| format!("OCSP index {} is not valid UTF-8", path.display()))?;
    let mut entries = HashMap::new();
    for (line_number, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = if line.contains('\t') {
            line.split('\t').collect()
        } else {
            line.split_whitespace().collect()
        };
        if fields.len() < 4 {
            return Err(format!(
                "OCSP index {} line {} has fewer than four fields",
                path.display(),
                line_number + 1
            ));
        }
        let serial = normalize_serial_hex(fields[3]).map_err(|error| {
            format!(
                "OCSP index {} line {}: {error}",
                path.display(),
                line_number + 1
            )
        })?;
        let status = match fields[0].trim() {
            "V" => OcspIndexStatus::Good,
            "R" => {
                let revoked_at = fields
                    .get(2)
                    .map(|value| value.trim())
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| {
                        format!(
                            "OCSP index {} line {} has REVOKED status without a revocation time",
                            path.display(),
                            line_number + 1
                        )
                    })?;
                Asn1Time::from_str(revoked_at).map_err(|error| {
                    format!(
                        "OCSP index {} line {} has invalid revocation time: {error}",
                        path.display(),
                        line_number + 1
                    )
                })?;
                OcspIndexStatus::Revoked(revoked_at.to_string())
            }
            "E" => OcspIndexStatus::Unknown,
            other => {
                return Err(format!(
                    "OCSP index {} line {} has unsupported status '{other}'",
                    path.display(),
                    line_number + 1
                ))
            }
        };
        entries.insert(serial, status);
    }
    Ok(entries)
}

fn serial_from_asn1_integer(serial: *mut c_void) -> Result<String, String> {
    if serial.is_null() {
        return Err("OCSP request certificate id has no serial".into());
    }
    let length = unsafe { ocsp_ffi::ASN1_STRING_length(serial) };
    if length <= 0 {
        return Err("OCSP request certificate id has an empty serial".into());
    }
    let data = unsafe { ocsp_ffi::ASN1_STRING_get0_data(serial) };
    if data.is_null() {
        return Err("OCSP request certificate id serial is unavailable".into());
    }
    let bytes = unsafe { std::slice::from_raw_parts(data, length as usize) };
    if bytes.first().is_some_and(|byte| byte & 0x80 != 0) {
        return Err("OCSP request certificate id has a negative serial".into());
    }
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        hex.push_str(&format!("{byte:02x}"));
    }
    normalize_serial_hex(&hex)
}

fn load_ocsp_certs(path: &Path, label: &str) -> Result<Vec<X509>, String> {
    let pem = std::fs::read(path)
        .map_err(|error| format!("read OCSP {label} {}: {error}", path.display()))?;
    let certs = X509::stack_from_pem(&pem)
        .map_err(|error| format!("parse OCSP {label} {}: {error}", path.display()))?;
    if certs.is_empty() {
        return Err(format!(
            "OCSP {label} {} contains no certificates",
            path.display()
        ));
    }
    Ok(certs)
}

/// Generate one DER OCSP response for a DER request in-process using the
/// OpenSSL C API and the configured CA index. No subprocesses are spawned, and
/// the generated response is parsed before being returned so malformed or
/// unsuccessful responder output fails closed.
pub fn generate_ocsp_response(
    config: &OcspResponderConfig,
    request_der: &[u8],
) -> Result<Vec<u8>, String> {
    if request_der.is_empty() || request_der.len() > MAX_OCSP_REQUEST_BYTES {
        return Err("OCSP request is empty or too large".into());
    }
    let request = OcspRequest::from_der(request_der)
        .map_err(|error| format!("parse OCSP request: {error}"))?;
    config.validate_key_material()?;
    let ca_certs = load_ocsp_certs(&config.ca_cert, "CA certificate")?;
    let issuer = ca_certs.first().ok_or_else(|| {
        format!(
            "OCSP CA certificate {} contains no certificates",
            config.ca_cert.display()
        )
    })?;
    let responder_certs = load_ocsp_certs(&config.responder_cert, "responder certificate")?;
    let signer = responder_certs.first().ok_or_else(|| {
        format!(
            "OCSP responder certificate {} contains no certificates",
            config.responder_cert.display()
        )
    })?;
    let chain_certs = match config.chain_cert.as_deref() {
        Some(path) => load_ocsp_certs(path, "chain certificate")?,
        None => Vec::new(),
    };
    let key_bytes = crate::security_config::read_private_key_bytes(
        &config.responder_key,
        "OCSP responder key",
    )?;
    let key = PKey::<Private>::private_key_from_pem(&key_bytes).map_err(|error| {
        format!(
            "parse OCSP responder key {}: {error}",
            config.responder_key.display()
        )
    })?;
    let signer_public = signer
        .public_key()
        .map_err(|error| format!("read OCSP responder certificate key: {error}"))?;
    if !key.public_eq(&signer_public) {
        return Err(format!(
            "OCSP responder key {} does not match certificate {}",
            config.responder_key.display(),
            config.responder_cert.display()
        ));
    }
    let index = parse_ocsp_index(&config.index_file)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("read current time for OCSP response: {error}"))?
        .as_secs() as libc::time_t;
    let this_update =
        Asn1Time::from_unix(now).map_err(|error| format!("create OCSP thisUpdate: {error}"))?;
    let next_update = Asn1Time::from_unix(now + 24 * 60 * 60)
        .map_err(|error| format!("create OCSP nextUpdate: {error}"))?;
    let request_ptr = request.as_ptr().cast::<c_void>();
    let count = unsafe { ocsp_ffi::OCSP_request_onereq_count(request_ptr) };
    if count <= 0 {
        return Err("OCSP request contains no certificate ids".into());
    }
    if count > MAX_OCSP_REQUEST_IDS {
        return Err(format!(
            "OCSP request contains {count} certificate ids; maximum is {MAX_OCSP_REQUEST_IDS}"
        ));
    }
    let basic_ptr = unsafe { ocsp_ffi::OCSP_BASICRESP_new() };
    if basic_ptr.is_null() {
        return Err("allocate OCSP basic response".into());
    }
    let basic = unsafe { OcspBasicResponse::from_ptr(basic_ptr.cast()) };
    for index_in_request in 0..count {
        let one_request =
            unsafe { ocsp_ffi::OCSP_request_onereq_get0(request_ptr, index_in_request) };
        if one_request.is_null() {
            return Err("read OCSP request certificate id".into());
        }
        let cert_id = unsafe { ocsp_ffi::OCSP_onereq_get0_id(one_request) };
        if cert_id.is_null() {
            return Err("read OCSP request certificate id".into());
        }
        let mut name_hash: *mut c_void = std::ptr::null_mut();
        let mut digest_object: *mut c_void = std::ptr::null_mut();
        let mut key_hash: *mut c_void = std::ptr::null_mut();
        let mut serial: *mut c_void = std::ptr::null_mut();
        let info_ok = unsafe {
            ocsp_ffi::OCSP_id_get0_info(
                &mut name_hash,
                &mut digest_object,
                &mut key_hash,
                &mut serial,
                cert_id,
            )
        };
        if info_ok != 1 || digest_object.is_null() {
            return Err("parse OCSP request certificate id".into());
        }
        let nid = unsafe { ocsp_ffi::OBJ_obj2nid(digest_object) };
        let digest = if nid == Nid::SHA1.as_raw() {
            unsafe { ocsp_ffi::EVP_sha1() }
        } else if nid == Nid::SHA256.as_raw() {
            unsafe { ocsp_ffi::EVP_sha256() }
        } else {
            return Err("unsupported OCSP request hash algorithm".into());
        };
        let expected_id = unsafe {
            ocsp_ffi::OCSP_cert_to_id(digest, std::ptr::null(), issuer.as_ptr().cast::<c_void>())
        };
        if expected_id.is_null() {
            return Err("create expected OCSP certificate id".into());
        }
        let issuer_matches = unsafe { ocsp_ffi::OCSP_id_issuer_cmp(cert_id, expected_id) == 0 };
        unsafe { ocsp_ffi::OCSP_CERTID_free(expected_id) };
        if !issuer_matches {
            return Err("OCSP request certificate issuer does not match the configured CA".into());
        }
        let serial = serial_from_asn1_integer(serial)?;
        let status = index
            .get(&serial)
            .cloned()
            .unwrap_or(OcspIndexStatus::Unknown);
        let (status_code, reason, revoked_at) = match status {
            OcspIndexStatus::Good => (CERT_STATUS_GOOD, REVOKED_STATUS_UNSPECIFIED, None),
            OcspIndexStatus::Revoked(at) => {
                (CERT_STATUS_REVOKED, REVOKED_STATUS_UNSPECIFIED, Some(at))
            }
            OcspIndexStatus::Unknown => (CERT_STATUS_UNKNOWN, REVOKED_STATUS_UNSPECIFIED, None),
        };
        let revoked_time = match revoked_at {
            Some(at) => Some(
                Asn1Time::from_str(&at)
                    .map_err(|error| format!("parse OCSP index revocation time: {error}"))?,
            ),
            None => None,
        };
        let revoked_ptr = revoked_time
            .as_ref()
            .map(|time| time.as_ptr().cast::<c_void>())
            .unwrap_or(std::ptr::null_mut());
        let single = unsafe {
            ocsp_ffi::OCSP_basic_add1_status(
                basic.as_ptr().cast::<ocsp_ffi::OcspBasicResp>(),
                cert_id,
                status_code,
                reason,
                revoked_ptr,
                this_update.as_ptr().cast::<c_void>(),
                next_update.as_ptr().cast::<c_void>(),
            )
        };
        if single.is_null() {
            return Err("add OCSP single response".into());
        }
    }
    let nonce_result =
        unsafe { ocsp_ffi::OCSP_copy_nonce(basic.as_ptr().cast::<c_void>(), request_ptr) };
    if nonce_result == 0 {
        return Err("copy OCSP request nonce".into());
    }
    for cert in responder_certs.iter().chain(chain_certs.iter()) {
        let added = unsafe {
            ocsp_ffi::OCSP_basic_add1_cert(
                basic.as_ptr().cast::<ocsp_ffi::OcspBasicResp>(),
                cert.as_ptr().cast::<c_void>(),
            )
        };
        if added != 1 {
            return Err("add OCSP response certificate".into());
        }
    }
    let signed = unsafe {
        ocsp_ffi::OCSP_basic_sign(
            basic.as_ptr().cast::<ocsp_ffi::OcspBasicResp>(),
            signer.as_ptr().cast::<c_void>(),
            key.as_ptr().cast::<c_void>(),
            ocsp_ffi::EVP_sha256(),
            std::ptr::null_mut(),
            OCSP_NOCERTS,
        )
    };
    if signed != 1 {
        return Err("sign OCSP response".into());
    }
    let response = OcspResponse::create(OcspResponseStatus::SUCCESSFUL, Some(&basic))
        .map_err(|error| format!("create OCSP response: {error}"))?;
    let encoded = response
        .to_der()
        .map_err(|error| format!("encode OCSP response: {error}"))?;
    let parsed = OcspResponse::from_der(&encoded)
        .map_err(|error| format!("parse generated OCSP response: {error}"))?;
    if parsed.status() != OcspResponseStatus::SUCCESSFUL {
        return Err("generated OCSP response status is not successful".into());
    }
    parsed
        .basic()
        .map_err(|error| format!("read generated OCSP basic response: {error}"))?;
    Ok(encoded)
}

struct ResponseCache {
    responses: HashMap<Vec<u8>, (Instant, Vec<u8>)>,
    index_state: Option<(std::time::SystemTime, u64)>,
    material_fingerprint: Option<[u8; 32]>,
}

impl ResponseCache {
    fn new() -> Self {
        Self {
            responses: HashMap::new(),
            index_state: None,
            material_fingerprint: None,
        }
    }
}

fn index_state(path: &Path) -> Option<(std::time::SystemTime, u64)> {
    let metadata = std::fs::metadata(path).ok()?;
    let modified = metadata.modified().ok()?;
    Some((modified, metadata.len()))
}

fn ocsp_material_fingerprint(config: &OcspResponderConfig) -> Result<[u8; 32], String> {
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    for (label, path) in [
        ("ca-cert", Some(config.ca_cert.as_path())),
        ("responder-cert", Some(config.responder_cert.as_path())),
        ("responder-key", Some(config.responder_key.as_path())),
        ("chain-cert", config.chain_cert.as_deref()),
    ] {
        context.update(label.as_bytes());
        context.update(&[0]);
        match path {
            Some(path) => {
                let bytes = std::fs::read(path)
                    .map_err(|error| format!("read OCSP {label} {}: {error}", path.display()))?;
                context.update(&(bytes.len() as u64).to_le_bytes());
                context.update(&crate::security_config::sha256_fingerprint(&bytes));
            }
            None => context.update(b"none"),
        }
        context.update(&[0]);
    }
    let digest = context.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    Ok(out)
}

struct OcspRateLimiter {
    limit: u32,
    windows: Mutex<HashMap<IpAddr, (Instant, u32)>>,
}

impl OcspRateLimiter {
    fn new(limit: u32) -> Self {
        Self {
            limit,
            windows: Mutex::new(HashMap::new()),
        }
    }

    fn allow(&self, client: IpAddr) -> bool {
        let now = Instant::now();
        let mut windows = self.windows.lock().unwrap();
        if windows.len() >= MAX_RATE_LIMIT_CLIENTS && !windows.contains_key(&client) {
            windows.retain(|_, (start, _)| now.duration_since(*start) < RATE_LIMIT_WINDOW);
            if windows.len() >= MAX_RATE_LIMIT_CLIENTS {
                return false;
            }
        }
        let entry = windows.entry(client).or_insert((now, 0));
        if now.duration_since(entry.0) >= RATE_LIMIT_WINDOW {
            *entry = (now, 0);
        }
        if entry.1 >= self.limit {
            return false;
        }
        entry.1 = entry.1.saturating_add(1);
        true
    }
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
    let fingerprint_result = ocsp_material_fingerprint(&config);
    let response = {
        let cache_key = request.clone();
        let mut cache = cache.lock().unwrap();
        match fingerprint_result {
            Ok(fingerprint) => {
                let state = index_state(&config.index_file);
                if cache.material_fingerprint != Some(fingerprint) || cache.index_state != state {
                    cache.responses.clear();
                    cache.material_fingerprint = Some(fingerprint);
                    cache.index_state = state;
                }
            }
            Err(error) => {
                cache.responses.clear();
                cache.material_fingerprint = None;
                cache.index_state = None;
                return write_http_response(
                    stream,
                    "500 Internal Server Error",
                    "text/plain",
                    error.as_bytes(),
                );
            }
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
        (Some(cert), Some(key)) => Some(Arc::new(OcspTlsReload::new(
            cert.clone(),
            key.clone(),
            config.tls_client_ca.clone(),
        )?)),
        _ => None,
    };
    let rate_limiter = OcspRateLimiter::new(config.rate_limit_per_min);
    let auth_token = match &config.auth_token_file {
        Some(path) => Some(Arc::new(read_ocsp_auth_token(path)?)),
        None => None,
    };
    let join = std::thread::Builder::new()
        .name("qaxon-ocsp-responder".into())
        .spawn(move || {
            while !shutdown_thread.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, peer)) => {
                        let rate_allowed = rate_limiter.allow(peer.ip());
                        if !rate_allowed && tls_reload.is_none() {
                            let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
                            // Drain already-buffered request bytes so closing
                            // the socket does not reset the connection before
                            // the client reads the 429 response.
                            if stream.set_nonblocking(true).is_ok() {
                                let mut drain = [0u8; 4096];
                                let mut total = 0usize;
                                while total < MAX_OCSP_REQUEST_BYTES {
                                    match stream.read(&mut drain) {
                                        Ok(0) | Err(_) => break,
                                        Ok(read) => total += read,
                                    }
                                }
                                let _ = stream.set_nonblocking(false);
                            }
                            write_http_response_with_headers(
                                &mut stream,
                                "429 Too Many Requests",
                                "text/plain",
                                b"OCSP rate limit exceeded",
                                &[("Retry-After", "60")],
                            );
                            let _ = stream.shutdown(std::net::Shutdown::Write);
                            continue;
                        }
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
                                if !rate_allowed {
                                    write_http_response_with_headers(
                                        &mut tls,
                                        "429 Too Many Requests",
                                        "text/plain",
                                        b"OCSP rate limit exceeded",
                                        &[("Retry-After", "60")],
                                    );
                                } else {
                                    handle_ocsp_connection(
                                        &mut tls, config, active, cache, auth_token,
                                    );
                                }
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
