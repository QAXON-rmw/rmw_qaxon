//! Native PKCS#11 signing provider for QAXON.
//!
//! QAXON loads the configured PKCS#11 module with `dlopen`, obtains its
//! `CK_FUNCTION_LIST`, selects the configured token/slot, optionally logs in
//! with a PIN read from a checked `0600` file, finds the private-key object by
//! label or hex ID, and signs through a persistent read-only session. The
//! selected key is validated against the TLS certificate public key at
//! startup by the caller's self-test.
//!
//! No PKCS#11 crate is required; the small ABI surface used here is declared
//! directly and guarded by a mutex per session. The module is intentionally
//! kept initialized for process lifetime so credential reloads cannot finalize
//! a module while another cached signer is still using it.

use std::collections::{HashMap, HashSet};
use std::ffi::{c_void, CString};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use openssl::bn::BigNum;
use openssl::ecdsa::EcdsaSig;
use openssl::hash::{hash, MessageDigest};
use openssl::x509::X509;
use rustls::SignatureScheme;
use rustls_pki_types::SubjectPublicKeyInfoDer;

use crate::der::{oid_content, read_exact_tlv, read_tlv};

type CkRv = libc::c_ulong;
type CkUl = libc::c_ulong;
type CkBool = u8;
type CkSessionHandle = CkUl;
type CkSlotId = CkUl;
type CkObjectHandle = CkUl;
type CkMechanismType = CkUl;

const CKR_OK: CkRv = 0;
const CKR_USER_ALREADY_LOGGED_IN: CkRv = 0x100;
const CKR_CRYPTOKI_ALREADY_INITIALIZED: CkRv = 0x191;
const CKR_BUFFER_TOO_SMALL: CkRv = 0x150;
const CKF_SERIAL_SESSION: CkUl = 0x4;
const CKU_USER: CkUl = 1;
const CKA_CLASS: CkUl = 0x000;
const CKA_TOKEN: CkUl = 0x001;
const CKA_PRIVATE: CkUl = 0x002;
const CKA_LABEL: CkUl = 0x003;
const CKA_ID: CkUl = 0x102;
const CKA_SENSITIVE: CkUl = 0x103;
const CKA_SIGN: CkUl = 0x108;
const CKO_PRIVATE_KEY: CkUl = 0x3;
const CKM_RSA_PKCS_PSS: CkMechanismType = 0x0000_000d;
const CKM_SHA256_RSA_PKCS_PSS: CkMechanismType = 0x0000_0043;
const CKM_SHA384_RSA_PKCS_PSS: CkMechanismType = 0x0000_0044;
const CKM_SHA512_RSA_PKCS_PSS: CkMechanismType = 0x0000_0045;
const CKM_ECDSA: CkMechanismType = 0x0000_1041;
const CKM_ECDSA_SHA256: CkMechanismType = 0x0000_1044;
const CKM_ECDSA_SHA384: CkMechanismType = 0x0000_1045;
const CKM_ECDSA_SHA512: CkMechanismType = 0x0000_1046;
const CKM_EDDSA: CkMechanismType = 0x0000_1057;
const QAXON_PKCS11_ATTESTATION_OID: &str = "1.3.6.1.4.1.55555.1.1";
const CKM_SHA256: CkUl = 0x250;
const CKM_SHA384: CkUl = 0x260;
const CKM_SHA512: CkUl = 0x270;
const CKG_MGF1_SHA256: CkUl = 0x2;
const CKG_MGF1_SHA384: CkUl = 0x3;
const CKG_MGF1_SHA512: CkUl = 0x4;

#[repr(C)]
#[derive(Clone, Copy)]
struct CkVersion {
    major: u8,
    minor: u8,
}

#[repr(C)]
struct CkAttribute {
    type_: CkUl,
    p_value: *mut c_void,
    value_len: CkUl,
}

#[repr(C)]
struct CkMechanism {
    mechanism: CkMechanismType,
    p_parameter: *mut c_void,
    parameter_len: CkUl,
}

#[repr(C)]
#[allow(non_snake_case)]
struct CkRsaPkcsPssParams {
    hash_alg: CkMechanismType,
    mgf: CkUl,
    s_len: CkUl,
}

type InitializeFn = unsafe extern "C" fn(*mut c_void) -> CkRv;
type GetSlotListFn = unsafe extern "C" fn(CkBool, *mut CkSlotId, *mut CkUl) -> CkRv;
type GetTokenInfoFn = unsafe extern "C" fn(CkSlotId, *mut c_void) -> CkRv;
type GetMechanismListFn = unsafe extern "C" fn(CkSlotId, *mut CkMechanismType, *mut CkUl) -> CkRv;
type OpenSessionFn =
    unsafe extern "C" fn(CkSlotId, CkUl, *mut c_void, *mut c_void, *mut CkSessionHandle) -> CkRv;
type CloseSessionFn = unsafe extern "C" fn(CkSessionHandle) -> CkRv;
type LoginFn = unsafe extern "C" fn(CkSessionHandle, CkUl, *mut c_void, CkUl) -> CkRv;
type LogoutFn = unsafe extern "C" fn(CkSessionHandle) -> CkRv;
type FindObjectsInitFn = unsafe extern "C" fn(CkSessionHandle, *mut CkAttribute, CkUl) -> CkRv;
type FindObjectsFn =
    unsafe extern "C" fn(CkSessionHandle, *mut CkObjectHandle, CkUl, *mut CkUl) -> CkRv;
type FindObjectsFinalFn = unsafe extern "C" fn(CkSessionHandle) -> CkRv;
type GetAttributeValueFn =
    unsafe extern "C" fn(CkSessionHandle, CkObjectHandle, *mut CkAttribute, CkUl) -> CkRv;
type SignInitFn = unsafe extern "C" fn(CkSessionHandle, *mut CkMechanism, CkObjectHandle) -> CkRv;
type SignFn =
    unsafe extern "C" fn(CkSessionHandle, *mut c_void, CkUl, *mut c_void, *mut CkUl) -> CkRv;
type GetFunctionListFn = unsafe extern "C" fn(*mut *mut CkFunctionListRaw) -> CkRv;

/// Prefix of the PKCS#11 `CK_FUNCTION_LIST` through `C_Sign` (the remaining
/// fields are unused by QAXON). Function pointers are stored as opaque
/// pointers to avoid declaring the entire v2.40 API; offsets match the C ABI.
#[repr(C)]
struct CkFunctionListRaw {
    version: CkVersion,
    c_initialize: *const c_void,
    c_finalize: *const c_void,
    c_get_info: *const c_void,
    c_get_function_list: *const c_void,
    c_get_slot_list: *const c_void,
    c_get_slot_info: *const c_void,
    c_get_token_info: *const c_void,
    c_get_mechanism_list: *const c_void,
    c_get_mechanism_info: *const c_void,
    c_init_token: *const c_void,
    c_init_pin: *const c_void,
    c_set_pin: *const c_void,
    c_open_session: *const c_void,
    c_close_session: *const c_void,
    c_close_all_sessions: *const c_void,
    c_get_session_info: *const c_void,
    c_get_operation_state: *const c_void,
    c_set_operation_state: *const c_void,
    c_login: *const c_void,
    c_logout: *const c_void,
    c_create_object: *const c_void,
    c_copy_object: *const c_void,
    c_destroy_object: *const c_void,
    c_get_object_size: *const c_void,
    c_get_attribute_value: *const c_void,
    c_set_attribute_value: *const c_void,
    c_find_objects_init: *const c_void,
    c_find_objects: *const c_void,
    c_find_objects_final: *const c_void,
    c_encrypt_init: *const c_void,
    c_encrypt: *const c_void,
    c_encrypt_update: *const c_void,
    c_encrypt_final: *const c_void,
    c_decrypt_init: *const c_void,
    c_decrypt: *const c_void,
    c_decrypt_update: *const c_void,
    c_decrypt_final: *const c_void,
    c_digest_init: *const c_void,
    c_digest: *const c_void,
    c_digest_update: *const c_void,
    c_digest_key: *const c_void,
    c_digest_final: *const c_void,
    c_sign_init: *const c_void,
    c_sign: *const c_void,
}

// SAFETY: function pointers and module handles are process-wide immutable
// values; concurrent calls into the token are serialized by SessionInner's
// mutex in Pkcs11Signer.
unsafe impl Send for CkFunctionListRaw {}
unsafe impl Sync for CkFunctionListRaw {}

struct LoadedModule {
    _handle: *mut c_void,
    functions: *mut CkFunctionListRaw,
}

// SAFETY: see above; module lifetime is process-wide and never unloaded.
unsafe impl Send for LoadedModule {}
unsafe impl Sync for LoadedModule {}

fn loaded_modules() -> &'static Mutex<HashMap<PathBuf, Arc<LoadedModule>>> {
    static MODULES: std::sync::OnceLock<Mutex<HashMap<PathBuf, Arc<LoadedModule>>>> =
        std::sync::OnceLock::new();
    MODULES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn function_ptr<T: Copy>(field: *const c_void, name: &str) -> Result<T, String> {
    if field.is_null() {
        return Err(format!("PKCS#11 module does not implement {name}"));
    }
    // Function pointer and void pointer representations are identical on the
    // supported Unix ABIs.
    let size = std::mem::size_of::<T>();
    if size != std::mem::size_of::<*const c_void>() {
        return Err(format!("unsupported function pointer size for {name}"));
    }
    Ok(unsafe { std::mem::transmute_copy(&field) })
}

fn ck_error(operation: &str, code: CkRv) -> String {
    format!("PKCS#11 {operation} failed with CKR=0x{code:08x}")
}

fn load_module(path: &Path) -> Result<Arc<LoadedModule>, String> {
    let canonical = std::fs::canonicalize(path)
        .map_err(|error| format!("resolve PKCS#11 module {}: {error}", path.display()))?;
    if !canonical.is_file() {
        return Err(format!(
            "PKCS#11 module {} is not a regular file",
            canonical.display()
        ));
    }
    if let Some(module) = loaded_modules().lock().unwrap().get(&canonical).cloned() {
        return Ok(module);
    }
    let c_path = CString::new(canonical.to_string_lossy().as_bytes())
        .map_err(|_| "PKCS#11 module path contains a NUL byte".to_string())?;
    let handle = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    if handle.is_null() {
        let error = unsafe {
            let ptr = libc::dlerror();
            if ptr.is_null() {
                "unknown dlopen error".to_string()
            } else {
                std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned()
            }
        };
        return Err(format!(
            "load PKCS#11 module {}: {error}",
            canonical.display()
        ));
    }
    let symbol = CString::new("C_GetFunctionList").unwrap();
    let symbol_ptr = unsafe { libc::dlsym(handle, symbol.as_ptr()) };
    if symbol_ptr.is_null() {
        unsafe { libc::dlclose(handle) };
        return Err(format!(
            "PKCS#11 module {} has no C_GetFunctionList symbol",
            canonical.display()
        ));
    }
    let get_function_list: GetFunctionListFn = unsafe { std::mem::transmute_copy(&symbol_ptr) };
    let mut functions: *mut CkFunctionListRaw = std::ptr::null_mut();
    let rv = unsafe { get_function_list(&mut functions) };
    if rv != CKR_OK || functions.is_null() {
        unsafe { libc::dlclose(handle) };
        return Err(ck_error("C_GetFunctionList", rv));
    }
    let raw = unsafe { &*functions };
    let initialize: InitializeFn = function_ptr(raw.c_initialize, "C_Initialize")?;
    let rv = unsafe { initialize(std::ptr::null_mut()) };
    if rv != CKR_OK && rv != CKR_CRYPTOKI_ALREADY_INITIALIZED {
        unsafe { libc::dlclose(handle) };
        return Err(ck_error("C_Initialize", rv));
    }
    let module = Arc::new(LoadedModule {
        _handle: handle,
        functions,
    });
    loaded_modules()
        .lock()
        .unwrap()
        .insert(canonical, module.clone());
    Ok(module)
}

struct TokenSession {
    handles: *mut CkFunctionListRaw,
    session: CkSessionHandle,
    logged_in: bool,
    key_handle: CkObjectHandle,
    curve_bytes: Option<usize>,
    mechanism: CkMechanismType,
    digest: Option<MessageDigest>,
    prehash: bool,
    _module: Arc<LoadedModule>,
}

// SAFETY: all token calls are made while holding the Mutex in Pkcs11Signer.
unsafe impl Send for TokenSession {}

impl Drop for TokenSession {
    fn drop(&mut self) {
        let raw = unsafe { &*self.handles };
        if let Ok(logout) = function_ptr::<LogoutFn>(raw.c_logout, "C_Logout") {
            if self.logged_in {
                let _ = unsafe { logout(self.session) };
            }
        }
        if let Ok(close) = function_ptr::<CloseSessionFn>(raw.c_close_session, "C_CloseSession") {
            let _ = unsafe { close(self.session) };
        }
    }
}

fn read_pin() -> Result<Option<Vec<u8>>, String> {
    if let Some(path) = crate::security_config::env_nonempty("QAXON_PKCS11_PIN_FILE") {
        let bytes =
            crate::security_config::read_private_key_bytes(Path::new(&path), "PKCS#11 PIN file")?;
        let bytes = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
        let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
        if bytes.is_empty() {
            return Err("QAXON_PKCS11_PIN_FILE is empty".into());
        }
        return Ok(Some(bytes.to_vec()));
    }
    if let Ok(pin) = std::env::var("QAXON_PKCS11_PIN") {
        if !pin.is_empty() {
            return Ok(Some(pin.into_bytes()));
        }
    }
    Ok(None)
}

fn token_label(raw: &[u8; 32]) -> String {
    String::from_utf8_lossy(raw)
        .trim_end_matches(' ')
        .trim_end_matches('\0')
        .to_string()
}

fn ck_field(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .trim_matches(|c| c == ' ' || c == '\0')
        .to_string()
}

struct Pkcs11TokenInfo {
    label: String,
    manufacturer: String,
    model: String,
    serial: String,
    hardware_version: (u8, u8),
    firmware_version: (u8, u8),
}

fn read_token_info(raw: &CkFunctionListRaw, slot: CkSlotId) -> Result<Pkcs11TokenInfo, String> {
    let get_token_info: GetTokenInfoFn = function_ptr(raw.c_get_token_info, "C_GetTokenInfo")?;
    #[repr(C, align(8))]
    struct TokenInfoBuf {
        bytes: [u8; 1024],
    }
    let mut info = TokenInfoBuf { bytes: [0u8; 1024] };
    let rv = unsafe { get_token_info(slot, &mut info as *mut _ as *mut c_void) };
    if rv != CKR_OK {
        return Err(ck_error("C_GetTokenInfo", rv));
    }
    let bytes = &info.bytes;
    Ok(Pkcs11TokenInfo {
        label: ck_field(&bytes[0..32]),
        manufacturer: ck_field(&bytes[32..64]),
        model: ck_field(&bytes[64..96]),
        serial: ck_field(&bytes[96..112]),
        hardware_version: (bytes[216], bytes[217]),
        firmware_version: (bytes[218], bytes[219]),
    })
}

fn expected_token_field(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn enforce_token_identity(info: &Pkcs11TokenInfo) -> Result<(), String> {
    for (env_name, actual, label) in [
        (
            "QAXON_PKCS11_EXPECT_TOKEN_LABEL",
            info.label.as_str(),
            "label",
        ),
        (
            "QAXON_PKCS11_EXPECT_TOKEN_MANUFACTURER",
            info.manufacturer.as_str(),
            "manufacturer",
        ),
        (
            "QAXON_PKCS11_EXPECT_TOKEN_MODEL",
            info.model.as_str(),
            "model",
        ),
        (
            "QAXON_PKCS11_EXPECT_TOKEN_SERIAL",
            info.serial.as_str(),
            "serial",
        ),
    ] {
        if let Some(expected) = expected_token_field(env_name) {
            if actual != expected {
                return Err(format!(
                    "PKCS#11 token {label} mismatch: expected '{expected}', got '{actual}'"
                ));
            }
        }
    }
    if info.serial.is_empty() {
        return Err("PKCS#11 token reports an empty serial number".into());
    }
    Ok(())
}

struct QaxonAttestationBinding {
    serial: String,
    manufacturer: String,
    model: String,
    spki_sha256: Vec<u8>,
    nonce: Vec<u8>,
    issued_at: i64,
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn parse_qaxon_attestation_binding(value: &[u8]) -> Result<QaxonAttestationBinding, String> {
    let seq = read_exact_tlv(value, 0x30, "QAXON PKCS#11 attestation binding")?;
    let mut pos = 0;
    let version = read_tlv(seq.content, &mut pos, "attestation binding version")?;
    if version.tag != 0x02 || version.content != [1] {
        return Err("unsupported PKCS#11 attestation binding version".into());
    }
    let mut read_utf8 = |label: &str| -> Result<String, String> {
        let field = read_tlv(seq.content, &mut pos, label)?;
        if field.tag != 0x0c {
            return Err(format!("invalid {label} in PKCS#11 attestation binding"));
        }
        std::str::from_utf8(field.content)
            .map(str::to_string)
            .map_err(|_| format!("non-UTF8 {label} in PKCS#11 attestation binding"))
    };
    let serial = read_utf8("token serial")?;
    let manufacturer = read_utf8("token manufacturer")?;
    let model = read_utf8("token model")?;
    let spki = read_tlv(seq.content, &mut pos, "key SPKI hash")?;
    if spki.tag != 0x04 || spki.content.len() != 32 {
        return Err("PKCS#11 attestation key SPKI hash must be 32 bytes".into());
    }
    let nonce = read_tlv(seq.content, &mut pos, "attestation nonce")?;
    if nonce.tag != 0x04 || nonce.content.is_empty() || nonce.content.len() > 128 {
        return Err("invalid PKCS#11 attestation nonce length".into());
    }
    let issued = read_tlv(seq.content, &mut pos, "attestation issuedAt")?;
    if issued.tag != 0x02 || issued.content.is_empty() || issued.content[0] & 0x80 != 0 {
        return Err("invalid PKCS#11 attestation issuedAt".into());
    }
    let mut issued_at = 0i64;
    for byte in issued.content {
        issued_at = issued_at
            .checked_mul(256)
            .and_then(|value| value.checked_add(*byte as i64))
            .ok_or_else(|| "PKCS#11 attestation issuedAt overflow".to_string())?;
    }
    if pos != seq.content.len() {
        return Err("trailing fields in PKCS#11 attestation binding".into());
    }
    Ok(QaxonAttestationBinding {
        serial,
        manufacturer,
        model,
        spki_sha256: spki.content.to_vec(),
        nonce: nonce.content.to_vec(),
        issued_at,
    })
}

fn extract_qaxon_attestation_binding(cert_der: &[u8]) -> Result<QaxonAttestationBinding, String> {
    let expected_oid = oid_content(QAXON_PKCS11_ATTESTATION_OID)
        .map_err(|error| format!("encode QAXON attestation OID: {error}"))?;
    let outer = read_exact_tlv(cert_der, 0x30, "PKCS#11 attestation certificate")?;
    let mut pos = 0;
    let tbs = read_tlv(outer.content, &mut pos, "TBSCertificate")?;
    if tbs.tag != 0x30 {
        return Err("invalid TBSCertificate in PKCS#11 attestation".into());
    }
    let mut tpos = 0;
    let mut extensions_value = None;
    while tpos < tbs.content.len() {
        let field = read_tlv(tbs.content, &mut tpos, "TBSCertificate field")?;
        if field.tag == 0xa3 {
            extensions_value = Some(field.content.to_vec());
        }
    }
    let extensions_wrapper = extensions_value
        .ok_or_else(|| "PKCS#11 attestation certificate has no extensions".to_string())?;
    let extensions = read_exact_tlv(&extensions_wrapper, 0x30, "Extensions")?;
    let mut epos = 0;
    let mut value: Option<Vec<u8>> = None;
    while epos < extensions.content.len() {
        let ext = read_tlv(extensions.content, &mut epos, "Extension")?;
        if ext.tag != 0x30 {
            return Err("invalid Extension tag in PKCS#11 attestation".into());
        }
        let mut xpos = 0;
        let oid = read_tlv(ext.content, &mut xpos, "extension OID")?;
        if oid.tag != 0x06 {
            return Err("invalid extension OID in PKCS#11 attestation".into());
        }
        let mut next = read_tlv(ext.content, &mut xpos, "extension value")?;
        if next.tag == 0x01 {
            if next.content.len() != 1 {
                return Err("invalid extension critical boolean".into());
            }
            next = read_tlv(ext.content, &mut xpos, "extension extnValue")?;
        }
        if next.tag != 0x04 || xpos != ext.content.len() {
            return Err("invalid extension extnValue in PKCS#11 attestation".into());
        }
        if oid.content == expected_oid.as_slice() {
            if value.is_some() {
                return Err("duplicate QAXON PKCS#11 attestation binding extension".into());
            }
            value = Some(next.content.to_vec());
        }
    }
    let value = value.ok_or_else(|| {
        format!(
            "PKCS#11 attestation certificate is missing QAXON binding extension {QAXON_PKCS11_ATTESTATION_OID}"
        )
    })?;
    parse_qaxon_attestation_binding(&value)
}

fn expected_attestation_nonce() -> Result<Vec<u8>, String> {
    if let Some(path) = expected_token_field("QAXON_PKCS11_ATTESTATION_NONCE_FILE") {
        let bytes = crate::security_config::read_private_key_bytes(
            Path::new(&path),
            "PKCS#11 attestation nonce file",
        )?;
        let bytes = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
        let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
        if bytes.is_empty() || bytes.len() > 128 {
            return Err("QAXON_PKCS11_ATTESTATION_NONCE_FILE is empty or too long".into());
        }
        return Ok(bytes.to_vec());
    }
    if let Ok(nonce) = std::env::var("QAXON_PKCS11_ATTESTATION_NONCE") {
        if !nonce.is_empty() && nonce.len() <= 128 {
            return Ok(nonce.into_bytes());
        }
    }
    Err(
        "PKCS#11 attestation requires QAXON_PKCS11_ATTESTATION_NONCE_FILE or QAXON_PKCS11_ATTESTATION_NONCE for challenge freshness"
            .into(),
    )
}

fn pkcs11_attestation_replay_cache() -> &'static Mutex<HashSet<[u8; 32]>> {
    static SEEN: std::sync::OnceLock<Mutex<HashSet<[u8; 32]>>> = std::sync::OnceLock::new();
    SEEN.get_or_init(|| Mutex::new(HashSet::new()))
}

fn attestation_fingerprint_hex(fingerprint: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in fingerprint {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn reject_replayed_attestation(fingerprint: &[u8; 32]) -> Result<(), String> {
    let hex = attestation_fingerprint_hex(fingerprint);
    if pkcs11_attestation_replay_cache()
        .lock()
        .map_err(|_| "PKCS#11 attestation replay cache is poisoned".to_string())?
        .contains(fingerprint)
    {
        return Err("PKCS#11 attestation certificate was already used (replay rejected)".into());
    }
    if let Some(path) = expected_token_field("QAXON_PKCS11_ATTESTATION_REPLAY_FILE") {
        let path = Path::new(&path);
        if path.exists() {
            let bytes = crate::security_config::read_private_key_bytes(
                path,
                "PKCS#11 attestation replay file",
            )?;
            let text = String::from_utf8_lossy(&bytes);
            if text.lines().any(|line| line.trim() == hex) {
                return Err(
                    "PKCS#11 attestation certificate was already recorded (replay rejected)".into(),
                );
            }
        }
    }
    Ok(())
}

fn record_attestation_use(fingerprint: &[u8; 32]) -> Result<(), String> {
    let hex = attestation_fingerprint_hex(fingerprint);
    if let Some(path) = expected_token_field("QAXON_PKCS11_ATTESTATION_REPLAY_FILE") {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .map_err(|error| format!("open PKCS#11 attestation replay file {path}: {error}"))?;
        writeln!(file, "{hex}")
            .map_err(|error| format!("write PKCS#11 attestation replay file {path}: {error}"))?;
    }
    pkcs11_attestation_replay_cache()
        .lock()
        .map_err(|_| "PKCS#11 attestation replay cache is poisoned".to_string())?
        .insert(*fingerprint);
    Ok(())
}

fn verify_pkcs11_token_attestation(
    public: &openssl::pkey::PKeyRef<openssl::pkey::Public>,
    token: &Pkcs11TokenInfo,
    certificate_path: &str,
) -> Result<(), String> {
    let require = std::env::var("QAXON_PKCS11_REQUIRE_ATTESTATION")
        .ok()
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false);
    let attestation_path = expected_token_field("QAXON_PKCS11_KEY_ATTESTATION_FILE");
    let ca_path = expected_token_field("QAXON_PKCS11_ATTESTATION_CA_FILE");
    match (&attestation_path, &ca_path) {
        (None, None) => {
            if require {
                return Err(
                    "QAXON_PKCS11_REQUIRE_ATTESTATION=1 requires QAXON_PKCS11_KEY_ATTESTATION_FILE and QAXON_PKCS11_ATTESTATION_CA_FILE"
                        .into(),
                );
            }
            Ok(())
        }
        (Some(_), None) | (None, Some(_)) => Err(
            "QAXON_PKCS11_KEY_ATTESTATION_FILE and QAXON_PKCS11_ATTESTATION_CA_FILE must be set together"
                .into(),
        ),
        (Some(attestation_path), Some(ca_path)) => {
            let attestation_bytes = std::fs::read(attestation_path).map_err(|error| {
                format!(
                    "read PKCS#11 key attestation {}: {error}",
                    attestation_path
                )
            })?;
            let attestation_certs = X509::stack_from_pem(&attestation_bytes)
                .map_err(|error| format!("parse PKCS#11 key attestation {}: {error}", attestation_path))?;
            let leaf = attestation_certs
                .first()
                .ok_or_else(|| "PKCS#11 key attestation contains no certificate".to_string())?;
            let ca_bytes = std::fs::read(ca_path)
                .map_err(|error| format!("read PKCS#11 attestation CA {}: {error}", ca_path))?;
            let ca_certs = X509::stack_from_pem(&ca_bytes)
                .map_err(|error| format!("parse PKCS#11 attestation CA {}: {error}", ca_path))?;
            if ca_certs.is_empty() {
                return Err("PKCS#11 attestation CA file contains no certificates".into());
            }
            let leaf_key = leaf
                .public_key()
                .map_err(|error| format!("read PKCS#11 attestation key: {error}"))?;
            if !public.public_eq(&leaf_key) {
                return Err(format!(
                    "PKCS#11 key attestation {} does not match the TLS certificate public key for {certificate_path}",
                    attestation_path
                ));
            }
            let leaf_der = leaf
                .to_der()
                .map_err(|error| format!("encode PKCS#11 attestation certificate: {error}"))?;
            let binding = extract_qaxon_attestation_binding(&leaf_der)?;
            if binding.serial != token.serial {
                return Err(format!(
                    "PKCS#11 attestation binding serial '{}' does not match token serial '{}'",
                    binding.serial, token.serial
                ));
            }
            if binding.manufacturer != token.manufacturer {
                return Err(format!(
                    "PKCS#11 attestation binding manufacturer '{}' does not match token manufacturer '{}'",
                    binding.manufacturer, token.manufacturer
                ));
            }
            if binding.model != token.model {
                return Err(format!(
                    "PKCS#11 attestation binding model '{}' does not match token model '{}'",
                    binding.model, token.model
                ));
            }
            let public_spki = public
                .public_key_to_der()
                .map_err(|error| format!("encode PKCS#11 certificate SPKI: {error}"))?;
            let expected_key_hash = crate::security_config::sha256_fingerprint(&public_spki);
            if binding.spki_sha256.as_slice() != expected_key_hash {
                return Err(
                    "PKCS#11 attestation binding key SPKI hash does not match the TLS certificate public key"
                        .into(),
                );
            }
            let expected_nonce = expected_attestation_nonce()?;
            if binding.nonce.as_slice() != expected_nonce.as_slice() {
                return Err("PKCS#11 attestation nonce does not match the configured challenge".into());
            }
            let now = now_unix();
            let max_age = std::env::var("QAXON_PKCS11_ATTESTATION_MAX_AGE_SECS")
                .ok()
                .and_then(|value| value.trim().parse::<i64>().ok())
                .unwrap_or(86_400)
                .clamp(60, 365 * 86_400);
            if binding.issued_at > now.saturating_add(300) {
                return Err("PKCS#11 attestation issuedAt is in the future".into());
            }
            if now.saturating_sub(binding.issued_at) > max_age {
                return Err(format!(
                    "PKCS#11 attestation is stale (older than {max_age} seconds)"
                ));
            }
            let openssl_now = openssl::asn1::Asn1Time::days_from_now(0)
                .map_err(|error| format!("read current time: {error}"))?;
            if leaf
                .not_before()
                .compare(&openssl_now)
                .map_err(|error| format!("compare attestation notBefore: {error}"))?
                == std::cmp::Ordering::Greater
                || leaf
                    .not_after()
                    .compare(&openssl_now)
                    .map_err(|error| format!("compare attestation notAfter: {error}"))?
                    == std::cmp::Ordering::Less
            {
                return Err("PKCS#11 key attestation certificate is expired or not yet valid".into());
            }
            let mut store_builder = openssl::x509::store::X509StoreBuilder::new()
                .map_err(|error| format!("create PKCS#11 attestation store: {error}"))?;
            for ca in &ca_certs {
                store_builder
                    .add_cert(ca.clone())
                    .map_err(|error| format!("add PKCS#11 attestation CA: {error}"))?;
            }
            let store = store_builder.build();
            let mut chain = openssl::stack::Stack::new()
                .map_err(|error| format!("create PKCS#11 attestation chain: {error}"))?;
            for cert in attestation_certs.iter().skip(1) {
                chain
                    .push(cert.to_owned())
                    .map_err(|error| format!("push PKCS#11 attestation chain cert: {error}"))?;
            }
            let mut ctx = openssl::x509::X509StoreContext::new()
                .map_err(|error| format!("create PKCS#11 attestation verify context: {error}"))?;
            let verified = ctx
                .init(&store, leaf, &chain, |ctx| ctx.verify_cert())
                .map_err(|error| format!("verify PKCS#11 attestation chain: {error}"))?;
            if !verified {
                return Err("PKCS#11 key attestation does not chain to pinned attestation CA".into());
            }
            let leaf_der = leaf
                .to_der()
                .map_err(|error| format!("encode PKCS#11 attestation certificate: {error}"))?;
            let fingerprint = crate::security_config::sha256_fingerprint(&leaf_der);
            reject_replayed_attestation(&fingerprint)?;
            record_attestation_use(&fingerprint)?;
            Ok(())
        }
    }
}

fn read_key_bool_attribute(
    raw: &CkFunctionListRaw,
    session: CkSessionHandle,
    key: CkObjectHandle,
    attribute: CkUl,
    label: &str,
) -> Result<bool, String> {
    let get_attribute: GetAttributeValueFn =
        function_ptr(raw.c_get_attribute_value, "C_GetAttributeValue")?;
    let mut value: u8 = 0;
    let mut template = CkAttribute {
        type_: attribute,
        p_value: &mut value as *mut u8 as *mut c_void,
        value_len: 1,
    };
    let rv = unsafe { get_attribute(session, key, &mut template, 1) };
    if rv != CKR_OK {
        return Err(ck_error(&format!("C_GetAttributeValue({label})"), rv));
    }
    if template.value_len != 1 {
        return Err(format!(
            "PKCS#11 key attribute {label} returned length {} (expected 1)",
            template.value_len
        ));
    }
    Ok(value != 0)
}

fn validate_key_security_policy(
    raw: &CkFunctionListRaw,
    session: CkSessionHandle,
    key: CkObjectHandle,
) -> Result<(), String> {
    for (attribute, label) in [
        (CKA_TOKEN, "CKA_TOKEN"),
        (CKA_PRIVATE, "CKA_PRIVATE"),
        (CKA_SENSITIVE, "CKA_SENSITIVE"),
        (CKA_SIGN, "CKA_SIGN"),
    ] {
        if !read_key_bool_attribute(raw, session, key, attribute, label)? {
            return Err(format!(
                "PKCS#11 private key policy requires {label}=CK_TRUE"
            ));
        }
    }
    Ok(())
}

fn mechanism_supported(
    raw: &CkFunctionListRaw,
    slot: CkSlotId,
    mechanism: CkMechanismType,
) -> Result<bool, String> {
    let get_list: GetMechanismListFn =
        function_ptr(raw.c_get_mechanism_list, "C_GetMechanismList")?;
    let mut count: CkUl = 0;
    let rv = unsafe { get_list(slot, std::ptr::null_mut(), &mut count) };
    if rv != CKR_OK {
        return Err(ck_error("C_GetMechanismList", rv));
    }
    if count == 0 || count > 4096 {
        return Ok(false);
    }
    let mut list = vec![0 as CkMechanismType; count as usize];
    let rv = unsafe { get_list(slot, list.as_mut_ptr(), &mut count) };
    if rv != CKR_OK {
        return Err(ck_error("C_GetMechanismList", rv));
    }
    list.truncate(count as usize);
    Ok(list.contains(&mechanism))
}

fn find_slot(
    raw: &CkFunctionListRaw,
    slot_id: Option<u64>,
    token_label_filter: Option<&str>,
) -> Result<CkSlotId, String> {
    let get_slot_list: GetSlotListFn = function_ptr(raw.c_get_slot_list, "C_GetSlotList")?;
    let mut count: CkUl = 0;
    let rv = unsafe { get_slot_list(1, std::ptr::null_mut(), &mut count) };
    if rv != CKR_OK {
        return Err(ck_error("C_GetSlotList", rv));
    }
    if count == 0 || count > 1024 {
        return Err("PKCS#11 module reports no token-present slots".into());
    }
    let mut slots = vec![0 as CkSlotId; count as usize];
    let rv = unsafe { get_slot_list(1, slots.as_mut_ptr(), &mut count) };
    if rv != CKR_OK {
        return Err(ck_error("C_GetSlotList", rv));
    }
    slots.truncate(count as usize);
    if let Some(id) = slot_id {
        if slots.contains(&(id as CkSlotId)) {
            return Ok(id as CkSlotId);
        }
        return Err(format!(
            "configured PKCS#11 slot id {id} is not present or has no token"
        ));
    }
    let get_token_info: GetTokenInfoFn = function_ptr(raw.c_get_token_info, "C_GetTokenInfo")?;
    for slot in slots {
        #[repr(C, align(8))]
        struct TokenInfoBuf {
            label: [u8; 32],
            rest: [u8; 1024],
        }
        let mut info = TokenInfoBuf {
            label: [0u8; 32],
            rest: [0u8; 1024],
        };
        let rv = unsafe { get_token_info(slot, &mut info as *mut _ as *mut c_void) };
        if rv != CKR_OK {
            continue;
        }
        let label = token_label(&info.label);
        if token_label_filter.is_none_or(|expected| expected == label) {
            return Ok(slot);
        }
    }
    Err(match token_label_filter {
        Some(label) => format!("no PKCS#11 token with label '{label}' found"),
        None => "no usable PKCS#11 token found".into(),
    })
}

fn select_key(
    raw: &CkFunctionListRaw,
    session: CkSessionHandle,
    key_label: Option<&str>,
    key_id: Option<&[u8]>,
) -> Result<CkObjectHandle, String> {
    if key_label.is_none() && key_id.is_none() {
        return Err(
            "PKCS#11 key selection requires QAXON_PKCS11_KEY_LABEL or QAXON_PKCS11_KEY_ID".into(),
        );
    }
    let mut class = CKO_PRIVATE_KEY;
    let mut label_bytes = key_label.map(|s| s.as_bytes().to_vec());
    let mut id_bytes = key_id.map(|bytes| bytes.to_vec());
    let mut attrs = Vec::new();
    attrs.push(CkAttribute {
        type_: CKA_CLASS,
        p_value: &mut class as *mut CkUl as *mut c_void,
        value_len: std::mem::size_of::<CkUl>() as CkUl,
    });
    if let Some(bytes) = label_bytes.as_mut() {
        attrs.push(CkAttribute {
            type_: CKA_LABEL,
            p_value: bytes.as_mut_ptr() as *mut c_void,
            value_len: bytes.len() as CkUl,
        });
    }
    if let Some(bytes) = id_bytes.as_mut() {
        attrs.push(CkAttribute {
            type_: CKA_ID,
            p_value: bytes.as_mut_ptr() as *mut c_void,
            value_len: bytes.len() as CkUl,
        });
    }
    let find_init: FindObjectsInitFn = function_ptr(raw.c_find_objects_init, "C_FindObjectsInit")?;
    let find: FindObjectsFn = function_ptr(raw.c_find_objects, "C_FindObjects")?;
    let find_final: FindObjectsFinalFn =
        function_ptr(raw.c_find_objects_final, "C_FindObjectsFinal")?;
    let rv = unsafe { find_init(session, attrs.as_mut_ptr(), attrs.len() as CkUl) };
    if rv != CKR_OK {
        return Err(ck_error("C_FindObjectsInit", rv));
    }
    let mut handles = [0 as CkObjectHandle; 8];
    let mut count: CkUl = 0;
    let rv = unsafe {
        find(
            session,
            handles.as_mut_ptr(),
            handles.len() as CkUl,
            &mut count,
        )
    };
    let final_rv = unsafe { find_final(session) };
    if rv != CKR_OK {
        return Err(ck_error("C_FindObjects", rv));
    }
    if final_rv != CKR_OK {
        return Err(ck_error("C_FindObjectsFinal", final_rv));
    }
    if count == 0 {
        return Err("configured PKCS#11 private key was not found".into());
    }
    if count > 1 {
        return Err(format!(
            "PKCS#11 key selector matched {count} private keys; use a unique label/ID"
        ));
    }
    Ok(handles[0])
}

struct Pkcs11SessionSpec {
    module: Arc<LoadedModule>,
    slot: CkSlotId,
    pin: Option<Vec<u8>>,
    key_label: Option<String>,
    key_id: Option<Vec<u8>>,
    curve_bytes: Option<usize>,
    mechanism: CkMechanismType,
    digest: Option<MessageDigest>,
    prehash: bool,
}

impl Drop for Pkcs11SessionSpec {
    fn drop(&mut self) {
        if let Some(pin) = self.pin.as_mut() {
            zeroize::Zeroize::zeroize(pin);
        }
    }
}

impl Pkcs11SessionSpec {
    fn open_session(&self) -> Result<TokenSession, String> {
        let raw = unsafe { &*self.module.functions };
        let open_session: OpenSessionFn = function_ptr(raw.c_open_session, "C_OpenSession")?;
        let mut session_handle: CkSessionHandle = 0;
        let rv = unsafe {
            open_session(
                self.slot,
                CKF_SERIAL_SESSION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut session_handle,
            )
        };
        if rv != CKR_OK {
            return Err(ck_error("C_OpenSession", rv));
        }
        let mut logged_in = false;
        if let Some(pin) = self.pin.as_ref() {
            let mut pin = pin.clone();
            let login: LoginFn = function_ptr(raw.c_login, "C_Login")?;
            let rv = unsafe {
                login(
                    session_handle,
                    CKU_USER,
                    pin.as_mut_ptr() as *mut c_void,
                    pin.len() as CkUl,
                )
            };
            zeroize::Zeroize::zeroize(&mut pin);
            if rv == CKR_OK {
                logged_in = true;
            } else if rv == CKR_USER_ALREADY_LOGGED_IN {
                logged_in = false;
            } else {
                if let Ok(close) =
                    function_ptr::<CloseSessionFn>(raw.c_close_session, "C_CloseSession")
                {
                    let _ = unsafe { close(session_handle) };
                }
                return Err(ck_error("C_Login", rv));
            }
        }
        let key_handle = match select_key(
            raw,
            session_handle,
            self.key_label.as_deref(),
            self.key_id.as_deref(),
        ) {
            Ok(handle) => handle,
            Err(error) => {
                if logged_in {
                    if let Ok(logout) = function_ptr::<LogoutFn>(raw.c_logout, "C_Logout") {
                        let _ = unsafe { logout(session_handle) };
                    }
                }
                if let Ok(close) =
                    function_ptr::<CloseSessionFn>(raw.c_close_session, "C_CloseSession")
                {
                    let _ = unsafe { close(session_handle) };
                }
                return Err(error);
            }
        };
        if let Err(error) = validate_key_security_policy(raw, session_handle, key_handle) {
            if logged_in {
                if let Ok(logout) = function_ptr::<LogoutFn>(raw.c_logout, "C_Logout") {
                    let _ = unsafe { logout(session_handle) };
                }
            }
            if let Ok(close) = function_ptr::<CloseSessionFn>(raw.c_close_session, "C_CloseSession")
            {
                let _ = unsafe { close(session_handle) };
            }
            return Err(error);
        }
        Ok(TokenSession {
            handles: self.module.functions,
            session: session_handle,
            logged_in,
            key_handle,
            curve_bytes: self.curve_bytes,
            mechanism: self.mechanism,
            digest: self.digest,
            prehash: self.prehash,
            _module: self.module.clone(),
        })
    }
}

struct Pkcs11Signer {
    session: Mutex<Option<TokenSession>>,
    spec: Pkcs11SessionSpec,
    scheme: SignatureScheme,
    algorithm: rustls::SignatureAlgorithm,
    spki: SubjectPublicKeyInfoDer<'static>,
}

impl std::fmt::Debug for Pkcs11Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pkcs11Signer")
            .field("scheme", &self.scheme)
            .finish()
    }
}

impl Pkcs11Signer {
    fn sign_with_session(session: &mut TokenSession, message: &[u8]) -> Result<Vec<u8>, String> {
        let raw = unsafe { &*session.handles };
        let sign_init: SignInitFn = function_ptr(raw.c_sign_init, "C_SignInit")?;
        let sign: SignFn = function_ptr(raw.c_sign, "C_Sign")?;
        let digest_bytes = if session.prehash {
            match session.digest {
                Some(digest) => {
                    let digest = hash(digest, message)
                        .map_err(|error| format!("hash PKCS#11 signing input: {error}"))?;
                    Some(digest.to_vec())
                }
                None => None,
            }
        } else {
            None
        };
        let md = session.digest.unwrap_or_else(MessageDigest::sha256);
        let (hash_alg, mgf, s_len) = if md == MessageDigest::sha256() {
            (CKM_SHA256, CKG_MGF1_SHA256, 32)
        } else if md == MessageDigest::sha384() {
            (CKM_SHA384, CKG_MGF1_SHA384, 48)
        } else {
            (CKM_SHA512, CKG_MGF1_SHA512, 64)
        };
        let mut pss_params = CkRsaPkcsPssParams {
            hash_alg,
            mgf,
            s_len,
        };
        let pss_mechanism = matches!(
            session.mechanism,
            CKM_RSA_PKCS_PSS
                | CKM_SHA256_RSA_PKCS_PSS
                | CKM_SHA384_RSA_PKCS_PSS
                | CKM_SHA512_RSA_PKCS_PSS
        );
        let ecdsa_mechanism = matches!(
            session.mechanism,
            CKM_ECDSA | CKM_ECDSA_SHA256 | CKM_ECDSA_SHA384 | CKM_ECDSA_SHA512
        );
        let (mut mechanism, input): (CkMechanism, &[u8]) = if pss_mechanism {
            (
                CkMechanism {
                    mechanism: session.mechanism,
                    p_parameter: &mut pss_params as *mut _ as *mut c_void,
                    parameter_len: std::mem::size_of::<CkRsaPkcsPssParams>() as CkUl,
                },
                digest_bytes.as_deref().unwrap_or(message),
            )
        } else if let Some(digest) = digest_bytes.as_deref() {
            (
                CkMechanism {
                    mechanism: session.mechanism,
                    p_parameter: std::ptr::null_mut(),
                    parameter_len: 0,
                },
                digest,
            )
        } else {
            (
                CkMechanism {
                    mechanism: session.mechanism,
                    p_parameter: std::ptr::null_mut(),
                    parameter_len: 0,
                },
                message,
            )
        };
        let rv = unsafe { sign_init(session.session, &mut mechanism, session.key_handle) };
        if rv != CKR_OK {
            return Err(ck_error("C_SignInit", rv));
        }
        let mut signature_len: CkUl = 0;
        let rv = unsafe {
            sign(
                session.session,
                input.as_ptr() as *mut c_void,
                input.len() as CkUl,
                std::ptr::null_mut(),
                &mut signature_len,
            )
        };
        if rv != CKR_OK {
            return Err(ck_error("C_Sign(size)", rv));
        }
        if signature_len == 0 || signature_len > 16 * 1024 {
            return Err("PKCS#11 module returned an invalid signature length".into());
        }
        let mut signature = vec![0u8; signature_len as usize];
        let mut output_len = signature_len;
        let rv = unsafe {
            sign(
                session.session,
                input.as_ptr() as *mut c_void,
                input.len() as CkUl,
                signature.as_mut_ptr() as *mut c_void,
                &mut output_len,
            )
        };
        if rv == CKR_BUFFER_TOO_SMALL {
            return Err("PKCS#11 signature exceeded queried length".into());
        }
        if rv != CKR_OK {
            return Err(ck_error("C_Sign", rv));
        }
        signature.truncate(output_len as usize);
        if ecdsa_mechanism {
            let curve_bytes = session
                .curve_bytes
                .ok_or_else(|| "PKCS#11 ECDSA curve length missing".to_string())?;
            if signature.len() == curve_bytes * 2 {
                let r = BigNum::from_slice(&signature[..curve_bytes])
                    .map_err(|error| format!("encode PKCS#11 ECDSA r: {error}"))?;
                let s = BigNum::from_slice(&signature[curve_bytes..])
                    .map_err(|error| format!("encode PKCS#11 ECDSA s: {error}"))?;
                let der = EcdsaSig::from_private_components(r, s)
                    .and_then(|sig| sig.to_der())
                    .map_err(|error| format!("convert PKCS#11 ECDSA signature to DER: {error}"))?;
                return Ok(der);
            }
            if signature.len() > 8 && signature[0] == 0x30 {
                // Some PKCS#11 wrappers already emit DER; accept only if it
                // parses (the caller verifies it against the certificate too).
                if EcdsaSig::from_der(&signature).is_ok() {
                    return Ok(signature);
                }
            }
            return Err(format!(
                "PKCS#11 ECDSA signature length {} does not match raw {curve_bytes}-byte components",
                signature.len()
            ));
        }
        Ok(signature)
    }
}

impl Pkcs11Signer {
    fn sign_message(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        let mut guard = self.session.lock().unwrap();
        let first = match guard.as_mut() {
            Some(session) => Self::sign_with_session(session, message),
            None => Err("PKCS#11 session is not open".to_string()),
        };
        match first {
            Ok(signature) => Ok(signature),
            Err(first_error) => {
                // Token reset/session timeout/PIN re-login: close the dead
                // session, open and authenticate a fresh one, then retry once.
                *guard = None;
                let mut reopened = self.spec.open_session().map_err(|reopen_error| {
                    format!("{first_error}; PKCS#11 session reopen failed: {reopen_error}")
                })?;
                let result = Self::sign_with_session(&mut reopened, message);
                *guard = Some(reopened);
                result.map_err(|retry_error| {
                    format!("{first_error}; PKCS#11 retry after reopen failed: {retry_error}")
                })
            }
        }
    }
}

/// A handle referencing a shared `Arc<Pkcs11Signer>` so rustls signer objects
/// do not duplicate/close the single PKCS#11 session.
#[derive(Debug)]
struct Pkcs11SignerHandle {
    signer: Arc<Pkcs11Signer>,
    scheme: SignatureScheme,
}

impl rustls::sign::Signer for Pkcs11SignerHandle {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.signer
            .sign_message(message)
            .map_err(rustls::Error::General)
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

struct Pkcs11SigningKey {
    signer: Arc<Pkcs11Signer>,
    scheme: SignatureScheme,
}

impl rustls::sign::SigningKey for Pkcs11SigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn rustls::sign::Signer>> {
        offered.contains(&self.scheme).then(|| {
            Box::new(Pkcs11SignerHandle {
                signer: self.signer.clone(),
                scheme: self.scheme,
            }) as Box<dyn rustls::sign::Signer>
        })
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(self.signer.spki.clone())
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        self.signer.algorithm
    }
}

impl std::fmt::Debug for Pkcs11SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pkcs11SigningKey")
            .field("scheme", &self.scheme)
            .finish()
    }
}

/// Load a native PKCS#11 signing key and verify it against the leaf
/// certificate public key via a startup sign/verify self-test.
pub(crate) fn load_pkcs11_signer(
    leaf_der: &[u8],
    certificate_path: &str,
) -> Result<(Arc<dyn rustls::sign::SigningKey>, SignatureScheme), String> {
    let module_path = std::env::var("QAXON_PKCS11_MODULE")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "QAXON_PKCS11_MODULE is required for native PKCS#11 signing".to_string())?;
    let slot_id = std::env::var("QAXON_PKCS11_SLOT_ID")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .map(|value| {
            value
                .parse::<u64>()
                .map_err(|_| format!("invalid QAXON_PKCS11_SLOT_ID '{value}'"))
        })
        .transpose()?;
    let token_label = std::env::var("QAXON_PKCS11_TOKEN_LABEL")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let key_label = std::env::var("QAXON_PKCS11_KEY_LABEL")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let key_id = std::env::var("QAXON_PKCS11_KEY_ID")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .map(|value| {
            let hex = value.strip_prefix("0x").unwrap_or(&value);
            if hex.is_empty() || hex.len() % 2 != 0 {
                return Err("QAXON_PKCS11_KEY_ID must be nonempty hex bytes".to_string());
            }
            let mut out = Vec::with_capacity(hex.len() / 2);
            for chunk in hex.as_bytes().as_chunks::<2>().0 {
                let text = std::str::from_utf8(chunk)
                    .map_err(|_| "QAXON_PKCS11_KEY_ID is not valid hex".to_string())?;
                out.push(
                    u8::from_str_radix(text, 16)
                        .map_err(|_| "QAXON_PKCS11_KEY_ID is not valid hex".to_string())?,
                );
            }
            Ok(out)
        })
        .transpose()?;
    let module = load_module(Path::new(&module_path))?;
    let raw = unsafe { &*module.functions };
    let slot = find_slot(raw, slot_id, token_label.as_deref())?;
    let token_info = read_token_info(raw, slot)?;
    enforce_token_identity(&token_info)?;
    crate::security_config::audit_event(
        "pkcs11_token_selected",
        &format!(
            "label={} manufacturer={} model={} serial={} hw={}.{} fw={}.{}",
            token_info.label,
            token_info.manufacturer,
            token_info.model,
            token_info.serial,
            token_info.hardware_version.0,
            token_info.hardware_version.1,
            token_info.firmware_version.0,
            token_info.firmware_version.1
        ),
    );
    let certificate = X509::from_der(leaf_der)
        .map_err(|error| format!("parse certificate {certificate_path}: {error}"))?;
    let public = certificate
        .public_key()
        .map_err(|error| format!("read certificate public key {certificate_path}: {error}"))?;
    verify_pkcs11_token_attestation(&public, &token_info, certificate_path)?;
    let scheme = if public.id() == openssl::pkey::Id::RSA {
        match std::env::var("QAXON_PKCS11_RSA_PSS_HASH")
            .unwrap_or_else(|_| "sha256".to_string())
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "sha256" => SignatureScheme::RSA_PSS_SHA256,
            "sha384" => SignatureScheme::RSA_PSS_SHA384,
            "sha512" => SignatureScheme::RSA_PSS_SHA512,
            other => {
                return Err(format!(
                "invalid QAXON_PKCS11_RSA_PSS_HASH '{other}' (expected sha256, sha384, or sha512)"
            ))
            }
        }
    } else {
        crate::security_config::scheme_for_control_key(&public)?
    };
    let algorithm = match scheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
        | SignatureScheme::ECDSA_NISTP384_SHA384
        | SignatureScheme::ECDSA_NISTP521_SHA512 => rustls::SignatureAlgorithm::ECDSA,
        SignatureScheme::RSA_PSS_SHA256
        | SignatureScheme::RSA_PSS_SHA384
        | SignatureScheme::RSA_PSS_SHA512 => rustls::SignatureAlgorithm::RSA,
        SignatureScheme::ED25519 => rustls::SignatureAlgorithm::ED25519,
        _ => return Err("unsupported PKCS#11 signature scheme".into()),
    };
    let (mechanism, digest, curve_bytes, prehash) = match scheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
        | SignatureScheme::ECDSA_NISTP384_SHA384
        | SignatureScheme::ECDSA_NISTP521_SHA512 => {
            let (digest, curve_bytes, combined) = match scheme {
                SignatureScheme::ECDSA_NISTP256_SHA256 => {
                    (MessageDigest::sha256(), 32usize, CKM_ECDSA_SHA256)
                }
                SignatureScheme::ECDSA_NISTP384_SHA384 => {
                    (MessageDigest::sha384(), 48usize, CKM_ECDSA_SHA384)
                }
                SignatureScheme::ECDSA_NISTP521_SHA512 => {
                    (MessageDigest::sha512(), 66usize, CKM_ECDSA_SHA512)
                }
                _ => unreachable!(),
            };
            if mechanism_supported(raw, slot, CKM_ECDSA)? {
                (CKM_ECDSA, Some(digest), Some(curve_bytes), true)
            } else if mechanism_supported(raw, slot, combined)? {
                (combined, Some(digest), Some(curve_bytes), false)
            } else {
                return Err(format!(
                    "PKCS#11 token supports neither CKM_ECDSA nor combined ECDSA hash-and-sign mechanism 0x{combined:08x}"
                ));
            }
        }
        SignatureScheme::RSA_PSS_SHA256
        | SignatureScheme::RSA_PSS_SHA384
        | SignatureScheme::RSA_PSS_SHA512 => {
            let (digest, combined) = match scheme {
                SignatureScheme::RSA_PSS_SHA256 => {
                    (MessageDigest::sha256(), CKM_SHA256_RSA_PKCS_PSS)
                }
                SignatureScheme::RSA_PSS_SHA384 => {
                    (MessageDigest::sha384(), CKM_SHA384_RSA_PKCS_PSS)
                }
                SignatureScheme::RSA_PSS_SHA512 => {
                    (MessageDigest::sha512(), CKM_SHA512_RSA_PKCS_PSS)
                }
                _ => unreachable!(),
            };
            if mechanism_supported(raw, slot, CKM_RSA_PKCS_PSS)? {
                (CKM_RSA_PKCS_PSS, Some(digest), None, true)
            } else if mechanism_supported(raw, slot, combined)? {
                (combined, Some(digest), None, false)
            } else {
                return Err(format!(
                    "PKCS#11 token supports neither CKM_RSA_PKCS_PSS nor combined RSA-PSS mechanism 0x{combined:08x}"
                ));
            }
        }
        SignatureScheme::ED25519 => {
            if !mechanism_supported(raw, slot, CKM_EDDSA)? {
                return Err("PKCS#11 token does not support CKM_EDDSA".into());
            }
            (CKM_EDDSA, None, None, false)
        }
        _ => return Err("unsupported PKCS#11 signature scheme".into()),
    };
    let spec = Pkcs11SessionSpec {
        module,
        slot,
        pin: read_pin()?,
        key_label,
        key_id,
        curve_bytes,
        mechanism,
        digest,
        prehash,
    };
    let initial_session = spec.open_session()?;
    let spki = SubjectPublicKeyInfoDer::from(
        public
            .public_key_to_der()
            .map_err(|error| format!("encode PKCS#11 certificate SPKI: {error}"))?,
    )
    .into_owned();
    let signer = Arc::new(Pkcs11Signer {
        session: Mutex::new(Some(initial_session)),
        spec,
        scheme,
        algorithm,
        spki,
    });
    let test_message = b"QAXON-PKCS11-SIGNER-SELFTEST-v1";
    let signature = signer.sign_message(test_message)?;
    crate::security_config::verify_control_signature_with_scheme_for_key(
        &public,
        scheme,
        test_message,
        &signature,
    )
    .map_err(|error| format!("PKCS#11 signer self-test failed: {error}"))?;
    let key: Arc<dyn rustls::sign::SigningKey> = Arc::new(Pkcs11SigningKey { signer, scheme });
    Ok((key, scheme))
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::x509::{X509Builder, X509NameBuilder};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn make_ed25519_cert_and_key() -> (String, String) {
        let key = PKey::generate_ed25519().unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "qaxon").unwrap();
        let name = name.build();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        let now = openssl::asn1::Asn1Time::days_from_now(0).unwrap();
        let after = openssl::asn1::Asn1Time::days_from_now(1).unwrap();
        builder.set_not_before(&now).unwrap();
        builder.set_not_after(&after).unwrap();
        builder.sign(&key, MessageDigest::null()).unwrap();
        let cert_pem = builder.build().to_pem().unwrap();
        let key_pem = key.private_key_to_pem_pkcs8().unwrap();
        (
            String::from_utf8(cert_pem).unwrap(),
            String::from_utf8(key_pem).unwrap(),
        )
    }

    fn compile_mock_pkcs11(dir: &Path) -> Option<PathBuf> {
        let source = r#"
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/ecdsa.h>
#include <openssl/bn.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

typedef unsigned char CK_BYTE;
typedef unsigned char CK_BBOOL;
typedef unsigned long CK_ULONG;
typedef CK_ULONG CK_RV;
typedef CK_ULONG CK_SLOT_ID;
typedef CK_ULONG CK_SESSION_HANDLE;
typedef CK_ULONG CK_OBJECT_HANDLE;
typedef CK_ULONG CK_MECHANISM_TYPE;
typedef struct CK_VERSION { CK_BYTE major; CK_BYTE minor; } CK_VERSION;
typedef struct CK_MECHANISM { CK_MECHANISM_TYPE mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;
typedef struct CK_RSA_PKCS_PSS_PARAMS { CK_MECHANISM_TYPE hashAlg; CK_MECHANISM_TYPE mgf; CK_ULONG sLen; } CK_RSA_PKCS_PSS_PARAMS;
typedef struct CK_ATTRIBUTE { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct CK_FUNCTION_LIST {
    CK_VERSION version;
    CK_RV (*C_Initialize)(void *);
    CK_RV (*C_Finalize)(void *);
    CK_RV (*C_GetInfo)(void *);
    CK_RV (*C_GetFunctionList)(struct CK_FUNCTION_LIST **);
    CK_RV (*C_GetSlotList)(CK_BBOOL, CK_SLOT_ID *, CK_ULONG *);
    CK_RV (*C_GetSlotInfo)(CK_SLOT_ID, void *);
    CK_RV (*C_GetTokenInfo)(CK_SLOT_ID, void *);
    CK_RV (*C_GetMechanismList)(CK_SLOT_ID, void *, CK_ULONG *);
    CK_RV (*C_GetMechanismInfo)(CK_SLOT_ID, CK_MECHANISM_TYPE, void *);
    CK_RV (*C_InitToken)(CK_SLOT_ID, CK_BYTE *, CK_ULONG, CK_BYTE *);
    CK_RV (*C_InitPIN)(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG);
    CK_RV (*C_SetPIN)(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG, CK_BYTE *, CK_ULONG);
    CK_RV (*C_OpenSession)(CK_SLOT_ID, CK_ULONG, void *, void *, CK_SESSION_HANDLE *);
    CK_RV (*C_CloseSession)(CK_SESSION_HANDLE);
    CK_RV (*C_CloseAllSessions)(CK_SLOT_ID);
    CK_RV (*C_GetSessionInfo)(CK_SESSION_HANDLE, void *);
    CK_RV (*C_GetOperationState)(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG *);
    CK_RV (*C_SetOperationState)(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG, CK_OBJECT_HANDLE, CK_OBJECT_HANDLE);
    CK_RV (*C_Login)(CK_SESSION_HANDLE, CK_ULONG, CK_BYTE *, CK_ULONG);
    CK_RV (*C_Logout)(CK_SESSION_HANDLE);
    CK_RV (*C_CreateObject)(CK_SESSION_HANDLE, CK_ATTRIBUTE *, CK_ULONG, CK_OBJECT_HANDLE *);
    CK_RV (*C_CopyObject)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE *, CK_ULONG, CK_OBJECT_HANDLE *);
    CK_RV (*C_DestroyObject)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE);
    CK_RV (*C_GetObjectSize)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ULONG *);
    CK_RV (*C_GetAttributeValue)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE *, CK_ULONG);
    CK_RV (*C_SetAttributeValue)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE *, CK_ULONG);
    CK_RV (*C_FindObjectsInit)(CK_SESSION_HANDLE, CK_ATTRIBUTE *, CK_ULONG);
    CK_RV (*C_FindObjects)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE *, CK_ULONG, CK_ULONG *);
    CK_RV (*C_FindObjectsFinal)(CK_SESSION_HANDLE);
    CK_RV (*C_EncryptInit)(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE);
    CK_RV (*C_Encrypt)(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG, CK_BYTE *, CK_ULONG *);
    CK_RV (*C_EncryptUpdate)(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG, CK_BYTE *, CK_ULONG *);
    CK_RV (*C_EncryptFinal)(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG *);
    CK_RV (*C_DecryptInit)(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE);
    CK_RV (*C_Decrypt)(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG, CK_BYTE *, CK_ULONG *);
    CK_RV (*C_DecryptUpdate)(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG, CK_BYTE *, CK_ULONG *);
    CK_RV (*C_DecryptFinal)(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG *);
    CK_RV (*C_DigestInit)(CK_SESSION_HANDLE, CK_MECHANISM *);
    CK_RV (*C_Digest)(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG, CK_BYTE *, CK_ULONG *);
    CK_RV (*C_DigestUpdate)(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG);
    CK_RV (*C_DigestKey)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE);
    CK_RV (*C_DigestFinal)(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG *);
    CK_RV (*C_SignInit)(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE);
    CK_RV (*C_Sign)(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG, CK_BYTE *, CK_ULONG *);
} CK_FUNCTION_LIST;

static int initialized = 0;
static CK_MECHANISM_TYPE last_mechanism = 0;
static CK_MECHANISM_TYPE last_pss_hash = 0x250;
static int fail_first_sign_consumed = 0;

static CK_RV mock_initialize(void *p) { (void)p; if (initialized) return 0x191; initialized = 1; return 0; }
static CK_RV mock_finalize(void *p) { (void)p; initialized = 0; return 0; }
static CK_RV mock_get_info(void *p) { (void)p; return 0; }
static CK_RV mock_get_slot_list(CK_BBOOL present, CK_SLOT_ID *slots, CK_ULONG *count) {
    (void)present;
    if (!slots) { *count = 1; return 0; }
    if (*count < 1) return 0x150;
    slots[0] = 7; *count = 1; return 0;
}
static CK_RV mock_get_slot_info(CK_SLOT_ID slot, void *p) { (void)slot; (void)p; return 0; }
static CK_RV mock_get_token_info(CK_SLOT_ID slot, void *p) {
    if (slot != 7) return 0xE0;
    unsigned char *buf = (unsigned char *)p;
    memset(buf, 0, 256);
    memset(buf, ' ', 112);
    memcpy(buf, "qaxon-test", 10);
    memcpy(buf + 32, "QAXON", 5);
    memcpy(buf + 64, "MOCKHSM", 7);
    memcpy(buf + 96, "SN12345", 7);
    buf[216] = 1; buf[217] = 2;
    buf[218] = 3; buf[219] = 4;
    return 0;
}
static CK_RV mock_get_mechanism_list(CK_SLOT_ID s, void *l, CK_ULONG *c) {
    (void)s;
    CK_ULONG supported[8];
    CK_ULONG count = 0;
    if (getenv("MOCK_PKCS11_DISABLE_RAW_ECDSA")) {
        supported[count++] = 0x1044;
    } else {
        supported[count++] = 0x1041;
    }
    if (getenv("MOCK_PKCS11_DISABLE_RAW_PSS")) {
        supported[count++] = 0x43;
        supported[count++] = 0x44;
        supported[count++] = 0x45;
    } else {
        supported[count++] = 0x0D;
    }
    supported[count++] = 0x1057;
    if (!l) { *c = count; return 0; }
    CK_ULONG n = *c < count ? *c : count;
    memcpy(l, supported, n * sizeof(CK_ULONG));
    *c = n;
    return 0;
}
static CK_RV mock_get_mechanism_info(CK_SLOT_ID s, CK_MECHANISM_TYPE m, void *i) { (void)s; (void)m; (void)i; return 0; }
static CK_RV mock_init_token(CK_SLOT_ID s, CK_BYTE *p, CK_ULONG l, CK_BYTE *label) { (void)s;(void)p;(void)l;(void)label; return 0; }
static CK_RV mock_init_pin(CK_SESSION_HANDLE h, CK_BYTE *p, CK_ULONG l) { (void)h;(void)p;(void)l; return 0; }
static CK_RV mock_set_pin(CK_SESSION_HANDLE h, CK_BYTE *o, CK_ULONG ol, CK_BYTE *n, CK_ULONG nl) { (void)h;(void)o;(void)ol;(void)n;(void)nl; return 0; }
static CK_RV mock_open_session(CK_SLOT_ID slot, CK_ULONG flags, void *app, void *notify, CK_SESSION_HANDLE *session) {
    (void)flags;(void)app;(void)notify;
    if (slot != 7) return 0xE0;
    *session = 123; return 0;
}
static CK_RV mock_close_session(CK_SESSION_HANDLE h) { (void)h; return 0; }
static CK_RV mock_close_all_sessions(CK_SLOT_ID s) { (void)s; return 0; }
static CK_RV mock_get_session_info(CK_SESSION_HANDLE h, void *i) { (void)h;(void)i; return 0; }
static CK_RV mock_get_operation_state(CK_SESSION_HANDLE h, CK_BYTE *b, CK_ULONG *l) { (void)h;(void)b;(void)l; return 0; }
static CK_RV mock_set_operation_state(CK_SESSION_HANDLE h, CK_BYTE *b, CK_ULONG l, CK_OBJECT_HANDLE e, CK_OBJECT_HANDLE a) { (void)h;(void)b;(void)l;(void)e;(void)a; return 0; }
static CK_RV mock_login(CK_SESSION_HANDLE h, CK_ULONG kind, CK_BYTE *pin, CK_ULONG len) {
    (void)h; (void)kind;
    const char *expected = getenv("MOCK_PKCS11_PIN");
    if (!expected) return 0;
    if (strlen(expected) != len || memcmp(expected, pin, len) != 0) return 0xA0;
    return 0;
}
static CK_RV mock_logout(CK_SESSION_HANDLE h) { (void)h; return 0; }
static CK_RV mock_stub_obj(CK_SESSION_HANDLE h, CK_ATTRIBUTE *a, CK_ULONG l, CK_OBJECT_HANDLE *o) { (void)h;(void)a;(void)l;(void)o; return 0; }
static CK_RV mock_copy_obj(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE o1, CK_ATTRIBUTE *a, CK_ULONG l, CK_OBJECT_HANDLE *o2) { (void)h;(void)o1;(void)a;(void)l;(void)o2; return 0; }
static CK_RV mock_destroy_obj(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE o) { (void)h;(void)o; return 0; }
static CK_RV mock_get_obj_size(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE o, CK_ULONG *s) { (void)h;(void)o;(void)s; return 0; }
static CK_RV mock_get_attr(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE o, CK_ATTRIBUTE *a, CK_ULONG n) {
    (void)h;
    if (o != 0x55) return 0xA1;
    for (CK_ULONG i = 0; i < n; i++) {
        CK_ULONG t = a[i].type;
        if (t != 0x1 && t != 0x2 && t != 0x103 && t != 0x108) return 0x20;
        unsigned char val = 1;
        const char *mode = getenv("MOCK_PKCS11_INSECURE_ATTR");
        if (mode) {
            if (t == 0x1 && strcmp(mode, "token") == 0) val = 0;
            if (t == 0x2 && strcmp(mode, "private") == 0) val = 0;
            if (t == 0x103 && strcmp(mode, "sensitive") == 0) val = 0;
            if (t == 0x108 && strcmp(mode, "sign") == 0) val = 0;
        }
        if (!a[i].pValue) { a[i].ulValueLen = 1; continue; }
        if (a[i].ulValueLen < 1) return 0x150;
        ((unsigned char *)a[i].pValue)[0] = val;
        a[i].ulValueLen = 1;
    }
    return 0;
}
static CK_RV mock_set_attr(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE o, CK_ATTRIBUTE *a, CK_ULONG n) { (void)h;(void)o;(void)a;(void)n; return 0; }
static CK_RV mock_find_init(CK_SESSION_HANDLE h, CK_ATTRIBUTE *a, CK_ULONG n) { (void)h;(void)a;(void)n; return 0; }
static CK_RV mock_find(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE *objs, CK_ULONG max, CK_ULONG *count) {
    (void)h;
    if (max < 1) return 0x150;
    objs[0] = 0x55; *count = 1; return 0;
}
static CK_RV mock_find_final(CK_SESSION_HANDLE h) { (void)h; return 0; }
static CK_RV mock_encrypt_init(CK_SESSION_HANDLE h, CK_MECHANISM *m, CK_OBJECT_HANDLE o) { (void)h;(void)m;(void)o; return 0; }
static CK_RV mock_encrypt(CK_SESSION_HANDLE h, CK_BYTE *i, CK_ULONG il, CK_BYTE *o, CK_ULONG *ol) { (void)h;(void)i;(void)il;(void)o;(void)ol; return 0x54; }
static CK_RV mock_encrypt_update(CK_SESSION_HANDLE h, CK_BYTE *i, CK_ULONG il, CK_BYTE *o, CK_ULONG *ol) { (void)h;(void)i;(void)il;(void)o;(void)ol; return 0x54; }
static CK_RV mock_encrypt_final(CK_SESSION_HANDLE h, CK_BYTE *o, CK_ULONG *ol) { (void)h;(void)o;(void)ol; return 0x54; }
static CK_RV mock_decrypt_init(CK_SESSION_HANDLE h, CK_MECHANISM *m, CK_OBJECT_HANDLE o) { (void)h;(void)m;(void)o; return 0; }
static CK_RV mock_decrypt(CK_SESSION_HANDLE h, CK_BYTE *i, CK_ULONG il, CK_BYTE *o, CK_ULONG *ol) { (void)h;(void)i;(void)il;(void)o;(void)ol; return 0x54; }
static CK_RV mock_decrypt_update(CK_SESSION_HANDLE h, CK_BYTE *i, CK_ULONG il, CK_BYTE *o, CK_ULONG *ol) { (void)h;(void)i;(void)il;(void)o;(void)ol; return 0x54; }
static CK_RV mock_decrypt_final(CK_SESSION_HANDLE h, CK_BYTE *o, CK_ULONG *ol) { (void)h;(void)o;(void)ol; return 0x54; }
static CK_RV mock_digest_init(CK_SESSION_HANDLE h, CK_MECHANISM *m) { (void)h;(void)m; return 0; }
static CK_RV mock_digest(CK_SESSION_HANDLE h, CK_BYTE *i, CK_ULONG il, CK_BYTE *o, CK_ULONG *ol) { (void)h;(void)i;(void)il;(void)o;(void)ol; return 0x54; }
static CK_RV mock_digest_update(CK_SESSION_HANDLE h, CK_BYTE *i, CK_ULONG il) { (void)h;(void)i;(void)il; return 0; }
static CK_RV mock_digest_key(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE k) { (void)h;(void)k; return 0; }
static CK_RV mock_digest_final(CK_SESSION_HANDLE h, CK_BYTE *o, CK_ULONG *ol) { (void)h;(void)o;(void)ol; return 0x54; }
static CK_RV mock_sign_init(CK_SESSION_HANDLE h, CK_MECHANISM *m, CK_OBJECT_HANDLE key) {
    (void)h;
    if (key != 0x55) return 0xA1;
    last_mechanism = m->mechanism;
    last_pss_hash = 0x250;
    if (m->pParameter && m->ulParameterLen >= sizeof(CK_RSA_PKCS_PSS_PARAMS)) {
        CK_RSA_PKCS_PSS_PARAMS *params = (CK_RSA_PKCS_PSS_PARAMS *)m->pParameter;
        last_pss_hash = params->hashAlg;
    } else if (m->mechanism == 0x44) {
        last_pss_hash = 0x260;
    } else if (m->mechanism == 0x45) {
        last_pss_hash = 0x270;
    }
    return 0;
}
static int sign_once(const unsigned char *data, unsigned long data_len, unsigned char *sig, unsigned long *sig_len) {
    const char *path = getenv("MOCK_PKCS11_KEY_FILE");
    if (!path) return 0;
    BIO *bio = BIO_new_file(path, "r");
    if (!bio) return 0;
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (!pkey) return 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    size_t len = 0;
    int ok = 0;
    if (ctx && EVP_DigestSignInit(ctx, NULL, NULL, NULL, pkey) == 1) {
        if (EVP_DigestSign(ctx, NULL, &len, data, data_len) == 1) {
            if (sig == NULL) { *sig_len = (unsigned long)len; ok = 1; }
            else if (*sig_len >= len && EVP_DigestSign(ctx, sig, &len, data, data_len) == 1) {
                *sig_len = (unsigned long)len; ok = 1;
            }
        }
    }
    if (ctx) EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ok;
}
static const EVP_MD *pss_digest(CK_MECHANISM_TYPE hash) {
    if (hash == 0x260) return EVP_sha384();
    if (hash == 0x270) return EVP_sha512();
    return EVP_sha256();
}
static int rsa_pss_sign_once(const unsigned char *data, unsigned long data_len, unsigned char *sig, unsigned long *sig_len, CK_MECHANISM_TYPE hash) {
    const char *path = getenv("MOCK_PKCS11_KEY_FILE");
    if (!path) return 0;
    BIO *bio = BIO_new_file(path, "r");
    if (!bio) return 0;
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (!pkey) return 0;
    const EVP_MD *md = pss_digest(hash);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pkey, NULL);
    int ok = 0;
    if (ctx && EVP_PKEY_sign_init(ctx) == 1
        && EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PSS_PADDING) == 1
        && EVP_PKEY_CTX_set_signature_md(ctx, md) == 1
        && EVP_PKEY_CTX_set_rsa_pss_saltlen(ctx, RSA_PSS_SALTLEN_DIGEST) == 1) {
        size_t len = 0;
        if (EVP_PKEY_sign(ctx, NULL, &len, data, data_len) == 1) {
            if (sig == NULL) { *sig_len = (unsigned long)len; ok = 1; }
            else if (*sig_len >= len && EVP_PKEY_sign(ctx, sig, &len, data, data_len) == 1) {
                *sig_len = (unsigned long)len; ok = 1;
            }
        }
    }
    if (ctx) EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ok;
}
static int rsa_pss_digest_sign_once(const unsigned char *data, unsigned long data_len, unsigned char *sig, unsigned long *sig_len, CK_MECHANISM_TYPE hash) {
    const char *path = getenv("MOCK_PKCS11_KEY_FILE");
    if (!path) return 0;
    BIO *bio = BIO_new_file(path, "r");
    if (!bio) return 0;
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (!pkey) return 0;
    const EVP_MD *md = pss_digest(hash);
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pctx = NULL;
    int ok = 0;
    if (mctx && EVP_DigestSignInit(mctx, &pctx, md, NULL, pkey) == 1
        && pctx && EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) == 1
        && EVP_PKEY_CTX_set_signature_md(pctx, md) == 1
        && EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) == 1) {
        size_t len = 0;
        if (EVP_DigestSign(mctx, NULL, &len, data, data_len) == 1) {
            if (sig == NULL) { *sig_len = (unsigned long)len; ok = 1; }
            else if (*sig_len >= len && EVP_DigestSign(mctx, sig, &len, data, data_len) == 1) {
                *sig_len = (unsigned long)len; ok = 1;
            }
        }
    }
    if (mctx) EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return ok;
}
static int ecdsa_p256_sign_once(const unsigned char *data, unsigned long data_len, unsigned char *sig, unsigned long *sig_len) {
    if (sig == NULL) { *sig_len = 64; return 1; }
    if (*sig_len < 64) return 0;
    const char *path = getenv("MOCK_PKCS11_KEY_FILE");
    if (!path) return 0;
    BIO *bio = BIO_new_file(path, "r");
    if (!bio) return 0;
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (!pkey) return 0;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pkey, NULL);
    unsigned char der[128];
    size_t der_len = sizeof(der);
    int ok = 0;
    if (ctx && EVP_PKEY_sign_init(ctx) == 1
        && EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha256()) == 1
        && EVP_PKEY_sign(ctx, der, &der_len, data, data_len) == 1) {
        const unsigned char *p = der;
        ECDSA_SIG *esig = d2i_ECDSA_SIG(NULL, &p, (long)der_len);
        if (esig) {
            const BIGNUM *r = NULL, *s = NULL;
            ECDSA_SIG_get0(esig, &r, &s);
            if (BN_bn2binpad(r, sig, 32) == 32 && BN_bn2binpad(s, sig + 32, 32) == 32) {
                *sig_len = 64; ok = 1;
            }
            ECDSA_SIG_free(esig);
        }
    }
    if (ctx) EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ok;
}
static int ecdsa_p256_digest_sign_once(const unsigned char *data, unsigned long data_len, unsigned char *sig, unsigned long *sig_len) {
    if (sig == NULL) { *sig_len = 64; return 1; }
    if (*sig_len < 64) return 0;
    const char *path = getenv("MOCK_PKCS11_KEY_FILE");
    if (!path) return 0;
    BIO *bio = BIO_new_file(path, "r");
    if (!bio) return 0;
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (!pkey) return 0;
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    unsigned char der[128];
    size_t der_len = sizeof(der);
    int ok = 0;
    if (mctx && EVP_DigestSignInit(mctx, NULL, EVP_sha256(), NULL, pkey) == 1
        && EVP_DigestSign(mctx, der, &der_len, data, data_len) == 1) {
        const unsigned char *p = der;
        ECDSA_SIG *esig = d2i_ECDSA_SIG(NULL, &p, (long)der_len);
        if (esig) {
            const BIGNUM *r = NULL, *s = NULL;
            ECDSA_SIG_get0(esig, &r, &s);
            if (BN_bn2binpad(r, sig, 32) == 32 && BN_bn2binpad(s, sig + 32, 32) == 32) {
                *sig_len = 64; ok = 1;
            }
            ECDSA_SIG_free(esig);
        }
    }
    if (mctx) EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return ok;
}
static CK_RV mock_sign(CK_SESSION_HANDLE h, CK_BYTE *data, CK_ULONG data_len, CK_BYTE *sig, CK_ULONG *sig_len) {
    (void)h;
    const char *fail = getenv("MOCK_PKCS11_FAIL_FIRST_SIGN");
    if (fail && fail[0] == '1' && !fail_first_sign_consumed) {
        fail_first_sign_consumed = 1;
        return 0x101;
    }
    if (last_mechanism == 0x1057) {
        if (sig == NULL) return sign_once(data, data_len, NULL, sig_len) ? 0 : 1;
        if (*sig_len < 64) return 0x150;
        return sign_once(data, data_len, sig, sig_len) ? 0 : 1;
    }
    if (last_mechanism == 0x0D) {
        if (sig == NULL) return rsa_pss_sign_once(data, data_len, NULL, sig_len, last_pss_hash) ? 0 : 1;
        return rsa_pss_sign_once(data, data_len, sig, sig_len, last_pss_hash) ? 0 : 1;
    }
    if (last_mechanism == 0x43 || last_mechanism == 0x44 || last_mechanism == 0x45) {
        if (sig == NULL) return rsa_pss_digest_sign_once(data, data_len, NULL, sig_len, last_pss_hash) ? 0 : 1;
        return rsa_pss_digest_sign_once(data, data_len, sig, sig_len, last_pss_hash) ? 0 : 1;
    }
    if (last_mechanism == 0x1041) {
        return ecdsa_p256_sign_once(data, data_len, sig, sig_len) ? 0 : 1;
    }
    if (last_mechanism == 0x1044) {
        return ecdsa_p256_digest_sign_once(data, data_len, sig, sig_len) ? 0 : 1;
    }
    return 0x70;
}

static CK_FUNCTION_LIST functions;
static int functions_ready = 0;
static void init_functions(void) {
    if (functions_ready) return;
    memset(&functions, 0, sizeof(functions));
    functions.version.major = 2; functions.version.minor = 40;
    functions.C_Initialize = mock_initialize;
    functions.C_Finalize = mock_finalize;
    functions.C_GetInfo = mock_get_info;
    functions.C_GetSlotList = mock_get_slot_list;
    functions.C_GetSlotInfo = mock_get_slot_info;
    functions.C_GetTokenInfo = mock_get_token_info;
    functions.C_GetMechanismList = mock_get_mechanism_list;
    functions.C_GetMechanismInfo = mock_get_mechanism_info;
    functions.C_InitToken = mock_init_token;
    functions.C_InitPIN = mock_init_pin;
    functions.C_SetPIN = mock_set_pin;
    functions.C_OpenSession = mock_open_session;
    functions.C_CloseSession = mock_close_session;
    functions.C_CloseAllSessions = mock_close_all_sessions;
    functions.C_GetSessionInfo = mock_get_session_info;
    functions.C_GetOperationState = mock_get_operation_state;
    functions.C_SetOperationState = mock_set_operation_state;
    functions.C_Login = mock_login;
    functions.C_Logout = mock_logout;
    functions.C_CreateObject = mock_stub_obj;
    functions.C_CopyObject = mock_copy_obj;
    functions.C_DestroyObject = mock_destroy_obj;
    functions.C_GetObjectSize = mock_get_obj_size;
    functions.C_GetAttributeValue = mock_get_attr;
    functions.C_SetAttributeValue = mock_set_attr;
    functions.C_FindObjectsInit = mock_find_init;
    functions.C_FindObjects = mock_find;
    functions.C_FindObjectsFinal = mock_find_final;
    functions.C_EncryptInit = mock_encrypt_init;
    functions.C_Encrypt = mock_encrypt;
    functions.C_EncryptUpdate = mock_encrypt_update;
    functions.C_EncryptFinal = mock_encrypt_final;
    functions.C_DecryptInit = mock_decrypt_init;
    functions.C_Decrypt = mock_decrypt;
    functions.C_DecryptUpdate = mock_decrypt_update;
    functions.C_DecryptFinal = mock_decrypt_final;
    functions.C_DigestInit = mock_digest_init;
    functions.C_Digest = mock_digest;
    functions.C_DigestUpdate = mock_digest_update;
    functions.C_DigestKey = mock_digest_key;
    functions.C_DigestFinal = mock_digest_final;
    functions.C_SignInit = mock_sign_init;
    functions.C_Sign = mock_sign;
    functions_ready = 1;
}
CK_RV C_GetFunctionList(CK_FUNCTION_LIST **out) {
    init_functions();
    *out = &functions;
    return 0;
}
"#;
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let source_path = dir.join(format!("mock_pkcs11_{id}.c"));
        let module_path = dir.join(format!("libmock_pkcs11_{id}.so"));
        std::fs::write(&source_path, source).ok()?;
        let status = std::process::Command::new("cc")
            .arg("-shared")
            .arg("-fPIC")
            .arg("-o")
            .arg(&module_path)
            .arg(&source_path)
            .arg("-lcrypto")
            .status()
            .ok()?;
        status.success().then_some(module_path)
    }

    #[test]
    fn native_pkcs11_signer_self_tests_and_signs_with_pin_and_session_lifecycle() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let root = std::env::temp_dir().join(format!(
            "qaxon_pkcs11_test_{}_{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let Some(module_path) = compile_mock_pkcs11(&root) else {
            let _ = std::fs::remove_dir_all(&root);
            return;
        };
        let (cert_pem, key_pem) = make_ed25519_cert_and_key();
        let key_path = root.join("key.pem");
        let pin_path = root.join("pin");
        std::fs::write(&key_path, key_pem.as_bytes()).unwrap();
        std::fs::write(&pin_path, b"123456\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&pin_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        std::env::set_var("MOCK_PKCS11_KEY_FILE", &key_path);
        std::env::set_var("MOCK_PKCS11_PIN", "123456");
        std::env::set_var("QAXON_PKCS11_MODULE", &module_path);
        std::env::set_var("QAXON_PKCS11_TOKEN_LABEL", "qaxon-test");
        std::env::set_var("QAXON_PKCS11_KEY_LABEL", "host-key");
        std::env::set_var("QAXON_PKCS11_PIN_FILE", &pin_path);
        std::env::set_var("QAXON_PKCS11_PIN", "wrong-pin-in-env");
        let cert = X509::from_pem(cert_pem.as_bytes()).unwrap();
        let cert_der = cert.to_der().unwrap();
        // First check a wrong PIN fails closed.
        std::fs::write(&pin_path, b"999999\n").unwrap();
        assert!(load_pkcs11_signer(&cert_der, "test-cert").is_err());
        std::fs::write(&pin_path, b"123456\n").unwrap();
        let (signer, scheme) = load_pkcs11_signer(&cert_der, "test-cert").unwrap();
        assert_eq!(scheme, SignatureScheme::ED25519);
        let signer_obj = signer.choose_scheme(&[scheme]).unwrap();
        let signature = signer_obj.sign(b"native pkcs11 control message").unwrap();
        let public = cert.public_key().unwrap();
        crate::security_config::verify_control_signature_for_key(
            &public,
            b"native pkcs11 control message",
            &signature,
        )
        .unwrap();
        // A second scheme list not including ED25519 yields no signer.
        assert!(signer
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .is_none());
        // Reload reuses the loaded module and opens a fresh session.
        let (signer2, scheme2) = load_pkcs11_signer(&cert_der, "test-cert").unwrap();
        assert_eq!(scheme2, SignatureScheme::ED25519);
        assert!(signer2
            .choose_scheme(&[scheme2])
            .unwrap()
            .sign(b"reload")
            .is_ok());
        std::env::remove_var("MOCK_PKCS11_KEY_FILE");
        std::env::remove_var("MOCK_PKCS11_PIN");
        std::env::remove_var("QAXON_PKCS11_MODULE");
        std::env::remove_var("QAXON_PKCS11_TOKEN_LABEL");
        std::env::remove_var("QAXON_PKCS11_KEY_LABEL");
        std::env::remove_var("QAXON_PKCS11_PIN_FILE");
        std::env::remove_var("QAXON_PKCS11_PIN");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn native_pkcs11_rejects_missing_module_and_missing_key_selector() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        std::env::remove_var("QAXON_PKCS11_MODULE");
        std::env::remove_var("QAXON_PKCS11_PIN");
        std::env::remove_var("QAXON_PKCS11_PIN_FILE");
        let (cert_pem, _) = make_ed25519_cert_and_key();
        let cert = X509::from_pem(cert_pem.as_bytes()).unwrap();
        let der = cert.to_der().unwrap();
        assert!(load_pkcs11_signer(&der, "test").is_err());
        std::env::set_var("QAXON_PKCS11_MODULE", "/nonexistent/qaxon-pkcs11.so");
        assert!(load_pkcs11_signer(&der, "test").is_err());
        std::env::remove_var("QAXON_PKCS11_MODULE");
    }

    fn make_cert_and_key(key: &PKey<openssl::pkey::Private>) -> (String, String) {
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "qaxon").unwrap();
        let name = name.build();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(key).unwrap();
        let now = openssl::asn1::Asn1Time::days_from_now(0).unwrap();
        let after = openssl::asn1::Asn1Time::days_from_now(1).unwrap();
        builder.set_not_before(&now).unwrap();
        builder.set_not_after(&after).unwrap();
        let digest = if key.id() == openssl::pkey::Id::ED25519 {
            MessageDigest::null()
        } else {
            MessageDigest::sha256()
        };
        builder.sign(key, digest).unwrap();
        let cert_pem = builder.build().to_pem().unwrap();
        let key_pem = key.private_key_to_pem_pkcs8().unwrap();
        (
            String::from_utf8(cert_pem).unwrap(),
            String::from_utf8(key_pem).unwrap(),
        )
    }

    #[test]
    fn native_pkcs11_supports_ecdsa_rsa_pss_and_session_reopen() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let root = std::env::temp_dir().join(format!(
            "qaxon_pkcs11_algos_{}_{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let Some(module_path) = compile_mock_pkcs11(&root) else {
            let _ = std::fs::remove_dir_all(&root);
            return;
        };
        let pin_path = root.join("pin");
        std::fs::write(&pin_path, b"123456\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&pin_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        std::env::set_var("MOCK_PKCS11_PIN", "123456");
        std::env::set_var("QAXON_PKCS11_MODULE", &module_path);
        std::env::set_var("QAXON_PKCS11_TOKEN_LABEL", "qaxon-test");
        std::env::set_var("QAXON_PKCS11_KEY_LABEL", "host-key");
        std::env::set_var("QAXON_PKCS11_PIN_FILE", &pin_path);
        std::env::set_var("MOCK_PKCS11_FAIL_FIRST_SIGN", "1");
        let ec_group =
            openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).unwrap();
        let ec_key = PKey::from_ec_key(openssl::ec::EcKey::generate(&ec_group).unwrap()).unwrap();
        let rsa_key = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
        let ed_key = PKey::generate_ed25519().unwrap();
        for (key, expected_scheme) in [
            (&ec_key, SignatureScheme::ECDSA_NISTP256_SHA256),
            (&rsa_key, SignatureScheme::RSA_PSS_SHA256),
            (&ed_key, SignatureScheme::ED25519),
        ] {
            let (cert_pem, key_pem) = make_cert_and_key(key);
            let key_path = root.join("key.pem");
            std::fs::write(&key_path, key_pem.as_bytes()).unwrap();
            std::env::set_var("MOCK_PKCS11_KEY_FILE", &key_path);
            let cert = X509::from_pem(cert_pem.as_bytes()).unwrap();
            let cert_der = cert.to_der().unwrap();
            let (signer, scheme) = load_pkcs11_signer(&cert_der, "test-cert").unwrap();
            assert_eq!(scheme, expected_scheme);
            let signer_obj = signer.choose_scheme(&[scheme]).unwrap();
            let signature = signer_obj.sign(b"pkcs11 algorithm message").unwrap();
            crate::security_config::verify_control_signature_for_key(
                &cert.public_key().unwrap(),
                b"pkcs11 algorithm message",
                &signature,
            )
            .unwrap();
        }
        std::env::remove_var("MOCK_PKCS11_FAIL_FIRST_SIGN");
        std::env::remove_var("MOCK_PKCS11_KEY_FILE");
        std::env::remove_var("MOCK_PKCS11_PIN");
        std::env::remove_var("QAXON_PKCS11_MODULE");
        std::env::remove_var("QAXON_PKCS11_TOKEN_LABEL");
        std::env::remove_var("QAXON_PKCS11_KEY_LABEL");
        std::env::remove_var("QAXON_PKCS11_PIN_FILE");
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn native_pkcs11_token_identity_and_attestation_are_enforced() {
        use crate::der::{encode_integer_u64, sequence, tlv};
        use openssl::asn1::{Asn1Object, Asn1OctetString, Asn1Time};
        use openssl::bn::BigNum;
        use openssl::ec::{EcGroup, EcKey};
        use openssl::nid::Nid;
        use openssl::x509::extension::BasicConstraints;
        use openssl::x509::X509Extension;

        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let root = std::env::temp_dir().join(format!(
            "qaxon_pkcs11_attest_{}_{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let Some(module_path) = compile_mock_pkcs11(&root) else {
            let _ = std::fs::remove_dir_all(&root);
            return;
        };
        let (cert_pem, key_pem) = make_ed25519_cert_and_key();
        let key_path = root.join("key.pem");
        std::fs::write(&key_path, key_pem.as_bytes()).unwrap();
        std::env::set_var("MOCK_PKCS11_KEY_FILE", &key_path);
        std::env::set_var("MOCK_PKCS11_PIN", "123456");
        std::env::set_var("QAXON_PKCS11_MODULE", &module_path);
        std::env::set_var("QAXON_PKCS11_TOKEN_LABEL", "qaxon-test");
        std::env::set_var("QAXON_PKCS11_KEY_LABEL", "host-key");
        let cert = X509::from_pem(cert_pem.as_bytes()).unwrap();
        let cert_der = cert.to_der().unwrap();

        // Token serial/manufacturer/model pinning.
        std::env::set_var("QAXON_PKCS11_EXPECT_TOKEN_SERIAL", "SN12345");
        std::env::set_var("QAXON_PKCS11_EXPECT_TOKEN_MANUFACTURER", "QAXON");
        std::env::set_var("QAXON_PKCS11_EXPECT_TOKEN_MODEL", "MOCKHSM");
        assert!(load_pkcs11_signer(&cert_der, "test-cert").is_ok());
        std::env::set_var("QAXON_PKCS11_EXPECT_TOKEN_SERIAL", "WRONG");
        assert!(load_pkcs11_signer(&cert_der, "test-cert").is_err());
        std::env::set_var("QAXON_PKCS11_EXPECT_TOKEN_SERIAL", "SN12345");

        // Build an attestation CA and leaf binding token serial + key +
        // manufacturer/model + challenge nonce + issuedAt freshness.
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ca_key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut ca_name = X509NameBuilder::new().unwrap();
        ca_name
            .append_entry_by_text("CN", "PKCS11 Attestation CA")
            .unwrap();
        let ca_name = ca_name.build();
        let now = Asn1Time::days_from_now(0).unwrap();
        let mut ca_builder = X509Builder::new().unwrap();
        ca_builder.set_version(2).unwrap();
        ca_builder
            .set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        ca_builder.set_subject_name(&ca_name).unwrap();
        ca_builder.set_issuer_name(&ca_name).unwrap();
        ca_builder.set_pubkey(&ca_key).unwrap();
        ca_builder.set_not_before(&now).unwrap();
        ca_builder
            .set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        ca_builder
            .append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        ca_builder.sign(&ca_key, MessageDigest::sha256()).unwrap();
        let ca_cert = ca_builder.build();
        let make_attestation_leaf = |cn: &str,
                                     public: &PKey<openssl::pkey::Public>,
                                     nonce: &[u8],
                                     issued_at: i64|
         -> String {
            let mut name = X509NameBuilder::new().unwrap();
            name.append_entry_by_text("CN", cn).unwrap();
            let name = name.build();
            let mut builder = X509Builder::new().unwrap();
            builder.set_version(2).unwrap();
            builder
                .set_serial_number(&BigNum::from_u32(2).unwrap().to_asn1_integer().unwrap())
                .unwrap();
            builder.set_subject_name(&name).unwrap();
            builder.set_issuer_name(&ca_name).unwrap();
            builder.set_pubkey(public).unwrap();
            builder.set_not_before(&now).unwrap();
            builder
                .set_not_after(&Asn1Time::days_from_now(10).unwrap())
                .unwrap();
            builder
                .append_extension(BasicConstraints::new().build().unwrap())
                .unwrap();
            let spki = public.public_key_to_der().unwrap();
            let key_hash = crate::security_config::sha256_fingerprint(&spki);
            let binding = sequence(&[
                &encode_integer_u64(1),
                &tlv(0x0c, b"SN12345"),
                &tlv(0x0c, b"QAXON"),
                &tlv(0x0c, b"MOCKHSM"),
                &tlv(0x04, &key_hash),
                &tlv(0x04, nonce),
                &encode_integer_u64(issued_at as u64),
            ]);
            let oid = Asn1Object::from_str(QAXON_PKCS11_ATTESTATION_OID).unwrap();
            let octets = Asn1OctetString::new_from_bytes(&binding).unwrap();
            let extension = X509Extension::new_from_der(&oid, false, &octets).unwrap();
            builder.append_extension(extension).unwrap();
            builder.sign(&ca_key, MessageDigest::sha256()).unwrap();
            String::from_utf8(builder.build().to_pem().unwrap()).unwrap()
        };
        let public = cert.public_key().unwrap();
        let nonce = b"attestation-challenge-123";
        let issued_at = now_unix();
        let attest_leaf = make_attestation_leaf("PKCS11 SN12345", &public, nonce, issued_at);
        let other_private = PKey::generate_ed25519().unwrap();
        let other_public =
            PKey::public_key_from_der(&other_private.public_key_to_der().unwrap()).unwrap();
        let wrong_leaf = make_attestation_leaf("PKCS11 SN12345", &other_public, nonce, issued_at);
        let stale_leaf = make_attestation_leaf("PKCS11 SN12345", &public, nonce, issued_at - 1000);
        let ca_path = root.join("attest_ca.pem");
        let leaf_path = root.join("attest_leaf.pem");
        let nonce_path = root.join("attest_nonce");
        std::fs::write(&ca_path, ca_cert.to_pem().unwrap()).unwrap();
        std::fs::write(&leaf_path, attest_leaf.as_bytes()).unwrap();
        std::fs::write(&nonce_path, format!("{}\n", String::from_utf8_lossy(nonce))).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&nonce_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        std::env::set_var("QAXON_PKCS11_ATTESTATION_CA_FILE", &ca_path);
        std::env::set_var("QAXON_PKCS11_KEY_ATTESTATION_FILE", &leaf_path);
        std::env::set_var("QAXON_PKCS11_ATTESTATION_NONCE_FILE", &nonce_path);
        std::env::set_var("QAXON_PKCS11_REQUIRE_ATTESTATION", "1");
        assert!(load_pkcs11_signer(&cert_der, "test-cert").is_ok());
        // Replaying the exact attestation certificate fails closed.
        let replay_error = load_pkcs11_signer(&cert_der, "test-cert").unwrap_err();
        assert!(replay_error.contains("replay"), "{replay_error}");
        // Wrong key binding fails.
        std::fs::write(&leaf_path, wrong_leaf.as_bytes()).unwrap();
        assert!(load_pkcs11_signer(&cert_der, "test-cert").is_err());
        // Stale issuedAt fails when max age is tightened.
        std::fs::write(&leaf_path, stale_leaf.as_bytes()).unwrap();
        std::env::set_var("QAXON_PKCS11_ATTESTATION_MAX_AGE_SECS", "60");
        assert!(load_pkcs11_signer(&cert_der, "test-cert").is_err());
        std::env::remove_var("QAXON_PKCS11_ATTESTATION_MAX_AGE_SECS");
        // Wrong challenge nonce fails.
        std::fs::write(&leaf_path, attest_leaf.as_bytes()).unwrap();
        std::fs::write(&nonce_path, b"different-nonce\n").unwrap();
        assert!(load_pkcs11_signer(&cert_der, "test-cert").is_err());
        std::fs::write(&nonce_path, format!("{}\n", String::from_utf8_lossy(nonce))).unwrap();
        // Require without configured attestation material fails closed.
        std::env::remove_var("QAXON_PKCS11_KEY_ATTESTATION_FILE");
        std::env::remove_var("QAXON_PKCS11_ATTESTATION_CA_FILE");
        assert!(load_pkcs11_signer(&cert_der, "test-cert").is_err());

        let _ = issued_at;
        for name in [
            "MOCK_PKCS11_KEY_FILE",
            "MOCK_PKCS11_PIN",
            "QAXON_PKCS11_MODULE",
            "QAXON_PKCS11_TOKEN_LABEL",
            "QAXON_PKCS11_KEY_LABEL",
            "QAXON_PKCS11_EXPECT_TOKEN_SERIAL",
            "QAXON_PKCS11_EXPECT_TOKEN_MANUFACTURER",
            "QAXON_PKCS11_EXPECT_TOKEN_MODEL",
            "QAXON_PKCS11_ATTESTATION_CA_FILE",
            "QAXON_PKCS11_KEY_ATTESTATION_FILE",
            "QAXON_PKCS11_REQUIRE_ATTESTATION",
            "QAXON_PKCS11_ATTESTATION_NONCE_FILE",
            "QAXON_PKCS11_ATTESTATION_NONCE",
            "QAXON_PKCS11_ATTESTATION_MAX_AGE_SECS",
            "QAXON_PKCS11_ATTESTATION_REPLAY_FILE",
        ] {
            std::env::remove_var(name);
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn native_pkcs11_mechanism_fallback_rsa_pss_hashes_and_key_policy() {
        use std::os::unix::fs::PermissionsExt;
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let root = std::env::temp_dir().join(format!(
            "qaxon_pkcs11_mech_{}_{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let Some(module_path) = compile_mock_pkcs11(&root) else {
            let _ = std::fs::remove_dir_all(&root);
            return;
        };
        let pin_path = root.join("pin");
        std::fs::write(&pin_path, b"123456\n").unwrap();
        std::fs::set_permissions(&pin_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::env::set_var("MOCK_PKCS11_PIN", "123456");
        std::env::set_var("QAXON_PKCS11_MODULE", &module_path);
        std::env::set_var("QAXON_PKCS11_TOKEN_LABEL", "qaxon-test");
        std::env::set_var("QAXON_PKCS11_KEY_LABEL", "host-key");
        std::env::set_var("QAXON_PKCS11_PIN_FILE", &pin_path);

        let group =
            openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).unwrap();
        let ec_key = PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap()).unwrap();
        let (ec_cert_pem, ec_key_pem) = make_cert_and_key(&ec_key);
        let ec_key_path = root.join("ec.key");
        std::fs::write(&ec_key_path, ec_key_pem.as_bytes()).unwrap();
        std::env::set_var("MOCK_PKCS11_KEY_FILE", &ec_key_path);
        let ec_cert = X509::from_pem(ec_cert_pem.as_bytes()).unwrap();
        let ec_der = ec_cert.to_der().unwrap();

        // Combined ECDSA hash-and-sign fallback when CKM_ECDSA is absent.
        std::env::set_var("MOCK_PKCS11_DISABLE_RAW_ECDSA", "1");
        let (signer, scheme) = load_pkcs11_signer(&ec_der, "ec-cert").unwrap();
        assert_eq!(scheme, SignatureScheme::ECDSA_NISTP256_SHA256);
        let signature = signer
            .choose_scheme(&[scheme])
            .unwrap()
            .sign(b"ecdsa combined fallback")
            .unwrap();
        crate::security_config::verify_control_signature_for_key(
            &ec_cert.public_key().unwrap(),
            b"ecdsa combined fallback",
            &signature,
        )
        .unwrap();
        std::env::remove_var("MOCK_PKCS11_DISABLE_RAW_ECDSA");

        // Key policy attributes must be true.
        for attribute in ["token", "private", "sensitive", "sign"] {
            std::env::set_var("MOCK_PKCS11_INSECURE_ATTR", attribute);
            let error = load_pkcs11_signer(&ec_der, "ec-cert").unwrap_err();
            assert!(error.contains("CKA_"), "{attribute}: {error}");
        }
        std::env::remove_var("MOCK_PKCS11_INSECURE_ATTR");

        // RSA-PSS SHA-384/SHA-512, both raw prehashed and combined.
        let rsa_key = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
        let (rsa_cert_pem, rsa_key_pem) = make_cert_and_key(&rsa_key);
        let rsa_key_path = root.join("rsa.key");
        std::fs::write(&rsa_key_path, rsa_key_pem.as_bytes()).unwrap();
        std::env::set_var("MOCK_PKCS11_KEY_FILE", &rsa_key_path);
        let rsa_cert = X509::from_pem(rsa_cert_pem.as_bytes()).unwrap();
        let rsa_der = rsa_cert.to_der().unwrap();
        for (hash, scheme, combined) in [
            ("sha256", SignatureScheme::RSA_PSS_SHA256, false),
            ("sha384", SignatureScheme::RSA_PSS_SHA384, false),
            ("sha512", SignatureScheme::RSA_PSS_SHA512, false),
            ("sha384", SignatureScheme::RSA_PSS_SHA384, true),
            ("sha512", SignatureScheme::RSA_PSS_SHA512, true),
        ] {
            std::env::set_var("QAXON_PKCS11_RSA_PSS_HASH", hash);
            if combined {
                std::env::set_var("MOCK_PKCS11_DISABLE_RAW_PSS", "1");
            } else {
                std::env::remove_var("MOCK_PKCS11_DISABLE_RAW_PSS");
            }
            // A fresh module environment affects mechanism probing; bypass
            // the replay-free path because no attestation is configured.
            let (signer, loaded_scheme) = load_pkcs11_signer(&rsa_der, "rsa-cert").unwrap();
            assert_eq!(loaded_scheme, scheme, "hash={hash} combined={combined}");
            let message = b"rsa pss mechanism coverage";
            let signature = signer
                .choose_scheme(&[loaded_scheme])
                .unwrap()
                .sign(message)
                .unwrap();
            crate::security_config::verify_control_signature_with_scheme_for_key(
                &rsa_cert.public_key().unwrap(),
                scheme,
                message,
                &signature,
            )
            .unwrap();
        }
        std::env::remove_var("QAXON_PKCS11_RSA_PSS_HASH");
        std::env::remove_var("MOCK_PKCS11_DISABLE_RAW_PSS");
        for name in [
            "MOCK_PKCS11_KEY_FILE",
            "MOCK_PKCS11_PIN",
            "MOCK_PKCS11_DISABLE_RAW_ECDSA",
            "MOCK_PKCS11_INSECURE_ATTR",
            "QAXON_PKCS11_MODULE",
            "QAXON_PKCS11_TOKEN_LABEL",
            "QAXON_PKCS11_KEY_LABEL",
            "QAXON_PKCS11_PIN_FILE",
            "QAXON_PKCS11_RSA_PSS_HASH",
        ] {
            std::env::remove_var(name);
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn native_pkcs11_softhsm_validation_when_configured() {
        use std::os::unix::fs::PermissionsExt;
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let Ok(module) = std::env::var("QAXON_TEST_SOFTHSM2_MODULE") else {
            return;
        };
        let Ok(util) = std::env::var("QAXON_TEST_SOFTHSM2_UTIL") else {
            return;
        };
        let root = std::env::temp_dir().join(format!(
            "qaxon_softhsm_test_{}_{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("tokens")).unwrap();
        let conf = root.join("softhsm2.conf");
        std::fs::write(
            &conf,
            format!(
                "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\nslots.removable = false\n",
                root.join("tokens").display()
            ),
        )
        .unwrap();
        let run_util = |args: &[&str]| -> Result<(), String> {
            let output = std::process::Command::new(&util)
                .arg("--module")
                .arg(&module)
                .args(args)
                .env("SOFTHSM2_CONF", &conf)
                .output()
                .map_err(|error| format!("run softhsm2-util: {error}"))?;
            if !output.status.success() {
                return Err(format!(
                    "softhsm2-util {:?} failed: {}{}",
                    args,
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                ));
            }
            Ok(())
        };
        run_util(&[
            "--init-token",
            "--free",
            "--label",
            "qaxon-test",
            "--so-pin",
            "1234",
            "--pin",
            "123456",
        ])
        .unwrap();
        let pin_path = root.join("pin");
        std::fs::write(&pin_path, b"123456\n").unwrap();
        std::fs::set_permissions(&pin_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::env::set_var("SOFTHSM2_CONF", &conf);
        std::env::set_var("QAXON_PKCS11_MODULE", &module);
        std::env::set_var("QAXON_PKCS11_TOKEN_LABEL", "qaxon-test");
        std::env::set_var("QAXON_PKCS11_PIN_FILE", &pin_path);
        std::env::remove_var("QAXON_PKCS11_PIN");
        std::env::remove_var("QAXON_PKCS11_KEY_LABEL");
        std::env::remove_var("QAXON_PKCS11_KEY_ID");
        std::env::remove_var("QAXON_PKCS11_RSA_PSS_HASH");

        // Real SoftHSM ECDSA P-256 key.
        let group =
            openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).unwrap();
        let ec_key = PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap()).unwrap();
        let (ec_cert_pem, ec_key_pem) = make_cert_and_key(&ec_key);
        let ec_key_path = root.join("ec.pem");
        std::fs::write(&ec_key_path, ec_key_pem.as_bytes()).unwrap();
        run_util(&[
            "--import",
            ec_key_path.to_str().unwrap(),
            "--token",
            "qaxon-test",
            "--label",
            "host-ec",
            "--id",
            "01",
            "--pin",
            "123456",
            "--force",
        ])
        .unwrap();
        std::env::set_var("QAXON_PKCS11_KEY_LABEL", "host-ec");
        let ec_cert = X509::from_pem(ec_cert_pem.as_bytes()).unwrap();
        let ec_der = ec_cert.to_der().unwrap();
        let (signer, scheme) = load_pkcs11_signer(&ec_der, "softhsm-ec").unwrap();
        assert_eq!(scheme, SignatureScheme::ECDSA_NISTP256_SHA256);
        let signature = signer
            .choose_scheme(&[scheme])
            .unwrap()
            .sign(b"softhsm ecdsa validation")
            .unwrap();
        crate::security_config::verify_control_signature_for_key(
            &ec_cert.public_key().unwrap(),
            b"softhsm ecdsa validation",
            &signature,
        )
        .unwrap();

        // Real SoftHSM RSA-PSS SHA-384 key.
        let rsa_key = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
        let (rsa_cert_pem, rsa_key_pem) = make_cert_and_key(&rsa_key);
        let rsa_key_path = root.join("rsa.pem");
        std::fs::write(&rsa_key_path, rsa_key_pem.as_bytes()).unwrap();
        run_util(&[
            "--import",
            rsa_key_path.to_str().unwrap(),
            "--token",
            "qaxon-test",
            "--label",
            "host-rsa",
            "--id",
            "02",
            "--pin",
            "123456",
            "--force",
        ])
        .unwrap();
        std::env::set_var("QAXON_PKCS11_KEY_LABEL", "host-rsa");
        std::env::set_var("QAXON_PKCS11_RSA_PSS_HASH", "sha384");
        let rsa_cert = X509::from_pem(rsa_cert_pem.as_bytes()).unwrap();
        let rsa_der = rsa_cert.to_der().unwrap();
        let (signer, scheme) = load_pkcs11_signer(&rsa_der, "softhsm-rsa").unwrap();
        assert_eq!(scheme, SignatureScheme::RSA_PSS_SHA384);
        let signature = signer
            .choose_scheme(&[scheme])
            .unwrap()
            .sign(b"softhsm rsa pss sha384 validation")
            .unwrap();
        crate::security_config::verify_control_signature_with_scheme_for_key(
            &rsa_cert.public_key().unwrap(),
            scheme,
            b"softhsm rsa pss sha384 validation",
            &signature,
        )
        .unwrap();

        for name in [
            "QAXON_PKCS11_MODULE",
            "QAXON_PKCS11_TOKEN_LABEL",
            "QAXON_PKCS11_KEY_LABEL",
            "QAXON_PKCS11_KEY_ID",
            "QAXON_PKCS11_PIN_FILE",
            "QAXON_PKCS11_PIN",
            "QAXON_PKCS11_RSA_PSS_HASH",
            "SOFTHSM2_CONF",
        ] {
            std::env::remove_var(name);
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}
