//! Local shared-memory ring buffer and pub/sub transport.
//!
//! Uses POSIX shared memory (`shm_open`) and `mmap` for same-host communication
//! between processes. If `/dev/shm` cannot satisfy a ring allocation, the ring
//! transparently falls back to a file-backed `MAP_SHARED` mapping under
//! `QAXON_SHM_FALLBACK_DIR` (default `/tmp/qaxon_shm-<uid>`). Loaned-message paths
//! can access ring slots directly; ordinary ROS publish/take paths still
//! serialize and copy payloads. An `eventfd` signals data availability.

use std::collections::HashMap;
use std::ffi::CString;
use std::hash::{Hash, Hasher};
use std::io::{self, Error, ErrorKind};
use std::num::NonZeroUsize;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nix::fcntl::OFlag;
use nix::fcntl::{fallocate, FallocateFlags};
use nix::sys::eventfd::{EfdFlags, EventFd};
use nix::sys::mman::{mmap, munmap, shm_open, shm_unlink, MapFlags, ProtFlags};
use nix::sys::stat::fstat;

use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};

use crate::security_config::{TopicCryptoMode, TopicCryptoPolicy};
use crate::types::{
    AclDirection, RingBufferHeader, SlotMeta, SourceQos, MAX_RING_ENCLAVE_LEN, MAX_SAMPLE_TAGS,
    MAX_SAMPLE_TAGS_LEN, RING_CIPHER_AES256GCM, RING_CIPHER_CHACHA20POLY1305, RING_CIPHER_DEFAULT,
    RING_CRYPTO_ENCRYPT, RING_CRYPTO_NONE, RING_CRYPTO_SIGN, RING_LAYOUT_VERSION,
};

const FALLBACK_DIR_ENV: &str = "QAXON_SHM_FALLBACK_DIR";
const SHM_MAX_SLOT_ENV: &str = "QAXON_SHM_MAX_SLOT_MB";
const SHM_MAX_RING_ENV: &str = "QAXON_SHM_MAX_RING_MB";
const DEFAULT_SHM_MAX_SLOT_MB: usize = 8;
const DEFAULT_SHM_MAX_RING_MB: usize = 32;

pub(crate) fn max_ring_data_bytes() -> usize {
    std::env::var("QAXON_RING_BUFFER_SIZE_MB")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .map(|mb| mb * 1024 * 1024)
        .unwrap_or(256 * 1024 * 1024)
}

/// Return the total size of the filesystem containing `path`.
fn total_bytes(path: &Path) -> Option<usize> {
    let vfs = nix::sys::statvfs::statvfs(path).ok()?;
    (vfs.fragment_size() as usize).checked_mul(vfs.blocks() as usize)
}

fn shm_limits_for(total: Option<usize>) -> (usize, usize) {
    // A 64 MiB container needs the proactive policy to reserve room for
    // services/control. A normal host with at least 1 GiB shm should keep
    // large sensor rings in RAM; forcing a 2.7 MB image ring to /tmp made
    // Gazebo/RViz slower than the DDS baselines even though there was ample
    // shared memory available.
    let large = total.is_some_and(|total| total >= 1024 * 1024 * 1024);
    if large {
        (usize::MAX, usize::MAX)
    } else {
        (
            DEFAULT_SHM_MAX_SLOT_MB * 1024 * 1024,
            DEFAULT_SHM_MAX_RING_MB * 1024 * 1024,
        )
    }
}

fn default_shm_limits() -> (usize, usize) {
    shm_limits_for(total_bytes(Path::new("/dev/shm")))
}

/// Largest slot that is allowed to consume `/dev/shm`.
///
/// Large image, point-cloud, costmap, and rtabmap slots are better kept on the
/// host filesystem so a few multi-megabyte rings cannot exhaust `/dev/shm` and
/// make small service/control rings fail. The default is automatic: disabled
/// when `/dev/shm` is at least 1 GiB, 8 MiB otherwise. `0` disables the policy.
fn shm_max_slot_bytes() -> usize {
    let (default_slot, _) = default_shm_limits();
    match std::env::var(SHM_MAX_SLOT_ENV) {
        Ok(value)
            if value.eq_ignore_ascii_case("off")
                || value.eq_ignore_ascii_case("none")
                || value.eq_ignore_ascii_case("false") =>
        {
            usize::MAX
        }
        Ok(value) => match value.parse::<usize>() {
            Ok(0) => usize::MAX,
            Ok(mb) => mb.saturating_mul(1024 * 1024),
            Err(_) => default_slot,
        },
        Err(_) => default_slot,
    }
}

fn shm_max_ring_bytes() -> usize {
    let (_, default_ring) = default_shm_limits();
    match std::env::var(SHM_MAX_RING_ENV) {
        Ok(value)
            if value.eq_ignore_ascii_case("off")
                || value.eq_ignore_ascii_case("none")
                || value.eq_ignore_ascii_case("false") =>
        {
            usize::MAX
        }
        Ok(value) => match value.parse::<usize>() {
            Ok(0) => usize::MAX,
            Ok(mb) => mb.saturating_mul(1024 * 1024),
            Err(_) => default_ring,
        },
        Err(_) => default_ring,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ShmPolicyReason {
    LargeSlot(usize),
    LargeRing(usize),
}

fn shm_policy_reason(
    slot_size: u32,
    slot_count: u32,
    slot_limit: usize,
    ring_limit: usize,
) -> Option<ShmPolicyReason> {
    if slot_limit != usize::MAX && (slot_size as usize) > slot_limit {
        return Some(ShmPolicyReason::LargeSlot(slot_size as usize));
    }
    if ring_limit != usize::MAX {
        let total = ring_layout(slot_count, slot_size)
            .map(|layout| layout.file_size)
            .unwrap_or_else(|_| {
                std::mem::size_of::<RingBufferHeader>()
                    .saturating_add((slot_count as usize).saturating_mul(slot_size as usize))
            });
        if total > ring_limit {
            return Some(ShmPolicyReason::LargeRing(total));
        }
    }
    None
}

fn prefer_file_backed_ring(slot_size: u32, slot_count: u32) -> Option<ShmPolicyReason> {
    shm_policy_reason(
        slot_size,
        slot_count,
        shm_max_slot_bytes(),
        shm_max_ring_bytes(),
    )
}

/// Return available bytes on the filesystem containing `path`, or `None` if
/// `statvfs` fails.
fn available_bytes(path: &Path) -> Option<usize> {
    let vfs = nix::sys::statvfs::statvfs(path).ok()?;
    let frag = vfs.fragment_size() as usize;
    let avail = vfs.blocks_available() as usize;
    frag.checked_mul(avail)
}

fn fallback_disabled(value: &std::ffi::OsStr) -> bool {
    let value = value.to_string_lossy();
    value.is_empty()
        || value.eq_ignore_ascii_case("0")
        || value.eq_ignore_ascii_case("off")
        || value.eq_ignore_ascii_case("none")
        || value.eq_ignore_ascii_case("false")
}

fn fallback_root_path() -> Option<PathBuf> {
    if let Some(value) = std::env::var_os(FALLBACK_DIR_ENV) {
        if fallback_disabled(&value) {
            return None;
        }
        return Some(PathBuf::from(value));
    }
    Some(PathBuf::from("/tmp").join(format!("qaxon_shm-{}", unsafe { libc::geteuid() })))
}

/// Directory used for file-backed rings when `/dev/shm` is too small.
///
/// Returns `None` when `QAXON_SHM_FALLBACK_DIR` is set to `off`, `none`, `0`,
/// or `false`, or when the directory cannot be created.
pub fn fallback_ring_dir() -> Option<PathBuf> {
    let dir = fallback_root_path()?;
    if let Err(error) = std::fs::create_dir_all(&dir) {
        tracing::warn!(
            "cannot create QAXON shared-memory fallback directory {}: {}",
            dir.display(),
            error
        );
        return None;
    }
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    Some(dir)
}

fn fallback_ring_path(name: &str) -> Option<PathBuf> {
    fallback_root_path().map(|dir| dir.join(format!("qaxon_{name}")))
}

/// Directories that may contain local QAXON ring segments.
///
/// The daemon scans these for orphaned topic/service rings.
pub fn ring_storage_dirs() -> Vec<PathBuf> {
    let mut dirs = vec![PathBuf::from("/dev/shm")];
    if let Some(dir) = fallback_ring_dir() {
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    dirs
}

/// Best-effort path of the backing segment for a local ring.
pub fn ring_storage_path(name: &str) -> PathBuf {
    if let Some(path) = fallback_ring_path(name) {
        if path.exists() {
            return path;
        }
    }
    PathBuf::from(format!("/dev/shm/qaxon_{name}"))
}

fn remove_shm_ring(name: &str) {
    let shm_name = format!("/qaxon_{name}");
    if let Ok(cname) = CString::new(shm_name) {
        let _ = shm_unlink(cname.as_c_str());
    }
}

fn shm_ring_exists(name: &str) -> bool {
    let shm_name = format!("/qaxon_{name}");
    let Ok(cname) = CString::new(shm_name) else {
        return false;
    };
    match shm_open(
        cname.as_c_str(),
        OFlag::O_RDWR,
        nix::sys::stat::Mode::empty(),
    ) {
        Ok(fd) => {
            drop(fd);
            true
        }
        Err(_) => false,
    }
}

/// Remove both possible backing files for a local topic/service ring.
///
/// `name` is the channel name without the `qaxon_` prefix, for example
/// `domain_0_topic_1234`. Safe to call when neither file exists.
pub fn remove_ring_storage(name: &str) {
    remove_shm_ring(name);
    if let Some(path) = fallback_ring_path(name) {
        let _ = std::fs::remove_file(path);
    }
}

fn is_storage_full(error: &io::Error) -> bool {
    error.kind() == ErrorKind::StorageFull || error.raw_os_error() == Some(libc::ENOSPC)
}

static FALLBACK_NOTICE: std::sync::Once = std::sync::Once::new();
static SHM_POLICY_NOTICE: std::sync::Once = std::sync::Once::new();

fn note_file_fallback(path: &Path, cause: &io::Error) {
    FALLBACK_NOTICE.call_once(|| {
        let dir = path.parent().unwrap_or(path);
        eprintln!(
            "[rmw_qaxon] /dev/shm is too small for a ring allocation ({cause}); \
             using file-backed shared memory in {}. Increase the container \
             --shm-size for best performance.",
            dir.display()
        );
    });
}

fn note_shm_policy(reason: ShmPolicyReason, path: &Path) {
    SHM_POLICY_NOTICE.call_once(|| {
        let dir = path.parent().unwrap_or(path);
        let slot_limit_mb = shm_max_slot_bytes() / (1024 * 1024);
        let ring_limit_mb = shm_max_ring_bytes() / (1024 * 1024);
        match reason {
            ShmPolicyReason::LargeSlot(bytes) => eprintln!(
                "[rmw_qaxon] {bytes} byte slots use file-backed storage in {} \
                 (QAXON_SHM_MAX_SLOT_MB={slot_limit_mb}); increase it or set it to 0 \
                 to allow /dev/shm for large topics.",
                dir.display()
            ),
            ShmPolicyReason::LargeRing(bytes) => eprintln!(
                "[rmw_qaxon] a {bytes} byte ring uses file-backed storage in {} \
                 (QAXON_SHM_MAX_RING_MB={ring_limit_mb}); increase it or set it to 0 \
                 to allow larger /dev/shm rings.",
                dir.display()
            ),
        }
    });
}

fn fallback_error(shm_error: io::Error, path: &Path, file_error: io::Error) -> io::Error {
    io::Error::new(
        file_error.kind(),
        format!(
            "{shm_error}; file-backed fallback {} failed: {file_error}",
            path.display()
        ),
    )
}

// Keep enough history for high-fanout reliable topics.  The requested depth
// is still bounded by `max_ring_data_bytes()` and available storage, so
// increasing this ceiling does not bypass the memory guard.
const MAX_RING_SLOTS: usize = 4096;
const SHM_CREATE_RACE_RETRIES: usize = 100;
const SHM_CREATE_RACE_SLEEP: Duration = Duration::from_millis(5);
/// Wall-clock publish timestamp as nanoseconds since UNIX_EPOCH (0 if the
/// clock reads before the epoch).
fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

/// A shared ring with no write for this long is assumed to belong to a dead
/// run, not to another live publisher. `/tf_static` writers all publish within
/// seconds of each other; a segment left by a previous process is much older.
const GENERATION_STALE_NS: i64 = 60 * 1_000_000_000;

fn page_size() -> usize {
    static PAGE_SIZE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *PAGE_SIZE.get_or_init(|| {
        let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if size > 0 {
            size as usize
        } else {
            4096
        }
    })
}

fn align_up(value: usize, alignment: usize) -> usize {
    value.div_ceil(alignment) * alignment
}

/// Shared-memory layout for a ring with `capacity` slots of `slot_size`
/// payload bytes.
struct RingLayout {
    meta_offset: usize,
    data_offset: usize,
    data_size: usize,
    /// Header + metadata + data, as stored in the backing file.
    file_size: usize,
    /// Header + data + the mirrored data mapping.
    mapping_size: usize,
}

fn ring_layout(capacity: u32, slot_size: u32) -> io::Result<RingLayout> {
    if capacity == 0 || slot_size == 0 {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "ring capacity and slot size must be non-zero",
        ));
    }
    let header_size = std::mem::size_of::<RingBufferHeader>();
    let meta_offset = align_up(header_size, 8);
    let meta_size = (capacity as usize)
        .checked_mul(std::mem::size_of::<SlotMeta>())
        .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "ring metadata size overflow"))?;
    let data_offset = align_up(
        meta_offset
            .checked_add(meta_size)
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "ring metadata size overflow"))?,
        page_size(),
    );
    let data_size = (capacity as usize)
        .checked_mul(slot_size as usize)
        .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "ring data size overflow"))?;
    let file_size = data_offset
        .checked_add(data_size)
        .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "ring file size overflow"))?;
    Ok(RingLayout {
        meta_offset,
        data_offset,
        data_size,
        file_size,
        mapping_size: file_size,
    })
}

/// Number of ring slots required to store `total_len` bytes.
///
/// A zero-length message still reserves one slot, preserving the historical
/// one-slot behaviour for empty payloads.
fn span_slot_count(total_len: usize, payload_capacity: usize) -> u64 {
    debug_assert!(payload_capacity > 0);
    if total_len == 0 {
        1
    } else {
        total_len.div_ceil(payload_capacity) as u64
    }
}

/// Lock-free ring buffer backed by POSIX shared memory or a file-backed
/// `MAP_SHARED` mapping.
///
/// Supports concurrent single-producer / single-consumer access via
/// atomic write and read indices.
struct ShmCrypto {
    key: LessSafeKey,
    key_id: [u8; 32],
    cipher: u32,
}

impl ShmCrypto {
    fn cipher_for_policy(policy: TopicCryptoPolicy) -> u32 {
        match policy.mode {
            TopicCryptoMode::EncryptAes256Gcm => RING_CIPHER_AES256GCM,
            TopicCryptoMode::EncryptChaCha20Poly1305 => RING_CIPHER_CHACHA20POLY1305,
            _ => {
                if crate::security_mode::QuicCipher::from_env()
                    .map(|cipher| cipher.name() == "AES-256-GCM")
                    .unwrap_or(false)
                {
                    RING_CIPHER_AES256GCM
                } else {
                    RING_CIPHER_CHACHA20POLY1305
                }
            }
        }
    }

    fn new(
        material: &crate::security_config::ShmKeyMaterial,
        policy: TopicCryptoPolicy,
    ) -> io::Result<Self> {
        let cipher = Self::cipher_for_policy(policy);
        let algorithm = if cipher == RING_CIPHER_AES256GCM {
            &aead::AES_256_GCM
        } else {
            &aead::CHACHA20_POLY1305
        };
        let unbound = UnboundKey::new(algorithm, &material.key)
            .map_err(|_| Error::other("invalid SHM encryption key"))?;
        Ok(Self {
            key: LessSafeKey::new(unbound),
            key_id: material.key_id,
            cipher,
        })
    }
}

enum RingCrypto {
    Encrypt(Box<ShmCrypto>),
    Sign { key: Vec<u8>, key_id: [u8; 32] },
}

impl RingCrypto {
    fn key_id(&self) -> &[u8; 32] {
        match self {
            Self::Encrypt(crypto) => &crypto.key_id,
            Self::Sign { key_id, .. } => key_id,
        }
    }

    fn mode_code(&self) -> u32 {
        match self {
            Self::Encrypt(_) => RING_CRYPTO_ENCRYPT,
            Self::Sign { .. } => RING_CRYPTO_SIGN,
        }
    }

    fn cipher_code(&self) -> u32 {
        match self {
            Self::Encrypt(crypto) => crypto.cipher,
            Self::Sign { .. } => RING_CIPHER_DEFAULT,
        }
    }
}

fn hmac16(key: &[u8], aad: &[u8], payload: &[u8]) -> Result<[u8; 16], &'static str> {
    let hmac_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    let mut context = ring::hmac::Context::with_key(&hmac_key);
    context.update(aad);
    context.update(payload);
    let tag = context.sign();
    let mut out = [0u8; 16];
    out.copy_from_slice(&tag.as_ref()[..16]);
    Ok(out)
}

fn verify_hmac16(key: &[u8], aad: &[u8], payload: &[u8], tag: &[u8; 16]) -> bool {
    let Ok(expected) = hmac16(key, aad, payload) else {
        return false;
    };
    let mut diff = 0u8;
    for (left, right) in expected.iter().zip(tag.iter()) {
        diff |= left ^ right;
    }
    diff == 0
}

fn sample_tags_aad(seq: u64, message_seq: u64, key_id: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(8 + 8 + 8 + 32);
    aad.extend_from_slice(b"QAXONTAGS");
    aad.extend_from_slice(&seq.to_le_bytes());
    aad.extend_from_slice(&message_seq.to_le_bytes());
    aad.extend_from_slice(key_id);
    aad
}

fn encode_sample_tags(tags: &[(String, String)]) -> Result<Vec<u8>, &'static str> {
    if tags.is_empty() {
        return Ok(Vec::new());
    }
    if tags.len() > MAX_SAMPLE_TAGS {
        return Err("too many per-sample DDS data tags");
    }
    let mut canonical: Vec<(String, String)> = tags
        .iter()
        .map(|(name, value)| (name.trim().to_string(), value.trim().to_string()))
        .collect();
    canonical.sort();
    for window in canonical.windows(2) {
        if window[0].0 == window[1].0 {
            return Err("duplicate per-sample DDS data tag name");
        }
    }
    let mut out = Vec::new();
    for (name, value) in canonical {
        if name.is_empty()
            || value.is_empty()
            || name.len() > u16::MAX as usize
            || value.len() > u16::MAX as usize
            || name.chars().any(|c| c.is_control())
            || value.chars().any(|c| c.is_control())
        {
            return Err("invalid per-sample DDS data tag name or value");
        }
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&(value.len() as u16).to_le_bytes());
        out.extend_from_slice(value.as_bytes());
        if out.len() > MAX_SAMPLE_TAGS_LEN {
            return Err("per-sample DDS data tags exceed 256 bytes");
        }
    }
    Ok(out)
}

fn decode_sample_tags(bytes: &[u8]) -> Result<Vec<(String, String)>, &'static str> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        if pos + 2 > bytes.len() || out.len() >= MAX_SAMPLE_TAGS {
            return Err("invalid per-sample DDS data tags");
        }
        let name_len = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        pos += 2;
        if name_len == 0 || pos + name_len + 2 > bytes.len() {
            return Err("invalid per-sample DDS data tag name");
        }
        let name = std::str::from_utf8(&bytes[pos..pos + name_len])
            .map_err(|_| "per-sample DDS data tag name is not UTF-8")?
            .to_string();
        pos += name_len;
        let value_len = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        pos += 2;
        if value_len == 0 || pos + value_len > bytes.len() {
            return Err("invalid per-sample DDS data tag value");
        }
        let value = std::str::from_utf8(&bytes[pos..pos + value_len])
            .map_err(|_| "per-sample DDS data tag value is not UTF-8")?
            .to_string();
        pos += value_len;
        if name.chars().any(|c| c.is_control()) || value.chars().any(|c| c.is_control()) {
            return Err("per-sample DDS data tag contains a control character");
        }
        out.push((name, value));
    }
    Ok(out)
}

fn shm_aad(start: u64, total: usize, key_id: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(8 + 8 + 8 + 32);
    aad.extend_from_slice(b"QAXONSHM");
    aad.extend_from_slice(&start.to_le_bytes());
    aad.extend_from_slice(&(total as u64).to_le_bytes());
    aad.extend_from_slice(key_id);
    aad
}

fn slot_meta_aad(slot_seq: u64, message_seq: u64, key_id: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(8 + 8 + 8 + 32);
    aad.extend_from_slice(b"QAXONMETA");
    aad.extend_from_slice(&slot_seq.to_le_bytes());
    aad.extend_from_slice(&message_seq.to_le_bytes());
    aad.extend_from_slice(key_id);
    aad
}

fn creator_aad(capacity: u32, slot_size: u32, key_id: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(8 + 4 + 4 + 4 + 32);
    aad.extend_from_slice(b"QAXONCREATOR");
    aad.extend_from_slice(&capacity.to_le_bytes());
    aad.extend_from_slice(&slot_size.to_le_bytes());
    aad.extend_from_slice(&RING_LAYOUT_VERSION.to_le_bytes());
    aad.extend_from_slice(key_id);
    aad
}

pub struct RingBuffer {
    mapping: *mut libc::c_void,
    mapping_size: usize,
    header: *mut RingBufferHeader,
    meta: *mut SlotMeta,
    data_ptr: *mut u8,
    data_size: usize,
    slot_count: u32,
    slot_size: u32,
    keep_all: bool,
    crypto: Option<RingCrypto>,
}

unsafe impl Send for RingBuffer {}
unsafe impl Sync for RingBuffer {}

/// Convert a string to a C string, returning an error on embedded null bytes.
fn cstring(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|_| Error::new(ErrorKind::InvalidInput, "null byte in string"))
}

impl RingBuffer {
    /// Create a new shared-memory ring buffer.
    ///
    /// Tries POSIX shared memory first and, if `/dev/shm` is full, creates a
    /// file-backed mapping in the configured fallback directory.
    ///
    /// # Arguments
    /// * `name` - Name used for the shared memory segment
    /// * `slot_count` - Number of slots in the ring
    /// * `slot_size` - Size of each slot in bytes
    pub fn create(name: &str, slot_count: u32, slot_size: u32, keep_all: bool) -> io::Result<Self> {
        Self::create_with_creator(name, slot_count, slot_size, keep_all, None)
    }

    pub fn create_with_creator(
        name: &str,
        slot_count: u32,
        slot_size: u32,
        keep_all: bool,
        creator: Option<(&str, crate::types::AclDirection)>,
    ) -> io::Result<Self> {
        Self::create_with_creator_and_policy(
            name,
            slot_count,
            slot_size,
            keep_all,
            creator,
            TopicCryptoPolicy::legacy(),
        )
    }

    pub(crate) fn create_with_creator_and_policy(
        name: &str,
        slot_count: u32,
        slot_size: u32,
        keep_all: bool,
        creator: Option<(&str, crate::types::AclDirection)>,
        policy: TopicCryptoPolicy,
    ) -> io::Result<Self> {
        if slot_count == 0 {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "slot count must be non-zero",
            ));
        }
        remove_ring_storage(name);

        // Large image, point-cloud, costmap, and map rings are kept off
        // /dev/shm even when it currently has room. This leaves shared memory
        // for the many small service/control rings created during bringup.
        if let Some(reason) = prefer_file_backed_ring(slot_size, slot_count) {
            if let Some(path) = fallback_ring_path(name) {
                note_shm_policy(reason, &path);
                return Self::open_or_create_file_at_with_creator(
                    &path, slot_count, slot_size, keep_all, creator, name, policy,
                );
            }
        }

        match Self::create_shm(name, slot_count, slot_size, keep_all, creator, policy) {
            Err(shm_error) if is_storage_full(&shm_error) => {
                let Some(path) = fallback_ring_path(name) else {
                    return Err(shm_error);
                };
                note_file_fallback(&path, &shm_error);
                // Only clear the failed POSIX segment. A concurrent endpoint
                // may already have created the fallback file; deleting it here
                // would split the topic across two inodes.
                remove_shm_ring(name);
                Self::open_or_create_file_at_with_creator(
                    &path, slot_count, slot_size, keep_all, creator, name, policy,
                )
                .map_err(|file_error| fallback_error(shm_error, &path, file_error))
            }
            result => result,
        }
    }

    fn create_shm(
        name: &str,
        slot_count: u32,
        slot_size: u32,
        keep_all: bool,
        creator: Option<(&str, crate::types::AclDirection)>,
        policy: TopicCryptoPolicy,
    ) -> io::Result<Self> {
        let shm_name = format!("/qaxon_{}", name);
        let cname = cstring(&shm_name)?;
        let fd = shm_open(
            cname.as_c_str(),
            OFlag::O_CREAT | OFlag::O_RDWR,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )?;
        Self::create_with_fd(
            fd,
            slot_count,
            slot_size,
            keep_all,
            available_bytes(Path::new("/dev/shm")),
            "/dev/shm",
            creator,
            name,
            policy,
        )
    }

    fn create_file_at(
        path: &Path,
        slot_count: u32,
        slot_size: u32,
        keep_all: bool,
        creator: Option<(&str, crate::types::AclDirection)>,
        ring_name: &str,
        policy: TopicCryptoPolicy,
    ) -> io::Result<Self> {
        let parent = path.parent().unwrap_or_else(|| Path::new("/tmp"));
        std::fs::create_dir_all(parent)?;
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));

        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        let fd: std::os::fd::OwnedFd = file.into();
        let storage = parent.display().to_string();
        match Self::create_with_fd(
            fd,
            slot_count,
            slot_size,
            keep_all,
            available_bytes(parent),
            &storage,
            creator,
            ring_name,
            policy,
        ) {
            Ok(ring) => Ok(ring),
            Err(error) => {
                let _ = std::fs::remove_file(path);
                Err(error)
            }
        }
    }

    fn open_file_at(
        path: &Path,
        keep_all: bool,
        ring_name: &str,
        policy: TopicCryptoPolicy,
    ) -> io::Result<Self> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)?;
        let fd: std::os::fd::OwnedFd = file.into();
        Self::from_fd(fd, keep_all, ring_name, policy)
    }

    #[allow(clippy::too_many_arguments)]
    fn create_with_fd(
        fd: std::os::fd::OwnedFd,
        slot_count: u32,
        slot_size: u32,
        keep_all: bool,
        available: Option<usize>,
        storage: &str,
        creator: Option<(&str, crate::types::AclDirection)>,
        ring_name: &str,
        policy: TopicCryptoPolicy,
    ) -> io::Result<Self> {
        let key_material = crate::security_config::load_shm_key_for_ring(
            creator.map(|(enclave, _)| enclave),
            ring_name,
            policy,
        )
        .map_err(Error::other)?;
        let crypto = match policy.mode {
            TopicCryptoMode::Plaintext => None,
            TopicCryptoMode::LegacyEncrypt => {
                if crate::security_config::shm_encryption_enabled() {
                    let material = key_material.ok_or_else(|| {
                        Error::other("SHM encryption key is unavailable for legacy ring")
                    })?;
                    Some(RingCrypto::Encrypt(Box::new(ShmCrypto::new(
                        &material, policy,
                    )?)))
                } else {
                    None
                }
            }
            TopicCryptoMode::EncryptAes256Gcm | TopicCryptoMode::EncryptChaCha20Poly1305 => {
                let material = key_material.ok_or_else(|| {
                    Error::other("SHM encryption key is unavailable for per-topic ring")
                })?;
                Some(RingCrypto::Encrypt(Box::new(ShmCrypto::new(
                    &material, policy,
                )?)))
            }
            TopicCryptoMode::SignHmacSha256 => {
                let material = key_material.ok_or_else(|| {
                    Error::other("SHM authentication key is unavailable for per-topic ring")
                })?;
                Some(RingCrypto::Sign {
                    key: material.key.to_vec(),
                    key_id: material.key_id,
                })
            }
        };
        let max_slots = (max_ring_data_bytes() / (slot_size as usize)).clamp(1, MAX_RING_SLOTS);

        // Clamp slot_count so the ring buffer fits in the available storage
        // instead of failing with ENOSPC. Metadata and page padding are small
        // relative to payload slots, so this is a conservative estimate.
        let mut slot_count = {
            let mut sc = slot_count as usize;
            sc = sc.min(max_slots);
            if let Some(avail) = available {
                let per_slot = (slot_size as usize).saturating_add(std::mem::size_of::<SlotMeta>());
                let max_by_storage = avail / per_slot.max(1);
                if max_by_storage > 0 && max_by_storage < sc {
                    tracing::warn!(
                        "reduced ring buffer slots from {} to {} ({} MB available in {})",
                        sc,
                        max_by_storage,
                        avail / (1024 * 1024),
                        storage
                    );
                    sc = max_by_storage;
                }
            }
            sc.max(1).min(u32::MAX as usize) as u32
        };

        // fallocate with progressive backoff on ENOSPC.  statvfs can
        // over-report available space on Docker tmpfs when other segments
        // were created with ftruncate (which doesn't actually reserve pages).
        // We start at the request size and halve slots until fallocate
        // succeeds.
        let layout = loop {
            let layout = ring_layout(slot_count, slot_size)?;
            match fallocate(
                fd.as_raw_fd(),
                FallocateFlags::empty(),
                0,
                layout.file_size as i64,
            ) {
                Ok(()) => break layout,
                Err(nix::Error::ENOSPC) if slot_count > 1 => {
                    let next = slot_count.max(2) / 2;
                    tracing::warn!(
                        "fallocate ENOSPC for {} slots, retrying with {}",
                        slot_count,
                        next
                    );
                    slot_count = next;
                }
                Err(e) => {
                    return Err(io::Error::new(
                        io::ErrorKind::StorageFull,
                        format!(
                            "insufficient shared memory for {} byte ring buffer in {}: {}",
                            layout.file_size, storage, e
                        ),
                    ));
                }
            }
        };

        let (mapping, header, meta, data_ptr) = Self::map_ring(&fd, &layout)?;
        drop(fd);

        unsafe {
            // Zero the header, metadata, and payload exactly once. The second
            // payload mapping aliases the same pages.
            std::ptr::write_bytes(header as *mut u8, 0, layout.data_offset);
            std::ptr::write_bytes(data_ptr, 0, layout.data_size);
            (*header).capacity = slot_count;
            (*header).slot_size = slot_size;
            // Publish layout_version last (Release) once capacity, crypto
            // policy, and creator metadata are all initialized. Concurrent
            // openers use it as the ready marker so they cannot observe a
            // half-initialized header as an unencrypted policy mismatch.
            (*header).layout_version = AtomicU32::new(0);
            (*header).data_offset = layout.data_offset as u32;
            (*header).write_index = AtomicU64::new(0);
            (*header).read_index = AtomicU64::new(0);
            (*header).consumer_index = AtomicU64::new(0);
            (*header).epoch = AtomicU64::new(0);
            (*header).encryption_key_id = [0u8; 32];
            (*header).crypto_mode = crypto
                .as_ref()
                .map(RingCrypto::mode_code)
                .unwrap_or(RING_CRYPTO_NONE);
            (*header).crypto_cipher = crypto
                .as_ref()
                .map(RingCrypto::cipher_code)
                .unwrap_or(RING_CIPHER_DEFAULT);
            (*header).creator_nonce = [0u8; 12];
            (*header).creator_tag = [0u8; 16];
            (*header).creator_cipher = [0u8; MAX_RING_ENCLAVE_LEN];
            let mut creator_record = [0u8; MAX_RING_ENCLAVE_LEN];
            if let Some((enclave, direction)) = creator {
                creator_record[0] = match direction {
                    crate::types::AclDirection::Publish => 1,
                    crate::types::AclDirection::Subscribe => 2,
                };
                let bytes = enclave.as_bytes();
                let copy = bytes.len().min(MAX_RING_ENCLAVE_LEN.saturating_sub(1));
                creator_record[1..1 + copy].copy_from_slice(&bytes[..copy]);
            }
            match crypto.as_ref() {
                Some(RingCrypto::Encrypt(aead)) => {
                    (*header).encryption_key_id = aead.key_id;
                    let mut nonce = [0u8; 12];
                    SystemRandom::new()
                        .fill(&mut nonce)
                        .map_err(|_| Error::other("SHM creator nonce generation failed"))?;
                    let aad = creator_aad(slot_count, slot_size, &aead.key_id);
                    let mut cipher = creator_record;
                    let tag = aead
                        .key
                        .seal_in_place_separate_tag(
                            Nonce::assume_unique_for_key(nonce),
                            Aad::from(aad.as_slice()),
                            &mut cipher,
                        )
                        .map_err(|_| Error::other("SHM creator metadata encryption failed"))?;
                    let mut tag_bytes = [0u8; 16];
                    tag_bytes.copy_from_slice(tag.as_ref());
                    (*header).creator_nonce = nonce;
                    (*header).creator_tag = tag_bytes;
                    (*header).creator_cipher = cipher;
                }
                Some(RingCrypto::Sign { key, key_id }) => {
                    (*header).encryption_key_id = *key_id;
                    let aad = creator_aad(slot_count, slot_size, key_id);
                    let tag = hmac16(key, &aad, &creator_record).map_err(Error::other)?;
                    (*header).creator_tag = tag;
                    (*header).creator_cipher = creator_record;
                }
                None => {
                    (*header).creator_cipher = creator_record;
                }
            }
            (*header)
                .layout_version
                .store(RING_LAYOUT_VERSION, Ordering::Release);
        }

        Ok(Self {
            mapping,
            mapping_size: layout.mapping_size,
            header,
            meta,
            data_ptr,
            data_size: layout.data_size,
            slot_count,
            slot_size,
            keep_all,
            crypto,
        })
    }

    /// Map a ring file. Payload slots are contiguous, and the allocator never
    /// places a multi-slot record across the physical end (it jumps to slot 0),
    /// so a whole record is always one contiguous slice.
    fn map_ring(
        fd: &std::os::fd::OwnedFd,
        layout: &RingLayout,
    ) -> io::Result<(
        *mut libc::c_void,
        *mut RingBufferHeader,
        *mut SlotMeta,
        *mut u8,
    )> {
        let file_len = NonZeroUsize::new(layout.file_size)
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "ring file size is zero"))?;
        let base = unsafe {
            mmap(
                None,
                file_len,
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_SHARED,
                fd,
                0,
            )?
        };
        let base_addr = base.as_ptr();
        let header = base_addr as *mut RingBufferHeader;
        let meta = unsafe { base_addr.add(layout.meta_offset) as *mut SlotMeta };
        let data_ptr = unsafe { base_addr.add(layout.data_offset) as *mut u8 };
        Ok((base_addr, header, meta, data_ptr))
    }

    /// Create-or-open a shared-memory ring buffer.
    ///
    /// Tries to create a new segment exclusively; if one already exists,
    /// opens the existing one instead. A ring that already overflowed to the
    /// file-backed fallback stays on that backend so late joiners attach to
    /// the same segment.
    pub fn create_or_open(
        name: &str,
        slot_count: u32,
        slot_size: u32,
        keep_all: bool,
    ) -> io::Result<Self> {
        Self::create_or_open_with_creator(name, slot_count, slot_size, keep_all, None)
    }

    pub fn create_or_open_with_creator(
        name: &str,
        slot_count: u32,
        slot_size: u32,
        keep_all: bool,
        creator: Option<(&str, crate::types::AclDirection)>,
    ) -> io::Result<Self> {
        Self::create_or_open_with_creator_and_policy(
            name,
            slot_count,
            slot_size,
            keep_all,
            creator,
            TopicCryptoPolicy::legacy(),
        )
    }

    pub(crate) fn create_or_open_with_creator_and_policy(
        name: &str,
        slot_count: u32,
        slot_size: u32,
        keep_all: bool,
        creator: Option<(&str, crate::types::AclDirection)>,
        policy: TopicCryptoPolicy,
    ) -> io::Result<Self> {
        if let Some(path) = fallback_ring_path(name) {
            if path.exists() {
                return Self::open_or_create_file_at_with_creator(
                    &path, slot_count, slot_size, keep_all, creator, name, policy,
                );
            }
        }

        if let Some(reason) = prefer_file_backed_ring(slot_size, slot_count) {
            if let Some(path) = fallback_ring_path(name) {
                // Attach to an existing compatible POSIX ring if one is still
                // live; otherwise replace a stale/incompatible segment with
                // the file-backed ring.
                if shm_ring_exists(name) {
                    match Self::open_shm(name, keep_all, policy) {
                        Ok(rb) if rb.is_compatible_with_request(slot_size) => return Ok(rb),
                        Ok(rb) => {
                            drop(rb);
                            remove_shm_ring(name);
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                ErrorKind::InvalidData | ErrorKind::UnexpectedEof
                            ) =>
                        {
                            remove_shm_ring(name);
                        }
                        Err(e) => return Err(e),
                    }
                }
                note_shm_policy(reason, &path);
                return Self::open_or_create_file_at_with_creator(
                    &path, slot_count, slot_size, keep_all, creator, name, policy,
                );
            }
        }

        match Self::create_or_open_shm(name, slot_count, slot_size, keep_all, creator, policy) {
            Err(shm_error) if is_storage_full(&shm_error) => {
                // If the segment still exists, a live endpoint owns it and
                // the failure came from attaching to it. Switching this
                // endpoint to a file-backed ring would split the topic; report
                // the error instead. Creation failures unlink the segment.
                if shm_ring_exists(name) {
                    return Err(shm_error);
                }
                let Some(path) = fallback_ring_path(name) else {
                    return Err(shm_error);
                };
                note_file_fallback(&path, &shm_error);
                // Only clear the failed POSIX segment. A concurrent endpoint
                // may already have created the fallback file; deleting it here
                // would split the topic across two inodes.
                remove_shm_ring(name);
                Self::open_or_create_file_at_with_creator(
                    &path, slot_count, slot_size, keep_all, creator, name, policy,
                )
                .map_err(|file_error| fallback_error(shm_error, &path, file_error))
            }
            result => result,
        }
    }

    fn create_or_open_shm(
        name: &str,
        slot_count: u32,
        slot_size: u32,
        keep_all: bool,
        creator: Option<(&str, crate::types::AclDirection)>,
        policy: TopicCryptoPolicy,
    ) -> io::Result<Self> {
        let shm_name = format!("/qaxon_{}", name);
        let cname = cstring(&shm_name)?;
        let available = available_bytes(Path::new("/dev/shm"));

        match shm_open(
            cname.as_c_str(),
            OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_RDWR,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        ) {
            Ok(fd) => match Self::create_with_fd(
                fd, slot_count, slot_size, keep_all, available, "/dev/shm", creator, name, policy,
            ) {
                Ok(rb) => Ok(rb),
                Err(e) => {
                    let _ = shm_unlink(cname.as_c_str());
                    Err(e)
                }
            },
            Err(nix::errno::Errno::EEXIST) => {
                if let Some(rb) = Self::wait_open_compatible(name, slot_size, keep_all, policy)? {
                    return Ok(rb);
                }
                // Segment exists but has wrong slot size, is not yet
                // initialized after the retry window, or is corrupted — unlink
                // and create fresh. Do not reject smaller slot_count: a
                // late-joining endpoint may request a deeper queue than the
                // active publisher. Replacing that live segment isolates the
                // endpoints into different SHM rings.
                let _ = shm_unlink(cname.as_c_str());
                Self::open_or_create_shm(name, slot_count, slot_size, keep_all, creator, policy)
            }
            Err(err) => Err(io::Error::from(err)),
        }
    }

    #[cfg(test)]
    fn open_or_create_file_at(
        path: &Path,
        slot_count: u32,
        slot_size: u32,
        keep_all: bool,
    ) -> io::Result<Self> {
        let ring_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("qaxon-test-ring")
            .to_string();
        Self::open_or_create_file_at_with_creator(
            path,
            slot_count,
            slot_size,
            keep_all,
            None,
            &ring_name,
            TopicCryptoPolicy::legacy(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn open_or_create_file_at_with_creator(
        path: &Path,
        slot_count: u32,
        slot_size: u32,
        keep_all: bool,
        creator: Option<(&str, crate::types::AclDirection)>,
        ring_name: &str,
        policy: TopicCryptoPolicy,
    ) -> io::Result<Self> {
        let mut corrupt_retries = 0usize;
        for _ in 0..SHM_CREATE_RACE_RETRIES {
            match Self::open_file_at(path, keep_all, ring_name, policy) {
                Ok(rb) => {
                    if rb.is_compatible_with_request(slot_size) {
                        return Ok(rb);
                    }
                    let _ = std::fs::remove_file(path);
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    match Self::create_file_at(
                        path, slot_count, slot_size, keep_all, creator, ring_name, policy,
                    ) {
                        Ok(rb) => return Ok(rb),
                        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                            std::thread::sleep(SHM_CREATE_RACE_SLEEP);
                        }
                        Err(e) => return Err(e),
                    }
                }
                Err(e) if matches!(e.kind(), ErrorKind::InvalidData | ErrorKind::UnexpectedEof) => {
                    corrupt_retries += 1;
                    if corrupt_retries >= SHM_CREATE_RACE_RETRIES / 4 {
                        // A creator that crashed after create_new() may leave a
                        // header-less file behind. Wait briefly, then replace
                        // it instead of failing every later endpoint.
                        let _ = std::fs::remove_file(path);
                        corrupt_retries = 0;
                    }
                    std::thread::sleep(SHM_CREATE_RACE_SLEEP);
                }
                Err(e) if e.kind() == ErrorKind::PermissionDenied => return Err(e),
                Err(e) => {
                    let _ = std::fs::remove_file(path);
                    return Err(e);
                }
            }
        }

        Err(Error::new(
            ErrorKind::AlreadyExists,
            format!(
                "file-backed ring {} stayed busy during create/open race",
                path.display()
            ),
        ))
    }

    fn is_compatible_with_request(&self, requested_slot_size: u32) -> bool {
        self.slot_count > 0 && self.slot_size >= requested_slot_size
    }

    fn wait_open_compatible(
        name: &str,
        requested_slot_size: u32,
        keep_all: bool,
        policy: TopicCryptoPolicy,
    ) -> io::Result<Option<Self>> {
        for _ in 0..SHM_CREATE_RACE_RETRIES {
            match Self::open_shm(name, keep_all, policy) {
                Ok(rb) => {
                    if rb.is_compatible_with_request(requested_slot_size) {
                        return Ok(Some(rb));
                    }
                    return Ok(None);
                }
                Err(e) if matches!(e.kind(), ErrorKind::InvalidData | ErrorKind::UnexpectedEof) => {
                    std::thread::sleep(SHM_CREATE_RACE_SLEEP);
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    return Ok(None);
                }
                Err(e) => {
                    return Err(e);
                }
            }
        }
        Ok(None)
    }

    /// Try to open an existing SHM segment; if it doesn't exist, create it.
    fn open_or_create_shm(
        name: &str,
        slot_count: u32,
        slot_size: u32,
        keep_all: bool,
        creator: Option<(&str, crate::types::AclDirection)>,
        policy: TopicCryptoPolicy,
    ) -> io::Result<Self> {
        let shm_name = format!("/qaxon_{}", name);
        let cname = cstring(&shm_name)?;

        for _ in 0..SHM_CREATE_RACE_RETRIES {
            match shm_open(
                cname.as_c_str(),
                OFlag::O_RDWR,
                nix::sys::stat::Mode::empty(),
            ) {
                Ok(fd) => match Self::from_fd(fd, keep_all, name, policy) {
                    Ok(rb) => {
                        if rb.is_compatible_with_request(slot_size) {
                            return Ok(rb);
                        }
                        let _ = shm_unlink(cname.as_c_str());
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            ErrorKind::InvalidData | ErrorKind::UnexpectedEof
                        ) =>
                    {
                        std::thread::sleep(SHM_CREATE_RACE_SLEEP);
                    }
                    Err(e) if e.kind() == ErrorKind::StorageFull => {
                        // The segment exists but its pages cannot be reserved.
                        // Keep it in place: another endpoint may still be
                        // attached, and unlinking it would split the topic.
                        return Err(e);
                    }
                    Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                        return Err(e);
                    }
                    Err(e) => {
                        let _ = shm_unlink(cname.as_c_str());
                        return Err(e);
                    }
                },
                Err(nix::errno::Errno::ENOENT) => {
                    match shm_open(
                        cname.as_c_str(),
                        OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_RDWR,
                        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
                    ) {
                        Ok(fd) => {
                            return match Self::create_with_fd(
                                fd,
                                slot_count,
                                slot_size,
                                keep_all,
                                available_bytes(Path::new("/dev/shm")),
                                "/dev/shm",
                                creator,
                                name,
                                policy,
                            ) {
                                Ok(rb) => Ok(rb),
                                Err(e) => {
                                    let _ = shm_unlink(cname.as_c_str());
                                    Err(e)
                                }
                            };
                        }
                        Err(nix::errno::Errno::EEXIST) => {
                            std::thread::sleep(SHM_CREATE_RACE_SLEEP);
                        }
                        Err(err) => {
                            return Err(io::Error::from(err));
                        }
                    }
                }
                Err(nix::errno::Errno::EEXIST) => {
                    std::thread::sleep(SHM_CREATE_RACE_SLEEP);
                }
                Err(err) => {
                    return Err(io::Error::from(err));
                }
            }
        }

        Err(Error::new(
            ErrorKind::AlreadyExists,
            format!(
                "shared memory segment {} stayed busy during create/open race",
                shm_name
            ),
        ))
    }

    /// Open an existing SHM segment from an already-opened fd.
    fn from_fd(
        fd: std::os::fd::OwnedFd,
        keep_all: bool,
        ring_name: &str,
        policy: TopicCryptoPolicy,
    ) -> io::Result<Self> {
        let header_size = std::mem::size_of::<RingBufferHeader>();
        let shm_len = fstat(fd.as_raw_fd())
            .map_err(io::Error::from)?
            .st_size
            .try_into()
            .unwrap_or(0usize);
        if shm_len < header_size {
            return Err(Error::new(
                ErrorKind::UnexpectedEof,
                format!(
                    "shared memory segment is too small for ring header ({} < {})",
                    shm_len, header_size
                ),
            ));
        }

        // A stale segment may have file size but no reserved tmpfs pages.
        // Reserve the header before touching it so ENOSPC is reported as an
        // error instead of surfacing as SIGBUS on mmap page fault.
        fallocate(
            fd.as_raw_fd(),
            FallocateFlags::empty(),
            0,
            header_size as i64,
        )
        .map_err(|e| {
            Error::new(
                ErrorKind::StorageFull,
                format!(
                    "stale shared memory header cannot be allocated ({} bytes): {}",
                    header_size, e
                ),
            )
        })?;
        let probe_len = NonZeroUsize::new(header_size)
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "header size is zero"))?;
        let probe_ptr = unsafe {
            mmap(
                None,
                probe_len,
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_SHARED,
                &fd,
                0,
            )?
        };
        let probe_header = probe_ptr.as_ptr() as *const RingBufferHeader;
        // Acquire the release-published ready marker before reading the rest
        // of the header. A creator sets layout_version only after fully
        // initializing capacity, crypto policy, and creator metadata.
        let version = unsafe { (*probe_header).layout_version.load(Ordering::Acquire) };
        if version != RING_LAYOUT_VERSION {
            unsafe {
                munmap(probe_ptr, probe_len.into())?;
            }
            return Err(Error::new(
                ErrorKind::InvalidData,
                "stale segment has an incompatible ring layout",
            ));
        }
        let cap = unsafe { (*probe_header).capacity };
        let ssz = unsafe { (*probe_header).slot_size };
        let data_offset = unsafe { (*probe_header).data_offset as usize };
        let stored_key_id = unsafe { (*probe_header).encryption_key_id };
        let stored_mode = unsafe { (*probe_header).crypto_mode };
        let stored_cipher = unsafe { (*probe_header).crypto_cipher };
        unsafe {
            munmap(probe_ptr, probe_len.into())?;
        }

        if cap == 0 || ssz == 0 || cap > MAX_RING_SLOTS as u32 {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "stale segment has an incompatible ring layout",
            ));
        }
        let encryption_enabled = crate::security_config::shm_encryption_enabled();
        let crypto = match policy.mode {
            TopicCryptoMode::Plaintext => {
                if stored_mode != RING_CRYPTO_NONE || stored_key_id != [0u8; 32] {
                    return Err(Error::new(
                        ErrorKind::PermissionDenied,
                        "SHM ring protection policy mismatch: expected plaintext",
                    ));
                }
                None
            }
            TopicCryptoMode::LegacyEncrypt if !encryption_enabled => {
                if stored_mode != RING_CRYPTO_NONE || stored_key_id != [0u8; 32] {
                    return Err(Error::new(
                        ErrorKind::PermissionDenied,
                        "encrypted SHM ring rejected while SHM encryption is disabled",
                    ));
                }
                None
            }
            TopicCryptoMode::LegacyEncrypt => {
                if stored_mode != RING_CRYPTO_ENCRYPT || stored_key_id == [0u8; 32] {
                    return Err(Error::new(
                        ErrorKind::PermissionDenied,
                        "unencrypted SHM ring rejected while SHM encryption is enabled",
                    ));
                }
                let key_material = crate::security_config::load_shm_key_for_id(&stored_key_id)
                    .map_err(Error::other)?
                    .ok_or_else(|| {
                        Error::new(
                            ErrorKind::PermissionDenied,
                            "SHM ring encryption key mismatch",
                        )
                    })?;
                let aead = ShmCrypto::new(&key_material, policy)?;
                if aead.key_id != stored_key_id {
                    return Err(Error::new(
                        ErrorKind::PermissionDenied,
                        "SHM ring encryption key mismatch",
                    ));
                }
                Some(RingCrypto::Encrypt(Box::new(aead)))
            }
            TopicCryptoMode::EncryptAes256Gcm
            | TopicCryptoMode::EncryptChaCha20Poly1305
            | TopicCryptoMode::SignHmacSha256 => {
                let expected_mode = if policy.mode == TopicCryptoMode::SignHmacSha256 {
                    RING_CRYPTO_SIGN
                } else {
                    RING_CRYPTO_ENCRYPT
                };
                if stored_mode != expected_mode {
                    return Err(Error::new(
                        ErrorKind::PermissionDenied,
                        format!(
                            "SHM ring protection policy mismatch: expected '{}'",
                            policy.label()
                        ),
                    ));
                }
                if policy.mode == TopicCryptoMode::SignHmacSha256 {
                    if stored_cipher != RING_CIPHER_DEFAULT {
                        return Err(Error::new(
                            ErrorKind::PermissionDenied,
                            "SHM ring sign policy cipher mismatch",
                        ));
                    }
                } else {
                    let expected_cipher = ShmCrypto::cipher_for_policy(policy);
                    if stored_cipher != expected_cipher {
                        return Err(Error::new(
                            ErrorKind::PermissionDenied,
                            "SHM ring cipher policy mismatch",
                        ));
                    }
                }
                let candidates =
                    crate::security_config::load_shm_key_candidates_for_ring(ring_name, policy)
                        .map_err(Error::other)?;
                let material = candidates
                    .into_iter()
                    .find(|material| material.key_id == stored_key_id)
                    .ok_or_else(|| {
                        Error::new(
                            ErrorKind::PermissionDenied,
                            "SHM ring per-topic key mismatch",
                        )
                    })?;
                if policy.mode == TopicCryptoMode::SignHmacSha256 {
                    Some(RingCrypto::Sign {
                        key: material.key.to_vec(),
                        key_id: material.key_id,
                    })
                } else {
                    Some(RingCrypto::Encrypt(Box::new(ShmCrypto::new(
                        &material, policy,
                    )?)))
                }
            }
        };
        let layout = ring_layout(cap, ssz)?;
        if data_offset != layout.data_offset || layout.file_size > shm_len {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!(
                    "ring layout requires {} bytes (data offset {}) but segment is {} bytes",
                    layout.file_size, layout.data_offset, shm_len
                ),
            ));
        }

        // Pre-allocate all backing pages for this existing segment. A stale
        // segment from a crashed process may have a valid header but no
        // backing pages (tmpfs over-commit on ftruncate followed by a process
        // kill before the pages were faulted in). fallocate returns ENOSPC
        // when the filesystem lacks space, instead of SIGBUS later.
        fallocate(
            fd.as_raw_fd(),
            FallocateFlags::empty(),
            0,
            layout.file_size as i64,
        )
        .map_err(|e| {
            Error::new(
                ErrorKind::StorageFull,
                format!(
                    "stale shared memory segment cannot be allocated ({} bytes): {}",
                    layout.file_size, e
                ),
            )
        })?;

        let (mapping, header, meta, data_ptr) = Self::map_ring(&fd, &layout)?;
        drop(fd);
        Ok(Self {
            mapping,
            mapping_size: layout.mapping_size,
            header,
            meta,
            data_ptr,
            data_size: layout.data_size,
            slot_count: cap,
            slot_size: ssz,
            keep_all,
            crypto,
        })
    }

    /// Open an existing shared-memory ring buffer by name.
    ///
    /// Checks the file-backed fallback first so a ring that overflowed
    /// `/dev/shm` is never shadowed by a stale POSIX segment.
    pub fn open(name: &str, keep_all: bool) -> io::Result<Self> {
        Self::open_with_policy(name, keep_all, TopicCryptoPolicy::legacy())
    }

    pub(crate) fn open_with_policy(
        name: &str,
        keep_all: bool,
        policy: TopicCryptoPolicy,
    ) -> io::Result<Self> {
        if let Some(path) = fallback_ring_path(name) {
            if path.exists() {
                return Self::open_file_at(&path, keep_all, name, policy);
            }
        }
        Self::open_shm(name, keep_all, policy)
    }

    fn open_shm(name: &str, keep_all: bool, policy: TopicCryptoPolicy) -> io::Result<Self> {
        let shm_name = format!("/qaxon_{}", name);
        let cname = cstring(&shm_name)?;
        let fd = shm_open(
            cname.as_c_str(),
            OFlag::O_RDWR,
            nix::sys::stat::Mode::empty(),
        )?;
        Self::from_fd(fd, keep_all, name, policy)
    }

    fn payload_capacity(&self) -> usize {
        self.slot_size as usize
    }

    fn meta_at(&self, seq: u64) -> &SlotMeta {
        let slot = (seq % (self.slot_count as u64)) as usize;
        unsafe { &*self.meta.add(slot) }
    }

    /// Base pointer of the payload for sequence `seq`.
    ///
    /// Adjacent slots are contiguous in the payload region, and the region is
    /// mapped twice so a span that wraps the end is contiguous as well.
    fn slot_base(&self, seq: u64) -> *mut u8 {
        let slot = (seq % (self.slot_count as u64)) as usize;
        unsafe { self.data_ptr.add(slot * (self.slot_size as usize)) }
    }

    fn load_slot_seq(&self, seq: u64) -> u64 {
        self.meta_at(seq).seq.load(Ordering::Acquire)
    }

    fn load_slot_len(&self, seq: u64) -> u32 {
        self.meta_at(seq).len.load(Ordering::Acquire)
    }

    fn load_slot_ts(&self, seq: u64) -> Option<i64> {
        let words = self.open_slot_meta(seq).ok()?;
        Some(words[0] as i64)
    }

    fn store_slot_meta(
        &self,
        seq: u64,
        message_seq: u64,
        stored_len: usize,
        ts: i64,
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) -> Result<(), &'static str> {
        let mut words = [0u64; crate::types::SLOT_META_WORDS];
        words[0] = ts as u64;
        if let Some(gid) = source_gid {
            words[4] = u64::from_le_bytes(gid[..8].try_into().unwrap());
            words[5] = u64::from_le_bytes(gid[8..].try_into().unwrap());
        }
        if let Some(source) = source_qos {
            words[1] = source.deadline_ns;
            words[2] = source.lifespan_ns;
            words[3] = source.lease_ns;
            words[6] = source.tag as u64;
        }
        let meta = self.meta_at(seq);
        let (words, nonce, tag) = match self.crypto.as_ref() {
            Some(RingCrypto::Encrypt(aead)) => {
                let mut nonce = [0u8; 12];
                SystemRandom::new()
                    .fill(&mut nonce)
                    .map_err(|_| "SHM metadata nonce generation failed")?;
                let mut bytes = [0u8; crate::types::SLOT_META_WORDS * 8];
                for (index, word) in words.iter().enumerate() {
                    bytes[index * 8..index * 8 + 8].copy_from_slice(&word.to_le_bytes());
                }
                let aad = slot_meta_aad(seq, message_seq, &aead.key_id);
                let tag = aead
                    .key
                    .seal_in_place_separate_tag(
                        Nonce::assume_unique_for_key(nonce),
                        Aad::from(aad.as_slice()),
                        &mut bytes,
                    )
                    .map_err(|_| "SHM metadata encryption failed")?;
                let mut tag_bytes = [0u8; 16];
                tag_bytes.copy_from_slice(tag.as_ref());
                for (index, word) in words.iter_mut().enumerate() {
                    *word = u64::from_le_bytes(bytes[index * 8..index * 8 + 8].try_into().unwrap());
                }
                (words, nonce, tag_bytes)
            }
            Some(RingCrypto::Sign { key, key_id }) => {
                let mut bytes = [0u8; crate::types::SLOT_META_WORDS * 8];
                for (index, word) in words.iter().enumerate() {
                    bytes[index * 8..index * 8 + 8].copy_from_slice(&word.to_le_bytes());
                }
                let aad = slot_meta_aad(seq, message_seq, key_id);
                let tag = hmac16(key, &aad, &bytes)?;
                (words, [0u8; 12], tag)
            }
            None => (words, [0u8; 12], [0u8; 16]),
        };
        meta.len.store(stored_len as u32, Ordering::Release);
        meta.meta0.store(words[0], Ordering::Release);
        meta.meta1.store(words[1], Ordering::Release);
        meta.meta2.store(words[2], Ordering::Release);
        meta.meta3.store(words[3], Ordering::Release);
        meta.meta4.store(words[4], Ordering::Release);
        meta.meta5.store(words[5], Ordering::Release);
        meta.meta6.store(words[6], Ordering::Release);
        meta.meta_nonce_lo.store(
            u64::from_le_bytes(nonce[..8].try_into().unwrap()),
            Ordering::Release,
        );
        meta.meta_nonce_hi.store(
            u32::from_le_bytes(nonce[8..].try_into().unwrap()),
            Ordering::Release,
        );
        meta.meta_tag_lo.store(
            u64::from_le_bytes(tag[..8].try_into().unwrap()),
            Ordering::Release,
        );
        meta.meta_tag_hi.store(
            u64::from_le_bytes(tag[8..].try_into().unwrap()),
            Ordering::Release,
        );
        meta.seq.store(message_seq, Ordering::Release);
        Ok(())
    }

    fn open_slot_meta(
        &self,
        seq: u64,
    ) -> Result<[u64; crate::types::SLOT_META_WORDS], &'static str> {
        let meta = self.meta_at(seq);
        let mut words = [
            meta.meta0.load(Ordering::Acquire),
            meta.meta1.load(Ordering::Acquire),
            meta.meta2.load(Ordering::Acquire),
            meta.meta3.load(Ordering::Acquire),
            meta.meta4.load(Ordering::Acquire),
            meta.meta5.load(Ordering::Acquire),
            meta.meta6.load(Ordering::Acquire),
        ];
        match self.crypto.as_ref() {
            Some(RingCrypto::Encrypt(aead)) => {
                let mut nonce = [0u8; 12];
                nonce[..8]
                    .copy_from_slice(&meta.meta_nonce_lo.load(Ordering::Acquire).to_le_bytes());
                nonce[8..]
                    .copy_from_slice(&meta.meta_nonce_hi.load(Ordering::Acquire).to_le_bytes());
                let mut tag_bytes = [0u8; 16];
                tag_bytes[..8]
                    .copy_from_slice(&meta.meta_tag_lo.load(Ordering::Acquire).to_le_bytes());
                tag_bytes[8..]
                    .copy_from_slice(&meta.meta_tag_hi.load(Ordering::Acquire).to_le_bytes());
                let mut bytes = [0u8; crate::types::SLOT_META_WORDS * 8];
                for (index, word) in words.iter().enumerate() {
                    bytes[index * 8..index * 8 + 8].copy_from_slice(&word.to_le_bytes());
                }
                // Continuation fragments store the message's first sequence in
                // `meta.seq`; the writer binds AAD to (slot_seq, message_seq), so read
                // it from the structural field instead of assuming seq == start.
                let message_seq = meta.seq.load(Ordering::Acquire);
                let aad = slot_meta_aad(seq, message_seq, &aead.key_id);
                aead.key
                    .open_in_place_separate_tag(
                        Nonce::assume_unique_for_key(nonce),
                        Aad::from(aad.as_slice()),
                        aead::Tag::from(tag_bytes),
                        &mut bytes,
                        0..,
                    )
                    .map_err(|_| "slot metadata authentication failed")?;
                for (index, word) in words.iter_mut().enumerate() {
                    *word = u64::from_le_bytes(bytes[index * 8..index * 8 + 8].try_into().unwrap());
                }
                Ok(words)
            }
            Some(RingCrypto::Sign { key, key_id }) => {
                let mut tag_bytes = [0u8; 16];
                tag_bytes[..8]
                    .copy_from_slice(&meta.meta_tag_lo.load(Ordering::Acquire).to_le_bytes());
                tag_bytes[8..]
                    .copy_from_slice(&meta.meta_tag_hi.load(Ordering::Acquire).to_le_bytes());
                let mut bytes = [0u8; crate::types::SLOT_META_WORDS * 8];
                for (index, word) in words.iter().enumerate() {
                    bytes[index * 8..index * 8 + 8].copy_from_slice(&word.to_le_bytes());
                }
                let message_seq = meta.seq.load(Ordering::Acquire);
                let aad = slot_meta_aad(seq, message_seq, key_id);
                if !verify_hmac16(key, &aad, &bytes, &tag_bytes) {
                    return Err("slot metadata authentication failed");
                }
                Ok(words)
            }
            None => Ok(words),
        }
    }

    fn store_slot_crypto(&self, seq: u64, nonce: [u8; 12], tag: [u8; 16]) {
        let meta = self.meta_at(seq);
        meta.nonce_lo.store(
            u64::from_le_bytes(nonce[..8].try_into().unwrap()),
            Ordering::Release,
        );
        meta.nonce_hi.store(
            u32::from_le_bytes(nonce[8..].try_into().unwrap()),
            Ordering::Release,
        );
        meta.tag_lo.store(
            u64::from_le_bytes(tag[..8].try_into().unwrap()),
            Ordering::Release,
        );
        meta.tag_hi.store(
            u64::from_le_bytes(tag[8..].try_into().unwrap()),
            Ordering::Release,
        );
    }

    fn clear_slot_meta(&self, seq: u64, _ts: i64) {
        let meta = self.meta_at(seq);
        meta.seq.store(u64::MAX, Ordering::Release);
        meta.len.store(0, Ordering::Release);
        meta.meta0.store(0, Ordering::Release);
        meta.meta1.store(0, Ordering::Release);
        meta.meta2.store(0, Ordering::Release);
        meta.meta3.store(0, Ordering::Release);
        meta.meta4.store(0, Ordering::Release);
        meta.meta5.store(0, Ordering::Release);
        meta.meta6.store(0, Ordering::Release);
        meta.nonce_lo.store(0, Ordering::Release);
        meta.nonce_hi.store(0, Ordering::Release);
        meta.tag_lo.store(0, Ordering::Release);
        meta.tag_hi.store(0, Ordering::Release);
        meta.meta_nonce_lo.store(0, Ordering::Release);
        meta.meta_nonce_hi.store(0, Ordering::Release);
        meta.meta_tag_lo.store(0, Ordering::Release);
        meta.meta_tag_hi.store(0, Ordering::Release);
        meta.sample_tags_len.store(0, Ordering::Release);
        meta.sample_tags_nonce_lo.store(0, Ordering::Release);
        meta.sample_tags_nonce_hi.store(0, Ordering::Release);
        meta.sample_tags_tag_lo.store(0, Ordering::Release);
        meta.sample_tags_tag_hi.store(0, Ordering::Release);
    }

    fn store_sample_tags(
        &self,
        seq: u64,
        message_seq: u64,
        encoded: &[u8],
    ) -> Result<(), &'static str> {
        let meta = self.meta_at(seq);
        if encoded.is_empty() {
            meta.sample_tags_len.store(0, Ordering::Release);
            meta.sample_tags_nonce_lo.store(0, Ordering::Release);
            meta.sample_tags_nonce_hi.store(0, Ordering::Release);
            meta.sample_tags_tag_lo.store(0, Ordering::Release);
            meta.sample_tags_tag_hi.store(0, Ordering::Release);
            return Ok(());
        }
        if encoded.len() > MAX_SAMPLE_TAGS_LEN {
            return Err("per-sample DDS data tags exceed 256 bytes");
        }
        let key_id = self
            .crypto
            .as_ref()
            .map(RingCrypto::key_id)
            .copied()
            .unwrap_or([0u8; 32]);
        let aad = sample_tags_aad(seq, message_seq, &key_id);
        match self.crypto.as_ref() {
            Some(RingCrypto::Encrypt(aead)) => {
                let mut nonce = [0u8; 12];
                SystemRandom::new()
                    .fill(&mut nonce)
                    .map_err(|_| "SHM sample tags nonce generation failed")?;
                let mut cipher = encoded.to_vec();
                let tag = aead
                    .key
                    .seal_in_place_separate_tag(
                        Nonce::assume_unique_for_key(nonce),
                        Aad::from(aad.as_slice()),
                        &mut cipher,
                    )
                    .map_err(|_| "SHM sample tags encryption failed")?;
                let mut tag_bytes = [0u8; 16];
                tag_bytes.copy_from_slice(tag.as_ref());
                meta.sample_tags_nonce_lo.store(
                    u64::from_le_bytes(nonce[..8].try_into().unwrap()),
                    Ordering::Release,
                );
                meta.sample_tags_nonce_hi.store(
                    u32::from_le_bytes(nonce[8..].try_into().unwrap()),
                    Ordering::Release,
                );
                meta.sample_tags_tag_lo.store(
                    u64::from_le_bytes(tag_bytes[..8].try_into().unwrap()),
                    Ordering::Release,
                );
                meta.sample_tags_tag_hi.store(
                    u64::from_le_bytes(tag_bytes[8..].try_into().unwrap()),
                    Ordering::Release,
                );
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        cipher.as_ptr(),
                        meta.sample_tags_cipher.as_ptr() as *mut u8,
                        cipher.len(),
                    );
                }
            }
            Some(RingCrypto::Sign { key, .. }) => {
                let tag = hmac16(key, &aad, encoded)?;
                meta.sample_tags_nonce_lo.store(0, Ordering::Release);
                meta.sample_tags_nonce_hi.store(0, Ordering::Release);
                meta.sample_tags_tag_lo.store(
                    u64::from_le_bytes(tag[..8].try_into().unwrap()),
                    Ordering::Release,
                );
                meta.sample_tags_tag_hi.store(
                    u64::from_le_bytes(tag[8..].try_into().unwrap()),
                    Ordering::Release,
                );
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        encoded.as_ptr(),
                        meta.sample_tags_cipher.as_ptr() as *mut u8,
                        encoded.len(),
                    );
                }
            }
            None => {
                meta.sample_tags_nonce_lo.store(0, Ordering::Release);
                meta.sample_tags_nonce_hi.store(0, Ordering::Release);
                meta.sample_tags_tag_lo.store(0, Ordering::Release);
                meta.sample_tags_tag_hi.store(0, Ordering::Release);
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        encoded.as_ptr(),
                        meta.sample_tags_cipher.as_ptr() as *mut u8,
                        encoded.len(),
                    );
                }
            }
        }
        meta.sample_tags_len
            .store(encoded.len() as u32, Ordering::Release);
        Ok(())
    }

    fn open_sample_tags(&self, seq: u64, message_seq: u64) -> Result<Vec<u8>, &'static str> {
        let meta = self.meta_at(seq);
        let len = meta.sample_tags_len.load(Ordering::Acquire) as usize;
        if len == 0 {
            return Ok(Vec::new());
        }
        if len > MAX_SAMPLE_TAGS_LEN {
            return Err("invalid per-sample DDS data tag length");
        }
        let mut data = vec![0u8; len];
        unsafe {
            std::ptr::copy_nonoverlapping(meta.sample_tags_cipher.as_ptr(), data.as_mut_ptr(), len);
        }
        let key_id = self
            .crypto
            .as_ref()
            .map(RingCrypto::key_id)
            .copied()
            .unwrap_or([0u8; 32]);
        let aad = sample_tags_aad(seq, message_seq, &key_id);
        match self.crypto.as_ref() {
            Some(RingCrypto::Encrypt(aead)) => {
                let mut nonce = [0u8; 12];
                nonce[..8].copy_from_slice(
                    &meta
                        .sample_tags_nonce_lo
                        .load(Ordering::Acquire)
                        .to_le_bytes(),
                );
                nonce[8..].copy_from_slice(
                    &meta
                        .sample_tags_nonce_hi
                        .load(Ordering::Acquire)
                        .to_le_bytes(),
                );
                let mut tag_bytes = [0u8; 16];
                tag_bytes[..8].copy_from_slice(
                    &meta
                        .sample_tags_tag_lo
                        .load(Ordering::Acquire)
                        .to_le_bytes(),
                );
                tag_bytes[8..].copy_from_slice(
                    &meta
                        .sample_tags_tag_hi
                        .load(Ordering::Acquire)
                        .to_le_bytes(),
                );
                aead.key
                    .open_in_place_separate_tag(
                        Nonce::assume_unique_for_key(nonce),
                        Aad::from(aad.as_slice()),
                        aead::Tag::from(tag_bytes),
                        &mut data,
                        0..,
                    )
                    .map_err(|_| "per-sample DDS data tag authentication failed")?;
                Ok(data)
            }
            Some(RingCrypto::Sign { key, .. }) => {
                let mut tag_bytes = [0u8; 16];
                tag_bytes[..8].copy_from_slice(
                    &meta
                        .sample_tags_tag_lo
                        .load(Ordering::Acquire)
                        .to_le_bytes(),
                );
                tag_bytes[8..].copy_from_slice(
                    &meta
                        .sample_tags_tag_hi
                        .load(Ordering::Acquire)
                        .to_le_bytes(),
                );
                if !verify_hmac16(key, &aad, &data, &tag_bytes) {
                    return Err("per-sample DDS data tag authentication failed");
                }
                Ok(data)
            }
            None => Ok(data),
        }
    }

    /// Encrypt the contiguous payload span in place and store its nonce/tag in
    /// the first slot metadata. Must run before the first slot's sequence is
    /// released (continuation fragments are not readable until then).
    fn seal_span(&self, first: u64, total: usize) -> Result<(), &'static str> {
        let ptr = self.slot_base(first);
        let slice = unsafe { std::slice::from_raw_parts_mut(ptr, total) };
        match self.crypto.as_ref() {
            Some(RingCrypto::Encrypt(aead)) => {
                let mut nonce = [0u8; 12];
                SystemRandom::new()
                    .fill(&mut nonce)
                    .map_err(|_| "SHM encryption nonce generation failed")?;
                let aad = shm_aad(first, total, &aead.key_id);
                let tag = aead
                    .key
                    .seal_in_place_separate_tag(
                        Nonce::assume_unique_for_key(nonce),
                        Aad::from(aad.as_slice()),
                        slice,
                    )
                    .map_err(|_| "SHM encryption failed")?;
                let mut tag_bytes = [0u8; 16];
                tag_bytes.copy_from_slice(tag.as_ref());
                self.store_slot_crypto(first, nonce, tag_bytes);
                Ok(())
            }
            Some(RingCrypto::Sign { key, key_id }) => {
                let aad = shm_aad(first, total, key_id);
                let tag = hmac16(key, &aad, slice)?;
                self.store_slot_crypto(first, [0u8; 12], tag);
                Ok(())
            }
            None => Ok(()),
        }
    }

    fn decrypt_payload(
        &self,
        start: u64,
        total: usize,
        data: &mut [u8],
    ) -> Result<(), &'static str> {
        let meta = self.meta_at(start);
        match self.crypto.as_ref() {
            Some(RingCrypto::Encrypt(aead)) => {
                let mut nonce = [0u8; 12];
                nonce[..8].copy_from_slice(&meta.nonce_lo.load(Ordering::Acquire).to_le_bytes());
                nonce[8..].copy_from_slice(&meta.nonce_hi.load(Ordering::Acquire).to_le_bytes());
                let mut tag_bytes = [0u8; 16];
                tag_bytes[..8].copy_from_slice(&meta.tag_lo.load(Ordering::Acquire).to_le_bytes());
                tag_bytes[8..].copy_from_slice(&meta.tag_hi.load(Ordering::Acquire).to_le_bytes());
                let aad = shm_aad(start, total, &aead.key_id);
                aead.key
                    .open_in_place_separate_tag(
                        Nonce::assume_unique_for_key(nonce),
                        Aad::from(aad.as_slice()),
                        aead::Tag::from(tag_bytes),
                        data,
                        0..,
                    )
                    .map_err(|_| "slot authentication failed")?;
                Ok(())
            }
            Some(RingCrypto::Sign { key, key_id }) => {
                let mut tag_bytes = [0u8; 16];
                tag_bytes[..8].copy_from_slice(&meta.tag_lo.load(Ordering::Acquire).to_le_bytes());
                tag_bytes[8..].copy_from_slice(&meta.tag_hi.load(Ordering::Acquire).to_le_bytes());
                let aad = shm_aad(start, total, key_id);
                if !verify_hmac16(key, &aad, data, &tag_bytes) {
                    return Err("slot authentication failed");
                }
                Ok(())
            }
            None => Ok(()),
        }
    }

    fn is_encrypted(&self) -> bool {
        matches!(self.crypto.as_ref(), Some(RingCrypto::Encrypt(_)))
    }

    fn is_protected(&self) -> bool {
        self.crypto.is_some()
    }

    fn protection_error(&self) -> &'static str {
        match self.crypto.as_ref() {
            Some(RingCrypto::Sign { .. }) => "slot is authenticated",
            _ => "slot is encrypted",
        }
    }

    /// Offered QoS of the publisher that wrote the message starting at
    /// `start`, or `None` for untagged samples (services, broker injections,
    /// or legacy peers).
    fn source_qos_at(&self, start: u64) -> Option<SourceQos> {
        let words = self.open_slot_meta(start).ok()?;
        let tag = words[6] as u8;
        if (tag & crate::types::SOURCE_QOS_VALID) == 0 {
            return None;
        }
        Some(SourceQos {
            tag,
            deadline_ns: words[1],
            lifespan_ns: words[2],
            lease_ns: words[3],
        })
    }

    /// Originating publisher endpoint GID stored with the sample at `start`.
    fn source_gid_at(&self, start: u64) -> Option<[u8; 16]> {
        let words = self.open_slot_meta(start).ok()?;
        let lo = words[4];
        let hi = words[5];
        if lo == 0 && hi == 0 {
            return None;
        }
        let mut gid = [0u8; 16];
        gid[..8].copy_from_slice(&lo.to_le_bytes());
        gid[8..].copy_from_slice(&hi.to_le_bytes());
        Some(gid)
    }

    /// Validate every fragment of a span against its expected metadata.
    fn span_is_current(&self, start: u64, total: usize) -> bool {
        let capacity = self.payload_capacity();
        if total == 0 || total > self.data_size {
            return false;
        }
        let slots = span_slot_count(total, capacity);
        for i in 0..slots {
            let seq = start + i;
            let meta = self.meta_at(seq);
            if meta.seq.load(Ordering::Acquire) != start {
                return false;
            }
            let expected = if i == 0 {
                total
            } else {
                total.saturating_sub((i as usize) * capacity).min(capacity)
            };
            if meta.len.load(Ordering::Acquire) as usize != expected {
                return false;
            }
        }
        true
    }

    /// Find the first message start at or after `seq`, using `horizon` as the
    /// exclusive write boundary.
    ///
    /// `horizon` is normally `current_seq`, but eviction passes the
    /// pre-reservation sequence so the message being replaced is still
    /// resolvable. Continuation slots store the first sequence of their
    /// message, so a slot whose stored sequence differs from its own index
    /// belongs to an older message. Scanning forward keeps cursors monotonic
    /// and never rewinds.
    fn resolve_start_before(&self, seq: u64, horizon: u64) -> Option<u64> {
        if seq >= horizon {
            return None;
        }
        let slot_count = self.slot_count as u64;
        let end = seq.saturating_add(slot_count).min(horizon);
        let mut cur = seq;
        while cur < end {
            let stored = self.load_slot_seq(cur);
            if stored == cur && horizon - cur <= slot_count {
                let len = self.load_slot_len(cur);
                if len > 0 && self.load_slot_seq(cur) == cur {
                    return Some(cur);
                }
            }
            cur += 1;
        }
        None
    }

    fn resolve_start(&self, seq: u64) -> Option<u64> {
        self.resolve_start_before(seq, self.current_seq())
    }

    /// Exclusive end sequence of the message at or after `seq`.
    fn span_end_from_before(&self, seq: u64, horizon: u64) -> Option<u64> {
        let start = self.resolve_start_before(seq, horizon)?;
        let total = self.load_slot_len(start) as usize;
        if total == 0 {
            return None;
        }
        Some(start + span_slot_count(total, self.payload_capacity()))
    }

    /// Publish one fragment of a message.
    ///
    /// Every fragment stores the message's first sequence in `seq`; the first
    /// fragment stores the total message length in `len`, continuations store
    /// their own fragment length. The first fragment must be published last.
    #[cfg(test)]
    fn publish_fragment(&self, seq: u64, message_seq: u64, data: &[u8], stored_len: usize) {
        let ts = now_ns();
        self.clear_slot_meta(seq, ts);
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), self.slot_base(seq), data.len());
        }
        self.store_slot_meta(seq, message_seq, stored_len, ts, None, None)
            .expect("store plaintext metadata");
    }

    /// Publish two concatenated slices as one message.
    ///
    /// This is the scatter counterpart of [`write`](Self::write): the first
    /// slot is still published last, so readers never observe a partially
    /// filled message, and no intermediate buffer is allocated.
    pub fn write_parts(&self, first_part: &[u8], second_part: &[u8]) -> Result<u64, &'static str> {
        self.write_parts_with_source(first_part, second_part, None)
    }

    pub fn write_parts_with_source(
        &self,
        first_part: &[u8],
        second_part: &[u8],
        source_qos: Option<SourceQos>,
    ) -> Result<u64, &'static str> {
        self.write_parts_with_source_and_gid(first_part, second_part, source_qos, None)
    }

    pub fn write_parts_with_source_and_gid(
        &self,
        first_part: &[u8],
        second_part: &[u8],
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) -> Result<u64, &'static str> {
        let capacity = self.payload_capacity();
        if capacity == 0 {
            return Err("message exceeds ring capacity");
        }
        let total = first_part.len().saturating_add(second_part.len());
        let slots = span_slot_count(total, capacity);
        if slots > self.slot_count as u64 {
            return Err("message exceeds ring capacity");
        }
        let write_idx = self.reserve_span(slots)?;
        self.prepare_span(write_idx, total);
        unsafe {
            let dst = self.slot_base(write_idx);
            let mut written = 0usize;
            if !first_part.is_empty() {
                std::ptr::copy_nonoverlapping(first_part.as_ptr(), dst, first_part.len());
                written = first_part.len();
            }
            if !second_part.is_empty() {
                std::ptr::copy_nonoverlapping(
                    second_part.as_ptr(),
                    dst.add(written),
                    second_part.len(),
                );
            }
        }
        self.finish_span(write_idx, total, source_qos, source_gid)?;
        Ok(write_idx)
    }

    fn publish_span(
        &self,
        first: u64,
        data: &[u8],
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
        sample_tags: &[u8],
    ) -> Result<(), &'static str> {
        self.prepare_span(first, data.len());
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), self.slot_base(first), data.len());
        }
        if !sample_tags.is_empty() {
            self.store_sample_tags(first, first, sample_tags)?;
        }
        self.finish_span(first, data.len(), source_qos, source_gid)
    }

    /// Return true when the sample at `sequence` carries per-sample DDS data
    /// tags (without decrypting/authenticating them). Used by the broker to
    /// refuse forwarding tagged samples over transports that cannot carry the
    /// tag metadata.
    pub(crate) fn sample_tags_present(&self, sequence: u64) -> Result<bool, &'static str> {
        let Some(start) = self.resolve_start(sequence) else {
            return Err("no data at this sequence number");
        };
        if self.load_slot_len(start) == 0 {
            return Err("slot not yet written");
        }
        Ok(self.meta_at(start).sample_tags_len.load(Ordering::Acquire) != 0)
    }

    /// Sample data tags stored with the message starting at `sequence`.
    pub(crate) fn sample_tags(&self, sequence: u64) -> Result<Vec<(String, String)>, &'static str> {
        let Some(start) = self.resolve_start(sequence) else {
            return Err("no data at this sequence number");
        };
        if self.load_slot_len(start) == 0 {
            return Err("slot not yet written");
        }
        let encoded = self.open_sample_tags(start, start)?;
        if encoded.is_empty() {
            return Ok(Vec::new());
        }
        decode_sample_tags(&encoded)
    }

    /// Invalidate a reserved span so a reader cannot observe a previous
    /// message while the new data is being filled in place.
    fn prepare_span(&self, first: u64, total: usize) {
        let capacity = self.payload_capacity();
        let slots = span_slot_count(total, capacity);
        let ts = now_ns();
        for i in 0..slots {
            self.clear_slot_meta(first + i, ts);
        }
    }

    /// Mutable view of one fragment of a reserved span.
    ///
    /// The span is exclusively owned by the reserving writer until it commits;
    /// shared-memory slots are inherently interior-mutable, so the immutable
    /// receiver is intentional.
    #[allow(clippy::mut_from_ref)]
    fn fragment_mut(&self, first: u64, total: usize, index: usize) -> Option<&mut [u8]> {
        let capacity = self.payload_capacity();
        let slots = span_slot_count(total, capacity) as usize;
        if index >= slots {
            return None;
        }
        let start = index * capacity;
        let len = (total.saturating_sub(start)).min(capacity);
        // Adjacent payload slots are contiguous, and the payload region is
        // double-mapped, so a fragment at the wrap point is still contiguous.
        let dst = unsafe { self.slot_base(first).add(start) };
        Some(unsafe { std::slice::from_raw_parts_mut(dst, len) })
    }

    /// Whether a reserved span can still be published without overwriting a
    /// newer writer's slot. A span is stale once later reservations have
    /// advanced the write index by more than one full ring.
    fn span_still_current(&self, first: u64) -> bool {
        self.current_seq().saturating_sub(first) <= self.slot_count as u64
    }

    /// Publish the header fields of a fully filled reserved span. Continuation
    /// fragments become visible first; the first fragment's sequence is the
    /// commit point readers wait for.
    fn finish_span(
        &self,
        first: u64,
        total: usize,
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) -> Result<(), &'static str> {
        self.seal_span(first, total)?;
        let capacity = self.payload_capacity();
        let slots = span_slot_count(total, capacity);
        for i in (1..slots).rev() {
            let start = (i as usize) * capacity;
            let len = (start + capacity).min(total) - start;
            self.finish_fragment(first + i, first, len, source_qos, source_gid)?;
        }
        self.finish_fragment(first, first, total, source_qos, source_gid)?;
        Ok(())
    }

    fn finish_fragment(
        &self,
        seq: u64,
        message_seq: u64,
        stored_len: usize,
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) -> Result<(), &'static str> {
        self.store_slot_meta(
            seq,
            message_seq,
            stored_len,
            now_ns(),
            source_qos,
            source_gid,
        )
    }

    /// Sequence of the newest published message start, or `current_seq` when
    /// the ring holds no published message.
    pub fn newest_message_start(&self) -> u64 {
        let write_idx = self.current_seq();
        if write_idx == 0 {
            return 0;
        }
        let slot_count = self.slot_count as u64;
        let floor = write_idx.saturating_sub(slot_count);
        let mut cur = write_idx - 1;
        loop {
            let stored = self.load_slot_seq(cur);
            if stored == cur && self.load_slot_len(cur) > 0 {
                return cur;
            }
            if stored < cur
                && stored >= floor
                && self.load_slot_seq(stored) == stored
                && self.load_slot_len(stored) > 0
            {
                return stored;
            }
            if cur == floor {
                return write_idx;
            }
            cur -= 1;
        }
    }

    /// Sequence of the message following the message at `sequence_number`.
    pub fn next_seq_after(&self, sequence_number: u64) -> Result<u64, &'static str> {
        let start = self
            .resolve_start(sequence_number)
            .ok_or("no data at this sequence number")?;
        let total = self.load_slot_len(start) as usize;
        if total == 0 {
            return Err("slot not yet written");
        }
        Ok(start + span_slot_count(total, self.payload_capacity()))
    }

    /// Write data into the next available span of slots.
    ///
    /// Returns the sequence number of the first slot, or an error if the data
    /// does not fit in the ring or a KEEP_ALL ring is full.
    pub fn write(&self, data: &[u8]) -> Result<u64, &'static str> {
        self.write_with_source(data, None)
    }

    pub fn write_with_source(
        &self,
        data: &[u8],
        source_qos: Option<SourceQos>,
    ) -> Result<u64, &'static str> {
        self.write_with_source_and_gid(data, source_qos, None)
    }

    pub fn write_with_source_and_gid(
        &self,
        data: &[u8],
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) -> Result<u64, &'static str> {
        self.write_with_source_gid_and_encoded_tags(data, source_qos, source_gid, &[])
    }

    fn write_with_source_gid_and_encoded_tags(
        &self,
        data: &[u8],
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
        encoded_tags: &[u8],
    ) -> Result<u64, &'static str> {
        let capacity = self.payload_capacity();
        if capacity == 0 {
            return Err("message exceeds ring capacity");
        }
        let slots = span_slot_count(data.len(), capacity);
        if slots > self.slot_count as u64 {
            return Err("message exceeds ring capacity");
        }
        let write_idx = self.reserve_span(slots)?;
        self.publish_span(write_idx, data, source_qos, source_gid, encoded_tags)?;
        Ok(write_idx)
    }

    pub(crate) fn write_with_source_gid_and_tags(
        &self,
        data: &[u8],
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
        tags: &[(String, String)],
    ) -> Result<u64, &'static str> {
        let encoded = encode_sample_tags(tags)?;
        self.write_with_source_gid_and_encoded_tags(data, source_qos, source_gid, &encoded)
    }

    /// Start sequence for a span that must not cross the physical ring end.
    fn aligned_start(&self, write_idx: u64, slots: u64) -> u64 {
        let capacity = self.slot_count as u64;
        let slot = write_idx % capacity;
        if slot + slots > capacity {
            write_idx + (capacity - slot)
        } else {
            write_idx
        }
    }

    fn reserve_span(&self, slots: u64) -> Result<u64, &'static str> {
        let header = self.header;
        let capacity = self.slot_count as u64;
        if slots == 0 || slots > capacity {
            return Err("message exceeds ring capacity");
        }
        if self.keep_all {
            // A KEEP_ALL ring never evicts: when full, refuse the publish
            // without reserving slots instead of discarding the oldest data.
            loop {
                let write_idx = unsafe { (*header).write_index.load(Ordering::Acquire) };
                let start = self.aligned_start(write_idx, slots);
                let read_idx = unsafe { (*header).read_index.load(Ordering::Acquire) };
                if start
                    .checked_sub(read_idx)
                    .is_some_and(|lag| lag + slots > capacity)
                {
                    return Err("ring buffer full");
                }
                if (unsafe {
                    (*header).write_index.compare_exchange(
                        write_idx,
                        start + slots,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                })
                .is_ok()
                {
                    return Ok(start);
                }
            }
        } else {
            loop {
                let write_idx = unsafe { (*header).write_index.load(Ordering::Acquire) };
                let start = self.aligned_start(write_idx, slots);
                let read_idx = unsafe { (*header).read_index.load(Ordering::Acquire) };
                // A concurrent reader may advance read_index past this writer's
                // reserved range; checked_sub skips eviction in that case.
                if start
                    .checked_sub(read_idx)
                    .is_some_and(|lag| lag + slots > capacity)
                {
                    self.evict_for_span(start, slots);
                }
                if (unsafe {
                    (*header).write_index.compare_exchange(
                        write_idx,
                        start + slots,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                })
                .is_ok()
                {
                    return Ok(start);
                }
            }
        }
    }

    /// Best-effort eviction for a bounded (KEEP_LAST) ring.
    ///
    /// Advances `read_index` over whole messages until the reservation fits,
    /// using `first` (the reservation start) as the write horizon so the
    /// message being replaced is still resolvable. The watermark is advisory:
    /// readers resolve their own message boundaries and detect overwritten
    /// slots through sequence checks, so a concurrent writer that blocks
    /// boundary resolution cannot corrupt data.
    fn evict_for_span(&self, first: u64, slots: u64) {
        let header = self.header;
        let slot_count = self.slot_count as u64;
        let target = first + slots - slot_count;
        let mut read_idx = unsafe { (*header).read_index.load(Ordering::Acquire) };
        let mut steps = 0u64;
        while read_idx < target && steps < slot_count {
            let mut resolved = None;
            for _ in 0..4 {
                if let Some(end) = self.span_end_from_before(read_idx, first) {
                    resolved = Some(end);
                    break;
                }
                std::thread::yield_now();
            }
            read_idx = match resolved {
                Some(end) if end > read_idx => end,
                // A concurrent writer is mid-publication. read_index is an
                // advisory watermark; every reader resolves forward to a
                // message start and validates fragments, so advancing one
                // slot cannot cause a misread.
                _ => read_idx + 1,
            };
            steps += 1;
        }
        unsafe {
            let _ = (*header).read_index.fetch_max(read_idx, Ordering::Release);
        }
    }

    /// Read a message from a specific sequence number.
    pub fn read(&self, sequence_number: u64, out: &mut [u8]) -> Result<usize, &'static str> {
        let (start, total) = self.read_message(sequence_number, out)?;
        let slots = span_slot_count(total, self.payload_capacity());
        // Advance read_index watermark so the producer knows the message is
        // consumed. fetch_max keeps the watermark monotonic.
        unsafe {
            (*self.header)
                .read_index
                .fetch_max(start + slots, Ordering::Release);
        }
        Ok(total)
    }

    /// Read a message without advancing the shared read watermark.
    pub fn read_without_consuming(
        &self,
        sequence_number: u64,
        out: &mut [u8],
    ) -> Result<usize, &'static str> {
        self.read_message(sequence_number, out)
            .map(|(_, total)| total)
    }

    /// Copy one full message (one or more slots) into `out`.
    ///
    /// Returns `(first_sequence, total_len)`. Every fragment's stored sequence
    /// is validated before and after its copy; a mismatch means the span was
    /// overwritten and the message is reported as such.
    fn read_message(
        &self,
        sequence_number: u64,
        out: &mut [u8],
    ) -> Result<(u64, usize), &'static str> {
        let start = match self.resolve_start(sequence_number) {
            Some(start) => start,
            None => {
                let write_idx = self.current_seq();
                if sequence_number >= write_idx {
                    return Err("no data at this sequence number");
                }
                if write_idx - sequence_number > self.slot_count as u64 {
                    return Err("slot overwritten");
                }
                return Err("slot not yet written");
            }
        };
        let total = self.load_slot_len(start) as usize;
        if total == 0 {
            return Err("slot not yet written");
        }
        if total > out.len() {
            return Err("output buffer too small");
        }
        if !self.span_is_current(start, total) {
            return Err("slot overwritten");
        }
        unsafe {
            std::ptr::copy_nonoverlapping(self.slot_base(start), out.as_mut_ptr(), total);
        }
        self.decrypt_payload(start, total, &mut out[..total])?;
        if !self.span_is_current(start, total) {
            return Err("slot overwritten");
        }
        Ok((start, total))
    }

    /// Peek at the total message size at or after `sequence_number`.
    pub fn slot_data_size(&self, sequence_number: u64) -> Result<usize, &'static str> {
        match self.resolve_start(sequence_number) {
            Some(start) => {
                let total = self.load_slot_len(start) as usize;
                if total == 0 {
                    Err("slot not yet written")
                } else {
                    Ok(total)
                }
            }
            None => {
                let write_idx = self.current_seq();
                if sequence_number >= write_idx {
                    Err("no data at this sequence number")
                } else if write_idx - sequence_number > self.slot_count as u64 {
                    Err("slot overwritten")
                } else {
                    Err("slot not yet written")
                }
            }
        }
    }

    /// Wall-clock publish timestamp of the message at or after `sequence_number`.
    pub fn slot_publish_ts(&self, sequence_number: u64) -> Option<i64> {
        let start = self.resolve_start(sequence_number)?;
        self.load_slot_ts(start)
    }

    /// Return a raw pointer to the ring buffer header.
    pub fn header_ptr(&self) -> *mut RingBufferHeader {
        self.header
    }

    fn decode_creator_metadata(&self) -> Result<([u8; MAX_RING_ENCLAVE_LEN], u8), &'static str> {
        let header = unsafe { &*self.header };
        let mut plaintext = header.creator_cipher;
        match self.crypto.as_ref() {
            Some(RingCrypto::Encrypt(aead)) => {
                let aad = creator_aad(header.capacity, header.slot_size, &aead.key_id);
                aead.key
                    .open_in_place_separate_tag(
                        Nonce::assume_unique_for_key(header.creator_nonce),
                        Aad::from(aad.as_slice()),
                        aead::Tag::from(header.creator_tag),
                        &mut plaintext,
                        0..,
                    )
                    .map_err(|_| "SHM creator metadata authentication failed")?;
            }
            Some(RingCrypto::Sign { key, key_id }) => {
                let aad = creator_aad(header.capacity, header.slot_size, key_id);
                if !verify_hmac16(key, &aad, &plaintext, &header.creator_tag) {
                    return Err("SHM creator metadata authentication failed");
                }
            }
            None => {}
        }
        Ok((plaintext, plaintext[0]))
    }

    /// Enclave path of the endpoint that created this ring (empty/legacy = "/").
    pub fn creator_enclave(&self) -> String {
        let Ok((plaintext, _)) = self.decode_creator_metadata() else {
            return String::new();
        };
        let bytes = &plaintext[1..];
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        String::from_utf8_lossy(&bytes[..end]).into_owned()
    }

    /// Direction of the endpoint that created this ring.
    pub fn creator_direction(&self) -> Option<AclDirection> {
        let Ok((_, direction)) = self.decode_creator_metadata() else {
            return None;
        };
        match direction {
            1 => Some(AclDirection::Publish),
            2 => Some(AclDirection::Subscribe),
            _ => None,
        }
    }

    /// Return a raw pointer to the data region.
    pub fn data_ptr(&self) -> *mut u8 {
        self.data_ptr
    }

    /// Return the current write index (next sequence number to be written).
    pub fn current_seq(&self) -> u64 {
        unsafe { (*self.header).write_index.load(Ordering::Acquire) }
    }

    /// Shared consumer watermark: the first sequence no reader still needs.
    pub fn read_seq(&self) -> u64 {
        unsafe { (*self.header).read_index.load(Ordering::Acquire) }
    }

    /// First sequence a real reader consumed (never advanced by eviction).
    pub fn consumer_seq(&self) -> u64 {
        unsafe { (*self.header).consumer_index.load(Ordering::Acquire) }
    }

    /// Return the oldest message start that may still be read.
    pub fn oldest_available_seq(&self) -> u64 {
        let oldest = self.current_seq().saturating_sub(self.slot_count as u64);
        self.resolve_start(oldest).unwrap_or(oldest)
    }

    /// Mark the start of a new publisher generation.
    ///
    /// Records the current write index in the ring's `epoch` field. A ring in
    /// POSIX shared memory outlives the process that created it, so a relaunched
    /// publisher re-opens a segment still holding frames written by the previous
    /// run. Those frames carry valid sequence numbers, so a late-joining
    /// `TRANSIENT_LOCAL` subscriber would otherwise read them and briefly show
    /// stale latched data (e.g. an old point cloud, `/map`, or `/tf_static`).
    /// Stamping the generation start lets subscribers ignore anything published
    /// before this publisher came up.
    pub fn mark_generation(&self) {
        let w = unsafe { (*self.header).write_index.load(Ordering::Acquire) };
        unsafe {
            (*self.header).epoch.store(w, Ordering::Release);
            // A reused segment may carry a previous run's consumer watermark.
            // Backpressure must not treat that as a live reader.
            (*self.header).consumer_index.store(w, Ordering::Release);
        }
    }

    /// Whether an attaching publisher should start a new generation.
    ///
    /// Every process has its own first publisher, so checking only the local
    /// session would reset the epoch whenever a second process joined a live
    /// topic. That is fatal for `/tf_static`, where robot_state_publisher and
    /// each sensor driver latch their own transforms into one shared ring:
    /// only the newest writer's latched samples survived. Reset the epoch only
    /// when the ring has been idle long enough to belong to a dead run.
    pub fn should_start_new_generation(&self) -> bool {
        if self.current_seq() == 0 {
            return false;
        }
        match self.slot_publish_ts(self.newest_message_start()) {
            Some(ts) => now_ns().saturating_sub(ts) > GENERATION_STALE_NS,
            None => true,
        }
    }

    /// Oldest sequence number valid for the current publisher generation.
    pub fn generation_start(&self) -> u64 {
        unsafe { (*self.header).epoch.load(Ordering::Acquire) }
    }

    /// Check whether data is available at or after a consumer sequence.
    ///
    /// Returns true when valid data exists at `sequence_number` OR when the
    /// consumer has fallen behind but the ring buffer still holds newer frames
    /// that `receive_next` can skip ahead to.  Without the fallback a slow or
    /// late-joining subscriber whose cursor was overwritten by another reader
    /// would be permanently stuck because rmw_wait never marks it ready, so
    /// rmw_take (which would call receive_next and skip ahead) is never invoked.
    pub fn data_available_from(&self, sequence_number: u64) -> bool {
        match self.slot_data_size(sequence_number) {
            Ok(n) => n > 0,
            Err("slot not yet written") => {
                let write_idx = unsafe { (*self.header).write_index.load(Ordering::Acquire) };
                sequence_number + 1 < write_idx
            }
            Err(_) => {
                let write_idx = unsafe { (*self.header).write_index.load(Ordering::Acquire) };
                let read_idx = unsafe { (*self.header).read_index.load(Ordering::Acquire) };
                sequence_number < write_idx && write_idx > read_idx
            }
        }
    }

    /// Check whether unread data is available.
    pub fn data_available(&self) -> bool {
        let write_idx = unsafe { (*self.header).write_index.load(Ordering::Acquire) };
        let read_idx = unsafe { (*self.header).read_index.load(Ordering::Acquire) };
        write_idx > read_idx
    }
}

impl Drop for RingBuffer {
    fn drop(&mut self) {
        if let Some(addr) = NonNull::new(self.mapping) {
            if let Some(len) = NonZeroUsize::new(self.mapping_size) {
                unsafe {
                    let _ = munmap(addr, len.into());
                }
            }
        }
    }
}

/// Local pub/sub channel backed by a shared-memory ring buffer and eventfd.
pub struct LocalPubSub {
    ring_buf: RingBuffer,
    eventfd: EventFd,
    /// Cross-process eventfd received via SCM_RIGHTS, or -1 if not available.
    cross_process_eventfd: std::os::fd::RawFd,
    /// Topic hash this channel serves through the process-wide eventfd hub
    /// (`Some` only when this process owns the channel's cross-process fd).
    hub_claim: Option<u64>,
    /// Per-sequence-number publish timestamps for lifespan enforcement.
    pub timestamps: Mutex<HashMap<u64, Instant>>,
    /// Per-sequence-number publisher GID for deadline per-publisher tracking.
    pub publisher_gids: Mutex<HashMap<u64, [u8; 16]>>,
    loaned_sequences: Mutex<HashMap<usize, u64>>,
    loaned_decrypted: Mutex<HashMap<usize, Vec<u8>>>,
    /// Unique identity for this reader in the ring's per-reader cursor table.
    reader_id: u64,
    /// Index into `RingBufferHeader::readers`, or `NO_READER_SLOT`.
    reader_slot: std::sync::atomic::AtomicUsize,
    /// Per-subscription reader tokens: slot index -> unique reader id.
    reader_tokens: Mutex<HashMap<usize, u64>>,
}

const NO_READER_SLOT: usize = usize::MAX;
const READER_STALE_SECS: u64 = 5;

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn next_reader_id() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id() as u64;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0);
    (pid << 32) ^ counter.rotate_left(17) ^ nanos
}

fn local_channel_topic_hash(name: &str) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    name.hash(&mut hasher);
    hasher.finish()
}

/// Claim (or fetch) the cross-process eventfd for a channel through the
/// process-wide hub. Returns the received owner eventfd, or `None` when this
/// process serves the channel itself (or the hub is unavailable).
fn hub_cross_process_eventfd(name: &str, own_eventfd: RawFd) -> (RawFd, Option<u64>) {
    let topic_hash = local_channel_topic_hash(name);
    match crate::scm::EventFdHub::get() {
        Ok(hub) => match crate::scm::claim_or_receive_eventfd(&hub, topic_hash, own_eventfd) {
            Ok(crate::scm::EventFdClaim::Owner) => (-1, Some(topic_hash)),
            Ok(crate::scm::EventFdClaim::SameProcess(fd)) => (fd, Some(topic_hash)),
            Ok(crate::scm::EventFdClaim::Remote(fd)) => (fd, None),
            Err(_) => (-1, None),
        },
        Err(_) => (-1, None),
    }
}

impl LocalPubSub {
    /// Create a new local pub/sub channel.
    ///
    /// # Arguments
    /// * `name` - Name for the shared memory segment
    /// * `slots` - Number of ring buffer slots
    /// * `slot_size` - Size of each slot in bytes
    /// * `keep_all` - If true, buffer will not overwrite oldest data when full
    pub fn new(name: &str, slots: u32, slot_size: u32, keep_all: bool) -> io::Result<Self> {
        Self::new_with_creator(name, slots, slot_size, keep_all, None)
    }

    pub fn new_with_creator(
        name: &str,
        slots: u32,
        slot_size: u32,
        keep_all: bool,
        creator: Option<(&str, AclDirection)>,
    ) -> io::Result<Self> {
        Self::new_with_creator_and_crypto(
            name,
            slots,
            slot_size,
            keep_all,
            creator,
            TopicCryptoPolicy::legacy(),
        )
    }

    pub fn new_with_creator_and_crypto(
        name: &str,
        slots: u32,
        slot_size: u32,
        keep_all: bool,
        creator: Option<(&str, AclDirection)>,
        policy: TopicCryptoPolicy,
    ) -> io::Result<Self> {
        let ring_buf = RingBuffer::create_with_creator_and_policy(
            name, slots, slot_size, keep_all, creator, policy,
        )?;
        let efd =
            EventFd::from_value_and_flags(0, EfdFlags::EFD_SEMAPHORE | EfdFlags::EFD_NONBLOCK)?;
        let (cross_process_eventfd, hub_claim) = hub_cross_process_eventfd(name, efd.as_raw_fd());
        Ok(Self {
            ring_buf,
            eventfd: efd,
            cross_process_eventfd,
            hub_claim,
            timestamps: Mutex::new(HashMap::new()),
            publisher_gids: Mutex::new(HashMap::new()),
            loaned_sequences: Mutex::new(HashMap::new()),
            loaned_decrypted: Mutex::new(HashMap::new()),
            reader_id: next_reader_id(),
            reader_slot: std::sync::atomic::AtomicUsize::new(NO_READER_SLOT),
            reader_tokens: Mutex::new(HashMap::new()),
        })
    }

    /// Attach to an existing topic ring, or create one with this layout.
    ///
    /// ROS publishers and subscribers commonly request different history
    /// depths on the same topic. Their derived slot sizes can differ, but both
    /// endpoints must share one ring. The first endpoint's layout wins; later
    /// endpoints adapt to the actual header instead of unlinking and splitting
    /// the topic.
    pub fn create_or_attach(
        name: &str,
        slots: u32,
        slot_size: u32,
        keep_all: bool,
    ) -> io::Result<Self> {
        Self::create_or_attach_with_creator(name, slots, slot_size, keep_all, None)
    }

    pub fn create_or_attach_with_creator(
        name: &str,
        slots: u32,
        slot_size: u32,
        keep_all: bool,
        creator: Option<(&str, AclDirection)>,
    ) -> io::Result<Self> {
        Self::create_or_attach_with_creator_and_crypto(
            name,
            slots,
            slot_size,
            keep_all,
            creator,
            TopicCryptoPolicy::legacy(),
        )
    }

    pub fn create_or_attach_with_creator_and_crypto(
        name: &str,
        slots: u32,
        slot_size: u32,
        keep_all: bool,
        creator: Option<(&str, AclDirection)>,
        policy: TopicCryptoPolicy,
    ) -> io::Result<Self> {
        match Self::open_existing_with_policy(name, keep_all, policy) {
            Ok(pubsub) => Ok(pubsub),
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::NotFound
                        | ErrorKind::InvalidData
                        | ErrorKind::UnexpectedEof
                        | ErrorKind::PermissionDenied
                ) =>
            {
                // A policy/key mismatch on an existing ring must fail closed;
                // never replace a live ring with a different crypto policy.
                if error.kind() == ErrorKind::PermissionDenied && Self::ring_exists(name) {
                    return Err(error);
                }
                Self::create_or_open_with_creator_and_crypto(
                    name, slots, slot_size, keep_all, creator, policy,
                )
            }
            Err(error) => Err(error),
        }
    }

    fn ring_exists(name: &str) -> bool {
        if shm_ring_exists(name) {
            return true;
        }
        fallback_ring_path(name).is_some_and(|path| path.exists())
    }

    /// Create or open a shared-memory pub/sub channel.
    ///
    /// Each process that calls this gets its own local eventfd for process-local
    /// notification. Cross-process wakeup relies on the eventfd handed over by
    /// the process that owns the channel through the shared eventfd hub; when
    /// no owner exists yet (or the handoff fails), the rmw_wait timeout
    /// fallback polls the shared write_index instead.
    pub fn create_or_open(
        name: &str,
        slots: u32,
        slot_size: u32,
        keep_all: bool,
    ) -> io::Result<Self> {
        Self::create_or_open_with_creator(name, slots, slot_size, keep_all, None)
    }

    pub fn create_or_open_with_creator(
        name: &str,
        slots: u32,
        slot_size: u32,
        keep_all: bool,
        creator: Option<(&str, AclDirection)>,
    ) -> io::Result<Self> {
        Self::create_or_open_with_creator_and_crypto(
            name,
            slots,
            slot_size,
            keep_all,
            creator,
            TopicCryptoPolicy::legacy(),
        )
    }

    pub fn create_or_open_with_creator_and_crypto(
        name: &str,
        slots: u32,
        slot_size: u32,
        keep_all: bool,
        creator: Option<(&str, AclDirection)>,
        policy: TopicCryptoPolicy,
    ) -> io::Result<Self> {
        let ring_buf = RingBuffer::create_or_open_with_creator_and_policy(
            name, slots, slot_size, keep_all, creator, policy,
        )?;
        let efd =
            EventFd::from_value_and_flags(0, EfdFlags::EFD_SEMAPHORE | EfdFlags::EFD_NONBLOCK)?;
        let (cross_process_eventfd, hub_claim) = hub_cross_process_eventfd(name, efd.as_raw_fd());
        Ok(Self {
            ring_buf,
            eventfd: efd,
            cross_process_eventfd,
            hub_claim,
            timestamps: Mutex::new(HashMap::new()),
            publisher_gids: Mutex::new(HashMap::new()),
            loaned_sequences: Mutex::new(HashMap::new()),
            loaned_decrypted: Mutex::new(HashMap::new()),
            reader_id: next_reader_id(),
            reader_slot: std::sync::atomic::AtomicUsize::new(NO_READER_SLOT),
            reader_tokens: Mutex::new(HashMap::new()),
        })
    }

    /// Attach to an already-created shared-memory pub/sub channel.
    ///
    /// Unlike [`Self::create_or_open`] this never creates, unlinks, or replaces
    /// a segment. It is used by readers such as the host broker that must never
    /// perturb a live endpoint's ring (for example by requesting a larger slot
    /// size and forcing `create_or_open` to start a fresh segment).
    pub fn open_existing(name: &str, keep_all: bool) -> io::Result<Self> {
        Self::open_existing_with_policy(name, keep_all, TopicCryptoPolicy::legacy())
    }

    /// Open an existing ring while deriving its protection policy from the
    /// segment itself. Used by the broker bridge, whose process environment
    /// may not carry `QAXON_DDS_TOPIC_CRYPTO` for a topic created by another
    /// process. Fails closed when no policy authenticates the ring.
    pub fn open_existing_auto_policy(name: &str, keep_all: bool) -> io::Result<Self> {
        let candidates = [
            TopicCryptoPolicy::legacy(),
            TopicCryptoPolicy {
                mode: TopicCryptoMode::SignHmacSha256,
            },
            TopicCryptoPolicy {
                mode: TopicCryptoMode::EncryptAes256Gcm,
            },
            TopicCryptoPolicy {
                mode: TopicCryptoMode::EncryptChaCha20Poly1305,
            },
        ];
        let mut last_error = None;
        for policy in candidates {
            match Self::open_existing_with_policy(name, keep_all, policy) {
                Ok(pubsub) => return Ok(pubsub),
                Err(error) if error.kind() == ErrorKind::NotFound => return Err(error),
                Err(error) if error.kind() == ErrorKind::StorageFull => return Err(error),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            Error::new(
                ErrorKind::PermissionDenied,
                "existing ring protection policy could not be determined",
            )
        }))
    }

    pub fn open_existing_with_policy(
        name: &str,
        keep_all: bool,
        policy: TopicCryptoPolicy,
    ) -> io::Result<Self> {
        let ring_buf = RingBuffer::open_with_policy(name, keep_all, policy)?;
        let efd =
            EventFd::from_value_and_flags(0, EfdFlags::EFD_SEMAPHORE | EfdFlags::EFD_NONBLOCK)?;
        let (cross_process_eventfd, hub_claim) = hub_cross_process_eventfd(name, efd.as_raw_fd());
        Ok(Self {
            ring_buf,
            eventfd: efd,
            cross_process_eventfd,
            hub_claim,
            timestamps: Mutex::new(HashMap::new()),
            publisher_gids: Mutex::new(HashMap::new()),
            loaned_sequences: Mutex::new(HashMap::new()),
            loaned_decrypted: Mutex::new(HashMap::new()),
            reader_id: next_reader_id(),
            reader_slot: std::sync::atomic::AtomicUsize::new(NO_READER_SLOT),
            reader_tokens: Mutex::new(HashMap::new()),
        })
    }

    /// Raw ring header pointer (diagnostics/tests).
    pub fn header_ptr(&self) -> *mut RingBufferHeader {
        self.ring_buf.header_ptr()
    }

    /// Raw ring payload base pointer (diagnostics/tests).
    pub fn data_ptr(&self) -> *mut u8 {
        self.ring_buf.data_ptr()
    }

    /// Enclave path of the endpoint that created this ring.
    pub fn creator_enclave(&self) -> String {
        self.ring_buf.creator_enclave()
    }

    /// Direction of the endpoint that created this ring.
    pub fn creator_direction(&self) -> Option<AclDirection> {
        self.ring_buf.creator_direction()
    }

    /// Whether payloads in this ring are sealed with the local SHM AEAD.
    pub fn is_encrypted(&self) -> bool {
        self.ring_buf.is_encrypted()
    }

    /// Reserve a span of ring slots for an in-place fill.
    ///
    /// The returned guard exposes each fragment's payload area. The first
    /// fragment's sequence is only published by [`RingWrite::commit`], so a
    /// reader never observes a partially filled message. The reservation
    /// advances the ring's write index immediately; callers that can stall
    /// between reservation and commit must be treated like a slow loaned
    /// publisher.
    pub fn begin_write(self: &Arc<Self>, total_len: usize) -> Result<RingWrite, &'static str> {
        self.begin_write_with_source(total_len, None)
    }

    pub fn begin_write_with_source(
        self: &Arc<Self>,
        total_len: usize,
        source_qos: Option<SourceQos>,
    ) -> Result<RingWrite, &'static str> {
        self.begin_write_with_source_and_gid(total_len, source_qos, None)
    }

    pub fn begin_write_with_source_and_gid(
        self: &Arc<Self>,
        total_len: usize,
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) -> Result<RingWrite, &'static str> {
        let capacity = self.ring_buf.payload_capacity();
        if capacity == 0 {
            return Err("message exceeds ring capacity");
        }
        let slots = span_slot_count(total_len, capacity);
        if slots > self.ring_buf.slot_count as u64 {
            return Err("message exceeds ring capacity");
        }
        let first = self.ring_buf.reserve_span(slots)?;
        self.ring_buf.prepare_span(first, total_len);
        Ok(RingWrite {
            pubsub: Arc::clone(self),
            first,
            total: total_len,
            source_qos,
            source_gid,
        })
    }

    /// Register this handle as a reader in the ring's cursor table.
    ///
    /// `initial_cursor` is the first sequence this reader still needs. The
    /// reliable writer waits for every live reader, so a fast subscriber can no
    /// longer let the producer overwrite a slower subscriber's samples.
    pub fn register_reader(&self, initial_cursor: u64) -> bool {
        if self.reader_slot.load(Ordering::Acquire) != NO_READER_SLOT {
            return true;
        }
        let readers = unsafe { &(*self.ring_buf.header).readers };
        for (index, slot) in readers.iter().enumerate() {
            if slot
                .id
                .compare_exchange(0, self.reader_id, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                slot.cursor.store(initial_cursor, Ordering::Release);
                slot.last_seen_secs.store(now_secs(), Ordering::Release);
                self.reader_slot.store(index, Ordering::Release);
                return true;
            }
        }
        false
    }

    /// Remove this handle's reader cursor (best effort).
    pub fn unregister_reader(&self) {
        let index = self.reader_slot.swap(NO_READER_SLOT, Ordering::AcqRel);
        if index == NO_READER_SLOT {
            return;
        }
        let readers = unsafe { &(*self.ring_buf.header).readers };
        let Some(slot) = readers.get(index) else {
            return;
        };
        if slot.id.load(Ordering::Acquire) == self.reader_id {
            slot.id.store(0, Ordering::Release);
        }
    }

    /// Register a per-subscription reader and return its token (slot + 1).
    ///
    /// Unlike [`register_reader`](Self::register_reader), several tokens can be
    /// active on one `LocalPubSub`, which is what lets two ROS subscriptions in
    /// the same process track independent cursors on a shared topic ring.
    pub fn register_reader_token(&self, initial_cursor: u64) -> Option<u64> {
        let id = next_reader_id();
        let readers = unsafe { &(*self.ring_buf.header).readers };
        for (index, slot) in readers.iter().enumerate() {
            if slot
                .id
                .compare_exchange(0, id, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                slot.cursor.store(initial_cursor, Ordering::Release);
                slot.last_seen_secs.store(now_secs(), Ordering::Release);
                self.reader_tokens.lock().unwrap().insert(index, id);
                return Some(index as u64 + 1);
            }
        }
        None
    }

    pub fn update_reader_token(&self, token: u64, cursor: u64) {
        let Some(index) = token.checked_sub(1).map(|value| value as usize) else {
            return;
        };
        let mut tokens = self.reader_tokens.lock().unwrap();
        let Some(id) = tokens.get(&index).copied() else {
            return;
        };
        let readers = unsafe { &(*self.ring_buf.header).readers };
        let Some(slot) = readers.get(index) else {
            return;
        };
        if slot.id.load(Ordering::Acquire) == id {
            slot.cursor.fetch_max(cursor, Ordering::Release);
            slot.last_seen_secs.store(now_secs(), Ordering::Release);
            return;
        }
        // The slot was reaped while this subscription was idle. Reclaim the
        // same slot if it is still free so the C++ token remains valid.
        if slot
            .id
            .compare_exchange(0, id, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            slot.cursor.store(cursor, Ordering::Release);
            slot.last_seen_secs.store(now_secs(), Ordering::Release);
            return;
        }
        // Another reader owns the slot; this endpoint still works, but it is no
        // longer part of reliable backpressure until it is re-registered.
        tokens.remove(&index);
    }

    pub fn unregister_reader_token(&self, token: u64) {
        let Some(index) = token.checked_sub(1).map(|value| value as usize) else {
            return;
        };
        let Some(id) = self.reader_tokens.lock().unwrap().remove(&index) else {
            return;
        };
        if let Some(slot) = unsafe { (*self.ring_buf.header).readers.get(index) } {
            if slot.id.load(Ordering::Acquire) == id {
                slot.id.store(0, Ordering::Release);
            }
        }
    }

    fn update_reader_cursor(&self, cursor: u64) {
        let index = self.reader_slot.load(Ordering::Acquire);
        if index == NO_READER_SLOT {
            return;
        }
        if let Some(slot) = unsafe { (*self.ring_buf.header).readers.get(index) } {
            if slot.id.load(Ordering::Acquire) == self.reader_id {
                slot.cursor.fetch_max(cursor, Ordering::Release);
                slot.last_seen_secs.store(now_secs(), Ordering::Release);
                return;
            }
        }
        // The slot was reaped while this reader was idle (or its entry was
        // reused). Re-register at the current cursor so a later reliable
        // publish still knows about this reader.
        self.reader_slot.store(NO_READER_SLOT, Ordering::Release);
        self.register_reader(cursor);
    }

    /// Wait until the ring has room for a reliable sample.
    ///
    /// Best-effort rings intentionally overwrite the oldest sample; reliable
    /// rings use this bounded wait before publishing or injecting so a short
    /// transport stall does not silently lap an unread slot. The wait applies
    /// to every live registered reader (or the shared consumer watermark when
    /// none is registered), so a fast reader cannot overwrite a slow one.
    /// Returns false on timeout, where the caller keeps the existing
    /// overwrite/full-ring behavior.
    pub fn wait_for_space(&self, bytes: usize, timeout: Duration) -> bool {
        let capacity = self.ring_buf.payload_capacity();
        if capacity == 0 {
            return false;
        }
        let slots = span_slot_count(bytes, capacity);
        if slots > self.ring_buf.slot_count as u64 {
            return false;
        }
        let deadline = Instant::now() + timeout;
        let mut backoff = Duration::from_micros(50);
        loop {
            let write_idx = self.ring_buf.current_seq();
            let now = now_secs();
            let mut slowest: Option<u64> = None;
            for slot in unsafe { (*self.ring_buf.header).readers.iter() } {
                let id = slot.id.load(Ordering::Acquire);
                if id == 0 {
                    continue;
                }
                let last_seen = slot.last_seen_secs.load(Ordering::Acquire);
                if last_seen != 0 && now.saturating_sub(last_seen) > READER_STALE_SECS {
                    let _ = slot
                        .id
                        .compare_exchange(id, 0, Ordering::AcqRel, Ordering::Acquire);
                    continue;
                }
                let cursor = slot.cursor.load(Ordering::Acquire);
                slowest = Some(slowest.map_or(cursor, |current| current.min(cursor)));
            }
            let (read_idx, has_registered_reader) = match slowest {
                Some(cursor) => (cursor, true),
                None => (self.ring_buf.consumer_seq(), false),
            };
            let lag = write_idx.saturating_sub(read_idx);
            let start = self.ring_buf.aligned_start(write_idx, slots);
            let required = start.saturating_sub(write_idx) + slots;
            let full = if self.ring_buf.keep_all {
                lag + required > self.ring_buf.slot_count as u64
            } else if has_registered_reader {
                // A live registered reader at cursor 0 still owns the first
                // slots; do not let the ring lap it just because it has not
                // consumed anything yet.
                lag + required > self.ring_buf.slot_count as u64
            } else {
                // With no registered reader, allow a write-only reliable
                // topic to keep overwriting its ring instead of blocking
                // forever on a consumer watermark that never advances.
                read_idx > 0 && lag + required > self.ring_buf.slot_count as u64
            };
            if !full {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            // `read_index` has no futex of its own. Back off from 50 us to
            // 1 ms so a long stall does not burn CPU scanning reader slots,
            // while the first retries stay short enough to catch a normal
            // drain.
            std::thread::sleep(backoff);
            backoff = (backoff * 2).min(Duration::from_millis(1));
        }
    }

    /// Publish data to the ring buffer, tagged with a publisher GID, and signal readers via eventfd.
    pub fn publish_with_gid(
        &self,
        data: &[u8],
        publisher_gid: [u8; 16],
    ) -> Result<u64, &'static str> {
        self.publish_with_gid_and_source(data, publisher_gid, None)
    }

    pub fn publish_with_gid_and_source(
        &self,
        data: &[u8],
        publisher_gid: [u8; 16],
        source_qos: Option<SourceQos>,
    ) -> Result<u64, &'static str> {
        let source_gid = (publisher_gid != [0u8; 16]).then_some(publisher_gid);
        let seq = self
            .ring_buf
            .write_with_source_and_gid(data, source_qos, source_gid)?;
        self.timestamps.lock().unwrap().insert(seq, Instant::now());
        if publisher_gid != [0u8; 16] {
            self.publisher_gids
                .lock()
                .unwrap()
                .insert(seq, publisher_gid);
        }
        let _ = self.eventfd.write(1u64);
        if self.cross_process_eventfd >= 0 && self.cross_process_eventfd != self.eventfd.as_raw_fd()
        {
            let _ = unsafe {
                libc::write(
                    self.cross_process_eventfd,
                    &1u64 as *const u64 as *const libc::c_void,
                    std::mem::size_of::<u64>(),
                )
            };
        }
        Ok(seq)
    }

    /// Publish a message carrying per-sample DDS data tags.
    pub fn publish_with_tags_and_source(
        &self,
        data: &[u8],
        publisher_gid: [u8; 16],
        source_qos: Option<SourceQos>,
        tags: &[(String, String)],
    ) -> Result<u64, &'static str> {
        let source_gid = (publisher_gid != [0u8; 16]).then_some(publisher_gid);
        let seq = self
            .ring_buf
            .write_with_source_gid_and_tags(data, source_qos, source_gid, tags)?;
        self.timestamps.lock().unwrap().insert(seq, Instant::now());
        if publisher_gid != [0u8; 16] {
            self.publisher_gids
                .lock()
                .unwrap()
                .insert(seq, publisher_gid);
        }
        let _ = self.eventfd.write(1u64);
        if self.cross_process_eventfd >= 0 && self.cross_process_eventfd != self.eventfd.as_raw_fd()
        {
            let _ = unsafe {
                libc::write(
                    self.cross_process_eventfd,
                    &1u64 as *const u64 as *const libc::c_void,
                    std::mem::size_of::<u64>(),
                )
            };
        }
        Ok(seq)
    }

    /// Read per-sample DDS data tags stored with a message.
    pub fn sample_data_tags(
        &self,
        sequence_number: u64,
    ) -> Result<Vec<(String, String)>, &'static str> {
        self.ring_buf.sample_tags(sequence_number)
    }

    /// Whether a published sample carries per-sample DDS data tags.
    pub(crate) fn has_sample_data_tags(&self, sequence_number: u64) -> Result<bool, &'static str> {
        self.ring_buf.sample_tags_present(sequence_number)
    }

    /// Publish data to the ring buffer and signal readers via eventfd (legacy, no GID).
    pub fn publish(&self, data: &[u8]) -> Result<u64, &'static str> {
        self.publish_with_gid(data, [0u8; 16])
    }

    /// Publish data and wake readers through the shared owner eventfd only.
    ///
    /// The host broker is a reader/writer of rings owned by other processes,
    /// so its own eventfd has no waiters; skipping that write removes one
    /// syscall from the cross-host receive path.
    pub fn publish_shared(&self, data: &[u8]) -> Result<u64, &'static str> {
        self.publish_shared_with_source(data, None)
    }

    /// Publish with offered-QoS metadata for cross-host subscribers that
    /// receive an injected copy of this sample.
    pub fn publish_shared_with_source(
        &self,
        data: &[u8],
        source_qos: Option<SourceQos>,
    ) -> Result<u64, &'static str> {
        self.publish_shared_with_source_and_gid(data, source_qos, None)
    }

    /// Inject a remote sample together with the originating publisher GID.
    pub fn publish_shared_with_source_and_gid(
        &self,
        data: &[u8],
        source_qos: Option<SourceQos>,
        source_gid: Option<[u8; 16]>,
    ) -> Result<u64, &'static str> {
        let seq = self
            .ring_buf
            .write_with_source_and_gid(data, source_qos, source_gid)?;
        self.timestamps.lock().unwrap().insert(seq, Instant::now());
        if let Some(gid) = source_gid {
            if gid != [0u8; 16] {
                self.publisher_gids.lock().unwrap().insert(seq, gid);
            }
        }
        self.signal_shared();
        Ok(seq)
    }

    /// Publish two concatenated slices and wake only the shared owner eventfd.
    ///
    /// The service envelope path uses this to prepend its 40-byte framing to
    /// the serialized request/response without allocating a temporary `Vec`.
    pub fn publish_parts_shared(
        &self,
        first_part: &[u8],
        second_part: &[u8],
    ) -> Result<u64, &'static str> {
        let seq = self.ring_buf.write_parts(first_part, second_part)?;
        self.timestamps.lock().unwrap().insert(seq, Instant::now());
        self.signal_shared();
        Ok(seq)
    }

    /// Read data from a specific sequence number.
    pub fn receive(&self, sequence_number: u64, out: &mut [u8]) -> Result<usize, &'static str> {
        self.receive_resolved(sequence_number, out)
            .map(|(_, total)| total)
    }

    /// Read a message and return its resolved start sequence and length.
    pub fn receive_resolved(
        &self,
        sequence_number: u64,
        out: &mut [u8],
    ) -> Result<(u64, usize), &'static str> {
        let (start, total) = self.ring_buf.read_message(sequence_number, out)?;
        let slots = span_slot_count(total, self.ring_buf.payload_capacity());
        // Advance read_index watermark so the producer knows the message is
        // consumed. fetch_max keeps the watermark monotonic.
        unsafe {
            (*self.ring_buf.header)
                .read_index
                .fetch_max(start + slots, Ordering::Release);
            (*self.ring_buf.header)
                .consumer_index
                .fetch_max(start + slots, Ordering::Release);
        }
        self.update_reader_cursor(start + slots);
        Ok((start, total))
    }

    /// Read a message without advancing the shared ring watermark.
    pub fn receive_peek(
        &self,
        sequence_number: u64,
        out: &mut [u8],
    ) -> Result<usize, &'static str> {
        self.receive_peek_resolved(sequence_number, out)
            .map(|(_, total)| total)
    }

    /// Peek a message and return its resolved start sequence and length.
    pub fn receive_peek_resolved(
        &self,
        sequence_number: u64,
        out: &mut [u8],
    ) -> Result<(u64, usize), &'static str> {
        self.ring_buf.read_message(sequence_number, out)
    }

    /// Borrow a single-slot message directly from shared memory.
    ///
    /// The caller must deserialize before [`Self::view_still_current`] and then
    /// commit with [`Self::commit_view`]. Multi-slot messages return an error so
    /// the caller can fall back to the copying path.
    pub fn receive_view_resolved(
        &self,
        sequence_number: u64,
    ) -> Result<(u64, usize, *const u8), &'static str> {
        if self.ring_buf.is_protected() {
            return Err(self.ring_buf.protection_error());
        }
        let start = match self.ring_buf.resolve_start(sequence_number) {
            Some(start) => start,
            None => {
                let write_idx = self.ring_buf.current_seq();
                if sequence_number >= write_idx {
                    return Err("no data at this sequence number");
                }
                if write_idx - sequence_number > self.ring_buf.slot_count as u64 {
                    return Err("slot overwritten");
                }
                return Err("slot not yet written");
            }
        };
        let total = self.ring_buf.load_slot_len(start) as usize;
        if total == 0 {
            return Err("slot not yet written");
        }
        if !self.ring_buf.span_is_current(start, total) {
            return Err("slot overwritten");
        }
        Ok((start, total, self.ring_buf.slot_base(start) as *const u8))
    }

    /// Whether a directly borrowed message is still intact.
    pub fn view_still_current(&self, start: u64, total: usize) -> bool {
        self.ring_buf.span_is_current(start, total)
    }

    /// Commit a directly deserialized message.
    pub fn commit_view(&self, start: u64, total: usize) {
        let slots = span_slot_count(total, self.ring_buf.payload_capacity());
        let advance = start + slots;
        unsafe {
            (*self.ring_buf.header)
                .read_index
                .fetch_max(advance, Ordering::Release);
            (*self.ring_buf.header)
                .consumer_index
                .fetch_max(advance, Ordering::Release);
        }
        self.update_reader_cursor(advance);
    }
    /// Copy only the first `out.len()` bytes of a message without consuming
    /// it. Used by the service path to inspect the 40-byte envelope header
    /// without staging the whole payload.
    pub fn peek_prefix(
        &self,
        sequence_number: u64,
        out: &mut [u8],
    ) -> Result<(u64, usize), &'static str> {
        let start = match self.ring_buf.resolve_start(sequence_number) {
            Some(start) => start,
            None => {
                let write_idx = self.ring_buf.current_seq();
                if sequence_number >= write_idx {
                    return Err("no data at this sequence number");
                }
                if write_idx - sequence_number > self.ring_buf.slot_count as u64 {
                    return Err("slot overwritten");
                }
                return Err("slot not yet written");
            }
        };
        let total = self.ring_buf.load_slot_len(start) as usize;
        if total == 0 {
            return Err("slot not yet written");
        }
        let copy_len = total.min(out.len());
        if !self.ring_buf.span_is_current(start, total) {
            return Err("slot overwritten");
        }
        if self.ring_buf.is_protected() {
            let mut plain = vec![0u8; total];
            let copy_len = total.min(out.len());
            unsafe {
                std::ptr::copy_nonoverlapping(
                    self.ring_buf.slot_base(start),
                    plain.as_mut_ptr(),
                    total,
                );
            }
            self.ring_buf.decrypt_payload(start, total, &mut plain)?;
            if !self.ring_buf.span_is_current(start, total) {
                return Err("slot overwritten");
            }
            out[..copy_len].copy_from_slice(&plain[..copy_len]);
            return Ok((start, total));
        }
        unsafe {
            std::ptr::copy_nonoverlapping(
                self.ring_buf.slot_base(start),
                out.as_mut_ptr(),
                copy_len,
            );
        }
        if !self.ring_buf.span_is_current(start, total) {
            return Err("slot overwritten");
        }
        Ok((start, total))
    }

    /// Consume a message, copying `header_len` bytes into `header` and the
    /// remaining payload directly into `payload`.
    ///
    /// The service fast path uses this to skip the 40-byte envelope copy: the
    /// old path staged the entire request in a scratch buffer and then copied
    /// the payload again.
    pub fn read_payload_resolved(
        &self,
        sequence_number: u64,
        header_len: usize,
        header: &mut [u8],
        payload: &mut [u8],
    ) -> Result<(u64, usize, usize), &'static str> {
        let start = match self.ring_buf.resolve_start(sequence_number) {
            Some(start) => start,
            None => {
                let write_idx = self.ring_buf.current_seq();
                if sequence_number >= write_idx {
                    return Err("no data at this sequence number");
                }
                if write_idx - sequence_number > self.ring_buf.slot_count as u64 {
                    return Err("slot overwritten");
                }
                return Err("slot not yet written");
            }
        };
        let capacity = self.ring_buf.payload_capacity();
        let total = self.ring_buf.load_slot_len(start) as usize;
        if total == 0 {
            return Err("slot not yet written");
        }
        if header_len > header.len() || header_len > total.min(capacity) {
            return Err("service envelope header does not fit");
        }
        let payload_len = total - header_len;
        if payload_len > payload.len() {
            return Err("payload buffer too small");
        }
        if !self.ring_buf.span_is_current(start, total) {
            return Err("slot overwritten");
        }
        if self.ring_buf.is_protected() {
            let mut plain = vec![0u8; total];
            unsafe {
                std::ptr::copy_nonoverlapping(
                    self.ring_buf.slot_base(start),
                    plain.as_mut_ptr(),
                    total,
                );
            }
            self.ring_buf.decrypt_payload(start, total, &mut plain)?;
            if !self.ring_buf.span_is_current(start, total) {
                return Err("slot overwritten");
            }
            if header_len > 0 {
                header[..header_len].copy_from_slice(&plain[..header_len]);
            }
            if payload_len > 0 {
                payload[..payload_len].copy_from_slice(&plain[header_len..total]);
            }
        } else {
            unsafe {
                let src = self.ring_buf.slot_base(start);
                if header_len > 0 {
                    std::ptr::copy_nonoverlapping(src, header.as_mut_ptr(), header_len);
                }
                if payload_len > 0 {
                    std::ptr::copy_nonoverlapping(
                        src.add(header_len),
                        payload.as_mut_ptr(),
                        payload_len,
                    );
                }
            }
            if !self.ring_buf.span_is_current(start, total) {
                return Err("slot overwritten");
            }
        }
        let slots = span_slot_count(total, capacity);
        let advance = start + slots;
        unsafe {
            (*self.ring_buf.header)
                .read_index
                .fetch_max(advance, Ordering::Release);
            (*self.ring_buf.header)
                .consumer_index
                .fetch_max(advance, Ordering::Release);
        }
        self.update_reader_cursor(advance);
        Ok((start, total, payload_len))
    }

    /// Resolve a cursor to the start of the message that contains or follows it.
    pub fn message_start(&self, sequence_number: u64) -> Result<u64, &'static str> {
        self.ring_buf
            .resolve_start(sequence_number)
            .ok_or("no data at this sequence number")
    }

    /// Peek at the data size of a specific sequence number without consuming it.
    pub fn message_size(&self, sequence_number: u64) -> Result<usize, &'static str> {
        self.ring_buf.slot_data_size(sequence_number)
    }

    /// Wall-clock publish timestamp (nanoseconds since UNIX_EPOCH) of the
    /// message stored at `sequence_number`, if it is still in the ring.
    pub fn publish_timestamp(&self, sequence_number: u64) -> Option<i64> {
        self.ring_buf.slot_publish_ts(sequence_number)
    }

    /// Return the raw file descriptor of the eventfd.
    ///
    /// Returns the SCM_RIGHTS shared eventfd when available so that a
    /// remote publisher's signal is visible to this subscriber.  Falls
    /// back to the local eventfd when no cross-process fd exists (i.e.
    /// the only writer is in the same process).
    pub fn event_fd(&self) -> std::os::fd::RawFd {
        if self.cross_process_eventfd >= 0 {
            self.cross_process_eventfd
        } else {
            self.eventfd.as_raw_fd()
        }
    }

    /// Return the current write sequence number.
    pub fn current_seq(&self) -> u64 {
        self.ring_buf.current_seq()
    }

    /// Maximum payload size accepted by this channel.
    pub fn payload_capacity(&self) -> usize {
        self.ring_buf.payload_capacity()
    }

    /// Maximum message size that fits in one ring span.
    pub fn max_message_size(&self) -> usize {
        self.ring_buf.data_size
    }

    /// Offered QoS of the publisher that wrote the message starting at
    /// `start`, or `None` when the sample is untagged.
    pub fn source_qos_at(&self, start: u64) -> Option<SourceQos> {
        self.ring_buf.source_qos_at(start)
    }

    /// Originating publisher endpoint GID recorded with the sample at `start`.
    pub fn source_gid_at(&self, start: u64) -> Option<[u8; 16]> {
        self.ring_buf.source_gid_at(start)
    }

    /// Return the oldest sequence number that has not been overwritten.
    pub fn oldest_available_seq(&self) -> u64 {
        self.ring_buf.oldest_available_seq()
    }

    /// Sequence of the message following the message at `sequence_number`.
    pub fn next_seq_after(&self, sequence_number: u64) -> Result<u64, &'static str> {
        self.ring_buf.next_seq_after(sequence_number)
    }

    /// Next sequence after a message of `total_len` bytes starting at `start`.
    ///
    /// Computed from the validated read length instead of re-resolving the
    /// ring, so a concurrent overwrite cannot skip the successor message.
    pub fn next_seq_for_read(&self, start: u64, total_len: usize) -> u64 {
        start + span_slot_count(total_len, self.ring_buf.payload_capacity())
    }

    /// Sequence of the newest published message start.
    pub fn newest_message_start(&self) -> u64 {
        self.ring_buf.newest_message_start()
    }

    /// Mark the start of a new publisher generation (see
    /// [`RingBuffer::mark_generation`]).
    pub fn mark_generation(&self) {
        self.ring_buf.mark_generation();
    }

    /// Whether an attaching publisher should start a new generation (see
    /// [`RingBuffer::should_start_new_generation`]).
    pub fn should_start_new_generation(&self) -> bool {
        self.ring_buf.should_start_new_generation()
    }

    /// Oldest sequence number valid for the current publisher generation.
    pub fn generation_start(&self) -> u64 {
        self.ring_buf.generation_start()
    }

    /// Check whether data is available at or after a consumer sequence.
    pub fn data_available_from(&self, sequence_number: u64) -> bool {
        self.ring_buf.data_available_from(sequence_number)
    }

    /// Check whether unread data is available.
    pub fn data_available(&self) -> bool {
        self.ring_buf.data_available()
    }

    pub fn skip_all_pending(&self) {
        use std::sync::atomic::Ordering;
        let write_idx = unsafe { (*self.ring_buf.header).write_index.load(Ordering::Acquire) };
        unsafe {
            (*self.ring_buf.header)
                .read_index
                .store(write_idx, Ordering::Release);
        }
    }

    /// Borrow a buffer from the ring buffer for direct writing.
    ///
    /// # Arguments
    /// * `max_size` - Maximum size of the buffer to borrow
    ///
    /// # Returns
    /// `(pointer, max_size)` on success, or `None` if buffer is full.
    pub fn borrow_buffer(&self, max_size: usize) -> Option<(*mut u8, usize)> {
        let payload_capacity = self.ring_buf.payload_capacity();
        if max_size > payload_capacity {
            return None;
        }
        let header = self.ring_buf.header;
        let write_idx = loop {
            let write_idx = unsafe { (*header).write_index.load(Ordering::Acquire) };
            let read_idx = unsafe { (*header).read_index.load(Ordering::Acquire) };
            if write_idx
                .checked_sub(read_idx)
                .is_none_or(|lag| lag >= (self.ring_buf.slot_count as u64))
            {
                // Ring full — do not reserve, do not roll back.
                return None;
            }
            if (unsafe {
                (*header).write_index.compare_exchange(
                    write_idx,
                    write_idx + 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
            })
            .is_ok()
            {
                break write_idx;
            }
            // CAS lost to another writer; retry with fresh indices.
        };
        let ptr = self.ring_buf.slot_base(write_idx);
        self.ring_buf.clear_slot_meta(write_idx, now_ns());
        self.loaned_sequences
            .lock()
            .unwrap()
            .insert(ptr as usize, write_idx);
        Some((ptr, max_size))
    }

    /// Reset a reserved-but-uncommitted loan slot so the ring does not wedge
    /// and a keep-all ring does not stay full forever.
    fn release_borrowed_slot(&self, ptr: *const u8) {
        let base = self.ring_buf.data_ptr;
        let offset = (unsafe { ptr.offset_from(base) }) as usize;
        let slot_size = self.ring_buf.slot_size as usize;
        if !offset.is_multiple_of(slot_size) {
            return;
        }
        let seq = (offset / slot_size) as u64;
        self.ring_buf.clear_slot_meta(seq, now_ns());
    }

    /// Commit a borrowed buffer to the ring buffer.
    ///
    /// # Arguments
    /// * `ptr` - Pointer to the borrowed buffer
    /// * `size` - Actual data size written
    /// * `_sequence` - Sequence number (unused, kept for ABI compatibility)
    ///
    /// # Returns
    /// `true` if commit succeeded.
    pub fn commit_buffer(&self, ptr: *const u8, size: usize, _sequence: i64) -> bool {
        // Validate the caller-supplied pointer against the loan map *before*
        // deriving a base-relative offset from it; otherwise a bogus non-null
        // pointer triggers `offset_from` UB on an unrelated allocation.
        let Some(sequence) = self
            .loaned_sequences
            .lock()
            .unwrap()
            .remove(&(ptr as usize))
        else {
            return false;
        };
        let base = self.ring_buf.data_ptr;
        let offset = (unsafe { ptr.offset_from(base) }) as usize;
        let slot_size = self.ring_buf.slot_size as usize;
        if !offset.is_multiple_of(slot_size) || size > self.ring_buf.payload_capacity() {
            // The reservation is released even when the commit is rejected so
            // a failed publish does not leak the ring slot and the loan entry.
            self.release_borrowed_slot(ptr);
            return false;
        }
        if self.ring_buf.seal_span(sequence, size).is_err() {
            self.release_borrowed_slot(ptr);
            return false;
        }
        // write_index was already incremented by borrow_buffer()'s fetch_add.
        // Publish the sequence last so readers never accept a partially written slot.
        if self
            .ring_buf
            .store_slot_meta(sequence, sequence, size, now_ns(), None, None)
            .is_err()
        {
            self.release_borrowed_slot(ptr);
            return false;
        }
        let _ = self.eventfd.write(1u64);
        if self.cross_process_eventfd >= 0 && self.cross_process_eventfd != self.eventfd.as_raw_fd()
        {
            let _ = unsafe {
                libc::write(
                    self.cross_process_eventfd,
                    &1u64 as *const u64 as *const libc::c_void,
                    std::mem::size_of::<u64>(),
                )
            };
        }
        true
    }

    /// Take a loaned message from the ring buffer.
    ///
    /// # Arguments
    /// * `sequence_number` - Sequence number of the message to take
    ///
    /// # Returns
    /// `(pointer, size)` on success, or `None` if no message available.
    pub fn take_loaned(&self, sequence_number: u64) -> Option<(*const u8, usize)> {
        let write_idx = unsafe { (*self.ring_buf.header).write_index.load(Ordering::Acquire) };
        if sequence_number >= write_idx {
            return None;
        }
        let read_idx = unsafe { (*self.ring_buf.header).read_index.load(Ordering::Relaxed) };
        if sequence_number < read_idx {
            return None;
        }
        if !self.ring_buf.span_is_current(
            sequence_number,
            self.ring_buf.load_slot_len(sequence_number) as usize,
        ) {
            return None;
        }
        let len = self.ring_buf.load_slot_len(sequence_number) as usize;
        if len == 0 {
            return None;
        }
        let slots = span_slot_count(len, self.ring_buf.payload_capacity());
        if self.ring_buf.is_protected() {
            let mut plain = vec![0u8; len];
            self.ring_buf
                .read_message(sequence_number, &mut plain)
                .ok()?;
            unsafe {
                (*self.ring_buf.header)
                    .read_index
                    .fetch_max(sequence_number + slots, Ordering::Release);
            }
            let ptr = plain.as_ptr();
            self.loaned_decrypted
                .lock()
                .unwrap()
                .insert(ptr as usize, plain);
            return Some((ptr, len));
        }
        let data_ptr = self.ring_buf.slot_base(sequence_number);
        // Advance the read index monotonically: fetch_max is a no-op when a
        // concurrent reader already consumed a later slot, so the watermark
        // never moves backwards.
        unsafe {
            (*self.ring_buf.header)
                .read_index
                .fetch_max(sequence_number + slots, Ordering::Release);
        }
        Some((data_ptr, len))
    }

    /// Signal the eventfd without writing data.
    ///
    /// Used by the remote transport receiver to notify subscribers
    /// that new data is already available in shared memory (written
    /// by the publisher's local write), avoiding duplicate data in
    /// the ring buffer.
    pub fn signal(&self) {
        let _ = self.eventfd.write(1u64);
        if self.cross_process_eventfd >= 0 && self.cross_process_eventfd != self.eventfd.as_raw_fd()
        {
            let _ = unsafe {
                libc::write(
                    self.cross_process_eventfd,
                    &1u64 as *const u64 as *const libc::c_void,
                    std::mem::size_of::<u64>(),
                )
            };
        }
    }

    /// Wake the channel's shared owner eventfd. When this process did not own
    /// the channel, that is the only fd with waiters; otherwise the local
    /// eventfd is the owner and is written once.
    fn signal_shared(&self) {
        if self.cross_process_eventfd >= 0 && self.cross_process_eventfd != self.eventfd.as_raw_fd()
        {
            let _ = unsafe {
                libc::write(
                    self.cross_process_eventfd,
                    &1u64 as *const u64 as *const libc::c_void,
                    std::mem::size_of::<u64>(),
                )
            };
        } else {
            let _ = self.eventfd.write(1u64);
        }
    }

    /// Return a loaned message (no-op for SHM).
    ///
    /// # Arguments
    /// * `ptr` - Pointer to the loaned buffer
    /// * `size` - Size of the buffer
    pub fn return_loaned(&self, ptr: *const u8, _size: usize) {
        if self
            .loaned_decrypted
            .lock()
            .unwrap()
            .remove(&(ptr as usize))
            .is_some()
        {
            return;
        }
        let removed = self
            .loaned_sequences
            .lock()
            .unwrap()
            .remove(&(ptr as usize));
        if removed.is_some() {
            // The loan was never committed: free the reserved slot so the
            // ring can keep writing.
            self.release_borrowed_slot(ptr);
        }
    }
}

/// A reserved ring span that can be filled in place before publication.
pub struct RingWrite {
    pubsub: Arc<LocalPubSub>,
    first: u64,
    total: usize,
    source_qos: Option<SourceQos>,
    source_gid: Option<[u8; 16]>,
}

impl RingWrite {
    /// Total payload bytes this write spans.
    pub fn total_len(&self) -> usize {
        self.total
    }

    /// Publish a shorter payload than the reservation capacity.
    ///
    /// Direct serialization reserves the exact/maximum size, then commits the
    /// bytes actually written. The reservation must still fit one slot; the
    /// direct path only uses this after checking the payload capacity.
    pub fn set_total_len(&mut self, total: usize) {
        self.total = total;
    }

    /// Number of ring fragments that make up the message.
    pub fn fragment_count(&self) -> usize {
        span_slot_count(self.total, self.pubsub.ring_buf.payload_capacity()) as usize
    }

    /// Mutable payload area of fragment `index`.
    pub fn fragment_mut(&mut self, index: usize) -> Option<&mut [u8]> {
        self.pubsub
            .ring_buf
            .fragment_mut(self.first, self.total, index)
    }

    /// Mutable view of the whole reserved payload.
    ///
    /// Adjacent slots are contiguous and the payload region is double-mapped,
    /// so a span that wraps the ring is still one slice.
    pub fn span_mut(&mut self) -> Option<&mut [u8]> {
        if self.total == 0 {
            return Some(&mut []);
        }
        if self.total > self.pubsub.ring_buf.data_size {
            return None;
        }
        let ptr = self.pubsub.ring_buf.slot_base(self.first);
        Some(unsafe { std::slice::from_raw_parts_mut(ptr, self.total) })
    }

    fn finish(self, shared: bool) -> Option<u64> {
        if !self.pubsub.ring_buf.span_still_current(self.first) {
            return None;
        }
        self.pubsub
            .ring_buf
            .finish_span(self.first, self.total, self.source_qos, self.source_gid)
            .ok()?;
        if shared {
            self.pubsub.signal_shared();
        } else {
            self.pubsub.signal();
        }
        Some(self.first)
    }

    /// Publish the message and wake readers. Returns the first sequence, or 0
    /// when the span was overwritten before it could be committed.
    pub fn commit(self) -> u64 {
        self.finish(false).unwrap_or(0)
    }

    /// Publish the message and wake only the shared owner eventfd. Used by the
    /// broker, whose own eventfd has no waiters for a ring it does not own.
    pub fn commit_shared(self) -> u64 {
        self.finish(true).unwrap_or(0)
    }

    /// Publish only if the reserved span has not been overwritten. Returns
    /// `None` for a stale span, leaving the newer writer's slots untouched.
    pub fn commit_if_current(self) -> Option<u64> {
        self.finish(false)
    }

    /// Shared-eventfd variant of [`commit_if_current`](Self::commit_if_current).
    pub fn commit_shared_if_current(self) -> Option<u64> {
        self.finish(true)
    }
}

impl Drop for LocalPubSub {
    fn drop(&mut self) {
        self.unregister_reader();
        let tokens = std::mem::take(&mut *self.reader_tokens.lock().unwrap());
        let readers = unsafe { &(*self.ring_buf.header).readers };
        for (index, id) in tokens {
            if let Some(slot) = readers.get(index) {
                if slot.id.load(Ordering::Acquire) == id {
                    slot.id.store(0, Ordering::Release);
                }
            }
        }
        if let Some(topic_hash) = self.hub_claim {
            crate::scm::release_eventfd_claim(topic_hash);
        }
        if self.cross_process_eventfd >= 0 {
            let _ = unsafe { libc::close(self.cross_process_eventfd) };
            self.cross_process_eventfd = -1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn test_ring_buffer_write_read() {
        let buf = RingBuffer::create("test_qaxon_rb", 4, 64, false).unwrap();
        let data: &[u8] = b"hello qaxon";

        let slot = buf.write(data).unwrap();
        assert_eq!(slot, 0);

        let mut out = vec![0u8; 64];
        let n = buf.read(0, &mut out).unwrap();
        assert_eq!(n, data.len());
        assert_eq!(&out[..n], data);

        // The slot carries a wall-clock publish timestamp.
        let ts = buf.slot_publish_ts(0).unwrap();
        assert!(ts > 0, "publish timestamp must be set");
        assert!(buf.slot_publish_ts(5).is_none(), "unwritten seq has no ts");
    }

    #[test]
    fn test_create_or_attach_reuses_the_first_layout() {
        let name = format!("test_qaxon_attach_layout_{}", std::process::id());
        let first = LocalPubSub::create_or_open(&name, 5, 1024, false).unwrap();
        let attached = LocalPubSub::create_or_attach(&name, 10, 256, false).unwrap();
        assert_eq!(
            attached.payload_capacity(),
            first.payload_capacity(),
            "a later endpoint must share the existing ring layout"
        );
        assert_eq!(attached.current_seq(), first.current_seq());
    }

    #[test]
    fn test_begin_write_fills_span_in_place() {
        let name = format!("test_qaxon_direct_write_{}", std::process::id());
        let pubsub = Arc::new(LocalPubSub::new(&name, 8, 64, false).unwrap());
        let payload: Vec<u8> = (0..150).map(|i| (i % 251) as u8).collect();
        let mut write = pubsub.begin_write(payload.len()).unwrap();
        assert_eq!(write.fragment_count(), 3);
        let mut offset = 0usize;
        for index in 0..write.fragment_count() {
            let fragment = write.fragment_mut(index).unwrap();
            fragment.copy_from_slice(&payload[offset..offset + fragment.len()]);
            offset += fragment.len();
        }
        assert_eq!(offset, payload.len());
        assert_eq!(write.commit(), 0);

        let mut out = vec![0u8; 192];
        let n = pubsub.receive(0, &mut out).unwrap();
        assert_eq!(n, payload.len());
        assert_eq!(&out[..n], payload.as_slice());
    }

    #[test]
    fn test_wait_for_space_tracks_reader_progress() {
        let name = format!("test_qaxon_backpressure_{}", std::process::id());
        let pubsub = Arc::new(LocalPubSub::new(&name, 4, 64, false).unwrap());
        for value in 0..5u8 {
            pubsub.publish(&[value]).unwrap();
        }
        let mut out = [0u8; 64];
        pubsub.receive(0, &mut out).unwrap();

        // One reader consumed sequence 0 and five samples are in flight, so
        // the ring is full for a reliable publisher.
        // The fifth publish had already lapped sequence 0, so the read
        // resolves to sequence 1 and the consumer watermark is 2. One more
        // publish fills the four-slot window behind that reader.
        pubsub.publish(&[5]).unwrap();
        assert!(!pubsub.wait_for_space(1, Duration::from_millis(30)));

        for seq in 2..6 {
            pubsub.receive(seq, &mut out).unwrap();
        }
        assert!(pubsub.wait_for_space(1, Duration::from_millis(100)));
    }

    #[test]
    fn test_reliable_backpressure_waits_for_the_slowest_reader() {
        let name = format!("test_qaxon_multi_reader_{}", std::process::id());
        let publisher = LocalPubSub::new(&name, 4, 64, false).unwrap();
        let fast = LocalPubSub::create_or_open(&name, 4, 64, false).unwrap();
        let slow = LocalPubSub::create_or_open(&name, 4, 64, false).unwrap();
        assert!(fast.register_reader(0));
        assert!(slow.register_reader(0));

        for value in 0..5u8 {
            publisher.publish(&[value]).unwrap();
        }
        let mut out = [0u8; 64];
        for seq in 1..5 {
            fast.receive(seq, &mut out).unwrap();
        }
        slow.receive(1, &mut out).unwrap();
        publisher.publish(&[5]).unwrap();

        // The fast reader is already past the ring, but the slow reader still
        // needs sequence 2, so a reliable writer must wait.
        assert!(!publisher.wait_for_space(1, Duration::from_millis(30)));

        for seq in 2..6 {
            slow.receive(seq, &mut out).unwrap();
        }
        assert!(publisher.wait_for_space(1, Duration::from_millis(100)));
    }

    #[test]
    fn fresh_registered_reader_at_zero_still_applies_backpressure() {
        let name = format!("test_qaxon_fresh_reader_{}", std::process::id());
        let publisher = LocalPubSub::new(&name, 4, 64, false).unwrap();
        let reader = LocalPubSub::create_or_open(&name, 4, 64, false).unwrap();
        assert!(reader.register_reader(0));

        for seq in 0..4u8 {
            publisher.publish(&[seq]).unwrap();
        }
        assert!(
            !publisher.wait_for_space(1, Duration::from_millis(25)),
            "a reader that has not consumed its first sample is still live"
        );
        let mut out = [0u8; 64];
        reader.receive(0, &mut out).unwrap();
        assert!(publisher.wait_for_space(1, Duration::from_millis(100)));
    }

    #[test]
    fn test_subscription_reader_tokens_are_independent() {
        let name = format!("test_qaxon_reader_tokens_{}", std::process::id());
        let publisher = LocalPubSub::new(&name, 4, 64, false).unwrap();
        let reader = LocalPubSub::create_or_open(&name, 4, 64, false).unwrap();
        let token_a = reader.register_reader_token(0).unwrap();
        let token_b = reader.register_reader_token(0).unwrap();
        assert_ne!(token_a, token_b);

        for value in 0..5u8 {
            publisher.publish(&[value]).unwrap();
        }
        let mut out = [0u8; 64];
        for seq in 1..5 {
            reader.receive(seq, &mut out).unwrap();
        }
        reader.update_reader_token(token_a, 5);
        reader.receive(1, &mut out).unwrap();
        reader.update_reader_token(token_b, 2);
        publisher.publish(&[5]).unwrap();

        assert!(!publisher.wait_for_space(1, Duration::from_millis(30)));
        for seq in 2..6 {
            reader.receive(seq, &mut out).unwrap();
        }
        reader.update_reader_token(token_b, 6);
        assert!(publisher.wait_for_space(1, Duration::from_millis(100)));
        reader.unregister_reader_token(token_a);
        reader.unregister_reader_token(token_b);
    }

    #[test]
    fn test_write_parts_spanning_fragments() {
        let name = format!("test_qaxon_write_parts_{}", std::process::id());
        let pubsub = Arc::new(LocalPubSub::new(&name, 8, 64, false).unwrap());
        let header = b"AXSRV001-envelope-header";
        let payload: Vec<u8> = (0..150).map(|i| (i % 251) as u8).collect();
        assert_eq!(pubsub.publish_parts_shared(header, &payload).unwrap(), 0);

        let mut expected = header.to_vec();
        expected.extend_from_slice(&payload);
        let mut out = vec![0u8; expected.len()];
        let n = pubsub.receive(0, &mut out).unwrap();
        assert_eq!(n, expected.len());
        assert_eq!(&out[..n], expected.as_slice());
    }

    #[test]
    fn test_begin_write_is_invisible_until_commit() {
        let name = format!("test_qaxon_begin_invisible_{}", std::process::id());
        let pubsub = Arc::new(LocalPubSub::new(&name, 8, 64, false).unwrap());
        let mut write = pubsub.begin_write(10).unwrap();
        assert_eq!(write.fragment_count(), 1);
        assert!(write.fragment_mut(1).is_none());
        write
            .fragment_mut(0)
            .unwrap()
            .copy_from_slice(b"0123456789");

        let mut out = vec![0u8; 64];
        assert!(
            pubsub.receive(0, &mut out).is_err(),
            "reserved-but-uncommitted span must be invisible"
        );

        assert_eq!(write.commit(), 0);
        let n = pubsub.receive(0, &mut out).unwrap();
        assert_eq!(&out[..n], b"0123456789");
    }

    #[test]
    fn test_aborted_begin_write_does_not_block_later_publish() {
        let name = format!("test_qaxon_begin_abort_{}", std::process::id());
        let pubsub = Arc::new(LocalPubSub::new(&name, 8, 64, false).unwrap());
        let write = pubsub.begin_write(10).unwrap();
        drop(write);

        // The aborted reservation leaves a hole; a reader positioned before it
        // must resolve forward to the next published message.
        assert_eq!(pubsub.publish(b"next").unwrap(), 1);
        let mut out = vec![0u8; 64];
        let (start, n) = pubsub.receive_resolved(0, &mut out).unwrap();
        assert_eq!(start, 1, "the aborted sequence must be skipped");
        assert_eq!(&out[..n], b"next");
    }

    #[test]
    fn test_begin_write_rejects_oversized_span() {
        let name = format!("test_qaxon_begin_oversized_{}", std::process::id());
        let pubsub = Arc::new(LocalPubSub::new(&name, 2, 64, false).unwrap());
        assert!(pubsub.begin_write(2 * 64 + 1).is_err());
        assert!(pubsub.begin_write(2 * 64).is_ok());
    }

    #[test]
    fn test_begin_write_wraps_around_ring() {
        let name = format!("test_qaxon_begin_wrap_{}", std::process::id());
        let pubsub = Arc::new(LocalPubSub::new(&name, 4, 64, false).unwrap());
        let mut out = vec![0u8; 64];

        for index in 0..5u64 {
            let payload = format!("msg-{index}");
            let mut write = pubsub.begin_write(payload.len()).unwrap();
            write
                .fragment_mut(0)
                .unwrap()
                .copy_from_slice(payload.as_bytes());
            assert_eq!(write.commit(), index);

            let n = pubsub.receive(index, &mut out).unwrap();
            assert_eq!(&out[..n], payload.as_bytes());
        }
    }

    #[test]
    fn test_begin_write_keep_all_refuses_when_full() {
        let name = format!("test_qaxon_begin_keep_all_{}", std::process::id());
        let pubsub = Arc::new(LocalPubSub::new(&name, 1, 64, true).unwrap());

        let mut first = pubsub.begin_write(4).unwrap();
        first.fragment_mut(0).unwrap().copy_from_slice(b"full");
        assert_eq!(first.commit(), 0);
        assert!(
            pubsub.begin_write(4).is_err(),
            "KEEP_ALL ring must refuse a second span until the first is read"
        );

        let mut out = vec![0u8; 64];
        let n = pubsub.receive(0, &mut out).unwrap();
        assert_eq!(&out[..n], b"full");

        let mut second = pubsub.begin_write(4).unwrap();
        second.fragment_mut(0).unwrap().copy_from_slice(b"next");
        assert_eq!(second.commit(), 1);
    }

    #[test]
    fn test_concurrent_begin_writes_are_isolated() {
        let name = format!("test_qaxon_begin_concurrent_{}", std::process::id());
        let pubsub = Arc::new(LocalPubSub::new(&name, 1024, 256, false).unwrap());
        let mut writers = Vec::new();
        for writer_index in 0..4u8 {
            let pubsub = Arc::clone(&pubsub);
            writers.push(thread::spawn(move || {
                for message_index in 0..50u8 {
                    let value = writer_index * 50 + message_index;
                    let mut write = pubsub.begin_write(128).unwrap();
                    write.fragment_mut(0).unwrap().fill(value);
                    write.commit();
                }
            }));
        }
        for writer in writers {
            writer.join().unwrap();
        }

        let mut out = vec![0u8; 128];
        for seq in 0..200u64 {
            let n = pubsub.receive(seq, &mut out).unwrap();
            assert_eq!(n, out.len());
            assert!(
                out.iter().all(|byte| *byte == out[0]),
                "concurrent writes must not mix fragment contents"
            );
        }
    }

    #[test]
    fn test_stale_begin_write_is_not_committed() {
        let name = format!("test_qaxon_begin_stale_{}", std::process::id());
        let pubsub = Arc::new(LocalPubSub::new(&name, 4, 64, false).unwrap());
        let mut stale = pubsub.begin_write(8).unwrap();
        stale.fragment_mut(0).unwrap().fill(b'x');

        // A later reservation covers the whole ring and reuses slot zero.
        let filler = pubsub.begin_write(4 * 64).unwrap();
        assert!(stale.commit_if_current().is_none());
        drop(filler);

        let mut out = vec![0u8; 64];
        assert!(
            pubsub.receive(0, &mut out).is_err(),
            "a stale span must not be published"
        );
    }

    #[test]
    fn test_begin_write_commit_order_is_visible_to_reader() {
        let name = format!("test_qaxon_begin_order_{}", std::process::id());
        let pubsub = Arc::new(LocalPubSub::new(&name, 512, 64, false).unwrap());
        let writer_pubsub = Arc::clone(&pubsub);
        let writer = thread::spawn(move || {
            for message in 0..100u8 {
                let mut write = writer_pubsub.begin_write(200).unwrap();
                assert_eq!(write.fragment_count(), 4);
                for fragment in 0..write.fragment_count() {
                    write.fragment_mut(fragment).unwrap().fill(message);
                }
                write.commit();
            }
        });

        let mut out = vec![0u8; 200];
        let mut next_seq = 0u64;
        for message in 0..100u8 {
            loop {
                match pubsub.receive_resolved(next_seq, &mut out) {
                    Ok((start, len)) => {
                        assert_eq!(start, next_seq);
                        assert_eq!(len, out.len());
                        assert!(
                            out.iter().all(|byte| *byte == message),
                            "reader observed a partially committed span"
                        );
                        next_seq += 4;
                        break;
                    }
                    Err(_) => thread::yield_now(),
                }
            }
        }
        writer.join().unwrap();
    }

    #[test]
    fn test_file_backed_ring_roundtrip() {
        let dir = std::env::temp_dir().join(format!("qaxon_file_ring_{}", std::process::id()));
        let path = dir.join("qaxon_test_file_ring");
        let _ = std::fs::remove_dir_all(&dir);

        let slot_size = 64;
        let writer = RingBuffer::open_or_create_file_at(&path, 8, slot_size, false).unwrap();
        let data = vec![7u8; 100];
        let seq = writer.write(&data).unwrap();

        // A second endpoint must attach to the same file-backed ring.
        let reader = RingBuffer::open_or_create_file_at(&path, 8, slot_size, false).unwrap();
        let mut out = vec![0u8; 100];
        let n = reader.read(seq, &mut out).unwrap();
        assert_eq!(n, data.len());
        assert_eq!(&out[..n], &data[..]);

        drop(writer);
        drop(reader);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_create_or_open_prefers_existing_fallback_ring() {
        let name = format!("test_dispatch_file_{}", std::process::id());
        let Some(path) = fallback_ring_path(&name) else {
            return;
        };
        remove_ring_storage(&name);

        let slot_size = 64;
        let writer = RingBuffer::open_or_create_file_at(&path, 8, slot_size, false).unwrap();
        writer.write(b"file").unwrap();
        drop(writer);

        // A late endpoint must find the file-backed ring instead of creating
        // a fresh POSIX segment that would split the topic.
        let reader = RingBuffer::create_or_open(&name, 8, 64, false).unwrap();
        let mut out = [0u8; 16];
        let n = reader.read(0, &mut out).unwrap();
        assert_eq!(&out[..n], b"file");

        drop(reader);
        remove_ring_storage(&name);
    }

    #[test]
    fn test_shm_policy_thresholds() {
        let slot_limit = 8 * 1024 * 1024;
        let ring_limit = 32 * 1024 * 1024;
        assert_eq!(
            shm_policy_reason(8 * 1024 * 1024, 2, slot_limit, ring_limit),
            None
        );
        assert_eq!(
            shm_policy_reason(8 * 1024 * 1024 + 1, 2, slot_limit, ring_limit),
            Some(ShmPolicyReason::LargeSlot(8 * 1024 * 1024 + 1))
        );
        // A deep history with small slots must be caught by the total ring
        // budget.
        assert!(matches!(
            shm_policy_reason(64 * 1024, 1000, slot_limit, ring_limit),
            Some(ShmPolicyReason::LargeRing(_))
        ));
        assert_eq!(
            shm_policy_reason(64 * 1024 * 1024, 1000, usize::MAX, usize::MAX),
            None
        );
    }

    #[test]
    fn test_span_slot_count_rounds_up() {
        assert_eq!(span_slot_count(0, 64), 1);
        assert_eq!(span_slot_count(1, 64), 1);
        assert_eq!(span_slot_count(64, 64), 1);
        assert_eq!(span_slot_count(65, 64), 2);
        assert_eq!(span_slot_count(128, 64), 2);
        assert_eq!(span_slot_count(129, 64), 3);
    }

    #[test]
    fn test_publish_span_fragment_layout() {
        let buf = RingBuffer::create("test_qaxon_span_layout", 8, 64, false).unwrap();
        let data = vec![7u8; 100];
        let first = buf.write(&data).unwrap();
        assert_eq!(first, 0);

        // First slot stores the total length; continuation stores its fragment.
        assert_eq!(buf.load_slot_seq(0), 0);
        assert_eq!(buf.load_slot_len(0), 100);
        assert_eq!(buf.load_slot_seq(1), 0);
        assert_eq!(buf.load_slot_len(1), 36);
        assert_eq!(buf.load_slot_seq(2), 0, "unwritten slot stays zeroed");
    }

    #[test]
    fn test_resolve_start_and_next_seq() {
        let buf = RingBuffer::create("test_qaxon_resolve", 8, 64, false).unwrap();
        buf.write(&[1u8; 100]).unwrap();
        buf.write(&[2u8; 10]).unwrap();

        assert_eq!(buf.resolve_start(0), Some(0));
        assert_eq!(
            buf.resolve_start(1),
            Some(2),
            "continuation resolves forward"
        );
        assert_eq!(buf.span_end_from_before(0, buf.current_seq()), Some(2));
        assert_eq!(buf.next_seq_after(0), Ok(2));
        assert_eq!(buf.next_seq_after(2), Ok(3));
        assert_eq!(buf.newest_message_start(), 2);
        assert_eq!(buf.oldest_available_seq(), 0);
    }

    #[test]
    fn test_message_exceeds_ring_capacity() {
        let buf = RingBuffer::create("test_qaxon_oversize", 2, 64, false).unwrap();
        assert_eq!(buf.write(&[0u8; 129]), Err("message exceeds ring capacity"));
    }

    #[test]
    fn test_span_exactly_fills_ring() {
        let buf = RingBuffer::create("test_qaxon_span_exact_fit", 2, 64, false).unwrap();
        let data = vec![8u8; 128]; // exactly 2 slots of 64 bytes
        assert_eq!(buf.write(&data).unwrap(), 0);
        let mut out = vec![0u8; 192];
        let n = buf.read(0, &mut out).unwrap();
        assert_eq!(n, 128);
        assert_eq!(&out[..n], &data[..]);
    }

    #[test]
    fn test_keep_all_ring_rejects_span_that_does_not_fit() {
        let buf = RingBuffer::create("test_qaxon_keep_all_span", 2, 64, true).unwrap();
        buf.write(&[0u8; 100]).unwrap();
        assert_eq!(buf.write(b"one slot"), Err("ring buffer full"));
    }

    #[test]
    fn test_keep_all_span_that_fits() {
        let buf = RingBuffer::create("test_qaxon_keep_all_span_fits", 3, 64, true).unwrap();
        let first = vec![1u8; 100];
        let second = vec![2u8; 100];
        assert_eq!(buf.write(&first).unwrap(), 0);
        // The first span holds two of three slots; another span does not fit.
        assert_eq!(buf.write(&second), Err("ring buffer full"));

        let mut out = vec![0u8; 200];
        let n = buf.read(0, &mut out).unwrap();
        assert_eq!(n, 100);
        assert_eq!(&out[..n], &first[..]);

        // Consuming the first span frees its slots for the next span. A
        // two-slot span cannot start at slot 2 of a three-slot ring, so the
        // allocator jumps to the next physical boundary.
        assert_eq!(buf.write(&second).unwrap(), 3);
        let n = buf.read(3, &mut out).unwrap();
        assert_eq!(&out[..n], &second[..]);
    }

    #[test]
    fn test_keep_last_evicts_whole_span() {
        let buf = RingBuffer::create("test_qaxon_evict_span", 2, 64, false).unwrap();
        buf.write(&[0u8; 100]).unwrap();
        buf.write(b"next").unwrap();
        let read_idx = unsafe { (*buf.header).read_index.load(Ordering::Acquire) };
        assert_eq!(
            read_idx, 2,
            "read watermark must skip the whole evicted span"
        );
    }

    #[test]
    fn test_span_roundtrip_and_watermark() {
        let buf = RingBuffer::create("test_qaxon_span_read", 8, 64, false).unwrap();
        let data: Vec<u8> = (0..100).map(|i| (i % 251) as u8).collect();
        assert_eq!(buf.write(&data).unwrap(), 0);

        let mut out = vec![0u8; 200];
        let n = buf.read(0, &mut out).unwrap();
        assert_eq!(n, 100);
        assert_eq!(&out[..n], &data[..]);
        let read_idx = unsafe { (*buf.header).read_index.load(Ordering::Acquire) };
        assert_eq!(read_idx, 2, "watermark advances past the whole span");
    }

    #[test]
    fn test_multi_slot_span_jumps_instead_of_wrapping() {
        let buf = RingBuffer::create("test_qaxon_span_wrap", 3, 64, false).unwrap();
        let first: Vec<u8> = vec![1u8; 100];
        let second: Vec<u8> = vec![2u8; 100];
        buf.write(&first).unwrap(); // slots 0-1
        let mut out = vec![0u8; 200];
        buf.read(0, &mut out).unwrap(); // frees slots 0-1
                                        // A two-slot span cannot start at slot 2 of a three-slot ring, so the
                                        // allocator jumps to the next boundary to keep the record contiguous.
        assert_eq!(buf.write(&second).unwrap(), 3);
        let n = buf.read(3, &mut out).unwrap();
        assert_eq!(&out[..n], &second[..]);
    }

    #[test]
    fn test_span_read_rejects_small_buffer() {
        let buf = RingBuffer::create("test_qaxon_span_small", 8, 64, false).unwrap();
        buf.write(&[0u8; 100]).unwrap();
        let mut out = vec![0u8; 50];
        assert_eq!(buf.read(0, &mut out), Err("output buffer too small"));
    }

    #[test]
    fn test_span_detects_overwritten_fragment() {
        let buf = RingBuffer::create("test_qaxon_span_overwrite", 8, 64, false).unwrap();
        buf.write(&[5u8; 100]).unwrap();
        // Simulate a concurrent writer overwriting the continuation slot.
        buf.publish_fragment(1, 999, &[0u8; 36], 36);
        let mut out = vec![0u8; 200];
        assert_eq!(buf.read(0, &mut out), Err("slot overwritten"));
    }

    #[test]
    fn test_slot_data_size_and_oldest_resolve_to_start() {
        let buf = RingBuffer::create("test_qaxon_span_oldest", 3, 64, false).unwrap();
        buf.write(&[0u8; 100]).unwrap(); // seq 0, slots 0-1
        buf.write(b"b").unwrap(); // seq 2
        buf.write(b"c").unwrap(); // seq 3 -> overwrites slot 0
        assert_eq!(buf.oldest_available_seq(), 2);
        assert_eq!(buf.slot_data_size(2), Ok(1));
        assert_eq!(
            buf.slot_data_size(0),
            Ok(1),
            "an overwritten cursor resolves forward to the next message"
        );
        assert_eq!(buf.newest_message_start(), 3);
    }

    #[test]
    fn test_ring_buffer_wraparound() {
        let buf = RingBuffer::create("test_qaxon_wrap", 4, 64, false).unwrap();
        let mut out = vec![0u8; 64];

        // Fill buffer with 4 messages
        for i in 0..4 {
            let msg = format!("hello_{}", i);
            buf.write(msg.as_bytes()).unwrap();
        }
        // Consume first 4
        for i in 0..4 {
            let n = buf.read(i, &mut out).unwrap();
            assert_eq!(&out[..n], format!("hello_{}", i).as_bytes());
        }
        // Write 4 more (wrap around — reuses slots 0-3)
        for i in 4..8 {
            let msg = format!("hello_{}", i);
            buf.write(msg.as_bytes()).unwrap();
        }
        // Consume next 4 (wrapped)
        for i in 4..8 {
            let n = buf.read(i, &mut out).unwrap();
            assert_eq!(&out[..n], format!("hello_{}", i).as_bytes());
        }
    }

    #[test]
    fn test_ring_buffer_rejects_stale_wrapped_slot_before_publish() {
        let buf = RingBuffer::create("test_qaxon_stale_wrap", 1, 64, false).unwrap();
        assert_eq!(buf.write(b"old_clock").unwrap(), 0);

        unsafe {
            (*buf.header).write_index.fetch_add(1, Ordering::AcqRel);
        }

        let mut out = vec![0u8; 64];
        assert_eq!(buf.read(1, &mut out), Err("slot not yet written"));
        assert_eq!(buf.slot_data_size(1), Err("slot not yet written"));
    }

    #[test]
    fn test_write_does_not_regress_read_index_when_reader_is_ahead() {
        // A reader that consumed a slot reserved by a faster concurrent
        // writer can leave read_index ahead of a slower writer's reserved
        // write_idx. The overwrite fallback must not drag read_index
        // backwards in that case.
        let buf = RingBuffer::create("test_qaxon_read_ahead", 2, 64, false).unwrap();
        unsafe {
            (*buf.header).write_index.store(1, Ordering::Release);
            (*buf.header).read_index.store(2, Ordering::Release);
        }
        buf.write(b"slow writer").unwrap();
        let read_idx = unsafe { (*buf.header).read_index.load(Ordering::Acquire) };
        assert_eq!(read_idx, 2, "read_index must not move backwards");
    }

    #[test]
    fn test_keep_all_ring_refuses_when_full() {
        let buf = RingBuffer::create("test_qaxon_keep_all_full", 2, 64, true).unwrap();
        assert_eq!(buf.write(b"first").unwrap(), 0);
        assert_eq!(buf.write(b"second").unwrap(), 1);
        assert_eq!(buf.write(b"third"), Err("ring buffer full"));

        let mut out = vec![0u8; 64];
        let n = buf.read(0, &mut out).unwrap();
        assert_eq!(&out[..n], b"first");
        let n = buf.read(1, &mut out).unwrap();
        assert_eq!(&out[..n], b"second");

        // Once a reader frees a slot, writes are accepted again.
        assert_eq!(buf.write(b"third").unwrap(), 2);
        let n = buf.read(2, &mut out).unwrap();
        assert_eq!(&out[..n], b"third");
    }

    #[test]
    fn test_ring_buffer_empty_read() {
        let buf = RingBuffer::create("test_qaxon_empty", 4, 64, false).unwrap();
        let mut out = vec![0u8; 64];
        let result = buf.read(0, &mut out);
        assert!(result.is_err());
    }

    #[test]
    fn test_ring_buffer_concurrent() {
        // Use 128 slots to prevent producer from overwriting unconsumed messages
        let buf = Arc::new(RingBuffer::create("test_qaxon_conc", 128, 256, false).unwrap());
        let buf_w = Arc::clone(&buf);
        let buf_r = Arc::clone(&buf);

        let producer = thread::spawn(move || {
            for i in 0..100 {
                let msg = format!("msg_{}", i);
                loop {
                    if buf_w.write(msg.as_bytes()).is_ok() {
                        break;
                    }
                    thread::yield_now();
                }
            }
        });

        let consumer = thread::spawn(move || {
            let mut out = vec![0u8; 256];
            let mut next_seq = 0;
            for _ in 0..100 {
                loop {
                    if let Ok(n) = buf_r.read(next_seq, &mut out) {
                        let expected = format!("msg_{}", next_seq);
                        assert_eq!(&out[..n], expected.as_bytes());
                        next_seq += 1;
                        break;
                    }
                    thread::yield_now();
                }
            }
        });

        producer.join().unwrap();
        consumer.join().unwrap();
        // All messages received correctly despite wrap-around
    }

    #[test]
    fn test_localpubsub_single_message() {
        let pubsub = LocalPubSub::new("test_lps_1", 8, 256, false).unwrap();

        let data = b"hello world";
        pubsub.publish(data).unwrap();

        let mut out = vec![0u8; 256];
        let n = pubsub.receive(0, &mut out).unwrap();
        assert_eq!(&out[..n], data);
    }

    #[test]
    fn test_localpubsub_multiple_messages() {
        let pubsub = LocalPubSub::new("test_lps_2", 8, 256, false).unwrap();

        for i in 0..5 {
            let msg = format!("msg_{}", i);
            pubsub.publish(msg.as_bytes()).unwrap();
        }

        for i in 0..5 {
            let expected = format!("msg_{}", i);
            let mut out = vec![0u8; 256];
            let n = pubsub.receive(i, &mut out).unwrap();
            assert_eq!(&out[..n], expected.as_bytes());
        }
    }

    #[test]
    fn test_localpubsub_eventfd_valid() {
        let pubsub = LocalPubSub::new("test_lps_3", 8, 256, false).unwrap();
        // Eventfd should be a valid fd
        assert!(pubsub.event_fd() >= 0);
        pubsub.publish(b"test").unwrap();
    }

    #[test]
    fn test_localpubsub_span_roundtrip() {
        let pubsub = LocalPubSub::new("test_lps_span", 8, 64, false).unwrap();
        let data = vec![3u8; 100];
        assert_eq!(pubsub.publish(&data).unwrap(), 0);
        assert_eq!(pubsub.message_size(0), Ok(100));
        assert_eq!(pubsub.next_seq_after(0), Ok(2));

        let mut out = vec![0u8; 200];
        let n = pubsub.receive(0, &mut out).unwrap();
        assert_eq!(&out[..n], &data[..]);
    }

    #[test]
    fn test_take_loaned_accepts_contiguous_span() {
        let pubsub = LocalPubSub::new("test_lps_loan_span", 8, 64, false).unwrap();
        pubsub.publish(&[1u8; 100]).unwrap();
        let (ptr, len) = pubsub.take_loaned(0).expect("span is contiguous");
        assert_eq!(len, 100);
        let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
        assert!(bytes.iter().all(|byte| *byte == 1));
    }

    #[test]
    fn test_loaned_message_roundtrip() {
        let pubsub = LocalPubSub::new("test_loaned", 8, 256, false).unwrap();
        let (ptr, _size) = pubsub.borrow_buffer(64).unwrap();
        unsafe {
            std::ptr::copy_nonoverlapping(b"hello loaned".as_ptr(), ptr, 12);
        }
        pubsub.commit_buffer(ptr, 12, 0);
        let (rptr, rsize) = pubsub.take_loaned(0).unwrap();
        assert_eq!(rsize, 12);
        let data = unsafe { std::slice::from_raw_parts(rptr, rsize) };
        assert_eq!(data, b"hello loaned");
        pubsub.return_loaned(rptr, rsize);
    }

    fn cleanup_shm(name: &str) {
        remove_ring_storage(name);
    }

    #[test]
    fn test_create_or_open_roundtrip() {
        let name = "test_create_or_open_qaxon";
        cleanup_shm(name);
        // Ensure no stale segment from a prior test that might have used the
        // same name via the O_EXCL race path
        if let Err(e) = RingBuffer::create_or_open(name, 4, 64, false) {
            panic!("first create_or_open failed: {}", e);
        }
        let created = RingBuffer::create_or_open(name, 4, 64, false).unwrap();
        assert_eq!(created.current_seq(), 0);

        let opened = RingBuffer::create_or_open(name, 4, 64, false).unwrap();
        assert_eq!(opened.current_seq(), 0);

        created.write(b"cross-process data").unwrap();
        let mut out = vec![0u8; 64];
        let n = opened.read(0, &mut out).unwrap();
        assert_eq!(&out[..n], b"cross-process data");
    }

    #[test]
    fn test_generation_hides_stale_transient_local_data() {
        let name = "test_generation_stale_qaxon";
        cleanup_shm(name);

        // Generation 1: a publisher writes retained frames, then "dies". We
        // keep the segment mapped-but-unlinked to mimic an orphaned SHM ring
        // left behind by a killed process (Ctrl-C on a relaunched sim).
        let gen1 = RingBuffer::create_or_open(name, 4, 64, false).unwrap();
        gen1.write(b"old-frame-0").unwrap();
        gen1.write(b"old-frame-1").unwrap();
        let stale_write_idx = gen1.current_seq();
        assert_eq!(stale_write_idx, 2);
        drop(gen1); // segment persists (not unlinked)

        // Generation 2: a new publisher re-opens the SAME orphaned segment.
        let gen2 = RingBuffer::create_or_open(name, 4, 64, false).unwrap();
        assert_eq!(
            gen2.current_seq(),
            stale_write_idx,
            "reused segment keeps the previous run's write index"
        );
        // The stale frames are still physically readable — this is the bug
        // that a late TRANSIENT_LOCAL subscriber would surface.
        let mut out = vec![0u8; 64];
        assert!(
            gen2.read(0, &mut out).is_ok(),
            "previous-run frame still present in the reused ring"
        );

        gen2.mark_generation();
        assert_eq!(gen2.generation_start(), stale_write_idx);

        // A TRANSIENT_LOCAL subscriber floors its start at the generation, so
        // it skips every frame from the previous run.
        let sub_start = gen2.oldest_available_seq().max(gen2.generation_start());
        assert_eq!(
            sub_start, stale_write_idx,
            "subscriber skips all stale frames"
        );
        assert!(
            gen2.read(sub_start, &mut out).is_err(),
            "nothing to deliver until the new generation publishes"
        );

        // Once the new publisher writes, the subscriber sees only fresh data.
        gen2.write(b"new-frame").unwrap();
        let n = gen2.read(sub_start, &mut out).unwrap();
        assert_eq!(&out[..n], b"new-frame");

        cleanup_shm(name);
    }

    #[test]
    fn test_create_or_open_keeps_existing_smaller_depth() {
        let name = "test_create_or_open_smaller_depth_qaxon";
        cleanup_shm(name);

        let publisher_ring = RingBuffer::create_or_open(name, 7, 64, false).unwrap();
        publisher_ring.write(b"publisher data").unwrap();

        let subscriber_ring = RingBuffer::create_or_open(name, 10, 64, false).unwrap();
        assert_eq!(subscriber_ring.current_seq(), 1);

        let mut out = vec![0u8; 64];
        let n = subscriber_ring.read(0, &mut out).unwrap();
        assert_eq!(&out[..n], b"publisher data");

        cleanup_shm(name);
    }

    #[test]
    fn test_create_or_open_concurrent_creators() {
        let name = "test_create_or_open_concurrent_qaxon";
        cleanup_shm(name);

        let workers = 16;
        let barrier = Arc::new(std::sync::Barrier::new(workers));
        let mut handles = Vec::new();
        for _ in 0..workers {
            let barrier = barrier.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                RingBuffer::create_or_open(name, 8, 64, false)
                    .map(|ring| ring.current_seq())
                    .map_err(|e| e.to_string())
            }));
        }

        for handle in handles {
            assert_eq!(handle.join().unwrap().unwrap(), 0);
        }

        cleanup_shm(name);
    }

    #[test]
    fn test_ring_buffer_multi_producer() {
        let name = "test_multi_prod_qaxon";
        cleanup_shm(name);
        let buf = Arc::new(RingBuffer::create(name, 512, 256, false).unwrap());

        let buf1 = Arc::clone(&buf);
        let buf2 = Arc::clone(&buf);

        let h1 = std::thread::spawn(move || {
            for i in 0..200 {
                let msg = format!("p1_msg_{}", i);
                loop {
                    if buf1.write(msg.as_bytes()).is_ok() {
                        break;
                    }
                    std::thread::yield_now();
                }
            }
        });

        let h2 = std::thread::spawn(move || {
            for i in 0..200 {
                let msg = format!("p2_msg_{}", i);
                loop {
                    if buf2.write(msg.as_bytes()).is_ok() {
                        break;
                    }
                    std::thread::yield_now();
                }
            }
        });

        h1.join().unwrap();
        h2.join().unwrap();

        // Read all messages back — check for corruption
        let mut out = vec![0u8; 256];
        let mut count = 0u64;
        while let Ok(n) = buf.read(count, &mut out) {
            let msg = String::from_utf8_lossy(&out[..n]);
            assert!(msg.starts_with("p1_msg_") || msg.starts_with("p2_msg_"));
            count += 1;
        }
        assert_eq!(count, 400);
    }

    #[test]
    fn test_create_or_open_shared_memory() {
        let name = "test_shm_shared_qaxon";
        cleanup_shm(name);
        let a = RingBuffer::create_or_open(name, 8, 256, false).unwrap();
        a.write(b"msg_from_a").unwrap();

        let b = RingBuffer::create_or_open(name, 8, 256, false).unwrap();
        let mut out = vec![0u8; 256];
        let n = b.read(0, &mut out).unwrap();
        assert_eq!(&out[..n], b"msg_from_a");
    }

    #[test]
    fn same_process_channel_handles_share_one_eventfd() {
        let name = format!("test_evtfd_dup_{}", std::process::id());
        cleanup_shm(&name);
        let a = LocalPubSub::create_or_open(&name, 8, 64, false).unwrap();
        let b = LocalPubSub::create_or_open(&name, 8, 64, false).unwrap();
        let a_fd = a.event_fd();
        let b_fd = b.event_fd();
        assert_ne!(a_fd, b_fd, "each handle keeps its own descriptor number");
        let ret = unsafe {
            libc::write(
                a_fd,
                &1u64 as *const u64 as *const libc::c_void,
                std::mem::size_of::<u64>(),
            )
        };
        assert_eq!(ret, 8);
        let mut value = 0u64;
        let n = unsafe {
            libc::read(
                b_fd,
                &mut value as *mut u64 as *mut libc::c_void,
                std::mem::size_of::<u64>(),
            )
        };
        assert_eq!(n, 8, "a second handle must wake on the owner's eventfd");
        assert_eq!(value, 1);
        drop(a);
        drop(b);
        cleanup_shm(&name);
    }

    #[test]
    fn test_default_shm_limits_scale_with_dev_shm() {
        let slot_8m = DEFAULT_SHM_MAX_SLOT_MB * 1024 * 1024;
        let ring_32m = DEFAULT_SHM_MAX_RING_MB * 1024 * 1024;
        assert_eq!(shm_limits_for(Some(64 * 1024 * 1024)), (slot_8m, ring_32m));
        assert_eq!(shm_limits_for(None), (slot_8m, ring_32m));
        assert_eq!(
            shm_limits_for(Some(4 * 1024 * 1024 * 1024)),
            (usize::MAX, usize::MAX)
        );
    }

    #[test]
    fn test_shm_payload_encryption_roundtrip_and_tamper_detection() {
        let name = format!("qaxon_enc_roundtrip_{}", std::process::id());
        cleanup_shm(&name);
        let pubsub = LocalPubSub::new_with_creator(
            &name,
            8,
            64,
            false,
            Some(("/talker/secret", AclDirection::Publish)),
        )
        .unwrap();
        assert!(
            pubsub.is_encrypted(),
            "SHM encryption is enabled by default"
        );
        assert_eq!(pubsub.creator_enclave(), "/talker/secret");
        assert_eq!(pubsub.creator_direction(), Some(AclDirection::Publish));
        {
            let header = unsafe { &*pubsub.ring_buf.header };
            assert!(!header
                .creator_cipher
                .windows(b"/talker/secret".len())
                .any(|window| window == b"/talker/secret"));
            assert_ne!(header.creator_tag, [0u8; 16]);
        }
        let saved_creator_tag = unsafe { (*pubsub.ring_buf.header).creator_tag };
        unsafe {
            (*pubsub.ring_buf.header).creator_tag[0] ^= 0x01;
        }
        assert_eq!(pubsub.creator_enclave(), "");
        assert_eq!(pubsub.creator_direction(), None);
        unsafe {
            (*pubsub.ring_buf.header).creator_tag = saved_creator_tag;
        }
        assert_eq!(pubsub.creator_enclave(), "/talker/secret");

        let payload: Vec<u8> = (0..200u16).map(|i| ((i * 37 + 11) % 251) as u8).collect();
        let source_qos = SourceQos {
            tag: crate::types::SOURCE_QOS_VALID | 1,
            deadline_ns: 123_456_789,
            lifespan_ns: 987_654_321,
            lease_ns: 555_555_555,
        };
        let source_gid = [0xA5u8; 16];
        let seq = pubsub
            .publish_with_gid_and_source(&payload, source_gid, Some(source_qos))
            .unwrap();
        assert_eq!(seq, 0);
        {
            let meta = unsafe { &*pubsub.ring_buf.meta };
            assert_ne!(
                meta.meta1.load(Ordering::Acquire),
                source_qos.deadline_ns,
                "source QoS metadata must be encrypted"
            );
            assert_ne!(
                meta.meta4.load(Ordering::Acquire),
                u64::from_le_bytes(source_gid[..8].try_into().unwrap()),
                "publisher GID metadata must be encrypted"
            );
            assert_ne!(meta.meta_nonce_lo.load(Ordering::Acquire), 0);
            assert_ne!(meta.meta_tag_lo.load(Ordering::Acquire), 0);
        }
        assert_eq!(pubsub.ring_buf.source_qos_at(seq), Some(source_qos));
        assert_eq!(pubsub.ring_buf.source_gid_at(seq), Some(source_gid));
        let continuation = pubsub.ring_buf.open_slot_meta(seq + 1).unwrap();
        assert_eq!(continuation[1], source_qos.deadline_ns);
        assert_eq!(
            continuation[4],
            u64::from_le_bytes(source_gid[..8].try_into().unwrap())
        );
        let saved_meta4 = {
            let meta = unsafe { &*pubsub.ring_buf.meta };
            meta.meta4.swap(0xdead_beef_cafe_f00d, Ordering::AcqRel)
        };
        assert_eq!(pubsub.ring_buf.source_qos_at(seq), None);
        assert_eq!(pubsub.ring_buf.source_gid_at(seq), None);
        assert_eq!(pubsub.ring_buf.slot_publish_ts(seq), None);
        unsafe {
            (*pubsub.ring_buf.meta)
                .meta4
                .store(saved_meta4, Ordering::Release);
        }
        assert_eq!(pubsub.ring_buf.source_qos_at(seq), Some(source_qos));
        assert_eq!(pubsub.ring_buf.source_gid_at(seq), Some(source_gid));

        let total = pubsub.message_size(seq).unwrap();
        assert_eq!(total, payload.len());
        let raw =
            unsafe { std::slice::from_raw_parts(pubsub.ring_buf.slot_base(seq), payload.len()) };
        assert!(
            !raw.windows(16).any(|window| window == &payload[..16]),
            "plaintext must not be stored in the shared ring"
        );
        assert_eq!(
            pubsub.receive_view_resolved(seq).unwrap_err(),
            "slot is encrypted",
            "direct zero-copy views must reject encrypted slots"
        );

        let mut out = vec![0u8; payload.len()];
        let (_, n) = pubsub.receive_peek_resolved(seq, &mut out).unwrap();
        assert_eq!(n, payload.len());
        assert_eq!(out, payload);

        let mut header = [0u8; 4];
        let mut rest = vec![0u8; payload.len() - 4];
        let (_, _, payload_len) = pubsub
            .read_payload_resolved(seq, 4, &mut header, &mut rest)
            .unwrap();
        assert_eq!(&header, &payload[..4]);
        assert_eq!(payload_len, payload.len() - 4);
        assert_eq!(&rest[..payload_len], &payload[4..]);

        // Flip one ciphertext byte in the mapped payload; AEAD must reject it.
        unsafe {
            let base = pubsub.ring_buf.slot_base(seq);
            *base ^= 0x80;
        }
        let mut tampered = vec![0u8; payload.len()];
        assert_eq!(
            pubsub
                .receive_peek_resolved(seq, &mut tampered)
                .unwrap_err(),
            "slot authentication failed"
        );
        cleanup_shm(&name);
    }

    #[test]
    fn test_shm_encryption_loans_borrow_and_fresh_rings() {
        let name = format!("qaxon_enc_loans_{}", std::process::id());
        cleanup_shm(&name);
        let pubsub = LocalPubSub::new(&name, 8, 64, false).unwrap();
        let payload = b"encrypted-loan-payload";
        let seq = pubsub.publish(payload).unwrap();
        let (ptr, size) = pubsub.take_loaned(seq).expect("take loan");
        assert_eq!(size, payload.len());
        let decoded = unsafe { std::slice::from_raw_parts(ptr, size) };
        assert_eq!(decoded, payload);
        pubsub.return_loaned(ptr, size);

        // borrow_buffer / commit_buffer seals in place.
        let next_seq = pubsub.next_seq_for_read(seq, payload.len());
        let (write_ptr, cap) = pubsub.borrow_buffer(32).expect("borrow buffer");
        assert!(cap >= 32);
        let borrow_data = b"borrowed-secret-data";
        assert!(borrow_data.len() <= cap);
        unsafe {
            std::ptr::copy_nonoverlapping(borrow_data.as_ptr(), write_ptr, borrow_data.len());
        }
        assert!(pubsub.commit_buffer(write_ptr, borrow_data.len(), 0));
        let mut out = vec![0u8; borrow_data.len()];
        let n = pubsub.receive(next_seq, &mut out).unwrap();
        assert_eq!(&out[..n], borrow_data);
        let raw = unsafe {
            std::slice::from_raw_parts(pubsub.ring_buf.slot_base(next_seq), borrow_data.len())
        };
        assert!(
            raw != borrow_data,
            "committed loan payload must be encrypted"
        );

        // A ring with a mismatched key id is rejected without being unlinked.
        let mismatch = format!("qaxon_enc_mismatch_{}", std::process::id());
        cleanup_shm(&mismatch);
        let ring = LocalPubSub::new(&mismatch, 4, 64, false).unwrap();
        ring.publish(b"x").unwrap();
        unsafe {
            std::ptr::write_bytes(
                (*ring.ring_buf.header).encryption_key_id.as_mut_ptr(),
                0x5a,
                32,
            );
        }
        drop(ring);
        let err = match LocalPubSub::open_existing(&mismatch, false) {
            Ok(_) => panic!("mismatched key ring must be rejected"),
            Err(error) => error,
        };
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert!(
            test_ring_storage_exists(&mismatch),
            "an encryption mismatch must not unlink a live ring"
        );
        cleanup_shm(&mismatch);

        // A legacy untagged (unencrypted) ring is rejected while encryption is on.
        let legacy = format!("qaxon_enc_legacy_{}", std::process::id());
        cleanup_shm(&legacy);
        let ring = LocalPubSub::new(&legacy, 4, 64, false).unwrap();
        unsafe {
            std::ptr::write_bytes(
                (*ring.ring_buf.header).encryption_key_id.as_mut_ptr(),
                0,
                32,
            );
        }
        drop(ring);
        let err = match LocalPubSub::open_existing(&legacy, false) {
            Ok(_) => panic!("unencrypted legacy ring must be rejected"),
            Err(error) => error,
        };
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert!(test_ring_storage_exists(&legacy));
        cleanup_shm(&legacy);
        cleanup_shm(&name);
    }

    #[test]
    fn ring_layout_version_requires_current_v8_and_rejects_older_or_newer_peers() {
        assert_eq!(crate::types::RING_LAYOUT_VERSION, 8);
        for wrong in [7u32, 9u32] {
            let name = format!("test_layout_v{}_{}", wrong, std::process::id());
            cleanup_shm(&name);
            let ring = LocalPubSub::new(&name, 4, 64, false).unwrap();
            unsafe {
                (*ring.ring_buf.header)
                    .layout_version
                    .store(wrong, Ordering::Release);
            }
            drop(ring);
            let error = match LocalPubSub::open_existing(&name, false) {
                Ok(_) => panic!("SHM ring with layout version {wrong} must be rejected"),
                Err(error) => error,
            };
            assert_eq!(error.kind(), ErrorKind::InvalidData);
            assert!(test_ring_storage_exists(&name));
            cleanup_shm(&name);
        }
    }

    fn test_ring_storage_exists(name: &str) -> bool {
        shm_ring_exists(name) || fallback_ring_path(name).is_some_and(|path| path.exists())
    }
}
