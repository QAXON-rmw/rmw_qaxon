use nix::fcntl::{fallocate, FallocateFlags, OFlag};
use nix::sys::mman::{mmap, munmap, shm_open, shm_unlink, MapFlags, ProtFlags};
use nix::unistd::{close, ftruncate};
use std::collections::HashMap;
use std::ffi::CString;
use std::io::ErrorKind;
use std::mem::ManuallyDrop;
use std::num::NonZeroUsize;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const SHM_NAME: &str = "/qaxon_daemon";

/// Discovery SHM name; `QAXON_DAEMON_SHM` overrides the default.
pub fn shm_name() -> String {
    std::env::var("QAXON_DAEMON_SHM").unwrap_or_else(|_| SHM_NAME.to_string())
}

pub const MAGIC: u32 = 0x41584441;
pub const MAX_NODES: usize = 256;
pub const MAX_TOPICS_PER_NODE: usize = 256;
pub const MAX_MATCHES: usize = 1024;
pub const MAX_TOPIC_NAME_LEN: usize = 128;
pub const MAX_TOPIC_TYPE_LEN: usize = 128;
pub const MAX_ENCLAVE_LEN: usize = 256;
pub const MAX_NODE_NAME_LEN: usize = 128;
pub const MAX_NODE_NS_LEN: usize = 128;
pub const MAX_QUIC_ADDRS: usize = 8;
/// Per-endpoint DDS metadata propagated through daemon SHM/topic entries and
/// graph sync. Fixed-size inline storage keeps `TopicEntry` trivially copyable.
pub const MAX_DDS_PARTITIONS: usize = 16;
pub const MAX_DDS_PARTITIONS_LEN: usize = 256;
pub const MAX_DDS_DATA_TAGS: usize = 32;
pub const MAX_DDS_DATA_TAGS_LEN: usize = 512;

/// Process-wide lock serializing daemon threads that mutate the shared node
/// table. The table's fields (counts, matches, addresses) are not individually
/// atomic, so concurrent daemon-side mutations must be serialized within a
/// process. Cross-process access remains coordinated by the per-entry
/// `state`/`response_gen` atomics.
static NODE_TABLE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

/// Return the process-wide node-table mutation lock. Poisoning is ignored so a
/// panic in one daemon thread does not permanently wedge discovery.
pub fn node_table_lock() -> &'static Mutex<()> {
    NODE_TABLE_LOCK.get_or_init(|| Mutex::new(()))
}

/// Acquire the node-table mutation lock, recovering from poisoning.
pub fn lock_node_table() -> std::sync::MutexGuard<'static, ()> {
    node_table_lock().lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SlotState {
    Empty = 0,
    Pending = 1,
    Active = 2,
    Leaving = 3,
    Claiming = 4,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct TopicEntry {
    pub hash: u64,
    pub type_hash: u64,
    pub qos_reliability: u8,
    pub qos_durability: u8,
    pub qos_history_kind: u8,
    pub qos_history_depth: i32,
    pub qos_deadline_sec: u32,
    pub qos_deadline_nsec: u32,
    pub qos_lifespan_sec: u32,
    pub qos_lifespan_nsec: u32,
    pub qos_liveliness: u8,
    pub qos_liveliness_lease_sec: u32,
    pub qos_liveliness_lease_nsec: u32,
    pub topic_name: [u8; MAX_TOPIC_NAME_LEN],
    pub topic_type: [u8; MAX_TOPIC_TYPE_LEN],
    pub node_name: [u8; MAX_NODE_NAME_LEN],
    pub node_namespace: [u8; MAX_NODE_NS_LEN],
    /// Endpoint GID reported by topic info introspection.
    pub gid: [u8; 16],
    /// Length in bytes of the encoded DDS partition list (0 = default `""`).
    pub dds_partitions_len: u16,
    /// Length-prefixed UTF-8 DDS partition names configured for this endpoint.
    pub dds_partitions: [u8; MAX_DDS_PARTITIONS_LEN],
    /// Length in bytes of the encoded static DDS data-tag map.
    pub dds_data_tags_len: u16,
    /// Length-prefixed UTF-8 `(name, value)` static DDS data tags.
    pub dds_data_tags: [u8; MAX_DDS_DATA_TAGS_LEN],
}

impl Default for TopicEntry {
    fn default() -> Self {
        Self {
            hash: 0,
            type_hash: 0,
            qos_reliability: 0,
            qos_durability: 0,
            qos_history_kind: 0,
            qos_history_depth: 0,
            qos_deadline_sec: 0,
            qos_deadline_nsec: 0,
            qos_lifespan_sec: 0,
            qos_lifespan_nsec: 0,
            qos_liveliness: 0,
            qos_liveliness_lease_sec: 0,
            qos_liveliness_lease_nsec: 0,
            topic_name: [0u8; MAX_TOPIC_NAME_LEN],
            topic_type: [0u8; MAX_TOPIC_TYPE_LEN],
            node_name: [0u8; MAX_NODE_NAME_LEN],
            node_namespace: [0u8; MAX_NODE_NS_LEN],
            gid: [0u8; 16],
            dds_partitions_len: 0,
            dds_partitions: [0u8; MAX_DDS_PARTITIONS_LEN],
            dds_data_tags_len: 0,
            dds_data_tags: [0u8; MAX_DDS_DATA_TAGS_LEN],
        }
    }
}

impl TopicEntry {
    /// Store this endpoint's DDS partition list in canonical form. The DDS
    /// default partition (`""`) is encoded as an empty payload.
    pub fn set_dds_partitions(&mut self, partitions: &[String]) -> Result<(), String> {
        let mut canonical: Vec<String> = if partitions.is_empty() {
            vec![String::new()]
        } else {
            partitions
                .iter()
                .map(|part| part.trim().to_string())
                .collect()
        };
        canonical.sort();
        canonical.dedup();
        if canonical.len() > MAX_DDS_PARTITIONS {
            return Err(format!(
                "endpoint DDS partition list exceeds {MAX_DDS_PARTITIONS} entries"
            ));
        }
        if canonical.len() == 1 && canonical[0].is_empty() {
            self.dds_partitions_len = 0;
            self.dds_partitions = [0u8; MAX_DDS_PARTITIONS_LEN];
            return Ok(());
        }
        let mut encoded = Vec::new();
        for part in &canonical {
            if part.len() > u16::MAX as usize
                || part.contains('\0')
                || part.chars().any(|c| c.is_control())
            {
                return Err("invalid DDS partition name in endpoint metadata".into());
            }
            encoded.extend_from_slice(&(part.len() as u16).to_le_bytes());
            encoded.extend_from_slice(part.as_bytes());
        }
        if encoded.len() > MAX_DDS_PARTITIONS_LEN {
            return Err(format!(
                "encoded DDS partition metadata exceeds {MAX_DDS_PARTITIONS_LEN} bytes"
            ));
        }
        self.dds_partitions = [0u8; MAX_DDS_PARTITIONS_LEN];
        self.dds_partitions[..encoded.len()].copy_from_slice(&encoded);
        self.dds_partitions_len = encoded.len() as u16;
        Ok(())
    }

    /// Decode this endpoint's DDS partition list. Missing/empty metadata maps
    /// to the DDS default partition `[""]`.
    pub fn dds_partition_list(&self) -> Vec<String> {
        let len = (self.dds_partitions_len as usize).min(MAX_DDS_PARTITIONS_LEN);
        if len == 0 {
            return vec![String::new()];
        }
        let mut out = Vec::new();
        let mut off = 0usize;
        while off + 2 <= len {
            let part_len =
                u16::from_le_bytes([self.dds_partitions[off], self.dds_partitions[off + 1]])
                    as usize;
            off += 2;
            if part_len == 0 || off + part_len > len || out.len() >= MAX_DDS_PARTITIONS {
                return vec![String::new()];
            }
            let part = match std::str::from_utf8(&self.dds_partitions[off..off + part_len]) {
                Ok(part) => part.to_string(),
                Err(_) => return vec![String::new()],
            };
            out.push(part);
            off += part_len;
        }
        if off != len || out.is_empty() {
            return vec![String::new()];
        }
        out.sort();
        out.dedup();
        out
    }

    /// Store static endpoint DDS data tags in canonical (name-sorted) form.
    pub fn set_dds_data_tags(&mut self, tags: &HashMap<String, String>) -> Result<(), String> {
        if tags.len() > MAX_DDS_DATA_TAGS {
            return Err(format!(
                "endpoint DDS data tags exceed {MAX_DDS_DATA_TAGS} entries"
            ));
        }
        let mut entries: Vec<(&String, &String)> = tags.iter().collect();
        entries.sort_by(|left, right| left.0.cmp(right.0));
        let mut encoded = Vec::new();
        for (name, value) in entries {
            if name.is_empty()
                || value.is_empty()
                || name.len() > u16::MAX as usize
                || value.len() > u16::MAX as usize
                || name.contains('\0')
                || value.contains('\0')
            {
                return Err("invalid DDS data tag in endpoint metadata".into());
            }
            encoded.extend_from_slice(&(name.len() as u16).to_le_bytes());
            encoded.extend_from_slice(&(value.len() as u16).to_le_bytes());
            encoded.extend_from_slice(name.as_bytes());
            encoded.extend_from_slice(value.as_bytes());
        }
        if encoded.len() > MAX_DDS_DATA_TAGS_LEN {
            return Err(format!(
                "encoded DDS data-tag metadata exceeds {MAX_DDS_DATA_TAGS_LEN} bytes"
            ));
        }
        self.dds_data_tags = [0u8; MAX_DDS_DATA_TAGS_LEN];
        self.dds_data_tags[..encoded.len()].copy_from_slice(&encoded);
        self.dds_data_tags_len = encoded.len() as u16;
        Ok(())
    }

    /// Decode static endpoint DDS data tags. Malformed metadata yields an
    /// empty map so permission checks fail closed.
    pub fn dds_tag_map(&self) -> HashMap<String, String> {
        let mut result = HashMap::new();
        let len = (self.dds_data_tags_len as usize).min(MAX_DDS_DATA_TAGS_LEN);
        let mut off = 0usize;
        while off < len {
            if off + 4 > len {
                return HashMap::new();
            }
            let name_len =
                u16::from_le_bytes([self.dds_data_tags[off], self.dds_data_tags[off + 1]]) as usize;
            let value_len =
                u16::from_le_bytes([self.dds_data_tags[off + 2], self.dds_data_tags[off + 3]])
                    as usize;
            off += 4;
            if off + name_len + value_len > len || name_len == 0 || value_len == 0 {
                return HashMap::new();
            }
            let Ok(name) = std::str::from_utf8(&self.dds_data_tags[off..off + name_len]) else {
                return HashMap::new();
            };
            let Ok(value) = std::str::from_utf8(
                &self.dds_data_tags[off + name_len..off + name_len + value_len],
            ) else {
                return HashMap::new();
            };
            result.insert(name.to_string(), value.to_string());
            off += name_len + value_len;
            if result.len() > MAX_DDS_DATA_TAGS {
                return HashMap::new();
            }
        }
        if off != len {
            return HashMap::new();
        }
        result
    }

    pub fn clear_dds_metadata(&mut self) {
        self.dds_partitions_len = 0;
        self.dds_partitions = [0u8; MAX_DDS_PARTITIONS_LEN];
        self.dds_data_tags_len = 0;
        self.dds_data_tags = [0u8; MAX_DDS_DATA_TAGS_LEN];
    }
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct MatchEntry {
    pub node_id: u64,
    pub topic_hash: u64,
    pub port: u16,
    pub addr: [u8; 4],
}

#[repr(C)]
pub struct NodeTableEntry {
    pub state: AtomicU8,                       // 1 byte
    pub domain_id: u32,                        // 4 bytes
    pub pid: u32,                              // 4 bytes
    pub proc_starttime: u64, // 8 bytes: /proc/pid/stat field 22 (clock ticks since boot)
    pub pub_count: u32,      // 4 bytes
    pub sub_count: u32,      // 4 bytes
    pub quic_port: u16,      // 2 bytes
    pub match_count: u32,    // 4 bytes
    pub node_id: u64,        // 8 bytes
    pub response_gen: AtomicU64, // 8 bytes
    pub quic_addr_count: u32, // 4 bytes
    pub quic_addrs: [[u8; 4]; MAX_QUIC_ADDRS], // MAX_QUIC_ADDRS * 4 bytes
    pub daemon_origin: u64,  // 8 bytes: 0=local, non-zero=remote daemon_id
    pub last_seen_secs: u64, // 8 bytes: UNIX timestamp in seconds, set on sync for remote entries
    pub node_name: [u8; MAX_NODE_NAME_LEN],
    pub node_namespace: [u8; MAX_NODE_NS_LEN],
    pub node_enclave: [u8; MAX_ENCLAVE_LEN],
    pub published_topics: [TopicEntry; MAX_TOPICS_PER_NODE],
    pub subscribed_topics: [TopicEntry; MAX_TOPICS_PER_NODE],
    pub remote_matches: [MatchEntry; MAX_MATCHES],
    /// 0 for a primary node slot, otherwise the primary slot index + 1 when
    /// this slot holds additional published/subscribed topics for a node that
    /// exceeds [`MAX_TOPICS_PER_NODE`]. The slot inherited the primary's node
    /// identity, endpoints and liveness fields, so readers can scan the table
    /// for topics without treating it as a separate ROS node.
    pub overflow_of: u32,
}

impl NodeTableEntry {
    /// Zero this slot. Used when a restarted daemon reuses a discovery
    /// segment and must discard dead or remote (imported) entries while
    /// preserving live local sessions.
    pub fn clear(&mut self) {
        unsafe {
            std::ptr::write_bytes(self as *mut Self, 0, 1);
        }
    }

    pub fn inline_pub_count(&self) -> usize {
        (self.pub_count as usize).min(self.published_topics.len())
    }

    pub fn inline_sub_count(&self) -> usize {
        (self.sub_count as usize).min(self.subscribed_topics.len())
    }

    pub fn is_overflow(&self) -> bool {
        self.overflow_of != 0
    }
}

/// Return the primary slot followed by every active overflow slot owned by it.
///
/// A node whose topic list exceeds `MAX_TOPICS_PER_NODE` spills the remaining
/// entries into spare node-table slots. Ownership is checked against the
/// primary's identity fields so a stale overflow slot from a recycled slot can
/// never be confused with a live node.
pub fn node_owned_slot_indices(node_table: &[NodeTableEntry], primary: usize) -> Vec<usize> {
    let Some(primary_entry) = node_table.get(primary) else {
        return Vec::new();
    };
    let owner_tag = (primary + 1) as u32;
    let mut slots = Vec::with_capacity(1);
    slots.push(primary);
    for (idx, entry) in node_table.iter().enumerate() {
        if idx == primary {
            continue;
        }
        let state = entry.state.load(Ordering::Acquire);
        if entry.overflow_of == owner_tag
            && state != 0
            && state != SlotState::Leaving as u8
            && entry.node_id == primary_entry.node_id
            && entry.domain_id == primary_entry.domain_id
            && entry.daemon_origin == primary_entry.daemon_origin
            && entry.pid == primary_entry.pid
        {
            slots.push(idx);
        }
    }
    slots
}

/// Iterate every published topic entry owned by a primary node slot.
pub fn node_published_topics<'a>(
    node_table: &'a [NodeTableEntry],
    primary: usize,
) -> impl Iterator<Item = &'a TopicEntry> + 'a {
    node_owned_slot_indices(node_table, primary)
        .into_iter()
        .flat_map(move |slot| {
            let entry = &node_table[slot];
            entry.published_topics[..entry.inline_pub_count()].iter()
        })
}

/// Iterate every subscribed topic entry owned by a primary node slot.
pub fn node_subscribed_topics<'a>(
    node_table: &'a [NodeTableEntry],
    primary: usize,
) -> impl Iterator<Item = &'a TopicEntry> + 'a {
    node_owned_slot_indices(node_table, primary)
        .into_iter()
        .flat_map(move |slot| {
            let entry = &node_table[slot];
            entry.subscribed_topics[..entry.inline_sub_count()].iter()
        })
}

#[repr(C)]
pub struct ShmHeader {
    pub magic: u32,
    pub daemon_pid: u32,
    pub daemon_proc_starttime: u64,
    /// Stable identity of the daemon that owns this discovery segment. A
    /// replacement daemon keeps this value so peers, broker endpoints, and
    /// direct routes continue to refer to the same host.
    pub daemon_id: u64,
    pub generation: AtomicU64,
    pub max_nodes: u32,
    pub max_topics: u32,
    pub max_matches: u32,
    /// Size of one `NodeTableEntry` in bytes. This detects stale shared-memory
    /// segments created by a build with a different entry layout instead of
    /// interpreting the old table with new field offsets.
    pub entry_size: u32,
}

pub struct ShmDiscovery {
    fd: ManuallyDrop<OwnedFd>,
    header: NonNull<ShmHeader>,
    node_table: NonNull<NodeTableEntry>,
    size: usize,
}

fn shm_full_size(max_nodes: u32) -> usize {
    let header_size = std::mem::size_of::<ShmHeader>();
    let table_size = std::mem::size_of::<NodeTableEntry>() * (max_nodes as usize);
    let total = header_size + table_size;
    (total + 4095) & !4095
}

fn nix_to_io_error(e: nix::Error) -> std::io::Error {
    let kind = match e {
        nix::Error::ENOENT => std::io::ErrorKind::NotFound,
        nix::Error::EACCES | nix::Error::EPERM => std::io::ErrorKind::PermissionDenied,
        nix::Error::EEXIST => std::io::ErrorKind::AlreadyExists,
        nix::Error::ENOSPC => std::io::ErrorKind::StorageFull,
        _ => std::io::ErrorKind::Other,
    };
    std::io::Error::new(kind, e.to_string())
}

/// Return available bytes on the filesystem containing `path`, or `None` if
/// `statvfs` fails.
fn available_bytes(path: &Path) -> Option<usize> {
    let vfs = nix::sys::statvfs::statvfs(path).ok()?;
    let frag = vfs.fragment_size() as usize;
    let avail = vfs.blocks_available() as usize;
    frag.checked_mul(avail)
}

fn should_fallback(error: &std::io::Error) -> bool {
    error.kind() == ErrorKind::StorageFull
        || error.raw_os_error() == Some(libc::ENOSPC)
        || error.kind() == ErrorKind::NotFound
}

/// File used when the discovery registry does not fit in `/dev/shm`.
fn fallback_path(name: &str) -> Option<PathBuf> {
    let file = name.trim_start_matches('/');
    if file.is_empty() || file.contains('/') {
        return None;
    }
    crate::local::fallback_ring_dir().map(|dir| dir.join(file))
}

impl ShmDiscovery {
    pub fn create(name: &str, max_nodes: u32, _max_topics: u32) -> std::io::Result<Self> {
        let size = shm_full_size(max_nodes);
        match Self::create_shm(name, size, max_nodes) {
            Err(shm_error) if should_fallback(&shm_error) => {
                let Some(path) = fallback_path(name) else {
                    return Err(shm_error);
                };
                eprintln!(
                    "[rmw_qaxon] /dev/shm is too small for the {size} byte discovery \
                     registry ({shm_error}); using file-backed fallback {}",
                    path.display()
                );
                Self::create_file_at(&path, size, max_nodes).map_err(|file_error| {
                    std::io::Error::new(
                        file_error.kind(),
                        format!(
                            "{shm_error}; file-backed discovery fallback {} failed: {file_error}",
                            path.display()
                        ),
                    )
                })
            }
            result => result,
        }
    }

    fn create_shm(name: &str, size: usize, max_nodes: u32) -> std::io::Result<Self> {
        let cname = CString::new(name)
            .map_err(|_| std::io::Error::new(ErrorKind::InvalidInput, "null byte in SHM name"))?;
        let fd = shm_open(
            cname.as_c_str(),
            OFlag::O_CREAT | OFlag::O_RDWR | OFlag::O_EXCL,
            nix::sys::stat::Mode::S_IRWXU,
        )
        .map_err(nix_to_io_error)?;

        let result = (|| {
            // ftruncate on tmpfs overcommits; writing the zeroed table could
            // then die with SIGBUS. Check capacity and reserve pages first.
            if available_bytes(Path::new("/dev/shm")).is_some_and(|avail| avail < size) {
                return Err(std::io::Error::new(
                    ErrorKind::StorageFull,
                    "discovery registry does not fit in available /dev/shm",
                ));
            }
            ftruncate(&fd, size as i64).map_err(std::io::Error::from)?;
            fallocate(fd.as_raw_fd(), FallocateFlags::empty(), 0, size as i64)
                .map_err(std::io::Error::from)?;
            Self::create_from_fd(fd, max_nodes, size)
        })();

        if result.is_err() {
            // Do not leave a partially-created segment behind for the next
            // start to trip over.
            let _ = shm_unlink(cname.as_c_str());
        }
        result
    }

    fn create_file_at(path: &Path, size: usize, max_nodes: u32) -> std::io::Result<Self> {
        let parent = path.parent().unwrap_or_else(|| Path::new("/tmp"));
        std::fs::create_dir_all(parent)?;
        if available_bytes(parent).is_some_and(|avail| avail < size) {
            return Err(std::io::Error::new(
                ErrorKind::StorageFull,
                format!(
                    "discovery registry does not fit in available space under {}",
                    parent.display()
                ),
            ));
        }

        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        let fd: OwnedFd = file.into();
        let result = (|| {
            ftruncate(&fd, size as i64).map_err(std::io::Error::from)?;
            fallocate(fd.as_raw_fd(), FallocateFlags::empty(), 0, size as i64)
                .map_err(std::io::Error::from)?;
            Self::create_from_fd(fd, max_nodes, size)
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(path);
        }
        result
    }

    fn create_from_fd(fd: OwnedFd, max_nodes: u32, size: usize) -> std::io::Result<Self> {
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
        .map_err(|e| std::io::Error::other(e.to_string()))?;

        let header = NonNull::new(ptr.as_ptr() as *mut ShmHeader).unwrap();

        unsafe {
            let pid = std::process::id();
            header.as_ptr().write(ShmHeader {
                // Publish the magic value only after the node table has been
                // fully initialized. Clients treat MAGIC as "ready".
                magic: 0,
                daemon_pid: pid,
                daemon_proc_starttime: read_proc_starttime(pid).unwrap_or(0),
                daemon_id: 0,
                generation: AtomicU64::new(0),
                max_nodes,
                max_topics: MAX_TOPICS_PER_NODE as u32,
                max_matches: MAX_MATCHES as u32,
                entry_size: std::mem::size_of::<NodeTableEntry>() as u32,
            });
        }

        let node_table_ptr = unsafe { header.as_ptr().add(1) as *mut NodeTableEntry };
        let node_table = NonNull::new(node_table_ptr).unwrap();

        let table_bytes = (max_nodes as usize) * std::mem::size_of::<NodeTableEntry>();
        unsafe {
            std::ptr::write_bytes(node_table.as_ptr() as *mut u8, 0, table_bytes);
            std::sync::atomic::fence(Ordering::Release);
            (*header.as_ptr()).magic = MAGIC;
        }

        Ok(Self {
            fd: ManuallyDrop::new(fd),
            header,
            node_table,
            size,
        })
    }

    pub fn open(name: &str) -> std::io::Result<Self> {
        if let Some(path) = fallback_path(name) {
            if path.exists() {
                let file = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&path)?;
                let fd: OwnedFd = file.into();
                return Self::open_from_fd(fd);
            }
        }

        let cname = CString::new(name)
            .map_err(|_| std::io::Error::new(ErrorKind::InvalidInput, "null byte in SHM name"))?;
        let fd = shm_open(
            cname.as_c_str(),
            OFlag::O_RDWR,
            nix::sys::stat::Mode::empty(),
        )
        .map_err(nix_to_io_error)?;
        Self::open_from_fd(fd)
    }

    fn open_from_fd(fd: OwnedFd) -> std::io::Result<Self> {
        let hdr_size = std::mem::size_of::<ShmHeader>();
        let hdr_ptr = (unsafe {
            mmap(
                None,
                NonZeroUsize::new(hdr_size).unwrap(),
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_SHARED,
                &fd,
                0,
            )
        })
        .map_err(|e| std::io::Error::other(e.to_string()))?;

        let header = NonNull::new(hdr_ptr.as_ptr() as *mut ShmHeader).unwrap();
        if (unsafe { header.as_ref() }).magic != MAGIC {
            unsafe {
                let _ = munmap(std::ptr::NonNull::new(hdr_ptr.as_ptr()).unwrap(), hdr_size);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "bad magic",
            ));
        }

        let hdr = unsafe { header.as_ref() };
        let max_nodes = hdr.max_nodes;
        if max_nodes == 0 || max_nodes > 1024 {
            unsafe {
                let _ = munmap(std::ptr::NonNull::new(hdr_ptr.as_ptr()).unwrap(), hdr_size);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid max_nodes in header",
            ));
        }
        if hdr.max_topics != (MAX_TOPICS_PER_NODE as u32)
            || hdr.max_matches != (MAX_MATCHES as u32)
            || hdr.entry_size != std::mem::size_of::<NodeTableEntry>() as u32
        {
            unsafe {
                let _ = munmap(std::ptr::NonNull::new(hdr_ptr.as_ptr()).unwrap(), hdr_size);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "discovery SHM layout does not match this build",
            ));
        }
        let full_size = shm_full_size(max_nodes);

        unsafe {
            let _ = munmap(std::ptr::NonNull::new(hdr_ptr.as_ptr()).unwrap(), hdr_size);
        }

        let stat = nix::sys::stat::fstat(fd.as_raw_fd())
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        if stat.st_size < (full_size as i64) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "discovery SHM is smaller than expected for this build",
            ));
        }

        let ptr = (unsafe {
            mmap(
                None,
                NonZeroUsize::new(full_size).unwrap(),
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_SHARED,
                &fd,
                0,
            )
        })
        .map_err(|e| std::io::Error::other(e.to_string()))?;

        let header = NonNull::new(ptr.as_ptr() as *mut ShmHeader).unwrap();

        let node_table_ptr = unsafe { header.as_ptr().add(1) as *mut NodeTableEntry };
        let node_table = NonNull::new(node_table_ptr).unwrap();

        Ok(Self {
            fd: ManuallyDrop::new(fd),
            header,
            node_table,
            size: full_size,
        })
    }

    /// Take exclusive advisory ownership of this discovery segment for a
    /// daemon process lifetime.
    ///
    /// The lock is released automatically when the mapping fd closes on
    /// process exit, so a replacement daemon can always acquire it after a
    /// crash. Returns `false` when another live daemon already owns it.
    pub fn try_lock_daemon(&self) -> std::io::Result<bool> {
        let rc = unsafe { libc::flock(self.fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(true);
        }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
            return Ok(false);
        }
        Err(error)
    }

    pub fn destroy(name: &str) -> std::io::Result<()> {
        let mut removed = false;
        let mut first_error = None;

        if let Ok(cname) = CString::new(name) {
            match shm_unlink(cname.as_c_str()) {
                Ok(()) => removed = true,
                Err(nix::Error::ENOENT) => {}
                Err(e) => first_error = Some(std::io::Error::other(e.to_string())),
            }
        }

        if let Some(path) = fallback_path(name) {
            match std::fs::remove_file(&path) {
                Ok(()) => removed = true,
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => {
                    if first_error.is_none() {
                        first_error = Some(e);
                    }
                }
            }
        }

        if removed {
            Ok(())
        } else if let Some(error) = first_error {
            Err(error)
        } else {
            Err(std::io::Error::new(
                ErrorKind::NotFound,
                "discovery SHM does not exist",
            ))
        }
    }

    pub fn header(&self) -> &ShmHeader {
        unsafe { self.header.as_ref() }
    }

    /// Mutable header access for a daemon that is taking ownership of a
    /// segment left behind by a previous daemon.
    pub fn header_mut(&mut self) -> &mut ShmHeader {
        unsafe { self.header.as_mut() }
    }

    pub fn node_table(&self) -> &[NodeTableEntry] {
        let max = self.header().max_nodes as usize;
        unsafe { std::slice::from_raw_parts(self.node_table.as_ptr(), max) }
    }

    /// Mutable view of the shared-memory node table.
    ///
    /// # Safety contract (not enforced by the type system)
    /// The table lives in shared memory that other processes read and write
    /// concurrently; Rust aliasing rules cannot be upheld across processes
    /// anyway. Callers must only write to slots they own (claimed via
    /// [`claim_free_slot`](Self::claim_free_slot)) and use the `state` /
    /// `generation` atomics to publish changes.
    #[allow(clippy::mut_from_ref)]
    pub fn node_table_mut(&self) -> &mut [NodeTableEntry] {
        let max = self.header().max_nodes as usize;
        unsafe { std::slice::from_raw_parts_mut(self.node_table.as_ptr(), max) }
    }

    pub fn find_free_slot(&self) -> Option<usize> {
        self.node_table()
            .iter()
            .position(|e| e.state.load(Ordering::Acquire) == 0)
    }

    pub fn claim_free_slot(&self) -> Option<usize> {
        self.node_table()
            .iter()
            .enumerate()
            .find_map(|(idx, entry)| {
                entry
                    .state
                    .compare_exchange(
                        SlotState::Empty as u8,
                        SlotState::Claiming as u8,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .ok()
                    .map(|_| idx)
            })
    }

    pub fn find_slot_by_node_id(&self, node_id: u64) -> Option<usize> {
        self.node_table()
            .iter()
            .position(|e| e.state.load(Ordering::Acquire) != 0 && e.node_id == node_id)
    }
}

// SAFETY: ShmDiscovery only wraps mmap'd shared memory accessed via atomics.
// The raw pointers (NonNull) are valid for the lifetime of the struct and accessed
// with proper synchronization. It is safe to send and share across threads.
unsafe impl Send for ShmDiscovery {}
unsafe impl Sync for ShmDiscovery {}

impl Drop for ShmDiscovery {
    fn drop(&mut self) {
        unsafe {
            let _ = munmap(
                std::ptr::NonNull::new(self.header.as_ptr() as *mut libc::c_void).unwrap(),
                self.size,
            );
        }
        let _ = close(self.fd.as_raw_fd());
    }
}

pub fn futex_wake(addr: &AtomicU64) {
    let ptr = addr as *const AtomicU64 as *const u32;
    unsafe {
        libc::syscall(libc::SYS_futex, ptr, libc::FUTEX_WAKE, 1);
    }
}

pub fn futex_wait(addr: &AtomicU64, expected: u32) -> Result<(), nix::Error> {
    let ptr = addr as *const AtomicU64 as *const u32;
    unsafe {
        let res = libc::syscall(
            libc::SYS_futex,
            ptr,
            libc::FUTEX_WAIT,
            expected,
            std::ptr::null::<libc::timespec>(),
        );
        if res == -1 {
            Err(nix::errno::Errno::last())
        } else {
            Ok(())
        }
    }
}

pub fn find_matches_by_hash(publishers: &[TopicEntry], subscribers: &[TopicEntry]) -> Vec<u64> {
    let mut result = Vec::new();
    for sub in subscribers {
        if publishers.iter().any(|p| p.hash == sub.hash) {
            result.push(sub.hash);
        }
    }
    result
}

pub fn find_matching_nodes(
    node_table: &[NodeTableEntry],
    domain_id: u32,
    publishers: &[TopicEntry],
) -> Vec<(usize, u64, u64)> {
    let mut result = Vec::new();
    for (idx, entry) in node_table.iter().enumerate() {
        let state = entry.state.load(std::sync::atomic::Ordering::Acquire);
        if state != 2 {
            continue;
        }
        if entry.domain_id != domain_id {
            continue;
        }
        let subs = &entry.subscribed_topics[..entry.sub_count as usize];
        for sub in subs {
            if publishers.iter().any(|p| p.hash == sub.hash) {
                result.push((idx, entry.node_id, sub.hash));
            }
        }
    }
    result
}

pub fn topic_entry_qos_compatible(pub_entry: &TopicEntry, sub_entry: &TopicEntry) -> bool {
    // DDS partition matching: writer and reader match when their partition
    // lists share at least one partition name. In static partition mode topic
    // hashes already isolate namespaces, while dynamic partition mode keeps the
    // topic hash stable and re-evaluates matching through this check.
    let pub_partitions = pub_entry.dds_partition_list();
    let sub_partitions = sub_entry.dds_partition_list();
    if !crate::security_config::dds_partition_lists_match(&pub_partitions, &sub_partitions) {
        return false;
    }
    if pub_entry.qos_reliability == 0 && sub_entry.qos_reliability == 1 {
        return false;
    }
    if sub_entry.qos_durability == 1 && pub_entry.qos_durability == 0 {
        return false;
    }
    // KEEP_LAST depth is local queue capacity in ROS 2. A publisher with a
    // smaller depth can still match a subscriber with a larger depth.
    let pub_dl_ns =
        (pub_entry.qos_deadline_sec as u64) * 1_000_000_000 + (pub_entry.qos_deadline_nsec as u64);
    let sub_dl_ns =
        (sub_entry.qos_deadline_sec as u64) * 1_000_000_000 + (sub_entry.qos_deadline_nsec as u64);
    // Zero is the infinite/unset duration. A finite subscriber deadline
    // cannot be satisfied by an infinite publisher deadline.
    if sub_dl_ns > 0 && (pub_dl_ns == 0 || pub_dl_ns > sub_dl_ns) {
        return false;
    }
    // Wire encoding is 0 = automatic, 1 = manual-by-topic, 2 =
    // manual-by-participant. DDS strength is automatic < participant < topic.
    let pub_liveliness = match pub_entry.qos_liveliness {
        1 => 2,
        2 => 1,
        _ => 0,
    };
    let sub_liveliness = match sub_entry.qos_liveliness {
        1 => 2,
        2 => 1,
        _ => 0,
    };
    if pub_liveliness < sub_liveliness {
        return false;
    }
    let pub_ls_ns =
        (pub_entry.qos_lifespan_sec as u64) * 1_000_000_000 + (pub_entry.qos_lifespan_nsec as u64);
    let sub_ls_ns =
        (sub_entry.qos_lifespan_sec as u64) * 1_000_000_000 + (sub_entry.qos_lifespan_nsec as u64);
    if sub_ls_ns > 0 && (pub_ls_ns == 0 || pub_ls_ns < sub_ls_ns) {
        return false;
    }
    true
}

/// Read the process starttime from /proc/{pid}/stat (field 22, in clock ticks since boot).
/// Returns None if the file can't be read or parsed.
pub fn read_proc_starttime(pid: u32) -> Option<u64> {
    use std::io::Read;
    let path = format!("/proc/{}/stat", pid);
    let mut file = std::fs::File::open(&path).ok()?;
    let mut buf = String::new();
    file.read_to_string(&mut buf).ok()?;
    let after_paren = buf.rfind(')')?;
    if after_paren + 2 > buf.len() {
        return None;
    }
    let rest = &buf[after_paren + 2..]; // skip ") "
                                        // fields: state(3), ppid(4), ..., starttime(22) = 20th token after state
    let starttime_str = rest.split_whitespace().nth(19)?;
    starttime_str.parse::<u64>().ok()
}

/// Read the `argv` of a process from `/proc`.
///
/// Returns `None` when the process is gone or its command line cannot be read
/// (for example, a zombie).
pub fn read_proc_cmdline(pid: u32) -> Option<Vec<String>> {
    let bytes = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let args: Vec<String> = bytes
        .split(|byte| *byte == 0)
        .filter(|arg| !arg.is_empty())
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect();
    (!args.is_empty()).then_some(args)
}

/// Whether `pid` is a running `qaxon_daemon` executable.
///
/// PID files outlive a crashed daemon. A bare `/proc/<pid>` existence check
/// can therefore mistake a recycled PID for the old daemon, refuse to start a
/// replacement, or even signal an unrelated process.
pub fn process_is_qaxon_daemon(pid: u32) -> bool {
    let Some(args) = read_proc_cmdline(pid) else {
        return false;
    };
    std::path::Path::new(&args[0])
        .file_name()
        .is_some_and(|name| name == "qaxon_daemon")
}

/// Whether `pid` is an `qaxon_daemon` started with this exact PID-file path.
///
/// Matching the argument prevents a daemon that belongs to another discovery
/// namespace (or a foreground daemon without a PID file) from being mistaken
/// for the owner of this file.
pub fn process_is_qaxon_daemon_with_pid_file(pid: u32, pid_file: &str) -> bool {
    if !process_is_qaxon_daemon(pid) {
        return false;
    }
    let Some(args) = read_proc_cmdline(pid) else {
        return false;
    };
    let joined = format!("--pid-file={pid_file}");
    args.iter().any(|arg| arg == &joined)
        || args
            .windows(2)
            .any(|pair| pair[0] == "--pid-file" && pair[1] == pid_file)
}

/// Return the live daemon PID recorded in `pid_file`.
///
/// A stale file whose PID was recycled by an unrelated process (or by a
/// daemon using a different PID file) is ignored.
pub fn pid_file_owner(pid_file: &str) -> Option<u32> {
    let pid = std::fs::read_to_string(pid_file)
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|pid| *pid > 0)?;
    if !process_is_qaxon_daemon(pid) {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(format!("/proc/{pid}")).ok()?;
        if meta.uid() != unsafe { libc::geteuid() } {
            return None;
        }
    }
    process_is_qaxon_daemon_with_pid_file(pid, pid_file).then_some(pid)
}

/// Check whether a process with the given PID and expected starttime is still alive.
/// Returns false if: the process doesn't exist, the pid was recycled (different starttime),
/// or the process is a zombie.
///
/// `/proc/<pid>/stat` is read with a fixed buffer (no String allocation) and
/// the answer is cached briefly: the daemon polls every local node every
/// 10 ms, and graph queries repeat the same checks. A 250 ms TTL keeps daemon
/// restart detection responsive while removing the per-tick `/proc` churn.
pub fn is_process_alive(pid: u32, expected_starttime: u64) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(test)]
    const TTL: Duration = Duration::ZERO;
    #[cfg(not(test))]
    const TTL: Duration = Duration::from_millis(250);
    let key = (pid, expected_starttime);
    let now = Instant::now();
    let cache = alive_cache();
    {
        let mut entries = cache.lock().unwrap();
        if let Some((alive, at)) = entries.get(&key) {
            if now.saturating_duration_since(*at) < TTL {
                return *alive;
            }
        }
        if entries.len() > 4096 {
            entries.retain(|_, (_, at)| now.saturating_duration_since(*at) < TTL);
        }
    }

    let alive = read_process_alive(pid, expected_starttime);
    cache.lock().unwrap().insert(key, (alive, now));
    alive
}

type AliveCache = Mutex<HashMap<(u32, u64), (bool, Instant)>>;

fn alive_cache() -> &'static AliveCache {
    static CACHE: OnceLock<AliveCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn read_process_alive(pid: u32, expected_starttime: u64) -> bool {
    use std::io::Read;
    let path = format!("/proc/{}/stat", pid);
    let mut file = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let mut buf = [0u8; 512];
    let n = match file.read(&mut buf) {
        Ok(n) => n,
        Err(_) => return false,
    };
    let bytes = &buf[..n];
    let after_paren = match bytes.iter().rposition(|&b| b == b')') {
        Some(p) => p,
        None => return false,
    };
    if after_paren + 2 >= n {
        return false;
    }
    let state_char = bytes[after_paren + 2];
    if state_char == b'Z' || state_char == b'X' {
        return false;
    }
    let rest = &bytes[after_paren + 2..];
    let starttime_bytes = match rest
        .split(|b| b.is_ascii_whitespace())
        .filter(|field| !field.is_empty())
        .nth(19)
    {
        Some(field) => field,
        None => return false,
    };
    std::str::from_utf8(starttime_bytes)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .is_some_and(|current| current == expected_starttime)
}

pub fn is_daemon_node_alive(entry: &NodeTableEntry) -> bool {
    if entry.pid > 0 {
        is_process_alive(entry.pid, entry.proc_starttime)
    } else {
        entry.daemon_origin != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shm_create_open_destroy() {
        let _ = ShmDiscovery::destroy("__qaxon_test_shm");

        let shm = ShmDiscovery::create("__qaxon_test_shm", 64, 8).unwrap();
        assert!(shm.header().magic == MAGIC);
        assert!(shm.header().max_nodes == 64);

        let opened = ShmDiscovery::open("__qaxon_test_shm").unwrap();
        assert!(opened.header().magic == MAGIC);

        drop(shm);
        drop(opened);
        ShmDiscovery::destroy("__qaxon_test_shm").unwrap();
    }

    #[test]
    fn test_file_backed_discovery_roundtrip() {
        let dir = std::env::temp_dir().join(format!("qaxon_discovery_file_{}", std::process::id()));
        let path = dir.join("discovery");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let size = shm_full_size(4);
        let created = ShmDiscovery::create_file_at(&path, size, 4).unwrap();
        assert_eq!(created.header().magic, MAGIC);
        assert_eq!(created.header().max_nodes, 4);
        drop(created);

        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let fd: OwnedFd = file.into();
        let opened = ShmDiscovery::open_from_fd(fd).unwrap();
        assert_eq!(opened.header().magic, MAGIC);
        assert_eq!(opened.header().max_nodes, 4);

        drop(opened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_shm_open_nonexistent() {
        let _ = ShmDiscovery::destroy("__qaxon_test_shm_nonexist");
        let result = ShmDiscovery::open("__qaxon_test_shm_nonexist");
        assert!(result.is_err());
    }

    #[test]
    fn test_try_lock_daemon_is_exclusive() {
        let name = "__qaxon_test_daemon_owner_lock";
        let _ = ShmDiscovery::destroy(name);
        let first = ShmDiscovery::create(name, 4, 0).unwrap();
        let second = ShmDiscovery::open(name).unwrap();
        assert!(first.try_lock_daemon().unwrap());
        assert!(
            !second.try_lock_daemon().unwrap(),
            "a second daemon must not acquire a live segment ownership lock"
        );
        drop(first);
        assert!(
            second.try_lock_daemon().unwrap(),
            "ownership must release when the owning mapping closes"
        );
        drop(second);
        let _ = ShmDiscovery::destroy(name);
    }

    #[test]
    fn test_find_free_slot_empty() {
        let _ = ShmDiscovery::destroy("__qaxon_test_shm_slots");
        let shm = ShmDiscovery::create("__qaxon_test_shm_slots", 8, 8).unwrap();
        let slot = shm.find_free_slot();
        assert_eq!(slot, Some(0));
        let _ = ShmDiscovery::destroy("__qaxon_test_shm_slots");
    }

    #[test]
    fn test_claim_free_slot_is_exclusive() {
        let _ = ShmDiscovery::destroy("__qaxon_test_shm_claim_slots");
        let shm = ShmDiscovery::create("__qaxon_test_shm_claim_slots", 8, 8).unwrap();
        let first = shm.claim_free_slot();
        let second = shm.claim_free_slot();
        assert_eq!(first, Some(0));
        assert_eq!(second, Some(1));
        assert_eq!(
            shm.node_table()[0].state.load(Ordering::Acquire),
            SlotState::Claiming as u8
        );
        assert_eq!(
            shm.node_table()[1].state.load(Ordering::Acquire),
            SlotState::Claiming as u8
        );
        let _ = ShmDiscovery::destroy("__qaxon_test_shm_claim_slots");
    }

    #[test]
    fn test_topic_match_pub_sub() {
        let pubs = vec![
            TopicEntry {
                hash: 0x42,
                type_hash: 0x100,
                qos_reliability: 0,
                qos_durability: 0,
                qos_history_kind: 0,
                qos_history_depth: 0,
                qos_deadline_sec: 0,
                qos_deadline_nsec: 0,
                qos_lifespan_sec: 0,
                qos_lifespan_nsec: 0,
                qos_liveliness: 0,
                qos_liveliness_lease_sec: 0,
                qos_liveliness_lease_nsec: 0,
                topic_name: [0u8; MAX_TOPIC_NAME_LEN],
                topic_type: [0u8; MAX_TOPIC_TYPE_LEN],
                ..Default::default()
            },
            TopicEntry {
                hash: 0x43,
                type_hash: 0x101,
                qos_reliability: 0,
                qos_durability: 0,
                qos_history_kind: 0,
                qos_history_depth: 0,
                qos_deadline_sec: 0,
                qos_deadline_nsec: 0,
                qos_lifespan_sec: 0,
                qos_lifespan_nsec: 0,
                qos_liveliness: 0,
                qos_liveliness_lease_sec: 0,
                qos_liveliness_lease_nsec: 0,
                topic_name: [0u8; MAX_TOPIC_NAME_LEN],
                topic_type: [0u8; MAX_TOPIC_TYPE_LEN],
                ..Default::default()
            },
        ];
        let subs = vec![
            TopicEntry {
                hash: 0x42,
                type_hash: 0x100,
                qos_reliability: 0,
                qos_durability: 0,
                qos_history_kind: 0,
                qos_history_depth: 0,
                qos_deadline_sec: 0,
                qos_deadline_nsec: 0,
                qos_lifespan_sec: 0,
                qos_lifespan_nsec: 0,
                qos_liveliness: 0,
                qos_liveliness_lease_sec: 0,
                qos_liveliness_lease_nsec: 0,
                topic_name: [0u8; MAX_TOPIC_NAME_LEN],
                topic_type: [0u8; MAX_TOPIC_TYPE_LEN],
                ..Default::default()
            },
            TopicEntry {
                hash: 0x44,
                type_hash: 0x102,
                qos_reliability: 0,
                qos_durability: 0,
                qos_history_kind: 0,
                qos_history_depth: 0,
                qos_deadline_sec: 0,
                qos_deadline_nsec: 0,
                qos_lifespan_sec: 0,
                qos_lifespan_nsec: 0,
                qos_liveliness: 0,
                qos_liveliness_lease_sec: 0,
                qos_liveliness_lease_nsec: 0,
                topic_name: [0u8; MAX_TOPIC_NAME_LEN],
                topic_type: [0u8; MAX_TOPIC_TYPE_LEN],
                ..Default::default()
            },
        ];
        let matches = find_matches_by_hash(&pubs, &subs);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0], 0x42);
    }

    #[test]
    fn test_topic_no_match() {
        let pubs = vec![TopicEntry {
            hash: 0x42,
            type_hash: 0x100,
            qos_reliability: 0,
            qos_durability: 0,
            qos_history_kind: 0,
            qos_history_depth: 0,
            qos_deadline_sec: 0,
            qos_deadline_nsec: 0,
            qos_lifespan_sec: 0,
            qos_lifespan_nsec: 0,
            qos_liveliness: 0,
            qos_liveliness_lease_sec: 0,
            qos_liveliness_lease_nsec: 0,
            topic_name: [0u8; MAX_TOPIC_NAME_LEN],
            topic_type: [0u8; MAX_TOPIC_TYPE_LEN],
            ..Default::default()
        }];
        let subs = vec![TopicEntry {
            hash: 0x99,
            type_hash: 0x200,
            qos_reliability: 0,
            qos_durability: 0,
            qos_history_kind: 0,
            qos_history_depth: 0,
            qos_deadline_sec: 0,
            qos_deadline_nsec: 0,
            qos_lifespan_sec: 0,
            qos_lifespan_nsec: 0,
            qos_liveliness: 0,
            qos_liveliness_lease_sec: 0,
            qos_liveliness_lease_nsec: 0,
            topic_name: [0u8; MAX_TOPIC_NAME_LEN],
            topic_type: [0u8; MAX_TOPIC_TYPE_LEN],
            ..Default::default()
        }];
        let matches = find_matches_by_hash(&pubs, &subs);
        assert_eq!(matches.len(), 0);
    }

    #[test]
    fn test_topic_multi_match() {
        let pubs = vec![
            TopicEntry {
                hash: 0x42,
                type_hash: 0x100,
                qos_reliability: 0,
                qos_durability: 0,
                qos_history_kind: 0,
                qos_history_depth: 0,
                qos_deadline_sec: 0,
                qos_deadline_nsec: 0,
                qos_lifespan_sec: 0,
                qos_lifespan_nsec: 0,
                qos_liveliness: 0,
                qos_liveliness_lease_sec: 0,
                qos_liveliness_lease_nsec: 0,
                topic_name: [0u8; MAX_TOPIC_NAME_LEN],
                topic_type: [0u8; MAX_TOPIC_TYPE_LEN],
                ..Default::default()
            },
            TopicEntry {
                hash: 0x43,
                type_hash: 0x101,
                qos_reliability: 0,
                qos_durability: 0,
                qos_history_kind: 0,
                qos_history_depth: 0,
                qos_deadline_sec: 0,
                qos_deadline_nsec: 0,
                qos_lifespan_sec: 0,
                qos_lifespan_nsec: 0,
                qos_liveliness: 0,
                qos_liveliness_lease_sec: 0,
                qos_liveliness_lease_nsec: 0,
                topic_name: [0u8; MAX_TOPIC_NAME_LEN],
                topic_type: [0u8; MAX_TOPIC_TYPE_LEN],
                ..Default::default()
            },
            TopicEntry {
                hash: 0x44,
                type_hash: 0x102,
                qos_reliability: 0,
                qos_durability: 0,
                qos_history_kind: 0,
                qos_history_depth: 0,
                qos_deadline_sec: 0,
                qos_deadline_nsec: 0,
                qos_lifespan_sec: 0,
                qos_lifespan_nsec: 0,
                qos_liveliness: 0,
                qos_liveliness_lease_sec: 0,
                qos_liveliness_lease_nsec: 0,
                topic_name: [0u8; MAX_TOPIC_NAME_LEN],
                topic_type: [0u8; MAX_TOPIC_TYPE_LEN],
                ..Default::default()
            },
        ];
        let subs = vec![
            TopicEntry {
                hash: 0x42,
                type_hash: 0x100,
                qos_reliability: 0,
                qos_durability: 0,
                qos_history_kind: 0,
                qos_history_depth: 0,
                qos_deadline_sec: 0,
                qos_deadline_nsec: 0,
                qos_lifespan_sec: 0,
                qos_lifespan_nsec: 0,
                qos_liveliness: 0,
                qos_liveliness_lease_sec: 0,
                qos_liveliness_lease_nsec: 0,
                topic_name: [0u8; MAX_TOPIC_NAME_LEN],
                topic_type: [0u8; MAX_TOPIC_TYPE_LEN],
                ..Default::default()
            },
            TopicEntry {
                hash: 0x43,
                type_hash: 0x101,
                qos_reliability: 0,
                qos_durability: 0,
                qos_history_kind: 0,
                qos_history_depth: 0,
                qos_deadline_sec: 0,
                qos_deadline_nsec: 0,
                qos_lifespan_sec: 0,
                qos_lifespan_nsec: 0,
                qos_liveliness: 0,
                qos_liveliness_lease_sec: 0,
                qos_liveliness_lease_nsec: 0,
                topic_name: [0u8; MAX_TOPIC_NAME_LEN],
                topic_type: [0u8; MAX_TOPIC_TYPE_LEN],
                ..Default::default()
            },
        ];
        let matches = find_matches_by_hash(&pubs, &subs);
        assert_eq!(matches.len(), 2);
        assert!(matches.contains(&0x42));
        assert!(matches.contains(&0x43));
    }

    #[test]
    fn test_read_proc_starttime_self() {
        let pid = std::process::id();
        let st = read_proc_starttime(pid);
        assert!(st.is_some(), "should read starttime for own process");
        assert!(st.unwrap() > 0, "starttime should be positive");
    }

    #[test]
    fn test_is_process_alive_self() {
        let pid = std::process::id();
        let st = read_proc_starttime(pid).unwrap();
        assert!(is_process_alive(pid, st), "own process should be alive");
    }

    #[test]
    fn test_is_process_alive_wrong_starttime() {
        let pid = std::process::id();
        let st = read_proc_starttime(pid).unwrap();
        assert!(
            !is_process_alive(pid, st + 1),
            "wrong starttime should return false"
        );
    }

    #[test]
    fn test_is_process_alive_pid_zero() {
        assert!(!is_process_alive(0, 0), "pid 0 always dead");
    }

    #[test]
    fn test_is_process_alive_nonexistent_pid() {
        assert!(
            !is_process_alive(99999999, 0),
            "nonexistent pid should return false"
        );
    }

    #[allow(clippy::too_many_arguments)] // Compact fixture builder for QoS field combinations.
    fn make_entry(
        reliability: u8,
        durability: u8,
        history_kind: u8,
        history_depth: i32,
        deadline_s: u32,
        deadline_ns: u32,
        lifespan_s: u32,
        lifespan_ns: u32,
        liveliness: u8,
    ) -> TopicEntry {
        TopicEntry {
            hash: 1,
            type_hash: 1,
            qos_reliability: reliability,
            qos_durability: durability,
            qos_history_kind: history_kind,
            qos_history_depth: history_depth,
            qos_deadline_sec: deadline_s,
            qos_deadline_nsec: deadline_ns,
            qos_lifespan_sec: lifespan_s,
            qos_lifespan_nsec: lifespan_ns,
            qos_liveliness: liveliness,
            qos_liveliness_lease_sec: 0,
            qos_liveliness_lease_nsec: 0,
            topic_name: [0u8; MAX_TOPIC_NAME_LEN],
            topic_type: [0u8; MAX_TOPIC_TYPE_LEN],
            ..Default::default()
        }
    }

    #[test]
    fn test_qos_best_effort_vs_reliable_incompatible() {
        assert!(!topic_entry_qos_compatible(
            &make_entry(0, 0, 1, 10, 0, 0, 0, 0, 0),
            &make_entry(1, 0, 1, 10, 0, 0, 0, 0, 0)
        ));
    }

    #[test]
    fn test_qos_matching_is_compatible() {
        let e = make_entry(1, 0, 1, 10, 0, 0, 0, 0, 0);
        assert!(topic_entry_qos_compatible(&e, &e));
    }

    #[test]
    fn test_qos_volatile_pub_transient_sub_incompatible() {
        assert!(!topic_entry_qos_compatible(
            &make_entry(1, 0, 1, 10, 0, 0, 0, 0, 0),
            &make_entry(1, 1, 1, 10, 0, 0, 0, 0, 0)
        ));
    }

    #[test]
    fn test_qos_depth_mismatch_compatible() {
        assert!(topic_entry_qos_compatible(
            &make_entry(1, 0, 1, 5, 0, 0, 0, 0, 0),
            &make_entry(1, 0, 1, 10, 0, 0, 0, 0, 0)
        ));
    }

    #[test]
    fn test_qos_infinite_pub_deadline_cannot_satisfy_finite_sub_deadline() {
        assert!(!topic_entry_qos_compatible(
            &make_entry(1, 0, 1, 10, 0, 0, 0, 0, 0),
            &make_entry(1, 0, 1, 10, 1, 0, 0, 0, 0)
        ));
    }

    #[test]
    fn test_qos_manual_by_topic_pub_satisfies_participant_sub() {
        // Wire encoding: 1 = manual-by-topic, 2 = manual-by-participant.
        assert!(topic_entry_qos_compatible(
            &make_entry(1, 0, 1, 10, 0, 0, 0, 0, 1),
            &make_entry(1, 0, 1, 10, 0, 0, 0, 0, 2)
        ));
    }

    #[test]
    fn test_qos_automatic_pub_cannot_satisfy_manual_sub() {
        assert!(!topic_entry_qos_compatible(
            &make_entry(1, 0, 1, 10, 0, 0, 0, 0, 0),
            &make_entry(1, 0, 1, 10, 0, 0, 0, 0, 1)
        ));
    }

    #[test]
    fn pid_file_owner_ignores_a_live_non_daemon() {
        let path = std::env::temp_dir().join(format!(
            "qaxon_pid_owner_{}_{}.pid",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::write(&path, format!("{}\n", std::process::id())).expect("write pid file");
        assert!(!process_is_qaxon_daemon(std::process::id()));
        assert_eq!(pid_file_owner(path.to_str().unwrap()), None);
        let _ = std::fs::remove_file(path);
    }
}
