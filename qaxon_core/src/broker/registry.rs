//! Shared host-record table: the local broker endpoint and discovered peers.
//!
//! Lives in its own SHM object so `discovery_shm`'s layout is untouched.
//! Writers: the local broker (self record) and the local daemon (peer records
//! learned from HELLO). Readers: the same two processes.

use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};

use crate::broker::transport::BrokerTransport;
use nix::fcntl::OFlag;
use nix::sys::mman::{mmap, munmap, shm_open, shm_unlink, MapFlags, ProtFlags};
use nix::sys::stat::Mode;

pub const BROKER_HOSTS_SHM: &str = "/qaxon_broker_hosts";

/// Broker host-registry SHM name; `QAXON_BROKER_HOSTS_SHM` overrides the default.
pub fn broker_hosts_shm_name() -> String {
    std::env::var("QAXON_BROKER_HOSTS_SHM").unwrap_or_else(|_| BROKER_HOSTS_SHM.to_string())
}

pub const MAX_HOSTS: usize = 256;
pub const MAX_HOST_ADDRS: usize = 8;
const MAGIC: u32 = 0x4252_4b48; // "BRKH"

/// Process-wide lock serializing threads that mutate the shared host table.
/// The slot fields (except `state`) are plain and not individually atomic, so
/// concurrent in-process mutations must be serialized. Cross-process access is
/// coordinated by the per-slot `state` atomic.
static HOST_TABLE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

/// Return the process-wide host-table mutation lock. Poisoning is ignored so a
/// panic in one thread does not permanently wedge the table.
fn host_table_lock() -> &'static Mutex<()> {
    HOST_TABLE_LOCK.get_or_init(|| Mutex::new(()))
}

/// Acquire the host-table mutation lock, recovering from poisoning.
pub(crate) fn lock_host_table() -> MutexGuard<'static, ()> {
    host_table_lock().lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostRecord {
    pub daemon_id: u64,
    pub gateway_version: u8,
    /// Broker data-plane transport advertised by this host.
    pub transport: BrokerTransport,
    pub broker_port: u16,
    /// Separate QUIC bulk endpoint port, or 0 when this host has none.
    pub bulk_port: u16,
    pub addrs: Vec<[u8; 4]>,
    /// 0 = empty, 2 = active.
    pub state: u8,
}

impl HostRecord {
    pub fn primary_addr(&self) -> Option<[u8; 4]> {
        self.addrs.iter().copied().find(|a| *a != [0u8; 4])
    }
}

#[repr(C)]
struct HostSlot {
    state: AtomicU8,
    gateway_version: u8,
    /// `BrokerTransport::wire_value()`. Occupies the old padding so the SHM
    /// layout/size is unchanged; old slots read as QUIC (0).
    transport: u8,
    _pad: u8,
    broker_port: u16,
    bulk_port: u16,
    daemon_id: u64,
    addr_count: u32,
    addrs: [[u8; 4]; MAX_HOST_ADDRS],
    last_seen_secs: u64,
}

impl Default for HostSlot {
    fn default() -> Self {
        Self {
            state: AtomicU8::new(0),
            gateway_version: 0,
            transport: BrokerTransport::Quic.wire_value(),
            _pad: 0,
            broker_port: 0,
            bulk_port: 0,
            daemon_id: 0,
            addr_count: 0,
            addrs: [[0u8; 4]; MAX_HOST_ADDRS],
            last_seen_secs: 0,
        }
    }
}

#[repr(C)]
struct HostsHeader {
    magic: AtomicU32,
    max_hosts: u32,
    layout: u32,
    generation: AtomicU64,
}

pub struct ShmBrokerHosts {
    ptr: *mut u8,
    size: usize,
    max_hosts: usize,
}

// SAFETY: `ShmBrokerHosts` is a handle to a process-shared mmap region. In-process
// access is serialized by `lock_host_table()`, and the slot `state`/header
// `generation` atomics coordinate cross-process access. The mapping is valid for
// the lifetime of the struct (released in `Drop`), so sending it between threads
// and sharing `&ShmBrokerHosts` are sound.
unsafe impl Send for ShmBrokerHosts {}
unsafe impl Sync for ShmBrokerHosts {}

fn round_up_4096(value: usize) -> usize {
    (value + 4095) & !4095
}

fn full_size(max_hosts: usize) -> usize {
    round_up_4096(std::mem::size_of::<HostsHeader>() + std::mem::size_of::<HostSlot>() * max_hosts)
}

fn host_slot_layout() -> u32 {
    std::mem::size_of::<HostSlot>() as u32
}

impl ShmBrokerHosts {
    pub fn create(name: &str, max_hosts: usize) -> std::io::Result<Self> {
        if max_hosts == 0 || max_hosts > 4096 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid max_hosts",
            ));
        }
        let cname = std::ffi::CString::new(name).unwrap();
        let fd = shm_open(
            cname.as_c_str(),
            OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_RDWR,
            Mode::S_IRUSR | Mode::S_IWUSR,
        )?;
        let size = full_size(max_hosts);
        if let Err(e) = nix::unistd::ftruncate(&fd, size as i64) {
            let _ = shm_unlink(cname.as_c_str());
            return Err(e.into());
        }
        let ptr = match unsafe {
            mmap(
                None,
                std::num::NonZeroUsize::new(size).unwrap(),
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_SHARED,
                &fd,
                0,
            )
        } {
            Ok(p) => p,
            Err(e) => {
                let _ = shm_unlink(cname.as_c_str());
                return Err(e.into());
            }
        };
        let slots = unsafe {
            std::slice::from_raw_parts_mut(
                ptr.as_ptr().add(std::mem::size_of::<HostsHeader>()) as *mut HostSlot,
                max_hosts,
            )
        };
        for slot in slots.iter_mut() {
            *slot = HostSlot::default();
        }
        let header_ptr = ptr.as_ptr() as *mut HostsHeader;
        unsafe {
            std::ptr::write(
                header_ptr,
                HostsHeader {
                    magic: AtomicU32::new(0),
                    max_hosts: max_hosts as u32,
                    layout: host_slot_layout(),
                    generation: AtomicU64::new(0),
                },
            );
            std::sync::atomic::fence(Ordering::Release);
            (*header_ptr).magic.store(MAGIC, Ordering::Release);
        }
        Ok(Self {
            ptr: ptr.as_ptr() as *mut u8,
            size,
            max_hosts,
        })
    }

    pub fn open(name: &str) -> std::io::Result<Self> {
        let cname = std::ffi::CString::new(name).unwrap();
        let fd = shm_open(cname.as_c_str(), OFlag::O_RDWR, Mode::empty())?;
        let stat = nix::sys::stat::fstat(fd.as_raw_fd())?;
        if stat.st_size < std::mem::size_of::<HostsHeader>() as i64 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "broker hosts SHM smaller than header",
            ));
        }
        // Map only the header first to validate, then the whole region.
        let hdr_size = std::mem::size_of::<HostsHeader>();
        let header_ptr = unsafe {
            mmap(
                None,
                std::num::NonZeroUsize::new(hdr_size).unwrap(),
                ProtFlags::PROT_READ,
                MapFlags::MAP_SHARED,
                &fd,
                0,
            )?
        };
        let (magic, layout, max_hosts) = {
            let header = unsafe { &*(header_ptr.as_ptr() as *const HostsHeader) };
            (
                header.magic.load(Ordering::Acquire),
                header.layout,
                header.max_hosts as usize,
            )
        };
        unsafe {
            let _ = munmap(header_ptr, hdr_size);
        }
        if magic != MAGIC {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "bad broker hosts magic",
            ));
        }
        if layout != host_slot_layout() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "broker hosts layout mismatch",
            ));
        }
        if max_hosts == 0 || max_hosts > 4096 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid max_hosts",
            ));
        }
        let size = full_size(max_hosts);
        if stat.st_size < size as i64 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "broker hosts SHM smaller than expected",
            ));
        }
        let ptr = unsafe {
            mmap(
                None,
                std::num::NonZeroUsize::new(size).unwrap(),
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_SHARED,
                &fd,
                0,
            )?
        };
        Ok(Self {
            ptr: ptr.as_ptr() as *mut u8,
            size,
            max_hosts,
        })
    }

    /// Open an existing table, creating it if absent. Retries while another
    /// process/thread is still initializing the newly created object.
    pub fn open_or_create(name: &str, max_hosts: usize) -> std::io::Result<Self> {
        const RETRIES: usize = 200;
        const RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(5);

        match Self::open(name) {
            Ok(shm) => return Ok(shm),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::InvalidData
                ) => {}
            Err(error) => return Err(error),
        }

        match Self::create(name, max_hosts) {
            Ok(shm) => Ok(shm),
            Err(create_error)
                if matches!(
                    create_error.kind(),
                    std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::InvalidData
                ) =>
            {
                let last = create_error;
                for _ in 0..RETRIES {
                    std::thread::sleep(RETRY_DELAY);
                    match Self::open(name) {
                        Ok(shm) => return Ok(shm),
                        Err(error) if error.kind() == std::io::ErrorKind::InvalidData => continue,
                        Err(error) => return Err(error),
                    }
                }
                Err(last)
            }
            Err(create_error) => Err(create_error),
        }
    }

    pub fn destroy(name: &str) -> std::io::Result<()> {
        let cname = std::ffi::CString::new(name).unwrap();
        shm_unlink(cname.as_c_str())?;
        Ok(())
    }

    /// # Safety
    ///
    /// Callers must hold [`lock_host_table`] for the duration of the returned
    /// borrow. The slot fields other than `state` are plain and not individually
    /// atomic, so in-process threads must not alias them. Cross-process
    /// correctness relies on the per-slot `state` atomic and its acquire/release
    /// ordering.
    #[allow(clippy::mut_from_ref)]
    fn slots(&self) -> &mut [HostSlot] {
        unsafe {
            std::slice::from_raw_parts_mut(
                self.ptr.add(std::mem::size_of::<HostsHeader>()) as *mut HostSlot,
                self.max_hosts,
            )
        }
    }

    fn publish(&self) {
        let header = unsafe { &*(self.ptr as *const HostsHeader) };
        header.generation.fetch_add(1, Ordering::Release);
        crate::daemon::discovery_shm::futex_wake(&header.generation);
    }

    pub fn upsert(&self, record: HostRecord) {
        let _guard = lock_host_table();
        let slots = self.slots();
        let existing = slots
            .iter()
            .position(|s| s.state.load(Ordering::Acquire) == 2 && s.daemon_id == record.daemon_id);
        let index = match existing {
            Some(index) => index,
            None => {
                let Some(index) = slots.iter().position(|s| {
                    s.state
                        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                }) else {
                    return;
                };
                index
            }
        };
        let slot = &mut slots[index];
        // Take the slot out of the active state before rewriting so a
        // cross-process reader never observes a half-written record.
        slot.state.store(1, Ordering::Release);
        slot.daemon_id = record.daemon_id;
        slot.gateway_version = record.gateway_version;
        slot.transport = record.transport.wire_value();
        slot.broker_port = record.broker_port;
        slot.bulk_port = record.bulk_port;
        slot.addr_count = record.addrs.len().min(MAX_HOST_ADDRS) as u32;
        slot.addrs = [[0u8; 4]; MAX_HOST_ADDRS];
        for (i, addr) in record.addrs.iter().take(MAX_HOST_ADDRS).enumerate() {
            slot.addrs[i] = *addr;
        }
        slot.last_seen_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        slot.state.store(2, Ordering::Release);
        self.publish();
    }

    pub fn find(&self, daemon_id: u64) -> Option<HostRecord> {
        let _guard = lock_host_table();
        self.slots().iter().find_map(|slot| {
            (slot.state.load(Ordering::Acquire) == 2 && slot.daemon_id == daemon_id).then(|| {
                HostRecord {
                    daemon_id: slot.daemon_id,
                    gateway_version: slot.gateway_version,
                    transport: BrokerTransport::from_wire(slot.transport)
                        .unwrap_or(BrokerTransport::Quic),
                    broker_port: slot.broker_port,
                    bulk_port: slot.bulk_port,
                    addrs: slot.addrs[..(slot.addr_count as usize).min(MAX_HOST_ADDRS)].to_vec(),
                    state: 2,
                }
            })
        })
    }

    /// Every active host record.
    pub fn all(&self) -> Vec<HostRecord> {
        let _guard = lock_host_table();
        self.slots()
            .iter()
            .filter(|slot| slot.state.load(Ordering::Acquire) == 2)
            .map(|slot| HostRecord {
                daemon_id: slot.daemon_id,
                gateway_version: slot.gateway_version,
                transport: BrokerTransport::from_wire(slot.transport)
                    .unwrap_or(BrokerTransport::Quic),
                broker_port: slot.broker_port,
                bulk_port: slot.bulk_port,
                addrs: slot.addrs[..(slot.addr_count as usize).min(MAX_HOST_ADDRS)].to_vec(),
                state: 2,
            })
            .collect()
    }

    /// Refresh a host's liveness timestamp without rewriting its fields.
    pub fn touch(&self, daemon_id: u64) {
        let _guard = lock_host_table();
        let slots = self.slots();
        if let Some(slot) = slots
            .iter_mut()
            .find(|s| s.state.load(Ordering::Acquire) == 2 && s.daemon_id == daemon_id)
        {
            slot.last_seen_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
        }
    }

    pub fn remove(&self, daemon_id: u64) {
        let _guard = lock_host_table();
        let slots = self.slots();
        let removed = if let Some(slot) = slots
            .iter_mut()
            .find(|s| s.state.load(Ordering::Acquire) == 2 && s.daemon_id == daemon_id)
        {
            slot.state.store(0, Ordering::Release);
            slot.daemon_id = 0;
            slot.addr_count = 0;
            true
        } else {
            false
        };
        if removed {
            self.publish();
        }
    }

    /// Whether any active record other than the local daemon's own advertises
    /// the given gateway protocol version and broker transport.
    pub fn has_peer(
        &self,
        local_daemon_id: u64,
        gateway_version: u8,
        transport: BrokerTransport,
    ) -> bool {
        let _guard = lock_host_table();
        self.slots().iter().any(|slot| {
            slot.state.load(Ordering::Acquire) == 2
                && slot.daemon_id != local_daemon_id
                && slot.gateway_version == gateway_version
                && BrokerTransport::from_wire(slot.transport).unwrap_or(BrokerTransport::Quic)
                    == transport
        })
    }

    /// Remove active records whose `last_seen_secs` is older than `ttl_secs`,
    /// except `keep_daemon_id` (the local daemon's own broker record). Returns
    /// how many were removed.
    pub fn reap_stale(&self, ttl_secs: u64, keep_daemon_id: u64) -> usize {
        let _guard = lock_host_table();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let slots = self.slots();
        let mut removed = 0;
        for slot in slots.iter_mut() {
            if slot.state.load(Ordering::Acquire) == 2
                && slot.daemon_id != keep_daemon_id
                && now.saturating_sub(slot.last_seen_secs) > ttl_secs
            {
                slot.state.store(0, Ordering::Release);
                slot.daemon_id = 0;
                slot.addr_count = 0;
                removed += 1;
            }
        }
        if removed > 0 {
            self.publish();
        }
        removed
    }
}

impl Drop for ShmBrokerHosts {
    fn drop(&mut self) {
        if let Some(ptr) = std::ptr::NonNull::new(self.ptr as *mut std::ffi::c_void) {
            unsafe {
                let _ = munmap(ptr, self.size);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique() -> String {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        format!(
            "/qaxon_broker_hosts_test_{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        )
    }

    #[test]
    fn publish_and_lookup_host() {
        let name = unique();
        let _ = ShmBrokerHosts::destroy(&name);
        let shm = ShmBrokerHosts::create(&name, 8).unwrap();
        shm.upsert(HostRecord {
            daemon_id: 2,
            gateway_version: 1,
            transport: BrokerTransport::Quic,
            broker_port: 5000,
            bulk_port: 5001,
            addrs: vec![[10, 0, 0, 1]],
            state: 2,
        });
        let found = shm.find(2).expect("host record");
        assert_eq!(found.broker_port, 5000);
        assert_eq!(found.bulk_port, 5001);
        assert_eq!(found.primary_addr(), Some([10, 0, 0, 1]));
        let _ = ShmBrokerHosts::destroy(&name);
    }

    #[test]
    fn upsert_replaces_same_daemon_id() {
        let name = unique();
        let _ = ShmBrokerHosts::destroy(&name);
        let shm = ShmBrokerHosts::create(&name, 8).unwrap();
        shm.upsert(HostRecord {
            daemon_id: 2,
            gateway_version: 1,
            transport: BrokerTransport::Quic,
            broker_port: 5000,
            bulk_port: 0,
            addrs: vec![[10, 0, 0, 1]],
            state: 2,
        });
        shm.upsert(HostRecord {
            daemon_id: 2,
            gateway_version: 1,
            transport: BrokerTransport::Quic,
            broker_port: 6000,
            bulk_port: 0,
            addrs: vec![[10, 0, 0, 2]],
            state: 2,
        });
        assert_eq!(shm.find(2).unwrap().broker_port, 6000);
        let _ = ShmBrokerHosts::destroy(&name);
    }

    #[test]
    fn remove_clears_record() {
        let name = unique();
        let _ = ShmBrokerHosts::destroy(&name);
        let shm = ShmBrokerHosts::create(&name, 8).unwrap();
        shm.upsert(HostRecord {
            daemon_id: 7,
            gateway_version: 1,
            transport: BrokerTransport::Quic,
            broker_port: 5000,
            bulk_port: 0,
            addrs: vec![[10, 0, 0, 1]],
            state: 2,
        });
        shm.remove(7);
        assert!(shm.find(7).is_none());
        let _ = ShmBrokerHosts::destroy(&name);
    }

    #[test]
    fn all_returns_active_records_only() {
        let name = unique();
        let _ = ShmBrokerHosts::destroy(&name);
        let shm = ShmBrokerHosts::create(&name, 8).unwrap();
        shm.upsert(HostRecord {
            daemon_id: 1,
            gateway_version: 1,
            transport: BrokerTransport::Quic,
            broker_port: 1,
            bulk_port: 0,
            addrs: vec![[1, 0, 0, 1]],
            state: 2,
        });
        shm.upsert(HostRecord {
            daemon_id: 2,
            gateway_version: 1,
            transport: BrokerTransport::Quic,
            broker_port: 2,
            bulk_port: 0,
            addrs: vec![[1, 0, 0, 2]],
            state: 2,
        });
        shm.remove(1);
        let all = shm.all();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].daemon_id, 2);
        let _ = ShmBrokerHosts::destroy(&name);
    }

    #[test]
    fn has_peer_ignores_self_and_mismatched_versions() {
        let name = unique();
        let _ = ShmBrokerHosts::destroy(&name);
        let shm = ShmBrokerHosts::create(&name, 8).unwrap();
        shm.upsert(HostRecord {
            daemon_id: 1,
            gateway_version: 1,
            transport: BrokerTransport::Quic,
            broker_port: 1,
            bulk_port: 0,
            addrs: vec![[1, 0, 0, 1]],
            state: 2,
        });
        assert!(
            !shm.has_peer(1, 1, BrokerTransport::Quic),
            "self is not a peer"
        );
        shm.upsert(HostRecord {
            daemon_id: 2,
            gateway_version: 1,
            transport: BrokerTransport::Quic,
            broker_port: 2,
            bulk_port: 0,
            addrs: vec![[1, 0, 0, 2]],
            state: 2,
        });
        assert!(
            shm.has_peer(1, 1, BrokerTransport::Quic),
            "daemon 2 is a compatible peer"
        );
        assert!(
            shm.has_peer(9, 1, BrokerTransport::Quic),
            "daemon 1 is a compatible peer of 9"
        );
        assert!(
            !shm.has_peer(1, 2, BrokerTransport::Quic),
            "version mismatch is not a compatible peer"
        );
        let _ = ShmBrokerHosts::destroy(&name);
    }

    #[test]
    fn has_peer_requires_matching_transport() {
        let name = unique();
        let _ = ShmBrokerHosts::destroy(&name);
        let shm = ShmBrokerHosts::create(&name, 8).unwrap();
        shm.upsert(HostRecord {
            daemon_id: 2,
            gateway_version: 1,
            transport: BrokerTransport::TcpTls,
            broker_port: 2,
            bulk_port: 0,
            addrs: vec![[1, 0, 0, 2]],
            state: 2,
        });
        assert!(!shm.has_peer(1, 1, BrokerTransport::Quic));
        assert!(shm.has_peer(1, 1, BrokerTransport::TcpTls));
        let _ = ShmBrokerHosts::destroy(&name);
    }

    #[test]
    fn reap_stale_removes_old_records_but_keeps_self() {
        let name = unique();
        let _ = ShmBrokerHosts::destroy(&name);
        let shm = ShmBrokerHosts::create(&name, 8).unwrap();
        shm.upsert(HostRecord {
            daemon_id: 1,
            gateway_version: 1,
            transport: BrokerTransport::Quic,
            broker_port: 1,
            bulk_port: 0,
            addrs: vec![[1, 0, 0, 1]],
            state: 2,
        });
        shm.upsert(HostRecord {
            daemon_id: 2,
            gateway_version: 1,
            transport: BrokerTransport::Quic,
            broker_port: 2,
            bulk_port: 0,
            addrs: vec![[1, 0, 0, 2]],
            state: 2,
        });
        {
            let _guard = lock_host_table();
            let slots = shm.slots();
            let slot = slots
                .iter_mut()
                .find(|s| s.state.load(Ordering::Acquire) == 2 && s.daemon_id == 2)
                .expect("peer record");
            slot.last_seen_secs = slot.last_seen_secs.saturating_sub(600);
        }
        assert_eq!(shm.reap_stale(60, 1), 1);
        assert!(shm.find(1).is_some(), "the self record is kept");
        assert!(shm.find(2).is_none(), "the stale peer is removed");
        let _ = ShmBrokerHosts::destroy(&name);
    }

    #[test]
    fn open_round_trips_and_validates() {
        let name = unique();
        let _ = ShmBrokerHosts::destroy(&name);
        {
            let shm = ShmBrokerHosts::create(&name, 8).unwrap();
            shm.upsert(HostRecord {
                daemon_id: 1,
                gateway_version: 1,
                transport: BrokerTransport::Quic,
                broker_port: 1234,
                bulk_port: 0,
                addrs: vec![[127, 0, 0, 1]],
                state: 2,
            });
        }
        let reopened = ShmBrokerHosts::open(&name).unwrap();
        assert_eq!(reopened.find(1).unwrap().broker_port, 1234);
        let _ = ShmBrokerHosts::destroy(&name);
    }

    #[test]
    fn open_rejects_garbage() {
        use nix::fcntl::OFlag;
        use nix::sys::mman::shm_open;
        use nix::sys::stat::Mode;
        let name = format!("{}_garbage", unique());
        let _ = ShmBrokerHosts::destroy(&name);
        {
            let cname = std::ffi::CString::new(name.clone()).unwrap();
            let fd = shm_open(
                cname.as_c_str(),
                OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_RDWR,
                Mode::S_IRUSR | Mode::S_IWUSR,
            )
            .unwrap();
            nix::unistd::ftruncate(&fd, 4096).unwrap();
            // leave it zeroed: bad magic
        }
        assert!(ShmBrokerHosts::open(&name).is_err());
        let _ = ShmBrokerHosts::destroy(&name);
    }

    #[test]
    fn open_rejects_short_and_bad_layout() {
        use nix::fcntl::OFlag;
        use nix::sys::mman::shm_open;
        use nix::sys::stat::Mode;
        // Too small to hold the header.
        let short = format!("{}_short", unique());
        let _ = ShmBrokerHosts::destroy(&short);
        {
            let cname = std::ffi::CString::new(short.clone()).unwrap();
            let fd = shm_open(
                cname.as_c_str(),
                OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_RDWR,
                Mode::S_IRUSR | Mode::S_IWUSR,
            )
            .unwrap();
            nix::unistd::ftruncate(&fd, 8).unwrap();
        }
        assert!(ShmBrokerHosts::open(&short).is_err());
        let _ = ShmBrokerHosts::destroy(&short);

        let zero = format!("{}_bad_0", unique());
        let _ = ShmBrokerHosts::destroy(&zero);
        assert!(ShmBrokerHosts::create(&zero, 0).is_err());
        let _ = ShmBrokerHosts::destroy(&zero);

        let big = format!("{}_bad_big", unique());
        let _ = ShmBrokerHosts::destroy(&big);
        assert!(ShmBrokerHosts::create(&big, 5000).is_err());
        let _ = ShmBrokerHosts::destroy(&big);
    }

    #[test]
    fn open_or_create_survives_concurrent_cold_start() {
        for i in 0..20 {
            let name = format!("{}_coldstart_{}", unique(), i);
            let _ = ShmBrokerHosts::destroy(&name);
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
            let make = |name: String, barrier: std::sync::Arc<std::sync::Barrier>| {
                std::thread::spawn(move || {
                    barrier.wait();
                    ShmBrokerHosts::open_or_create(&name, 8).is_ok()
                })
            };
            let a = make(name.clone(), barrier.clone());
            let b = make(name.clone(), barrier.clone());
            assert!(a.join().unwrap(), "thread A failed on iteration {i}");
            assert!(b.join().unwrap(), "thread B failed on iteration {i}");
            let _ = ShmBrokerHosts::destroy(&name);
        }
    }
}
