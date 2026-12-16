//! Event-driven wakeup word for the host broker.
//!
//! The broker's relay loop must react to a local publish immediately instead of
//! polling the SHM rings on a fixed interval. The rings' eventfds cannot be
//! used: subscribers drain the tokens (`wait.rs`), so a broker read would steal
//! their wakeups. Instead the broker and every gateway-mode publisher map one
//! tiny shared object containing a futex word. A publisher increments the word
//! and calls `FUTEX_WAKE`; the broker waits on it. The word carries no data, so
//! multiple domains sharing it only cause harmless extra wakeups.

use std::ffi::CString;
use std::io;
use std::num::NonZeroUsize;
use std::os::fd::AsRawFd;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use nix::fcntl::OFlag;
use nix::sys::mman::{mmap, munmap, shm_open, shm_unlink, MapFlags, ProtFlags};
use nix::sys::stat::Mode;

/// Default shared-memory name of the host-wide broker wake word.
pub const BROKER_WAKE_SHM: &str = "/qaxon_broker_wake";

const MAGIC: u32 = 0x4257_4b31; // "BWK1"
const LAYOUT: u32 = 1;

#[repr(C)]
struct WakeHeader {
    magic: AtomicU32,
    layout: u32,
    /// 1 while a broker is attached and waiting. Publishers skip the syscall
    /// when it is 0.
    active: AtomicU32,
    _pad: u32,
    /// Futex word; only the low 32 bits participate in `futex(2)`.
    counter: AtomicU64,
}

/// Wake-word SHM name; `QAXON_BROKER_WAKE_SHM` overrides the default.
pub fn broker_wake_shm_name() -> String {
    std::env::var("QAXON_BROKER_WAKE_SHM").unwrap_or_else(|_| BROKER_WAKE_SHM.to_string())
}

/// A mapped broker wake word. Cheap to signal; the broker blocks on it via
/// [`BrokerWake::wait`].
pub struct BrokerWake {
    ptr: *mut WakeHeader,
    size: usize,
}

// SAFETY: `BrokerWake` is a handle to a process-shared mmap region whose fields
// are all atomics. The mapping is valid for the struct's lifetime (released in
// `Drop`), so sharing `&BrokerWake` across threads and sending it is sound.
unsafe impl Send for BrokerWake {}
unsafe impl Sync for BrokerWake {}

impl BrokerWake {
    fn header(&self) -> &WakeHeader {
        unsafe { &*self.ptr }
    }

    fn create(name: &str) -> io::Result<Self> {
        let cname = CString::new(name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "null byte in name"))?;
        let fd = shm_open(
            cname.as_c_str(),
            OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_RDWR,
            Mode::S_IRUSR | Mode::S_IWUSR,
        )?;
        let size = std::mem::size_of::<WakeHeader>();
        if let Err(error) = nix::unistd::ftruncate(&fd, size as i64) {
            let _ = shm_unlink(cname.as_c_str());
            return Err(error.into());
        }
        let ptr = match unsafe {
            mmap(
                None,
                NonZeroUsize::new(size).unwrap(),
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_SHARED,
                &fd,
                0,
            )
        } {
            Ok(ptr) => ptr,
            Err(error) => {
                let _ = shm_unlink(cname.as_c_str());
                return Err(error.into());
            }
        };
        let header_ptr = ptr.as_ptr() as *mut WakeHeader;
        unsafe {
            std::ptr::write(
                header_ptr,
                WakeHeader {
                    magic: AtomicU32::new(0),
                    layout: LAYOUT,
                    active: AtomicU32::new(0),
                    _pad: 0,
                    counter: AtomicU64::new(0),
                },
            );
            std::sync::atomic::fence(Ordering::Release);
            (*header_ptr).magic.store(MAGIC, Ordering::Release);
        }
        Ok(Self {
            ptr: header_ptr,
            size,
        })
    }

    fn open(name: &str) -> io::Result<Self> {
        let cname = CString::new(name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "null byte in name"))?;
        let fd = shm_open(cname.as_c_str(), OFlag::O_RDWR, Mode::empty())?;
        let stat = nix::sys::stat::fstat(fd.as_raw_fd())?;
        let size = std::mem::size_of::<WakeHeader>();
        if stat.st_size < size as i64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "broker wake SHM smaller than header",
            ));
        }
        let ptr = unsafe {
            mmap(
                None,
                NonZeroUsize::new(size).unwrap(),
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_SHARED,
                &fd,
                0,
            )?
        };
        let header = unsafe { &*(ptr.as_ptr() as *const WakeHeader) };
        let magic = header.magic.load(Ordering::Acquire);
        let layout = header.layout;
        if magic != MAGIC || layout != LAYOUT {
            unsafe {
                let _ = munmap(ptr, size);
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "broker wake magic/layout mismatch",
            ));
        }
        Ok(Self {
            ptr: ptr.as_ptr() as *mut WakeHeader,
            size,
        })
    }

    /// Open the wake word, creating it if absent. The broker and every
    /// gateway-mode publisher use this, so either side may start first.
    pub fn open_or_create(name: &str) -> io::Result<Self> {
        const RETRIES: usize = 200;
        const RETRY_DELAY: Duration = Duration::from_millis(5);

        match Self::open(name) {
            Ok(wake) => return Ok(wake),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::InvalidData
                ) => {}
            Err(error) => return Err(error),
        }

        match Self::create(name) {
            Ok(wake) => Ok(wake),
            Err(create_error)
                if matches!(
                    create_error.kind(),
                    io::ErrorKind::AlreadyExists | io::ErrorKind::InvalidData
                ) =>
            {
                let last = create_error;
                for _ in 0..RETRIES {
                    match Self::open(name) {
                        Ok(wake) => return Ok(wake),
                        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                            std::thread::sleep(RETRY_DELAY);
                            continue;
                        }
                        Err(error) => return Err(error),
                    }
                }
                Err(last)
            }
            Err(create_error) => Err(create_error),
        }
    }

    /// Remove the wake-word object. Only the broker that owns it should call
    /// this on shutdown.
    pub fn destroy(name: &str) -> io::Result<()> {
        let cname = CString::new(name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "null byte in name"))?;
        shm_unlink(cname.as_c_str())?;
        Ok(())
    }

    /// Mark whether a broker is attached and waiting.
    pub fn set_active(&self, active: bool) {
        self.header()
            .active
            .store(u32::from(active), Ordering::Release);
    }

    pub fn is_active(&self) -> bool {
        self.header().active.load(Ordering::Acquire) == 1
    }

    /// Current futex value (low 32 bits of the counter).
    pub fn counter(&self) -> u32 {
        self.header().counter.load(Ordering::Acquire) as u32
    }

    /// Wake an attached broker, if any. A no-op syscall-free path when no
    /// broker is active.
    pub fn signal(&self) {
        if !self.is_active() {
            return;
        }
        self.header().counter.fetch_add(1, Ordering::Release);
        futex_wake(&self.header().counter);
    }

    /// Block until the counter differs from `expected` or `timeout` elapses.
    /// `expected` must have been read before the corresponding data check so a
    /// publish that lands in between forces an immediate return.
    pub fn wait(&self, expected: u32, timeout: Duration) {
        futex_wait_timeout(&self.header().counter, expected, timeout);
    }
}

impl Drop for BrokerWake {
    fn drop(&mut self) {
        if let Some(ptr) = NonNull::new(self.ptr as *mut std::ffi::c_void) {
            unsafe {
                let _ = munmap(ptr, self.size);
            }
        }
    }
}

fn futex_wake(addr: &AtomicU64) {
    let ptr = addr as *const AtomicU64 as *const u32;
    unsafe {
        libc::syscall(libc::SYS_futex, ptr, libc::FUTEX_WAKE, i32::MAX);
    }
}

fn futex_wait_timeout(addr: &AtomicU64, expected: u32, timeout: Duration) {
    let ptr = addr as *const AtomicU64 as *const u32;
    let ts = libc::timespec {
        tv_sec: timeout.as_secs() as libc::time_t,
        tv_nsec: timeout.subsec_nanos() as libc::c_long,
    };
    unsafe {
        libc::syscall(
            libc::SYS_futex,
            ptr,
            libc::FUTEX_WAIT,
            expected,
            &ts as *const libc::timespec,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64 as Counter;
    use std::sync::Arc;
    use std::time::Instant;

    static NEXT_ID: Counter = Counter::new(0);

    fn unique_name(label: &str) -> String {
        format!(
            "/qaxon_broker_wake_test_{}_{}_{}",
            std::process::id(),
            label,
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        )
    }

    #[test]
    fn signal_wakes_a_waiter_promptly() {
        let name = unique_name("wake");
        let wake = Arc::new(BrokerWake::open_or_create(&name).unwrap());
        wake.set_active(true);
        let waiter = {
            let wake = wake.clone();
            std::thread::spawn(move || {
                let expected = wake.counter();
                let start = Instant::now();
                wake.wait(expected, Duration::from_secs(5));
                start.elapsed()
            })
        };
        // Give the waiter time to enter futex(2).
        std::thread::sleep(Duration::from_millis(50));
        wake.signal();
        let elapsed = waiter.join().unwrap();
        assert!(
            elapsed < Duration::from_millis(500),
            "signal must wake the waiter promptly, took {elapsed:?}"
        );
        assert_eq!(wake.counter(), 1);
        BrokerWake::destroy(&name).unwrap();
    }

    #[test]
    fn signal_is_a_noop_before_the_broker_attaches() {
        let name = unique_name("inactive");
        let wake = BrokerWake::open_or_create(&name).unwrap();
        wake.signal();
        assert_eq!(wake.counter(), 0, "inactive wake word must not count");
        wake.set_active(true);
        wake.signal();
        assert_eq!(wake.counter(), 1);
        BrokerWake::destroy(&name).unwrap();
    }

    #[test]
    fn wait_returns_after_timeout_when_idle() {
        let name = unique_name("timeout");
        let wake = BrokerWake::open_or_create(&name).unwrap();
        wake.set_active(true);
        let expected = wake.counter();
        let start = Instant::now();
        wake.wait(expected, Duration::from_millis(50));
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(40),
            "returned too early: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "waited too long: {elapsed:?}"
        );
        BrokerWake::destroy(&name).unwrap();
    }

    #[test]
    fn open_or_create_shares_one_word_across_handles() {
        let name = unique_name("shared");
        let first = BrokerWake::open_or_create(&name).unwrap();
        let second = BrokerWake::open_or_create(&name).unwrap();
        first.set_active(true);
        second.signal();
        assert_eq!(first.counter(), 1, "handles must map the same object");
        BrokerWake::destroy(&name).unwrap();
    }
}
