use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

const SHM_SOCKET_DIR: &str = "/tmp/qaxon_shm";

/// Bounded handshake budget: if the serving thread is gone or unresponsive,
/// subscription creation falls back to polling instead of hanging forever.
const SCM_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);
/// A new owner creates the marker before writing its hub name. A concurrent
/// claimant can observe the empty file; allow the owner to finish before
/// treating the marker as stale and stealing the channel.
const OWNER_WRITE_GRACE: Duration = Duration::from_millis(100);

fn shm_socket_path(topic_hash: u64) -> String {
    format!("{}/{:016x}.sock", SHM_SOCKET_DIR, topic_hash)
}

/// Path of this process's shared eventfd hub socket.
fn shm_hub_path() -> String {
    format!("{}/hub_{}.sock", SHM_SOCKET_DIR, std::process::id())
}

/// Per-channel owner marker: contains the hub socket file name of the process
/// that serves the channel's eventfd (e.g. `hub_1234.sock`).
fn shm_owner_path(topic_hash: u64) -> String {
    format!("{}/{:016x}.owner", SHM_SOCKET_DIR, topic_hash)
}

/// Process-wide reference counts for channels this process serves through the
/// eventfd hub.  Several `LocalPubSub` handles on the same topic in one process
/// share a single hub registration, so the registration must only be released
/// once the last handle drops.
static OWNER_REFCOUNTS: OnceLock<Mutex<HashMap<u64, usize>>> = OnceLock::new();

fn owner_refcounts() -> &'static Mutex<HashMap<u64, usize>> {
    OWNER_REFCOUNTS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn retain_owner(topic_hash: u64) {
    *owner_refcounts()
        .lock()
        .unwrap()
        .entry(topic_hash)
        .or_insert(0) += 1;
}

/// Process-wide rendezvous for cross-process eventfd handoff.
///
/// Each channel used to bind its own Unix socket plus a serving thread, so a
/// node with many topics (or a remote-only deployment that never receives
/// same-host wakeups) held one socket + two eventfds per channel. A single
/// hub socket per process serves the eventfd of every channel the process
/// owns; the per-channel `.owner` file records which process serves it, so a
/// subscriber can find the owner without a socket per topic.
pub struct EventFdHub {
    listener: UnixListener,
    registry: Mutex<HashMap<u64, OwnedFd>>,
    stop: Arc<AtomicBool>,
    wake: OwnedFd,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl EventFdHub {
    /// Return the process-wide hub, creating it on first use.
    pub fn get() -> io::Result<Arc<Self>> {
        static HUB: OnceLock<io::Result<Arc<EventFdHub>>> = OnceLock::new();
        HUB.get_or_init(Self::bind)
            .as_ref()
            .map(Arc::clone)
            .map_err(|e| io::Error::new(e.kind(), e.to_string()))
    }

    fn bind() -> io::Result<Arc<Self>> {
        let _ = std::fs::create_dir_all(SHM_SOCKET_DIR);
        // A stale socket from a previous process with the same PID (or a
        // crashed run) must not block the new hub.
        let path = shm_hub_path();
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path)?;
        let wake = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if wake < 0 {
            let _ = std::fs::remove_file(&path);
            return Err(io::Error::last_os_error());
        }
        let hub = Arc::new(Self {
            listener,
            registry: Mutex::new(HashMap::new()),
            stop: Arc::new(AtomicBool::new(false)),
            wake: unsafe { OwnedFd::from_raw_fd(wake) },
            thread: Mutex::new(None),
        });
        let thread_hub = hub.clone();
        match std::thread::Builder::new()
            .name("qaxon-evtfd-hub".into())
            .spawn(move || {
                Self::serve_loop(&thread_hub);
            }) {
            Ok(handle) => {
                *hub.thread.lock().unwrap() = Some(handle);
                Ok(hub)
            }
            Err(e) => {
                let _ = std::fs::remove_file(&path);
                Err(e)
            }
        }
    }

    /// Serve eventfds to every process that requests a channel we own.
    fn serve_loop(hub: &EventFdHub) {
        let _ = hub.listener.set_nonblocking(true);
        let mut poll_fds = [
            libc::pollfd {
                fd: hub.listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: hub.wake.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        while !hub.stop.load(Ordering::Acquire) {
            poll_fds[0].revents = 0;
            poll_fds[1].revents = 0;
            let ret =
                unsafe { libc::poll(poll_fds.as_mut_ptr(), poll_fds.len() as libc::nfds_t, -1) };
            if ret < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if (poll_fds[1].revents & libc::POLLIN) != 0 || hub.stop.load(Ordering::Acquire) {
                break;
            }
            if (poll_fds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                break;
            }
            if (poll_fds[0].revents & libc::POLLIN) == 0 {
                continue;
            }
            loop {
                match hub.listener.accept() {
                    Ok((stream, _peer_addr)) => {
                        hub.handle_client(stream);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        break;
                    }
                    Err(_) => {
                        break;
                    }
                }
            }
        }
    }

    fn handle_client(&self, stream: UnixStream) {
        if !peer_is_trusted(&stream) {
            return;
        }
        let socket = socket2::SockRef::from(&stream);
        let _ = socket.set_read_timeout(Some(SCM_HANDSHAKE_TIMEOUT));
        let _ = socket.set_write_timeout(Some(SCM_HANDSHAKE_TIMEOUT));
        let mut hash_buf = [0u8; 8];
        if std::io::Read::read_exact(&mut &stream, &mut hash_buf).is_err() {
            return;
        }
        let topic_hash = u64::from_be_bytes(hash_buf);
        // A concurrent claimant may have created the owner marker but not yet
        // registered its eventfd.  Wait briefly for the registration instead of
        // reporting "no owner", which the caller would treat as a stale marker
        // and steal the channel from the live owner.
        let deadline = std::time::Instant::now() + Duration::from_millis(200);
        let mut eventfd = None;
        while std::time::Instant::now() < deadline {
            if let Some(dup) = self.dup_registered(topic_hash) {
                eventfd = Some(dup);
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        if let Some(eventfd) = eventfd {
            let _ = send_fd(&stream, eventfd.as_raw_fd());
        }
    }

    /// Register the eventfd this process serves for a channel.
    ///
    /// The hub keeps its own descriptor rather than the caller's: the owning
    /// `LocalPubSub` may drop while another handle in the same process is
    /// still alive, and the hub must remain able to serve the same eventfd.
    fn register(&self, topic_hash: u64, eventfd: RawFd) -> io::Result<()> {
        let dup = unsafe { libc::fcntl(eventfd, libc::F_DUPFD_CLOEXEC, 3) };
        if dup < 0 {
            return Err(io::Error::last_os_error());
        }
        self.registry
            .lock()
            .unwrap()
            .insert(topic_hash, unsafe { OwnedFd::from_raw_fd(dup) });
        Ok(())
    }

    fn dup_registered(&self, topic_hash: u64) -> Option<OwnedFd> {
        let registry = self.registry.lock().unwrap();
        let fd = registry.get(&topic_hash)?.as_raw_fd();
        let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
        (dup >= 0).then(|| unsafe { OwnedFd::from_raw_fd(dup) })
    }

    /// Remove a channel registration and its owner marker.
    fn release(&self, topic_hash: u64) {
        self.registry.lock().unwrap().remove(&topic_hash);
        let _ = std::fs::remove_file(shm_owner_path(topic_hash));
    }

    #[cfg(test)]
    fn is_registered(&self, topic_hash: u64) -> bool {
        self.registry.lock().unwrap().contains_key(&topic_hash)
    }
}

impl Drop for EventFdHub {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let val = 1u64;
        unsafe {
            libc::write(
                self.wake.as_raw_fd(),
                &val as *const u64 as *const libc::c_void,
                8,
            );
        }
        if let Ok(mut handle) = self.thread.lock() {
            if let Some(handle) = handle.take() {
                let _ = handle.join();
            }
        }
        let _ = std::fs::remove_file(shm_hub_path());
    }
}

fn peer_is_trusted(stream: &UnixStream) -> bool {
    let mut creds: libc::ucred = unsafe { std::mem::zeroed() };
    let mut creds_len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let ret = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut creds as *mut _ as *mut std::ffi::c_void,
            &mut creds_len,
        )
    };
    if ret < 0 {
        return false;
    }
    creds.uid == 0 || creds.uid == (unsafe { libc::getuid() })
}

/// How a process should obtain a channel's wakeup descriptor.
#[derive(Debug, PartialEq, Eq)]
pub enum EventFdClaim {
    /// This process registered the channel; use the caller's own eventfd.
    Owner,
    /// Another handle in this process already owns the channel. The returned
    /// descriptor is a dup of the owner eventfd and must be closed by the
    /// caller; it is part of the same owner reference count.
    SameProcess(RawFd),
    /// Another process owns the channel. The returned descriptor is a dup
    /// received over SCM_RIGHTS and must be closed by the caller.
    Remote(RawFd),
}

/// Become (or stay behind) the process serving a channel's eventfd, and
/// return the cross-process eventfd to watch when another process owns the
/// channel.
///
/// Stale owner markers left by crashed processes are removed and re-claimed.
pub fn claim_or_receive_eventfd(
    hub: &Arc<EventFdHub>,
    topic_hash: u64,
    own_eventfd: RawFd,
) -> io::Result<EventFdClaim> {
    if let Some(dup) = hub.dup_registered(topic_hash) {
        retain_owner(topic_hash);
        return Ok(EventFdClaim::SameProcess(dup.into_raw_fd()));
    }
    let owner_path = shm_owner_path(topic_hash);
    for _ in 0..4 {
        if let Some(dup) = hub.dup_registered(topic_hash) {
            retain_owner(topic_hash);
            return Ok(EventFdClaim::SameProcess(dup.into_raw_fd()));
        }
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&owner_path)
        {
            Ok(mut file) => {
                let mut hub_name = shm_hub_path();
                if let Some(name) = hub_name.rsplit('/').next() {
                    hub_name = name.to_string();
                }
                if writeln!(file, "{}", hub_name).is_err() {
                    let _ = std::fs::remove_file(&owner_path);
                    return Err(io::Error::last_os_error());
                }
                if let Err(error) = hub.register(topic_hash, own_eventfd) {
                    let _ = std::fs::remove_file(&owner_path);
                    return Err(error);
                }
                retain_owner(topic_hash);
                return Ok(EventFdClaim::Owner);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                match receive_eventfd_from_owner_with_grace(topic_hash) {
                    Ok(fd) => {
                        return Ok(EventFdClaim::Remote(fd));
                    }
                    Err(_) => {
                        // The owner marker is stale (owner died or is gone);
                        // clear it and retry the claim. The grace period above
                        // covers the winner's create-then-write window.
                        let _ = std::fs::remove_file(&owner_path);
                        continue;
                    }
                }
            }
            Err(e) => {
                return Err(e);
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("could not claim or receive eventfd for channel {topic_hash:x}"),
    ))
}

/// Fast local liveness check for a PID parsed out of an eventfd owner marker.
/// The full starttime check is not needed here because the marker is only a
/// wakeup hint and is revalidated by the eventfd handshake itself.
fn owner_pid_is_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let Some(after_paren) = stat.rfind(')') else {
        return false;
    };
    let state = stat[after_paren + 1..].trim_start().chars().next();
    !matches!(state, None | Some('Z') | Some('X') | Some('x'))
}

fn owner_pid_from_hub_name(owner: &str) -> Option<u32> {
    let stem = owner.strip_prefix("hub_")?.strip_suffix(".sock")?;
    stem.parse::<u32>().ok()
}

/// Fetch the eventfd a channel owner serves from its hub socket.
fn receive_eventfd_from_owner(topic_hash: u64) -> io::Result<RawFd> {
    let owner_path = shm_owner_path(topic_hash);
    let owner = std::fs::read_to_string(&owner_path)?;
    let owner = owner.trim();
    if owner.is_empty() || owner.contains('/') || owner_pid_from_hub_name(owner).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid eventfd hub owner",
        ));
    }
    if let Some(pid) = owner_pid_from_hub_name(owner) {
        if !owner_pid_is_alive(pid) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "eventfd owner process is gone",
            ));
        }
    }
    let hub_path = format!("{}/{}", SHM_SOCKET_DIR, owner);
    if !std::path::Path::new(&hub_path).exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "eventfd owner hub socket is gone",
        ));
    }
    let mut stream = connect_with_timeout(&hub_path)?;
    let socket = socket2::SockRef::from(&stream);
    socket.set_read_timeout(Some(SCM_HANDSHAKE_TIMEOUT))?;
    socket.set_write_timeout(Some(SCM_HANDSHAKE_TIMEOUT))?;
    stream.write_all(&topic_hash.to_be_bytes())?;
    match receive_fd(&stream) {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            Err(io::Error::from(io::ErrorKind::TimedOut))
        }
        other => other,
    }
}

/// Fetch an owner eventfd, tolerating only an incomplete marker created by a
/// concurrent owner that has not finished writing its hub name yet.
fn receive_eventfd_from_owner_with_grace(topic_hash: u64) -> io::Result<RawFd> {
    let start = std::time::Instant::now();
    loop {
        match receive_eventfd_from_owner(topic_hash) {
            Ok(fd) => return Ok(fd),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::InvalidData
                        | io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::WouldBlock
                ) && start.elapsed() < OWNER_WRITE_GRACE =>
            {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(error) => return Err(error),
        }
    }
}

/// Drop a channel registration made by this process.
pub fn release_eventfd_claim(topic_hash: u64) {
    // Only the last local handle on the channel may tear down the shared hub
    // registration; otherwise closing one of several same-topic endpoints in a
    // process would stop cross-process wakeups for the still-live ones.
    let last = {
        let mut counts = owner_refcounts().lock().unwrap();
        match counts.get_mut(&topic_hash) {
            Some(count) if *count > 1 => {
                *count -= 1;
                false
            }
            Some(_) => {
                counts.remove(&topic_hash);
                true
            }
            None => false,
        }
    };
    if !last {
        return;
    }
    if let Ok(hub) = EventFdHub::get() {
        hub.release(topic_hash);
    } else {
        let _ = std::fs::remove_file(shm_owner_path(topic_hash));
    }
}

/// Connect to a UNIX stream socket with a bounded handshake.
fn connect_with_timeout(path: &str) -> io::Result<UnixStream> {
    let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
    let addr = socket2::SockAddr::unix(path)?;
    socket.set_read_timeout(Some(SCM_HANDSHAKE_TIMEOUT))?;
    socket.connect_timeout(&addr, SCM_HANDSHAKE_TIMEOUT)?;
    Ok(socket.into())
}

/// Publisher side: listen on a UNIX socket and serve eventfd to subscribers.
pub struct EventFdServer {
    listener: UnixListener,
    socket_path: String,
}

impl EventFdServer {
    pub fn bind(topic_hash: u64) -> io::Result<Self> {
        let _ = std::fs::create_dir_all(SHM_SOCKET_DIR);
        let path = shm_socket_path(topic_hash);
        match UnixListener::bind(&path) {
            Ok(listener) => Ok(Self {
                listener,
                socket_path: path,
            }),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => match UnixStream::connect(&path) {
                Ok(_) => Err(e),
                Err(_) => {
                    let _ = std::fs::remove_file(&path);
                    let listener = UnixListener::bind(&path)?;
                    Ok(Self {
                        listener,
                        socket_path: path,
                    })
                }
            },
            Err(e) => Err(e),
        }
    }

    /// Accept a single subscriber connection and send them the eventfd (for tests).
    pub fn serve_eventfd_single(&self, eventfd: RawFd) -> io::Result<()> {
        let (stream, _peer_addr) = self.listener.accept()?;
        let mut creds: libc::ucred = unsafe { std::mem::zeroed() };
        let mut creds_len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let ret = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut creds as *mut _ as *mut std::ffi::c_void,
                &mut creds_len,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        if creds.uid != 0 && creds.uid != (unsafe { libc::getuid() }) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "untrusted peer",
            ));
        }
        send_fd(&stream, eventfd)?;
        Ok(())
    }

    /// Accept subscriber connections in a loop and send them the eventfd.
    pub fn serve_eventfd_loop(&self, eventfd: RawFd) {
        let stop = Arc::new(AtomicBool::new(false));
        let wake_fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if wake_fd < 0 {
            return;
        }
        self.serve_eventfd_loop_until(eventfd, stop, wake_fd);
        let _ = unsafe { libc::close(wake_fd) };
    }

    /// Accept subscriber connections until `stop` is set or `wake_fd` is signaled.
    pub fn serve_eventfd_loop_until(&self, eventfd: RawFd, stop: Arc<AtomicBool>, wake_fd: RawFd) {
        let _ = self.listener.set_nonblocking(true);
        let mut poll_fds = [
            libc::pollfd {
                fd: self.listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: wake_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        while !stop.load(Ordering::Acquire) {
            poll_fds[0].revents = 0;
            poll_fds[1].revents = 0;
            let ret =
                unsafe { libc::poll(poll_fds.as_mut_ptr(), poll_fds.len() as libc::nfds_t, -1) };
            if ret < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if (poll_fds[1].revents & libc::POLLIN) != 0 || stop.load(Ordering::Acquire) {
                break;
            }
            if (poll_fds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                break;
            }
            if (poll_fds[0].revents & libc::POLLIN) == 0 {
                continue;
            }
            loop {
                match self.listener.accept() {
                    Ok((stream, _peer_addr)) => {
                        let mut creds: libc::ucred = unsafe { std::mem::zeroed() };
                        let mut creds_len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
                        let ret = unsafe {
                            libc::getsockopt(
                                stream.as_raw_fd(),
                                libc::SOL_SOCKET,
                                libc::SO_PEERCRED,
                                &mut creds as *mut _ as *mut std::ffi::c_void,
                                &mut creds_len,
                            )
                        };
                        if ret >= 0 && (creds.uid == 0 || creds.uid == (unsafe { libc::getuid() }))
                        {
                            let _ = send_fd(&stream, eventfd);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        break;
                    }
                    Err(_) => {
                        break;
                    }
                }
            }
        }
    }
}

impl Drop for EventFdServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Subscriber side: connect to a publisher's socket and receive the eventfd.
pub fn receive_eventfd(topic_hash: u64) -> io::Result<RawFd> {
    let path = shm_socket_path(topic_hash);
    let stream = connect_with_timeout(&path)?;
    match receive_fd(&stream) {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            Err(io::Error::from(io::ErrorKind::TimedOut))
        }
        other => other,
    }
}

fn send_fd(stream: &UnixStream, fd: RawFd) -> io::Result<()> {
    let socket = socket2::SockRef::from(stream);
    socket.set_write_timeout(Some(SCM_HANDSHAKE_TIMEOUT))?;
    let data = [0u8; 1];
    let mut iov = [std::io::IoSlice::new(&data)];
    let mut cmsg = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = iov.as_mut_ptr() as *mut libc::iovec;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg.as_mut_ptr() as *mut _;
    msg.msg_controllen = cmsg.len();

    unsafe {
        let cmsg_hdr = libc::CMSG_FIRSTHDR(&mut msg as *mut libc::msghdr);
        if cmsg_hdr.is_null() {
            return Err(io::Error::other("CMSG_FIRSTHDR failed"));
        }
        (*cmsg_hdr).cmsg_level = libc::SOL_SOCKET;
        (*cmsg_hdr).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg_hdr).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
        std::ptr::write(libc::CMSG_DATA(cmsg_hdr) as *mut RawFd, fd);
        msg.msg_controllen = (*cmsg_hdr).cmsg_len as _;
    }

    let ret = unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) };
    if ret < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock {
            return Err(io::Error::from(io::ErrorKind::TimedOut));
        }
        return Err(err);
    }
    Ok(())
}

fn receive_fd(stream: &UnixStream) -> io::Result<RawFd> {
    let mut data = [0u8; 1];
    let mut iov = [std::io::IoSliceMut::new(&mut data)];
    let mut cmsg = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = iov.as_mut_ptr() as *mut libc::iovec;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg.as_mut_ptr() as *mut _;
    msg.msg_controllen = cmsg.len();

    let ret = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, 0) };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }

    if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
        // Truncated control data is untrusted. The kernel still installs any
        // fds that fit into the buffer, so close the one we can see and bail.
        unsafe {
            let cmsg_hdr = libc::CMSG_FIRSTHDR(&msg as *const libc::msghdr as *mut libc::msghdr);
            if !cmsg_hdr.is_null()
                && (*cmsg_hdr).cmsg_level == libc::SOL_SOCKET
                && (*cmsg_hdr).cmsg_type == libc::SCM_RIGHTS
                && ((*cmsg_hdr).cmsg_len as usize)
                    >= (libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as usize)
            {
                let fd = std::ptr::read(libc::CMSG_DATA(cmsg_hdr) as *const RawFd);
                if fd >= 0 {
                    let _ = libc::close(fd);
                }
            }
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated control message",
        ));
    }

    unsafe {
        let cmsg_hdr = libc::CMSG_FIRSTHDR(&msg as *const libc::msghdr as *mut libc::msghdr);
        if cmsg_hdr.is_null() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "no cmsg"));
        }
        if (*cmsg_hdr).cmsg_level != libc::SOL_SOCKET || (*cmsg_hdr).cmsg_type != libc::SCM_RIGHTS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected cmsg type",
            ));
        }
        let fd = std::ptr::read(libc::CMSG_DATA(cmsg_hdr) as *const RawFd);
        // Received fds must not leak into exec'd children.
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
        Ok(fd)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sys::eventfd::{EfdFlags, EventFd};

    #[test]
    fn test_scm_rights_roundtrip() {
        let efd = EventFd::from_value_and_flags(0, EfdFlags::EFD_SEMAPHORE).unwrap();
        let efd_raw = efd.as_raw_fd();

        let server = EventFdServer::bind(0x1234).unwrap();
        let server_handle = std::thread::spawn(move || {
            server.serve_eventfd_single(efd_raw).unwrap();
        });

        let received = receive_eventfd(0x1234).unwrap();
        server_handle.join().unwrap();

        assert!(received >= 0);
        let ret = unsafe { libc::write(received, &1u64 as *const u64 as *const _, 8) };
        assert_eq!(ret, 8);
    }

    #[test]
    fn test_eventfd_server_loop_can_stop() {
        let efd = EventFd::from_value_and_flags(0, EfdFlags::EFD_SEMAPHORE).unwrap();
        let wake = EventFd::from_value_and_flags(0, EfdFlags::EFD_NONBLOCK).unwrap();
        let wake_raw = wake.as_raw_fd();
        let server = EventFdServer::bind(0x5678).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let handle = std::thread::spawn(move || {
            server.serve_eventfd_loop_until(efd.as_raw_fd(), stop_thread, wake_raw);
        });

        stop.store(true, Ordering::Release);
        wake.write(1).unwrap();
        handle.join().unwrap();
    }

    #[test]
    fn test_hub_claim_and_receive_roundtrip() {
        let efd = EventFd::from_value_and_flags(0, EfdFlags::EFD_SEMAPHORE).unwrap();
        let hub = EventFdHub::get().unwrap();
        let topic = 0xabcdef1234u64;
        let _ = std::fs::remove_file(shm_owner_path(topic));

        // First claim: this process serves the channel.
        assert!(matches!(
            claim_or_receive_eventfd(&hub, topic, efd.as_raw_fd()).unwrap(),
            EventFdClaim::Owner
        ));
        assert!(hub.is_registered(topic));

        // A second claim in the same process gets a dup of the owner eventfd,
        // not its own unrelated eventfd.
        let dup = match claim_or_receive_eventfd(&hub, topic, efd.as_raw_fd()).unwrap() {
            EventFdClaim::SameProcess(fd) => fd,
            other => panic!("expected SameProcess, got {other:?}"),
        };
        unsafe {
            libc::close(dup);
        }

        // Fetching from the owner (ourselves) returns a working eventfd.
        let received = receive_eventfd_from_owner(topic).unwrap();
        let ret = unsafe { libc::write(received, &1u64 as *const u64 as *const _, 8) };
        assert_eq!(ret, 8);
        let mut val = 0u64;
        assert_eq!(
            unsafe { libc::read(received, &mut val as *mut _ as *mut _, 8) },
            8
        );
        unsafe {
            libc::close(received);
        }

        release_eventfd_claim(topic);
        // The second claim above added a reference, so one release is not
        // enough to tear the shared registration down.
        assert!(hub.is_registered(topic));
        release_eventfd_claim(topic);
        assert!(!hub.is_registered(topic));
        assert!(!std::path::Path::new(&shm_owner_path(topic)).exists());
    }

    #[test]
    fn test_hub_recovers_stale_owner() {
        let efd = EventFd::from_value_and_flags(0, EfdFlags::EFD_SEMAPHORE).unwrap();
        let hub = EventFdHub::get().unwrap();
        let topic = 0xfeedbeefu64;
        let _ = std::fs::remove_file(shm_owner_path(topic));

        // A dead owner left its marker behind; the claim must clear it and
        // take over immediately instead of waiting out the owner-write grace.
        std::fs::write(shm_owner_path(topic), "hub_999999.sock").unwrap();
        let start = std::time::Instant::now();
        assert!(matches!(
            claim_or_receive_eventfd(&hub, topic, efd.as_raw_fd()).unwrap(),
            EventFdClaim::Owner
        ));
        assert!(
            start.elapsed() < OWNER_WRITE_GRACE / 2,
            "stale owner recovery waited {:?}",
            start.elapsed()
        );
        assert!(hub.is_registered(topic));

        release_eventfd_claim(topic);
        assert!(!std::path::Path::new(&shm_owner_path(topic)).exists());
    }
}
