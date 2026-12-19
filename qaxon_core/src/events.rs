use nix::sys::eventfd::{EfdFlags, EventFd};
use std::collections::HashMap;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Interval at which the background monitor thread checks deadlines/liveliness.
const MONITOR_INTERVAL: Duration = Duration::from_millis(100);

/// Opaque handle for an event.
pub type EventHandle = u64;
type DeadlineMonitorKey = (EventHandle, u64, u64);
type DeadlineMonitorState = (Duration, Instant, bool);
type LivelinessMonitorKey = (EventHandle, u64);
type LivelinessMonitorState = (Duration, Instant, bool);

/// Kind of RMW event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    /// Liveliness lost by a publisher.
    LivelinessLost,
    /// Liveliness changed for a subscription.
    LivelinessChanged,
    /// Deadline missed by a publisher.
    DeadlineMissed,
    /// Message lost by a subscription.
    MessageLost,
    /// QoS compatibility issue.
    RequestedQosCompatibility,
}

/// Internal state for a single event.
pub struct EventState {
    pub kind: EventKind,
    pub count: AtomicI64,
    pub alive_count: AtomicI64,
    pub not_alive_count: AtomicI64,
    pub last_triggered: Arc<std::sync::Mutex<Instant>>,
}

/// Monitor for RMW events (deadline, liveliness, etc.).
///
/// Each event has a handle, kind, count, and last-triggered timestamp.
/// Events are signaled via an eventfd for use with `rmw_wait`.
pub struct EventMonitor {
    events: std::sync::RwLock<HashMap<EventHandle, EventState>>,
    eventfd: EventFd,
    next_handle: AtomicU64,
    stop: Arc<AtomicBool>,
    /// Wakes the monitor immediately from its periodic sleep during shutdown.
    /// Joining a sleeping thread used to add up to `MONITOR_INTERVAL` to every
    /// ROS process teardown, which made RViz/Ogre shutdown races more likely.
    stop_lock: Arc<Mutex<()>>,
    stop_cv: Arc<Condvar>,
    /// Deadline monitors: maps (event_handle, topic_hash, publisher_gid) to (deadline Duration, last publish Instant, was_expired latch)
    deadline_monitors: std::sync::RwLock<HashMap<DeadlineMonitorKey, DeadlineMonitorState>>,
    /// Liveliness monitors: maps (event_handle, node_id) to (liveliness_lease_duration, last_asserted_instant, was_expired latch)
    liveliness_monitors: std::sync::RwLock<HashMap<LivelinessMonitorKey, LivelinessMonitorState>>,
    /// Non-zero while at least one deadline/liveliness monitor exists. The
    /// per-publish update path otherwise paid a write lock on an empty map.
    deadline_count: AtomicUsize,
    liveliness_count: AtomicUsize,
}

impl EventMonitor {
    /// Create a new EventMonitor.
    ///
    /// # Returns
    /// `Ok(EventMonitor)` on success, or an I/O error if eventfd creation fails.
    pub fn new() -> std::io::Result<Self> {
        let eventfd = EventFd::from_value_and_flags(
            0,
            EfdFlags::EFD_SEMAPHORE | EfdFlags::EFD_NONBLOCK | EfdFlags::EFD_CLOEXEC,
        )?;
        Ok(Self {
            events: std::sync::RwLock::new(HashMap::new()),
            eventfd,
            next_handle: AtomicU64::new(1),
            stop: Arc::new(AtomicBool::new(false)),
            stop_lock: Arc::new(Mutex::new(())),
            stop_cv: Arc::new(Condvar::new()),
            deadline_monitors: std::sync::RwLock::new(HashMap::new()),
            liveliness_monitors: std::sync::RwLock::new(HashMap::new()),
            deadline_count: AtomicUsize::new(0),
            liveliness_count: AtomicUsize::new(0),
        })
    }

    /// Create a new event and return its handle.
    ///
    /// # Arguments
    /// * `kind` - The kind of event
    ///
    /// # Returns
    /// Opaque event handle.
    pub fn create_event(&self, kind: EventKind) -> EventHandle {
        let handle = self.next_handle.fetch_add(1, Ordering::Relaxed);
        self.events.write().unwrap().insert(
            handle,
            EventState {
                kind,
                count: AtomicI64::new(0),
                alive_count: AtomicI64::new(0),
                not_alive_count: AtomicI64::new(0),
                last_triggered: Arc::new(std::sync::Mutex::new(Instant::now())),
            },
        );
        handle
    }

    /// Take an event, returning count, timestamp, alive_count and not_alive_count if triggered.
    ///
    /// # Arguments
    /// * `handle` - The event handle
    ///
    /// # Returns
    /// `(count, instant, alive_count, not_alive_count)` if the event was triggered, `None` otherwise.
    pub fn take_event(&self, handle: EventHandle) -> Option<(i64, Instant, i64, i64)> {
        let events = self.events.read().unwrap();
        let state = events.get(&handle)?;
        // Atomic read-modify-write: a concurrent `trigger_event` between a
        // load and a store would otherwise be silently lost.
        let count = state.count.swap(0, Ordering::AcqRel);
        let alive = state.alive_count.load(Ordering::Relaxed);
        let not_alive = state.not_alive_count.load(Ordering::Relaxed);
        let instant = *state.last_triggered.lock().unwrap();
        if count > 0 {
            // Drain the eventfd so the WaitSet doesn't keep waking up
            while self.eventfd.read().is_ok() {}
            Some((count, instant, alive, not_alive))
        } else {
            None
        }
    }

    /// Kind of an existing event, or `None` for an unknown handle.
    pub fn event_kind(&self, handle: EventHandle) -> Option<EventKind> {
        self.events
            .read()
            .unwrap()
            .get(&handle)
            .map(|state| state.kind)
    }

    /// Non-consuming pending event count.
    pub fn event_count(&self, handle: EventHandle) -> i64 {
        self.events
            .read()
            .unwrap()
            .get(&handle)
            .map(|state| state.count.load(Ordering::Acquire))
            .unwrap_or(0)
    }

    /// Destroy an event.
    ///
    /// # Arguments
    /// * `handle` - The event handle to destroy
    pub fn destroy_event(&self, handle: EventHandle) {
        self.events.write().unwrap().remove(&handle);
        {
            let mut monitors = self.deadline_monitors.write().unwrap();
            let before = monitors.len();
            monitors.retain(|(eh, _, _), _| *eh != handle);
            let removed = before - monitors.len();
            if removed > 0 {
                self.deadline_count.fetch_sub(removed, Ordering::AcqRel);
            }
        }
        {
            let mut monitors = self.liveliness_monitors.write().unwrap();
            let before = monitors.len();
            monitors.retain(|(eh, _), _| *eh != handle);
            let removed = before - monitors.len();
            if removed > 0 {
                self.liveliness_count.fetch_sub(removed, Ordering::AcqRel);
            }
        }
    }

    /// Trigger an event, incrementing its count.
    ///
    /// # Arguments
    /// * `handle` - The event handle to trigger
    pub fn trigger_event(&self, handle: EventHandle) {
        let events = self.events.read().unwrap();
        if let Some(state) = events.get(&handle) {
            state.count.fetch_add(1, Ordering::Relaxed);
            *state.last_triggered.lock().unwrap() = Instant::now();
            let _ = self.eventfd.write(1u64);
        }
    }

    /// Trigger a LivelinessChanged event, setting alive/not_alive counts and incrementing the event count.
    ///
    /// # Arguments
    /// * `handle` - The event handle
    /// * `alive` - Number of alive publishers
    /// * `not_alive` - Number of not_alive publishers
    pub fn trigger_liveliness_changed(&self, handle: EventHandle, alive: i64, not_alive: i64) {
        let events = self.events.read().unwrap();
        if let Some(state) = events.get(&handle) {
            state.alive_count.store(alive, Ordering::Relaxed);
            state.not_alive_count.store(not_alive, Ordering::Relaxed);
            state.count.fetch_add(1, Ordering::Relaxed);
            *state.last_triggered.lock().unwrap() = Instant::now();
            let _ = self.eventfd.write(1u64);
        }
    }

    /// Update the alive/not_alive counts for a LivelinessChanged event without incrementing the event count.
    ///
    /// # Arguments
    /// * `handle` - The event handle
    /// * `alive` - Number of alive publishers
    /// * `not_alive` - Number of not_alive publishers
    pub fn update_liveliness_counts(&self, handle: EventHandle, alive: i64, not_alive: i64) {
        let events = self.events.read().unwrap();
        if let Some(state) = events.get(&handle) {
            state.alive_count.store(alive, Ordering::Relaxed);
            state.not_alive_count.store(not_alive, Ordering::Relaxed);
        }
    }

    /// Get the eventfd for polling.
    ///
    /// # Returns
    /// Raw file descriptor for the eventfd.
    pub fn event_fd(&self) -> std::os::fd::RawFd {
        self.eventfd.as_raw_fd()
    }

    /// Register a deadline monitor for a topic-publisher pair.
    ///
    /// # Arguments
    /// * `event_handle` - The event handle to trigger on deadline miss
    /// * `topic_hash` - The topic hash to monitor
    /// * `publisher_gid` - The publisher GID to monitor (0 = any publisher)
    /// * `deadline` - The deadline duration
    pub fn register_deadline_monitor(
        &self,
        event_handle: EventHandle,
        topic_hash: u64,
        publisher_gid: u64,
        deadline: Duration,
    ) {
        let inserted = self.deadline_monitors.write().unwrap().insert(
            (event_handle, topic_hash, publisher_gid),
            (deadline, Instant::now(), false),
        );
        if inserted.is_none() {
            self.deadline_count.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Update the last publish time for deadline monitors matching a topic-publisher pair.
    ///
    /// When `publisher_gid` is non-zero, only the specific publisher's monitors are reset.
    /// When `publisher_gid` is 0, all monitors for the topic are reset (legacy fallback).
    ///
    /// # Arguments
    /// * `topic_hash` - The topic hash
    /// * `publisher_gid` - The publisher GID (0 = all publishers on topic)
    pub fn update_deadline_publish_time(&self, topic_hash: u64, publisher_gid: u64) {
        if self.deadline_count.load(Ordering::Relaxed) == 0 {
            return;
        }
        let now = Instant::now();
        let mut monitors = self.deadline_monitors.write().unwrap();
        if publisher_gid == 0 {
            for ((_eh, th, _gid), (_dl, last, was_expired)) in monitors.iter_mut() {
                if *th == topic_hash {
                    *last = now;
                    *was_expired = false;
                }
            }
        } else {
            for ((_eh, th, gid), (_dl, last, was_expired)) in monitors.iter_mut() {
                // A monitor registered with gid 0 watches the whole topic
                // (for example a subscription deadline). Any publisher on the
                // topic must reset it, not only a publisher whose specific
                // GID matches.
                if *th == topic_hash && (*gid == publisher_gid || *gid == 0) {
                    *last = now;
                    *was_expired = false;
                }
            }
        }
    }

    /// Check all deadline monitors and trigger events for expired deadlines.
    pub fn check_deadlines(&self) {
        if self.deadline_count.load(Ordering::Relaxed) == 0 {
            return;
        }
        let now = Instant::now();
        let mut monitors = self.deadline_monitors.write().unwrap();
        let mut expired_handles: Vec<EventHandle> = Vec::new();
        for ((eh, _th, _gid), (deadline, last, was_expired)) in monitors.iter_mut() {
            let expired = now.duration_since(*last) > *deadline;
            if expired {
                if !*was_expired {
                    expired_handles.push(*eh);
                }
                *was_expired = true;
            } else {
                *was_expired = false;
            }
        }
        drop(monitors);
        for eh in expired_handles {
            self.trigger_event(eh);
        }
    }

    /// Register a liveliness monitor for a node.
    ///
    /// # Arguments
    /// * `event_handle` - The event handle to trigger on liveliness loss
    /// * `node_id` - The node ID to monitor
    /// * `lease_duration` - The liveliness lease duration
    pub fn register_liveliness_monitor(
        &self,
        event_handle: EventHandle,
        node_id: u64,
        lease_duration: Duration,
    ) {
        let inserted = self.liveliness_monitors.write().unwrap().insert(
            (event_handle, node_id),
            (lease_duration, Instant::now(), false),
        );
        if inserted.is_none() {
            self.liveliness_count.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Assert liveliness for a node, updating last_asserted for all monitors.
    ///
    /// # Arguments
    /// * `node_id` - The node ID
    pub fn assert_liveliness(&self, node_id: u64) {
        if self.liveliness_count.load(Ordering::Relaxed) == 0 {
            return;
        }
        let now = Instant::now();
        let mut monitors = self.liveliness_monitors.write().unwrap();
        for ((_eh, nid), (_dl, last, was_expired)) in monitors.iter_mut() {
            if *nid == node_id {
                *last = now;
                *was_expired = false;
            }
        }
    }

    /// Check all liveliness monitors and trigger events for expired leases.
    /// Also computes alive/not_alive counts and triggers LivelinessChanged events.
    pub fn check_liveliness(&self) {
        if self.liveliness_count.load(Ordering::Relaxed) == 0 {
            return;
        }
        let now = Instant::now();
        let mut monitors = self.liveliness_monitors.write().unwrap();
        let mut expired_handles: Vec<EventHandle> = Vec::new();
        // Aggregate alive/not_alive per event handle so each LivelinessChanged
        // event reports only the publishers its own monitors cover, instead of
        // the session-global totals.
        let mut per_event: HashMap<EventHandle, (i64, i64)> = HashMap::new();
        for ((eh, _nid), (lease_duration, last, was_expired)) in monitors.iter_mut() {
            let expired = now.duration_since(*last) > *lease_duration;
            let entry = per_event.entry(*eh).or_insert((0, 0));
            if expired {
                if !*was_expired {
                    expired_handles.push(*eh);
                }
                *was_expired = true;
                entry.1 += 1;
            } else {
                entry.0 += 1;
                *was_expired = false;
            }
        }
        drop(monitors);

        // Trigger LivelinessLost for expired monitors
        for eh in &expired_handles {
            self.trigger_event(*eh);
        }

        // Update LivelinessChanged events with their own alive/not_alive counts
        let mut changed_handles: Vec<(EventHandle, i64, i64)> = Vec::new();
        {
            let events = self.events.read().unwrap();
            for (handle, state) in events.iter() {
                if state.kind == EventKind::LivelinessChanged {
                    let (alive, not_alive) = per_event.get(handle).copied().unwrap_or((0, 0));
                    let old_alive = state.alive_count.load(Ordering::Relaxed);
                    let old_not_alive = state.not_alive_count.load(Ordering::Relaxed);
                    if old_alive != alive || old_not_alive != not_alive {
                        changed_handles.push((*handle, alive, not_alive));
                    }
                }
            }
        }
        for (handle, a, na) in changed_handles {
            self.trigger_liveliness_changed(handle, a, na);
        }
    }

    /// Spawn a background thread that periodically checks deadlines and liveliness.
    pub fn spawn_monitor(self: &Arc<Self>) -> thread::JoinHandle<()> {
        let stop = self.stop.clone();
        let stop_lock = self.stop_lock.clone();
        let stop_cv = self.stop_cv.clone();
        let monitor = Arc::clone(self);
        thread::Builder::new()
            .name("qaxon-qos-monitor".into())
            .spawn(move || loop {
                let guard = stop_lock.lock().unwrap();
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let _ = stop_cv.wait_timeout(guard, MONITOR_INTERVAL);
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                monitor.check_deadlines();
                monitor.check_liveliness();
            })
            .expect("failed to spawn QoS monitor thread")
    }

    /// Shutdown the monitor and wake it from its periodic wait.
    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let _guard = self.stop_lock.lock().unwrap();
        self.stop_cv.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_event_monitor_create_trigger_take() {
        let monitor = EventMonitor::new().unwrap();
        let handle = monitor.create_event(EventKind::DeadlineMissed);
        monitor.trigger_event(handle);
        let (count, _instant, _, _) = monitor.take_event(handle).unwrap();
        assert_eq!(count, 1);
        assert!(monitor.take_event(handle).is_none());
        monitor.destroy_event(handle);
    }

    #[test]
    fn test_event_count_is_non_consuming() {
        let monitor = EventMonitor::new().unwrap();
        let handle = monitor.create_event(EventKind::DeadlineMissed);
        monitor.trigger_event(handle);
        assert_eq!(monitor.event_count(handle), 1);
        assert_eq!(monitor.event_count(handle), 1);
        assert_eq!(monitor.take_event(handle).unwrap().0, 1);
        assert_eq!(monitor.event_count(handle), 0);
        monitor.destroy_event(handle);
    }

    #[test]
    fn test_event_monitor_multiple_triggers() {
        let monitor = EventMonitor::new().unwrap();
        let handle = monitor.create_event(EventKind::LivelinessLost);
        for _ in 0..5 {
            monitor.trigger_event(handle);
        }
        let (count, _instant, _, _) = monitor.take_event(handle).unwrap();
        assert_eq!(count, 5);
        monitor.destroy_event(handle);
    }

    #[test]
    fn test_event_monitor_destroy() {
        let monitor = EventMonitor::new().unwrap();
        let handle = monitor.create_event(EventKind::MessageLost);
        monitor.destroy_event(handle);
        assert!(monitor.take_event(handle).is_none());
    }

    #[test]
    fn test_deadline_monitor_latch() {
        let monitor = EventMonitor::new().unwrap();
        let handle = monitor.create_event(EventKind::DeadlineMissed);
        monitor.register_deadline_monitor(handle, 1, 1, Duration::from_millis(1));
        {
            let mut monitors = monitor.deadline_monitors.write().unwrap();
            for (_k, (_dl, last, _we)) in monitors.iter_mut() {
                *last = Instant::now() - Duration::from_secs(10);
            }
        }

        // Two checks while the deadline stays violated must fire only once.
        monitor.check_deadlines();
        monitor.check_deadlines();
        let (count, _, _, _) = monitor.take_event(handle).unwrap();
        assert_eq!(count, 1);
        assert!(monitor.take_event(handle).is_none());

        // A publish resets the latch; the next violation fires again.
        monitor.update_deadline_publish_time(1, 1);
        {
            let mut monitors = monitor.deadline_monitors.write().unwrap();
            for (_k, (_dl, last, _we)) in monitors.iter_mut() {
                *last = Instant::now() - Duration::from_secs(10);
            }
        }
        monitor.check_deadlines();
        let (count, _, _, _) = monitor.take_event(handle).unwrap();
        assert_eq!(count, 1);
        monitor.destroy_event(handle);
    }

    #[test]
    fn test_liveliness_monitor_latch() {
        let monitor = EventMonitor::new().unwrap();
        let handle = monitor.create_event(EventKind::LivelinessLost);
        monitor.register_liveliness_monitor(handle, 1, Duration::from_millis(1));
        {
            let mut monitors = monitor.liveliness_monitors.write().unwrap();
            for (_k, (_dl, last, _we)) in monitors.iter_mut() {
                *last = Instant::now() - Duration::from_secs(10);
            }
        }

        // Two checks while the lease stays expired must fire only once.
        monitor.check_liveliness();
        monitor.check_liveliness();
        let (count, _, _, _) = monitor.take_event(handle).unwrap();
        assert_eq!(count, 1);
        assert!(monitor.take_event(handle).is_none());

        // Asserting liveliness resets the latch; the next expiry fires again.
        monitor.assert_liveliness(1);
        {
            let mut monitors = monitor.liveliness_monitors.write().unwrap();
            for (_k, (_dl, last, _we)) in monitors.iter_mut() {
                *last = Instant::now() - Duration::from_secs(10);
            }
        }
        monitor.check_liveliness();
        let (count, _, _, _) = monitor.take_event(handle).unwrap();
        assert_eq!(count, 1);
        monitor.destroy_event(handle);
    }

    #[test]
    fn wildcard_topic_deadline_monitor_resets_on_specific_publisher() {
        let monitor = EventMonitor::new().unwrap();
        let handle = monitor.create_event(EventKind::DeadlineMissed);
        monitor.register_deadline_monitor(handle, 77, 0, Duration::from_millis(1));
        {
            let mut monitors = monitor.deadline_monitors.write().unwrap();
            for (_k, (_dl, last, _we)) in monitors.iter_mut() {
                *last = Instant::now() - Duration::from_secs(10);
            }
        }
        // A real publisher's GID is non-zero; the wildcard monitor must reset.
        monitor.update_deadline_publish_time(77, 0x1234_5678_9abc_def0);
        monitor.check_deadlines();
        assert!(
            monitor.take_event(handle).is_none(),
            "wildcard deadline monitor must reset when its topic publishes"
        );
        monitor.destroy_event(handle);
    }

    #[test]
    fn test_destroy_event_removes_monitors() {
        let monitor = EventMonitor::new().unwrap();
        let handle = monitor.create_event(EventKind::DeadlineMissed);
        monitor.register_deadline_monitor(handle, 1, 1, Duration::from_millis(1));
        monitor.register_liveliness_monitor(handle, 1, Duration::from_millis(1));
        {
            let mut monitors = monitor.deadline_monitors.write().unwrap();
            for (_k, (_dl, last, _we)) in monitors.iter_mut() {
                *last = Instant::now() - Duration::from_secs(10);
            }
        }
        {
            let mut liveliness = monitor.liveliness_monitors.write().unwrap();
            for (_k, (_dl, last, _we)) in liveliness.iter_mut() {
                *last = Instant::now() - Duration::from_secs(10);
            }
        }

        monitor.destroy_event(handle);

        // Repeated checks on the dead handle must not accumulate eventfd tokens.
        for _ in 0..10 {
            monitor.check_deadlines();
            monitor.check_liveliness();
        }
        assert!(monitor.take_event(handle).is_none());
        assert!(monitor.deadline_monitors.read().unwrap().is_empty());
        assert!(monitor.liveliness_monitors.read().unwrap().is_empty());
    }
}
