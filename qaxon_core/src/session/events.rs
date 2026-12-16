use super::Session;
use crate::events::EventKind;

impl Session {
    pub fn create_event(&self, kind: EventKind) -> Option<u64> {
        self.event_monitor.as_ref().map(|m| m.create_event(kind))
    }

    pub fn take_event(&self, handle: u64) -> Option<(i64, std::time::Instant, i64, i64)> {
        self.event_monitor
            .as_ref()
            .and_then(|m| m.take_event(handle))
    }

    pub fn event_count(&self, handle: u64) -> i64 {
        self.event_monitor
            .as_ref()
            .map(|m| m.event_count(handle))
            .unwrap_or(0)
    }

    pub fn destroy_event(&self, handle: u64) {
        if let Some(m) = self.event_monitor.as_ref() {
            m.destroy_event(handle);
        }
    }

    pub fn event_monitor_fd(&self) -> Option<std::os::fd::RawFd> {
        self.event_monitor.as_ref().map(|m| m.event_fd())
    }

    /// Existing auto-registered deadline/liveliness handle for a publisher.
    pub fn publisher_event_handle(&self, topic_hash: u64, kind: EventKind) -> Option<u64> {
        let monitor = self.event_monitor.as_ref()?;
        let handles = self.publisher_event_handles.lock().unwrap();
        handles
            .get(&topic_hash)?
            .iter()
            .copied()
            .find(|handle| monitor.event_kind(*handle) == Some(kind))
    }

    /// Existing auto-registered deadline/liveliness/message-lost handle for a
    /// subscription.
    pub fn subscription_event_handle(&self, topic_hash: u64, kind: EventKind) -> Option<u64> {
        let monitor = self.event_monitor.as_ref()?;
        let handles = self.subscription_event_handles.lock().unwrap();
        handles
            .get(&topic_hash)?
            .iter()
            .copied()
            .find(|handle| monitor.event_kind(*handle) == Some(kind))
    }
}
