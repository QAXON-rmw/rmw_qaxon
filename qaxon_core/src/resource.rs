//! Resource management utilities.
//!
//! Provides a leaky bucket rate limiter for controlling outbound bandwidth.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

/// Token-based rate limiter using a leaky bucket algorithm.
///
/// Tokens refill at `max_tokens` per second. Sends are rejected when
/// the requested byte count exceeds available tokens.
pub struct LeakyBucket {
    max_tokens: usize,
    tokens: AtomicU64,
    last_refill: AtomicU64,
    start: Arc<Instant>,
}

impl LeakyBucket {
    /// Create a new bucket with the given maximum token count (tokens/sec refill rate).
    pub fn new(max_tokens: usize) -> Self {
        let start = Arc::new(Instant::now());
        Self {
            max_tokens,
            tokens: AtomicU64::new(max_tokens as u64),
            last_refill: AtomicU64::new(0),
            start,
        }
    }

    /// Current elapsed time in milliseconds since creation.
    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    /// Attempt to send `bytes` tokens, refilling based on elapsed time.
    ///
    /// Returns `true` if enough tokens are available, `false` otherwise.
    pub fn try_send(&self, bytes: usize) -> bool {
        loop {
            let last = self.last_refill.load(Ordering::Acquire);
            let now_ms = self.now_ms();
            let elapsed = now_ms.saturating_sub(last);
            if elapsed > 0 {
                // A refill window may only be credited once. The CAS makes
                // `last_refill` the single source of truth, so a concurrent
                // caller that observed the same stale value cannot credit the
                // same elapsed time a second time (which caused ~2x admission).
                if self
                    .last_refill
                    .compare_exchange(last, now_ms, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
                {
                    let added = (elapsed as usize).saturating_mul(self.max_tokens) / 1000;
                    if added > 0 {
                        self.add_tokens(added);
                    }
                } else {
                    continue;
                }
            }

            let mut cur = self.tokens.load(Ordering::Acquire);
            loop {
                if cur < bytes as u64 {
                    return false;
                }
                match self.tokens.compare_exchange(
                    cur,
                    cur - bytes as u64,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => return true,
                    Err(actual) => cur = actual,
                }
            }
        }
    }

    /// Add `added` tokens, saturating at `max_tokens`.
    fn add_tokens(&self, added: usize) {
        let mut cur = self.tokens.load(Ordering::Acquire);
        loop {
            let new = (cur as usize).saturating_add(added).min(self.max_tokens) as u64;
            if new == cur {
                return;
            }
            match self
                .tokens
                .compare_exchange(cur, new, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn test_leaky_bucket_allows_under_budget() {
        let bucket = LeakyBucket::new(1000);
        assert!(bucket.try_send(500));
        assert!(bucket.try_send(400));
        assert!(bucket.try_send(100));
    }

    #[test]
    fn test_leaky_bucket_drops_over_budget() {
        let bucket = LeakyBucket::new(1000);
        assert!(bucket.try_send(600));
        assert!(bucket.try_send(400));
        assert!(!bucket.try_send(1));
    }

    #[test]
    fn test_leaky_bucket_refills_over_time() {
        let bucket = LeakyBucket::new(1000);
        assert!(bucket.try_send(1000));
        assert!(!bucket.try_send(1));

        thread::sleep(Duration::from_millis(1100));
        assert!(bucket.try_send(500));
    }

    #[test]
    fn test_leaky_bucket_does_not_exceed_max() {
        let bucket = LeakyBucket::new(100);
        thread::sleep(Duration::from_millis(2000));
        assert!(!bucket.try_send(101));
        assert!(bucket.try_send(100));
    }

    #[test]
    fn test_leaky_bucket_refill_not_double_counted() {
        let bucket = LeakyBucket::new(1000);
        assert!(bucket.try_send(1000));
        assert!(!bucket.try_send(1));

        // Simulate a stale last_refill: as if the refill was never recorded.
        bucket.last_refill.store(0, Ordering::Relaxed);
        thread::sleep(Duration::from_millis(1100));

        // Only one refill window is credited even with a stale last_refill.
        assert!(bucket.try_send(1000));
        assert!(!bucket.try_send(1));
    }

    #[test]
    fn test_leaky_bucket_concurrent_no_over_admission() {
        use std::sync::Arc;
        let bucket = Arc::new(LeakyBucket::new(1000));
        assert!(bucket.try_send(1000));
        thread::sleep(Duration::from_millis(1100));

        let handles: Vec<_> = (0..2)
            .map(|_| {
                let b = Arc::clone(&bucket);
                thread::spawn(move || {
                    let mut admitted = 0usize;
                    for _ in 0..1000 {
                        if b.try_send(1) {
                            admitted += 1;
                        }
                    }
                    admitted
                })
            })
            .collect();
        let total: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
        // After ~1.1s the bucket can refill at most max_tokens=1000 tokens;
        // double-counting a concurrent refill would admit ~2000+.
        assert!(total <= 1500);
    }
}
