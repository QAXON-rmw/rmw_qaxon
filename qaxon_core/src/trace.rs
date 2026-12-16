//! Opt-in, lossless middleware tracing for integration testing.
//!
//! The normal Qaxon logs intentionally stay quiet.  Setting `QAXON_TRACE=1`
//! enables one line per middleware event on stderr.  Events contain routing
//! metadata, sequence numbers, sizes and timings, but never message contents
//! or cryptographic key material. This makes a split-process ROS 2 deployment
//! auditable without turning tracing on for production deployments.

use std::sync::{Once, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Whether exhaustive tracing was requested for this process.
pub fn enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var("QAXON_TRACE")
            .map(|value| {
                matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on" | "all"
                )
            })
            .unwrap_or(false)
    })
}

static SUBSCRIBER_INIT: Once = Once::new();

/// Install a stderr subscriber so `tracing` diagnostics are actually emitted.
///
/// Without a subscriber every `tracing::warn!` in the transport is silently
/// discarded, which hides exactly the transient failures that made remote
/// service calls appear to vanish. Warnings/errors are printed by default;
/// `QAXON_TRACE=1` additionally enables the per-event trace lines. Safe to call
/// from any process and thread; a second call is a no-op.
pub fn init() {
    SUBSCRIBER_INIT.call_once(|| {
        let level = if enabled() {
            tracing::Level::TRACE
        } else {
            tracing::Level::WARN
        };
        let _ = tracing_subscriber::fmt()
            .with_max_level(level)
            .with_target(false)
            .with_writer(std::io::stderr)
            .try_init();
    });
}

/// Emit one machine-readable-ish trace line.  The payload is deliberately
/// supplied by callers as metadata only; callers must not include plaintext
/// or key bytes.
pub fn emit(message: String) {
    if !enabled() {
        return;
    }
    let timestamp_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0);
    eprintln!(
        "[qaxon_trace] ts_ms={} pid={} {}",
        timestamp_ms,
        std::process::id(),
        message
    );
}

/// Convenience macro for metadata-only events.
#[macro_export]
macro_rules! qaxon_trace {
    ($($arg:tt)*) => {
        if $crate::trace::enabled() {
            $crate::trace::emit(format!($($arg)*));
        }
    };
}
