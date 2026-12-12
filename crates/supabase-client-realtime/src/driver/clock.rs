//! The driver's monotonic clock: the `now` every machine input carries,
//! measured since the driver was created (brief §1).

use std::time::Duration;

/// Native: `tokio::time::Instant` (monotonic, and the clock `tokio::time`
/// sleeps on).
#[cfg(not(target_arch = "wasm32"))]
pub(super) struct Clock {
    epoch: tokio::time::Instant,
}

#[cfg(not(target_arch = "wasm32"))]
impl Clock {
    pub(super) fn start() -> Self {
        Self {
            epoch: tokio::time::Instant::now(),
        }
    }

    /// Time since the epoch.
    pub(super) fn now(&mut self) -> Duration {
        self.epoch.elapsed()
    }
}

/// wasm: `Date.now()` (the only clock `js-sys` gives without extra
/// `web-sys` features), clamped so it never runs backwards.
#[cfg(target_arch = "wasm32")]
pub(super) struct Clock {
    epoch_ms: f64,
    last: Duration,
}

#[cfg(target_arch = "wasm32")]
impl Clock {
    pub(super) fn start() -> Self {
        Self {
            epoch_ms: js_sys::Date::now(),
            last: Duration::ZERO,
        }
    }

    /// Time since the epoch, monotonic.
    pub(super) fn now(&mut self) -> Duration {
        let elapsed_ms = (js_sys::Date::now() - self.epoch_ms).max(0.0);
        let now = Duration::from_secs_f64(elapsed_ms / 1000.0);
        self.last = self.last.max(now);
        self.last
    }
}
