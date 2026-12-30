//! The time for the limits and the bans.

use std::time::Duration;

/// The time since the start of the machine. It goes on while the machine sleeps (B5.9).
#[cfg(target_os = "linux")]
pub fn now() -> Duration {
    use rustix::time::{ClockId, clock_gettime};
    // The kernel's clock is never negative.
    Duration::try_from(clock_gettime(ClockId::Boottime)).unwrap_or_default()
}

/// Where the engineers build there is no such clock. The gate runs on Linux only.
#[cfg(not(target_os = "linux"))]
pub fn now() -> Duration {
    use std::{sync::LazyLock, time::Instant};
    static START: LazyLock<Instant> = LazyLock::new(Instant::now);
    START.elapsed()
}
