use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// A clock that only [`advance`](Self::advance) moves. It never goes back, and it does not move tokio's timers.
#[derive(Clone, Debug, Default)]
pub struct FakeClock(Arc<Mutex<Duration>>);

impl FakeClock {
    /// The time since the start, which is zero.
    #[must_use]
    pub fn now(&self) -> Duration {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Moves every clone of this clock. A sum too large stays at the largest `Duration`.
    pub fn advance(&self, by: Duration) {
        let mut now = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        *now = now.saturating_add(by);
    }
}
