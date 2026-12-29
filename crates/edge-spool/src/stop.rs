//! That the spool has stopped (SCR-051, Part 3; SCR-054, decision 4): the one place that reports it, for the
//! listener and for the link, and the end of the process that follows.

use inkfold_obs::error;
use tokio::sync::watch;

/// The exit code after a stop.
const FAILURE: i32 = 1;

/// Whether the spool has stopped. Every clone is the same value.
#[derive(Clone)]
pub struct Stop(watch::Sender<bool>);

impl Stop {
    pub fn new() -> Self {
        Self(watch::Sender::new(false))
    }

    /// Any thread may call this. The first call reports the stop, every later one does nothing.
    pub fn raise(&self) {
        if !self.0.send_replace(true) {
            error!("spool stopped");
        }
    }

    pub fn is_raised(&self) -> bool {
        *self.0.borrow()
    }

    /// Returns when the stop is raised, at once if it was.
    pub async fn raised(&self) {
        // It fails only without a sender, and `self` is one.
        self.0.subscribe().wait_for(|raised| *raised).await.ok();
    }
}

/// Ends the process, after [`Stop::raise`]. It does not return from `main`, because a runtime then waits for calls
/// that may hang on the disk.
pub fn end_process() -> ! {
    std::process::exit(FAILURE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn every_clone_sees_a_stop_from_any_thread() {
        let stop = Stop::new();
        let clone = stop.clone();
        assert!(!stop.is_raised());
        std::thread::spawn(move || clone.raise()).join().unwrap();
        assert!(stop.is_raised());
        stop.raised().await;
    }
}
