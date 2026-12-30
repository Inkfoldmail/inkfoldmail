//! The timers of the process (card T20d1a): the idle call of the pool. The sweep and the reserve are piece B's.

use std::sync::Arc;
use std::time::Duration;

use inkfold_obs::warn;
use inkfold_tenancy::IdleClosed;
use tokio::task::spawn_blocking;
use tokio::time::{sleep, timeout};

use crate::health::{Health, State};
use crate::start::step;

/// The most that a wait sleeps before it looks at the clock again: the runtime's own timer stands while the host sleeps.
const NAP: Duration = Duration::from_secs(1);

/// Until `every` has passed on `clock`.
async fn wait(clock: fn() -> Duration, every: Duration) {
    let since = clock();
    loop {
        let left = every.saturating_sub(clock().saturating_sub(since));
        if left.is_zero() {
            return;
        }
        sleep(left.min(NAP)).await;
    }
}

/// Calls `close` every `every` of `clock`, never two at once, each on a blocking thread. A call that does not return cannot be
/// stopped: after `look` one line says so, and health says `degraded` until it is back. It returns only if a call
/// panicked, which ends the process.
pub async fn idle(
    close: impl Fn() -> IdleClosed + Send + Sync + 'static,
    clock: fn() -> Duration,
    every: Duration,
    look: Duration,
    health: Arc<Health>,
) {
    let close = Arc::new(close);
    loop {
        wait(clock, every).await;
        let close = Arc::clone(&close);
        let mut call = spawn_blocking(move || {
            step("idle");
            close()
        });
        let done = if let Ok(done) = timeout(look, &mut call).await {
            done
        } else {
            warn!("a call of the upkeep does not return");
            health.set(State::Degraded);
            let done = call.await;
            health.set(State::Serving);
            done
        };
        let Ok(closed) = done else { return };
        if closed.not_checkpointed > 0 {
            warn!(
                "accounts were closed without a checkpoint",
                accounts = closed.not_checkpointed
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
    use std::sync::mpsc;
    use std::time::Instant;

    use inkfold_store::AccountUuid;
    use inkfold_tenancy::{AccountDbPool, create_database};
    use tokio::runtime::Builder;

    use super::*;

    const TICK: Duration = Duration::from_millis(10);
    const LONG: Duration = Duration::from_secs(20);

    fn runtime() -> tokio::runtime::Runtime {
        Builder::new_current_thread().enable_all().build().unwrap()
    }

    fn real() -> Duration {
        static SINCE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        SINCE.get_or_init(Instant::now).elapsed()
    }

    /// An hour of the clock that is given, however little of the runtime's: so the time the host sleeps counts.
    #[test]
    fn the_idle_timer_goes_by_the_clock_that_it_is_given() {
        static NOW: AtomicU64 = AtomicU64::new(0);
        let clock = || Duration::from_secs(NOW.load(SeqCst));
        let (report, reports) = mpsc::channel();
        let close = move || {
            report.send(()).ok();
            IdleClosed {
                accounts: 0,
                not_checkpointed: 0,
            }
        };
        let hour = Duration::from_secs(3600);
        let health = Arc::new(Health::new());
        runtime().block_on(async {
            tokio::spawn(idle(close, clock, hour, LONG, health));
            sleep(5 * TICK).await;
            assert!(reports.try_recv().is_err());
            NOW.store(3600, SeqCst);
            until("the call", || reports.try_recv().is_ok()).await;
        });
    }

    async fn until(what: &str, mut done: impl FnMut() -> bool) {
        let limit = Instant::now() + LONG;
        while !done() {
            assert!(Instant::now() < limit, "no end of waiting for {what}");
            sleep(TICK).await;
        }
    }

    /// "after 10 minutes" (B5.5), and not only the first time.
    #[test]
    fn the_idle_call_closes_an_account_after_its_10_minutes_twice() {
        let name = format!("t20d-idle-{}", std::process::id());
        let directory = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&directory).unwrap();
        let path = std::fs::canonicalize(&directory)
            .unwrap()
            .join("account.db");
        drop(create_database(&path));
        let now = Arc::new(AtomicU64::new(0));
        let clock = Arc::clone(&now);
        let clock = move || Duration::from_secs(clock.load(SeqCst));
        let pool = AccountDbPool::new(8192, move |_: &AccountUuid| path.clone(), clock);
        let pool = Arc::new(pool.unwrap());
        let (report, reports) = mpsc::channel();
        let called = Arc::clone(&pool);
        let close = move || {
            let done = called.close_idle();
            report.send(done.accounts).unwrap();
            done
        };
        runtime().block_on(async {
            tokio::spawn(idle(close, real, TICK, LONG, Arc::new(Health::new())));
            for round in 1..=2 {
                drop(pool.writer(&AccountUuid([1; 16]), TICK).unwrap());
                // Not yet: a few calls with the clock where it was.
                for _ in 0..3 {
                    until("a call", || reports.try_recv() == Ok(0)).await;
                }
                now.fetch_add(10 * 60 + 1, SeqCst);
                until("the closing", || reports.try_recv() == Ok(1)).await;
                assert!(now.load(SeqCst) > 600 * (round - 1));
            }
        });
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_call_that_does_not_return_is_degraded_until_it_does() {
        let (go, waits) = mpsc::channel::<()>();
        let waits = std::sync::Mutex::new(waits);
        let close = move || {
            waits.lock().unwrap().recv().ok();
            IdleClosed {
                accounts: 0,
                not_checkpointed: 0,
            }
        };
        let health = Arc::new(Health::new());
        health.set(State::Serving);
        let seen = Arc::clone(&health);
        runtime().block_on(async {
            tokio::spawn(idle(close, real, TICK, TICK, health));
            until("degraded", || seen.state() == State::Degraded).await;
            go.send(()).unwrap();
            until("serving again", || seen.state() == State::Serving).await;
            drop(go);
        });
    }
}
