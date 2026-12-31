//! The timers of the process (cards T20d1a and T20d1b): the idle call of the pool, and the sweep with the reserve.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::time::{Duration, SystemTime};

use inkfold_obs::{info, warn};
use inkfold_store::{AccountUuid, SweepAccount, Sweeping};
use inkfold_tenancy::IdleClosed;
use tokio::task::{JoinHandle, spawn_blocking};
use tokio::time::{sleep, timeout};

use crate::health::{Health, Trouble};
use crate::reserve::{self, Fill};
use crate::start::step;

/// The routine of the reserve runs at most once in this time: a leftover goes only when it is an hour old.
const ROUTINE_EVERY: Duration = Duration::from_hours(1);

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
    // It has no steps, so a call that takes longer than `look` does not return.
    let progress = AtomicU64::new(0);
    loop {
        wait(clock, every).await;
        let close = Arc::clone(&close);
        let call = spawn_blocking(move || {
            step("idle");
            close()
        });
        let Some(closed) = watched(call, &progress, look, Trouble::Idle, &health).await else {
            return;
        };
        if closed.not_checkpointed > 0 {
            warn!(
                "accounts were closed without a checkpoint",
                accounts = closed.not_checkpointed
            );
        }
    }
}

/// What the call gives, or `None` if it panicked. A call that shows no `progress` for `look` cannot be stopped: one
/// line says so, and health says `degraded` until it goes on.
async fn watched<T>(
    mut call: JoinHandle<T>,
    progress: &AtomicU64,
    look: Duration,
    cause: Trouble,
    health: &Health,
) -> Option<T> {
    let mut seen = progress.load(SeqCst);
    let mut said = false;
    loop {
        if let Ok(done) = timeout(look, &mut call).await {
            health.trouble(cause, false);
            return done.ok();
        }
        let now = progress.load(SeqCst);
        if now == seen && !said {
            warn!("a call of the upkeep does not return");
            said = true;
        }
        health.trouble(cause, now == seen);
        seen = now;
    }
}

/// What one sweep of every account needs, and when the reserve was given up last.
pub struct Sweeper {
    /// `/data`, whose lock the process holds.
    pub data: PathBuf,
    pub sweep: SweepAccount,
    /// Every account, read anew for each round. `None`: the list cannot be read.
    pub accounts: Box<dyn Fn() -> Option<Vec<AccountUuid>> + Send>,
    /// The wall clock, read anew for each account.
    pub wall: fn() -> SystemTime,
    /// The clock of the timers.
    pub clock: fn() -> Duration,
    pub free: fn(&std::path::Path) -> Option<u64>,
    pub random: Fill,
    pub routine_at: Option<Duration>,
    /// Goes up with each account, so that a long round is not taken for a call that does not return.
    pub progress: Arc<AtomicU64>,
}

/// The numbers of one round. No account is named (INV-7).
#[derive(Default)]
struct Round {
    done: u64,
    deleted: u64,
    strange: u64,
    damaged: u64,
    lost: u64,
    wrong_charge: u64,
    busy: u64,
    not_migrated: u64,
    failed: u64,
}

impl Round {
    fn count(&mut self, result: Sweeping) {
        match result {
            Sweeping::Done { deleted, strange } => {
                self.done += 1;
                self.deleted += deleted;
                self.strange += strange;
            }
            Sweeping::Damaged {
                deleted,
                strange,
                lost,
                wrong_charge,
            } => {
                self.done += 1;
                self.damaged += 1;
                self.deleted += deleted;
                self.strange += strange;
                self.lost += lost;
                self.wrong_charge += u64::from(wrong_charge);
            }
            // An invited account has no file; a busy one is left for the next round.
            Sweeping::NoSuchAccount => {}
            Sweeping::Busy => self.busy += 1,
            Sweeping::NotMigrated => self.not_migrated += 1,
            Sweeping::Failed => self.failed += 1,
        }
    }
}

impl Sweeper {
    /// Sweeps every account once, one after the other.
    fn round(&self) -> Round {
        let mut round = Round::default();
        let Some(accounts) = (self.accounts)() else {
            warn!("the accounts cannot be listed, so none was swept");
            return round;
        };
        for account in accounts {
            round.count(self.sweep.sweep(account, (self.wall)()));
            self.progress.fetch_add(1, SeqCst);
        }
        info!(
            "a sweep of all accounts has ended",
            done = round.done,
            deleted = round.deleted,
            strange = round.strange,
            busy = round.busy
        );
        if round.damaged + round.not_migrated + round.failed > 0 {
            warn!(
                "accounts were not swept or are damaged",
                damaged = round.damaged,
                lost = round.lost,
                wrong_charge = round.wrong_charge,
                not_migrated = round.not_migrated,
                failed = round.failed
            );
        }
        round
    }

    /// A round; the routine of the reserve if the disk is full; then the reserve is written if it is missing. `false`:
    /// there is no reserve as it should be.
    pub fn run(&mut self) -> bool {
        let round = self.round();
        let due = self
            .routine_at
            .is_none_or(|at| (self.clock)().saturating_sub(at) >= ROUTINE_EVERY);
        if round.failed > 0
            && due
            && reserve::short_of_room((self.free)(&self.data))
            && reserve::delete(&self.data)
        {
            warn!("the disk is full: the reserve is given up for a sweep");
            self.routine_at = Some((self.clock)());
            self.round();
        }
        let kept = reserve::keep(&self.data, self.random);
        if !kept {
            warn!("the reserve cannot be written, or its name is no plain file");
        }
        kept
    }
}

/// The first sweep at once, then one every `every` of `clock`, never two at once, on a blocking thread. It returns only
/// if a sweep panicked, which ends the process.
pub async fn sweeps(mut sweeper: Sweeper, every: Duration, look: Duration, health: Arc<Health>) {
    let clock = sweeper.clock;
    let progress = Arc::clone(&sweeper.progress);
    loop {
        let call = spawn_blocking(move || {
            step("sweep");
            let kept = sweeper.run();
            (sweeper, kept)
        });
        let Some((back, kept)) = watched(call, &progress, look, Trouble::Sweep, &health).await
        else {
            return;
        };
        sweeper = back;
        health.trouble(Trouble::Reserve, !kept);
        wait(clock, every).await;
    }
}

#[cfg(test)]
pub mod tests {
    pub mod sweeping;

    use std::sync::mpsc;
    use std::time::Instant;

    use inkfold_store::AccountUuid;
    use inkfold_tenancy::{AccountDbPool, create_database};
    use tokio::runtime::Builder;

    use super::*;
    use crate::health::State;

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
