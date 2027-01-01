//! The Directory (card T17d2; SCR-088, decisions 3 to 6; SCR-122): when `vault-core` writes it, signs it and gives it to
//! the link. [`Directories`] is the [`Own`] of the link. The format is `inkfold-signed`'s alone.
//!
//! One rule gives the version and the rate: the version is the clock in seconds, it is issued only above the last one
//! under the same key, and it is on disk before a byte is sent. So there is at most one a second, for all links.
//!
//! No type here has `Debug`: a key, the container and addresses are behind them. No line has more than the version
//! (INV-7).
//!
//! Not reviewed by a cryptographer. For disposable test keys and test installs only.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use inkfold_ingest::{OutSaid, Own, OwnFrame, OwnLink};
use inkfold_obs::error;
use inkfold_signed::directory::{self, Contents, Row, VALID_SECONDS};
use inkfold_signed::ed25519::SigningKey;
use inkfold_tenancy::system::{Routed, Routes, SystemDb};
use sha2::{Digest, Sha256};
use tokio::task::{JoinHandle, spawn_blocking};
use tokio::time::{Instant, sleep_until};
use zeroize::Zeroizing;

use crate::edge_link::{Kind, Lines};
use crate::start::there;

#[cfg(test)]
mod tests;

/// Between two looks for a change. A starting value (the CTO's judgment).
const LOOK: Duration = Duration::from_secs(10);
/// An issue at least this often while the link is up (SCR-088, decision 3).
const DAY: Duration = Duration::from_hours(24);
/// A clock further behind the last version than this is told (SCR-088, decision 4).
const AHEAD: u64 = 300;

/// What an issue takes.
pub struct Issuing {
    pub system: Arc<SystemDb>,
    /// The Directory key (SCR-088, decision 5).
    pub key: SigningKey,
    pub install_id: [u8; 16],
    /// `/data/routes-unconfirmed`: while it is there nothing is issued (SCR-078, R3).
    pub mark: PathBuf,
    pub wall: Box<dyn Fn() -> SystemTime + Send + Sync>,
    /// The clock of the 24 hours: one that goes on while the host sleeps.
    pub clock: Box<dyn Fn() -> Duration + Send + Sync>,
    pub lines: Arc<Lines>,
}

/// Why there is no Directory although one is due. Each has one line, at most one a minute.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum No {
    /// `system.db` does not give what is needed, also for want of the row of `directory`.
    Unread,
    /// An active address is a catch-all or has a sender filter (SCR-088, decision 3).
    Unfit,
    /// More rows or domains than a Directory has room for.
    Unwritable,
    /// The version cannot be put on disk.
    Unraised,
    /// The clock is more than 5 minutes behind the last version.
    Behind,
}

/// A Directory that was signed, and what was in it.
struct Made {
    signed: Zeroizing<Vec<u8>>,
    hash: [u8; 32],
}

enum Step {
    Issued(Made),
    /// Nothing now. Look again after this.
    Later(Duration, Option<(No, u64)>),
}

impl Issuing {
    /// One issue, in the order of the card. `last` is the hash of the last issue, if it is not yet a day old: the same
    /// content is then not issued again. Blocks.
    fn step(&self, last: Option<[u8; 32]>) -> Step {
        let nothing = Step::Later(LOOK, None);
        let no = |why| Step::Later(LOOK, Some((why, 0)));
        if there(&self.mark) {
            return nothing;
        }
        let routes = Routes::new(&self.system);
        let mut routing = match routes.read() {
            Ok(Routed::Issue(routing)) => routing,
            Ok(Routed::Nothing) => return nothing,
            Ok(Routed::Unfit) => return no(No::Unfit),
            Err(_) => return no(No::Unread),
        };
        let hash = content(&mut routing.domains, &mut routing.rows);
        if last == Some(hash) {
            return nothing;
        }
        let Ok(since) = (self.wall)().duration_since(UNIX_EPOCH) else {
            return nothing;
        };
        let now = since.as_secs();
        let public = self.key.public_half();
        // The last version counts under the key that it was issued with (SCR-122, change 2).
        let floor = if routing.signer == Some(public) {
            routing.last_version
        } else {
            0
        };
        // Never above the clock, so not `floor + 1`: wait.
        if now <= floor {
            let behind = floor - now;
            let wait = Duration::from_secs(behind.saturating_add(1)).min(LOOK);
            return Step::Later(wait, (behind > AHEAD).then_some((No::Behind, floor)));
        }
        let domains: Vec<&str> = routing.domains.iter().map(String::as_str).collect();
        let contents = Contents {
            version: now,
            expires_at: now.saturating_add(VALID_SECONDS),
            domains: &domains,
            rows: &routing.rows,
            dir_key: &routing.dir_key,
            install_id: &self.install_id,
        };
        let Ok(signed) = directory::write(&contents, &self.key) else {
            return no(No::Unwritable);
        };
        // On disk before a byte of it can be sent. Not taken: drop it, and read again.
        match routes.raise(now, &public) {
            Ok(true) => Step::Issued(Made { signed, hash }),
            Ok(false) => Step::Later(Duration::from_secs(1), None),
            Err(_) => no(No::Unraised),
        }
    }

    fn tell(&self, why: No, version: u64) {
        let Some(left_out) = self.lines.due(Kind::Directory(why)) else {
            return;
        };
        match why {
            No::Unread => error!(
                "no Directory: system.db does not give its content",
                left_out = left_out
            ),
            No::Unfit => error!(
                "no Directory: an active address is a catch-all or has a sender filter",
                left_out = left_out
            ),
            No::Unwritable => error!(
                "no Directory: too many addresses or domains",
                left_out = left_out
            ),
            No::Unraised => error!(
                "no Directory: its version cannot be stored",
                left_out = left_out
            ),
            No::Behind => error!(
                "no Directory: the clock is more than 5 minutes behind the last version",
                version = version,
                left_out = left_out
            ),
        }
    }
}

/// A SHA-256 over the domains and rows in a fixed order, each name with its length.
fn content(domains: &mut [String], rows: &mut [Row]) -> [u8; 32] {
    domains.sort_unstable();
    rows.sort_unstable_by_key(|row| row.hmac_addr);
    let mut hash = Sha256::new();
    hash.update((domains.len() as u64).to_be_bytes());
    for domain in domains {
        hash.update((domain.len() as u64).to_be_bytes());
        hash.update(domain.as_bytes());
    }
    for row in rows {
        hash.update(row.hmac_addr);
        hash.update(row.account);
    }
    hash.finalize().into()
}

/// The vault's own frames. **Card T17e2 joins its `KeyBundle` here:** one of these for the process, and one [`Issue`]
/// for each link, with a `Directory` that waits before a `KeyBundle`.
pub struct Directories(pub Arc<Issuing>);

impl Own for Directories {
    type Link = Issue;

    /// A new link begins with its own issue.
    fn start(&self, _: usize) -> Issue {
        Issue {
            issuing: Arc::clone(&self.0),
            place: Mutex::new(None),
            work: tokio::sync::Mutex::new(Work {
                sent: None,
                running: None,
                next: Instant::now(),
            }),
        }
    }
}

/// The Directory of one link.
pub struct Issue {
    issuing: Arc<Issuing>,
    /// The container that waits to be written.
    place: Mutex<Option<Zeroizing<Vec<u8>>>>,
    /// Kept here and not in [`OwnLink::ready`]'s future, which the loop drops whenever a frame of the link comes first:
    /// a step that has begun is waited for again, and its container is not lost.
    work: tokio::sync::Mutex<Work>,
}

struct Work {
    /// The content of the last issue, and when it was.
    sent: Option<([u8; 32], Duration)>,
    running: Option<JoinHandle<Step>>,
    /// When the next look is due.
    next: Instant,
}

impl Issue {
    fn waiting(&self) -> std::sync::MutexGuard<'_, Option<Zeroizing<Vec<u8>>>> {
        self.place.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl OwnLink for Issue {
    /// Ends when a container waits. Looks, and issues, until there is one.
    async fn ready(&self) {
        let mut work = self.work.lock().await;
        while self.waiting().is_none() {
            let running = match work.running.as_mut() {
                Some(running) => running,
                None => {
                    sleep_until(work.next).await;
                    let issuing = Arc::clone(&self.issuing);
                    let now = (issuing.clock)();
                    let last = work.sent.filter(|(_, at)| now.saturating_sub(*at) < DAY);
                    let last = last.map(|(hash, _)| hash);
                    work.running
                        .insert(spawn_blocking(move || issuing.step(last)))
                }
            };
            let step = running.await;
            work.running = None;
            // A step that panicked is tried again.
            let pause = match step.unwrap_or(Step::Later(LOOK, None)) {
                Step::Issued(made) => {
                    work.sent = Some((made.hash, (self.issuing.clock)()));
                    *self.waiting() = Some(made.signed);
                    LOOK
                }
                Step::Later(pause, why) => {
                    if let Some((why, version)) = why {
                        self.issuing.tell(why, version);
                    }
                    pause
                }
            };
            work.next = Instant::now() + pause;
        }
    }

    /// The same container until it is written.
    async fn ask(&self) -> Option<OwnFrame> {
        self.waiting().clone().map(OwnFrame::Directory)
    }

    fn written(&self) {
        *self.waiting() = None;
    }

    /// Nothing of outgoing mail is kept yet (card T25c3).
    fn heard(&self, _: OutSaid) -> bool {
        true
    }
}
