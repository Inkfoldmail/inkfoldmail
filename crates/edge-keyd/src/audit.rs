//! The audit of a test install (SCR-074, part 2, rule 8): it counts every entry and logs the counts. It is on no disk. The
//! durable one is card T27d's, and a build that is no test install does not start without it.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use inkfold_config::TEST_MARKER;
use inkfold_obs::{error, info};
use tokio::time::sleep;

use crate::callers::{Caller, Operation};
use crate::serve::{Audit, AuditFailed, Entry};

/// The entries since the last lines, one of each kind: who, what, and how it ended. There are few kinds: the peers without
/// a role are at most 17 in a round of `serve`.
#[derive(Clone, Default)]
pub struct CountedAudit(Arc<Mutex<Vec<Entry>>>);

impl CountedAudit {
    /// `None`, and a line that says so, if this is no test install.
    pub fn open() -> Option<Self> {
        if TEST_MARKER.is_none() {
            error!("refusing to start: no durable audit");
            return None;
        }
        Some(Self::default())
    }

    /// Writes one line a second for each kind that came, with its count.
    pub async fn write_lines(self) {
        loop {
            sleep(Duration::from_secs(1)).await;
            let entries = std::mem::take(&mut *self.lock());
            entries.into_iter().for_each(log);
        }
    }

    fn lock(&self) -> MutexGuard<'_, Vec<Entry>> {
        // Nothing can panic between two changes, so the counts are right even then.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Audit for CountedAudit {
    fn record(&self, entry: Entry) -> impl Future<Output = Result<(), AuditFailed>> + Send {
        let kind = |entry: &Entry| (entry.caller, entry.operation, entry.outcome);
        let mut entries = self.lock();
        match entries.iter_mut().find(|other| kind(other) == kind(&entry)) {
            Some(same) => same.count = same.count.saturating_add(entry.count),
            None => entries.push(entry),
        }
        std::future::ready(Ok(()))
    }
}

fn log(entry: Entry) {
    let (outcome, count) = (entry.outcome, entry.count);
    let operation = match entry.operation {
        Some(Operation::SignTls) => "SignTls",
        Some(Operation::SignSeal) => "SignSeal",
        Some(Operation::SignDkim) => "SignDkim",
        Some(Operation::SignLink) => "SignLink",
        None => "none",
    };
    match entry.caller {
        Caller::Known(role) => info!(
            "audit",
            role = role,
            operation = operation,
            outcome = outcome,
            count = count
        ),
        Caller::Uid(uid) => info!(
            "audit",
            uid = uid,
            operation = operation,
            outcome = outcome,
            count = count
        ),
        Caller::OtherUid => info!(
            "audit",
            uid = "other",
            operation = operation,
            outcome = outcome,
            count = count
        ),
    }
}

#[cfg(test)]
mod tests;
