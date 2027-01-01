//! The signed submission keys that `system.db` keeps (cards T25f and T25g, SCR-149). The sender reports outcomes.
//!
//! For disposable test keys only. Not reviewed by a human cryptographer.

use std::sync::Arc;

use inkfold_signed::seal::SealKeys;
use inkfold_signed::submission_key;
use inkfold_tenancy::system::SystemDb;

use super::ports::{Kept, KeyEnds};

#[cfg(test)]
pub(super) mod tests;

/// The cap on kept records (T25g, OP-1).
pub const MOST_KEPT: usize = 8;

/// The kept keys, as the seal keys and the install id of the configuration judge them.
pub struct SubmissionKeys {
    system: Arc<SystemDb>,
    seal: SealKeys,
    install_id: [u8; 16],
}

impl SubmissionKeys {
    pub fn new(system: Arc<SystemDb>, seal: SealKeys, install_id: [u8; 16]) -> Self {
        Self {
            system,
            seal,
            install_id,
        }
    }

    fn read(&self, signed: &[u8]) -> Result<submission_key::KeyRecord, submission_key::Refusal> {
        let mut budget = submission_key::BUDGET;
        submission_key::read(&self.seal, &self.install_id, signed, &mut budget)
    }
}

impl KeyEnds for SubmissionKeys {
    /// `Ok(None)` only if every kept record holds and none has this id: a record that fails could be the one, and
    /// `Ok(None)` counts as ended.
    fn end(&self, key_id: [u8; 32]) -> Result<Option<u64>, ()> {
        let mut unread = false;
        // Newest first: of two records of one key, the newer one that holds counts.
        for record in self.system.submission_keys().map_err(drop)? {
            match self.read(&record) {
                Ok(key) if key.key_id == key_id => return Ok(Some(key.ends)),
                Ok(_) => {}
                Err(_) => unread = true,
            }
        }
        if unread { Err(()) } else { Ok(None) }
    }

    fn keep(&self, signed: &[u8], now: u64) -> (Kept, usize) {
        let Ok(key) = self.read(signed) else {
            return (Kept::Refused, 0);
        };
        if key.ends <= now {
            return (Kept::Ended, 0);
        }
        let (swept, unreadable) = self.sweep(now);
        let Ok(records) = swept.and_then(|()| self.system.submission_keys().map_err(drop)) else {
            return (Kept::NotWritten, unreadable);
        };
        let kept = if records.iter().any(|record| record == signed) {
            Kept::Known
        } else if records.len() >= MOST_KEPT {
            Kept::Full
        } else if self.system.add_submission_key(signed).is_ok() {
            Kept::Added
        } else {
            Kept::NotWritten
        };
        (kept, unreadable)
    }

    fn sweep(&self, now: u64) -> (Result<(), ()>, usize) {
        let mut unreadable = 0;
        let result = self.system.remove_submission_keys(|signed| {
            let Ok(key) = self.read(signed) else {
                unreadable += 1;
                return false;
            };
            key.ends <= now
        });
        (result.map_err(drop), unreadable)
    }
}
