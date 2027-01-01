//! When a submission key ends (card T25f), from the signed records that `system.db` keeps (SCR-149, proposed). No line
//! is written here: the sender counts.
//!
//! For disposable test keys only. Not reviewed by a human cryptographer.

use std::sync::Arc;

use inkfold_signed::seal::SealKeys;
use inkfold_signed::submission_key;
use inkfold_tenancy::system::SystemDb;

use super::ports::KeyEnds;

#[cfg(test)]
mod tests;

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
}

impl KeyEnds for SubmissionKeys {
    /// `Ok(None)` only if every kept record holds and none has this id: a record that fails could be the one, and
    /// `Ok(None)` counts as ended.
    fn end(&self, key_id: [u8; 32]) -> Result<Option<u64>, ()> {
        let mut unread = false;
        // Newest first: of two records of one key, the newer one that holds counts.
        for record in self.system.submission_keys().map_err(drop)? {
            let mut budget = submission_key::BUDGET;
            match submission_key::read(&self.seal, &self.install_id, &record, &mut budget) {
                Ok(key) if key.key_id == key_id => return Ok(Some(key.ends)),
                Ok(_) => {}
                Err(_) => unread = true,
            }
        }
        if unread { Err(()) } else { Ok(None) }
    }
}
