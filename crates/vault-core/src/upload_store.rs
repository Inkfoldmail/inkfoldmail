//! What a member uploads, on its way into the own account (card T19b3): stored and charged, whole or not at all, and
//! with an end.

use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use inkfold_store::{AccountStore, AccountUuid, AuthContext, Budget, MessageStore, StoreError};

use crate::ports::{AccountId, BlobId, Refusal, Stored};

/// The half of [`Store`](crate::ports::Store) that stores.
///
/// `R` gives 16 new random bytes, or `None` if there are none.
pub(crate) struct UploadStore<R> {
    store: Arc<AccountStore>,
    random: R,
    lives: Duration,
}

impl<R: Fn() -> Option<[u8; 16]> + Send + Sync> UploadStore<R> {
    /// An upload ends `lives` after its *beginning*. RFC 8620, section 6, keeps it for at least 1 hour after its end,
    /// so `lives` is longer than that by the time that an upload may take.
    pub(crate) fn new(store: Arc<AccountStore>, random: R, lives: Duration) -> Self {
        Self {
            store,
            random,
            lives,
        }
    }

    /// As [`Store::put`](crate::ports::Store::put).
    ///
    /// **`account` comes from a checked token only.** It is what [`Door::enter`](crate::ports::Door::enter) answered.
    /// Nothing here can notice another one: who may call this can write into any account (INV-11).
    ///
    /// # Errors
    /// Those of `Store::put`. After [`Refusal::StoreFailed`] the upload may be there, charged until it expires.
    pub(crate) fn put(
        &self,
        account: AccountId,
        body: &mut dyn Read,
        most: u64,
    ) -> Result<Stored, Refusal> {
        let blob = (self.random)().ok_or(Refusal::StoreFailed)?;
        let expires = self.expires().ok_or(Refusal::StoreFailed)?;
        let id = AccountUuid(account.0);
        let auth = AuthContext::made_by_vault_core(id);
        let handle = self.store.account(id, &auth).map_err(refusal)?;
        let mut budget = Budget::new(usize::try_from(most).unwrap_or(usize::MAX));
        let size = handle
            .add_upload(inkfold_store::BlobId(blob), body, &mut budget, expires)
            .map_err(refusal)?;
        Ok(Stored {
            blob: BlobId(blob),
            size: u64::try_from(size).map_err(|_| Refusal::StoreFailed)?,
        })
    }

    /// The end of an upload that begins now, in whole seconds since 1970.
    fn expires(&self) -> Option<i64> {
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        let end = now.ok()?.checked_add(self.lives)?;
        i64::try_from(end.as_secs()).ok()
    }
}

/// Without a wildcard, so that each new error of the store gets its answer here.
fn refusal(error: StoreError) -> Refusal {
    match error {
        StoreError::OverBudget => Refusal::TooLarge,
        StoreError::OverQuota => Refusal::OverQuota,
        StoreError::NoSpace => Refusal::NoSpace,
        StoreError::Reader(_) => Refusal::BodyFailed,
        // `CommitFailed`: the client uploads again, and the first blob, if it is there, is charged until it expires.
        // `Busy`: until card T20d3 brings a refusal of its own.
        // `NoSuchBlob`: a sweep took the file first. `Refusal::NoSuchBlob` is the 404 of a download.
        StoreError::CommitFailed
        | StoreError::Busy
        | StoreError::NoSuchBlob
        | StoreError::NoSuchAccount
        | StoreError::BlobExists
        | StoreError::Disk(_)
        | StoreError::RelativePath
        | StoreError::SecondStore
        | StoreError::NotYourAccount
        | StoreError::NoSuchMessage
        | StoreError::CannotCalculateChanges
        | StoreError::StateMismatch
        | StoreError::TooLarge
        | StoreError::TooManyKeys
        | StoreError::KeywordLength
        | StoreError::NameLength
        | StoreError::LabelLength
        | StoreError::KeyLength
        | StoreError::NotEnrolled
        | StoreError::NoSuchDevice
        | StoreError::MailboxExists
        | StoreError::NoConnection
        | StoreError::WrongDatabase
        | StoreError::Setting(_)
        | StoreError::TemporaryObjects
        | StoreError::NotMigrated
        | StoreError::DatabaseNewer
        | StoreError::DatabaseInUse
        | StoreError::Database(_) => Refusal::StoreFailed,
    }
}

#[cfg(test)]
mod tests;
