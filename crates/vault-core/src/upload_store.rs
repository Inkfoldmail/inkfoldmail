//! The real [`Store`] of the vault (cards T19b3 and T20d3a). What a member uploads is stored and charged in the own
//! account, whole or not at all, and has an end. A download opens the blob of a message of the own account. Ids of
//! `inkfold-wire` become those of `inkfold-store` from their 16 bytes.

use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use inkfold_store::{
    AccountHandle, AccountStore, AccountUuid, AuthContext, Budget, MessageStore, StoreError,
};

use crate::ports::{AccountId, BlobId, Opened, Refusal, Store, Stored};

/// The [`Store`] on the real store.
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

    fn handle(&self, account: AccountId) -> Result<AccountHandle, StoreError> {
        handle(&self.store, account)
    }

    #[cfg(test)]
    pub(crate) fn read_first_bundle(
        &self,
        caller: &impl crate::http::api::Member,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        self.handle(caller.account())?
            .keys()
            .map(|keys| keys.key_bundle)
    }

    /// The end of an upload that begins now, in whole seconds since 1970.
    fn expires(&self) -> Option<i64> {
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        let end = now.ok()?.checked_add(self.lives)?;
        i64::try_from(end.as_secs()).ok()
    }
}

impl<R: Fn() -> Option<[u8; 16]> + Send + Sync + 'static> Store for UploadStore<R> {
    /// **`account` comes from a checked token only.** It is what [`Door::enter`](crate::ports::Door::enter) answered.
    /// Nothing here can notice another one: who may call this can write into any account (INV-11).
    ///
    /// After [`Refusal::StoreFailed`] the upload may be there, charged until it expires.
    fn put(&self, account: AccountId, body: &mut dyn Read, most: u64) -> Result<Stored, Refusal> {
        let blob = (self.random)().ok_or(Refusal::StoreFailed)?;
        let expires = self.expires().ok_or(Refusal::StoreFailed)?;
        let handle = self.handle(account).map_err(refusal)?;
        let mut budget = Budget::new(usize::try_from(most).unwrap_or(usize::MAX));
        let size = handle
            .add_upload(inkfold_store::BlobId(blob), body, &mut budget, expires)
            .map_err(refusal)?;
        Ok(Stored {
            blob: BlobId(blob),
            size: u64::try_from(size).map_err(|_| Refusal::StoreFailed)?,
        })
    }

    /// **`account` comes from a checked token only.** Who may call this can read any account (INV-11).
    fn open(&self, account: AccountId, blob: BlobId) -> Result<Opened, Refusal> {
        let handle = self.handle(account).map_err(not_opened)?;
        handle
            .blob(inkfold_store::BlobId(blob.0))
            .map_err(not_opened)
    }
}

/// The one way of this file into an account (INV-11).
///
/// **`account` comes from a checked token only.** It is what [`Door::enter`](crate::ports::Door::enter) answered, or the
/// caller that the gate accepted, and the store is asked for the account of that very value, so its comparison can catch
/// nothing here: the protection is the door.
fn handle(store: &Arc<AccountStore>, account: AccountId) -> Result<AccountHandle, StoreError> {
    let id = AccountUuid(account.0);
    let auth = AuthContext::made_by_vault_core(id);
    store.account(id, &auth)
}

/// The public key of a device as the member's own database has it (SCR-062, "What narrows it"), or `None` without such
/// a device. **`account` and `device` come from a checked token only**, after the proof has held.
pub(crate) fn device_key(
    store: &Arc<AccountStore>,
    account: AccountId,
    device: [u8; 16],
) -> Result<Option<[u8; 32]>, StoreError> {
    let devices = handle(store, account)?.devices()?;
    let found = devices.into_iter().find(|known| known.id == device);
    Ok(found.map(|known| known.pubkey))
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

/// Why a blob was not opened. Without a wildcard, as [`refusal`]. A lost file, which the store gives as `Disk`, is our
/// fault and not a missing message (card T16c6).
fn not_opened(error: StoreError) -> Refusal {
    match error {
        StoreError::NoSuchBlob => Refusal::NoSuchBlob,
        // `Busy`: as in `refusal`, until card T20d3 brings a refusal of its own.
        StoreError::Busy
        | StoreError::OverBudget
        | StoreError::OverQuota
        | StoreError::NoSpace
        | StoreError::Reader(_)
        | StoreError::CommitFailed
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
