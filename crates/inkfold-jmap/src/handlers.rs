//! What runs a call that the door has let through, on the caller's own account (card T18b2c).
//!
//! A card adds its method with one function, a [`Handler`], and one line of [`HANDLERS`].

use inkfold_store::{AccountHandle, StoreError};
use inkfold_wire::{Answer, Arguments, MethodErrorType};

use crate::{Method, mail, submission};

#[cfg(test)]
mod tests;

/// What is left of a call when its arguments are good: the state, and then the method, on the caller's own account.
pub type Ready = Box<dyn FnOnce(&AccountHandle) -> Result<Answer, MethodErrorType>>;

/// Reads and judges the arguments of one method: `into_type` first, and `invalidArguments` for what does not fit.
/// It has no account, so no failure of the store can come before that answer.
pub type Handler = fn(Arguments) -> Result<Ready, MethodErrorType>;

/// The methods that this version has. A method that is not here is answered `unknownMethod`.
pub static HANDLERS: &[(Method, Handler)] = &[
    (Method::MailboxGet, mail::mailbox::get),
    (Method::MailboxChanges, |a| mail::changes::mailbox(a)),
    (Method::EncryptedEmailChanges, |a| mail::changes::email(a)),
    (Method::EncryptedEmailQuery, mail::list::query),
    (Method::ThreadGet, mail::list::threads),
    (Method::EmailSubmissionGet, submission::get),
    (Method::EmailSubmissionSet, submission::set),
    (Method::QuotaGet, crate::keys::get),
    (Method::MailboxSet, mail::set_mailbox::set),
    (Method::EncryptedEmailSet, mail::set_email::set),
    (Method::EncryptedEmailGet, mail::email::get),
];

/// What the client hears when the store fails (SCR-060, decision 3).
#[must_use]
pub fn store_failed(error: StoreError) -> MethodErrorType {
    match error {
        StoreError::Busy | StoreError::NoSpace => MethodErrorType::ServerUnavailable,
        StoreError::CannotCalculateChanges => MethodErrorType::CannotCalculateChanges,
        StoreError::StateMismatch => MethodErrorType::StateMismatch,
        StoreError::TooLarge => MethodErrorType::RequestTooLarge,
        StoreError::TooManyKeys => MethodErrorType::InvalidArguments,
        // `NotYourAccount`: the door has refused every other account, so it is a fault of ours. `NoSuchMessage`,
        // `NoSuchBlob`, `NameLength` and `MailboxExists` have answers of their own in a method (T19).
        StoreError::OverBudget
        | StoreError::OverQuota
        | StoreError::NoSuchAccount
        | StoreError::NoSuchBlob
        | StoreError::BlobExists
        | StoreError::Reader(_)
        | StoreError::Disk(_)
        | StoreError::RelativePath
        | StoreError::SecondStore
        | StoreError::NotYourAccount
        | StoreError::NoSuchMessage
        | StoreError::CommitFailed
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
        | StoreError::Database(_) => MethodErrorType::ServerFail,
    }
}
