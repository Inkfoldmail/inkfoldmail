use std::collections::BTreeSet;
use std::io::ErrorKind;

use inkfold_store::StoreError as E;
use inkfold_wire::MethodErrorType as T;

use super::*;
use crate::method::METHODS;

#[test]
fn every_failure_of_the_store_has_its_answer() {
    let cases = [
        (E::Busy, T::ServerUnavailable),
        (E::NoSpace, T::ServerUnavailable),
        (E::CannotCalculateChanges, T::CannotCalculateChanges),
        (E::StateMismatch, T::StateMismatch),
        (E::TooLarge, T::RequestTooLarge),
        (E::TooManyKeys, T::InvalidArguments),
        (E::OverBudget, T::ServerFail),
        (E::OverQuota, T::ServerFail),
        (E::NoSuchAccount, T::ServerFail),
        (E::NoSuchBlob, T::ServerFail),
        (E::BlobExists, T::ServerFail),
        (E::Reader(ErrorKind::Other), T::ServerFail),
        (E::Disk(ErrorKind::Other), T::ServerFail),
        (E::RelativePath, T::ServerFail),
        (E::SecondStore, T::ServerFail),
        (E::NotYourAccount, T::ServerFail),
        (E::NoSuchMessage, T::ServerFail),
        (E::CommitFailed, T::ServerFail),
        (E::KeywordLength, T::ServerFail),
        (E::NameLength, T::ServerFail),
        (E::LabelLength, T::ServerFail),
        (E::KeyLength, T::ServerFail),
        (E::NotEnrolled, T::ServerFail),
        (E::NoSuchDevice, T::ServerFail),
        (E::MailboxExists, T::ServerFail),
        (E::NoConnection, T::ServerFail),
        (E::WrongDatabase, T::ServerFail),
        (E::Setting("journal_mode"), T::ServerFail),
        (E::TemporaryObjects, T::ServerFail),
        (E::NotMigrated, T::ServerFail),
        (E::DatabaseNewer, T::ServerFail),
        (E::DatabaseInUse, T::ServerFail),
        (E::Database(1), T::ServerFail),
    ];
    for (error, answer) in cases {
        assert_eq!(store_failed(error), answer, "{error:?}");
    }
}

#[test]
fn which_methods_change_state() {
    let changing = [
        "Mailbox/set",
        "EncryptedEmail/set",
        "EncryptedEmail/import",
        "EmailSubmission/set",
        "Key/set",
        "Device/set",
        "Device/revoke",
        "Device/renewCert",
        "Alias/set",
        "Feedback/set",
        "PushSubscription/set",
    ];
    for (name, method, _) in METHODS {
        assert_eq!(method.changes_state(), changing.contains(name), "{name}");
    }
    assert_eq!(METHODS.len(), 24);
}

/// The first method that has a second row.
fn twice(table: &[(Method, Handler)]) -> Option<Method> {
    let mut seen = BTreeSet::new();
    let mut methods = table.iter().map(|row| row.0);
    methods.find(|method| !seen.insert(format!("{method:?}")))
}

#[test]
fn no_method_stands_twice_in_the_table() {
    assert_eq!(twice(HANDLERS), None);
    // `HANDLERS` may be empty, so the check is also run where it has something to find.
    let none: Handler = |_| Err(T::ServerFail);
    let table = [
        (Method::QuotaGet, none),
        (Method::KeyGet, none),
        (Method::QuotaGet, none),
    ];
    assert_eq!(twice(&table), Some(Method::QuotaGet));
}
