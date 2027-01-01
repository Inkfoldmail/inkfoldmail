//! `EncryptedEmail/set` (SCR-061, sections 1.5 and 3.4; SCR-006, change 2).

use std::collections::BTreeMap;

use inkfold_store::{Edit, EmailPatch, EmailRefused, EmailSet, SetDone};
use inkfold_wire::{Answer, Arguments, EmailId, Given, MethodErrorType, SetError, SetErrorName};

use super::set_mailbox::{as_asked, invalid_property, once, required, split};
use super::{invalid, on_wire};
use crate::{Ready, store_failed};

/// The most keys under `mailboxIds/` of one patch. A working reading (T19, J-15): the number is the store's own,
/// and no accepted text has it.
const MAILBOX_KEYS: usize = 256;

pub(crate) fn set(args: Arguments) -> Result<Ready, MethodErrorType> {
    let inkfold_wire::EmailSet {
        account_id,
        if_in_state,
        update,
        destroy,
    } = args.into_type().map_err(invalid)?;
    let update = update.unwrap_or_default();
    let destroy = once(destroy.unwrap_or_default());
    if update
        .values()
        .any(|patch| patch.mailbox_ids.len() > MAILBOX_KEYS)
    {
        return Err(MethodErrorType::InvalidArguments);
    }
    Ok(Box::new(move |handle| {
        let patches: Vec<(i64, EmailPatch<'static>)> = update
            .iter()
            .map(|(id, patch)| (id.get(), for_store(patch)))
            .collect();
        let gone: Vec<i64> = destroy.iter().map(|id| id.get()).collect();
        let set = EmailSet {
            if_in_state: required(&if_in_state),
            update: &patches,
            destroy: &gone,
        };
        // Written before the commit: if it cannot be, nothing is done. A failed commit is `serverFail`, and
        // then nobody here knows whether the call took effect (T16, C4).
        let answer = |done: &SetDone<EmailRefused>| {
            let (updated, not_updated) = split(update.keys().copied(), &done.updated, refused)?;
            let (destroyed, not_destroyed): (Vec<EmailId>, BTreeMap<_, _>) =
                split(destroy.iter().copied(), &done.destroyed, refused)?;
            Answer::of(&inkfold_wire::EmailSetAnswer {
                account_id,
                old_state: on_wire(done.old_state).ok()?,
                new_state: on_wire(done.new_state).ok()?,
                updated: as_asked(updated),
                not_updated,
                destroyed,
                not_destroyed,
            })
            .ok()
        };
        handle
            .set_emails(&set, answer)
            .map_err(store_failed)?
            .ok_or(MethodErrorType::ServerFail)
    }))
}

/// `true` sets an entry and `null` takes it away. A `threadHint` of `null` takes the hint away.
fn for_store(patch: &inkfold_wire::EmailPatch) -> EmailPatch<'static> {
    EmailPatch {
        keywords: patch
            .keywords
            .iter()
            .map(|(keyword, value)| (keyword.as_str(), value.is_some()))
            .collect(),
        mailboxes: patch
            .mailbox_ids
            .iter()
            .map(|(mailbox, value)| (mailbox.get(), value.is_some()))
            .collect(),
        thread_hint: match &patch.thread_hint {
            Given::Absent => Edit::Keep,
            Given::Null => Edit::Clear,
            Given::Value(hint) => Edit::Set(hint.0),
        },
    }
}

/// The set errors of SCR-061, 3.4.
fn refused(why: EmailRefused) -> SetError {
    match why {
        EmailRefused::NotFound => SetError::Only(SetErrorName::NotFound),
        EmailRefused::WillDestroy => SetError::Only(SetErrorName::WillDestroy),
        EmailRefused::BadMailboxes => invalid_property("mailboxIds"),
    }
}

#[cfg(test)]
mod tests {
    use inkfold_store::StoreError;

    use super::*;

    /// The store's hook for a failed commit is not public, so the mapping is asked here.
    #[test]
    fn a_failed_commit_is_server_fail() {
        assert_eq!(
            store_failed(StoreError::CommitFailed),
            MethodErrorType::ServerFail
        );
    }
}
