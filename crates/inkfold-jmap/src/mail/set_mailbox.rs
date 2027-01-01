//! `Mailbox/set` (SCR-061, sections 1.5 and 2).

use std::collections::{BTreeMap, BTreeSet};

use inkfold_store::{Edit, MailboxPatch, MailboxRefused, MailboxSet, NewMailbox, SetDone};
use inkfold_wire::{
    Answer, Arguments, CreationId, Given, MailboxCreate, MailboxId, MailboxObject, MailboxSort,
    MethodErrorType, SetError, SetErrorName, Updated,
};

use super::{invalid, on_wire};
use crate::{Ready, store_failed};

/// The most mailboxes of an account (SCR-061, section 2).
const MOST: usize = 256;

/// What `ifInState` asks of the store.
pub(super) fn required(if_in_state: &Given<inkfold_wire::State>) -> Option<i64> {
    match if_in_state {
        Given::Value(state) => Some(state.get()),
        Given::Absent | Given::Null => None,
    }
}

/// Each id once, at its first place: the store would answer the second one `notFound` (SCR-061, 1.5).
pub(super) fn once<Id: Ord + Copy>(mut ids: Vec<Id>) -> Vec<Id> {
    let mut seen = BTreeSet::new();
    ids.retain(|id| seen.insert(*id));
    ids
}

/// The results of the store, which are in the order of `keys`: the done ones in that order, and the refused.
/// `None` for another number of results than keys: an entry would be in neither.
pub(super) fn split<K: Ord + Clone, T, E: Copy>(
    keys: impl ExactSizeIterator<Item = K>,
    results: &[Result<T, E>],
    refused: fn(E) -> SetError,
) -> Option<(Vec<K>, BTreeMap<K, SetError>)> {
    if keys.len() != results.len() {
        return None;
    }
    let mut done = Vec::new();
    let mut not_done = BTreeMap::new();
    for (key, result) in keys.zip(results) {
        match result {
            Ok(_) => done.push(key),
            Err(why) => {
                not_done.insert(key, refused(*why));
            }
        }
    }
    Some((done, not_done))
}

type Made = (
    BTreeMap<CreationId, MailboxObject>,
    BTreeMap<CreationId, SetError>,
);

/// `created` and `notCreated`, joined as [`split`] joins.
fn made(
    create: &BTreeMap<CreationId, MailboxCreate>,
    results: &[Result<i64, MailboxRefused>],
) -> Option<Made> {
    if create.len() != results.len() {
        return None;
    }
    let (mut created, mut not_created) = (BTreeMap::new(), BTreeMap::new());
    for ((key, new), result) in create.iter().zip(results) {
        match result {
            Ok(id) => {
                created.insert(key.clone(), defaulted(*id, new)?);
            }
            Err(why) => {
                not_created.insert(key.clone(), refused(*why));
            }
        }
    }
    Some((created, not_created))
}

/// The `updated` of an answer.
pub(super) fn as_asked<K: Ord>(ids: Vec<K>) -> BTreeMap<K, Updated> {
    ids.into_iter().map(|id| (id, Updated::AsAsked)).collect()
}

pub(super) fn invalid_property(name: &str) -> SetError {
    SetError::InvalidProperties {
        properties: vec![name.to_owned()],
    }
}

pub(crate) fn set(args: Arguments) -> Result<Ready, MethodErrorType> {
    let inkfold_wire::MailboxSet {
        account_id,
        if_in_state,
        create,
        update,
        destroy,
    } = args.into_type().map_err(invalid)?;
    let create = create.unwrap_or_default();
    let update = update.unwrap_or_default();
    let destroy = once(destroy.unwrap_or_default());
    Ok(Box::new(move |handle| {
        let new: Vec<NewMailbox<'_>> = create.values().map(new_mailbox).collect();
        let patches: Vec<(i64, MailboxPatch<'_>)> = update
            .iter()
            .map(|(id, patch)| {
                let parent = match patch.parent_id {
                    Given::Absent => Edit::Keep,
                    Given::Null => Edit::Clear,
                    Given::Value(parent) => Edit::Set(parent.get()),
                };
                let patch = MailboxPatch {
                    enc_name: patch.enc_name.as_ref().map(inkfold_wire::EncName::get),
                    parent,
                    sort: patch.sort.map(MailboxSort::get),
                };
                (id.get(), patch)
            })
            .collect();
        let gone: Vec<i64> = destroy.iter().map(|id| id.get()).collect();
        let set = MailboxSet {
            if_in_state: required(&if_in_state),
            create: &new,
            update: &patches,
            destroy: &gone,
            most: MOST,
        };
        // Written before the commit: if it cannot be, nothing is done. A failed commit is `serverFail`, and
        // then nobody here knows whether the call took effect (T16, C4).
        let answer = |done: &SetDone<MailboxRefused>| {
            let (created, not_created) = made(&create, &done.created)?;
            let (updated, not_updated) = split(update.keys().copied(), &done.updated, refused)?;
            let (destroyed, not_destroyed) =
                split(destroy.iter().copied(), &done.destroyed, refused)?;
            Answer::of(&inkfold_wire::MailboxSetAnswer {
                account_id,
                old_state: on_wire(done.old_state).ok()?,
                new_state: on_wire(done.new_state).ok()?,
                created,
                not_created,
                updated: as_asked(updated),
                not_updated,
                destroyed,
                not_destroyed,
            })
            .ok()
        };
        handle
            .set_mailboxes(&set, answer)
            .map_err(store_failed)?
            .ok_or(MethodErrorType::ServerFail)
    }))
}

fn new_mailbox(new: &MailboxCreate) -> NewMailbox<'_> {
    NewMailbox {
        role: match new.role {
            Given::Value(role) => Some(role.as_str()),
            Given::Absent | Given::Null => None,
        },
        enc_name: new.enc_name.get(),
        parent: match new.parent_id {
            Given::Value(parent) => Some(parent.get()),
            Given::Absent | Given::Null => None,
        },
        sort: new.sort.map_or(0, MailboxSort::get),
    }
}

/// The new mailbox in `created`: its id, and what the vault filled in because the create left it out.
/// `None` for an id that has no form on the wire.
fn defaulted(id: i64, new: &MailboxCreate) -> Option<MailboxObject> {
    Some(MailboxObject {
        id: on_wire::<MailboxId, _>(id).ok()?,
        role: null_if(new.role.is_absent()),
        enc_name: None,
        parent_id: null_if(new.parent_id.is_absent()),
        sort: match new.sort {
            None => Some(on_wire(0_i64).ok()?),
            Some(_) => None,
        },
    })
}

fn null_if<T>(left_out: bool) -> Given<T> {
    if left_out { Given::Null } else { Given::Absent }
}

/// The set errors of SCR-061, section 2.
fn refused(why: MailboxRefused) -> SetError {
    use MailboxRefused as Why;
    match why {
        Why::TooMany => SetError::Only(SetErrorName::OverQuota),
        Why::RoleTaken => invalid_property("role"),
        Why::NoSuchParent | Why::Circle => invalid_property("parentId"),
        Why::NotFound => SetError::Only(SetErrorName::NotFound),
        Why::WillDestroy => SetError::Only(SetErrorName::WillDestroy),
        Why::Protected => SetError::Only(SetErrorName::Forbidden),
        Why::HasChild => SetError::Only(SetErrorName::MailboxHasChild),
        Why::HasMail => SetError::Only(SetErrorName::MailboxHasEmail),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No store that is there gives another number of results, so the joins are asked here.
    #[test]
    fn another_number_of_results_than_entries_has_no_answer() {
        let done: Result<i64, MailboxRefused> = Ok(1);
        for results in [&[done][..], &[done; 3][..]] {
            assert!(split([1, 2].into_iter(), results, refused).is_none());
        }
        let mut budget = inkfold_wire::Budget {
            bytes: 1_024,
            items: 64,
            depth: 4,
        };
        let create: BTreeMap<CreationId, MailboxCreate> = [r#""a""#, r#""b""#]
            .map(|key| {
                let key = inkfold_wire::read(key.as_bytes(), &mut budget).unwrap();
                let new = inkfold_wire::read(br#"{"encName":"AQ"}"#, &mut budget).unwrap();
                (key, new)
            })
            .into();
        for results in [&[done][..], &[done; 3][..]] {
            assert!(made(&create, results).is_none());
        }
        assert!(made(&create, &[done; 2]).is_some());
    }
}
