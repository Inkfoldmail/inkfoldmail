//! `EmailSubmission/get` and `/set` (card T25a; SCR-061, sections 1 and 5).
//!
//! No handler here asks who calls or opens anything: each gets the handle of the caller's own account (INV-11).
//! Nothing here is logged, and no error says more than its name (INV-7).

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use inkfold_store::{
    AccountHandle, BlobId, NewSubmission, Submission, SubmissionRefused as Refused,
    SubmissionSet as Changes, SubmissionSetDone,
};
use inkfold_wire::{
    AccountId, Answer, Arguments, CreationId, Error, Given, MethodErrorType, RecipientCount,
    SetError, SetErrorName, SubmissionCreate, SubmissionFailure, SubmissionGet,
    SubmissionGetAnswer, SubmissionId, SubmissionObject, SubmissionProperty as Property,
    SubmissionSet, SubmissionSetAnswer, SubmissionState, UnsignedInt, Updated,
};

use crate::{Ready, store_failed};

#[cfg(test)]
mod tests;

/// The most submissions of an `ids: null`.
const OPEN: NonZeroUsize = NonZeroUsize::MIN.saturating_add(255);

type Port = Box<dyn Fn(AccountId) + Send + Sync>;

static WAKE: OnceLock<Port> = OnceLock::new();

/// Sets the port that hears of a new submission (card T25c3); until then nothing does. It is called once after
/// the commit of an `EmailSubmission/set` that created one or more, with the id of that account. It runs on the
/// thread of the call: it must not block, and it cannot fail. Only the first port is kept: `false` for another.
pub fn on_submission_created(port: impl Fn(AccountId) + Send + Sync + 'static) -> bool {
    WAKE.set(Box::new(port)).is_ok()
}

fn wake(account: AccountId) {
    if let Some(port) = WAKE.get() {
        port(account);
    }
}

fn invalid(_: Error) -> MethodErrorType {
    MethodErrorType::InvalidArguments
}

fn unwritable(_: Error) -> MethodErrorType {
    MethodErrorType::ServerFail
}

/// A stored value in its type on the wire. One that has no form there is a fault of ours.
fn on_wire<T: TryFrom<S>, S>(stored: S) -> Result<T, MethodErrorType> {
    T::try_from(stored).map_err(|_| MethodErrorType::ServerFail)
}

pub(crate) fn get(args: Arguments) -> Result<Ready, MethodErrorType> {
    let SubmissionGet {
        account_id,
        ids,
        properties,
    } = args.into_type().map_err(invalid)?;
    let members = [
        Property::RecipientCount,
        Property::HoldUntil,
        Property::State,
        Property::Failure,
        Property::Updated,
    ]
    .map(|member| match &properties {
        Given::Value(asked) => asked.contains(&member),
        Given::Absent | Given::Null => true,
    });
    Ok(Box::new(move |handle| {
        // Once each and ascending: the store answers in the order asked, and an id twice as often.
        let asked: Option<BTreeSet<[u8; 16]>> =
            ids.map(|ids| ids.into_iter().map(|id| id.0).collect());
        let found = match &asked {
            None => handle.open_submissions(OPEN),
            Some(ids) => handle.submissions(&ids.iter().copied().collect::<Vec<_>>()),
        }
        .map_err(store_failed)?;
        let mut not_found = asked.unwrap_or_default();
        for submission in &found {
            not_found.remove(&submission.id);
        }
        Answer::of(&SubmissionGetAnswer {
            account_id,
            list: found
                .into_iter()
                .map(|stored| object(stored, members))
                .collect::<Result<_, _>>()?,
            not_found: not_found.into_iter().map(SubmissionId).collect(),
        })
        .map_err(unwritable)
    }))
}

/// A stored value is turned into its type only if its member goes into the answer.
fn object(
    stored: Submission,
    [
        with_count,
        with_hold,
        with_state,
        with_failure,
        with_updated,
    ]: [bool; 5],
) -> Result<SubmissionObject, MethodErrorType> {
    let hold_until = match stored.hold_until {
        _ if !with_hold => Given::Absent,
        None => Given::Null,
        Some(until) => Given::Value(on_wire::<u64, _>(until).and_then(on_wire)?),
    };
    let failure = match stored.failure {
        _ if !with_failure => Given::Absent,
        None => Given::Null,
        Some(text) => {
            Given::Value(SubmissionFailure::from_name(&text).ok_or(MethodErrorType::ServerFail)?)
        }
    };
    let state = with_state
        .then(|| SubmissionState::from_name(&stored.state).ok_or(MethodErrorType::ServerFail))
        .transpose()?;
    let recipient_count = with_count
        .then(|| on_wire::<RecipientCount, _>(i64::from(stored.recipients)))
        .transpose()?;
    let updated = with_updated
        .then(|| on_wire::<u64, _>(stored.updated).and_then(on_wire::<UnsignedInt, _>))
        .transpose()?;
    Ok(SubmissionObject {
        id: SubmissionId(stored.id),
        recipient_count,
        hold_until,
        state,
        failure,
        updated,
    })
}

pub(crate) fn set(args: Arguments) -> Result<Ready, MethodErrorType> {
    let call: SubmissionSet = args.into_type().map_err(invalid)?;
    // The clock is read here and nowhere below.
    Ok(Box::new(move |handle| {
        apply(handle, call, SystemTime::now(), &wake)
    }))
}

/// Whether the vault takes a submission sealed to this key. It takes any 32 bytes until it can read the key
/// records (SCR-061, section 5; T19.md, J-8). **This ends before real mail.**
fn key_is_valid(_key_id: &[u8; 32]) -> bool {
    true
}

fn apply(
    handle: &AccountHandle,
    call: SubmissionSet,
    now: SystemTime,
    wake: &dyn Fn(AccountId),
) -> Result<Answer, MethodErrorType> {
    let SubmissionSet {
        account_id,
        create,
        update,
    } = call;
    let create: Vec<(CreationId, SubmissionCreate)> =
        create.unwrap_or_default().into_iter().collect();
    // The one patch there is sets `canceled`, so the keys say all.
    let cancel: Vec<SubmissionId> = update.unwrap_or_default().into_keys().collect();
    let new = create
        .iter()
        .map(|(_, new)| {
            let hold = match &new.hold_until {
                Given::Value(until) => Some(on_wire(until.get())?),
                Given::Absent | Given::Null => None,
            };
            Ok(NewSubmission {
                id: new.id.0,
                blob: BlobId(new.blob_id.0),
                key_id: new.key_id.0,
                key_is_valid: key_is_valid(&new.key_id.0),
                // The type holds it to 1 to 100: a number that the table refuses would end the whole call.
                recipients: on_wire(new.recipient_count.get())?,
                hold_until: hold,
            })
        })
        .collect::<Result<Vec<_>, MethodErrorType>>()?;
    let ids: Vec<[u8; 16]> = cancel.iter().map(|id| id.0).collect();
    let changes = Changes {
        create: &new,
        cancel: &ids,
        now,
    };
    // Whole seconds, rounded down, as the store writes it.
    let seconds = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let updated: UnsignedInt = on_wire(seconds)?;
    let (answer, created) = handle
        .set_submissions(&changes, |done| {
            let answer = written(account_id, &create, &cancel, done, updated)?;
            Some((answer, done.created.iter().any(Result::is_ok)))
        })
        // With `CommitFailed` nobody knows whether the call took effect: the client reads before it repeats.
        .map_err(store_failed)?
        .ok_or(MethodErrorType::ServerFail)?;
    if created {
        wake(account_id);
    }
    Ok(answer)
}

/// The answer, written before the commit: `None` stops it. The results stand in the order of the entries.
fn written(
    account_id: AccountId,
    create: &[(CreationId, SubmissionCreate)],
    cancel: &[SubmissionId],
    done: &SubmissionSetDone,
    updated: UnsignedInt,
) -> Option<Answer> {
    let mut answer = SubmissionSetAnswer {
        account_id,
        created: BTreeMap::new(),
        not_created: BTreeMap::new(),
        updated: BTreeMap::new(),
        not_updated: BTreeMap::new(),
    };
    for ((creation, new), result) in create.iter().zip(&done.created) {
        match *result {
            Ok(state) => {
                let object = SubmissionObject {
                    id: new.id,
                    recipient_count: None,
                    // Named only if the create left it out: then the vault defaulted it.
                    hold_until: match new.hold_until {
                        Given::Absent => Given::Null,
                        Given::Null | Given::Value(_) => Given::Absent,
                    },
                    state: Some(SubmissionState::from_name(state)?),
                    failure: Given::Null,
                    updated: Some(updated),
                };
                answer.created.insert(creation.clone(), object);
            }
            Err(why) => {
                let error = refused(why, new.id);
                answer.not_created.insert(creation.clone(), error);
            }
        }
    }
    for (&id, result) in cancel.iter().zip(&done.canceled) {
        match *result {
            Ok(()) => {
                answer.updated.insert(id, Updated::AsAsked);
            }
            Err(why) => {
                answer.not_updated.insert(id, refused(why, id));
            }
        }
    }
    Answer::of(&answer).ok()
}

/// The set error of an entry whose submission has the id `id` (SCR-061, section 5).
fn refused(why: Refused, id: SubmissionId) -> SetError {
    let property = |name: &str| SetError::InvalidProperties {
        properties: vec![name.to_owned()],
    };
    match why {
        Refused::Exists => SetError::AlreadyExists { existing_id: id },
        Refused::TooMany => SetError::Only(SetErrorName::OverQuota),
        Refused::HoldTooLong => property("holdUntil"),
        Refused::KeyNotValid => property("keyId"),
        Refused::NoSuchUpload => SetError::Only(SetErrorName::BlobNotFound),
        Refused::NotFound => SetError::Only(SetErrorName::NotFound),
        Refused::CannotUnsend => SetError::Only(SetErrorName::CannotUnsend),
    }
}
