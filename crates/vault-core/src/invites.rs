//! `Invite/set` (SCR-070, decision 10; card T37e3): an owner or an administrator makes and withdraws invites.
//! It writes `system.db` alone, through [`InviteScope`], and opens no account database.
//!
//! The caller supplies the door's judgment. This handler takes no role. `InviteScope` reads the actor again
//! in the transaction that writes, and judges the role that is given.

use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::Path;

use inkfold_admin_api::{AdminMethod, Allowed};
use inkfold_store::{AccountUuid, database_path};
use inkfold_tenancy::system::{self as tenancy, SystemDb};
use inkfold_wire::{
    AccountId, AccountRole, Answer, Arguments, CreationId, DeviceId, Install, InviteCreate,
    InviteCreated, InviteSet, InviteSetAnswer, MethodErrorType, SetError, SetErrorName,
    UnsignedInt,
};
use tenancy::{AdminError, InviteRefusal, InviteScope, Lifetime, NewInvite, QuotaLimit};

#[cfg(test)]
mod tests;

/// Runs one `Invite/set`. `actor` and `device` are those of the checked token, `data` is the data folder and
/// `now` is the time in seconds since 1970.
///
/// # Errors
///
/// `invalidArguments`, `forbidden` or `serverFail`.
#[expect(clippy::needless_pass_by_value, reason = "one judged call runs once")]
pub fn invite_set(
    allowed: Allowed,
    db: &SystemDb,
    actor: AccountId,
    device: DeviceId,
    data: &Path,
    now: i64,
    arguments: Arguments,
) -> Result<Answer, MethodErrorType> {
    if allowed.method() != AdminMethod::InviteSet {
        return Err(MethodErrorType::ServerFail);
    }
    let request: InviteSet = arguments.into_type().map_err(invalid)?;
    let mut asked = Vec::new();
    let mut make = Vec::new();
    // Every entry is read before anything is written: one fault is a fault of the call.
    for (creation, entry) in request.create.unwrap_or_default() {
        make.push(new_invite(data, &entry)?);
        asked.push((creation, entry.account_uuid));
    }
    // An id twice is passed once and answered once.
    let mut seen = BTreeSet::new();
    let mut destroy = request.destroy.unwrap_or_default();
    destroy.retain(|id| seen.insert(*id));
    let withdraw: Vec<_> = destroy.iter().map(|id| tenancy::AccountId(id.0)).collect();
    let mut written = None;
    let scope = InviteScope::new(db, tenancy::AccountId(actor.0), tenancy::DeviceId(device.0));
    scope
        .set_invites(&make, &withdraw, now, |created, removed| {
            written = answer(&asked, created, &destroy, removed);
            written.is_some()
        })
        .map_err(failed)?;
    written.ok_or(MethodErrorType::ServerFail)
}

fn invalid<E>(_: E) -> MethodErrorType {
    MethodErrorType::InvalidArguments
}

/// Also a missing key of the Directory, and a commit that failed, after which nothing more is known.
fn failed(error: AdminError) -> MethodErrorType {
    match error {
        AdminError::Forbidden => MethodErrorType::Forbidden,
        _ => MethodErrorType::ServerFail,
    }
}

fn new_invite(data: &Path, entry: &InviteCreate) -> Result<NewInvite, MethodErrorType> {
    let limit = |number: UnsignedInt| {
        let number = i64::try_from(number.get()).ok();
        number
            .and_then(QuotaLimit::new)
            .ok_or(MethodErrorType::InvalidArguments)
    };
    let seconds = u32::try_from(entry.expires_in.get()).map_err(invalid)?;
    Ok(NewInvite {
        account: tenancy::AccountId(entry.account_uuid.0),
        has_folder: has_folder(data, entry.account_uuid)?,
        key: entry.invite_key.0,
        login: entry.login.clone(),
        role: match entry.role {
            AccountRole::Owner => tenancy::Role::Owner,
            AccountRole::Admin => tenancy::Role::Admin,
            AccountRole::Member => tenancy::Role::Member,
        },
        quota: limit(entry.quota_bytes)?,
        outbound_per_day: limit(entry.outbound_per_day)?,
        lifetime: Lifetime::new(seconds).ok_or(MethodErrorType::InvalidArguments)?,
    })
}

/// Anything of the name of the account's folder takes the id, a link to nothing too (card T37e3, OP-3). Any
/// other failure than "not found" is ours, and never "no folder".
fn has_folder(data: &Path, id: AccountId) -> Result<bool, MethodErrorType> {
    let database = database_path(data, AccountUuid(id.0));
    let folder = database.parent().ok_or(MethodErrorType::ServerFail)?;
    match folder.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(_) => Err(MethodErrorType::ServerFail),
    }
}

/// The answer in the form of SCR-061, 1.5. None if it cannot be written.
fn answer(
    asked: &[(CreationId, AccountId)],
    created: &[Result<i64, InviteRefusal>],
    destroy: &[AccountId],
    removed: &[Result<(), InviteRefusal>],
) -> Option<Answer> {
    let mut done = InviteSetAnswer {
        account_id: Install,
        created: BTreeMap::new(),
        not_created: BTreeMap::new(),
        destroyed: Vec::new(),
        not_destroyed: BTreeMap::new(),
    };
    for ((creation, id), outcome) in asked.iter().zip(created) {
        match outcome {
            Ok(expires) => {
                let expires = UnsignedInt::try_from(u64::try_from(*expires).ok()?).ok()?;
                let invite = InviteCreated { id: *id, expires };
                done.created.insert(creation.clone(), invite);
            }
            Err(refusal) => {
                done.not_created
                    .insert(creation.clone(), set_error(*refusal));
            }
        }
    }
    for (id, outcome) in destroy.iter().zip(removed) {
        match outcome {
            Ok(()) => done.destroyed.push(*id),
            Err(refusal) => {
                done.not_destroyed.insert(*id, set_error(*refusal));
            }
        }
    }
    Answer::of(&done).ok()
}

/// SCR-101, point 6. Which of them comes first is `InviteScope`'s.
fn set_error(refusal: InviteRefusal) -> SetError {
    let invalid = |property: &str| SetError::InvalidProperties {
        properties: vec![property.to_owned()],
    };
    match refusal {
        InviteRefusal::NotFound => SetError::Only(SetErrorName::NotFound),
        InviteRefusal::Forbidden => SetError::Only(SetErrorName::Forbidden),
        InviteRefusal::TooMany => SetError::Only(SetErrorName::OverQuota),
        InviteRefusal::Account => invalid("accountUuid"),
        InviteRefusal::Login => invalid("login"),
        InviteRefusal::Key => invalid("inviteKey"),
    }
}
