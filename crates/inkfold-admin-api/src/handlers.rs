//! `Account/get`, `/query`, `/set`, `/offboard`, `Device/revoke`, `AuditLog/query` and `Domain/get` (SCR-073,
//! change 3). Who may see and
//! change what is decided by [`AdminScope`], in the transaction that does it; nothing is decided again here.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use inkfold_tenancy::system as tenancy;
use inkfold_wire as wire;
use tenancy::{AdminError, AdminScope, Applied, Order, QuotaLimit, Refusal};
use wire::{
    Answer, Arguments, Given, Install, MethodErrorType, SetError, SetErrorName, UnsignedInt,
};

use crate::method::AdminMethod;
use crate::table::Allowed;

#[cfg(test)]
mod tests;

/// The most objects in one answer (B5.6).
const MOST: u32 = 256;

/// How long one call tries limits; what is left after it waits for the replay (SCR-073, change 3).
const PATIENCE: Duration = Duration::from_secs(10);

/// The store, which this crate does not name.
pub trait Limits {
    /// Sets the limit of an account in its store, as [`tenancy::SystemDb::run_intents`] takes it. It is called
    /// with no lock held, and may be called again for an order that is done. [`Applied::Refused`] is final, and
    /// is only for a mailbox that holds more than the limit. [`Applied::Later`] means that no write of this call
    /// can land any more.
    ///
    /// Whoever implements this runs `run_intents` again after **every** `Account/set` with a limit, whether it
    /// answered or failed, and not only after its own `Later`: when the 10 s of a call are over, [`handle`] takes
    /// `Later` itself and never calls this, so the order waits for that replay.
    fn set(&mut self, account: tenancy::AccountId, order: &Order) -> Applied;
}

/// Runs one call that [`judge`](crate::judge) let through. `now` is the time in seconds since 1970.
///
/// `Account/offboard` is one transaction for the call (ruled by the CTO, 2026-12-30): after a method error nothing
/// is changed and nothing is logged.
///
/// # Errors
///
/// `invalidArguments`, `requestTooLarge`, `forbidden` or `serverFail`. If a later part of an
/// `Account/set` fails after limits were ordered, the call is `forbidden` or `serverFail` and the orders stand
/// (ruled by the CTO, 2026-12-30, corrected the same day). One that took effect is in the log; one that waits shows
/// as `quotaPending` and is logged when it takes effect. Whoever may still read the accounts sees it through
/// `Account/get` or `AuditLog/query`; after `forbidden` that is usually not the caller, but another owner.
#[expect(clippy::needless_pass_by_value, reason = "one judged call runs once")]
pub fn handle(
    allowed: Allowed,
    scope: &AdminScope<'_>,
    limits: &mut dyn Limits,
    now: i64,
    arguments: Arguments,
) -> Result<Answer, MethodErrorType> {
    handle_within(PATIENCE, &allowed, scope, limits, now, arguments)
}

fn handle_within(
    patience: Duration,
    allowed: &Allowed,
    scope: &AdminScope<'_>,
    limits: &mut dyn Limits,
    now: i64,
    arguments: Arguments,
) -> Result<Answer, MethodErrorType> {
    match allowed.method() {
        AdminMethod::AccountGet => account_get(scope, arguments.into_type().map_err(invalid)?),
        AdminMethod::AccountQuery => query_accounts(allowed, scope, arguments),
        AdminMethod::AccountSet => account_set(
            patience,
            scope,
            limits,
            now,
            arguments.into_type().map_err(invalid)?,
        ),
        AdminMethod::AuditLogQuery => {
            audit_log_query(scope, &arguments.into_type().map_err(invalid)?)
        }
        AdminMethod::DomainGet => domain_get(scope, arguments.into_type().map_err(invalid)?),
        AdminMethod::DeviceRevoke => {
            device_revoke(scope, now, arguments.into_type().map_err(invalid)?)
        }
        AdminMethod::AccountOffboard => {
            account_offboard(scope, now, arguments.into_type().map_err(invalid)?)
        }
        // This crate may not name `InviteScope` (`xtask/layers.txt`), so the join card sends `Invite/set` to
        // `vault-core` before it calls `handle`. To be here is a fault of that join (card T37e3, OP-2).
        AdminMethod::InviteSet => Err(MethodErrorType::ServerFail),
    }
}

fn invalid(_: wire::Error) -> MethodErrorType {
    MethodErrorType::InvalidArguments
}

fn unwritable(_: wire::Error) -> MethodErrorType {
    MethodErrorType::ServerFail
}

fn failed(error: AdminError) -> MethodErrorType {
    match error {
        AdminError::Forbidden => MethodErrorType::Forbidden,
        _ => MethodErrorType::ServerFail,
    }
}

/// A stored number as the API writes it. A negative one, or one of more than 2^53 - 1, is damage.
fn number(stored: i64) -> Result<UnsignedInt, MethodErrorType> {
    u64::try_from(stored)
        .ok()
        .and_then(|number| UnsignedInt::try_from(number).ok())
        .ok_or(MethodErrorType::ServerFail)
}

/// Each id once, at its first place (SCR-061, 1.3).
fn unique<T: Ord + Copy>(ids: Vec<T>) -> Vec<T> {
    let mut seen = BTreeSet::new();
    ids.into_iter().filter(|id| seen.insert(*id)).collect()
}

/// Whether a member is in the answer: it is named, or nothing is.
fn wanted<P: PartialEq + Copy>(properties: &Given<Vec<P>>, property: P) -> bool {
    match properties {
        Given::Value(named) => named.contains(&property),
        Given::Absent | Given::Null => true,
    }
}

fn account_get(
    scope: &AdminScope<'_>,
    request: wire::AccountGet,
) -> Result<Answer, MethodErrorType> {
    let ids = if let Some(ids) = request.ids {
        unique(ids)
    } else {
        let page = scope.page(0, MOST).map_err(failed)?;
        if page.total > MOST {
            return Err(MethodErrorType::RequestTooLarge);
        }
        page.ids.iter().map(|id| wire::AccountId(id.0)).collect()
    };
    let asked: Vec<_> = ids.iter().map(|id| tenancy::AccountId(id.0)).collect();
    let found = scope.accounts(&asked).map_err(failed)?;
    let there: BTreeSet<_> = found
        .iter()
        .map(|account| wire::AccountId(account.id.0))
        .collect();
    let list = found
        .into_iter()
        .map(|account| account_object(account, &request.properties))
        .collect::<Result<_, _>>()?;
    Answer::of(&wire::AccountGetAnswer {
        account_id: Install,
        list,
        not_found: ids.into_iter().filter(|id| !there.contains(id)).collect(),
    })
    .map_err(unwritable)
}

fn role(role: tenancy::Role) -> wire::AccountRole {
    match role {
        tenancy::Role::Owner => wire::AccountRole::Owner,
        tenancy::Role::Admin => wire::AccountRole::Admin,
        tenancy::Role::Member => wire::AccountRole::Member,
    }
}

fn account_object(
    account: tenancy::Account,
    properties: &Given<Vec<wire::AccountProperty>>,
) -> Result<wire::AccountObject, MethodErrorType> {
    use wire::AccountProperty as P;
    let want = |property| wanted(properties, property);
    let state = match account.state {
        tenancy::AccountState::Invited => wire::AccountState::Invited,
        tenancy::AccountState::Active => wire::AccountState::Active,
        tenancy::AccountState::Suspended => wire::AccountState::Suspended,
        tenancy::AccountState::Offboarding => wire::AccountState::Offboarding,
        tenancy::AccountState::Deleted => wire::AccountState::Deleted,
    };
    let pending = match account.quota_pending {
        Some(limit) => Given::Value(number(limit.get())?),
        None => Given::Null,
    };
    Ok(wire::AccountObject {
        id: wire::AccountId(account.id.0),
        login: want(P::Login).then_some(account.login),
        role: want(P::Role).then(|| role(account.role)),
        state: want(P::State).then_some(state),
        quota_bytes: want(P::QuotaBytes)
            .then(|| number(account.quota.get()))
            .transpose()?,
        quota_pending: if want(P::QuotaPending) {
            pending
        } else {
            Given::Absent
        },
        updated: want(P::Updated)
            .then(|| number(account.updated))
            .transpose()?,
    })
}

/// Runs a judged account query without write capabilities.
///
/// # Errors
///
/// Refuses invalid arguments or a caller that no longer stands. A judgment for another method
/// or a database or output failure returns `serverFail`.
pub fn query_accounts(
    allowed: &Allowed,
    scope: &AdminScope<'_>,
    arguments: Arguments,
) -> Result<Answer, MethodErrorType> {
    if allowed.method() != AdminMethod::AccountQuery {
        return Err(MethodErrorType::ServerFail);
    }
    account_query(scope, &arguments.into_type().map_err(invalid)?)
}

fn account_query(
    scope: &AdminScope<'_>,
    request: &wire::AccountQuery,
) -> Result<Answer, MethodErrorType> {
    let position = request.position.map_or(0, UnsignedInt::get);
    let limit = request
        .limit
        .and_then(|limit| u32::try_from(limit.get()).ok())
        .unwrap_or(MOST);
    // There are never 2^32 accounts, so a greater position gives an empty page as well.
    let page = scope
        .page(u32::try_from(position).unwrap_or(u32::MAX), limit)
        .map_err(failed)?;
    Answer::of(&wire::AccountQueryAnswer {
        account_id: Install,
        position: request.position.map_or_else(|| number(0), Ok)?,
        ids: page.ids.iter().map(|id| wire::AccountId(id.0)).collect(),
        total: number(page.total.into())?,
    })
    .map_err(unwritable)
}

fn account_set(
    patience: Duration,
    scope: &AdminScope<'_>,
    limits: &mut dyn Limits,
    now: i64,
    request: wire::AccountSet,
) -> Result<Answer, MethodErrorType> {
    let mut done = wire::AccountSetAnswer {
        account_id: Install,
        updated: BTreeMap::new(),
        not_updated: BTreeMap::new(),
    };
    let started = Instant::now();
    let mut changes = Vec::new();
    // Limits first: each has a transaction of its own, and then the answer for the whole call is written before
    // the one commit of roles and states.
    for (id, patch) in request.update {
        let account = tenancy::AccountId(id.0);
        match patch {
            wire::AccountPatch::Quota(bytes) => {
                let limit = i64::try_from(bytes.get())
                    .ok()
                    .and_then(QuotaLimit::new)
                    .ok_or(MethodErrorType::ServerFail)?;
                let outcome = scope
                    .order_limit(account, limit, now, |account, order| {
                        if started.elapsed() >= patience {
                            Applied::Later
                        } else {
                            limits.set(account, order)
                        }
                    })
                    .map_err(failed)?;
                let outcome = match outcome {
                    Ok(Applied::Refused) => Err(Refusal::Limit),
                    Ok(Applied::Done | Applied::Later) => Ok(()),
                    Err(refusal) => Err(refusal),
                };
                enter(&mut done, id, outcome);
            }
            wire::AccountPatch::Standing { role, state } => changes.push(tenancy::Change {
                account,
                role: role.map(|role| match role {
                    wire::AccountRole::Owner => tenancy::Role::Owner,
                    wire::AccountRole::Admin => tenancy::Role::Admin,
                    wire::AccountRole::Member => tenancy::Role::Member,
                }),
                state: state.map(|state| match state {
                    wire::AccountStateOrder::Active => tenancy::AccountState::Active,
                    wire::AccountStateOrder::Suspended => tenancy::AccountState::Suspended,
                }),
            }),
        }
    }
    // With no entry at all the caller is still asked for: an empty call of one who may not call is forbidden.
    if changes.is_empty() && !(done.updated.is_empty() && done.not_updated.is_empty()) {
        return Answer::of(&done).map_err(unwritable);
    }
    let mut written = None;
    scope
        .set_accounts(&changes, now, |outcomes| {
            for (change, outcome) in changes.iter().zip(outcomes) {
                enter(&mut done, wire::AccountId(change.account.0), *outcome);
            }
            written = Answer::of(&done).ok();
            written.is_some()
        })
        .map_err(failed)?;
    written.ok_or(MethodErrorType::ServerFail)
}

fn device_revoke(
    scope: &AdminScope<'_>,
    now: i64,
    request: wire::AdminDeviceRevoke,
) -> Result<Answer, MethodErrorType> {
    let ids = unique(request.ids);
    let asked: Vec<_> = ids.iter().map(|id| tenancy::DeviceId(id.0)).collect();
    let mut written = None;
    scope
        .revoke_devices(&asked, now, |outcomes| {
            let mut done = wire::AdminDeviceRevokeAnswer {
                account_id: Install,
                revoked: Vec::new(),
                not_revoked: BTreeMap::new(),
            };
            for (id, outcome) in ids.iter().zip(outcomes) {
                match outcome {
                    Ok(()) => done.revoked.push(*id),
                    Err(refusal) => {
                        done.not_revoked.insert(*id, set_error(*refusal));
                    }
                }
            }
            written = Answer::of(&done).ok();
            written.is_some()
        })
        .map_err(failed)?;
    written.ok_or(MethodErrorType::ServerFail)
}

fn account_offboard(
    scope: &AdminScope<'_>,
    now: i64,
    request: wire::AccountOffboard,
) -> Result<Answer, MethodErrorType> {
    let mut done = wire::AccountOffboardAnswer {
        account_id: Install,
        offboarded: Vec::new(),
        not_offboarded: BTreeMap::new(),
    };
    let ids = unique(request.ids);
    let asked: Vec<_> = ids.iter().map(|id| tenancy::AccountId(id.0)).collect();
    let mut written = None;
    scope
        .offboard(&asked, now, |outcomes| {
            for (id, outcome) in ids.iter().zip(outcomes) {
                match outcome {
                    Ok(()) => done.offboarded.push(*id),
                    Err(refusal) => {
                        done.not_offboarded.insert(*id, set_error(*refusal));
                    }
                }
            }
            written = Answer::of(&done).ok();
            written.is_some()
        })
        .map_err(failed)?;
    written.ok_or(MethodErrorType::ServerFail)
}

/// Puts what became of one entry into the answer.
fn enter(done: &mut wire::AccountSetAnswer, id: wire::AccountId, outcome: Result<(), Refusal>) {
    match outcome {
        Ok(()) => {
            done.updated.insert(id, wire::Updated::AsAsked);
        }
        Err(refusal) => {
            done.not_updated.insert(id, set_error(refusal));
        }
    }
}

fn set_error(refusal: Refusal) -> SetError {
    let invalid = |property: &str| SetError::InvalidProperties {
        properties: vec![property.to_owned()],
    };
    match refusal {
        Refusal::NotFound => SetError::Only(SetErrorName::NotFound),
        Refusal::Forbidden => SetError::Only(SetErrorName::Forbidden),
        Refusal::State => invalid("state"),
        Refusal::Role => invalid("role"),
        Refusal::Limit => invalid("quotaBytes"),
    }
}

fn audit_log_query(
    scope: &AdminScope<'_>,
    request: &wire::AuditLogQuery,
) -> Result<Answer, MethodErrorType> {
    let before = match request.before {
        Given::Value(seq) => {
            Some(i64::try_from(seq.get()).map_err(|_| MethodErrorType::ServerFail)?)
        }
        Given::Absent | Given::Null => None,
    };
    let limit = request
        .limit
        .and_then(|limit| u32::try_from(limit.get()).ok())
        .unwrap_or(MOST);
    let log = scope.log(before, limit, None).map_err(failed)?;
    Answer::of(&wire::AuditLogQueryAnswer {
        account_id: Install,
        list: log.list.iter().map(audit_entry).collect::<Result<_, _>>()?,
        has_more: log.has_more,
    })
    .map_err(unwritable)
}

fn audit_entry(entry: &tenancy::Entry) -> Result<wire::AuditEntry, MethodErrorType> {
    use wire::AuditAction as A;
    // The names of SCR-072, change 5, which `inkfold-tenancy` gives as text.
    let action = match entry.action {
        "accountSuspended" => A::AccountSuspended,
        "accountReactivated" => A::AccountReactivated,
        "roleChanged" => A::RoleChanged,
        "quotaChanged" => A::QuotaChanged,
        "deviceRevoked" => A::DeviceRevoked,
        "reuseRevoked" => A::ReuseRevoked,
        "offboardingStarted" => A::OffboardingStarted,
        "inviteMade" => A::InviteMade,
        "inviteWithdrawn" => A::InviteWithdrawn,
        "domainAdded" => A::DomainAdded,
        "domainActivated" => A::DomainActivated,
        _ => return Err(MethodErrorType::ServerFail),
    };
    Ok(wire::AuditEntry {
        seq: number(entry.seq)?,
        at: number(entry.at)?,
        actor: entry.actor.map(|id| wire::AccountId(id.0)),
        action,
        account: entry.account.map(|id| wire::AccountId(id.0)),
        role: entry.role.map(role),
        quota_bytes: entry.quota.map(|limit| number(limit.get())).transpose()?,
        domain: entry
            .domain
            .map(|id| number(id).map(wire::DomainId))
            .transpose()?,
    })
}

fn domain_get(scope: &AdminScope<'_>, request: wire::DomainGet) -> Result<Answer, MethodErrorType> {
    let domains = scope.domains().map_err(failed)?;
    Answer::of(&domain_answer(domains, request)?).map_err(unwritable)
}

fn domain_answer(
    domains: Vec<tenancy::Domain>,
    request: wire::DomainGet,
) -> Result<wire::DomainGetAnswer, MethodErrorType> {
    let mut there = BTreeMap::new();
    for domain in domains {
        there.insert(wire::DomainId(number(domain.id)?), domain);
    }
    let ids = match request.ids {
        Some(ids) => unique(ids),
        None if there.len() > MOST as usize => return Err(MethodErrorType::RequestTooLarge),
        None => there.keys().copied().collect(),
    };
    let mut list = Vec::new();
    let mut not_found = Vec::new();
    for id in ids {
        let Some(domain) = there.remove(&id) else {
            not_found.push(id);
            continue;
        };
        let want = |property| wanted(&request.properties, property);
        list.push(wire::DomainObject {
            id,
            name: want(wire::DomainProperty::Name).then_some(domain.name),
            state: want(wire::DomainProperty::State).then_some(domain_state(domain.state)),
        });
    }
    Ok(wire::DomainGetAnswer {
        account_id: Install,
        list,
        not_found,
    })
}

fn domain_state(state: tenancy::DomainState) -> wire::DomainState {
    match state {
        tenancy::DomainState::Pending => wire::DomainState::Pending,
        tenancy::DomainState::Active => wire::DomainState::Active,
        tenancy::DomainState::Disabled => wire::DomainState::Disabled,
    }
}
