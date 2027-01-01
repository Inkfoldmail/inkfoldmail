//! Test-only Device/revoke receiver (T47b6 and SCR-206).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use inkfold_authsvc::gate::Failure;
use inkfold_jmap::store_failed;
use inkfold_store::{AccountHandle, StoreError};
use inkfold_tenancy::system::{self, AdminError, MemberScope, Revocation, SystemDb};
use inkfold_wire::{
    AccountId, Answer, DeviceId, DeviceRevoke, DeviceRevokeAnswer, MethodErrorType, SetError,
    SetErrorName,
};
use tokio::runtime::Handle;

use crate::account_locks::AccountLocks;
use crate::logins::Logins;

type Evict = dyn Fn(AccountId, &[DeviceId]) + Send + Sync;
type ForgetPush = dyn Fn(DeviceId) + Send + Sync;

pub(super) struct Revoke {
    pub(super) locks: Arc<AccountLocks>,
    pub(super) system: Arc<SystemDb>,
    pub(super) logins: Logins,
    pub(super) evict: Arc<Evict>,
    pub(super) forget_push: Arc<ForgetPush>,
}

impl Revoke {
    pub(super) fn run(
        &self,
        runtime: &Handle,
        account: AccountId,
        caller: DeviceId,
        call: DeviceRevoke,
        handle: &AccountHandle,
    ) -> Result<Answer, MethodErrorType> {
        let mut seen = BTreeSet::new();
        let requested: Vec<_> = call.ids.into_iter().filter(|id| seen.insert(*id)).collect();
        let stored: BTreeSet<_> = handle
            .devices()
            .map_err(store_failed)?
            .into_iter()
            .map(|device| DeviceId(device.id))
            .filter(|id| seen.contains(id))
            .collect();

        let mut eligible = Vec::with_capacity(requested.len());
        let mut witnessed = Vec::with_capacity(requested.len());
        let mut excluded = BTreeSet::new();
        for id in &requested {
            let auth = runtime
                .block_on(self.logins.find_device(*id))
                .map_err(|failure| match failure {
                    Failure::Away => MethodErrorType::ServerUnavailable,
                    Failure::OurFault => MethodErrorType::ServerFail,
                })?
                .map(|(owner, _)| owner);
            if auth.is_some_and(|owner| owner != account) {
                excluded.insert(*id);
                continue;
            }
            let id_in_system = system::DeviceId(id.0);
            eligible.push(id_in_system);
            if auth == Some(account) || stored.contains(id) {
                witnessed.push(id_in_system);
            }
        }

        let scope = MemberScope::new(
            &self.system,
            system::AccountId(account.0),
            system::DeviceId(caller.0),
        );
        let (answer, confirmed) = commit(
            &scope,
            account,
            &requested,
            &excluded,
            &eligible,
            &witnessed,
            |body| Answer::of(body).ok(),
        )?;

        if !confirmed.is_empty() {
            (self.evict)(account, &confirmed);
        }
        clean_push(
            &confirmed,
            |id| handle.delete_push_handle(id.0),
            |id| (self.forget_push)(id),
        )?;
        Ok(answer)
    }
}

pub(super) fn commit(
    scope: &MemberScope<'_>,
    account: AccountId,
    requested: &[DeviceId],
    excluded: &BTreeSet<DeviceId>,
    eligible: &[system::DeviceId],
    witnessed: &[system::DeviceId],
    serialize: impl FnOnce(&DeviceRevokeAnswer) -> Option<Answer>,
) -> Result<(Answer, Vec<DeviceId>), MethodErrorType> {
    let mut prepared = None;
    scope
        .revoke(eligible, witnessed, &[], |outcomes| {
            let mut outcomes = outcomes.iter().copied();
            let mut body = DeviceRevokeAnswer {
                account_id: account,
                revoked: Vec::new(),
                not_revoked: BTreeMap::new(),
            };
            for id in requested {
                let outcome = if excluded.contains(id) {
                    Revocation::NotFound
                } else {
                    let Some(outcome) = outcomes.next() else {
                        return false;
                    };
                    outcome
                };
                match outcome {
                    Revocation::Revoked => body.revoked.push(*id),
                    Revocation::NotFound => {
                        body.not_revoked
                            .insert(*id, SetError::Only(SetErrorName::NotFound));
                    }
                    Revocation::LastDevice => {
                        body.not_revoked
                            .insert(*id, SetError::Only(SetErrorName::Forbidden));
                    }
                }
            }
            prepared = serialize(&body).map(|answer| (answer, body.revoked));
            prepared.is_some()
        })
        .map_err(|error| match error {
            AdminError::Forbidden => MethodErrorType::Forbidden,
            _ => MethodErrorType::ServerFail,
        })?
        .map_err(|_| MethodErrorType::InvalidArguments)?;
    prepared.ok_or(MethodErrorType::ServerFail)
}

fn clean_push(
    confirmed: &[DeviceId],
    mut delete: impl FnMut(DeviceId) -> Result<(), StoreError>,
    mut forget: impl FnMut(DeviceId),
) -> Result<(), MethodErrorType> {
    let mut failed = false;
    for &id in confirmed {
        failed |= delete(id).is_err();
        forget(id);
    }
    if failed {
        return Err(MethodErrorType::ServerFail);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
