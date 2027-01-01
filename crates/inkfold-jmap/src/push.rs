//! `PushSubscription/get` and `/set` (card T26c2b; SCR-061, section 11; SCR-077, decisions 1 and 5).
//!
//! The two are not rows of [`HANDLERS`](crate::HANDLERS): they need the device of the checked token, so
//! `vault-core` calls them with it (OP-1). Each reaches the account through the handle it is given (INV-11).
//! Nothing here is logged, and a handle is in no answer, error or `Debug` text (INV-7).

use std::collections::{BTreeMap, BTreeSet};

use inkfold_store::{AccountHandle, PushHandle, StoreError};
use inkfold_wire::{
    Answer, DeviceId, MethodErrorType, PushGet, PushGetAnswer, PushObject, PushSet, PushSetAnswer,
    SetError, SetErrorName,
};

use crate::store_failed;

#[cfg(test)]
mod tests;

/// The queue has no room.
pub struct Full;

/// The queue of the pushes, as far as these two methods need it. `now` is in whole seconds since 1970.
pub trait PushPort: Send + Sync {
    /// The device gave `handle` in this call, never one read from the store (SCR-077, decision 1). The
    /// implementation keeps no copy beyond the queue's own.
    ///
    /// # Errors
    /// [`Full`].
    fn bind(&self, device: [u8; 16], handle: &[u8; 32], now: i64) -> Result<(), Full>;
    /// The handle of the device was taken away.
    fn forget(&self, device: &[u8; 16]);
    /// Whether the relay said that the handle of the device is gone.
    fn is_gone(&self, device: &[u8; 16]) -> bool;
}

/// `PushSubscription/get` for the calling `device`. It writes nothing (SCR-077, decision 5).
///
/// # Errors
/// A failure of the store.
pub fn get(
    call: &PushGet,
    handle: &AccountHandle,
    device: [u8; 16],
    port: &dyn PushPort,
) -> Result<Answer, MethodErrorType> {
    let own = DeviceId(device);
    let mut not_found: BTreeSet<DeviceId> = call.ids.iter().flatten().copied().collect();
    let asked_own = not_found.remove(&own) || call.ids.is_none();
    let kept = asked_own
        && handle.push_handle(device).map_err(store_failed)?.is_some()
        && !port.is_gone(&device);
    Answer::of(&PushGetAnswer {
        account_id: call.account_id,
        list: kept.then_some(PushObject { id: own }).into_iter().collect(),
        not_found: not_found.into_iter().collect(),
    })
    .map_err(|_| MethodErrorType::ServerFail)
}

/// `PushSubscription/set` for the calling `device`. `standing` are the devices of the account that are not
/// revoked. The create and destroy use one write transaction (SCR-061, 1.5). The reply is serialized
/// before commit and the port is notified after commit.
///
/// # Errors
/// `forbidden` if `standing` has not `device`: nothing is done then (INV-4). Also reports store
/// failures and `serverFail` if the reply cannot be serialized.
pub fn set(
    call: PushSet,
    handle: &AccountHandle,
    device: [u8; 16],
    port: &dyn PushPort,
    now: i64,
    standing: &[[u8; 16]],
) -> Result<Answer, MethodErrorType> {
    if !standing.contains(&device) {
        return Err(MethodErrorType::Forbidden);
    }
    let own = DeviceId(device);
    let (creation, new) = call.create.into_iter().flatten().next().unzip();
    let ids: BTreeSet<_> = call.destroy.into_iter().flatten().collect();
    let destroy_own = ids.contains(&own);

    let answer = |destroyed: bool| {
        Answer::of(&PushSetAnswer {
            account_id: call.account_id,
            created: creation
                .into_iter()
                .map(|id| (id, PushObject { id: own }))
                .collect(),
            not_created: BTreeMap::new(),
            destroyed: destroyed.then_some(own).into_iter().collect(),
            not_destroyed: ids
                .into_iter()
                .filter(|id| !destroyed || *id != own)
                .map(|id| (id, SetError::Only(SetErrorName::NotFound)))
                .collect(),
        })
        .ok()
    };

    if new.is_none() && !destroy_own {
        return answer(false).ok_or(MethodErrorType::ServerFail);
    }
    let stored = new.as_ref().map(|new| PushHandle::new(&new.handle.0));
    let written = handle
        .change_push_handle(
            device,
            stored.as_ref().map(|handle| (handle, now)),
            destroy_own,
            standing,
            |changed| answer(changed.destroyed),
        )
        .map_err(|error| match error {
            StoreError::NoSuchDevice => MethodErrorType::Forbidden,
            other => store_failed(other),
        })?
        .ok_or(MethodErrorType::ServerFail)?;

    if let Some(new) = new {
        // With a full queue the next `set` or the next mail can bind (T26c2b, OP-5).
        port.bind(device, &new.handle.0, now).ok();
    }
    if destroy_own {
        port.forget(&device);
    }
    Ok(written)
}
