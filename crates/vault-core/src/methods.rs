//! The real store behind the door (card T18b2c): a call that the door lets through reaches the account of its own
//! caller, and no other (INV-11). A device that was revoked a moment ago changes nothing more (INV-4).

use std::marker::PhantomData;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use inkfold_jmap::{
    AdminCall, AllowedCall, Full, Handler, Handlers, Method, PushPort, Ready, device_get,
    device_set, key_get, push_get, push_set, store_failed,
};
use inkfold_store::{AccountHandle, AccountStore, AccountUuid, AuthContext, MessageStore};
use inkfold_tenancy::system::{self, AdminError, MemberScope, SystemDb};
use inkfold_wire::{AccountId, Answer, Arguments, Budget, DeviceId, MethodErrorType};

#[cfg(test)]
use crate::account_locks::AccountLocks;
use crate::administration::Administration;
#[cfg(test)]
use crate::http::api::completion::{Candidate, Observer, Ticket};
use crate::http::api::{Member, Methods};

#[cfg(test)]
mod revocation;

/// The device could not be looked up.
pub struct NotKnown;

/// `device_index` of `system.db`, read now. Card T20d3 has the real one.
pub trait Standing: Send + Sync + 'static {
    /// Whether the device is registered for this account and not revoked.
    ///
    /// # Errors
    /// [`NotKnown`], a fault of ours.
    fn stands(&self, device: DeviceId, account: AccountId) -> Result<bool, NotKnown>;
}

/// What the two methods of push need beside the store: `system.db` and the wall clock.
type PushParts = (Arc<SystemDb>, fn() -> SystemTime);

/// The [`Methods`] of the vault, for callers of type `C`.
// No `Debug`, here or on `OfOne`: they name the account (INV-7).
pub struct StoreMethods<S, C> {
    store: Arc<AccountStore>,
    standing: Arc<S>,
    /// [`HANDLERS`](inkfold_jmap::HANDLERS) in the program.
    table: &'static [(Method, Handler)],
    system: Option<PushParts>,
    key_system: Option<Arc<SystemDb>>,
    device_get_enabled: bool,
    device_set_enabled: bool,
    #[cfg(test)]
    key_set_locks: Option<Arc<AccountLocks>>,
    #[cfg(test)]
    completion: Option<Arc<Observer<C>>>,
    administration: Option<Administration>,
    #[cfg(test)]
    revoke_for_test: Option<Arc<revocation::Revoke>>,
    callers: PhantomData<fn(C)>,
}

impl<S, C> StoreMethods<S, C> {
    pub fn new(
        store: Arc<AccountStore>,
        standing: Arc<S>,
        table: &'static [(Method, Handler)],
    ) -> Self {
        Self {
            store,
            standing,
            table,
            system: None,
            key_system: None,
            device_get_enabled: false,
            device_set_enabled: false,
            #[cfg(test)]
            key_set_locks: None,
            #[cfg(test)]
            completion: None,
            administration: None,
            #[cfg(test)]
            revoke_for_test: None,
            callers: PhantomData,
        }
    }

    /// With this the vault has `PushSubscription/get` and `/set`, which are in no table. `set` reads in
    /// `system.db` which devices of its caller's account stand, and takes its time from `wall`. Without it the two
    /// are `unknownMethod`.
    #[must_use]
    pub fn with_push(mut self, system: Arc<SystemDb>, wall: fn() -> SystemTime) -> Self {
        self.system = Some((system, wall));
        self
    }

    /// Enables read-only `Key/get` with the submission key from `system.db`.
    /// Without this opt-in, the method answers `unknownMethod` with the standard table.
    #[must_use]
    pub fn with_key_get(mut self, system: Arc<SystemDb>) -> Self {
        self.key_system = Some(system);
        self
    }

    /// Also serves private-mode Device/get using the system database already
    /// supplied by `with_key_get`.
    #[must_use]
    pub fn with_device_get(mut self) -> Self {
        self.device_get_enabled = true;
        self
    }

    /// Enables Device/set on the private test-install listener.
    #[cfg(any(test, feature = "test-install"))]
    #[must_use]
    pub fn with_device_set(mut self) -> Self {
        self.device_set_enabled = true;
        self
    }

    /// Enables Key/set for tests exercising the write without a live publication path.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_key_set_for_test(mut self, locks: Arc<AccountLocks>) -> Self {
        self.key_set_locks = Some(locks);
        self
    }

    #[cfg(test)]
    #[must_use]
    fn with_device_revoke_for_test(mut self, revoke: revocation::Revoke) -> Self {
        self.revoke_for_test = Some(Arc::new(revoke));
        self
    }

    #[cfg(test)]
    pub(crate) fn with_completion(mut self, observer: Arc<Observer<C>>) -> Self {
        self.completion = Some(observer);
        self
    }

    /// Enables the install-scoped invite method.
    #[cfg(any(test, feature = "test-install"))]
    #[must_use]
    pub fn with_invites(mut self, administration: Administration) -> Self {
        self.administration = Some(administration);
        self
    }
}

impl<S: Standing, C: Member + Send + Sync + 'static> Methods for StoreMethods<S, C> {
    type Caller = C;
    type OfOne = OfOne<S>;

    fn of(&self, caller: &C) -> OfOne<S> {
        let account = caller.account();
        OfOne {
            store: Arc::clone(&self.store),
            standing: Arc::clone(&self.standing),
            table: self.table,
            system: self.system.clone(),
            key_system: self.key_system.clone(),
            device_get_enabled: self.device_get_enabled,
            device_set_enabled: self.device_set_enabled,
            #[cfg(test)]
            key_set_locks: self.key_set_locks.clone(),
            #[cfg(test)]
            from_login: caller.is_login_origin(),
            #[cfg(test)]
            committed: None,
            administration: self.administration.clone(),
            #[cfg(test)]
            revoke_for_test: self.revoke_for_test.clone(),
            account,
            device: caller.device(),
            // `account` comes from a checked token only.
            auth: AuthContext::made_by_vault_core(AccountUuid(account.0)),
            handle: None,
        }
    }

    #[cfg(test)]
    fn completion(&self, caller: &C) -> Option<Ticket<C>> {
        self.completion.as_ref()?.start(caller)
    }

    #[cfg(test)]
    fn committed(handlers: OfOne<S>) -> Option<Candidate> {
        handlers.committed
    }
}

#[cfg(test)]
impl<S: Standing, C: Member + Send + Sync + 'static> StoreMethods<S, C> {
    pub(crate) fn read_first_bundle(&self, caller: &C) -> Result<Option<Vec<u8>>, MethodErrorType> {
        self.of(caller)
            .open(&caller.account().to_text())?
            .keys()
            .map(|keys| keys.key_bundle)
            .map_err(store_failed)
    }
}

/// The handlers of one request. Nothing of it is kept for the next: a handle does not notice that its user was
/// signed out.
pub struct OfOne<S> {
    store: Arc<AccountStore>,
    standing: Arc<S>,
    table: &'static [(Method, Handler)],
    system: Option<PushParts>,
    key_system: Option<Arc<SystemDb>>,
    device_get_enabled: bool,
    device_set_enabled: bool,
    #[cfg(test)]
    key_set_locks: Option<Arc<AccountLocks>>,
    administration: Option<Administration>,
    #[cfg(test)]
    revoke_for_test: Option<Arc<revocation::Revoke>>,
    account: AccountId,
    device: DeviceId,
    #[cfg(test)]
    from_login: bool,
    #[cfg(test)]
    committed: Option<Candidate>,
    auth: AuthContext,
    /// Opened by the first call that needs it. After a failure the next one tries again.
    handle: Option<AccountHandle>,
}

impl<S: Standing> OfOne<S> {
    fn require_standing(&self) -> Result<(), MethodErrorType> {
        match self.standing.stands(self.device, self.account) {
            Ok(true) => Ok(()),
            Ok(false) => Err(MethodErrorType::Forbidden),
            Err(NotKnown) => Err(MethodErrorType::ServerFail),
        }
    }

    #[cfg(test)]
    fn revoke_device_for_test(
        &mut self,
        revoke: &revocation::Revoke,
        call: &AllowedCall<'_>,
        arguments: Arguments,
    ) -> Result<Answer, MethodErrorType> {
        let runtime =
            tokio::runtime::Handle::try_current().map_err(|_| MethodErrorType::ServerFail)?;
        let _guard = runtime.block_on(revoke.locks.lock(self.account));
        self.require_standing()?;
        let parsed = arguments
            .into_type()
            .map_err(|_| MethodErrorType::InvalidArguments)?;
        let handle = match self.handle.take() {
            Some(handle) => handle,
            None => self.open(call.account())?,
        };
        revoke.run(
            &runtime,
            self.account,
            self.device,
            parsed,
            self.handle.insert(handle),
        )
    }

    /// The account that the door has allowed. The store holds it against `auth`.
    fn open(&self, allowed: &str) -> Result<AccountHandle, MethodErrorType> {
        let mut budget = Budget {
            bytes: allowed.len(),
            items: 0,
            depth: 0,
        };
        let id = AccountId::from_text(allowed, &mut budget);
        let id = id.map_err(|_| MethodErrorType::ServerFail)?;
        let opened = self.store.account(AccountUuid(id.0), &self.auth);
        opened.map_err(store_failed)
    }

    /// The two methods of push, which need the device of the token and so are in no table (card T26c2b).
    fn push(&self, method: Method, arguments: Arguments) -> Result<Ready, MethodErrorType> {
        let invalid = |_| MethodErrorType::InvalidArguments;
        let (account, device) = (self.account, self.device);
        if method == Method::PushSubscriptionGet {
            let call = arguments.into_type().map_err(invalid)?;
            return Ok(Box::new(move |handle| {
                push_get(&call, handle, device.0, &NoQueue)
            }));
        }
        let call = arguments.into_type().map_err(invalid)?;
        let system = self.system.clone();
        let (system, wall) = system.ok_or(MethodErrorType::UnknownMethod)?;
        Ok(Box::new(move |handle| {
            let standing = standing_devices(&system, account, device)?;
            let since = wall().duration_since(UNIX_EPOCH);
            let now = since.map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
            push_set(call, handle, device.0, &NoQueue, now, &standing)
        }))
    }
}

/// The devices of the caller's account that are not revoked. It reads `system.db` and writes nothing.
fn standing_devices(
    db: &SystemDb,
    account: AccountId,
    device: DeviceId,
) -> Result<Vec<[u8; 16]>, MethodErrorType> {
    let devices = member_devices(db, account, device)?;
    let standing = devices.into_iter().filter(|device| !device.revoked);
    Ok(standing.map(|device| device.id.0).collect())
}

/// The current member device rows, including revoked devices, in id order.
fn member_devices(
    db: &SystemDb,
    account: AccountId,
    device: DeviceId,
) -> Result<Vec<system::OwnDevice>, MethodErrorType> {
    let account = system::AccountId(account.0);
    let member = MemberScope::new(db, account, system::DeviceId(device.0));
    member.devices().map_err(|error| match error {
        AdminError::Forbidden => MethodErrorType::Forbidden,
        // Never an empty list instead: it would take every row away.
        _ => MethodErrorType::ServerFail,
    })
}

/// Stands in for the queue until card T26c2c: it binds nothing, forgets nothing and says that no device is gone.
struct NoQueue;

impl PushPort for NoQueue {
    fn bind(&self, _: [u8; 16], _: &[u8; 32], _: i64) -> Result<(), Full> {
        Ok(())
    }

    fn forget(&self, _: &[u8; 16]) {}

    fn is_gone(&self, _: &[u8; 16]) -> bool {
        false
    }
}

impl<S: Standing> Handlers for OfOne<S> {
    fn handle(
        &mut self,
        call: AllowedCall<'_>,
        arguments: Arguments,
    ) -> Result<Answer, MethodErrorType> {
        let method = call.method();
        #[cfg(test)]
        if let Some(locks) = self
            .key_set_locks
            .as_ref()
            .filter(|_| method == Method::KeySet)
        {
            let runtime =
                tokio::runtime::Handle::try_current().map_err(|_| MethodErrorType::ServerFail)?;
            let _guard = runtime.block_on(locks.lock(self.account));
            self.require_standing()?;
            let ready = inkfold_jmap::key_set_with_completion(arguments, self.from_login)?;
            let handle = self.open(call.account())?;
            let completed = ready(&handle)?;
            if let Some(bundle) = completed.bundle {
                Candidate::keep(&mut self.committed, bundle);
            }
            return Ok(completed.reply);
        }
        #[cfg(test)]
        if method == Method::DeviceRevoke
            && let Some(revoke) = self.revoke_for_test.clone()
        {
            return self.revoke_device_for_test(&revoke, &call, arguments);
        }
        let row = self.table.iter().find(|row| row.0 == method);
        let push = self.system.is_some()
            && matches!(
                method,
                Method::PushSubscriptionGet | Method::PushSubscriptionSet
            );
        let key_system = self
            .key_system
            .as_ref()
            .filter(|_| method == Method::KeyGet);
        let device_system = self
            .key_system
            .as_ref()
            .filter(|_| self.device_get_enabled && method == Method::DeviceGet);
        let device_write = self.device_set_enabled && method == Method::DeviceSet;
        if row.is_none()
            && !push
            && key_system.is_none()
            && device_system.is_none()
            && !device_write
        {
            return Err(MethodErrorType::UnknownMethod);
        }
        // Before each call, and before its arguments (SCR-060, decision 3): a call before it may have revoked.
        if method.changes_state() {
            self.require_standing()?;
        }
        let ready = if let Some((_, handler)) = row {
            handler(arguments)?
        } else if let Some(system) = key_system {
            let system = Arc::clone(system);
            key_get(arguments, move || {
                system
                    .newest_submission_key()
                    .map_err(|_| MethodErrorType::ServerFail)
            })?
        } else if let Some(system) = device_system {
            let system = Arc::clone(system);
            let (account, device) = (self.account, self.device);
            device_get(arguments, move || {
                Ok(member_devices(&system, account, device)?
                    .into_iter()
                    .map(|device| (device.id.0, device.revoked))
                    .collect())
            })?
        } else if device_write {
            device_set(arguments)?
        } else {
            self.push(method, arguments)?
        };
        let handle = match self.handle.take() {
            Some(handle) => handle,
            None => self.open(call.account())?,
        };
        ready(self.handle.insert(handle))
    }

    fn administers(&self, name: &str) -> bool {
        self.administration.is_some() && matches!(name, "Invite/set" | "Account/query")
    }

    fn administer(
        &mut self,
        call: AdminCall<'_>,
        arguments: Arguments,
    ) -> Result<Answer, MethodErrorType> {
        let administration = self
            .administration
            .as_ref()
            .ok_or(MethodErrorType::UnknownMethod)?;
        administration.run(
            &call,
            self.account,
            self.device,
            || self.require_standing(),
            arguments,
        )
    }
}

#[cfg(test)]
mod tests;
