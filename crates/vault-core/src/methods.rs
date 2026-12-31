//! The real store behind the door (card T18b2c): a call that the door lets through reaches the account of its own
//! caller, and no other (INV-11). A device that was revoked a moment ago changes nothing more (INV-4).

use std::marker::PhantomData;
use std::sync::Arc;

use inkfold_jmap::{AllowedCall, Handler, Handlers, Method, store_failed};
use inkfold_store::{AccountHandle, AccountStore, AccountUuid, AuthContext, MessageStore};
use inkfold_wire::{AccountId, Answer, Arguments, Budget, DeviceId, MethodErrorType};

use crate::http::api::{Member, Methods};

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

/// The [`Methods`] of the vault, for callers of type `C`.
// No `Debug`, here or on `OfOne`: they name the account (INV-7).
pub struct StoreMethods<S, C> {
    store: Arc<AccountStore>,
    standing: Arc<S>,
    /// [`HANDLERS`](inkfold_jmap::HANDLERS) in the program.
    table: &'static [(Method, Handler)],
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
            callers: PhantomData,
        }
    }
}

impl<S: Standing, C: Member + Send + Sync + 'static> Methods for StoreMethods<S, C> {
    type Caller = C;
    type OfOne = OfOne<S>;

    fn of(&self, caller: C) -> OfOne<S> {
        let account = caller.account();
        OfOne {
            store: Arc::clone(&self.store),
            standing: Arc::clone(&self.standing),
            table: self.table,
            account,
            device: caller.device(),
            // `account` comes from a checked token only.
            auth: AuthContext::made_by_vault_core(AccountUuid(account.0)),
            handle: None,
        }
    }
}

/// The handlers of one request. Nothing of it is kept for the next: a handle does not notice that its user was
/// signed out.
pub struct OfOne<S> {
    store: Arc<AccountStore>,
    standing: Arc<S>,
    table: &'static [(Method, Handler)],
    account: AccountId,
    device: DeviceId,
    auth: AuthContext,
    /// Opened by the first call that needs it. After a failure the next one tries again.
    handle: Option<AccountHandle>,
}

impl<S: Standing> OfOne<S> {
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
}

impl<S: Standing> Handlers for OfOne<S> {
    fn handle(
        &mut self,
        call: AllowedCall<'_>,
        arguments: Arguments,
    ) -> Result<Answer, MethodErrorType> {
        let row = self.table.iter().find(|row| row.0 == call.method());
        let (method, handler) = row.ok_or(MethodErrorType::UnknownMethod)?;
        // Before each call, and before its arguments (SCR-060, decision 3): a call before it may have revoked.
        if method.changes_state() {
            match self.standing.stands(self.device, self.account) {
                Ok(true) => {}
                Ok(false) => return Err(MethodErrorType::Forbidden),
                Err(NotKnown) => return Err(MethodErrorType::ServerFail),
            }
        }
        let ready = handler(arguments)?;
        let handle = match self.handle.take() {
            Some(handle) => handle,
            None => self.open(call.account())?,
        };
        ready(self.handle.insert(handle))
    }
}
