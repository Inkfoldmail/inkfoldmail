//! What the sender calls (card T25c3): the four calls without a user on the queue, seven calls on `system.db`, and the
//! end of a submission key. Seams that a test can put a fake behind.

use std::io::Read;
use std::sync::Arc;
use std::time::SystemTime;

use inkfold_store::{AccountUuid, Begin, OutboundQueue, OutboundRow, Settle, StoreError};
use inkfold_tenancy::system::{
    AccountId as Listed, AccountState, EdgeStore, StoreNamed, SystemDb, SystemError,
};
use inkfold_wire::AccountId;

/// [`OutboundQueue`], which says what each call does.
pub trait Queue: Send {
    fn due(&self, a: AccountUuid) -> Result<Vec<OutboundRow>, StoreError>;
    fn begin(
        &self,
        a: AccountUuid,
        id: [u8; 16],
        step: Begin,
        now: SystemTime,
    ) -> Result<bool, StoreError>;
    fn read(&self, a: AccountUuid, id: [u8; 16]) -> Result<Box<dyn Read + Send>, StoreError>;
    fn settle(
        &self,
        a: AccountUuid,
        id: [u8; 16],
        now: SystemTime,
        decide: impl FnOnce(Option<&OutboundRow>) -> Option<Settle>,
    ) -> Result<bool, StoreError>;
}

/// [`SystemDb`], which says what each call does.
pub trait System: Send {
    fn account_ids(&self) -> Result<Vec<AccountId>, SystemError>;
    fn account_state(&self, account: AccountId) -> Result<Option<AccountState>, SystemError>;
    fn edge_store(&self) -> Result<Option<EdgeStore>, SystemError>;
    fn name_edge_store(
        &self,
        name: [u8; 16],
        accepted: u64,
    ) -> Result<(EdgeStore, StoreNamed), SystemError>;
    fn edge_store_accepted(&self, accepted: u64) -> Result<(), SystemError>;
    fn add_submission_key(&self, signed: &[u8]) -> Result<(), SystemError>;
    fn newest_submission_key(&self) -> Result<Option<Vec<u8>>, SystemError>;
}

/// When a submission key ends. `Ok(None)`: the vault keeps no such key. `Err`: it could not be read, which is not
/// "ended".
pub trait KeyEnds: Send {
    fn end(&self, key_id: [u8; 32]) -> Result<Option<u64>, ()>;
}

impl Queue for OutboundQueue {
    fn due(&self, a: AccountUuid) -> Result<Vec<OutboundRow>, StoreError> {
        self.due(a)
    }

    fn begin(
        &self,
        a: AccountUuid,
        id: [u8; 16],
        step: Begin,
        now: SystemTime,
    ) -> Result<bool, StoreError> {
        self.begin(a, id, step, now)
    }

    fn read(&self, a: AccountUuid, id: [u8; 16]) -> Result<Box<dyn Read + Send>, StoreError> {
        self.read(a, id)
    }

    fn settle(
        &self,
        a: AccountUuid,
        id: [u8; 16],
        now: SystemTime,
        decide: impl FnOnce(Option<&OutboundRow>) -> Option<Settle>,
    ) -> Result<bool, StoreError> {
        self.settle(a, id, now, decide)
    }
}

impl System for Arc<SystemDb> {
    fn account_ids(&self) -> Result<Vec<AccountId>, SystemError> {
        let ids = SystemDb::account_ids(self)?;
        Ok(ids.into_iter().map(|Listed(id)| AccountId(id)).collect())
    }

    fn account_state(&self, account: AccountId) -> Result<Option<AccountState>, SystemError> {
        SystemDb::account_state(self, Listed(account.0))
    }

    fn edge_store(&self) -> Result<Option<EdgeStore>, SystemError> {
        SystemDb::edge_store(self)
    }

    fn name_edge_store(
        &self,
        name: [u8; 16],
        accepted: u64,
    ) -> Result<(EdgeStore, StoreNamed), SystemError> {
        SystemDb::name_edge_store(self, name, accepted)
    }

    fn edge_store_accepted(&self, accepted: u64) -> Result<(), SystemError> {
        SystemDb::edge_store_accepted(self, accepted)
    }

    fn add_submission_key(&self, signed: &[u8]) -> Result<(), SystemError> {
        SystemDb::add_submission_key(self, signed)
    }

    fn newest_submission_key(&self) -> Result<Option<Vec<u8>>, SystemError> {
        SystemDb::newest_submission_key(self)
    }
}
