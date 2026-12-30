//! What administration may read and change in `system.db` (SCR-073; B5.10). Who may do what is decided here once
//! more, in the transaction that does it: the caller's role may have changed since the door read it.

use std::collections::HashMap;
use std::fmt;

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};

use super::audit::{self, Action};
use super::budget::Budget;
use super::{AccountId, AccountState, Applied, DeviceId, Order, QuotaLimit, Role};
use super::{SystemDb, SystemError, account, intent, lock, role, state};

/// The most rows that one call gives (B5.6).
const MOST: u32 = 256;

/// `system.db` for one administration call. `vault-core` makes it for the account and the device that the request
/// was checked for, and gives it to the handler, which can reach nothing else of the database.
///
/// Every function first reads, in its own transaction, whether that device is one of that account and not revoked,
/// whether the account is active, and its role (INV-4). If not, the answer is [`AdminError::Forbidden`].
pub struct AdminScope<'a> {
    db: &'a SystemDb,
    actor: AccountId,
    device: DeviceId,
}

/// Why a whole call failed. Nothing of it was done, with one exception: see [`AdminScope::order_limit`]. No
/// variant carries a login, an id or a stored value (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminError {
    /// The caller may not make this call, or not any more.
    Forbidden,
    /// The caller's function could not write the answer.
    NoAnswer,
    System(SystemError),
}

impl fmt::Display for AdminError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Forbidden => f.write_str("the caller may not do this"),
            Self::NoAnswer => f.write_str("the answer could not be written"),
            Self::System(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for AdminError {}

impl From<SystemError> for AdminError {
    fn from(error: SystemError) -> Self {
        Self::System(error)
    }
}

impl From<rusqlite::Error> for AdminError {
    fn from(error: rusqlite::Error) -> Self {
        Self::System(error.into())
    }
}

/// Why nothing was done to one account, in the order of the checks (SCR-073, change 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    NotFound,
    /// The account is out of the caller's reach, or an administrator would grant `admin` or `owner`.
    Forbidden,
    /// Only `active` and `suspended` are left and reached this way.
    State,
    /// The account is invited, being offboarded or deleted.
    Role,
    /// As [`Self::Role`], for a limit.
    Limit,
}

/// An account as administration sees it. It has no `Debug`, so that no log line shows a login.
#[derive(Clone, PartialEq, Eq)]
pub struct Account {
    pub id: AccountId,
    pub login: String,
    pub role: Role,
    pub state: AccountState,
    /// The last limit that took effect.
    pub quota: QuotaLimit,
    /// The newest limit that was ordered and has not ended yet.
    pub quota_pending: Option<QuotaLimit>,
    /// Seconds since 1970.
    pub updated: i64,
}

/// A page of ids, in their order.
#[derive(Clone, PartialEq, Eq)]
pub struct Page {
    pub ids: Vec<AccountId>,
    /// How many there are for this caller on all pages.
    pub total: u32,
}

/// What to change of one account. What is `None` stays as it is.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Change {
    pub account: AccountId,
    pub role: Option<Role>,
    pub state: Option<AccountState>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Domain {
    pub id: i64,
    pub name: String,
    pub state: DomainState,
}

/// `domain.state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainState {
    Pending,
    Active,
    Disabled,
}

/// An entry of the audit log. The id of a device is not given out.
#[derive(Clone, PartialEq, Eq)]
pub struct Entry {
    pub seq: i64,
    /// Seconds since 1970.
    pub at: i64,
    /// None if the vault acted by itself.
    pub actor: Option<AccountId>,
    /// The name of SCR-072, change 5.
    pub action: &'static str,
    pub account: AccountId,
    /// Only of `roleChanged`.
    pub role: Option<Role>,
    /// Only of `quotaChanged`.
    pub quota: Option<QuotaLimit>,
}

/// A page of the log, the newest entry first.
#[derive(Clone, PartialEq, Eq)]
pub struct Log {
    pub list: Vec<Entry>,
    /// Whether there are older ones.
    pub has_more: bool,
}

impl<'a> AdminScope<'a> {
    /// `actor` and `device` are those of the checked token and never what a request claims.
    #[must_use]
    pub fn new(db: &'a SystemDb, actor: AccountId, device: DeviceId) -> Self {
        Self { db, actor, device }
    }

    /// Those of the accounts that there are, in the order given. A member sees the own one only, and another is the
    /// same as one that nobody has.
    ///
    /// # Errors
    ///
    /// [`AdminError::Forbidden`]; [`SystemError::DamagedRow`]; or a failure of `SQLite`.
    pub fn accounts(&self, ids: &[AccountId]) -> Result<Vec<Account>, AdminError> {
        todo!()
    }

    /// The ids from `position` on, at least 1 and at most 256 of them. A member gets the own one only. Damaged ids are
    /// left out; [`SystemDb::damaged`] counts them.
    ///
    /// # Errors
    ///
    /// As [`Self::accounts`].
    pub fn page(&self, position: u32, limit: u32) -> Result<Page, AdminError> {
        todo!()
    }

    /// Every domain, in the order of the ids.
    ///
    /// # Errors
    ///
    /// As [`Self::accounts`].
    pub fn domains(&self) -> Result<Vec<Domain>, AdminError> {
        todo!()
    }

    /// The newest entries with a `seq` below `before`, at least 1 and at most 256 of them, about everybody or about one
    /// account. A member gets those about the own account only. `reuseRevoked` is given to nobody but the account
    /// it is about, so the numbers can have a gap (SCR-072, change 5).
    ///
    /// It does not check the chain: that is [`SystemDb::check_chain`].
    ///
    /// # Errors
    ///
    /// As [`Self::accounts`]. A row whose columns are not those of its entry is damaged.
    pub fn log(
        &self,
        before: Option<i64>,
        limit: u32,
        about: Option<AccountId>,
    ) -> Result<Log, AdminError> {
        todo!()
    }

    /// Changes roles and states, all in one transaction with their audit entries. An account that is refused stays
    /// whole as it is and holds up no other. What is already as asked is no change: it is `Ok`, and has no entry.
    ///
    /// `answer` gets what became of each, in the order given, before the commit. If it gives `false`, nothing is
    /// changed. It must not call a function that writes `system.db`, which this call has locked. `now` is the time in
    /// seconds since 1970.
    ///
    /// # Errors
    ///
    /// [`AdminError::Forbidden`]; [`AdminError::NoAnswer`]; [`SystemError::DamagedRow`], also if the audit chain takes
    /// no entry; or a failure of `SQLite`. Nothing is changed then. If the commit itself failed, that is not known.
    pub fn set_accounts(
        &self,
        changes: &[Change],
        now: i64,
        answer: impl FnOnce(&[Result<(), Refusal>]) -> bool,
    ) -> Result<(), AdminError> {
        self.set_accounts_in_steps(changes, now, answer, &mut || {})
    }

    /// `step` is called between the steps, for the crash test.
    pub(super) fn set_accounts_in_steps(
        &self,
        changes: &[Change],
        now: i64,
        answer: impl FnOnce(&[Result<(), Refusal>]) -> bool,
        step: &mut dyn FnMut(),
    ) -> Result<(), AdminError> {
        todo!()
    }

    /// Orders a limit and tries it once. The order is on disk before `apply` is called, which sets the limit in the
    /// store; no lock is held meanwhile. [`Applied::Later`] means that the order is taken and
    /// [`SystemDb::run_intents`] goes on with it: `apply` said so, or an older order of the account waits, and then
    /// `apply` is not called. [`Applied::Refused`]: the store said so, and nothing is changed.
    ///
    /// The limit that is in force, with no other one ordered, is no change: it is [`Applied::Done`], and nothing is
    /// written. An owner may change the limit of the own account.
    ///
    /// # Errors
    ///
    /// As [`Self::set_accounts`]. After an error that is not [`AdminError::Forbidden`] the order can stand all the same.
    /// [`Self::accounts`] shows it, and the replay ends it.
    pub fn order_limit(
        &self,
        target: AccountId,
        limit: QuotaLimit,
        now: i64,
        mut apply: impl FnMut(AccountId, &Order) -> Applied,
    ) -> Result<Result<Applied, Refusal>, AdminError> {
        self.order_limit_in_steps(target, limit, now, &mut apply, &mut || {})
    }

    /// `step` is called between the steps, for the crash test.
    pub(super) fn order_limit_in_steps(
        &self,
        target: AccountId,
        limit: QuotaLimit,
        now: i64,
        apply: &mut dyn FnMut(AccountId, &Order) -> Applied,
        step: &mut dyn FnMut(),
    ) -> Result<Result<Applied, Refusal>, AdminError> {
        todo!()
    }
}
