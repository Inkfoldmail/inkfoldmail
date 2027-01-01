//! What administration may read and change in `system.db` (SCR-073; B5.10). Who may do what is decided here once
//! more, in the transaction that does it: the caller's role may have changed since the door read it.

use std::collections::HashMap;
use std::fmt;

use inkfold_signed::directory::is_new_domain;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior};

use super::audit::{self, Action};
use super::budget::Budget;
use super::routes::dir_key;
use super::{AccountId, AccountState, Applied, DeviceId, Order, QuotaLimit, Role};
use super::{SystemDb, SystemError, account, intent, lock, role, state};

/// The most rows that one call gives (B5.6).
const MOST: u32 = 256;
/// The most domains in the table, in every state (SCR-003, part a, decision 6).
pub(super) const DOMAINS: usize = 20;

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
/// variant carries a login, the id of an account or of a device, or a stored value but the number of an entry (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminError {
    /// The caller may not make this call, or not any more.
    Forbidden,
    /// The caller's function could not write the answer.
    NoAnswer,
    /// The entry of the log with this `seq` is damaged. The entries below it can be read: `before` is this number.
    DamagedEntry(i64),
    System(SystemError),
}

impl fmt::Display for AdminError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Forbidden => f.write_str("the caller may not do this"),
            Self::NoAnswer => f.write_str("the answer could not be written"),
            Self::DamagedEntry(seq) => write!(f, "entry {seq} of the audit log is damaged"),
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

/// Why nothing was done to one domain, in the order of the checks (SCR-003, part a, decision 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainRefusal {
    /// To make one: 20 are there, in any state.
    TooMany,
    /// The name has not the form, or is taken.
    Name,
    NotFound,
    /// Only `active` can be ordered, and not for a `disabled` domain.
    State,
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

/// It has no `Debug`, so that no log line shows a name.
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
    /// None if the entry is about a domain.
    pub account: Option<AccountId>,
    /// Only of `domainAdded` and `domainActivated`: the number of the domain.
    pub domain: Option<i64>,
    /// Only of `roleChanged` and `inviteMade`.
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
        let mut reader = lock(&self.db.reader);
        let reader = reader.transaction()?;
        let caller = self.caller(&reader)?;
        let pending = pending_limits(&reader)?;
        let mut found = Vec::new();
        for id in ids.iter().filter(|id| self.sees(caller, **id)) {
            if let Some(mut account) = find(&reader, *id)? {
                account.quota_pending = pending.get(&id.0).copied();
                found.push(account);
            }
        }
        Ok(found)
    }

    /// The ids from `position` on, at least 1 and at most 256 of them. A member gets the own one only. Damaged ids are
    /// left out; [`SystemDb::damaged`] counts them.
    ///
    /// # Errors
    ///
    /// As [`Self::accounts`].
    pub fn page(&self, position: u32, limit: u32) -> Result<Page, AdminError> {
        let mut reader = lock(&self.db.reader);
        let reader = reader.transaction()?;
        let AccountId(own) = self.actor;
        let only = (self.caller(&reader)? == Role::Member).then_some(own);
        let total = reader.query_row(
            "SELECT count(*) FROM main.account \
             WHERE typeof(uuid)='blob' AND length(uuid)=16 AND (?1 IS NULL OR uuid=?1)",
            [only],
            |row| row.get(0),
        )?;
        let ids = reader
            .prepare(
                "SELECT uuid FROM main.account \
                 WHERE typeof(uuid)='blob' AND length(uuid)=16 AND (?1 IS NULL OR uuid=?1) \
                 ORDER BY uuid LIMIT ?2 OFFSET ?3",
            )?
            .query_map((only, limit.clamp(1, MOST), position), |row| {
                row.get(0).map(AccountId)
            })?
            .collect::<Result<_, _>>()?;
        Ok(Page { ids, total })
    }

    /// Every domain, in the order of the ids.
    ///
    /// # Errors
    ///
    /// As [`Self::accounts`].
    pub fn domains(&self) -> Result<Vec<Domain>, AdminError> {
        let mut reader = lock(&self.db.reader);
        let reader = reader.transaction()?;
        self.caller(&reader)?;
        let mut statement =
            reader.prepare("SELECT id, name, state FROM main.domain ORDER BY id")?;
        let mut rows = statement.query([])?;
        let mut found = Vec::new();
        while let Some(row) = rows.next()? {
            found.push(Domain {
                id: row.get(0)?,
                name: text(row.get_ref(1)?)?,
                state: domain_state(row.get_ref(2)?)?,
            });
        }
        Ok(found)
    }

    /// The newest entries with a `seq` below `before`, at least 1 and at most 256 of them, about everybody or about one
    /// account. An entry about a domain is about no account. A member gets those about the own account only. `reuseRevoked` is given to nobody but the account
    /// it is about, so the numbers can have a gap (SCR-072, change 5).
    ///
    /// It does not check the chain: that is [`SystemDb::check_chain`].
    ///
    /// # Errors
    ///
    /// [`AdminError::Forbidden`]; [`AdminError::DamagedEntry`] if the page would hold, by its columns or by its entry, a
    /// row in which the two differ or whose entry has no valid form; or a failure of `SQLite`.
    pub fn log(
        &self,
        before: Option<i64>,
        limit: u32,
        about: Option<AccountId>,
    ) -> Result<Log, AdminError> {
        let mut reader = lock(&self.db.reader);
        let reader = reader.transaction()?;
        let caller = self.caller(&reader)?;
        let about = match (caller, about) {
            (Role::Member, None) => Some(self.actor),
            (_, about) => about,
        };
        let mut log = Log {
            list: Vec::new(),
            has_more: false,
        };
        if about.is_some_and(|about| !self.sees(caller, about)) {
            return Ok(log);
        }
        let limit = limit.clamp(1, MOST);
        // What the page holds by the columns, or by the number and the target in the entry (SCR-072, change 5): a row
        // in which the two differ is damage, and must not be left out unseen.
        // shortcut: about one account it reads the log until the page is full; an index needs an SCR.
        let mut statement = reader.prepare(
            "SELECT seq, actor, action, target, entry FROM main.audit \
             WHERE (?1 IS NULL OR seq<?1) \
             AND ((?2 IS NULL OR target=?2 AND action NOT IN('domainAdded','domainActivated')) \
                  AND (action<>'reuseRevoked' OR target=?3) \
               OR (?2 IS NULL OR substr(entry,28,16)=?2 AND substr(entry,10,1) NOT IN(x'0a',x'0b')) \
                  AND (substr(entry,10,1)<>x'06' OR substr(entry,28,16)=?3)) \
             ORDER BY seq DESC LIMIT ?4",
        )?;
        let about = about.map(|AccountId(id)| id);
        // One more than asked for, to know whether there are more.
        let mut rows = statement.query((before, about, self.actor.0, limit + 1))?;
        while let Some(row) = rows.next()? {
            if log.list.len() == limit as usize {
                log.has_more = true;
                break;
            }
            let seq = row.get(0)?;
            log.list
                .push(entry(row)?.ok_or(AdminError::DamagedEntry(seq))?);
        }
        Ok(log)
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
        let mut writer = lock(&self.db.writer);
        let transaction = Transaction::new(&mut writer, TransactionBehavior::Immediate)?;
        let caller = self.administrator(&transaction)?;
        step();
        let mut outcomes = Vec::with_capacity(changes.len());
        for change in changes {
            transaction.execute_batch(SAVE)?;
            let outcome = self.set(&transaction, caller, *change, now)?;
            transaction.execute_batch(if outcome.is_ok() { KEEP } else { UNDO })?;
            outcomes.push(outcome);
            step();
        }
        if !answer(&outcomes) {
            return Err(AdminError::NoAnswer);
        }
        step();
        transaction.commit()?;
        step();
        Ok(())
    }

    /// Makes domains in the order given, `pending`, then sets others `active`, all in one transaction with the audit
    /// entries. **For owners only.** One that is refused changes nothing and holds up no other. A domain that is
    /// `active` already is `Ok`, and has no entry. No domain is ever removed.
    ///
    /// `answer` is as that of [`Self::set_accounts`], and gets of a new domain its number.
    ///
    /// # Errors
    ///
    /// As [`Self::set_accounts`]; [`SystemError::NoDirectory`] for an owner while the install has no key.
    pub fn set_domains(
        &self,
        create: &[String],
        update: &[(i64, DomainState)],
        now: i64,
        answer: impl FnOnce(&[Result<i64, DomainRefusal>], &[Result<(), DomainRefusal>]) -> bool,
    ) -> Result<(), AdminError> {
        self.set_domains_in_steps(create, update, now, answer, &mut || {})
    }

    /// `step` is called between the steps, for the crash test.
    pub(super) fn set_domains_in_steps(
        &self,
        create: &[String],
        update: &[(i64, DomainState)],
        now: i64,
        answer: impl FnOnce(&[Result<i64, DomainRefusal>], &[Result<(), DomainRefusal>]) -> bool,
        step: &mut dyn FnMut(),
    ) -> Result<(), AdminError> {
        let mut writer = lock(&self.db.writer);
        let transaction = Transaction::new(&mut writer, TransactionBehavior::Immediate)?;
        if self.caller(&transaction)? != Role::Owner {
            return Err(AdminError::Forbidden);
        }
        dir_key(&transaction)?;
        step();
        let mut created = Vec::with_capacity(create.len());
        for name in create {
            transaction.execute_batch(SAVE)?;
            let outcome = self.create_domain(&transaction, name, now)?;
            transaction.execute_batch(if outcome.is_ok() { KEEP } else { UNDO })?;
            created.push(outcome);
            step();
        }
        let mut updated = Vec::with_capacity(update.len());
        for (domain, state) in update {
            transaction.execute_batch(SAVE)?;
            let outcome = self.update_domain(&transaction, *domain, *state, now)?;
            transaction.execute_batch(if outcome.is_ok() { KEEP } else { UNDO })?;
            updated.push(outcome);
            step();
        }
        if !answer(&created, &updated) {
            return Err(AdminError::NoAnswer);
        }
        step();
        transaction.commit()?;
        step();
        Ok(())
    }

    fn create_domain(
        &self,
        transaction: &Transaction<'_>,
        name: &str,
        now: i64,
    ) -> Result<Result<i64, DomainRefusal>, SystemError> {
        let there: u32 =
            transaction.query_row("SELECT count(*) FROM main.domain", [], |row| row.get(0))?;
        if there as usize >= DOMAINS {
            return Ok(Err(DomainRefusal::TooMany));
        }
        // The form first: it bounds the name (INV-5).
        if !is_new_domain(name)
            || transaction
                .prepare("SELECT 1 FROM main.domain WHERE name=?1")?
                .exists([name])?
        {
            return Ok(Err(DomainRefusal::Name));
        }
        add_domain(transaction, Some(self.actor), name, now).map(Ok)
    }

    fn update_domain(
        &self,
        transaction: &Transaction<'_>,
        domain: i64,
        ordered: DomainState,
        now: i64,
    ) -> Result<Result<(), DomainRefusal>, SystemError> {
        let found = transaction
            .query_row(
                "SELECT state FROM main.domain WHERE id=?1",
                [domain],
                |row| Ok(domain_state(row.get_ref(0)?)),
            )
            .optional()?;
        let Some(found) = found else {
            return Ok(Err(DomainRefusal::NotFound));
        };
        let found = found?;
        if ordered != DomainState::Active || found == DomainState::Disabled {
            return Ok(Err(DomainRefusal::State));
        }
        if found != DomainState::Active {
            transaction.execute(
                "UPDATE main.domain SET state='active' WHERE id=?1",
                [domain],
            )?;
            let action = Action::DomainActivated(domain);
            audit::append(transaction, now, Some(self.actor), NO_ACCOUNT, action)?;
        }
        Ok(Ok(()))
    }

    /// Revokes devices of other accounts, all in one transaction with an entry for each. It may take the last device
    /// of an account. An id that nobody has, and one of an account out of the caller's reach (the own one among them),
    /// are both [`Refusal::NotFound`]. A device that is revoked already is `Ok`, and has no entry.
    ///
    /// `answer` is as that of [`Self::set_accounts`].
    ///
    /// # Errors
    ///
    /// As [`Self::set_accounts`].
    pub fn revoke_devices(
        &self,
        ids: &[DeviceId],
        now: i64,
        answer: impl FnOnce(&[Result<(), Refusal>]) -> bool,
    ) -> Result<(), AdminError> {
        let mut writer = lock(&self.db.writer);
        let transaction = Transaction::new(&mut writer, TransactionBehavior::Immediate)?;
        let caller = self.administrator(&transaction)?;
        let mut outcomes = Vec::with_capacity(ids.len());
        for id in ids {
            outcomes.push(self.revoke_device(&transaction, caller, *id, now)?);
        }
        if !answer(&outcomes) {
            return Err(AdminError::NoAnswer);
        }
        transaction.commit()?;
        Ok(())
    }

    /// Begins to offboard accounts, all in one transaction: of each, `active` or `suspended` becomes `offboarding`,
    /// every device is revoked, every address is `killed`, and one entry tells of it. The mailbox is not touched, a
    /// limit that waits stays ordered, and there is no way back. An account that is refused stays whole as it is and
    /// holds up no other.
    ///
    /// `answer` is as that of [`Self::set_accounts`].
    ///
    /// # Errors
    ///
    /// As [`Self::set_accounts`].
    pub fn offboard(
        &self,
        targets: &[AccountId],
        now: i64,
        answer: impl FnOnce(&[Result<(), Refusal>]) -> bool,
    ) -> Result<(), AdminError> {
        self.offboard_in_steps(targets, now, answer, &mut || {})
    }

    /// `step` is called between the steps, for the crash test.
    pub(super) fn offboard_in_steps(
        &self,
        targets: &[AccountId],
        now: i64,
        answer: impl FnOnce(&[Result<(), Refusal>]) -> bool,
        step: &mut dyn FnMut(),
    ) -> Result<(), AdminError> {
        let mut writer = lock(&self.db.writer);
        let transaction = Transaction::new(&mut writer, TransactionBehavior::Immediate)?;
        let caller = self.administrator(&transaction)?;
        step();
        let mut outcomes = Vec::with_capacity(targets.len());
        for target in targets {
            let outcome = match find(&transaction, *target)? {
                None => Err(Refusal::NotFound),
                Some(account) if !self.in_reach(caller, &account) => Err(Refusal::Forbidden),
                Some(account) if !open(account.state) => Err(Refusal::State),
                Some(_) => Ok(()),
            };
            if outcome.is_ok() {
                let AccountId(id) = *target;
                transaction.execute(
                    "UPDATE main.account SET state='offboarding', updated=?2 WHERE uuid=?1",
                    (id, now),
                )?;
                step();
                transaction.execute(
                    "UPDATE main.device_index SET revoked=1 WHERE account_uuid=?1",
                    [id],
                )?;
                step();
                transaction.execute(
                    "UPDATE main.address SET state='killed' WHERE account_uuid=?1",
                    [id],
                )?;
                step();
                let action = Action::OffboardingStarted;
                audit::append(&transaction, now, Some(self.actor), *target, action)?;
                step();
            }
            outcomes.push(outcome);
        }
        if !answer(&outcomes) {
            return Err(AdminError::NoAnswer);
        }
        step();
        transaction.commit()?;
        step();
        Ok(())
    }

    /// Orders a limit and tries it once. The order is on disk before `apply` is called, which sets the limit in the
    /// store; no lock is held meanwhile. [`Applied::Later`] means that the order is taken and
    /// [`SystemDb::run_intents`] goes on with it: `apply` said so, or an older order of the account waits, and then
    /// `apply` is not called. [`Applied::Refused`]: the store said so, and nothing is changed.
    ///
    /// The limit that is in force, with no other one ordered, is no change: it is [`Applied::Done`], and nothing is
    /// written. The newest limit that waits already is not ordered again either: it is [`Applied::Later`], nothing is
    /// written, and `apply` is not called. An owner may change the limit of the own account.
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
        let held = {
            let mut writer = lock(&self.db.writer);
            let transaction = Transaction::new(&mut writer, TransactionBehavior::Immediate)?;
            let caller = self.administrator(&transaction)?;
            let Some(account) = find(&transaction, target)? else {
                return Ok(Err(Refusal::NotFound));
            };
            // An owner reaches every account with a limit, the own one included.
            if caller != Role::Owner && account.role != Role::Member {
                return Ok(Err(Refusal::Forbidden));
            }
            if !open(account.state) {
                return Ok(Err(Refusal::Limit));
            }
            // What waits already, or is in force with nothing waiting, is ordered no second time.
            match pending_limits(&transaction)?.get(&target.0) {
                Some(waiting) if *waiting == limit => return Ok(Ok(Applied::Later)),
                None if account.quota == limit => return Ok(Ok(Applied::Done)),
                _ => {}
            }
            // If the chain takes no entry, `system.db` could not follow the store. So it is tried first.
            transaction.execute_batch(SAVE)?;
            let action = Action::QuotaChanged(limit);
            audit::append(&transaction, now, Some(self.actor), target, action)?;
            transaction.execute_batch(UNDO)?;

            let by = self.actor;
            let order = Order::QuotaLimit { limit, by };
            let held = self.db.write_intent(&transaction, target, order)?;
            step();
            transaction.commit()?;
            held
        };
        step();
        Ok(Ok(held.run(now, apply, step)?))
    }

    /// The role of the caller, if the caller may call anything. Read in the transaction of the call.
    pub(super) fn caller(&self, conn: &Connection) -> Result<Role, AdminError> {
        // The outer join tells a device without its account, which is damage, from no device.
        let mut statement = conn.prepare(
            "SELECT d.revoked IS NOT 0, a.state, a.role FROM main.device_index AS d \
             LEFT JOIN main.account AS a ON a.uuid=d.account_uuid \
             WHERE d.device_id=?1 AND d.account_uuid=?2",
        )?;
        let mut rows = statement.query((self.device.0, self.actor.0))?;
        let Some(row) = rows.next()? else {
            return Err(AdminError::Forbidden);
        };
        let (revoked, state, role) = (row.get(0)?, state(row.get_ref(1)?)?, role(row.get_ref(2)?)?);
        if revoked || state != AccountState::Active {
            return Err(AdminError::Forbidden);
        }
        Ok(role)
    }

    /// As [`Self::caller`], for a call that changes something: a member makes none.
    pub(super) fn administrator(&self, transaction: &Transaction<'_>) -> Result<Role, AdminError> {
        match self.caller(transaction)? {
            Role::Member => Err(AdminError::Forbidden),
            role => Ok(role),
        }
    }

    /// Whether an owner or an administrator may act on the account (SCR-073, change 2).
    fn in_reach(&self, caller: Role, account: &Account) -> bool {
        match caller {
            Role::Owner => account.id != self.actor,
            _ => account.role == Role::Member,
        }
    }

    /// Revokes one device and tells of it, or says why not.
    fn revoke_device(
        &self,
        transaction: &Transaction<'_>,
        caller: Role,
        DeviceId(id): DeviceId,
        now: i64,
    ) -> Result<Result<(), Refusal>, SystemError> {
        let found = transaction
            .query_row(
                "SELECT account_uuid, revoked IS NOT 0 FROM main.device_index WHERE device_id=?1",
                [id],
                |row| Ok((account(row.get_ref(0)?), row.get::<_, bool>(1)?)),
            )
            .optional()?;
        let Some((owner, revoked)) = found else {
            return Ok(Err(Refusal::NotFound));
        };
        // A device without its account is damage.
        let owner = find(transaction, owner?)?.ok_or(SystemError::DamagedRow)?;
        if !self.in_reach(caller, &owner) {
            return Ok(Err(Refusal::NotFound));
        }
        if !revoked {
            transaction.execute(
                "UPDATE main.device_index SET revoked=1 WHERE device_id=?1",
                [id],
            )?;
            let action = Action::DeviceRevoked(DeviceId(id));
            audit::append(transaction, now, Some(self.actor), owner.id, action)?;
        }
        Ok(Ok(()))
    }

    fn sees(&self, caller: Role, account: AccountId) -> bool {
        caller != Role::Member || account == self.actor
    }

    /// Changes one account and tells of it, or says why not.
    fn set(
        &self,
        transaction: &Transaction<'_>,
        caller: Role,
        change: Change,
        now: i64,
    ) -> Result<Result<(), Refusal>, SystemError> {
        let Some(account) = find(transaction, change.account)? else {
            return Ok(Err(Refusal::NotFound));
        };
        if let Err(refusal) = self.judge(caller, &account, change) {
            return Ok(Err(refusal));
        }
        let AccountId(id) = account.id;
        if let Some(state) = change.state.filter(|state| *state != account.state) {
            let (name, action) = if state == AccountState::Active {
                ("active", Action::AccountReactivated)
            } else {
                ("suspended", Action::AccountSuspended)
            };
            transaction.execute(
                "UPDATE main.account SET state=?2, updated=?3 WHERE uuid=?1",
                (id, name, now),
            )?;
            audit::append(transaction, now, Some(self.actor), account.id, action)?;
        }
        if let Some(role) = change.role.filter(|role| *role != account.role) {
            let name = match role {
                Role::Owner => "owner",
                Role::Admin => "admin",
                Role::Member => "member",
            };
            transaction.execute(
                "UPDATE main.account SET role=?2, updated=?3 WHERE uuid=?1",
                (id, name, now),
            )?;
            let action = Action::RoleChanged(role);
            audit::append(transaction, now, Some(self.actor), account.id, action)?;
        }
        Ok(Ok(()))
    }

    /// The table of SCR-073, change 2, and the refusals of change 3 in their order. Nobody changes the own role or
    /// state, so an active owner is always left. `caller` is an owner or an administrator.
    fn judge(&self, caller: Role, account: &Account, change: Change) -> Result<(), Refusal> {
        let grants = caller == Role::Owner || matches!(change.role, None | Some(Role::Member));
        if !(self.in_reach(caller, account) && grants) {
            return Err(Refusal::Forbidden);
        }
        // From one of the two states to one of the two.
        if change
            .state
            .is_some_and(|state| !(open(state) && open(account.state)))
        {
            return Err(Refusal::State);
        }
        if change.role.is_some() && !open(account.state) {
            return Err(Refusal::Role);
        }
        Ok(())
    }
}

/// The target of an entry about a domain.
const NO_ACCOUNT: AccountId = AccountId([0; 16]);

/// Makes a `pending` domain and tells of it, and gives its number. The caller has checked the name.
pub(super) fn add_domain(
    transaction: &Transaction<'_>,
    actor: Option<AccountId>,
    name: &str,
    now: i64,
) -> Result<i64, SystemError> {
    transaction.execute(
        "INSERT INTO main.domain(name, state, dkim_selectors) VALUES(?1, 'pending', '')",
        [name],
    )?;
    let domain = transaction.last_insert_rowid();
    let action = Action::DomainAdded(domain);
    audit::append(transaction, now, actor, NO_ACCOUNT, action)?;
    Ok(domain)
}

fn domain_state(value: ValueRef<'_>) -> Result<DomainState, SystemError> {
    match value {
        ValueRef::Text(b"pending") => Ok(DomainState::Pending),
        ValueRef::Text(b"active") => Ok(DomainState::Active),
        ValueRef::Text(b"disabled") => Ok(DomainState::Disabled),
        _ => Err(SystemError::DamagedRow),
    }
}

/// Around one entry of a call, inside its transaction.
const SAVE: &str = "SAVEPOINT entry";
const KEEP: &str = "RELEASE entry";
const UNDO: &str = "ROLLBACK TO entry; RELEASE entry";

/// Whether administration may change the account.
fn open(state: AccountState) -> bool {
    matches!(state, AccountState::Active | AccountState::Suspended)
}

/// The account, without its pending limit.
fn find(conn: &Connection, id: AccountId) -> Result<Option<Account>, SystemError> {
    let mut statement = conn.prepare(
        "SELECT login, role, state, quota_bytes, updated FROM main.account WHERE uuid=?1",
    )?;
    let mut rows = statement.query([id.0])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    Ok(Some(Account {
        id,
        login: text(row.get_ref(0)?)?,
        role: role(row.get_ref(1)?)?,
        state: state(row.get_ref(2)?)?,
        quota: QuotaLimit::new(integer(row.get_ref(3)?)?).ok_or(SystemError::DamagedRow)?,
        quota_pending: None,
        updated: integer(row.get_ref(4)?)?,
    }))
}

/// A login or the name of a domain, of at most as many bytes as an entry of the log.
pub(super) fn text(value: ValueRef<'_>) -> Result<String, SystemError> {
    let ValueRef::Text(bytes) = value else {
        return Err(SystemError::DamagedRow);
    };
    Budget::new(audit::LONGEST)
        .charge(bytes.len())
        .and_then(|()| str::from_utf8(bytes).ok())
        .map(str::to_owned)
        .ok_or(SystemError::DamagedRow)
}

fn integer(value: ValueRef<'_>) -> Result<i64, SystemError> {
    match value {
        ValueRef::Integer(number) => Ok(number),
        _ => Err(SystemError::DamagedRow),
    }
}

/// The newest pending limit of each account that has one. A damaged order is none; [`SystemDb::damaged`] counts it.
fn pending_limits(conn: &Connection) -> Result<HashMap<[u8; 16], QuotaLimit>, SystemError> {
    // shortcut: it reads the whole table, as the replay does; an index needs an SCR.
    let mut statement = conn.prepare(
        "SELECT id, account_uuid, kind, payload FROM main.intent WHERE state='pending' ORDER BY id",
    )?;
    let mut rows = statement.query([])?;
    let mut found = HashMap::new();
    while let Some(row) = rows.next()? {
        if let Some((AccountId(id), Order::QuotaLimit { limit, .. })) = intent::decode(row)? {
            found.insert(id, limit);
        }
    }
    Ok(found)
}

/// Reads `seq`, `actor`, `action`, `target` and `entry`. None if the row is damaged.
fn entry(row: &Row<'_>) -> rusqlite::Result<Option<Entry>> {
    let seq = row.get(0)?;
    let columns = [row.get_ref(1)?, row.get_ref(2)?, row.get_ref(3)?];
    let ValueRef::Blob(entry) = row.get_ref(4)? else {
        return Ok(None);
    };
    Ok((|| {
        let repeated = audit::repeated(entry, &mut Budget::new(audit::LONGEST))?;
        (repeated == columns).then_some(())?;
        let [actor, _, target] = repeated;
        let (at, number, detail) = (
            entry.get(1..)?.first_chunk()?,
            *entry.get(9)?,
            entry.get(44..)?,
        );
        // An entry about a domain has no account.
        let domain = match number {
            10 | 11 => Some(audit::domain(detail)?),
            _ => None,
        };
        let quota = match number {
            4 => Some(QuotaLimit::new(i64::from_be_bytes(
                detail.try_into().ok()?,
            ))?),
            _ => None,
        };
        Some(Entry {
            seq,
            at: i64::from_be_bytes(*at),
            actor: account(actor).ok(),
            action: audit::name(number, detail)?,
            account: match domain {
                Some(_) => None,
                None => Some(account(target).ok()?),
            },
            domain,
            role: match (number, detail) {
                (3 | 8, [1]) => Some(Role::Member),
                (3 | 8, [2]) => Some(Role::Admin),
                (3 | 8, [3]) => Some(Role::Owner),
                _ => None,
            },
            quota,
        })
    })())
}
