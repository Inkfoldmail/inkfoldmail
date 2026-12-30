//! The mailboxes of a user (SCR-061, section 2), and the two that mail from the edge goes to.

use rusqlite::{
    Connection, OptionalExtension, Params, Transaction, TransactionBehavior, named_params, params,
};

use super::insert::Role;
use super::read::{ItemType, all, begin};
use super::set::{Edit, Op, SetDone, last_change};
use super::{AccountStore, Step};
use crate::{AccountUuid, StoreError};

/// The most bytes of `enc_name` (SCR-061, section 2), and of the name of a device and the label of an alias (sections
/// 10 and 12).
pub(super) const LONGEST_NAME: usize = 1_024;

// No `Debug` for what holds data of an account (INV-7).
#[derive(Clone, PartialEq, Eq)]
pub struct Mailbox {
    pub id: i64,
    pub role: Option<String>,
    pub enc_name: Vec<u8>,
    pub parent: Option<i64>,
    pub sort: i64,
}

/// All mailboxes and the state of their type, read in one transaction.
pub struct Mailboxes {
    pub state: i64,
    /// By id.
    pub list: Vec<Mailbox>,
}

pub struct NewMailbox<'a> {
    /// Any text: the store does not check it. It knows `inbox` and `junk`.
    pub role: Option<&'a str>,
    /// 1 to 1,024 bytes, stored as they are.
    pub enc_name: &'a [u8],
    pub parent: Option<i64>,
    /// Not checked here.
    pub sort: i64,
}

/// `None` and [`Edit::Keep`] leave a value as it is.
pub struct MailboxPatch<'a> {
    /// 1 to 1,024 bytes.
    pub enc_name: Option<&'a [u8]>,
    pub parent: Edit<i64>,
    /// Not checked here.
    pub sort: Option<i64>,
}

/// One call of `Mailbox/set`.
///
/// The store checks only the length of each `enc_name`. The rest is left to the caller: which `role` is allowed,
/// that `sort` is 0 to 2^31 − 1 (SCR-061, section 2), and how many entries a call has.
pub struct MailboxSet<'a> {
    /// The call is refused if the account is in another state.
    pub if_in_state: Option<i64>,
    pub create: &'a [NewMailbox<'a>],
    pub update: &'a [(i64, MailboxPatch<'a>)],
    /// Each id once, which the caller sees to: a second one is [`MailboxRefused::NotFound`] after the first is done.
    pub destroy: &'a [i64],
    /// The most mailboxes that a create may lead to.
    pub most: usize,
}

/// Why an entry was not done: the first that holds, in the order of SCR-061, section 2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailboxRefused {
    TooMany,
    RoleTaken,
    NoSuchParent,
    NotFound,
    /// The same call destroys it, or tries to.
    WillDestroy,
    /// It would be above itself.
    Circle,
    /// The inbox and the junk mailbox stay.
    Protected,
    HasChild,
    HasMail,
}

impl AccountStore {
    /// Returns the id, which is also the change that made it (SCR-038, decision 3).
    pub(crate) fn add_mailbox(
        &self,
        a: AccountUuid,
        role: Role,
        enc_name: &[u8],
    ) -> Result<i64, StoreError> {
        check_name(enc_name)?;
        let lease = self.writer(a)?;
        self.step(Step::Begin, Some(&lease.0))?;
        let transaction = Transaction::new_unchecked(&lease.0, TransactionBehavior::Immediate)?;
        match self.add_mailbox_in(&transaction, role, enc_name) {
            Ok(id) => self.commit(a, &lease.0, transaction).map(|()| id),
            Err(why) => {
                // The first failure is the answer.
                self.roll_back(a, transaction).ok();
                Err(why)
            }
        }
    }

    fn add_mailbox_in(
        &self,
        conn: &Connection,
        role: Role,
        enc_name: &[u8],
    ) -> Result<i64, StoreError> {
        self.step(Step::Begun, Some(conn))?;
        if role_taken(conn, role.name())? {
            return Err(StoreError::MailboxExists);
        }
        let new = NewMailbox {
            role: Some(role.name()),
            enc_name,
            parent: None,
            sort: 0,
        };
        self.insert_mailbox(conn, &new)
    }

    /// Reads every row. [`MailboxSet::most`] bounds their number, 256 by SCR-061; the store has no limit of its own.
    pub(crate) fn mailboxes(&self, a: AccountUuid) -> Result<Mailboxes, StoreError> {
        let lease = self.reader(a)?;
        let transaction = begin(&lease)?;
        let state = last_change(&transaction, ItemType::Mailbox)?;
        self.step(Step::Ask, Some(&transaction))?;
        let sql = "SELECT id, role, enc_name, parent_id, sort FROM mailbox ORDER BY id";
        let list = all(&transaction, sql, [], |row| {
            Ok(Mailbox {
                id: row.get(0)?,
                role: row.get(1)?,
                enc_name: row.get(2)?,
                parent: row.get(3)?,
                sort: row.get(4)?,
            })
        })?;
        transaction.finish()?;
        Ok(Mailboxes { state, list })
    }

    /// `answer` runs under the write lock and must not call the store.
    pub(crate) fn set_mailboxes<T>(
        &self,
        a: AccountUuid,
        set: &MailboxSet<'_>,
        answer: impl FnOnce(&SetDone<MailboxRefused>) -> Option<T>,
    ) -> Result<Option<T>, StoreError> {
        let new = set.create.iter().map(|new| new.enc_name);
        let changed = set.update.iter().filter_map(|(_, patch)| patch.enc_name);
        new.chain(changed).try_for_each(check_name)?;
        let entries = |transaction: &mut Transaction<'_>, done: &mut SetDone<MailboxRefused>| {
            for new in set.create {
                let made =
                    self.entry(transaction, |conn| self.create_mailbox(conn, new, set.most))?;
                done.created.push(made);
            }
            for (id, patch) in set.update {
                let will_destroy = set.destroy.contains(id);
                let updated = self.entry(transaction, |conn| {
                    self.update_mailbox(conn, *id, patch, will_destroy)
                })?;
                done.updated.push(updated);
            }
            for id in set.destroy {
                let destroyed = self.entry(transaction, |conn| self.destroy_mailbox(conn, *id))?;
                done.destroyed.push(destroyed);
            }
            Ok(())
        };
        self.set(a, ItemType::Mailbox, set.if_in_state, entries, answer)
    }

    fn create_mailbox(
        &self,
        conn: &Connection,
        new: &NewMailbox<'_>,
        most: usize,
    ) -> Result<Result<i64, MailboxRefused>, StoreError> {
        let count: i64 = conn.query_row("SELECT count(*) FROM mailbox", [], |row| row.get(0))?;
        if i64::try_from(most).is_ok_and(|most| count >= most) {
            return Ok(Err(MailboxRefused::TooMany));
        }
        if let Some(role) = new.role
            && role_taken(conn, role)?
        {
            return Ok(Err(MailboxRefused::RoleTaken));
        }
        if let Some(parent) = new.parent
            && !is_mailbox(conn, parent)?
        {
            return Ok(Err(MailboxRefused::NoSuchParent));
        }
        self.insert_mailbox(conn, new).map(Ok)
    }

    fn insert_mailbox(&self, conn: &Connection, new: &NewMailbox<'_>) -> Result<i64, StoreError> {
        let id = self.next_change(conn, ItemType::Mailbox)?;
        let sql =
            "INSERT INTO mailbox(id, role, enc_name, parent_id, sort) VALUES(?1, ?2, ?3, ?4, ?5)";
        let values = params![id, new.role, new.enc_name, new.parent, new.sort];
        conn.execute(sql, values)?;
        self.log(conn, ItemType::Mailbox, id, id, Op::Created)?;
        Ok(id)
    }

    fn update_mailbox(
        &self,
        conn: &Connection,
        id: i64,
        patch: &MailboxPatch<'_>,
        will_destroy: bool,
    ) -> Result<Result<(), MailboxRefused>, StoreError> {
        if !is_mailbox(conn, id)? {
            return Ok(Err(MailboxRefused::NotFound));
        }
        if will_destroy {
            return Ok(Err(MailboxRefused::WillDestroy));
        }
        let (moves, parent) = match patch.parent {
            Edit::Keep => (false, None),
            Edit::Clear => (true, None),
            Edit::Set(parent) => (true, Some(parent)),
        };
        if let Some(parent) = parent {
            if !is_mailbox(conn, parent)? {
                return Ok(Err(MailboxRefused::NoSuchParent));
            }
            // `UNION` ends on any table, `UNION ALL` does not.
            let sql = "WITH RECURSIVE up(id) AS (SELECT ?1 UNION
                         SELECT m.parent_id FROM mailbox m JOIN up ON m.id = up.id WHERE m.parent_id IS NOT NULL)
                       SELECT 1 FROM up WHERE id = ?2";
            if exists(conn, sql, [parent, id])? {
                return Ok(Err(MailboxRefused::Circle));
            }
        }
        // The old values in the `WHERE`: a row that stays the same is not counted as changed.
        let sql = "UPDATE mailbox SET enc_name = coalesce(:name, enc_name),
                       parent_id = iif(:moves, :parent, parent_id), sort = coalesce(:sort, sort)
                   WHERE id = :id AND (enc_name, parent_id, sort) IS NOT
                       (coalesce(:name, enc_name), iif(:moves, :parent, parent_id), coalesce(:sort, sort))";
        let values = named_params! {
            ":id": id, ":name": patch.enc_name, ":moves": moves, ":parent": parent, ":sort": patch.sort,
        };
        if conn.execute(sql, values)? > 0 {
            let change = self.next_change(conn, ItemType::Mailbox)?;
            self.log(conn, ItemType::Mailbox, change, id, Op::Updated)?;
        }
        Ok(Ok(()))
    }

    fn destroy_mailbox(
        &self,
        conn: &Connection,
        id: i64,
    ) -> Result<Result<(), MailboxRefused>, StoreError> {
        let sql = "SELECT role FROM mailbox WHERE id = ?1";
        let found = conn.query_row(sql, [id], |row| row.get(0)).optional()?;
        let Some(role): Option<Option<String>> = found else {
            return Ok(Err(MailboxRefused::NotFound));
        };
        let protected = [Role::Inbox, Role::Junk].map(Role::name);
        if role.is_some_and(|role| protected.contains(&role.as_str())) {
            return Ok(Err(MailboxRefused::Protected));
        }
        if exists(conn, "SELECT 1 FROM mailbox WHERE parent_id = ?1", [id])? {
            return Ok(Err(MailboxRefused::HasChild));
        }
        let sql = "SELECT 1 FROM email_mailbox WHERE mailbox_id = ?1";
        if exists(conn, sql, [id])? {
            return Ok(Err(MailboxRefused::HasMail));
        }
        conn.execute("DELETE FROM mailbox WHERE id = ?1", [id])?;
        let change = self.next_change(conn, ItemType::Mailbox)?;
        self.log(conn, ItemType::Mailbox, change, id, Op::Destroyed)?;
        Ok(Ok(()))
    }
}

pub(super) fn check_name(enc_name: &[u8]) -> Result<(), StoreError> {
    if (1..=LONGEST_NAME).contains(&enc_name.len()) {
        Ok(())
    } else {
        Err(StoreError::NameLength)
    }
}

pub(super) fn role_taken(conn: &Connection, role: &str) -> Result<bool, StoreError> {
    exists(conn, "SELECT 1 FROM mailbox WHERE role = ?1", [role])
}

pub(super) fn is_mailbox(conn: &Connection, id: i64) -> Result<bool, StoreError> {
    exists(conn, "SELECT 1 FROM mailbox WHERE id = ?1", [id])
}

pub(super) fn exists(
    conn: &Connection,
    sql: &str,
    values: impl Params,
) -> Result<bool, StoreError> {
    Ok(conn.prepare(sql)?.exists(values)?)
}
