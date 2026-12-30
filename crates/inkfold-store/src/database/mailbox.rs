//! The two mailboxes that mail from the edge goes to. Every other change of a mailbox is card T16c's.

use rusqlite::{Connection, Transaction, TransactionBehavior, params};

use super::insert::Role;
use super::read::ItemType;
use super::{AccountStore, Step};
use crate::{AccountUuid, StoreError};

/// The most bytes of `enc_name` (SCR-061, section 2).
const LONGEST_NAME: usize = 1_024;

impl AccountStore {
    /// Returns the id, which is also the change that made it (SCR-038, decision 3).
    pub(crate) fn add_mailbox(
        &self,
        a: AccountUuid,
        role: Role,
        enc_name: &[u8],
    ) -> Result<i64, StoreError> {
        if !(1..=LONGEST_NAME).contains(&enc_name.len()) {
            return Err(StoreError::NameLength);
        }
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
        let sql = "SELECT EXISTS(SELECT 1 FROM mailbox WHERE role = ?1)";
        if conn.query_row(sql, [role.name()], |row| row.get(0))? {
            return Err(StoreError::MailboxExists);
        }
        let of = ItemType::Mailbox.number();
        let sql =
            "UPDATE state SET last_change = last_change + 1 WHERE type = ?1 RETURNING last_change";
        let id: i64 = conn.query_row(sql, [of], |row| row.get(0))?;
        self.step(Step::State, Some(conn))?;
        let sql = "INSERT INTO mailbox(id, role, enc_name) VALUES(?1, ?2, ?3)";
        conn.execute(sql, params![id, role.name(), enc_name])?;
        self.step(Step::Log, Some(conn))?;
        let sql = "INSERT INTO changelog VALUES(?1, ?2, ?2, 1)";
        conn.execute(sql, [of, id])?;
        Ok(id)
    }
}
