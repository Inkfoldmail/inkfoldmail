//! The one row of `outbound_store`: the store of the edge that the vault knows (SCR-005, change 4; SCR-096,
//! change 2). It acts for no member. The store's name is in no error and no `Debug` text (INV-7).

use rusqlite::types::ValueRef;
use rusqlite::{Connection, Transaction, TransactionBehavior};

use super::{SystemDb, SystemError, lock};

/// The row of `outbound_store`. No `Debug`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EdgeStore {
    pub seq: u64,
    pub name: [u8; 16],
    pub accepted: u64,
    pub went_back: bool,
}

/// What an `OutStore` made of the row. It is `vault_core`'s `row::Named` again, because this crate may not name
/// `vault-core`; do not share the type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreNamed {
    First,
    Same,
    Another,
    WentBack,
}

impl SystemDb {
    /// The store that the vault knows, or `None` before the first `OutStore`.
    ///
    /// # Errors
    ///
    /// [`SystemError::DamagedRow`], or a failure of `SQLite`.
    pub fn edge_store(&self) -> Result<Option<EdgeStore>, SystemError> {
        read(&lock(&self.reader))
    }

    /// One `OutStore`, in one transaction. Gives the row as it is after it. Another store than the one before
    /// deletes every submission key; the first one deletes none.
    ///
    /// # Errors
    ///
    /// [`SystemError::OutOfRange`], [`SystemError::DamagedRow`], or a failure of `SQLite`. Nothing is written
    /// then.
    pub fn name_edge_store(
        &self,
        name: [u8; 16],
        accepted: u64,
    ) -> Result<(EdgeStore, StoreNamed), SystemError> {
        self.name_edge_store_in_steps(name, accepted, &mut || {})
    }

    /// `step` is called between the steps, for the crash test.
    pub(super) fn name_edge_store_in_steps(
        &self,
        name: [u8; 16],
        accepted: u64,
        step: &mut dyn FnMut(),
    ) -> Result<(EdgeStore, StoreNamed), SystemError> {
        let accepted = number(accepted)?;
        let mut writer = lock(&self.writer);
        let transaction = Transaction::new(&mut writer, TransactionBehavior::Immediate)?;
        let before = read(&transaction)?;
        step();
        let another = before.is_some_and(|store| store.name != name);
        match before {
            None => transaction.execute(
                "INSERT INTO main.outbound_store(seq, store, accepted, went_back) VALUES(1, ?1, ?2, 0)",
                (name, accepted),
            )?,
            Some(_) if another => transaction.execute(
                "UPDATE main.outbound_store SET seq = seq + 1, store = ?1, accepted = ?2, went_back = 0",
                (name, accepted),
            )?,
            // One statement, so that no write keeps an old `went_back` by leaving the column out.
            Some(_) => transaction.execute(
                "UPDATE main.outbound_store SET went_back = max(went_back, ?1 < accepted), \
                 accepted = max(accepted, ?1)",
                [accepted],
            )?,
        };
        step();
        if another {
            transaction.execute("DELETE FROM main.submission_key", [])?;
        }
        let after = read(&transaction)?.ok_or(SystemError::DamagedRow)?;
        step();
        transaction.commit()?;
        step();
        let named = match before {
            None => StoreNamed::First,
            Some(_) if another => StoreNamed::Another,
            Some(_) if after.went_back => StoreNamed::WentBack,
            Some(_) => StoreNamed::Same,
        };
        Ok((after, named))
    }

    /// One `Accepted`. A lower number changes nothing. Without a row nothing is written.
    ///
    /// # Errors
    ///
    /// [`SystemError::OutOfRange`], [`SystemError::DamagedRow`], or a failure of `SQLite`. Nothing is written then.
    pub fn edge_store_accepted(&self, accepted: u64) -> Result<(), SystemError> {
        let accepted = number(accepted)?;
        let mut writer = lock(&self.writer);
        let transaction = Transaction::new(&mut writer, TransactionBehavior::Immediate)?;
        // Read first: `max` would make a damaged number look good.
        if read(&transaction)?.is_some() {
            transaction.execute(
                "UPDATE main.outbound_store SET accepted = max(accepted, ?1)",
                [accepted],
            )?;
            transaction.commit()?;
        }
        Ok(())
    }
}

/// The number as the database holds it. It is never cast.
fn number(value: u64) -> Result<i64, SystemError> {
    i64::try_from(value).map_err(|_| SystemError::OutOfRange)
}

/// The row, with the type and the length of each column checked. Two rows are damage.
fn read(conn: &Connection) -> Result<Option<EdgeStore>, SystemError> {
    let mut statement =
        conn.prepare("SELECT seq, store, accepted, went_back FROM main.outbound_store LIMIT 2")?;
    let mut rows = statement.query([])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let count = |value: ValueRef<'_>| match value {
        ValueRef::Integer(value) => u64::try_from(value).map_err(|_| SystemError::DamagedRow),
        _ => Err(SystemError::DamagedRow),
    };
    let store = EdgeStore {
        seq: match count(row.get_ref(0)?)? {
            0 => return Err(SystemError::DamagedRow),
            seq => seq,
        },
        name: match row.get_ref(1)? {
            ValueRef::Blob(name) => name.try_into().map_err(|_| SystemError::DamagedRow)?,
            _ => return Err(SystemError::DamagedRow),
        },
        accepted: count(row.get_ref(2)?)?,
        went_back: match row.get_ref(3)? {
            ValueRef::Integer(0) => false,
            ValueRef::Integer(1) => true,
            _ => return Err(SystemError::DamagedRow),
        },
    };
    if rows.next()?.is_some() {
        return Err(SystemError::DamagedRow);
    }
    Ok(Some(store))
}
