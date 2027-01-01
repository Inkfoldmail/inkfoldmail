//! What the writer of the Directory needs of `system.db` (SCR-003, part a, decision 5; SCR-088, decision 3).
//!
//! Nothing here has `Debug`: a key and HMACs of addresses are in these types.

use inkfold_signed::directory::Row;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};
use zeroize::Zeroizing;

use super::admin::text;
use super::{SystemDb, SystemError, account, lock};

/// `dir_key`, which [`super::Founding::found`] alone writes. Without it no address can be made.
pub(super) fn dir_key(conn: &Connection) -> Result<Zeroizing<[u8; 32]>, SystemError> {
    let mut statement = conn.prepare("SELECT dir_key FROM main.directory WHERE id=1")?;
    let mut rows = statement.query([])?;
    let row = rows.next()?.ok_or(SystemError::NoDirectory)?;
    thirty_two(row.get_ref(0)?)
}

fn thirty_two(value: ValueRef<'_>) -> Result<Zeroizing<[u8; 32]>, SystemError> {
    let ValueRef::Blob(bytes) = value else {
        return Err(SystemError::DamagedRow);
    };
    let mut found = Zeroizing::new([0; 32]);
    if bytes.len() != found.len() {
        return Err(SystemError::DamagedRow);
    }
    found.copy_from_slice(bytes);
    Ok(found)
}

/// `system.db` for the writer of the Directory. Only `vault-core` may name this type; `xtask/layers.txt` holds
/// that. It has no clock, signs nothing and gives no connection.
pub struct Routes<'a> {
    db: &'a SystemDb,
}

/// What [`Routes::read`] found.
pub enum Routed {
    /// There is a Directory to issue.
    Issue(Routing),
    /// No domain is `active`, or none of those has an address.
    Nothing,
    /// An `active` address is a catch-all or has a sender filter, also in a domain that is not active. Nothing may be
    /// issued: a row would be left out without a word (SCR-088, decision 3).
    Unfit,
}

/// The content of a Directory, all of one moment.
pub struct Routing {
    pub dir_key: Zeroizing<[u8; 32]>,
    pub last_version: u64,
    /// The public Directory key under which `last_version` was issued. `None` before the first issue.
    pub signer: Option<[u8; 32]>,
    /// The names of the `active` domains.
    pub domains: Vec<String>,
    /// The `active` primary addresses and aliases in them.
    pub rows: Vec<Row>,
}

impl<'a> Routes<'a> {
    #[must_use]
    pub fn new(db: &'a SystemDb) -> Self {
        Self { db }
    }

    /// Reads all in one transaction.
    ///
    /// # Errors
    ///
    /// [`SystemError::NoDirectory`]; [`SystemError::DamagedRow`]; or a failure of `SQLite`.
    pub fn read(&self) -> Result<Routed, SystemError> {
        let mut reader = lock(&self.db.reader);
        let reader = reader.transaction()?;
        let dir_key = dir_key(&reader)?;
        let (last_version, signer): (i64, Vec<u8>) = reader.query_row(
            "SELECT last_version, signer FROM main.directory WHERE id=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let signer = if signer.is_empty() {
            None
        } else {
            Some(<[u8; 32]>::try_from(signer).map_err(|_| SystemError::DamagedRow)?)
        };
        let last_version = u64::try_from(last_version).map_err(|_| SystemError::DamagedRow)?;
        let unfit = reader
            .prepare(
                "SELECT 1 FROM main.address \
                 WHERE state='active' AND (kind='catchall' OR allowlist_hmac IS NOT NULL)",
            )?
            .exists([])?;
        if unfit {
            return Ok(Routed::Unfit);
        }
        let mut domains = Vec::new();
        let mut statement =
            reader.prepare("SELECT name FROM main.domain WHERE state='active' ORDER BY id")?;
        let mut found = statement.query([])?;
        while let Some(row) = found.next()? {
            domains.push(text(row.get_ref(0)?)?);
        }
        let mut rows = Vec::new();
        let mut statement = reader.prepare(
            "SELECT a.hmac_addr, a.account_uuid FROM main.address AS a \
             JOIN main.domain AS d ON d.id=a.domain_id \
             WHERE a.state='active' AND d.state='active' AND a.kind IN('primary','alias')",
        )?;
        let mut found = statement.query([])?;
        while let Some(row) = found.next()? {
            rows.push(Row {
                hmac_addr: *thirty_two(row.get_ref(0)?)?,
                account: account(row.get_ref(1)?)?.0,
            });
        }
        Ok(if rows.is_empty() {
            Routed::Nothing
        } else {
            Routed::Issue(Routing {
                dir_key,
                last_version,
                signer,
                domains,
                rows,
            })
        })
    }

    /// Writes `last_version` and `signer`, which are on disk when this returns. Under another `signer` than the
    /// stored one any version is taken. `false`, and nothing is written: under the stored one `version` is not higher
    /// than the last, or it is more than the column holds.
    ///
    /// # Errors
    ///
    /// [`SystemError::NoDirectory`], or a failure of `SQLite`.
    pub fn raise(&self, version: u64, signer: &[u8; 32]) -> Result<bool, SystemError> {
        self.raise_in_steps(version, signer, &mut || {})
    }

    /// `step` is called between the steps, for the crash test.
    pub(super) fn raise_in_steps(
        &self,
        version: u64,
        signer: &[u8; 32],
        step: &mut dyn FnMut(),
    ) -> Result<bool, SystemError> {
        let mut writer = lock(&self.db.writer);
        let transaction = Transaction::new(&mut writer, TransactionBehavior::Immediate)?;
        step();
        transaction
            .query_row("SELECT 1 FROM main.directory WHERE id=1", [], |_| Ok(()))
            .optional()?
            .ok_or(SystemError::NoDirectory)?;
        let Ok(version) = i64::try_from(version) else {
            return Ok(false);
        };
        let raised = transaction.execute(
            "UPDATE main.directory SET last_version=?1, signer=?2 \
             WHERE id=1 AND (signer<>?2 OR last_version<?1)",
            (version, signer),
        )?;
        step();
        transaction.commit()?;
        step();
        Ok(raised == 1)
    }
}
