//! Three reads that `vault-core` alone needs: every account's id and the login of one (card T32e), and the state of
//! one (card T25c0b).

use rusqlite::OptionalExtension;
use rusqlite::types::ValueRef;

use super::budget::Budget;
use super::{AccountId, AccountState, SystemDb, SystemError, account, audit, lock, state};

/// `account.login`. It has no `Debug` and no `Display`, so that no log line shows one (INV-7).
///
/// ```
/// fn text(login: inkfold_tenancy::system::Login) -> String {
///     login.into_text()
/// }
/// ```
///
/// ```compile_fail,E0277
/// fn shown(login: inkfold_tenancy::system::Login) -> String {
///     format!("{login:?}")
/// }
/// ```
///
/// ```compile_fail,E0277
/// fn shown(login: inkfold_tenancy::system::Login) -> String {
///     format!("{login}")
/// }
/// ```
pub struct Login(String);

impl Login {
    /// The login itself.
    #[must_use]
    pub fn into_text(self) -> String {
        self.0
    }
}

impl SystemDb {
    /// The id of every account, in every state, ascending. A damaged id is left out; [`Self::damaged`] counts it.
    /// It gives no state: whoever acts on an account reads it again.
    ///
    /// It blocks, for up to 5 s behind another process.
    ///
    /// # Errors
    ///
    /// A failure of `SQLite`.
    pub fn account_ids(&self) -> Result<Vec<AccountId>, SystemError> {
        let reader = lock(&self.reader);
        let mut statement = reader.prepare("SELECT uuid FROM main.account ORDER BY uuid")?;
        let mut rows = statement.query([])?;
        let mut ids = Vec::new();
        while let Some(row) = rows.next()? {
            // One bad row must not stop the sweep of all others.
            ids.extend(account(row.get_ref(0)?).ok());
        }
        Ok(ids)
    }

    /// The login of the account, or `None` if there is no such account. The state is not judged: the gate has
    /// done that. It is for the account of a caller who has been let in, and for nobody else's.
    ///
    /// It blocks, for up to 5 s behind another process.
    ///
    /// # Errors
    ///
    /// [`SystemError::DamagedRow`] if the stored login is no text, is empty or is longer than 299 bytes; or a
    /// failure of `SQLite`.
    pub fn login(&self, AccountId(id): AccountId) -> Result<Option<Login>, SystemError> {
        let reader = lock(&self.reader);
        reader
            .query_row(
                "SELECT login FROM main.account WHERE uuid=?1",
                [id],
                |row| Ok(checked(row.get_ref(0)?)),
            )
            .optional()?
            .transpose()
    }

    /// The state of the account, or `None` if there is no such account.
    ///
    /// It blocks, for up to 5 s behind another process.
    ///
    /// # Errors
    ///
    /// [`SystemError::DamagedRow`] for an unknown state, or a failure of `SQLite`. Neither is `Active`.
    pub fn account_state(
        &self,
        AccountId(id): AccountId,
    ) -> Result<Option<AccountState>, SystemError> {
        let reader = lock(&self.reader);
        reader
            .query_row(
                "SELECT state FROM main.account WHERE uuid=?1",
                [id],
                |row| Ok(state(row.get_ref(0)?)),
            )
            .optional()?
            .transpose()
    }
}

fn checked(value: ValueRef<'_>) -> Result<Login, SystemError> {
    let ValueRef::Text(bytes) = value else {
        return Err(SystemError::DamagedRow);
    };
    Budget::new(audit::LONGEST)
        .charge(bytes.len())
        .filter(|()| !bytes.is_empty())
        .and_then(|()| str::from_utf8(bytes).ok())
        .map(|text| Login(text.to_owned()))
        .ok_or(SystemError::DamagedRow)
}
