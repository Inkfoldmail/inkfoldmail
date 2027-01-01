//! The signed submission keys of the install (SCR-061, section 6). Their bytes are not looked into.

use rusqlite::OptionalExtension;

use super::{SystemDb, SystemError, lock};

impl SystemDb {
    /// Adds a key, which is the newest from then on.
    ///
    /// # Errors
    ///
    /// A failure of `SQLite`.
    pub fn add_submission_key(&self, signed: &[u8]) -> Result<(), SystemError> {
        lock(&self.writer).execute(
            "INSERT INTO main.submission_key(signed) VALUES(?1)",
            [signed],
        )?;
        Ok(())
    }

    /// The newest key: the one with the highest `seq`.
    ///
    /// # Errors
    ///
    /// A failure of `SQLite`.
    pub fn newest_submission_key(&self) -> Result<Option<Vec<u8>>, SystemError> {
        let newest = lock(&self.reader)
            .query_row(
                "SELECT signed FROM main.submission_key ORDER BY seq DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        Ok(newest)
    }

    /// The bytes of every kept key, newest first. Their bytes are not looked into.
    ///
    /// # Errors
    ///
    /// A failure of `SQLite`.
    pub fn submission_keys(&self) -> Result<Vec<Vec<u8>>, SystemError> {
        let keys = lock(&self.reader)
            .prepare("SELECT signed FROM main.submission_key ORDER BY seq DESC")?
            .query_map([], |row| row.get(0))?
            .collect::<Result<_, _>>()?;
        Ok(keys)
    }

    /// Deletes every key of which `ended` says that its end has passed, 21 days after issue. No lock is held while
    /// `ended` runs.
    ///
    /// # Errors
    ///
    /// A failure of `SQLite`. Nothing is deleted then.
    pub fn remove_submission_keys(
        &self,
        mut ended: impl FnMut(&[u8]) -> bool,
    ) -> Result<(), SystemError> {
        let mut keys: Vec<(i64, Vec<u8>)> = lock(&self.reader)
            .prepare("SELECT seq, signed FROM main.submission_key")?
            .query_map([], |row| row.try_into())?
            .collect::<Result<_, _>>()?;
        keys.retain(|(_, signed)| ended(signed));
        let mut writer = lock(&self.writer);
        let transaction = writer.transaction()?;
        for key in keys {
            // The bytes too: once the newest is gone, a new key can get its `seq`.
            transaction.execute(
                "DELETE FROM main.submission_key WHERE seq=?1 AND signed=?2",
                key,
            )?;
        }
        transaction.commit()?;
        Ok(())
    }
}
