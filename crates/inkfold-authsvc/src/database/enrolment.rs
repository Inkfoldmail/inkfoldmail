//! The first record of an account with its device, a further device, and a recovery (`scr/070-invites-and-enrolment.md`,
//! decision 7, and `scr/071-device-link-and-recovery.md`). `vault-core` has checked before who asks.

use inkfold_wire::{AccountId, DeviceId};
use rusqlite::{Connection, OptionalExtension, ToSql, params};
use subtle::ConstantTimeEq;

use super::{AuthDb, DeviceKey, Error, Write, device_key, sql, stored_record};
use crate::login::Record;

/// The answer to an enrolment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Enrolled {
    /// All of it is stored, by this call or by an earlier one with the same content.
    Done,
    /// The account, the device or the recovery key is stored with other content: code 7 of SCR-070.
    AlreadyStored,
}

/// The answer to a recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Recovered {
    /// Applied, by this call or as the latest recovery before it.
    Done,
    /// No such account, or one without a recovery key: code 1 of SCR-064.
    UnknownAccount,
    /// The device is known, and not from this recovery: code 7 of SCR-070.
    AlreadyStored,
}

/// Whose recovery key it is.
pub struct Recovery {
    pub account: AccountId,
    /// None until there was one.
    pub latest: Option<LatestRecovery>,
}

/// The latest recovery of an account.
#[derive(PartialEq, Eq)]
pub struct LatestRecovery {
    /// The device that it added.
    pub device: DeviceId,
    /// The SHA-256 of the body that asked for it.
    pub body_sha256: [u8; 32],
}

impl AuthDb {
    /// Stores the first record of an account, its recovery key and its first device, all or none. Nothing that is
    /// stored is ever changed: the same content again is done, and any other is refused.
    ///
    /// # Errors
    /// A failure of the database.
    pub fn enrol(
        &mut self,
        device: DeviceId,
        key: &DeviceKey,
        new: &Record,
        recovery: &[u8; 32],
    ) -> Result<Enrolled, Error> {
        let account = key.account;
        let write = self.begin()?;
        // A closed record is a row too: the answer for it is `AlreadyStored`, not a failed insert.
        if let Some(stored) = stored_record(&write.transaction, account)? {
            let same_record: bool = stored.ct_eq(new.as_bytes().as_slice()).into();
            let same_device = device_key(&write.transaction, device)?.as_ref() == Some(key);
            let same_recovery = find(&write.transaction, sql::FIND_RECOVERY, recovery)?
                .is_some_and(|found| found.account == account);
            return Ok(if same_record && same_device && same_recovery {
                Enrolled::Done
            } else {
                Enrolled::AlreadyStored
            });
        }
        let row = params![account.0, new.as_bytes().as_slice()];
        write.run_on_one(sql::ADD_RECORD, row)?;
        // Dropped without a commit, the record goes again.
        if write.run(sql::ADD_RECOVERY_KEY, params![recovery, account.0])? == 0
            || !write.add_device(device, key)?
        {
            return Ok(Enrolled::AlreadyStored);
        }
        write.commit()?;
        Ok(Enrolled::Done)
    }

    /// Stores the key of a further device. The same content again is done. It does not ask whether the account has
    /// a record.
    ///
    /// # Errors
    /// [`Error::DeviceExists`], code 7 of SCR-070, if the device has another key or account; its key and its tokens
    /// stay.
    pub fn add_device(&mut self, device: DeviceId, key: &DeviceKey) -> Result<(), Error> {
        let write = self.begin()?;
        if !write.add_device(device, key)? {
            let same = device_key(&write.transaction, device)?.as_ref() == Some(key);
            return if same {
                Ok(())
            } else {
                Err(Error::DeviceExists)
            };
        }
        write.commit()
    }

    /// The account with this recovery key, and its latest recovery.
    ///
    /// # Errors
    /// A failure of the database.
    pub fn find_recovery(&self, pubkey: &[u8; 32]) -> Result<Option<Recovery>, Error> {
        find(&self.conn, sql::FIND_RECOVERY, pubkey)
    }

    /// Replaces the record of an account, adds a device and ends every token of the account, *spent* ones too.
    /// `body_sha256` is that of the body that asked for it. **The latest recovery again changes nothing,** so that
    /// an old body never brings back an old password. A login that started with the old record gets no tokens.
    ///
    /// # Errors
    /// [`Error::Damaged`] if the latest recovery is asked for again and its device is not the account's, or a
    /// failure of the database.
    pub fn recover(
        &mut self,
        device: DeviceId,
        key: &DeviceKey,
        new: &Record,
        body_sha256: &[u8; 32],
    ) -> Result<Recovered, Error> {
        let account = key.account;
        let write = self.begin()?;
        let Some(found) = find(&write.transaction, sql::RECOVERY_OF_ACCOUNT, &account.0)? else {
            return Ok(Recovered::UnknownAccount);
        };
        let this = LatestRecovery {
            device,
            body_sha256: *body_sha256,
        };
        if found.latest == Some(this) {
            // No rule of the table ties the two.
            let added = device_key(&write.transaction, device)?;
            return match added.filter(|added| added.account == account) {
                Some(_) => Ok(Recovered::Done),
                None => Err(Error::Damaged),
            };
        }
        if !write.add_device(device, key)? {
            return Ok(Recovered::AlreadyStored);
        }
        let row = params![account.0, new.as_bytes().as_slice()];
        write.run_on_one(sql::REPLACE_RECORD, row)?;
        write.run(sql::FORGET_REFRESH_OF_ACCOUNT, [account.0])?;
        write.run(sql::FORGET_ACCESS_OF_ACCOUNT, [account.0])?;
        write.run_on_one(sql::RECOVERED, params![account.0, device.0, body_sha256])?;
        write.commit()?;
        Ok(Recovered::Done)
    }

    /// **Deletes every row of every account that is not in `known`,** its devices and tokens with it. For
    /// `inkfoldmail init --new-owner-invite` alone, with the accounts that `system.db` knows. An empty list deletes
    /// everything: the caller must never turn a failed read of `system.db` into an empty list. **It must never be
    /// reachable from the socket.**
    ///
    /// # Errors
    /// A failure of the database; then nothing is deleted.
    pub fn forget_accounts_except(&mut self, known: &[AccountId]) -> Result<(), Error> {
        let write = self.begin()?;
        for account in accounts(&write.transaction)? {
            if !known.contains(&account) {
                write.run(sql::FORGET_RECORD, [account.0])?;
                write.run(sql::FORGET_DEVICES, [account.0])?;
            }
        }
        write.commit()
    }
}

impl Write<'_> {
    /// False if the device is known, with whatever content.
    fn add_device(&self, device: DeviceId, key: &DeviceKey) -> Result<bool, Error> {
        let row = params![device.0, key.account.0, key.pubkey];
        Ok(self.run(sql::ADD_DEVICE, row)? == 1)
    }
}

/// The one row that `sql` finds by `key`.
fn find(conn: &Connection, sql: &str, key: &dyn ToSql) -> Result<Option<Recovery>, Error> {
    let found = conn.query_row(sql, [key], |row| {
        // The table lets both be `NULL` or neither.
        let device: Option<_> = row.get(1)?;
        let body: Option<_> = row.get(2)?;
        Ok(Recovery {
            account: AccountId(row.get(0)?),
            latest: device
                .zip(body)
                .map(|(device, body_sha256)| LatestRecovery {
                    device: DeviceId(device),
                    body_sha256,
                }),
        })
    });
    Ok(found.optional()?)
}

fn accounts(conn: &Connection) -> Result<Vec<AccountId>, Error> {
    let mut statement = conn.prepare(sql::ACCOUNTS)?;
    let rows = statement.query_map([], |row| row.get(0).map(AccountId))?;
    Ok(rows.collect::<Result<_, _>>()?)
}
