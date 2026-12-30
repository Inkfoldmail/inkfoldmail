//! What a member may read and change in `system.db` by a call with a token: stop an own alias and revoke an own device
//! (SCR-072, change 3; SCR-071, decision 5; card T32c4). It is one of the ways that the CEO's answer to question C
//! allows. None of it is in the audit log, which administrators read (SCR-072, change 5).

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};

use super::intent::Held;
use super::lock;
use super::{
    AccountId, AdminError, AdminScope, Applied, DeviceId, JoinRefusal, Order, SystemDb, SystemError,
};

/// The most ids that one call revokes (the CTO's ruling on the review). Each reads the account's devices again.
const REVOKED: usize = 256;

/// `system.db` for one call of a member. `vault-core` makes it for the account and the device of the checked token, and
/// gives it to the handler, which can reach nothing else of the database.
///
/// Every function first reads, in its own transaction, whether that device is one of that account and not revoked, and
/// whether the account is active (INV-4). If not, the answer is [`AdminError::Forbidden`]. What belongs to another
/// account is answered as what does not exist.
pub struct MemberScope<'a> {
    db: &'a SystemDb,
    account: AccountId,
    device: DeviceId,
}

/// `address.hmac_addr`, the id of an alias. It has no `Debug`, so that no log line shows one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AliasId(pub [u8; 32]);

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Alias {
    pub id: AliasId,
    /// Stopped for good.
    pub killed: bool,
}

/// A device of the member, as `device_index` has it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OwnDevice {
    pub id: DeviceId,
    pub revoked: bool,
}

/// What became of one device in [`MemberScope::revoke`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Revocation {
    /// It is revoked, by this call or before.
    Revoked,
    NotFound,
    /// No device that counts would be left. It stays as it is.
    LastDevice,
}

/// What [`MemberScope::order_kill`] found.
pub enum KillOrder<'a> {
    /// The member has no alias with this id.
    NotFound,
    /// The alias was stopped before. Nothing is written.
    Already,
    Ordered(Kill<'a>),
}

/// The order to stop one alias, which is on disk. As long as this lives, the replay leaves it alone. Dropped without
/// an end, also by a panic, it is finished by the replay ([`SystemDb::run_intents`]).
#[must_use = "dropped, the alias is stopped by the replay"]
pub struct Kill<'a>(Held<'a>);

impl<'a> MemberScope<'a> {
    /// `account` and `device` are those of the checked token and never what a request claims.
    #[must_use]
    pub fn new(db: &'a SystemDb, account: AccountId, device: DeviceId) -> Self {
        Self {
            db,
            account,
            device,
        }
    }

    /// The member's aliases, in the order of the ids. No other kind of address is given.
    ///
    /// # Errors
    ///
    /// [`AdminError::Forbidden`]; [`SystemError::DamagedRow`]; or a failure of `SQLite`.
    pub fn aliases(&self) -> Result<Vec<Alias>, AdminError> {
        let mut reader = lock(&self.db.reader);
        let reader = reader.transaction()?;
        self.caller(&reader)?;
        let mut statement = reader.prepare(
            "SELECT hmac_addr, state FROM main.address \
             WHERE account_uuid=?1 AND kind='alias' ORDER BY hmac_addr",
        )?;
        let mut rows = statement.query([self.account.0])?;
        let mut found = Vec::new();
        while let Some(row) = rows.next()? {
            let ValueRef::Blob(id) = row.get_ref(0)? else {
                return Err(SystemError::DamagedRow.into());
            };
            found.push(Alias {
                id: AliasId(id.try_into().map_err(|_| SystemError::DamagedRow)?),
                killed: killed(row.get_ref(1)?)?,
            });
        }
        Ok(found)
    }

    /// Orders that an alias is stopped. The order is on disk when this returns, and the alias still lives: the caller
    /// commits its own transaction on the label next and then calls [`Kill::finish`], or [`Kill::cancel`] if that
    /// failed.
    ///
    /// # Errors
    ///
    /// As [`Self::aliases`]. If the commit itself failed, the order can stand, and the replay then stops the alias.
    pub fn order_kill(&self, alias: AliasId) -> Result<KillOrder<'a>, AdminError> {
        self.order_kill_in_steps(alias, &mut || {})
    }

    /// `step` is called between the steps, for the crash test.
    pub(super) fn order_kill_in_steps(
        &self,
        AliasId(id): AliasId,
        step: &mut dyn FnMut(),
    ) -> Result<KillOrder<'a>, AdminError> {
        let mut writer = lock(&self.db.writer);
        let transaction = Transaction::new(&mut writer, TransactionBehavior::Immediate)?;
        self.caller(&transaction)?;
        step();
        let found = transaction
            .query_row(
                "SELECT state FROM main.address WHERE hmac_addr=?1 AND account_uuid=?2 AND kind='alias'",
                (id, self.account.0),
                |row| Ok(killed(row.get_ref(0)?)),
            )
            .optional()?;
        match found.transpose()? {
            None => return Ok(KillOrder::NotFound),
            // Else a client that repeats itself would fill the table, which only grows.
            Some(true) => return Ok(KillOrder::Already),
            Some(false) => {}
        }
        let order = Order::AliasKill(id);
        let held = self.db.write_intent(&transaction, self.account, order)?;
        step();
        transaction.commit()?;
        step();
        Ok(KillOrder::Ordered(Kill(held)))
    }

    /// The member's devices, in the order of the ids. Damaged ids are left out; [`SystemDb::damaged`] counts them.
    ///
    /// # Errors
    ///
    /// As [`Self::aliases`].
    pub fn devices(&self) -> Result<Vec<OwnDevice>, AdminError> {
        let mut reader = lock(&self.db.reader);
        let reader = reader.transaction()?;
        self.caller(&reader)?;
        Ok(self.list(&reader)?)
    }

    /// Revokes devices of the member in the order given, all in one transaction. One that is refused holds up no other.
    /// The calling device can be among them.
    ///
    /// `in_account_db` are the ids that the account's own databases have. One of them without a row in `device_index`,
    /// whose link stopped halfway, gets a row that is revoked, so that the link cannot finish.
    ///
    /// `web` are the ids of the web device and the remembered browsers, if there are any. None of them can approve a
    /// device, so none counts as one that is left (SCR-071, decision 7). They themselves can always be revoked.
    ///
    /// More than 256 `ids` are refused as [`JoinRefusal::Shape`] before anything is read, and `answer` is not called.
    ///
    /// `answer` gets what became of each, in the order given, before the commit. If it gives `false`, nothing is
    /// changed. It must not call a function that writes `system.db`, which this call has locked. The caller holds the
    /// lock for the account (SCR-071, decision 5).
    ///
    /// # Errors
    ///
    /// [`AdminError::Forbidden`]; [`AdminError::NoAnswer`]; [`SystemError::DamagedRow`]; or a failure of `SQLite`.
    /// Nothing is changed then. If the commit itself failed, that is not known, and the call can be repeated.
    pub fn revoke(
        &self,
        ids: &[DeviceId],
        in_account_db: &[DeviceId],
        web: &[DeviceId],
        answer: impl FnOnce(&[Revocation]) -> bool,
    ) -> Result<Result<(), JoinRefusal>, AdminError> {
        self.revoke_in_steps(ids, in_account_db, web, answer, &mut || {})
    }

    /// `step` is called between the steps, for the crash test.
    pub(super) fn revoke_in_steps(
        &self,
        ids: &[DeviceId],
        in_account_db: &[DeviceId],
        web: &[DeviceId],
        answer: impl FnOnce(&[Revocation]) -> bool,
        step: &mut dyn FnMut(),
    ) -> Result<Result<(), JoinRefusal>, AdminError> {
        if ids.len() > REVOKED {
            return Ok(Err(JoinRefusal::Shape));
        }
        let mut writer = lock(&self.db.writer);
        let transaction = Transaction::new(&mut writer, TransactionBehavior::Immediate)?;
        self.caller(&transaction)?;
        step();
        let mut outcomes = Vec::with_capacity(ids.len());
        for id in ids {
            outcomes.push(self.revoke_one(&transaction, *id, in_account_db, web)?);
            step();
        }
        if !answer(&outcomes) {
            return Err(AdminError::NoAnswer);
        }
        step();
        transaction.commit()?;
        step();
        Ok(Ok(()))
    }

    fn revoke_one(
        &self,
        transaction: &Transaction<'_>,
        id: DeviceId,
        in_account_db: &[DeviceId],
        web: &[DeviceId],
    ) -> Result<Revocation, SystemError> {
        let own = self.list(transaction)?;
        match own.iter().find(|device| device.id == id) {
            Some(device) if device.revoked => return Ok(Revocation::Revoked),
            Some(_) => {
                let left = |device: &OwnDevice| {
                    !device.revoked && device.id != id && !web.contains(&device.id)
                };
                if !web.contains(&id) && !own.iter().any(left) {
                    return Ok(Revocation::LastDevice);
                }
            }
            None if !in_account_db.contains(&id) => return Ok(Revocation::NotFound),
            None => {}
        }
        let changed = transaction.execute(
            "INSERT INTO main.device_index(device_id, account_uuid, revoked) VALUES(?1, ?2, 1) \
             ON CONFLICT(device_id) DO UPDATE SET revoked=1 WHERE account_uuid=?2 AND revoked IS 0",
            [id.0, self.account.0],
        )?;
        // No row: the id is another account's.
        Ok(if changed == 0 {
            Revocation::NotFound
        } else {
            Revocation::Revoked
        })
    }

    /// The rule for every call with a token is the one of administration, without a look at the role.
    fn caller(&self, conn: &Connection) -> Result<(), AdminError> {
        AdminScope::new(self.db, self.account, self.device)
            .caller(conn)
            .map(drop)
    }

    fn list(&self, conn: &Connection) -> Result<Vec<OwnDevice>, SystemError> {
        let found = conn
            .prepare(
                "SELECT device_id, revoked IS NOT 0 FROM main.device_index WHERE account_uuid=?1 \
                 AND typeof(device_id)='blob' AND length(device_id)=16 ORDER BY device_id",
            )?
            .query_map([self.account.0], |row| {
                Ok(OwnDevice {
                    id: DeviceId(row.get(0)?),
                    revoked: row.get(1)?,
                })
            })?
            .collect::<Result<_, _>>()?;
        Ok(found)
    }
}

impl Kill<'_> {
    /// Stops the alias and ends the order, in one transaction. [`Applied::Refused`] if the account was deleted
    /// meanwhile, and [`Applied::Done`] otherwise.
    ///
    /// # Errors
    ///
    /// [`SystemError::DamagedRow`] if the order is not there as it was written, or a failure of `SQLite`. The order
    /// waits for the replay then.
    pub fn finish(self) -> Result<Applied, SystemError> {
        self.end_in_steps(Applied::Done, &mut || {})
    }

    /// Ends the order without a change: the alias lives on.
    ///
    /// # Errors
    ///
    /// As [`Self::finish`]. **The replay then stops the alias all the same.**
    pub fn cancel(self) -> Result<(), SystemError> {
        self.end_in_steps(Applied::Refused, &mut || {}).map(drop)
    }

    /// `step` is called between the steps, for the crash test.
    pub(super) fn end_in_steps(
        self,
        answer: Applied,
        step: &mut dyn FnMut(),
    ) -> Result<Applied, SystemError> {
        // Only the end of a limit stores a time.
        self.0.end(0, answer, step)
    }
}

/// `address.state`.
fn killed(state: ValueRef<'_>) -> Result<bool, SystemError> {
    match state {
        ValueRef::Text(b"active") => Ok(false),
        ValueRef::Text(b"killed") => Ok(true),
        _ => Err(SystemError::DamagedRow),
    }
}
