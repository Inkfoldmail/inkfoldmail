//! Who is invited, by whom, and which device is new (SCR-070, decisions 4, 7, 9 and 10; SCR-071, decisions 5 and 6;
//! card T32c5). Three types, one for each kind of caller: [`InviteScope`] for an administrator, [`Joining`] for a
//! member or an invited person, and [`Founding`] for `inkfoldmail init`, while no vault runs.
//!
//! An invite is over at the second `expires`, as every other time of this kind in the vault.

use std::path::Path;

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};

use super::audit::{self, Action};
use super::{
    AccountId, AccountState, AdminError, DeviceId, QuotaLimit, Role, SystemDb, SystemError,
};
use super::{account, lock, role, state};

/// The most unused invites at once (SCR-070, decision 10).
const INVITES: u32 = 64;
/// The most devices of an account that are not revoked (SCR-071, decision 5).
const DEVICES: u32 = 16;

/// How long an invite holds, 1 to 86,400 seconds (SCR-101, point 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lifetime(i64);

impl Lifetime {
    /// None for 0 and for more than a day.
    #[must_use]
    pub fn new(seconds: u32) -> Option<Self> {
        (1..=86_400)
            .contains(&seconds)
            .then_some(Self(seconds.into()))
    }
}

/// An invite to make, and the account that is made with it. It has no `Debug`, so that no log line shows a login.
#[derive(Clone, PartialEq, Eq)]
pub struct NewInvite {
    /// Drawn by the inviter's client.
    pub account: AccountId,
    /// Whether a folder of this account is there already. Only the caller can see it.
    pub has_folder: bool,
    /// The public key of the invite.
    pub key: [u8; 32],
    /// Compared byte by byte.
    pub login: String,
    /// `init` makes an owner, whatever stands here.
    pub role: Role,
    pub quota: QuotaLimit,
    /// Messages a day, a number of the same range as a limit in bytes.
    pub outbound_per_day: QuotaLimit,
    pub lifetime: Lifetime,
}

/// Why an invite was not made or not withdrawn. For one to make, in the order of the checks (SCR-101, point 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InviteRefusal {
    /// To withdraw: the id has no invite.
    NotFound,
    /// The caller may not give this role or withdraw this invite, or the invite is used. For [`Founding`]: the install
    /// has accounts.
    Forbidden,
    /// 64 are unused already.
    TooMany,
    /// The id is taken.
    Account,
    /// The login is taken, empty, or longer than the 299 bytes that this crate reads.
    Login,
    /// Another invite has this key.
    Key,
}

/// The invites of `system.db` for one call of an administrator. `vault-core` makes it for the account and the device of
/// the checked token. As [`super::AdminScope`], it reads in its own transaction whether they may still call.
pub struct InviteScope<'a> {
    db: &'a SystemDb,
    actor: AccountId,
    device: DeviceId,
}

impl<'a> InviteScope<'a> {
    /// `actor` and `device` are those of the checked token and never what a request claims.
    #[must_use]
    pub fn new(db: &'a SystemDb, actor: AccountId, device: DeviceId) -> Self {
        Self { db, actor, device }
    }

    /// Makes invites with their accounts, then withdraws others with theirs, all in one transaction with the audit
    /// entries. One that is refused changes nothing and holds up no other.
    ///
    /// To make one first removes every unused invite that ran out and has no device, with its account and without an
    /// entry, also one that this caller could not withdraw.
    ///
    /// `answer` gets what became of each, in the order given, before the commit: of a new invite the second at which
    /// it is over. If it gives `false`, nothing is changed. It must not call a function that writes `system.db`, which
    /// this call has locked. `now` is the time in seconds since 1970.
    ///
    /// # Errors
    ///
    /// [`AdminError::Forbidden`]; [`AdminError::NoAnswer`]; [`SystemError::DamagedRow`], also if the audit chain takes
    /// no entry; or a failure of `SQLite`. Nothing is changed then. If the commit itself failed, that is not known.
    pub fn set_invites(
        &self,
        make: &[NewInvite],
        withdraw: &[AccountId],
        now: i64,
        answer: impl FnOnce(&[Result<i64, InviteRefusal>], &[Result<(), InviteRefusal>]) -> bool,
    ) -> Result<(), AdminError> {
        self.set_invites_in_steps(make, withdraw, now, answer, &mut || {})
    }

    /// `step` is called between the steps, for the crash test.
    pub(super) fn set_invites_in_steps(
        &self,
        make: &[NewInvite],
        withdraw: &[AccountId],
        now: i64,
        answer: impl FnOnce(&[Result<i64, InviteRefusal>], &[Result<(), InviteRefusal>]) -> bool,
        step: &mut dyn FnMut(),
    ) -> Result<(), AdminError> {
        let mut writer = lock(&self.db.writer);
        let transaction = Transaction::new(&mut writer, TransactionBehavior::Immediate)?;
        let caller = self.administrator(&transaction)?;
        step();
        let mut created = Vec::with_capacity(make.len());
        for invite in make {
            created.push(whole(&transaction, || {
                self.make(&transaction, caller, invite, now, step)
            })?);
        }
        let mut removed = Vec::with_capacity(withdraw.len());
        for target in withdraw {
            removed.push(whole(&transaction, || {
                self.withdraw(&transaction, caller, *target, now, step)
            })?);
        }
        if !answer(&created, &removed) {
            return Err(AdminError::NoAnswer);
        }
        step();
        transaction.commit()?;
        step();
        Ok(())
    }

    /// The caller's role. The same check as that of [`super::AdminScope`], which this card does not own.
    fn administrator(&self, transaction: &Transaction<'_>) -> Result<Role, AdminError> {
        // The outer join tells a device without its account, which is damage, from no device.
        let mut statement = transaction.prepare(
            "SELECT d.revoked IS NOT 0, a.state, a.role FROM main.device_index AS d \
             LEFT JOIN main.account AS a ON a.uuid=d.account_uuid \
             WHERE d.device_id=?1 AND d.account_uuid=?2",
        )?;
        let mut rows = statement.query((self.device.0, self.actor.0))?;
        let Some(row) = rows.next()? else {
            return Err(AdminError::Forbidden);
        };
        let (revoked, state, role) = (row.get(0)?, state(row.get_ref(1)?)?, role(row.get_ref(2)?)?);
        if revoked || state != AccountState::Active || role == Role::Member {
            return Err(AdminError::Forbidden);
        }
        Ok(role)
    }

    fn make(
        &self,
        transaction: &Transaction<'_>,
        caller: Role,
        invite: &NewInvite,
        now: i64,
        step: &mut dyn FnMut(),
    ) -> Result<Result<i64, InviteRefusal>, SystemError> {
        if !reaches(caller, invite.role) {
            return Ok(Err(InviteRefusal::Forbidden));
        }
        // Before the removal, so that an id that ran out is not used again.
        let taken = invite.has_folder
            || exists(
                transaction,
                "SELECT 1 FROM main.account WHERE uuid=?1",
                [invite.account.0],
            )?;
        remove_unused(transaction, "expires<=?1", now)?;
        step();
        let unused: u32 = transaction.query_row(
            "SELECT count(*) FROM main.invite WHERE used_at IS NULL",
            [],
            |row| row.get(0),
        )?;
        if unused >= INVITES {
            return Ok(Err(InviteRefusal::TooMany));
        }
        if taken {
            return Ok(Err(InviteRefusal::Account));
        }
        insert(
            transaction,
            Some(self.actor),
            invite.role,
            invite,
            now,
            step,
        )
    }

    fn withdraw(
        &self,
        transaction: &Transaction<'_>,
        caller: Role,
        target: AccountId,
        now: i64,
        step: &mut dyn FnMut(),
    ) -> Result<Result<(), InviteRefusal>, SystemError> {
        let invited = transaction
            .query_row(
                "SELECT a.role FROM main.invite AS i LEFT JOIN main.account AS a ON a.uuid=i.account_uuid \
                 WHERE i.account_uuid=?1",
                [target.0],
                |row| Ok(role(row.get_ref(0)?)),
            )
            .optional()?;
        let Some(invited) = invited else {
            return Ok(Err(InviteRefusal::NotFound));
        };
        if !reaches(caller, invited?)
            || remove_unused(transaction, "account_uuid=?1", target.0)? == 0
        {
            return Ok(Err(InviteRefusal::Forbidden));
        }
        step();
        let action = Action::InviteWithdrawn;
        audit::append(transaction, now, Some(self.actor), target, action)?;
        step();
        Ok(Ok(()))
    }
}

/// Whom an administrator may invite, and whose invite they may withdraw. `caller` is an owner or an administrator.
fn reaches(caller: Role, invited: Role) -> bool {
    caller == Role::Owner || invited == Role::Member
}

/// Keeps what `act` wrote only if it was not refused. An error ends the transaction, and nothing is left either.
fn whole<T>(
    transaction: &Transaction<'_>,
    act: impl FnOnce() -> Result<Result<T, InviteRefusal>, SystemError>,
) -> Result<Result<T, InviteRefusal>, SystemError> {
    transaction.execute_batch("SAVEPOINT invite")?;
    let outcome = act()?;
    transaction.execute_batch(if outcome.is_ok() {
        "RELEASE invite"
    } else {
        "ROLLBACK TO invite; RELEASE invite"
    })?;
    Ok(outcome)
}

fn exists(
    conn: &Connection,
    sql: &str,
    parameters: impl rusqlite::Params,
) -> Result<bool, SystemError> {
    Ok(conn.prepare(sql)?.exists(parameters)?)
}

/// Removes the unused invites that `which` names, with their accounts, and counts them. One whose account a device has
/// joined, or is not `invited`, stays, whatever the caller found before.
fn remove_unused(
    transaction: &Transaction<'_>,
    which: &str,
    parameter: impl rusqlite::ToSql,
) -> Result<usize, SystemError> {
    let gone = transaction
        .prepare(&format!(
            "DELETE FROM main.invite WHERE {which} AND used_at IS NULL \
             AND EXISTS(SELECT 1 FROM main.account AS a WHERE a.uuid=invite.account_uuid AND a.state='invited') \
             AND NOT EXISTS(SELECT 1 FROM main.device_index AS d WHERE d.account_uuid=invite.account_uuid) \
             RETURNING account_uuid"
        ))?
        .query_map([parameter], |row| Ok(account(row.get_ref(0)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    for id in &gone {
        let AccountId(id) = (*id)?;
        transaction.execute("DELETE FROM main.account WHERE uuid=?1", [id])?;
    }
    Ok(gone.len())
}

/// Checks login and key, and makes the account, its invite and the entry. The caller has checked the id.
fn insert(
    transaction: &Transaction<'_>,
    actor: Option<AccountId>,
    role: Role,
    invite: &NewInvite,
    now: i64,
    step: &mut dyn FnMut(),
) -> Result<Result<i64, InviteRefusal>, SystemError> {
    // No text says how long a login may be. A longer one could be stored and never be read again.
    if !(1..=audit::LONGEST).contains(&invite.login.len())
        || exists(
            transaction,
            "SELECT 1 FROM main.account WHERE login=?1",
            [&invite.login],
        )?
    {
        return Ok(Err(InviteRefusal::Login));
    }
    if exists(
        transaction,
        "SELECT 1 FROM main.invite WHERE pubkey=?1",
        [invite.key],
    )? {
        return Ok(Err(InviteRefusal::Key));
    }
    let AccountId(id) = invite.account;
    let name = match role {
        Role::Owner => "owner",
        Role::Admin => "admin",
        Role::Member => "member",
    };
    let expires = now.saturating_add(invite.lifetime.0);
    transaction.execute(
        "INSERT INTO main.account(uuid, login, role, state, quota_bytes, outbound_per_day, updated) \
         VALUES(?1, ?2, ?3, 'invited', ?4, ?5, ?6)",
        (
            id,
            &invite.login,
            name,
            invite.quota.get(),
            invite.outbound_per_day.get(),
            now,
        ),
    )?;
    step();
    transaction.execute(
        "INSERT INTO main.invite(account_uuid, pubkey, created_by, expires) VALUES(?1, ?2, ?3, ?4)",
        (id, invite.key, actor.map(|AccountId(by)| by), expires),
    )?;
    step();
    let action = Action::InviteMade(role);
    audit::append(transaction, now, actor, invite.account, action)?;
    step();
    Ok(Ok(expires))
}

/// An invite that is not over, as its key finds it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Invite {
    pub account: AccountId,
    /// The SHA-256 of the body that has used it. The same body again is done, and another is refused.
    pub used_by: Option<[u8; 32]>,
}

impl SystemDb {
    /// The invite with this public key. None if there is none or it is over, used or not: the two get one answer
    /// (SCR-070, decision 5).
    ///
    /// # Errors
    ///
    /// [`SystemError::DamagedRow`], or a failure of `SQLite`.
    pub fn invite(&self, key: &[u8; 32], now: i64) -> Result<Option<Invite>, SystemError> {
        let reader = lock(&self.reader);
        let mut statement = reader.prepare(
            "SELECT account_uuid, used_sha256 FROM main.invite WHERE pubkey=?1 AND expires>?2",
        )?;
        let mut rows = statement.query((key, now))?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        Ok(Some(Invite {
            account: account(row.get_ref(0)?)?,
            used_by: hash(row.get_ref(1)?)?,
        }))
    }
}

/// None if the invite is not used.
fn hash(stored: ValueRef<'_>) -> Result<Option<[u8; 32]>, SystemError> {
    match stored {
        ValueRef::Null => Ok(None),
        ValueRef::Blob(bytes) => match bytes.try_into() {
            Ok(hash) => Ok(Some(hash)),
            Err(_) => Err(SystemError::DamagedRow),
        },
        _ => Err(SystemError::DamagedRow),
    }
}

/// Why a device was not added, or an account not activated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JoinRefusal {
    /// The invite is over or was withdrawn.
    NoInvite,
    /// Another body has used the invite.
    InviteUsed,
    /// The id belongs to another account or is revoked; or it is this account's from another call.
    DeviceExists,
    /// 16 are not revoked already.
    TooManyDevices,
    Suspended,
    /// The account is in another state that does not allow it, or is gone; or the invite is not used; or the approving
    /// device may not approve.
    Forbidden,
}

/// What a member's own call, or that of an invited person, may write in `system.db`, for the one account that it was
/// made for: the CEO's answer to question C of SCR-072. Only `vault-core` makes it, from a verified invite, recovery
/// key or token.
///
/// Each call is one transaction and is on disk when it returns. The same content again is done and changes nothing.
/// Nothing here gives a revoked id back.
pub struct Joining<'a> {
    db: &'a SystemDb,
    account: AccountId,
}

impl<'a> Joining<'a> {
    /// `account` is the one that the verified key or token belongs to, and never what a request claims.
    #[must_use]
    pub fn new(db: &'a SystemDb, account: AccountId) -> Self {
        Self { db, account }
    }

    /// The third write of an enrolment (SCR-070, decision 7): the first device, the account's public key, and the invite
    /// as used by the body with the SHA-256 `body`. `now` is the time at which the request was checked, in seconds
    /// since 1970.
    ///
    /// # Errors
    ///
    /// [`SystemError::DamagedRow`], or a failure of `SQLite`. The call can be repeated.
    pub fn first_device(
        &self,
        device: DeviceId,
        aik_pub: &[u8; 32],
        body: &[u8; 32],
        now: i64,
    ) -> Result<Result<(), JoinRefusal>, SystemError> {
        self.first_device_in_steps(device, aik_pub, body, now, &mut || {})
    }

    /// `step` is called between the steps, for the crash test.
    pub(super) fn first_device_in_steps(
        &self,
        device: DeviceId,
        aik_pub: &[u8; 32],
        body: &[u8; 32],
        now: i64,
        step: &mut dyn FnMut(),
    ) -> Result<Result<(), JoinRefusal>, SystemError> {
        let AccountId(id) = self.account;
        write(self.db, step, |transaction, step| {
            let found = transaction
                .query_row(
                    "SELECT used_sha256 FROM main.invite WHERE account_uuid=?1 AND expires>?2",
                    (id, now),
                    |row| Ok(hash(row.get_ref(0)?)),
                )
                .optional()?;
            let Some(used_by) = found else {
                return Ok(Err(JoinRefusal::NoInvite));
            };
            match used_by? {
                Some(used_by) if used_by == *body => return Ok(Ok(())),
                Some(_) => return Ok(Err(JoinRefusal::InviteUsed)),
                None => {}
            }
            if self.standing(transaction, device)?.is_some() {
                return Ok(Err(JoinRefusal::DeviceExists));
            }
            self.add(transaction, device)?;
            step();
            // An unused invite belongs to an invited account without a key. Anything else is damage.
            let account = transaction.execute(
                "UPDATE main.account SET aik_pub=?2, updated=?3 \
                 WHERE uuid=?1 AND state='invited' AND aik_pub IS NULL",
                (id, aik_pub, now),
            )?;
            if account != 1 {
                return Err(SystemError::DamagedRow);
            }
            step();
            transaction.execute(
                "UPDATE main.invite SET used_at=?2, used_sha256=?3 \
                 WHERE account_uuid=?1 AND used_at IS NULL",
                (id, now, body),
            )?;
            step();
            Ok(Ok(()))
        })
    }

    /// Makes an `invited` account `active`, if its invite is used, also after that ran out. An active one stays as it
    /// is.
    ///
    /// # Errors
    ///
    /// As [`Self::first_device`].
    pub fn activate(&self, now: i64) -> Result<Result<(), JoinRefusal>, SystemError> {
        self.activate_in_steps(now, &mut || {})
    }

    /// `step` is called between the steps, for the crash test.
    pub(super) fn activate_in_steps(
        &self,
        now: i64,
        step: &mut dyn FnMut(),
    ) -> Result<Result<(), JoinRefusal>, SystemError> {
        let AccountId(id) = self.account;
        write(self.db, step, |transaction, step| {
            if !exists(
                transaction,
                "SELECT 1 FROM main.invite WHERE account_uuid=?1 AND used_at IS NOT NULL",
                [id],
            )? {
                return Ok(Err(JoinRefusal::Forbidden));
            }
            if self.state(transaction)? != Some(AccountState::Invited) {
                return self.active(transaction);
            }
            transaction.execute(
                "UPDATE main.account SET state='active', updated=?2 WHERE uuid=?1 AND state='invited'",
                (id, now),
            )?;
            step();
            Ok(Ok(()))
        })
    }

    /// A further device by a link (SCR-071, decision 5). `by` is the device that approves it, whose standing is read
    /// again here.
    ///
    /// # Errors
    ///
    /// As [`Self::first_device`].
    pub fn further_device(
        &self,
        by: DeviceId,
        device: DeviceId,
    ) -> Result<Result<(), JoinRefusal>, SystemError> {
        self.further_device_in_steps(by, device, &mut || {})
    }

    /// `step` is called between the steps, for the crash test.
    pub(super) fn further_device_in_steps(
        &self,
        by: DeviceId,
        device: DeviceId,
        step: &mut dyn FnMut(),
    ) -> Result<Result<(), JoinRefusal>, SystemError> {
        write(self.db, step, |transaction, step| {
            if let Err(refusal) = self.active(transaction)? {
                return Ok(Err(refusal));
            }
            if self.standing(transaction, by)? != Some((true, false)) {
                return Ok(Err(JoinRefusal::Forbidden));
            }
            match self.standing(transaction, device)? {
                None => self.add_if_room(transaction, device, step),
                Some((true, false)) => Ok(Ok(())),
                Some(_) => Ok(Err(JoinRefusal::DeviceExists)),
            }
        })
    }

    /// The third write of a recovery (SCR-071, decision 6): the new device, and every id in `revoke` revoked. An id
    /// without a row gets one that is revoked, so that a link that was stopped cannot finish: the caller gives only
    /// ids that its other two databases have for this account. An id of another account is left as it is, without a
    /// word: the first two writes stand already, and the member's other devices must still be revoked.
    ///
    /// # Errors
    ///
    /// As [`Self::first_device`].
    pub fn recovered_device(
        &self,
        device: DeviceId,
        revoke: &[DeviceId],
    ) -> Result<Result<(), JoinRefusal>, SystemError> {
        self.recovered_device_in_steps(device, revoke, &mut || {})
    }

    /// `step` is called between the steps, for the crash test.
    pub(super) fn recovered_device_in_steps(
        &self,
        device: DeviceId,
        revoke: &[DeviceId],
        step: &mut dyn FnMut(),
    ) -> Result<Result<(), JoinRefusal>, SystemError> {
        write(self.db, step, |transaction, step| {
            if let Err(refusal) = self.active(transaction)? {
                return Ok(Err(refusal));
            }
            if revoke.contains(&device) {
                return Ok(Err(JoinRefusal::DeviceExists));
            }
            let known = self.standing(transaction, device)?;
            let mut revoked = 0;
            for DeviceId(id) in revoke {
                revoked += transaction.execute(
                    "INSERT INTO main.device_index(device_id, account_uuid, revoked) VALUES(?1, ?2, 1) \
                     ON CONFLICT(device_id) DO UPDATE SET revoked=1 WHERE account_uuid=?2 AND revoked IS 0",
                    (id, self.account.0),
                )?;
                step();
            }
            match known {
                None => self.add_if_room(transaction, device, step),
                // The same call again finds every id revoked: both were one transaction.
                Some((true, false)) if revoked == 0 => Ok(Ok(())),
                Some(_) => Ok(Err(JoinRefusal::DeviceExists)),
            }
        })
    }

    fn state(&self, transaction: &Transaction<'_>) -> Result<Option<AccountState>, SystemError> {
        transaction
            .query_row(
                "SELECT state FROM main.account WHERE uuid=?1",
                [self.account.0],
                |row| Ok(state(row.get_ref(0)?)),
            )
            .optional()?
            .transpose()
    }

    fn active(
        &self,
        transaction: &Transaction<'_>,
    ) -> Result<Result<(), JoinRefusal>, SystemError> {
        Ok(match self.state(transaction)? {
            Some(AccountState::Active) => Ok(()),
            Some(AccountState::Suspended) => Err(JoinRefusal::Suspended),
            _ => Err(JoinRefusal::Forbidden),
        })
    }

    /// Whether the device is this account's, and whether it is revoked. None if there is no such device.
    fn standing(
        &self,
        transaction: &Transaction<'_>,
        DeviceId(device): DeviceId,
    ) -> Result<Option<(bool, bool)>, SystemError> {
        Ok(transaction
            .query_row(
                "SELECT account_uuid IS ?2, revoked IS NOT 0 FROM main.device_index WHERE device_id=?1",
                [device, self.account.0],
                |row| row.try_into(),
            )
            .optional()?)
    }

    fn add_if_room(
        &self,
        transaction: &Transaction<'_>,
        device: DeviceId,
        step: &mut dyn FnMut(),
    ) -> Result<Result<(), JoinRefusal>, SystemError> {
        let there: u32 = transaction.query_row(
            "SELECT count(*) FROM main.device_index WHERE account_uuid=?1 AND revoked IS 0",
            [self.account.0],
            |row| row.get(0),
        )?;
        if there >= DEVICES {
            return Ok(Err(JoinRefusal::TooManyDevices));
        }
        self.add(transaction, device)?;
        step();
        Ok(Ok(()))
    }

    fn add(
        &self,
        transaction: &Transaction<'_>,
        DeviceId(device): DeviceId,
    ) -> Result<(), SystemError> {
        transaction.execute(
            "INSERT INTO main.device_index(device_id, account_uuid) VALUES(?1, ?2)",
            [device, self.account.0],
        )?;
        Ok(())
    }
}

/// One transaction with the write lock. What is refused or fails leaves nothing of it.
fn write<T, R>(
    db: &SystemDb,
    step: &mut dyn FnMut(),
    act: impl FnOnce(&Transaction<'_>, &mut dyn FnMut()) -> Result<Result<T, R>, SystemError>,
) -> Result<Result<T, R>, SystemError> {
    let mut writer = lock(&db.writer);
    let transaction = Transaction::new(&mut writer, TransactionBehavior::Immediate)?;
    step();
    let outcome = act(&transaction, step)?;
    if outcome.is_ok() {
        transaction.commit()?;
        step();
    }
    Ok(outcome)
}

/// `install.access_mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessMode {
    Tailnet,
    Public,
}

/// The one row of `install`.
#[derive(Clone, PartialEq, Eq)]
pub struct Install {
    /// The bytes of `install.id`.
    pub id: [u8; 16],
    /// 1 to 64 bytes without control characters, as in the signed descriptor (SCR-070, decision 2).
    pub name: String,
    pub identity_pub: [u8; 32],
    pub access_mode: AccessMode,
    /// Seconds since 1970.
    pub created: i64,
}

/// Why the install was not written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallRefusal {
    Name,
    /// Another one is there.
    Another,
}

/// What [`Founding::remove_owner`] removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerRemoved {
    Nobody,
    /// The first owner, whose invite nobody had used.
    Unused,
    /// The first owner and the device that had used the invite. `init` tells the operator.
    Used,
}

/// `system.db` for `inkfoldmail init`, on the host and with the vault stopped (SCR-070, decision 9). It can do nothing
/// once an account is active but write the same install again.
pub struct Founding(pub(super) SystemDb);

impl Founding {
    /// As [`SystemDb::create`].
    ///
    /// # Errors
    ///
    /// As [`SystemDb::create`].
    pub fn create(path: &Path, now: i64) -> Result<Self, SystemError> {
        SystemDb::create(path, now).map(Self)
    }

    /// As [`SystemDb::open`].
    ///
    /// # Errors
    ///
    /// As [`SystemDb::open`].
    pub fn open(path: &Path) -> Result<Self, SystemError> {
        SystemDb::open(path).map(Self)
    }

    /// Writes the install once. The same again is done, and another is refused.
    ///
    /// # Errors
    ///
    /// A failure of `SQLite`. The call can be repeated.
    pub fn write_install(
        &self,
        install: &Install,
    ) -> Result<Result<(), InstallRefusal>, SystemError> {
        self.write_install_in_steps(install, &mut || {})
    }

    /// `step` is called between the steps, for the crash test.
    pub(super) fn write_install_in_steps(
        &self,
        install: &Install,
        step: &mut dyn FnMut(),
    ) -> Result<Result<(), InstallRefusal>, SystemError> {
        if !(1..=64).contains(&install.name.len()) || install.name.contains(char::is_control) {
            return Ok(Err(InstallRefusal::Name));
        }
        let mode = match install.access_mode {
            AccessMode::Tailnet => "tailnet",
            AccessMode::Public => "public",
        };
        let row = (
            install.id,
            &install.name,
            install.identity_pub,
            mode,
            install.created,
        );
        write(&self.0, step, |transaction, step| {
            // The key of the table is the id, so it would take a second install.
            if !exists(transaction, "SELECT 1 FROM main.install", [])? {
                transaction.execute(
                    "INSERT INTO main.install(id, name, identity_pub, access_mode, created) \
                     VALUES(?1, ?2, ?3, ?4, ?5)",
                    row,
                )?;
                step();
                return Ok(Ok(()));
            }
            let same = exists(
                transaction,
                "SELECT 1 FROM main.install WHERE id=?1 AND name=?2 AND identity_pub=?3 AND access_mode=?4 \
                 AND created=?5",
                row,
            )?;
            Ok(if same {
                Ok(())
            } else {
                Err(InstallRefusal::Another)
            })
        })
    }

    /// Makes the invite of the first owner, with the account and an entry without an actor, and gives the second at which
    /// it is over. Refused as [`InviteRefusal::Forbidden`] if there is an account: [`Self::remove_owner`] comes first.
    ///
    /// # Errors
    ///
    /// [`SystemError::DamagedRow`] if the audit chain takes no entry, or a failure of `SQLite`.
    pub fn invite_owner(
        &self,
        invite: &NewInvite,
        now: i64,
    ) -> Result<Result<i64, InviteRefusal>, SystemError> {
        self.invite_owner_in_steps(invite, now, &mut || {})
    }

    /// `step` is called between the steps, for the crash test.
    pub(super) fn invite_owner_in_steps(
        &self,
        invite: &NewInvite,
        now: i64,
        step: &mut dyn FnMut(),
    ) -> Result<Result<i64, InviteRefusal>, SystemError> {
        write(&self.0, step, |transaction, step| {
            if exists(transaction, "SELECT 1 FROM main.account", [])? {
                return Ok(Err(InviteRefusal::Forbidden));
            }
            if invite.has_folder {
                return Ok(Err(InviteRefusal::Account));
            }
            insert(transaction, None, Role::Owner, invite, now, step)
        })
    }

    /// Removes the first owner, who was never activated, with the device and the invite, whether that ran out or not,
    /// and tells of it in an entry without an actor. Refused as [`InviteRefusal::Forbidden`], and nothing is removed, as
    /// soon as any account is not `invited`.
    ///
    /// # Errors
    ///
    /// As [`Self::invite_owner`].
    pub fn remove_owner(
        &self,
        now: i64,
    ) -> Result<Result<OwnerRemoved, InviteRefusal>, SystemError> {
        self.remove_owner_in_steps(now, &mut || {})
    }

    /// `step` is called between the steps, for the crash test.
    pub(super) fn remove_owner_in_steps(
        &self,
        now: i64,
        step: &mut dyn FnMut(),
    ) -> Result<Result<OwnerRemoved, InviteRefusal>, SystemError> {
        write(&self.0, step, |transaction, step| {
            if exists(
                transaction,
                "SELECT 1 FROM main.account WHERE state IS NOT 'invited'",
                [],
            )? {
                return Ok(Err(InviteRefusal::Forbidden));
            }
            // Only the first owner's invite has nobody who made it.
            let owner = transaction
                .query_row(
                    "SELECT account_uuid, used_at IS NOT NULL FROM main.invite WHERE created_by IS NULL",
                    [],
                    |row| Ok((account(row.get_ref(0)?), row.get(1)?)),
                )
                .optional()?;
            let Some((owner, used)) = owner else {
                return Ok(Ok(OwnerRemoved::Nobody));
            };
            let owner = owner?;
            // The rows that refer to the account go before it.
            for sql in [
                "DELETE FROM main.device_index WHERE account_uuid=?1",
                "DELETE FROM main.invite WHERE account_uuid=?1",
                "DELETE FROM main.account WHERE uuid=?1",
            ] {
                transaction.execute(sql, [owner.0])?;
                step();
            }
            audit::append(transaction, now, None, owner, Action::InviteWithdrawn)?;
            step();
            Ok(Ok(if used {
                OwnerRemoved::Used
            } else {
                OwnerRemoved::Unused
            }))
        })
    }
}
