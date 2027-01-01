//! The vault's audit chain, the table `audit` (B5.9; SCR-072, change 5). The hashes are those of `inkfold-audit`.

use inkfold_audit::{Head, StoredLink};
use rusqlite::types::ValueRef;
use rusqlite::{OptionalExtension, Transaction, params};

use super::budget::Budget;
use super::{AccountId, DeviceId, QuotaLimit, Role, SystemDb, SystemError, lock};

/// Before the first entry, which has `seq` 1 and 32 zero bytes as its `prev_hash`.
const START: Head = Head {
    seq: 0,
    hash: [0; 32],
};

/// The longest entry that the layout allows: 44 bytes and a detail of 255.
pub(super) const LONGEST: usize = 299;

/// What [`SystemDb::check_chain`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chain {
    /// Every row follows from the one before. This is the last one; `seq` is 0 if there is none.
    Whole(Head),
    /// The `seq` of the first row that does not.
    BrokenAt(i64),
}

/// What an entry tells of.
#[derive(Clone, Copy)]
pub(super) enum Action {
    AccountSuspended,
    AccountReactivated,
    RoleChanged(Role),
    QuotaChanged(QuotaLimit),
    DeviceRevoked(DeviceId),
    ReuseRevoked(DeviceId),
    OffboardingStarted,
    InviteMade(Role),
    InviteWithdrawn,
    /// The number of the domain. A domain is no account: the target is 16 zero bytes.
    DomainAdded(i64),
    /// As [`Self::DomainAdded`].
    DomainActivated(i64),
}

impl Action {
    /// The number and the detail.
    fn encode(self) -> (u8, Vec<u8>) {
        match self {
            Self::AccountSuspended => (1, vec![]),
            Self::AccountReactivated => (2, vec![]),
            Self::RoleChanged(role) => (3, vec![number(role)]),
            Self::QuotaChanged(limit) => (4, limit.get().to_be_bytes().into()),
            Self::DeviceRevoked(DeviceId(id)) => (5, id.into()),
            Self::ReuseRevoked(DeviceId(id)) => (6, id.into()),
            Self::OffboardingStarted => (7, vec![]),
            Self::InviteMade(role) => (8, vec![number(role)]),
            Self::InviteWithdrawn => (9, vec![]),
            Self::DomainAdded(domain) => (10, domain.to_be_bytes().into()),
            Self::DomainActivated(domain) => (11, domain.to_be_bytes().into()),
        }
    }
}

/// The byte of a role in a detail.
fn number(role: Role) -> u8 {
    match role {
        Role::Member => 1,
        Role::Admin => 2,
        Role::Owner => 3,
    }
}

/// The column `action` for a number and its detail, if this program writes such an entry.
pub(super) fn name(number: u8, detail: &[u8]) -> Option<&'static str> {
    match (number, detail.len()) {
        (1, 0) => Some("accountSuspended"),
        (2, 0) => Some("accountReactivated"),
        (3, 1) if matches!(detail, [1..=3]) => Some("roleChanged"),
        (4, 8) => Some("quotaChanged"),
        (5, 16) => Some("deviceRevoked"),
        (6, 16) => Some("reuseRevoked"),
        (7, 0) => Some("offboardingStarted"),
        (8, 1) if matches!(detail, [1..=3]) => Some("inviteMade"),
        (9, 0) => Some("inviteWithdrawn"),
        (10, 8) if domain(detail).is_some() => Some("domainAdded"),
        (11, 8) if domain(detail).is_some() => Some("domainActivated"),
        _ => None,
    }
}

/// The number of a domain in the detail of an entry. None below 1.
pub(super) fn domain(detail: &[u8]) -> Option<i64> {
    Some(i64::from_be_bytes(detail.try_into().ok()?)).filter(|number| *number >= 1)
}

/// Adds an entry in the transaction of the change it tells of, which holds the write lock. `at` is in whole
/// seconds since 1970. Without an `actor` the vault acted by itself.
///
/// [`SystemError::DamagedRow`] if the last row has no `seq` or `hash` that an entry could follow. Nothing is
/// written then, and the caller must not commit. [`SystemDb::revoke`] is the one exception.
pub(super) fn append(
    transaction: &Transaction<'_>,
    at: i64,
    actor: Option<AccountId>,
    AccountId(target): AccountId,
    action: Action,
) -> Result<(), SystemError> {
    let last = transaction
        .query_row(
            "SELECT seq, hash FROM main.audit ORDER BY seq DESC LIMIT 1",
            [],
            |row| {
                let seq = u64::try_from(row.get::<_, i64>(0)?).ok();
                let hash = blob(row.get_ref(1)?).and_then(|hash| hash.try_into().ok());
                Ok(seq
                    .filter(|seq| *seq > 0)
                    .zip(hash)
                    .map(|(seq, hash)| Head { seq, hash }))
            },
        )
        .optional()?;
    let head = last.unwrap_or(Some(START)).ok_or(SystemError::DamagedRow)?;

    let (number, detail) = action.encode();
    let name = name(number, &detail).ok_or(SystemError::DamagedRow)?;
    let length = u8::try_from(detail.len()).map_err(|_| SystemError::DamagedRow)?;
    let mut entry = vec![1];
    entry.extend(at.to_be_bytes());
    entry.push(number);
    entry.push(actor.is_some().into());
    entry.extend(actor.map_or([0; 16], |AccountId(id)| id));
    entry.extend(target);
    entry.push(length);
    entry.extend(detail);

    let next = head.next(&entry).map_err(|_| SystemError::DamagedRow)?;
    let seq = i64::try_from(next.seq).map_err(|_| SystemError::DamagedRow)?;
    transaction.execute(
        "INSERT INTO main.audit(seq, prev_hash, actor, action, target, entry, hash) \
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            seq,
            head.hash,
            actor.map(|AccountId(id)| id),
            name,
            target,
            entry,
            next.hash
        ],
    )?;
    Ok(())
}

impl SystemDb {
    /// Checks every row of the audit log, for `fsck` and `doctor`. It reads all of them, and [`Self::device`] waits
    /// meanwhile.
    ///
    /// **It does not prove that nobody changed the log.** Whoever can write the file can write the whole chain
    /// anew, or cut off its end, and it is whole again (SCR-072, "What the chain does not prove").
    ///
    /// # Errors
    ///
    /// A failure of `SQLite`. A damaged row is no error but [`Chain::BrokenAt`].
    pub fn check_chain(&self) -> Result<Chain, SystemError> {
        let reader = lock(&self.reader);
        let mut statement = reader.prepare(
            "SELECT seq, prev_hash, actor, action, target, entry, hash FROM main.audit ORDER BY seq",
        )?;
        let mut rows = statement.query([])?;
        let mut head = START;
        while let Some(row) = rows.next()? {
            let seq: i64 = row.get(0)?;
            let columns = [row.get_ref(2)?, row.get_ref(3)?, row.get_ref(4)?];
            let next = (|| {
                let entry = blob(row.get_ref(5).ok()?)?;
                let link = StoredLink {
                    seq: seq.try_into().ok()?,
                    prev_hash: blob(row.get_ref(1).ok()?)?,
                    entry,
                    hash: blob(row.get_ref(6).ok()?)?,
                };
                (Some(columns) == repeated(entry, &mut Budget::new(LONGEST))).then_some(())?;
                head.check(&link).ok()
            })();
            let Some(next) = next else {
                return Ok(Chain::BrokenAt(seq));
            };
            head = next;
        }
        Ok(Chain::Whole(head))
    }
}

/// The columns `actor`, `action` and `target` that belong to an entry. None if it has not the form of one, or is
/// longer than the budget.
pub(super) fn repeated<'a>(entry: &'a [u8], budget: &mut Budget) -> Option<[ValueRef<'a>; 3]> {
    budget.charge(entry.len())?;
    let (&[1, _, _, _, _, _, _, _, _, number, acted], rest) = entry.split_first_chunk()? else {
        return None;
    };
    let (actor, rest) = rest.split_first_chunk::<16>()?;
    let (target, rest) = rest.split_first_chunk::<16>()?;
    let (&length, detail) = rest.split_first()?;
    let actor = match acted {
        0 if *actor == [0; 16] => ValueRef::Null,
        // Nobody but the vault finds a reused token (SCR-072, change 5).
        1 if number != 6 => ValueRef::Blob(actor),
        _ => return None,
    };
    if usize::from(length) != detail.len() || (matches!(number, 10 | 11) && *target != [0; 16]) {
        return None;
    }
    let action = ValueRef::Text(name(number, detail)?.as_bytes());
    Some([actor, action, ValueRef::Blob(target)])
}

fn blob(value: ValueRef<'_>) -> Option<&[u8]> {
    match value {
        ValueRef::Blob(bytes) => Some(bytes),
        _ => None,
    }
}
